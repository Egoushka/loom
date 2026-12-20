use crate::canonical::canonical_json;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;
use weft::cas::Cas;
use weft::hash::sha256_hex;

pub const VCS_DIRS: &[&str] = &[".git", ".hg", ".svn"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TreeEntry {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub executable: bool,
}

pub fn validate_relative_path(path: &str) -> Result<()> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') {
        return Err(Error::Tree(format!("path must be relative: {path:?}")));
    }
    if path.contains('\\') {
        return Err(Error::Tree(format!(
            "path must use '/' separators: {path:?}"
        )));
    }
    if path.split('/').any(|part| part == "..") {
        return Err(Error::Tree(format!("path must not contain '..': {path:?}")));
    }
    Ok(())
}

pub fn validate_pattern(pattern: &str) -> Result<()> {
    validate_relative_path(pattern)?;
    Ok(())
}

pub fn compile_patterns(patterns: &[String]) -> Result<Vec<globset::GlobMatcher>> {
    let mut matchers = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        validate_pattern(pattern)?;
        let glob = globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .map_err(|error| Error::Tree(format!("invalid pattern {pattern:?}: {error}")))?;
        matchers.push(glob.compile_matcher());
    }
    Ok(matchers)
}

pub fn path_matches_patterns(path: &str, patterns: &[String]) -> Result<bool> {
    Ok(compile_patterns(patterns)?
        .iter()
        .any(|matcher| matcher.is_match(path)))
}

fn relative_posix(root: &Path, path: &Path) -> Result<String> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| Error::Tree(format!("path {} is outside root", path.display())))?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(
                part.to_str()
                    .ok_or_else(|| Error::Tree("path is not valid UTF-8".into()))?
                    .to_string(),
            ),
            _ => {
                return Err(Error::Tree(format!(
                    "unexpected path {}",
                    relative.display()
                )))
            }
        }
    }
    Ok(parts.join("/"))
}

fn is_vcs(root: &Path, path: &Path) -> bool {
    match path.strip_prefix(root) {
        Ok(relative) => relative.components().any(|component| match component {
            Component::Normal(part) => part.to_str().is_some_and(|name| VCS_DIRS.contains(&name)),
            _ => false,
        }),
        Err(_) => false,
    }
}

pub fn tree_entries(root: &Path, patterns: &[String]) -> Result<Vec<TreeEntry>> {
    let root = fs::canonicalize(root)?;
    let matchers = compile_patterns(patterns)?;
    if matchers.is_empty() {
        return Ok(Vec::new());
    }
    let walker = WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| entry.depth() == 0 || !is_vcs(&root, entry.path()));
    let mut found: BTreeMap<String, TreeEntry> = BTreeMap::new();
    for entry in walker {
        let entry = entry.map_err(|error| Error::Tree(error.to_string()))?;
        if entry.depth() == 0 {
            continue;
        }
        let relative = relative_posix(&root, entry.path())?;
        if !matchers.iter().any(|matcher| matcher.is_match(&relative)) {
            continue;
        }
        let file_type = entry.file_type();
        if file_type.is_symlink() {
            return Err(Error::Tree(format!(
                "input tree contains symlink: {relative}"
            )));
        }
        if file_type.is_dir() {
            continue;
        }
        if !file_type.is_file() {
            return Err(Error::Tree(format!(
                "input is not a regular file: {relative}"
            )));
        }
        let metadata = entry
            .metadata()
            .map_err(|error| Error::Tree(error.to_string()))?;
        let bytes = fs::read(entry.path())?;
        let executable = metadata.permissions().mode() & 0o111 != 0;
        found.insert(
            relative.clone(),
            TreeEntry {
                path: relative,
                hash: format!("sha256:{}", sha256_hex(&bytes)),
                size: bytes.len() as u64,
                executable,
            },
        );
    }
    Ok(found.into_values().collect())
}

pub fn tree_digest(entries: &[TreeEntry]) -> Result<String> {
    let value = serde_json::to_value(entries)?;
    Ok(format!(
        "sha256:{}",
        sha256_hex(canonical_json(&value)?.as_bytes())
    ))
}

pub fn digest_tree(root: &Path, patterns: &[String]) -> Result<(Vec<TreeEntry>, String)> {
    let entries = tree_entries(root, patterns)?;
    let digest = tree_digest(&entries)?;
    Ok((entries, digest))
}

fn ensure_no_symlinks(root: &Path, relative: &Path) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(Error::Proof(format!(
                    "refusing to restore through symlink: {}",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

/// Verify every cached object, then replace declared output files under the
/// workspace. All validation happens before the first write.
pub fn restore_outputs(cas: &Cas, workspace: &Path, entries: &[TreeEntry]) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut prepared: Vec<(PathBuf, Vec<u8>, bool)> = Vec::new();
    for entry in entries {
        validate_relative_path(&entry.path)?;
        if !seen.insert(entry.path.clone()) {
            return Err(Error::Proof(format!(
                "duplicate output path {}",
                entry.path
            )));
        }
        let relative = Path::new(&entry.path);
        ensure_no_symlinks(workspace, relative)?;
        let bytes = cas
            .get(&entry.hash)
            .map_err(|error| Error::Proof(format!("missing output {}: {error}", entry.hash)))?;
        let actual = format!("sha256:{}", sha256_hex(&bytes));
        if actual != entry.hash || bytes.len() as u64 != entry.size {
            return Err(Error::Proof(format!(
                "cached output {} does not match its digest",
                entry.path
            )));
        }
        prepared.push((workspace.join(relative), bytes, entry.executable));
    }
    for (index, (target, bytes, executable)) in prepared.into_iter().enumerate() {
        let parent = target
            .parent()
            .ok_or_else(|| Error::Proof("output has no parent directory".into()))?;
        fs::create_dir_all(parent)?;
        let temp = parent.join(format!(".loom-{}-{index}.tmp", std::process::id()));
        fs::write(&temp, &bytes)?;
        let mode = if executable { 0o755 } else { 0o644 };
        fs::set_permissions(&temp, fs::Permissions::from_mode(mode))?;
        fs::rename(&temp, &target)?;
    }
    Ok(())
}

pub fn value_size(entries: &[TreeEntry]) -> Value {
    serde_json::json!(entries.iter().map(|entry| entry.size).sum::<u64>())
}
