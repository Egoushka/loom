//! Scoped files that hand the solve input and candidate to manifest actions.

use crate::error::{Error, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// The `.loom/managed` files a rung or verifier action reads. Removed on drop.
pub struct ManagedWorkspace {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl ManagedWorkspace {
    pub fn new(workspace: &Path) -> Result<Self> {
        let workspace = fs::canonicalize(workspace)?;
        let loom_dir = workspace.join(".loom");
        reject_symlink_dir(&loom_dir)?;
        let dir = loom_dir.join("managed");
        reject_symlink_dir(&dir)?;
        fs::create_dir_all(&dir)?;
        let canonical = fs::canonicalize(&dir)?;
        if !canonical.starts_with(&workspace) {
            return Err(Error::Tree(format!(
                "managed directory {} escapes workspace",
                canonical.display()
            )));
        }
        let managed = Self {
            dir: canonical,
            files: Vec::new(),
        };
        managed.clear_stale()?;
        Ok(managed)
    }

    fn clear_stale(&self) -> Result<()> {
        for name in ["input.txt", "candidate.txt"] {
            let path = self.dir.join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                        return Err(Error::Tree(format!(
                            "refusing to replace non-regular managed file {}",
                            path.display()
                        )));
                    }
                    fs::remove_file(&path)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub fn write(&mut self, name: &str, content: &str) -> Result<PathBuf> {
        let path = self.dir.join(name);
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                return Err(Error::Tree(format!(
                    "refusing to write through non-regular file {}",
                    path.display()
                )));
            }
        }
        fs::write(&path, content)?;
        if !self.files.contains(&path) {
            self.files.push(path.clone());
        }
        Ok(path)
    }

    pub fn remove(&mut self, name: &str) -> Result<()> {
        let path = self.dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.files.retain(|entry| entry != &path);
        Ok(())
    }
}

fn reject_symlink_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(Error::Tree(format!(
            "refusing to use symlinked managed directory {}",
            path.display()
        ))),
        Ok(metadata) if !metadata.is_dir() => Err(Error::Tree(format!(
            "managed path {} is not a directory",
            path.display()
        ))),
        _ => Ok(()),
    }
}

impl Drop for ManagedWorkspace {
    fn drop(&mut self) {
        for path in &self.files {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&self.dir);
        if let Some(parent) = self.dir.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}
