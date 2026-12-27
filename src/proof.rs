use crate::action::action_key;
use crate::canonical::sha256_ref;
use crate::error::{Error, Result};
use crate::jsonl;
use crate::manifest::{Action, Manifest};
use crate::tree::{path_matches_patterns, restore_outputs, tree_digest, TreeEntry};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use weft::hash::{sha256_hex, strip_sha256_prefix};
use weft::sign::{sign_manifest, verify_manifest};
use weft::Kernel;

pub const PROOF_FORMAT: &str = "loom/v1/proof";
pub const OUTPUTS_FORMAT: &str = "loom/v1/outputs";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManifestRef {
    pub id: String,
    pub name: String,
    pub version: String,
    pub digest: String,
}

impl ManifestRef {
    pub fn from_manifest(manifest: &Manifest) -> Self {
        Self {
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            digest: manifest.digest.clone(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunRef {
    pub job_id: String,
    pub attempt: u32,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub stdout: Option<String>,
    #[serde(default)]
    pub stderr: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    pub sandbox: String,
    pub sandbox_enforced: bool,
    #[serde(default)]
    pub sandbox_note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OutputRef {
    pub tree: String,
    pub manifest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProofBody {
    pub format: String,
    pub action_key: String,
    pub key_fields: Value,
    pub manifest: ManifestRef,
    pub ok: bool,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub run: Option<RunRef>,
    #[serde(default)]
    pub outputs: Option<OutputRef>,
    pub recorded_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OutputManifest {
    pub format: String,
    pub tree: String,
    pub files: Vec<TreeEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IndexEntry {
    pub action_key: String,
    pub record: String,
    pub ok: bool,
    pub recorded_at_ms: u64,
}

/// Where a signed record landed and who signed it.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProofSummary {
    pub record: String,
    pub key_id: String,
    pub digest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedProof {
    pub body: ProofBody,
    pub record: String,
    pub key_id: String,
    pub digest: String,
}

impl VerifiedProof {
    pub fn summary(&self) -> ProofSummary {
        ProofSummary {
            record: self.record.clone(),
            key_id: self.key_id.clone(),
            digest: self.digest.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CachedOutput {
    pub tree: String,
    pub manifest: String,
    pub files: Vec<TreeEntry>,
    pub proof: VerifiedProof,
}

pub fn index_path(state_dir: &Path) -> PathBuf {
    state_dir.join("loom").join("proofs.jsonl")
}

pub fn load_entries(state_dir: &Path) -> Result<Vec<IndexEntry>> {
    jsonl::load(&index_path(state_dir), "index")
}

pub fn append_index(state_dir: &Path, entry: &IndexEntry) -> Result<()> {
    jsonl::append(&index_path(state_dir), entry)
}

/// Signs `body`, stores the envelope in CAS and says where it landed.
pub(crate) fn write_signed(kernel: &Kernel, body: &Value) -> Result<ProofSummary> {
    let envelope = sign_manifest(body, kernel.identity())?;
    let bytes = serde_json::to_vec(&envelope)?;
    let hash = kernel.cas().put(&bytes)?;
    Ok(ProofSummary {
        record: format!("sha256:{hash}"),
        key_id: kernel.identity_info().key_id,
        digest: envelope
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

/// A signed record that checked out, before its body is parsed.
pub(crate) struct Signed {
    pub record: String,
    pub key_id: String,
    pub digest: String,
    pub body: Value,
}

/// Reads a signed record, checking its name and signature. `what` names the
/// kind of record in errors.
pub(crate) fn read_signed(kernel: &Kernel, record: &str, what: &str) -> Result<Signed> {
    let hash = strip_sha256_prefix(record.trim());
    let bytes = kernel
        .cas()
        .get(hash)
        .map_err(|error| Error::Proof(format!("cannot read {what} record {record}: {error}")))?;
    if sha256_hex(&bytes) != hash {
        return Err(Error::Proof(format!(
            "{what} record {record} bytes do not match their name"
        )));
    }
    let envelope: Value = serde_json::from_slice(&bytes)?;
    let verified = verify_manifest(&envelope, None)
        .map_err(|error| Error::Proof(format!("{what} signature failed: {error}")))?;
    let body = envelope
        .get("body")
        .cloned()
        .ok_or_else(|| Error::Proof(format!("{what} envelope has no body")))?;
    Ok(Signed {
        record: format!("sha256:{hash}"),
        key_id: verified.key_id,
        digest: verified.digest,
        body,
    })
}

pub fn publish_proof(kernel: &Kernel, state_dir: &Path, body: &ProofBody) -> Result<ProofSummary> {
    check_body(body)?;
    let published = write_signed(kernel, &serde_json::to_value(body)?)?;
    append_index(
        state_dir,
        &IndexEntry {
            action_key: body.action_key.clone(),
            record: published.record.clone(),
            ok: body.ok,
            recorded_at_ms: body.recorded_at_ms,
        },
    )?;
    Ok(published)
}

fn check_body(body: &ProofBody) -> Result<()> {
    if body.format != PROOF_FORMAT {
        return Err(Error::Proof(format!(
            "unsupported proof format {}",
            body.format
        )));
    }
    if action_key(&body.key_fields)? != body.action_key {
        return Err(Error::Proof(
            "action key does not match proof key fields".into(),
        ));
    }
    Ok(())
}

pub fn verify_record(kernel: &Kernel, record: &str) -> Result<VerifiedProof> {
    let signed = read_signed(kernel, record, "proof")?;
    let body: ProofBody = serde_json::from_value(signed.body)?;
    check_body(&body)?;
    Ok(VerifiedProof {
        body,
        record: signed.record,
        key_id: signed.key_id,
        digest: signed.digest,
    })
}

pub fn lookup_proof(kernel: &Kernel, state_dir: &Path, key: &str) -> Result<Option<VerifiedProof>> {
    for entry in load_entries(state_dir)?.into_iter().rev() {
        if entry.action_key != key {
            continue;
        }
        let verified = verify_record(kernel, &entry.record)?;
        if verified.body.action_key != key {
            return Err(Error::Proof(format!(
                "index entry for {key} points at record for {}",
                verified.body.action_key
            )));
        }
        return Ok(Some(verified));
    }
    Ok(None)
}

/// Store each output file's bytes in CAS, then store an output manifest that
/// binds the tree digest to the exact entry list.
pub fn store_outputs(
    kernel: &Kernel,
    workspace: &Path,
    entries: &[TreeEntry],
    tree: &str,
) -> Result<OutputRef> {
    if tree_digest(entries)? != tree {
        return Err(Error::Proof(
            "output entries do not match the declared tree digest".into(),
        ));
    }
    for entry in entries {
        let bytes = fs::read(workspace.join(&entry.path))?;
        let actual = sha256_ref(&bytes);
        if actual != entry.hash || bytes.len() as u64 != entry.size {
            return Err(Error::Proof(format!(
                "output {} changed while it was being recorded",
                entry.path
            )));
        }
        kernel.cas().put(&bytes)?;
    }
    let manifest = OutputManifest {
        format: OUTPUTS_FORMAT.into(),
        tree: tree.to_string(),
        files: entries.to_vec(),
    };
    let bytes = serde_json::to_vec(&manifest)?;
    let hash = kernel.cas().put(&bytes)?;
    Ok(OutputRef {
        tree: tree.to_string(),
        manifest: format!("sha256:{hash}"),
    })
}

pub fn load_output_manifest(kernel: &Kernel, hash: &str) -> Result<OutputManifest> {
    let bytes = kernel
        .cas()
        .get(hash)
        .map_err(|error| Error::Proof(format!("cannot read output manifest {hash}: {error}")))?;
    let manifest: OutputManifest = serde_json::from_slice(&bytes)?;
    if manifest.format != OUTPUTS_FORMAT {
        return Err(Error::Proof(format!(
            "unsupported output manifest format {}",
            manifest.format
        )));
    }
    if tree_digest(&manifest.files)? != manifest.tree {
        return Err(Error::Proof(
            "output manifest tree digest does not match its files".into(),
        ));
    }
    Ok(manifest)
}

/// Try to restore a cached successful output set. Missing or invalid cache
/// data returns `Ok(None)` so the caller reruns the action. Older successful
/// entries stay usable after a later failed proof for the same key.
pub fn restore_cache(
    kernel: &Kernel,
    state_dir: &Path,
    workspace: &Path,
    action: &Action,
    key: &str,
) -> Result<Option<CachedOutput>> {
    for entry in load_entries(state_dir)?.into_iter().rev() {
        if entry.action_key != key || !entry.ok {
            continue;
        }
        let Ok(verified) = verify_record(kernel, &entry.record) else {
            continue;
        };
        if verified.body.action_key != key || !verified.body.ok {
            continue;
        }
        if verified.key_id != kernel.identity_info().key_id {
            continue;
        }
        let Some(output_ref) = verified.body.outputs.clone() else {
            continue;
        };
        let Ok(manifest) = load_output_manifest(kernel, &output_ref.manifest) else {
            continue;
        };
        if manifest.tree != output_ref.tree {
            continue;
        }
        if !manifest
            .files
            .iter()
            .all(|file| path_matches_patterns(&file.path, &action.outputs).unwrap_or(false))
        {
            continue;
        }
        if restore_outputs(kernel.cas(), workspace, &manifest.files).is_err() {
            continue;
        }
        return Ok(Some(CachedOutput {
            tree: manifest.tree,
            manifest: output_ref.manifest,
            files: manifest.files,
            proof: verified,
        }));
    }
    Ok(None)
}
