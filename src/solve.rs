//! Proof-carrying task ladder for a single `solve` call.
//!
//! A solve tries cheap rungs first (accepted cache, lexical library retrieval,
//! compiled manifest actions), then role adapters over local HTTP
//! (`reflex`, `model`, `teacher`). Every candidate is checked by a verifier
//! before it can be accepted; failures escalate to the next rung. Privacy
//! labels cap egress, budgets are checked before and after each paid rung, and
//! accepted answers are cached in the CAS so repeat solves do not call any
//! downstream rung.
//!
//! Each solve records a signed Loom proof envelope and a signed Keel
//! `trace/v1` document (provenance digest plus Ed25519 signature) in the CAS.

use crate::canonical::canonical_json;
use crate::error::{Error, Result};
use crate::manifest::Manifest;
use crate::tree::{path_matches_patterns, tree_digest, tree_entries, validate_relative_path};
use crate::workbench::{CacheState, ProofSummary, RunOptions, Workbench};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use weft::codec::b64url_encode;
use weft::event::now_ms;
use weft::hash::{sha256_hex, strip_sha256_prefix};
use weft::models::{TracePrivacy, TraceRecord};
use weft::sandbox::SandboxMode;
use weft::scheduler::ResourceLimits;
use weft::sign::{sign_manifest, verify_manifest, verify_signature};
use weft::Kernel;

pub const SOLVE_PROOF_FORMAT: &str = "loom/v1/solve-proof";
pub const TRACE_FORMAT: &str = "trace/v1";
pub const MANAGED_INPUT_PATH: &str = ".loom/managed/input.txt";
pub const MANAGED_CANDIDATE_PATH: &str = ".loom/managed/candidate.txt";

const TRACE_ROLES: [&str; 10] = [
    "conductor",
    "scout",
    "librarian",
    "critic",
    "scribe",
    "smith",
    "residual-prior",
    "teacher",
    "human",
    "runtime",
];
const PRIVACY_LABELS: [&str; 4] = ["public", "local", "private", "confidential"];
const PRIVACY_EGRESS: [&str; 3] = ["none", "host", "approved"];

fn default_true() -> bool {
    true
}

fn default_local_label() -> String {
    "local".into()
}

fn default_none_egress() -> String {
    "none".into()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SolveBudget {
    #[serde(default)]
    pub max_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_model_calls: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_latency_ms: Option<u64>,
}

impl Default for SolveBudget {
    fn default() -> Self {
        Self {
            max_usd: 0.0,
            max_model_calls: None,
            max_latency_ms: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SolvePrivacy {
    #[serde(default = "default_local_label")]
    pub label: String,
    #[serde(default = "default_none_egress")]
    pub egress: String,
}

impl Default for SolvePrivacy {
    fn default() -> Self {
        Self {
            label: default_local_label(),
            egress: default_none_egress(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifierSpec {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RungSpec {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SolveRequest {
    pub task: String,
    pub input: String,
    #[serde(default)]
    pub budget: SolveBudget,
    #[serde(default)]
    pub privacy: SolvePrivacy,
    pub verifier: VerifierSpec,
    pub rungs: Vec<RungSpec>,
    #[serde(default = "default_true")]
    pub cache: bool,
    #[serde(default)]
    pub grant: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RungRecord {
    pub kind: String,
    pub name: String,
    pub role: String,
    pub model: String,
    pub status: String,
    pub score: f64,
    pub latency_ms: f64,
    pub cost_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_record: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_out: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SolveProofBody {
    pub format: String,
    pub solve_id: String,
    pub task: String,
    pub input_digest: String,
    pub tree_digest: String,
    pub cache_key: String,
    pub pipeline_digest: String,
    pub verifier_digest: String,
    pub verifier: String,
    pub manifest: crate::proof::ManifestRef,
    pub ok: bool,
    #[serde(default)]
    pub accepted_rung: Option<String>,
    #[serde(default)]
    pub accepted_kind: Option<String>,
    #[serde(default)]
    pub answer_digest: Option<String>,
    pub rungs: Vec<RungRecord>,
    pub cost_usd: f64,
    pub model_calls: u32,
    pub latency_ms: f64,
    pub privacy: SolvePrivacy,
    pub recorded_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TraceSummary {
    pub id: String,
    pub record: String,
    pub digest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SolveSummary {
    pub solve_id: String,
    pub task: String,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_rung: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_kind: Option<String>,
    pub cache_state: CacheState,
    pub cost_usd: f64,
    pub model_calls: u32,
    pub latency_ms: f64,
    pub budget: SolveBudget,
    pub privacy: SolvePrivacy,
    pub verifier: String,
    pub rungs: Vec<RungRecord>,
    pub proof: ProofSummary,
    pub trace: TraceSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct VerifiedSolveProof {
    pub body: SolveProofBody,
    pub record: String,
    pub key_id: String,
    pub digest: String,
}

#[derive(Clone, Debug)]
pub struct TraceVerification {
    pub digest: String,
    pub signatures: usize,
}

enum Verifier {
    Equals(String),
    Contains(String),
    Json(Vec<String>),
    Numeric { expected: f64, tolerance: f64 },
    Action(String),
}

impl Verifier {
    fn label(&self) -> String {
        match self {
            Verifier::Equals(_) => "equals".into(),
            Verifier::Contains(_) => "contains".into(),
            Verifier::Json(_) => "json".into(),
            Verifier::Numeric { .. } => "numeric".into(),
            Verifier::Action(name) => format!("action:{name}"),
        }
    }
}

enum RungKind {
    Action {
        action: String,
        output_path: Option<String>,
    },
    Retrieve {
        library_path: Option<String>,
        min_score: f64,
    },
    Http {
        kind: String,
        endpoint: String,
        model: String,
    },
}

struct RungConfig {
    kind: RungKind,
    kind_name: String,
    name: String,
    role: String,
    model: String,
    required_egress: u8,
    estimated_cost_usd: f64,
    min_score: f64,
}

impl RungConfig {
    fn is_http(&self) -> bool {
        matches!(self.kind, RungKind::Http { .. })
    }
}

struct ValidatedSolve {
    verifier: Verifier,
    verifier_digest: String,
    verifier_label: String,
    rungs: Vec<RungConfig>,
    privacy: SolvePrivacy,
    effective_egress_rank: u8,
    input_digest: String,
    tree_digest: String,
    pipeline_digest: String,
    cache_key: String,
    needs_managed_input: bool,
}

#[derive(Serialize, Deserialize)]
struct LibraryEntry {
    task: String,
    text: String,
    answer: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InferResponse {
    #[serde(default)]
    answer: Option<String>,
    #[serde(default)]
    score: Option<f64>,
    #[serde(default, alias = "abstained")]
    abstain: Option<bool>,
    #[serde(default)]
    cost_usd: Option<f64>,
    #[serde(default)]
    tokens_in: Option<u64>,
    #[serde(default)]
    tokens_out: Option<u64>,
    #[serde(default)]
    model: Option<String>,
}

enum Attempt {
    Candidate {
        answer: String,
        score: f64,
        cost_usd: f64,
        proof_record: Option<String>,
        action_key: Option<String>,
        tokens_in: Option<u64>,
        tokens_out: Option<u64>,
        model: Option<String>,
    },
    Failed {
        status: String,
        reason: String,
        cost_usd: f64,
        tokens_in: Option<u64>,
        tokens_out: Option<u64>,
        model: Option<String>,
    },
}

struct VerifierVerdict {
    accepted: bool,
    detail: String,
    proof_record: Option<String>,
}

struct Accepted {
    answer: String,
    answer_digest: String,
    rung_name: String,
    kind: String,
    role: String,
    model: String,
    score: f64,
}

struct ManagedWorkspace {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl ManagedWorkspace {
    fn new(workspace: &Path) -> Result<Self> {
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

    fn write(&mut self, name: &str, content: &str) -> Result<PathBuf> {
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

    fn remove(&mut self, name: &str) -> Result<()> {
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

fn egress_rank(value: &str) -> Option<u8> {
    match value {
        "none" => Some(0),
        "host" => Some(1),
        "approved" => Some(2),
        _ => None,
    }
}

fn label_ceiling_rank(label: &str) -> u8 {
    match label {
        "public" => 2,
        "local" | "private" => 1,
        "confidential" => 0,
        _ => 0,
    }
}

fn rank_name(rank: u8) -> &'static str {
    match rank {
        0 => "none",
        1 => "host",
        _ => "approved",
    }
}

fn validate_verifier(manifest: &Manifest, spec: &VerifierSpec) -> Result<Verifier> {
    match spec.kind.as_str() {
        "equals" => Ok(Verifier::Equals(spec.expected.clone().ok_or_else(
            || Error::Invalid("equals verifier needs expected".into()),
        )?)),
        "contains" => Ok(Verifier::Contains(spec.needle.clone().ok_or_else(
            || Error::Invalid("contains verifier needs needle".into()),
        )?)),
        "json" => Ok(Verifier::Json(spec.required_keys.clone().ok_or_else(
            || Error::Invalid("json verifier needs requiredKeys".into()),
        )?)),
        "numeric" => {
            let expected = spec.expected.as_deref().ok_or_else(|| {
                Error::Invalid("numeric verifier needs expected as a string".into())
            })?;
            let expected: f64 = expected
                .trim()
                .parse()
                .map_err(|_| Error::Invalid("numeric verifier expected is not a number".into()))?;
            if !expected.is_finite() {
                return Err(Error::Invalid(
                    "numeric verifier expected must be finite".into(),
                ));
            }
            let tolerance = spec.tolerance.unwrap_or(1e-9);
            if !tolerance.is_finite() || tolerance < 0.0 {
                return Err(Error::Invalid(
                    "numeric verifier tolerance must be non-negative".into(),
                ));
            }
            Ok(Verifier::Numeric {
                expected,
                tolerance,
            })
        }
        "action" => {
            let name = spec
                .action
                .clone()
                .filter(|name| !name.trim().is_empty())
                .ok_or_else(|| Error::Invalid("action verifier needs action".into()))?;
            let action = manifest.action_or_err(&name)?;
            let bound = path_matches_patterns(MANAGED_CANDIDATE_PATH, &action.inputs)
                .map_err(|error| Error::Invalid(format!("action verifier inputs: {error}")))?;
            if !bound {
                return Err(Error::Invalid(format!(
                    "action verifier {name} must declare input {MANAGED_CANDIDATE_PATH} so its verdict binds the candidate"
                )));
            }
            Ok(Verifier::Action(name))
        }
        other => Err(Error::Invalid(format!(
            "unknown verifier kind {other:?}; expected equals, contains, json, numeric, or action"
        ))),
    }
}

fn validate_role(role: &str) -> Result<()> {
    if TRACE_ROLES.contains(&role) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "rung role must be one of: {}",
            TRACE_ROLES.join(", ")
        )))
    }
}

fn validate_nonempty(label: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        Err(Error::Invalid(format!("{label} must be non-empty")))
    } else {
        Ok(())
    }
}

fn validate_rung(manifest: &Manifest, raw: &RungSpec) -> Result<RungConfig> {
    let estimated_cost_usd = raw.estimated_cost_usd.unwrap_or(0.0);
    if !estimated_cost_usd.is_finite() || estimated_cost_usd < 0.0 {
        return Err(Error::Invalid(
            "rung estimatedCostUsd must be a non-negative finite number".into(),
        ));
    }
    let min_score = raw
        .min_score
        .unwrap_or(if raw.kind == "retrieve" { 0.5 } else { 0.0 });
    if !min_score.is_finite() || !(0.0..=1.0).contains(&min_score) {
        return Err(Error::Invalid("rung minScore must be within 0..=1".into()));
    }
    match raw.kind.as_str() {
        "action" => {
            let action_name = raw
                .action
                .clone()
                .filter(|action| !action.trim().is_empty())
                .ok_or_else(|| Error::Invalid("action rung needs action".into()))?;
            let action = manifest.action_or_err(&action_name)?;
            let bound = path_matches_patterns(MANAGED_INPUT_PATH, &action.inputs)
                .map_err(|error| Error::Invalid(format!("action rung inputs: {error}")))?;
            if !bound {
                return Err(Error::Invalid(format!(
                    "action rung {action_name} must declare input {MANAGED_INPUT_PATH} so its key binds the solve input"
                )));
            }
            let output_path = match &raw.output_path {
                Some(path) => {
                    validate_relative_path(path).map_err(|error| {
                        Error::Invalid(format!("action rung outputPath: {error}"))
                    })?;
                    if !path_matches_patterns(path, &action.outputs).map_err(|error| {
                        Error::Invalid(format!("action rung outputPath: {error}"))
                    })? {
                        return Err(Error::Invalid(format!(
                            "action rung outputPath {path} is not declared in action {action_name} outputs"
                        )));
                    }
                    Some(path.clone())
                }
                None => None,
            };
            let name = raw.name.clone().unwrap_or_else(|| action_name.clone());
            validate_nonempty("rung name", &name)?;
            let role = raw.role.clone().unwrap_or_else(|| "runtime".into());
            validate_role(&role)?;
            let model = raw
                .model
                .clone()
                .unwrap_or_else(|| format!("action:{action_name}"));
            validate_nonempty("rung model", &model)?;
            Ok(RungConfig {
                kind: RungKind::Action {
                    action: action_name,
                    output_path,
                },
                kind_name: "action".into(),
                name,
                role,
                model,
                required_egress: 0,
                estimated_cost_usd,
                min_score,
            })
        }
        "retrieve" => {
            if let Some(path) = &raw.library_path {
                validate_nonempty("retrieve libraryPath", path)?;
            }
            let name = raw.name.clone().unwrap_or_else(|| "library".into());
            validate_nonempty("rung name", &name)?;
            let role = raw.role.clone().unwrap_or_else(|| "librarian".into());
            validate_role(&role)?;
            let model = raw
                .model
                .clone()
                .unwrap_or_else(|| "library-lexical".into());
            validate_nonempty("rung model", &model)?;
            Ok(RungConfig {
                kind: RungKind::Retrieve {
                    library_path: raw.library_path.clone(),
                    min_score,
                },
                kind_name: "retrieve".into(),
                name,
                role,
                model,
                required_egress: 0,
                estimated_cost_usd,
                min_score,
            })
        }
        "reflex" | "model" | "teacher" => {
            let endpoint = raw
                .endpoint
                .clone()
                .filter(|endpoint| !endpoint.trim().is_empty())
                .ok_or_else(|| Error::Invalid(format!("{} rung needs endpoint", raw.kind)))?;
            if !endpoint.starts_with("http://") {
                return Err(Error::Invalid(format!(
                    "{} rung endpoint must use http:// in this slice: {endpoint}",
                    raw.kind
                )));
            }
            let default_egress = if raw.kind == "teacher" {
                "approved"
            } else {
                "host"
            };
            let egress = raw.egress.clone().unwrap_or_else(|| default_egress.into());
            let required_egress = match egress.as_str() {
                "host" => 1,
                "approved" => 2,
                "none" => {
                    return Err(Error::Invalid(format!(
                        "{} rung needs host or approved egress",
                        raw.kind
                    )))
                }
                other => {
                    return Err(Error::Invalid(format!(
                        "{} rung egress must be host or approved, got {other:?}",
                        raw.kind
                    )))
                }
            };
            if required_egress == 2 && raw.estimated_cost_usd.is_none() {
                return Err(Error::Invalid(format!(
                    "{} rung with approved egress must declare estimatedCostUsd",
                    raw.kind
                )));
            }
            let model = raw
                .model
                .clone()
                .or_else(|| raw.name.clone())
                .unwrap_or_else(|| raw.kind.clone());
            validate_nonempty("rung model", &model)?;
            let name = raw.name.clone().unwrap_or_else(|| model.clone());
            validate_nonempty("rung name", &name)?;
            let role = raw.role.clone().unwrap_or_else(|| {
                match raw.kind.as_str() {
                    "reflex" => "scout",
                    "model" => "conductor",
                    _ => "teacher",
                }
                .into()
            });
            validate_role(&role)?;
            Ok(RungConfig {
                kind: RungKind::Http {
                    kind: raw.kind.clone(),
                    endpoint,
                    model: model.clone(),
                },
                kind_name: raw.kind.clone(),
                name,
                role,
                model,
                required_egress,
                estimated_cost_usd,
                min_score,
            })
        }
        other => Err(Error::Invalid(format!(
            "unknown rung kind {other:?}; expected action, retrieve, reflex, model, or teacher"
        ))),
    }
}

fn validate_request(workbench: &Workbench, request: &SolveRequest) -> Result<ValidatedSolve> {
    validate_nonempty("solve task", &request.task)?;
    if !request.budget.max_usd.is_finite() || request.budget.max_usd < 0.0 {
        return Err(Error::Invalid(
            "solve budget.maxUsd must be a non-negative finite number".into(),
        ));
    }
    if request.budget.max_latency_ms == Some(0) {
        return Err(Error::Invalid(
            "solve budget.maxLatencyMs must be positive".into(),
        ));
    }
    if !PRIVACY_LABELS.contains(&request.privacy.label.as_str()) {
        return Err(Error::Invalid(format!(
            "privacy label must be one of: {}",
            PRIVACY_LABELS.join(", ")
        )));
    }
    let requested_rank = egress_rank(&request.privacy.egress).ok_or_else(|| {
        Error::Invalid(format!(
            "privacy egress must be one of: {}",
            PRIVACY_EGRESS.join(", ")
        ))
    })?;
    let effective_rank = requested_rank.min(label_ceiling_rank(&request.privacy.label));
    let privacy = SolvePrivacy {
        label: request.privacy.label.clone(),
        egress: rank_name(effective_rank).into(),
    };
    let verifier = validate_verifier(workbench.manifest(), &request.verifier)?;
    let verifier_label = verifier.label();
    let verifier_value = serde_json::to_value(&request.verifier)?;
    let verifier_digest = format!(
        "sha256:{}",
        sha256_hex(canonical_json(&verifier_value)?.as_bytes())
    );
    if request.rungs.is_empty() {
        return Err(Error::Invalid("solve requires at least one rung".into()));
    }
    let mut rungs = Vec::with_capacity(request.rungs.len());
    for raw in &request.rungs {
        rungs.push(validate_rung(workbench.manifest(), raw)?);
    }
    let mut library_digests = Vec::new();
    for (index, raw) in request.rungs.iter().enumerate() {
        if raw.kind == "retrieve" {
            library_digests.push(json!({
                "index": index,
                "digest": library_digest(workbench, raw.library_path.as_deref())?,
            }));
        }
    }
    let pipeline_value = json!({
        "manifest": workbench.manifest().digest,
        "task": request.task,
        "verifier": verifier_value,
        "rungs": serde_json::to_value(&request.rungs)?,
        "libraries": library_digests,
    });
    let pipeline_digest = format!(
        "sha256:{}",
        sha256_hex(canonical_json(&pipeline_value)?.as_bytes())
    );
    let input_digest = format!("sha256:{}", sha256_hex(request.input.as_bytes()));

    let mut patterns = BTreeSet::new();
    let mut needs_managed_input = false;
    for rung in &rungs {
        if let RungKind::Action { action, .. } = &rung.kind {
            needs_managed_input = true;
            patterns.extend(workbench.manifest().action_or_err(action)?.inputs.clone());
        }
    }
    if let Verifier::Action(action) = &verifier {
        needs_managed_input = true;
        patterns.extend(workbench.manifest().action_or_err(action)?.inputs.clone());
    }
    let tree = if patterns.is_empty() {
        tree_digest(&[])?
    } else {
        let patterns: Vec<String> = patterns.into_iter().collect();
        let mut entries = tree_entries(workbench.workspace(), &patterns)?;
        entries.retain(|entry| {
            entry.path != MANAGED_INPUT_PATH && entry.path != MANAGED_CANDIDATE_PATH
        });
        tree_digest(&entries)?
    };
    let cache_value = json!({
        "task": request.task,
        "inputDigest": input_digest,
        "tree": tree,
        "verifierDigest": verifier_digest,
        "pipelineDigest": pipeline_digest,
        "privacy": privacy,
    });
    let cache_key = format!(
        "sha256:{}",
        sha256_hex(canonical_json(&cache_value)?.as_bytes())
    );

    Ok(ValidatedSolve {
        verifier,
        verifier_digest,
        verifier_label,
        rungs,
        privacy,
        effective_egress_rank: effective_rank,
        input_digest,
        tree_digest: tree,
        pipeline_digest,
        cache_key,
        needs_managed_input,
    })
}

fn tokenize(text: &str) -> BTreeSet<String> {
    text.split(|ch: char| !ch.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn resolve_library_path(workbench: &Workbench, library_path: Option<&str>) -> PathBuf {
    match library_path {
        Some(raw) => {
            let path = Path::new(raw);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                workbench.workspace().join(path)
            }
        }
        None => workbench.state_dir().join("loom").join("library.jsonl"),
    }
}

fn library_digest(workbench: &Workbench, library_path: Option<&str>) -> Result<String> {
    let path = resolve_library_path(workbench, library_path);
    match fs::read(&path) {
        Ok(bytes) => Ok(format!("sha256:{}", sha256_hex(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok("missing".into()),
        Err(error) => Err(Error::Invalid(format!(
            "cannot read library {}: {error}",
            path.display()
        ))),
    }
}

fn retrieve(
    workbench: &Workbench,
    library_path: Option<&str>,
    task: &str,
    input: &str,
    min_score: f64,
) -> std::result::Result<Option<(String, f64)>, String> {
    let path = resolve_library_path(workbench, library_path);
    if !path.exists() {
        if library_path.is_some() {
            return Err(format!("library {} does not exist", path.display()));
        }
        return Ok(None);
    }
    let text = fs::read_to_string(&path)
        .map_err(|error| format!("cannot read library {}: {error}", path.display()))?;
    let query = tokenize(input);
    let mut best: Option<(String, f64)> = None;
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: LibraryEntry = serde_json::from_str(line)
            .map_err(|error| format!("library line {} is invalid: {error}", index + 1))?;
        if entry.task != task || entry.answer.trim().is_empty() {
            continue;
        }
        let candidate = tokenize(&entry.text);
        let union: BTreeSet<&String> = query.union(&candidate).collect();
        if union.is_empty() {
            continue;
        }
        let intersection = query.intersection(&candidate).count();
        let score = intersection as f64 / union.len() as f64;
        if score + 1e-12 < min_score {
            continue;
        }
        if best
            .as_ref()
            .map(|(_, current)| score > *current)
            .unwrap_or(true)
        {
            best = Some((entry.answer, score));
        }
    }
    Ok(best)
}

fn read_workspace_text(workspace: &Path, relative: &str) -> std::result::Result<String, String> {
    let root = fs::canonicalize(workspace)
        .map_err(|error| format!("cannot resolve workspace: {error}"))?;
    let mut current = root.clone();
    for component in Path::new(relative).components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!("refusing to read through symlink {relative}"));
            }
            Ok(_) => {}
            Err(error) => return Err(format!("cannot read {relative}: {error}")),
        }
    }
    let canonical = fs::canonicalize(&current)
        .map_err(|error| format!("cannot resolve {relative}: {error}"))?;
    if !canonical.starts_with(&root) {
        return Err(format!("{relative} escapes workspace"));
    }
    let bytes = fs::read(&canonical)
        .map_err(|error| format!("cannot read outputPath {relative}: {error}"))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("outputPath {relative} is not valid UTF-8"))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}

fn action_answer(
    workbench: &Workbench,
    output_path: Option<&str>,
    summary: &crate::workbench::RunSummary,
) -> std::result::Result<String, String> {
    if let Some(relative) = output_path {
        return read_workspace_text(workbench.workspace(), relative);
    }
    let output = summary
        .output
        .as_deref()
        .ok_or_else(|| "action produced no result bundle".to_string())?;
    let hash = strip_sha256_prefix(output);
    let bytes = workbench
        .kernel()
        .cas()
        .get(hash)
        .map_err(|error| format!("cannot read action result bundle: {error}"))?;
    let bundle: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("action result bundle is invalid JSON: {error}"))?;
    let stdout = bundle
        .get("stdout")
        .and_then(Value::as_str)
        .ok_or_else(|| "action result bundle has no stdout hash".to_string())?;
    let stdout = workbench
        .kernel()
        .cas()
        .get(strip_sha256_prefix(stdout))
        .map_err(|error| format!("cannot read action stdout: {error}"))?;
    let text =
        String::from_utf8(stdout).map_err(|_| "action stdout is not valid UTF-8".to_string())?;
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}

struct HttpEndpoint {
    authority: String,
    host_port: String,
    path: String,
}

fn parse_endpoint(endpoint: &str) -> Result<HttpEndpoint> {
    let rest = endpoint.strip_prefix("http://").ok_or_else(|| {
        Error::Adapter(format!(
            "only http:// endpoints are supported in this slice: {endpoint}"
        ))
    })?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::Adapter(format!(
            "invalid endpoint authority in {endpoint}"
        )));
    }
    let host_port = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok(HttpEndpoint {
        authority: authority.to_string(),
        host_port,
        path,
    })
}

fn http_post_json(
    endpoint: &str,
    body: &Value,
    timeout: Duration,
    require_loopback: bool,
) -> Result<Value> {
    let endpoint = parse_endpoint(endpoint)?;
    let address = endpoint
        .host_port
        .to_socket_addrs()
        .map_err(|error| Error::Adapter(format!("cannot resolve {}: {error}", endpoint.host_port)))?
        .next()
        .ok_or_else(|| Error::Adapter(format!("no address for {}", endpoint.host_port)))?;
    if require_loopback && !address.ip().is_loopback() {
        return Err(Error::Adapter(format!(
            "host egress requires a loopback endpoint, got {} ({})",
            endpoint.host_port, address
        )));
    }
    let timeout = timeout.max(Duration::from_millis(1));
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|error| {
        Error::Adapter(format!("cannot connect to {}: {error}", endpoint.host_port))
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| Error::Adapter(format!("cannot set read timeout: {error}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| Error::Adapter(format!("cannot set write timeout: {error}")))?;
    let body_bytes = serde_json::to_vec(body)?;
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        endpoint.authority,
        body_bytes.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|error| Error::Adapter(format!("cannot write request: {error}")))?;
    stream
        .write_all(&body_bytes)
        .map_err(|error| Error::Adapter(format!("cannot write body: {error}")))?;
    stream
        .flush()
        .map_err(|error| Error::Adapter(format!("cannot flush request: {error}")))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| Error::Adapter(format!("cannot read response: {error}")))?;
    let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Err(Error::Adapter(
            "adapter response has no HTTP header terminator".into(),
        ));
    };
    let head = String::from_utf8_lossy(&response[..header_end]);
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| Error::Adapter(format!("invalid HTTP status line: {status_line:?}")))?;
    let body = &response[header_end + 4..];
    if !(200..300).contains(&status) {
        let preview: String = String::from_utf8_lossy(body).chars().take(200).collect();
        return Err(Error::Adapter(format!(
            "adapter returned HTTP {status}: {preview}"
        )));
    }
    serde_json::from_slice(body)
        .map_err(|error| Error::Adapter(format!("adapter returned invalid JSON: {error}")))
}

fn remaining_timeout(started: &Instant, max_latency_ms: Option<u64>) -> Duration {
    match max_latency_ms {
        None => Duration::from_secs(10),
        Some(max) => {
            let elapsed = started.elapsed().as_millis() as u64;
            Duration::from_millis(max.saturating_sub(elapsed).max(1))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn invoke_http(
    cfg: &RungConfig,
    kind: &str,
    endpoint: &str,
    model: &str,
    request: &SolveRequest,
    privacy: &SolvePrivacy,
    remaining_budget: f64,
    timeout: Duration,
    model_calls: &mut u32,
) -> Attempt {
    let body = json!({
        "task": request.task,
        "input": request.input,
        "kind": kind,
        "role": cfg.role,
        "model": model,
        "privacy": { "label": privacy.label, "egress": privacy.egress },
        "budgetRemainingUsd": remaining_budget.max(0.0),
    });
    let response = match http_post_json(endpoint, &body, timeout, cfg.required_egress == 1) {
        Ok(response) => response,
        Err(error) => {
            return Attempt::Failed {
                status: "failed".into(),
                reason: format!("adapter error: {error}"),
                cost_usd: 0.0,
                tokens_in: None,
                tokens_out: None,
                model: None,
            }
        }
    };
    *model_calls += 1;
    let parsed: InferResponse = match serde_json::from_value(response) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Attempt::Failed {
                status: "failed".into(),
                reason: format!("adapter response is invalid: {error}"),
                cost_usd: 0.0,
                tokens_in: None,
                tokens_out: None,
                model: None,
            }
        }
    };
    let cost = parsed.cost_usd.unwrap_or(0.0);
    if !cost.is_finite() || cost < 0.0 {
        return Attempt::Failed {
            status: "failed".into(),
            reason: "adapter returned an invalid costUsd".into(),
            cost_usd: 0.0,
            tokens_in: parsed.tokens_in,
            tokens_out: parsed.tokens_out,
            model: parsed.model,
        };
    }
    if parsed.abstain.unwrap_or(false) {
        return Attempt::Failed {
            status: "abstained".into(),
            reason: "adapter abstained".into(),
            cost_usd: cost,
            tokens_in: parsed.tokens_in,
            tokens_out: parsed.tokens_out,
            model: parsed.model,
        };
    }
    let Some(answer) = parsed.answer.filter(|answer| !answer.is_empty()) else {
        return Attempt::Failed {
            status: "failed".into(),
            reason: "adapter returned an empty answer".into(),
            cost_usd: cost,
            tokens_in: parsed.tokens_in,
            tokens_out: parsed.tokens_out,
            model: parsed.model,
        };
    };
    let score = parsed.score.unwrap_or(1.0);
    if !score.is_finite() || !(0.0..=1.0).contains(&score) {
        return Attempt::Failed {
            status: "failed".into(),
            reason: "adapter returned an invalid score".into(),
            cost_usd: cost,
            tokens_in: parsed.tokens_in,
            tokens_out: parsed.tokens_out,
            model: parsed.model,
        };
    }
    Attempt::Candidate {
        answer,
        score,
        cost_usd: cost,
        proof_record: None,
        action_key: None,
        tokens_in: parsed.tokens_in,
        tokens_out: parsed.tokens_out,
        model: parsed.model,
    }
}

fn verify_candidate(
    workbench: &mut Workbench,
    verifier: &Verifier,
    answer: &str,
    managed: &mut ManagedWorkspace,
    grant: bool,
) -> Result<VerifierVerdict> {
    if let Verifier::Action(action) = verifier {
        managed.write("candidate.txt", answer)?;
        let summary = workbench.run_action(
            action,
            RunOptions {
                sandbox: SandboxMode::Auto,
                timeout_ms: None,
                cache: false,
                grant,
                job_id: None,
                limits: ResourceLimits::default(),
            },
        )?;
        let proof_record = summary.proof.as_ref().map(|proof| proof.record.clone());
        if summary.ok {
            return Ok(VerifierVerdict {
                accepted: true,
                detail: format!("verifier action {action} passed"),
                proof_record,
            });
        }
        let reason = summary
            .error
            .clone()
            .unwrap_or_else(|| format!("exit {}", summary.exit_code.unwrap_or(1)));
        return Ok(VerifierVerdict {
            accepted: false,
            detail: format!("verifier action {action} failed: {reason}"),
            proof_record,
        });
    }
    let (accepted, detail) = match verifier {
        Verifier::Equals(expected) => {
            if answer == expected {
                (true, "answer equals expected".to_string())
            } else {
                (false, "answer does not equal expected".to_string())
            }
        }
        Verifier::Contains(needle) => {
            if answer.contains(needle) {
                (true, "answer contains needle".to_string())
            } else {
                (false, "answer does not contain needle".to_string())
            }
        }
        Verifier::Json(required_keys) => match serde_json::from_str::<Value>(answer) {
            Ok(Value::Object(map)) => {
                let missing: Vec<&str> = required_keys
                    .iter()
                    .map(String::as_str)
                    .filter(|key| !map.contains_key(*key))
                    .collect();
                if missing.is_empty() {
                    (true, "answer is valid JSON with required keys".to_string())
                } else {
                    (
                        false,
                        format!("answer JSON is missing keys: {}", missing.join(", ")),
                    )
                }
            }
            Ok(_) => (false, "answer is not a JSON object".to_string()),
            Err(error) => (false, format!("answer is not valid JSON: {error}")),
        },
        Verifier::Numeric {
            expected,
            tolerance,
        } => match answer.trim().parse::<f64>() {
            Ok(value) if value.is_finite() && (value - expected).abs() <= *tolerance => {
                (true, "answer is within numeric tolerance".to_string())
            }
            Ok(value) if value.is_finite() => (
                false,
                format!("answer {value} is outside tolerance for {expected}"),
            ),
            _ => (false, "answer is not a finite number".to_string()),
        },
        Verifier::Action(_) => unreachable!("action verifier handled above"),
    };
    Ok(VerifierVerdict {
        accepted,
        detail,
        proof_record: None,
    })
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct SolveIndexEntry {
    cache_key: String,
    record: String,
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted_rung: Option<String>,
    recorded_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct TraceIndexEntry {
    id: String,
    record: String,
    digest: String,
    task: String,
    accepted: bool,
    cost_usd: f64,
    role: String,
    model: String,
    source: String,
    at: String,
    proof_record: String,
}

fn solve_index_path(state_dir: &Path) -> PathBuf {
    state_dir.join("loom").join("solves.jsonl")
}

fn trace_index_path(state_dir: &Path) -> PathBuf {
    state_dir.join("loom").join("traces.jsonl")
}

fn append_json_line<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&line)?;
    file.sync_data()?;
    Ok(())
}

fn load_entries<T: for<'de> Deserialize<'de>>(path: &Path, label: &str) -> Result<Vec<T>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)?;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry = serde_json::from_str(line).map_err(|error| {
            Error::Proof(format!("invalid {label} line {}: {error}", index + 1))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

pub fn verify_solve_proof(kernel: &Kernel, record: &str) -> Result<VerifiedSolveProof> {
    let hash = strip_sha256_prefix(record.trim());
    let bytes = kernel.cas().get(hash).map_err(|error| {
        Error::Proof(format!("cannot read solve proof record {record}: {error}"))
    })?;
    if sha256_hex(&bytes) != hash {
        return Err(Error::Proof(format!(
            "solve proof record {record} bytes do not match their name"
        )));
    }
    let envelope: Value = serde_json::from_slice(&bytes)?;
    let verified = verify_manifest(&envelope, None)
        .map_err(|error| Error::Proof(format!("solve proof signature failed: {error}")))?;
    let body_value = envelope
        .get("body")
        .cloned()
        .ok_or_else(|| Error::Proof("solve proof envelope has no body".into()))?;
    let body: SolveProofBody = serde_json::from_value(body_value)?;
    if body.format != SOLVE_PROOF_FORMAT {
        return Err(Error::Proof(format!(
            "unsupported solve proof format {}",
            body.format
        )));
    }
    if body.ok && body.answer_digest.is_none() {
        return Err(Error::Proof(
            "accepted solve proof has no answerDigest".into(),
        ));
    }
    Ok(VerifiedSolveProof {
        body,
        record: format!("sha256:{hash}"),
        key_id: verified.key_id,
        digest: verified.digest,
    })
}

fn lookup_cache(
    workbench: &Workbench,
    cache_key: &str,
) -> Result<Option<(String, VerifiedSolveProof, String)>> {
    let entries: Vec<SolveIndexEntry> =
        load_entries(&solve_index_path(workbench.state_dir()), "solve index")?;
    for entry in entries.into_iter().rev() {
        if !entry.ok || entry.cache_key != cache_key {
            continue;
        }
        let Ok(verified) = verify_solve_proof(workbench.kernel(), &entry.record) else {
            continue;
        };
        if verified.key_id != workbench.kernel().identity_info().key_id {
            continue;
        }
        if !verified.body.ok || verified.body.cache_key != cache_key {
            continue;
        }
        let Some(answer_digest) = verified.body.answer_digest.clone() else {
            continue;
        };
        let hash = strip_sha256_prefix(&answer_digest);
        let Ok(bytes) = workbench.kernel().cas().get(hash) else {
            continue;
        };
        if format!("sha256:{}", sha256_hex(&bytes)) != answer_digest {
            continue;
        }
        let Ok(answer) = String::from_utf8(bytes) else {
            continue;
        };
        return Ok(Some((answer, verified, answer_digest)));
    }
    Ok(None)
}

fn round_signed_number(raw: f64) -> f64 {
    if !raw.is_finite() {
        return raw;
    }
    let rounded = (raw * 1_000_000.0).round() / 1_000_000.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

fn normalize_signed_numbers(value: &mut Value) {
    match value {
        Value::Number(number) => {
            if number.is_f64() {
                if let Some(raw) = number.as_f64() {
                    if raw.is_finite() {
                        if let Some(canonical) =
                            serde_json::Number::from_f64(round_signed_number(raw))
                        {
                            *number = canonical;
                        }
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                normalize_signed_numbers(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                normalize_signed_numbers(item);
            }
        }
        _ => {}
    }
}

fn publish_solve_proof(
    workbench: &Workbench,
    body: &SolveProofBody,
) -> Result<(ProofSummary, String)> {
    let mut body_value = serde_json::to_value(body)?;
    normalize_signed_numbers(&mut body_value);
    let envelope = sign_manifest(&body_value, workbench.kernel().identity())?;
    let bytes = serde_json::to_vec(&envelope)?;
    let hash = workbench.kernel().cas().put(&bytes)?;
    let record = format!("sha256:{hash}");
    let digest = envelope
        .get("digest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let key_id = workbench.kernel().identity_info().key_id;
    append_json_line(
        &solve_index_path(workbench.state_dir()),
        &SolveIndexEntry {
            cache_key: body.cache_key.clone(),
            record: record.clone(),
            ok: body.ok,
            accepted_rung: body.accepted_rung.clone(),
            recorded_at_ms: body.recorded_at_ms,
        },
    )?;
    Ok((
        ProofSummary {
            record: record.clone(),
            key_id,
            digest,
        },
        record,
    ))
}

pub fn verify_trace_document(document: &Value) -> Result<TraceVerification> {
    if document.get("keel").and_then(Value::as_str) != Some(TRACE_FORMAT) {
        return Err(Error::Proof(format!(
            "unsupported trace format; expected keel {TRACE_FORMAT}"
        )));
    }
    let provenance = document
        .get("provenance")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::Proof("trace has no provenance".into()))?;
    let digest = provenance
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Proof("trace provenance has no digest".into()))?;
    let signatures = provenance
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Proof("trace provenance has no signatures".into()))?;
    if signatures.is_empty() {
        return Err(Error::Proof("trace provenance has no signatures".into()));
    }
    let mut body = document
        .as_object()
        .cloned()
        .ok_or_else(|| Error::Proof("trace must be a JSON object".into()))?;
    body.remove("provenance");
    let recomputed = format!(
        "sha256:{}",
        sha256_hex(canonical_json(&Value::Object(body))?.as_bytes())
    );
    if recomputed != digest {
        return Err(Error::Proof(format!(
            "trace digest {digest} does not match body digest {recomputed}"
        )));
    }
    let message = format!("keel/v1/trace\n{}", strip_sha256_prefix(digest));
    for (index, signature) in signatures.iter().enumerate() {
        let object = signature
            .as_object()
            .ok_or_else(|| Error::Proof(format!("trace signature {index} is not an object")))?;
        if object.get("alg").and_then(Value::as_str) != Some("ed25519") {
            return Err(Error::Proof(format!(
                "trace signature {index} is not ed25519"
            )));
        }
        let key = object
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Proof(format!("trace signature {index} has no key")))?;
        let sig = object
            .get("sig")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Proof(format!("trace signature {index} has no sig")))?;
        let public = weft::codec::b64url_decode(key)
            .ok_or_else(|| Error::Proof(format!("trace signature {index} key is invalid")))?;
        let signature = weft::codec::b64url_decode(sig)
            .ok_or_else(|| Error::Proof(format!("trace signature {index} sig is invalid")))?;
        if !verify_signature(&public, message.as_bytes(), &signature) {
            return Err(Error::Proof(format!(
                "trace signature {index} does not verify"
            )));
        }
    }
    Ok(TraceVerification {
        digest: digest.to_string(),
        signatures: signatures.len(),
    })
}

fn sign_trace(kernel: &Kernel, mut body: Value, at: &str) -> Result<(Value, String)> {
    normalize_signed_numbers(&mut body);
    let digest = format!("sha256:{}", sha256_hex(canonical_json(&body)?.as_bytes()));
    let message = format!("keel/v1/trace\n{}", strip_sha256_prefix(&digest));
    let signature = kernel.identity().sign(message.as_bytes());
    let provenance = json!({
        "digest": digest,
        "signatures": [{
            "alg": "ed25519",
            "key": kernel.identity().public_key_b64url(),
            "sig": b64url_encode(&signature),
            "publisher": "loom",
            "signedAt": at,
        }],
    });
    let mut signed = body;
    signed["provenance"] = provenance;
    Ok((signed, digest))
}

fn rfc3339_now() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = duration.as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    // derive: ISO-8601 timestamp fields are zero-padded widths, not tuning values
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[allow(clippy::too_many_arguments)]
fn build_trace_body(
    solve_id: &str,
    at: &str,
    task: &str,
    input_digest: &str,
    token_count: u64,
    accepted: bool,
    actor_role: &str,
    actor_model: &str,
    source: &str,
    score: f64,
    latency_ms: f64,
    verifier_label: &str,
    proof_record: &str,
    cost_usd: f64,
    privacy: &SolvePrivacy,
    reason: &str,
    error: Option<&str>,
) -> Value {
    let mut outcome = json!({
        "verified": accepted,
        "verifier": verifier_label,
        "proofDigest": proof_record,
        "accepted": accepted,
        "costUsd": cost_usd,
        "latencyMs": latency_ms,
    });
    if let Some(error) = error {
        outcome["error"] = json!(error);
    }
    json!({
        "keel": TRACE_FORMAT,
        "id": solve_id,
        "at": at,
        "actor": {
            "role": actor_role,
            "model": actor_model,
            "runtime": "loom",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "task": {
            "id": solve_id,
            "promptDigest": input_digest,
            "tokenCount": token_count,
            "kind": task,
        },
        "decision": {
            "action": "solve",
            "label": task,
            "score": score,
            "abstained": !accepted,
            "source": source,
            "latencyMs": latency_ms,
            "reason": reason,
            "model": actor_model,
        },
        "outcome": outcome,
        "privacy": {
            "label": privacy.label,
            "egress": privacy.egress,
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn publish_trace(workbench: &Workbench, body: Value, at: &str) -> Result<TraceSummary> {
    let (signed, digest) = sign_trace(workbench.kernel(), body, at)?;
    let bytes = serde_json::to_vec(&signed)?;
    let hash = workbench.kernel().cas().put(&bytes)?;
    let record = format!("sha256:{hash}");
    let id = signed
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(TraceSummary { id, record, digest })
}

fn source_for_kind(kind: &str) -> &'static str {
    match kind {
        "cache" => "cache",
        "retrieve" => "retrieval",
        "action" => "compiled",
        "reflex" => "reflex",
        "model" => "model",
        "teacher" => "teacher",
        _ => "compiled",
    }
}

fn next_solve_id(workbench: &Workbench) -> Result<String> {
    let traces: Vec<TraceIndexEntry> =
        load_entries(&trace_index_path(workbench.state_dir()), "trace index")?;
    Ok(format!("trace-{}-{}", now_ms(), traces.len() + 1))
}

struct SolveMeta {
    solve_id: String,
    at: String,
    token_count: u64,
}

#[allow(clippy::too_many_arguments)]
fn publish_solve_trace(
    workbench: &mut Workbench,
    meta: &SolveMeta,
    request: &SolveRequest,
    validated: &ValidatedSolve,
    accepted: bool,
    actor_role: &str,
    actor_model: &str,
    source: &str,
    score: f64,
    latency_ms: f64,
    proof_record: &str,
    cost_usd: f64,
    reason: &str,
    error: Option<&str>,
) -> Result<TraceSummary> {
    let body = build_trace_body(
        &meta.solve_id,
        &meta.at,
        &request.task,
        &validated.input_digest,
        meta.token_count,
        accepted,
        actor_role,
        actor_model,
        source,
        score,
        latency_ms,
        &validated.verifier_label,
        proof_record,
        cost_usd,
        &validated.privacy,
        reason,
        error,
    );
    let summary = publish_trace(workbench, body, &meta.at)?;
    let trace = TraceRecord {
        id: summary.id.clone(),
        at: meta.at.clone(),
        role: actor_role.to_string(),
        model: actor_model.to_string(),
        action: "solve".into(),
        label: request.task.clone(),
        score: round_signed_number(score),
        abstained: !accepted,
        source: source.to_string(),
        latency_ms: round_signed_number(latency_ms),
        verified: accepted,
        accepted: Some(accepted),
        cost_usd: round_signed_number(cost_usd),
        prompt_digest: validated.input_digest.clone(),
        proof_digest: if proof_record.is_empty() {
            None
        } else {
            Some(proof_record.to_string())
        },
        digest: Some(summary.digest.clone()),
        privacy: TracePrivacy {
            label: validated.privacy.label.clone(),
            egress: validated.privacy.egress.clone(),
        },
    };
    workbench.kernel_mut().record_trace(trace)?;
    append_json_line(
        &trace_index_path(workbench.state_dir()),
        &TraceIndexEntry {
            id: summary.id.clone(),
            record: summary.record.clone(),
            digest: summary.digest.clone(),
            task: request.task.clone(),
            accepted,
            cost_usd,
            role: actor_role.to_string(),
            model: actor_model.to_string(),
            source: source.to_string(),
            at: meta.at.clone(),
            proof_record: proof_record.to_string(),
        },
    )?;
    Ok(summary)
}

pub fn execute(workbench: &mut Workbench, request: SolveRequest) -> Result<SolveSummary> {
    let validated = validate_request(workbench, &request)?;
    let started = Instant::now();
    let solve_id = next_solve_id(workbench)?;
    let at = rfc3339_now();
    let token_count = request.input.split_whitespace().count() as u64;
    let meta = SolveMeta {
        solve_id: solve_id.clone(),
        at: at.clone(),
        token_count,
    };

    if request.cache {
        if let Some((answer, verified, answer_digest)) =
            lookup_cache(workbench, &validated.cache_key)?
        {
            let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
            let proof_summary = ProofSummary {
                record: verified.record.clone(),
                key_id: verified.key_id.clone(),
                digest: verified.digest.clone(),
            };
            let rung = RungRecord {
                kind: "cache".into(),
                name: "cache".into(),
                role: "runtime".into(),
                model: "loom-cache".into(),
                status: "accepted".into(),
                score: 1.0,
                latency_ms,
                cost_usd: 0.0,
                reason: Some("accepted cache entry".into()),
                answer_digest: Some(answer_digest.clone()),
                proof_record: Some(verified.record.clone()),
                verifier_proof: None,
                action_key: None,
                tokens_in: None,
                tokens_out: None,
            };
            let trace = publish_solve_trace(
                workbench,
                &meta,
                &request,
                &validated,
                true,
                "runtime",
                "loom-cache",
                "cache",
                1.0,
                latency_ms,
                &verified.record,
                0.0,
                "accepted cache entry",
                None,
            )?;
            return Ok(SolveSummary {
                solve_id,
                task: request.task.clone(),
                accepted: true,
                answer_digest: Some(answer_digest),
                answer: Some(answer),
                accepted_rung: Some("cache:cache".into()),
                accepted_kind: Some("cache".into()),
                cache_state: CacheState::Hit,
                cost_usd: 0.0,
                model_calls: 0,
                latency_ms,
                budget: request.budget.clone(),
                privacy: validated.privacy.clone(),
                verifier: validated.verifier_label.clone(),
                rungs: vec![rung],
                proof: proof_summary,
                trace,
                error: None,
            });
        }
    }

    let mut managed = ManagedWorkspace::new(workbench.workspace())?;
    if validated.needs_managed_input {
        managed.write("input.txt", &request.input)?;
    }

    let mut records: Vec<RungRecord> = Vec::new();
    let mut total_cost = 0.0f64;
    let mut model_calls = 0u32;
    let mut stop_reason: Option<String> = None;
    let mut accepted: Option<Accepted> = None;

    for cfg in &validated.rungs {
        let rung_started = Instant::now();
        let mut record = RungRecord {
            kind: cfg.kind_name.clone(),
            name: cfg.name.clone(),
            role: cfg.role.clone(),
            model: cfg.model.clone(),
            status: "skipped".into(),
            score: 0.0,
            latency_ms: 0.0,
            cost_usd: 0.0,
            reason: None,
            answer_digest: None,
            proof_record: None,
            verifier_proof: None,
            action_key: None,
            tokens_in: None,
            tokens_out: None,
        };

        if validated.effective_egress_rank < cfg.required_egress {
            record.reason = Some(format!(
                "privacy: rung requires {} egress; effective allowance is {}",
                rank_name(cfg.required_egress),
                rank_name(validated.effective_egress_rank)
            ));
            records.push(record);
            continue;
        }
        if cfg.is_http() {
            if let Some(max_calls) = request.budget.max_model_calls {
                if model_calls >= max_calls {
                    record.reason = Some("budget: max model calls reached".into());
                    records.push(record);
                    continue;
                }
            }
        }
        if total_cost + cfg.estimated_cost_usd > request.budget.max_usd + 1e-12 {
            record.reason = Some(format!(
                "budget: estimated cost {:.6} exceeds remaining {:.6}",
                cfg.estimated_cost_usd,
                (request.budget.max_usd - total_cost).max(0.0)
            ));
            records.push(record);
            continue;
        }
        if let Some(max_latency) = request.budget.max_latency_ms {
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            if elapsed > max_latency as f64 {
                stop_reason = Some("latency budget exceeded".into());
                record.reason = Some("latency budget exceeded before rung".into());
                records.push(record);
                break;
            }
        }

        let attempt = match &cfg.kind {
            RungKind::Action {
                action,
                output_path,
            } => {
                managed.remove("candidate.txt")?;
                let summary = workbench.run_action(
                    action,
                    RunOptions {
                        sandbox: SandboxMode::Auto,
                        timeout_ms: None,
                        cache: true,
                        grant: request.grant,
                        job_id: None,
                        limits: ResourceLimits::default(),
                    },
                )?;
                let proof_record = summary.proof.as_ref().map(|proof| proof.record.clone());
                let action_key = Some(summary.action_key.clone());
                if !summary.ok {
                    let reason = summary.error.clone().unwrap_or_else(|| {
                        format!("action exited {}", summary.exit_code.unwrap_or(1))
                    });
                    record.proof_record = proof_record.clone();
                    record.action_key = action_key.clone();
                    Attempt::Failed {
                        status: "failed".into(),
                        reason,
                        cost_usd: 0.0,
                        tokens_in: None,
                        tokens_out: None,
                        model: None,
                    }
                } else {
                    match action_answer(workbench, output_path.as_deref(), &summary) {
                        Ok(answer) if !answer.is_empty() => Attempt::Candidate {
                            answer,
                            score: 1.0,
                            cost_usd: 0.0,
                            proof_record,
                            action_key,
                            tokens_in: None,
                            tokens_out: None,
                            model: None,
                        },
                        Ok(_) => {
                            record.proof_record = proof_record;
                            record.action_key = action_key;
                            Attempt::Failed {
                                status: "failed".into(),
                                reason: "action produced an empty answer".into(),
                                cost_usd: 0.0,
                                tokens_in: None,
                                tokens_out: None,
                                model: None,
                            }
                        }
                        Err(reason) => {
                            record.proof_record = proof_record;
                            record.action_key = action_key;
                            Attempt::Failed {
                                status: "failed".into(),
                                reason,
                                cost_usd: 0.0,
                                tokens_in: None,
                                tokens_out: None,
                                model: None,
                            }
                        }
                    }
                }
            }
            RungKind::Retrieve {
                library_path,
                min_score,
            } => match retrieve(
                workbench,
                library_path.as_deref(),
                &request.task,
                &request.input,
                *min_score,
            ) {
                Ok(Some((answer, score))) => Attempt::Candidate {
                    answer,
                    score,
                    cost_usd: 0.0,
                    proof_record: None,
                    action_key: None,
                    tokens_in: None,
                    tokens_out: None,
                    model: None,
                },
                Ok(None) => Attempt::Failed {
                    status: "failed".into(),
                    reason: "no retrieval match above threshold".into(),
                    cost_usd: 0.0,
                    tokens_in: None,
                    tokens_out: None,
                    model: None,
                },
                Err(reason) => Attempt::Failed {
                    status: "failed".into(),
                    reason,
                    cost_usd: 0.0,
                    tokens_in: None,
                    tokens_out: None,
                    model: None,
                },
            },
            RungKind::Http {
                kind,
                endpoint,
                model,
            } => invoke_http(
                cfg,
                kind,
                endpoint,
                model,
                &request,
                &validated.privacy,
                request.budget.max_usd - total_cost,
                remaining_timeout(&started, request.budget.max_latency_ms),
                &mut model_calls,
            ),
        };

        record.latency_ms = rung_started.elapsed().as_secs_f64() * 1000.0;
        match attempt {
            Attempt::Failed {
                status,
                reason,
                cost_usd,
                tokens_in,
                tokens_out,
                model,
            } => {
                total_cost += cost_usd;
                record.status = status;
                record.reason = Some(reason);
                record.cost_usd = cost_usd;
                record.tokens_in = tokens_in;
                record.tokens_out = tokens_out;
                if let Some(model) = model {
                    record.model = model;
                }
                if total_cost > request.budget.max_usd + 1e-12 {
                    stop_reason = Some(format!(
                        "budget exceeded: cost {:.6} > max {:.6}",
                        total_cost, request.budget.max_usd
                    ));
                    record.status = "failed".into();
                    record.reason = Some(stop_reason.clone().unwrap_or_default());
                    records.push(record);
                    break;
                }
                records.push(record);
                continue;
            }
            Attempt::Candidate {
                answer,
                score,
                cost_usd,
                proof_record,
                action_key,
                tokens_in,
                tokens_out,
                model,
            } => {
                total_cost += cost_usd;
                record.cost_usd = cost_usd;
                record.proof_record = proof_record;
                record.action_key = action_key;
                record.tokens_in = tokens_in;
                record.tokens_out = tokens_out;
                if let Some(model) = model {
                    record.model = model;
                }
                if total_cost > request.budget.max_usd + 1e-12 {
                    stop_reason = Some(format!(
                        "budget exceeded: cost {:.6} > max {:.6}",
                        total_cost, request.budget.max_usd
                    ));
                    record.status = "failed".into();
                    record.reason = Some(stop_reason.clone().unwrap_or_default());
                    records.push(record);
                    break;
                }
                if let Some(max_latency) = request.budget.max_latency_ms {
                    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
                    if elapsed > max_latency as f64 {
                        stop_reason = Some("latency budget exceeded".into());
                        record.status = "failed".into();
                        record.reason = Some("latency budget exceeded after rung".into());
                        records.push(record);
                        break;
                    }
                }
                record.score = score.clamp(0.0, 1.0);
                if score + 1e-12 < cfg.min_score {
                    record.status = "below_threshold".into();
                    record.reason = Some(format!(
                        "score {score:.6} is below rung minScore {:.6}",
                        cfg.min_score
                    ));
                    records.push(record);
                    continue;
                }
                let verdict = verify_candidate(
                    workbench,
                    &validated.verifier,
                    &answer,
                    &mut managed,
                    request.grant,
                )?;
                record.verifier_proof = verdict.proof_record;
                if verdict.accepted {
                    let answer_digest = format!("sha256:{}", sha256_hex(answer.as_bytes()));
                    record.status = "accepted".into();
                    record.reason = Some(verdict.detail);
                    record.answer_digest = Some(answer_digest.clone());
                    let rung_name = format!("{}:{}", cfg.kind_name, cfg.name);
                    records.push(record.clone());
                    accepted = Some(Accepted {
                        answer,
                        answer_digest,
                        rung_name,
                        kind: cfg.kind_name.clone(),
                        role: record.role.clone(),
                        model: record.model.clone(),
                        score: record.score,
                    });
                    break;
                }
                record.status = "rejected".into();
                record.reason = Some(verdict.detail);
                records.push(record);
            }
        }
    }

    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    let cache_state = if request.cache {
        CacheState::Miss
    } else {
        CacheState::Disabled
    };
    let answer_digest = accepted.as_ref().map(|entry| entry.answer_digest.clone());
    if let Some(entry) = &accepted {
        workbench.kernel().cas().put(entry.answer.as_bytes())?;
    }
    let proof_body = SolveProofBody {
        format: SOLVE_PROOF_FORMAT.into(),
        solve_id: solve_id.clone(),
        task: request.task.clone(),
        input_digest: validated.input_digest.clone(),
        tree_digest: validated.tree_digest.clone(),
        cache_key: validated.cache_key.clone(),
        pipeline_digest: validated.pipeline_digest.clone(),
        verifier_digest: validated.verifier_digest.clone(),
        verifier: validated.verifier_label.clone(),
        manifest: crate::proof::ManifestRef::from_manifest(workbench.manifest()),
        ok: accepted.is_some(),
        accepted_rung: accepted.as_ref().map(|entry| entry.rung_name.clone()),
        accepted_kind: accepted.as_ref().map(|entry| entry.kind.clone()),
        answer_digest: answer_digest.clone(),
        rungs: records.clone(),
        cost_usd: total_cost,
        model_calls,
        latency_ms,
        privacy: validated.privacy.clone(),
        recorded_at_ms: now_ms(),
    };
    let (proof_summary, proof_record) = publish_solve_proof(workbench, &proof_body)?;

    let (actor_role, actor_model, source, score, reason, error) = match &accepted {
        Some(entry) => (
            entry.role.clone(),
            entry.model.clone(),
            source_for_kind(&entry.kind).to_string(),
            entry.score,
            format!("accepted by {}", entry.rung_name),
            None,
        ),
        None => {
            let last = records.last();
            let role = last
                .map(|record| record.role.clone())
                .unwrap_or_else(|| "runtime".into());
            let model = last
                .map(|record| record.model.clone())
                .unwrap_or_else(|| "loom".into());
            let source = last
                .map(|record| source_for_kind(&record.kind).to_string())
                .unwrap_or_else(|| "cache".into());
            let reason = stop_reason
                .clone()
                .or_else(|| last.and_then(|record| record.reason.clone()))
                .unwrap_or_else(|| "no rung accepted the candidate".into());
            (role, model, source, 0.0, reason.clone(), Some(reason))
        }
    };
    let trace = publish_solve_trace(
        workbench,
        &meta,
        &request,
        &validated,
        accepted.is_some(),
        &actor_role,
        &actor_model,
        &source,
        score,
        latency_ms,
        &proof_record,
        total_cost,
        &reason,
        error.as_deref(),
    )?;
    Ok(SolveSummary {
        solve_id,
        task: request.task.clone(),
        accepted: accepted.is_some(),
        answer: accepted.as_ref().map(|entry| entry.answer.clone()),
        answer_digest,
        accepted_rung: accepted.as_ref().map(|entry| entry.rung_name.clone()),
        accepted_kind: accepted.as_ref().map(|entry| entry.kind.clone()),
        cache_state,
        cost_usd: total_cost,
        model_calls,
        latency_ms,
        budget: request.budget.clone(),
        privacy: validated.privacy.clone(),
        verifier: validated.verifier_label.clone(),
        rungs: records,
        proof: proof_summary,
        trace,
        error,
    })
}
