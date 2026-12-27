//! Validates a request into the ladder to climb and the digests that bind it.

use super::types::{
    RungSpec, SolvePrivacy, SolveRequest, VerifierSpec, MANAGED_CANDIDATE_PATH, MANAGED_INPUT_PATH,
};
use crate::canonical::{self, sha256_ref};
use crate::error::{Error, Result};
use crate::manifest::Manifest;
use crate::tree::{path_matches_patterns, tree_digest, tree_entries, validate_relative_path};
use crate::workbench::Workbench;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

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

pub enum Verifier {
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

pub enum RungKind {
    Action {
        action: String,
        output_path: Option<String>,
    },
    Retrieve {
        library_path: Option<String>,
    },
    Http {
        endpoint: String,
    },
}

pub struct RungConfig {
    pub kind: RungKind,
    pub kind_name: String,
    pub name: String,
    pub role: String,
    pub model: String,
    pub required_egress: u8,
    pub estimated_cost_usd: f64,
    pub min_score: f64,
}

impl RungConfig {
    pub fn is_http(&self) -> bool {
        matches!(self.kind, RungKind::Http { .. })
    }
}

pub struct ValidatedSolve {
    pub verifier: Verifier,
    pub verifier_digest: String,
    pub verifier_label: String,
    pub rungs: Vec<RungConfig>,
    pub privacy: SolvePrivacy,
    pub effective_egress_rank: u8,
    pub input_digest: String,
    pub tree_digest: String,
    pub pipeline_digest: String,
    pub cache_key: String,
    pub needs_managed_input: bool,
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

pub fn rank_name(rank: u8) -> &'static str {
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

struct RungParts {
    kind: RungKind,
    name: String,
    role: String,
    model: String,
    required_egress: u8,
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
    let parts = match raw.kind.as_str() {
        "action" => action_rung(manifest, raw)?,
        "retrieve" => retrieve_rung(raw)?,
        "reflex" | "model" | "teacher" => adapter_rung(raw)?,
        other => {
            return Err(Error::Invalid(format!(
                "unknown rung kind {other:?}; expected action, retrieve, reflex, model, or teacher"
            )))
        }
    };
    Ok(RungConfig {
        kind: parts.kind,
        kind_name: raw.kind.clone(),
        name: parts.name,
        role: parts.role,
        model: parts.model,
        required_egress: parts.required_egress,
        estimated_cost_usd,
        min_score,
    })
}

fn action_rung(manifest: &Manifest, raw: &RungSpec) -> Result<RungParts> {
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
            validate_relative_path(path)
                .map_err(|error| Error::Invalid(format!("action rung outputPath: {error}")))?;
            if !path_matches_patterns(path, &action.outputs)
                .map_err(|error| Error::Invalid(format!("action rung outputPath: {error}")))?
            {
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
    let kind = RungKind::Action {
        action: action_name,
        output_path,
    };
    Ok(RungParts {
        kind,
        name,
        role,
        model,
        required_egress: 0,
    })
}

fn retrieve_rung(raw: &RungSpec) -> Result<RungParts> {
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
    Ok(RungParts {
        kind: RungKind::Retrieve {
            library_path: raw.library_path.clone(),
        },
        name,
        role,
        model,
        required_egress: 0,
    })
}

fn adapter_rung(raw: &RungSpec) -> Result<RungParts> {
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
    Ok(RungParts {
        kind: RungKind::Http { endpoint },
        name,
        role,
        model,
        required_egress,
    })
}

/// The privacy a solve actually gets: the requested egress, capped by the label.
fn resolve_privacy(requested: &SolvePrivacy) -> Result<(SolvePrivacy, u8)> {
    if !PRIVACY_LABELS.contains(&requested.label.as_str()) {
        return Err(Error::Invalid(format!(
            "privacy label must be one of: {}",
            PRIVACY_LABELS.join(", ")
        )));
    }
    let requested_rank = egress_rank(&requested.egress).ok_or_else(|| {
        Error::Invalid(format!(
            "privacy egress must be one of: {}",
            PRIVACY_EGRESS.join(", ")
        ))
    })?;
    let effective_rank = requested_rank.min(label_ceiling_rank(&requested.label));
    let privacy = SolvePrivacy {
        label: requested.label.clone(),
        egress: rank_name(effective_rank).into(),
    };
    Ok((privacy, effective_rank))
}

/// Binds the manifest, ladder and retrieval libraries.
fn pipeline_digest(
    workbench: &Workbench,
    request: &SolveRequest,
    verifier: &Value,
) -> Result<String> {
    let mut libraries = Vec::new();
    for (index, raw) in request.rungs.iter().enumerate() {
        if raw.kind == "retrieve" {
            libraries.push(json!({
                "index": index,
                "digest": library_digest(workbench, raw.library_path.as_deref())?,
            }));
        }
    }
    canonical::digest(&json!({
        "manifest": workbench.manifest().digest,
        "task": request.task,
        "verifier": verifier,
        "rungs": serde_json::to_value(&request.rungs)?,
        "libraries": libraries,
    }))
}

/// Digest of the files the ladder's actions read, without the managed ones.
fn bound_tree_digest(workbench: &Workbench, actions: &[&str]) -> Result<String> {
    let mut patterns = BTreeSet::new();
    for action in actions {
        patterns.extend(workbench.manifest().action_or_err(action)?.inputs.clone());
    }
    if patterns.is_empty() {
        return tree_digest(&[]);
    }
    let patterns: Vec<String> = patterns.into_iter().collect();
    let mut entries = tree_entries(workbench.workspace(), &patterns)?;
    entries
        .retain(|entry| entry.path != MANAGED_INPUT_PATH && entry.path != MANAGED_CANDIDATE_PATH);
    tree_digest(&entries)
}

pub fn validate_request(workbench: &Workbench, request: &SolveRequest) -> Result<ValidatedSolve> {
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
    let (privacy, effective_rank) = resolve_privacy(&request.privacy)?;
    let verifier = validate_verifier(workbench.manifest(), &request.verifier)?;
    let verifier_label = verifier.label();
    let verifier_value = serde_json::to_value(&request.verifier)?;
    let verifier_digest = canonical::digest(&verifier_value)?;
    if request.rungs.is_empty() {
        return Err(Error::Invalid("solve requires at least one rung".into()));
    }
    let mut rungs = Vec::with_capacity(request.rungs.len());
    for raw in &request.rungs {
        rungs.push(validate_rung(workbench.manifest(), raw)?);
    }
    let pipeline_digest = pipeline_digest(workbench, request, &verifier_value)?;
    let input_digest = sha256_ref(request.input.as_bytes());

    let mut actions: Vec<&str> = rungs
        .iter()
        .filter_map(|rung| match &rung.kind {
            RungKind::Action { action, .. } => Some(action.as_str()),
            _ => None,
        })
        .collect();
    if let Verifier::Action(action) = &verifier {
        actions.push(action);
    }
    let needs_managed_input = !actions.is_empty();
    let tree = bound_tree_digest(workbench, &actions)?;
    let cache_value = json!({
        "task": request.task,
        "inputDigest": input_digest,
        "tree": tree,
        "verifierDigest": verifier_digest,
        "pipelineDigest": pipeline_digest,
        "privacy": privacy,
    });
    let cache_key = canonical::digest(&cache_value)?;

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

pub fn resolve_library_path(workbench: &Workbench, library_path: Option<&str>) -> PathBuf {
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
        Ok(bytes) => Ok(sha256_ref(&bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok("missing".into()),
        Err(error) => Err(Error::Invalid(format!(
            "cannot read library {}: {error}",
            path.display()
        ))),
    }
}
