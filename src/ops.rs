//! Loom operation vocabulary shared by the CLI, console, and Unix-socket
//! daemon. Requests and responses use Weft's newline-delimited JSON protocol
//! envelope; Loom adds its own operations on top of a manifest-backed
//! workbench.

use crate::action::plan_action;
use crate::error::{Error, Result};
use crate::manifest::Manifest;
use crate::proof::VerifiedProof;
use crate::workbench::{RunOptions, Workbench};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use weft::capability::{CapabilityRequest, Grant};
use weft::sandbox::SandboxMode;
use weft::scheduler::{JobState, ResourceLimits};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RequirementView {
    pub alias: String,
    pub kind: String,
    pub scope: Option<String>,
    pub max: Option<f64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ManifestView {
    pub id: String,
    pub name: String,
    pub version: String,
    pub digest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PlanView {
    pub action: String,
    pub summary: Option<String>,
    pub manifest: ManifestView,
    pub key: String,
    pub tree: String,
    pub key_fields: Value,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub purity: String,
    pub cache: bool,
    pub proof: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    pub requires: Vec<RequirementView>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GraphNodeView {
    pub action: String,
    pub key: String,
    pub tree: String,
    pub depends_on: Vec<String>,
    pub cache: bool,
    pub proof: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GraphView {
    pub action: String,
    pub digest: String,
    pub nodes: Vec<GraphNodeView>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GrantResponse {
    pub action: String,
    pub created: Vec<Grant>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProofView {
    pub action: String,
    pub action_key: String,
    pub proof: Option<VerifiedProof>,
}

fn required<'a>(params: &'a Value, name: &str) -> Result<&'a Value> {
    params
        .get(name)
        .ok_or_else(|| Error::Invalid(format!("missing parameter {name}")))
}

fn param_str(params: &Value, name: &str) -> Result<String> {
    required(params, name)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::Invalid(format!("parameter {name} must be a string")))
}

fn opt_bool(params: &Value, name: &str, default: bool) -> Result<bool> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(Error::Invalid(format!("parameter {name} must be a bool"))),
    }
}

fn opt_timeout_ms(params: &Value) -> Result<Option<u64>> {
    match params.get("timeoutMs") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => match value.as_u64() {
            Some(0) => Err(Error::Invalid("timeoutMs must be positive".into())),
            Some(ms) => Ok(Some(ms)),
            None => Err(Error::Invalid(
                "timeoutMs must be a positive integer".into(),
            )),
        },
    }
}

fn opt_limits(params: &Value) -> Result<ResourceLimits> {
    match params.get("limits") {
        None | Some(Value::Null) => Ok(ResourceLimits::default()),
        Some(value) => {
            let limits: ResourceLimits = serde_json::from_value(value.clone())
                .map_err(|error| Error::Invalid(format!("parameter limits is invalid: {error}")))?;
            if limits.is_empty() {
                return Err(Error::Invalid(
                    "parameter limits must declare at least one limit".into(),
                ));
            }
            limits.validate()?;
            Ok(limits)
        }
    }
}

fn opt_job_id(params: &Value) -> Result<Option<String>> {
    match params.get("jobId") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) => Ok(Some(id.clone())),
        Some(_) => Err(Error::Invalid("parameter jobId must be a string".into())),
    }
}

pub fn requirement_views(requirements: &[(String, CapabilityRequest)]) -> Vec<RequirementView> {
    requirements
        .iter()
        .map(|(alias, request)| RequirementView {
            alias: alias.clone(),
            kind: request.kind.clone(),
            scope: request.scope.clone(),
            max: request.max,
        })
        .collect()
}

fn manifest_view(manifest: &Manifest) -> ManifestView {
    ManifestView {
        id: manifest.id.clone(),
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        digest: manifest.digest.clone(),
    }
}

fn plan_view(manifest: &Manifest, action_name: &str, workspace: &Path) -> Result<PlanView> {
    let workspace = if workspace.exists() {
        fs::canonicalize(workspace)?
    } else {
        workspace.to_path_buf()
    };
    let plan = plan_action(manifest, action_name, &workspace)?;
    let requires = requirement_views(&manifest.requirements_for(action_name)?);
    let cache = plan.action.effective_cache();
    let proof = plan.action.effective_proof().to_string();
    let summary = plan.action.summary.clone();
    let inputs = plan.action.inputs.clone();
    let outputs = plan.action.outputs.clone();
    let purity = plan.action.purity.clone();
    let depends_on = plan.action.depends_on.clone();
    Ok(PlanView {
        action: plan.action.name,
        summary,
        manifest: manifest_view(manifest),
        key: plan.key,
        tree: plan.tree,
        key_fields: plan.key_fields,
        inputs,
        outputs,
        purity,
        cache,
        proof,
        depends_on,
        requires,
    })
}

fn graph_view(manifest: &Manifest, action_name: &str, workspace: &Path) -> Result<GraphView> {
    let workspace = if workspace.exists() {
        fs::canonicalize(workspace)?
    } else {
        workspace.to_path_buf()
    };
    let graph = crate::graph::plan_graph(manifest, action_name, &workspace)?;
    let nodes = graph
        .nodes
        .into_iter()
        .map(|plan| GraphNodeView {
            action: plan.action.name.clone(),
            key: plan.key,
            tree: plan.tree,
            depends_on: plan.action.depends_on.clone(),
            cache: plan.action.effective_cache(),
            proof: plan.action.effective_proof().to_string(),
        })
        .collect();
    Ok(GraphView {
        action: graph.root,
        digest: graph.digest,
        nodes,
    })
}

fn parse_run(params: &Value) -> Result<(String, RunOptions)> {
    let action = param_str(params, "action")?;
    let sandbox = match params.get("sandbox") {
        None | Some(Value::Null) => SandboxMode::Auto,
        Some(Value::String(mode)) => SandboxMode::parse(mode)?,
        Some(_) => {
            return Err(Error::Invalid("parameter sandbox must be a string".into()));
        }
    };
    let options = RunOptions {
        sandbox,
        timeout_ms: opt_timeout_ms(params)?,
        cache: opt_bool(params, "cache", true)?,
        grant: opt_bool(params, "grant", false)?,
        job_id: opt_job_id(params)?,
        limits: opt_limits(params)?,
    };
    Ok((action, options))
}

pub fn status_value(workbench: &Workbench) -> Result<Value> {
    let kernel = workbench.kernel();
    let jobs = kernel.jobs();
    let count = |state: JobState| jobs.iter().filter(|job| job.state == state).count();
    Ok(json!({
        "dir": workbench.state_dir(),
        "workspace": workbench.workspace(),
        "manifest": {
            "id": workbench.manifest().id,
            "name": workbench.manifest().name,
            "version": workbench.manifest().version,
            "digest": workbench.manifest().digest,
        },
        "head": kernel.head(),
        "events": kernel.events().len(),
        "identity": kernel.identity_info(),
        "grants": kernel.active_grants(),
        "leases": kernel.leases(),
        "jobs": {
            "queued": count(JobState::Queued),
            "running": count(JobState::Running),
            "succeeded": count(JobState::Succeeded),
            "failed": count(JobState::Failed),
            "cancelled": count(JobState::Cancelled),
        },
        "proofs": workbench.proof_count()?,
    }))
}

/// Dispatch one operation against an open workbench.
pub fn dispatch(workbench: &mut Workbench, op: &str, params: Value) -> Result<Value> {
    workbench.reload_manifest()?;
    match op {
        "status" => status_value(workbench),
        "plan" => {
            let action = param_str(&params, "action")?;
            Ok(serde_json::to_value(plan_view(
                workbench.manifest(),
                &action,
                workbench.workspace(),
            )?)?)
        }
        "graph" => {
            let action = param_str(&params, "action")?;
            Ok(serde_json::to_value(graph_view(
                workbench.manifest(),
                &action,
                workbench.workspace(),
            )?)?)
        }
        "requires" => {
            let action = param_str(&params, "action")?;
            let requires = workbench.manifest().requirements_for(&action)?;
            Ok(serde_json::to_value(requirement_views(&requires))?)
        }
        "grant" => {
            let action = param_str(&params, "action")?;
            let created = if workbench.action_has_dependencies(&action) {
                workbench.grant_graph(&action)?
            } else {
                workbench.grant_action(&action)?
            };
            Ok(serde_json::to_value(GrantResponse { action, created })?)
        }
        "run" => {
            let (action, options) = parse_run(&params)?;
            if workbench.action_has_dependencies(&action) {
                let summary = workbench.run_graph(&action, options)?;
                Ok(serde_json::to_value(summary)?)
            } else {
                let summary = workbench.run_action(&action, options)?;
                Ok(serde_json::to_value(summary)?)
            }
        }
        "proof" => {
            let action = param_str(&params, "action")?;
            let (plan, proof) = workbench.proof_for_current_tree(&action)?;
            Ok(serde_json::to_value(ProofView {
                action: plan.action.name,
                action_key: plan.key,
                proof,
            })?)
        }
        "verify" => {
            let record = param_str(&params, "record")?;
            let verified = workbench.verify_record(&record)?;
            Ok(serde_json::to_value(verified)?)
        }
        "solve" => {
            let request: crate::solve::SolveRequest =
                serde_json::from_value(params).map_err(|error| {
                    Error::Invalid(format!("parameter solve request is invalid: {error}"))
                })?;
            let summary = crate::solve::execute(workbench, request)?;
            Ok(serde_json::to_value(summary)?)
        }
        other => Err(Error::Invalid(format!("unknown operation {other}"))),
    }
}

/// Plan and inspect actions without opening kernel state. The local client
/// uses this so read-only commands never create a state directory.
pub fn dispatch_read_only(
    manifest_path: &Path,
    workspace: &Path,
    op: &str,
    params: Value,
) -> Result<Value> {
    match op {
        "plan" => {
            let manifest = Manifest::load(manifest_path)?;
            let action = param_str(&params, "action")?;
            Ok(serde_json::to_value(plan_view(
                &manifest, &action, workspace,
            )?)?)
        }
        "graph" => {
            let manifest = Manifest::load(manifest_path)?;
            let action = param_str(&params, "action")?;
            Ok(serde_json::to_value(graph_view(
                &manifest, &action, workspace,
            )?)?)
        }
        "requires" => {
            let manifest = Manifest::load(manifest_path)?;
            let action = param_str(&params, "action")?;
            let requires = manifest.requirements_for(&action)?;
            Ok(serde_json::to_value(requirement_views(&requires))?)
        }
        other => Err(Error::Invalid(format!(
            "operation {other} requires kernel state"
        ))),
    }
}
