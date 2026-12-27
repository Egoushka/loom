//! Runs one rung and reports what it produced; judging is the ladder's job.

use super::http::http_post_json;
use super::managed::ManagedWorkspace;
use super::plan::{resolve_library_path, RungConfig, RungKind};
use super::types::{SolvePrivacy, SolveRequest};
use crate::error::Result;
use crate::workbench::{RunOptions, RunSummary, Workbench};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use weft::hash::strip_sha256_prefix;

pub enum Outcome {
    Answer {
        answer: String,
        score: f64,
    },
    Failed {
        status: &'static str,
        reason: String,
    },
}

impl Outcome {
    fn failed(reason: impl Into<String>) -> Self {
        Outcome::Failed {
            status: "failed",
            reason: reason.into(),
        }
    }
}

/// An outcome with what it cost and left behind.
pub struct Attempt {
    pub outcome: Outcome,
    pub cost_usd: f64,
    pub proof_record: Option<String>,
    pub action_key: Option<String>,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    pub model: Option<String>,
}

impl From<Outcome> for Attempt {
    fn from(outcome: Outcome) -> Self {
        Self {
            outcome,
            cost_usd: 0.0,
            proof_record: None,
            action_key: None,
            tokens_in: None,
            tokens_out: None,
            model: None,
        }
    }
}

impl Attempt {
    fn failed(reason: impl Into<String>) -> Self {
        Outcome::failed(reason).into()
    }
}

/// What a rung may spend and where it is in the latency budget.
pub struct Allowance {
    pub remaining_usd: f64,
    pub started: Instant,
}

pub fn run_rung(
    workbench: &mut Workbench,
    managed: &mut ManagedWorkspace,
    cfg: &RungConfig,
    request: &SolveRequest,
    privacy: &SolvePrivacy,
    allowance: Allowance,
    model_calls: &mut u32,
) -> Result<Attempt> {
    Ok(match &cfg.kind {
        RungKind::Action {
            action,
            output_path,
        } => run_action_rung(workbench, managed, action, output_path.as_deref(), request)?,
        RungKind::Retrieve { library_path } => match retrieve(
            workbench,
            library_path.as_deref(),
            &request.task,
            &request.input,
            cfg.min_score,
        ) {
            Ok(Some((answer, score))) => Outcome::Answer { answer, score }.into(),
            Ok(None) => Attempt::failed("no retrieval match above threshold"),
            Err(reason) => Attempt::failed(reason),
        },
        RungKind::Http { endpoint } => invoke_http(
            cfg,
            endpoint,
            request,
            privacy,
            allowance.remaining_usd,
            remaining_timeout(&allowance.started, request.budget.max_latency_ms),
            model_calls,
        ),
    })
}

fn run_action_rung(
    workbench: &mut Workbench,
    managed: &mut ManagedWorkspace,
    action: &str,
    output_path: Option<&str>,
    request: &SolveRequest,
) -> Result<Attempt> {
    managed.remove("candidate.txt")?;
    let options = RunOptions {
        grant: request.grant,
        ..RunOptions::default()
    };
    let summary = workbench.run_action(action, options)?;
    let outcome = if !summary.ok {
        Outcome::failed(
            summary
                .error
                .clone()
                .unwrap_or_else(|| format!("action exited {}", summary.exit_code.unwrap_or(1))),
        )
    } else {
        match action_answer(workbench, output_path, &summary) {
            Ok(answer) if !answer.is_empty() => Outcome::Answer { answer, score: 1.0 },
            Ok(_) => Outcome::failed("action produced an empty answer"),
            Err(reason) => Outcome::failed(reason),
        }
    };
    Ok(Attempt {
        proof_record: summary.proof.map(|proof| proof.record),
        action_key: Some(summary.action_key),
        ..Attempt::from(outcome)
    })
}

#[derive(Serialize, Deserialize)]
struct LibraryEntry {
    task: String,
    text: String,
    answer: String,
}

fn tokenize(text: &str) -> BTreeSet<String> {
    text.split(|ch: char| !ch.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_lowercase)
        .collect()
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
    summary: &RunSummary,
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

fn remaining_timeout(started: &Instant, max_latency_ms: Option<u64>) -> Duration {
    match max_latency_ms {
        None => Duration::from_secs(10),
        Some(max) => {
            let elapsed = started.elapsed().as_millis() as u64;
            Duration::from_millis(max.saturating_sub(elapsed).max(1))
        }
    }
}

fn adapter_outcome(abstain: Option<bool>, answer: Option<String>, score: Option<f64>) -> Outcome {
    if abstain.unwrap_or(false) {
        return Outcome::Failed {
            status: "abstained",
            reason: "adapter abstained".into(),
        };
    }
    let Some(answer) = answer.filter(|answer| !answer.is_empty()) else {
        return Outcome::failed("adapter returned an empty answer");
    };
    let score = score.unwrap_or(1.0);
    if !score.is_finite() || !(0.0..=1.0).contains(&score) {
        return Outcome::failed("adapter returned an invalid score");
    }
    Outcome::Answer { answer, score }
}

fn invoke_http(
    cfg: &RungConfig,
    endpoint: &str,
    request: &SolveRequest,
    privacy: &SolvePrivacy,
    remaining_budget: f64,
    timeout: Duration,
    model_calls: &mut u32,
) -> Attempt {
    let body = json!({
        "task": request.task,
        "input": request.input,
        "kind": cfg.kind_name,
        "role": cfg.role,
        "model": cfg.model,
        "privacy": { "label": privacy.label, "egress": privacy.egress },
        "budgetRemainingUsd": remaining_budget.max(0.0),
    });
    let response = match http_post_json(endpoint, &body, timeout, cfg.required_egress == 1) {
        Ok(response) => response,
        Err(error) => return Attempt::failed(format!("adapter error: {error}")),
    };
    *model_calls += 1;
    let parsed: InferResponse = match serde_json::from_value(response) {
        Ok(parsed) => parsed,
        Err(error) => return Attempt::failed(format!("adapter response is invalid: {error}")),
    };
    let cost = parsed.cost_usd.unwrap_or(0.0);
    let priced = cost.is_finite() && cost >= 0.0;
    let outcome = if priced {
        adapter_outcome(parsed.abstain, parsed.answer, parsed.score)
    } else {
        Outcome::failed("adapter returned an invalid costUsd")
    };
    Attempt {
        cost_usd: if priced { cost } else { 0.0 },
        tokens_in: parsed.tokens_in,
        tokens_out: parsed.tokens_out,
        model: parsed.model,
        ..Attempt::from(outcome)
    }
}
