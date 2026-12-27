//! Text and JSON output shared by the one-shot CLI and the console.

use crate::error::{Error, Result};
use crate::ops::{GrantResponse, GraphView, PlanView, ProofView, RequirementView};
use crate::proof::VerifiedProof;
use crate::solve::SolveSummary;
use crate::workbench::{CacheState, GraphRunSummary, RunSummary};
use serde::Serialize;
use serde_json::Value;
use std::io::Write;
use weft::capability::Grant;

/// Writes `value` as JSON when asked, else through its text writer.
pub fn emit<T: Serialize + ?Sized>(
    out: &mut dyn Write,
    json: bool,
    value: &T,
    text: impl FnOnce(&mut dyn Write, &T) -> Result<()>,
) -> Result<()> {
    if json {
        print_json(out, value)
    } else {
        text(out, value)
    }
}

pub fn print_json<T: Serialize + ?Sized>(out: &mut dyn Write, value: &T) -> Result<()> {
    writeln!(out, "{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}

pub fn write_error(err: &mut dyn Write, error: &Error) {
    let _ = writeln!(err, "error: {error}");
}

fn format_request(requirement: &RequirementView) -> String {
    let mut text = requirement.alias.clone();
    text.push_str(" -> ");
    text.push_str(&requirement.kind);
    match (&requirement.scope, requirement.max) {
        (Some(scope), Some(max)) => text.push_str(&format!(" (scope {scope}, max {max})")),
        (Some(scope), None) => text.push_str(&format!(" (scope {scope})")),
        (None, Some(max)) => text.push_str(&format!(" (max {max})")),
        (None, None) => {}
    }
    text
}

fn format_grant(grant: &Grant) -> String {
    let mut text = format!("{}: {}", grant.id, grant.kind);
    if let Some(scope) = &grant.scope {
        text.push_str(&format!(" scope {scope}"));
    }
    if let Some(max) = grant.max {
        text.push_str(&format!(" max {max}"));
    }
    text
}

pub fn write_summary(out: &mut dyn Write, summary: &RunSummary) -> Result<()> {
    writeln!(out, "action: {}", summary.action)?;
    writeln!(out, "action key: {}", summary.action_key)?;
    writeln!(out, "input tree: {}", summary.input_tree)?;
    writeln!(out, "cache: {}", cache_label(summary.cache))?;
    if let Some(exit_code) = summary.exit_code {
        if summary.ok {
            writeln!(out, "state: {} (exit 0)", summary.state)?;
        } else {
            writeln!(out, "state: {} (exit {exit_code})", summary.state)?;
        }
    } else {
        writeln!(out, "state: {}", summary.state)?;
    }
    if let Some(job_id) = &summary.job_id {
        writeln!(
            out,
            "job: {job_id} (attempt {})",
            summary.attempt.unwrap_or_default()
        )?;
    }
    if let Some(sandbox) = &summary.sandbox {
        let enforced = summary.sandbox_enforced.unwrap_or(false);
        write!(out, "sandbox: {sandbox} (enforced: {enforced})")?;
        if let Some(note) = &summary.sandbox_note {
            write!(out, " - {note}")?;
        }
        writeln!(out)?;
    }
    if let Some(outputs) = &summary.outputs {
        writeln!(
            out,
            "outputs: {} ({} files, manifest {})",
            outputs.tree,
            outputs.files.len(),
            outputs.manifest
        )?;
    }
    if let Some(proof) = &summary.proof {
        writeln!(out, "proof: {} (digest {})", proof.record, proof.digest)?;
    }
    if let Some(error) = &summary.error {
        writeln!(out, "error: {error}")?;
    }
    Ok(())
}

pub fn write_verified(out: &mut dyn Write, verified: &VerifiedProof) -> Result<()> {
    writeln!(out, "record: {}", verified.record)?;
    writeln!(out, "key id: {}", verified.key_id)?;
    writeln!(out, "digest: {}", verified.digest)?;
    writeln!(out, "action key: {}", verified.body.action_key)?;
    writeln!(out, "ok: {}", verified.body.ok)?;
    if let Some(exit_code) = verified.body.exit_code {
        writeln!(out, "exit: {exit_code}")?;
    }
    if let Some(run) = &verified.body.run {
        writeln!(
            out,
            "job: {} (attempt {}, sandbox {} enforced: {})",
            run.job_id, run.attempt, run.sandbox, run.sandbox_enforced
        )?;
    }
    if let Some(outputs) = &verified.body.outputs {
        writeln!(
            out,
            "outputs: {} (manifest {})",
            outputs.tree, outputs.manifest
        )?;
    }
    if let Some(error) = &verified.body.error {
        writeln!(out, "error: {error}")?;
    }
    Ok(())
}

fn str_field<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn u64_field(value: &Value, pointer: &str) -> u64 {
    value.pointer(pointer).and_then(Value::as_u64).unwrap_or(0)
}

fn array_len(value: &Value, pointer: &str) -> usize {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

pub fn write_plan(out: &mut dyn Write, plan: &PlanView) -> Result<()> {
    writeln!(out, "action: {}", plan.action)?;
    if let Some(summary) = &plan.summary {
        writeln!(out, "summary: {summary}")?;
    }
    writeln!(out, "action key: {}", plan.key)?;
    writeln!(out, "input tree: {}", plan.tree)?;
    writeln!(
        out,
        "manifest: {} {} ({})",
        plan.manifest.name, plan.manifest.version, plan.manifest.digest
    )?;
    writeln!(
        out,
        "cache: {}",
        if plan.cache { "content" } else { "none" }
    )?;
    if !plan.depends_on.is_empty() {
        writeln!(out, "depends on: {}", plan.depends_on.join(", "))?;
    }
    writeln!(out, "proof: {}", plan.proof)?;
    if plan.requires.is_empty() {
        writeln!(out, "requires: none")?;
    } else {
        for requirement in &plan.requires {
            writeln!(out, "requires: {}", format_request(requirement))?;
        }
    }
    Ok(())
}

pub fn write_graph_summary(out: &mut dyn Write, summary: &GraphRunSummary) -> Result<()> {
    writeln!(out, "graph: {}", summary.action)?;
    writeln!(out, "graph digest: {}", summary.graph_digest)?;
    for (index, node) in summary.nodes.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        write_summary(out, node)?;
    }
    if let Some(failed) = &summary.failed {
        writeln!(out, "graph failed at: {failed}")?;
    }
    Ok(())
}

pub fn write_solve_summary(out: &mut dyn Write, summary: &SolveSummary) -> Result<()> {
    writeln!(out, "solve: {}", summary.solve_id)?;
    writeln!(out, "task: {}", summary.task)?;
    writeln!(
        out,
        "accepted: {}{}",
        summary.accepted,
        summary
            .accepted_rung
            .as_ref()
            .map(|rung| format!(" ({rung})"))
            .unwrap_or_default()
    )?;
    if let Some(answer) = &summary.answer {
        writeln!(out, "answer: {answer}")?;
    }
    writeln!(out, "cache: {}", cache_label(summary.cache_state))?;
    writeln!(
        out,
        "cost: ${:.6} (model calls {}, latency {:.1} ms)",
        summary.cost_usd, summary.model_calls, summary.latency_ms
    )?;
    writeln!(
        out,
        "privacy: {} / {}",
        summary.privacy.label, summary.privacy.egress
    )?;
    writeln!(out, "verifier: {}", summary.verifier)?;
    for rung in &summary.rungs {
        write!(
            out,
            "rung: {}:{} [{}] role={} model={} score={:.4} cost=${:.6} latency={:.1}ms",
            rung.kind,
            rung.name,
            rung.status,
            rung.role,
            rung.model,
            rung.score,
            rung.cost_usd,
            rung.latency_ms
        )?;
        if let Some(reason) = &rung.reason {
            write!(out, " - {reason}")?;
        }
        writeln!(out)?;
    }
    writeln!(
        out,
        "proof: {} (digest {})",
        summary.proof.record, summary.proof.digest
    )?;
    writeln!(
        out,
        "trace: {} (record {}, digest {})",
        summary.trace.id, summary.trace.record, summary.trace.digest
    )?;
    if let Some(error) = &summary.error {
        writeln!(out, "error: {error}")?;
    }
    Ok(())
}

pub fn write_graph(out: &mut dyn Write, graph: &GraphView) -> Result<()> {
    writeln!(out, "action: {}", graph.action)?;
    writeln!(out, "graph digest: {}", graph.digest)?;
    for node in &graph.nodes {
        writeln!(out, "node: {} ({})", node.action, node.key)?;
        if !node.depends_on.is_empty() {
            writeln!(out, "  depends on: {}", node.depends_on.join(", "))?;
        }
    }
    Ok(())
}

pub fn write_requirements(out: &mut dyn Write, requirements: &[RequirementView]) -> Result<()> {
    if requirements.is_empty() {
        writeln!(out, "no capability requirements")?;
    }
    for requirement in requirements {
        writeln!(out, "{}", format_request(requirement))?;
    }
    Ok(())
}

pub fn write_grants(out: &mut dyn Write, response: &GrantResponse) -> Result<()> {
    if response.created.is_empty() {
        writeln!(out, "no new grants (already covered)")?;
    }
    for grant in &response.created {
        writeln!(out, "granted {}", format_grant(grant))?;
    }
    Ok(())
}

pub fn write_proof(out: &mut dyn Write, view: &ProofView) -> Result<()> {
    match &view.proof {
        Some(proof) => write_verified(out, proof),
        None => {
            writeln!(
                out,
                "no proof for action {} at action key {}",
                view.action, view.action_key
            )?;
            Ok(())
        }
    }
}

fn write_state(out: &mut dyn Write, value: &Value) -> Result<()> {
    writeln!(out, "dir: {}", str_field(value, "/dir"))?;
    writeln!(out, "workspace: {}", str_field(value, "/workspace"))?;
    writeln!(
        out,
        "manifest: {} {} ({})",
        str_field(value, "/manifest/name"),
        str_field(value, "/manifest/version"),
        str_field(value, "/manifest/digest")
    )?;
    writeln!(out, "head: {}", str_field(value, "/head"))?;
    writeln!(out, "events: {}", u64_field(value, "/events"))?;
    Ok(())
}

pub fn write_init(out: &mut dyn Write, value: &Value) -> Result<()> {
    write_state(out, value)?;
    writeln!(
        out,
        "identity: {} ({})",
        str_field(value, "/identity/key_id"),
        str_field(value, "/identity/public_key")
    )?;
    Ok(())
}

pub fn write_status(out: &mut dyn Write, value: &Value) -> Result<()> {
    write_state(out, value)?;
    writeln!(out, "identity: {}", str_field(value, "/identity/key_id"))?;
    writeln!(out, "grants: {} active", array_len(value, "/grants"))?;
    writeln!(out, "leases: {}", array_len(value, "/leases"))?;
    writeln!(out, "proofs: {}", u64_field(value, "/proofs"))?;
    if let Some(jobs) = value.get("jobs").and_then(Value::as_object) {
        let counts: Vec<String> = jobs
            .iter()
            .map(|(state, count)| format!("{state} {}", count.as_u64().unwrap_or(0)))
            .collect();
        writeln!(out, "jobs: {}", counts.join(", "))?;
    }
    Ok(())
}

fn cache_label(state: CacheState) -> &'static str {
    match state {
        CacheState::Hit => "hit",
        CacheState::Miss => "miss",
        CacheState::Disabled => "disabled",
    }
}
