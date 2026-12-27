//! The signed Keel `trace/v1` document of a solve and its index.

use super::numbers::{normalize_signed_numbers, round_signed_number};
use super::plan::ValidatedSolve;
use super::types::{TraceSummary, TraceVerification, TRACE_FORMAT};
use crate::canonical;
use crate::error::{Error, Result};
use crate::jsonl;
use crate::workbench::Workbench;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use weft::codec::b64url_encode;
use weft::event::now_ms;
use weft::hash::strip_sha256_prefix;
use weft::models::{TracePrivacy, TraceRecord};
use weft::sign::verify_signature;
use weft::Kernel;

/// Identifies one solve across its proof and trace.
pub struct SolveMeta {
    pub solve_id: String,
    pub at: String,
    pub token_count: u64,
}

/// What a solve concluded and who concluded it.
pub struct Decision<'a> {
    pub accepted: bool,
    pub role: &'a str,
    pub model: &'a str,
    pub source: &'a str,
    pub score: f64,
    pub latency_ms: f64,
    pub cost_usd: f64,
    pub proof_record: &'a str,
    pub reason: &'a str,
    pub error: Option<&'a str>,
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

fn trace_index_path(state_dir: &Path) -> PathBuf {
    state_dir.join("loom").join("traces.jsonl")
}

pub fn next_solve_id(workbench: &Workbench) -> Result<String> {
    let traces: Vec<TraceIndexEntry> =
        jsonl::load(&trace_index_path(workbench.state_dir()), "trace index")?;
    Ok(format!("trace-{}-{}", now_ms(), traces.len() + 1))
}

pub fn source_for_kind(kind: &str) -> &'static str {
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

pub fn rfc3339_now() -> String {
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

fn build_trace_body(
    meta: &SolveMeta,
    task: &str,
    validated: &ValidatedSolve,
    decision: &Decision,
) -> Value {
    let mut outcome = json!({
        "verified": decision.accepted,
        "verifier": validated.verifier_label,
        "proofDigest": decision.proof_record,
        "accepted": decision.accepted,
        "costUsd": decision.cost_usd,
        "latencyMs": decision.latency_ms,
    });
    if let Some(error) = decision.error {
        outcome["error"] = json!(error);
    }
    json!({
        "keel": TRACE_FORMAT,
        "id": meta.solve_id,
        "at": meta.at,
        "actor": {
            "role": decision.role,
            "model": decision.model,
            "runtime": "loom",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "task": {
            "id": meta.solve_id,
            "promptDigest": validated.input_digest,
            "tokenCount": meta.token_count,
            "kind": task,
        },
        "decision": {
            "action": "solve",
            "label": task,
            "score": decision.score,
            "abstained": !decision.accepted,
            "source": decision.source,
            "latencyMs": decision.latency_ms,
            "reason": decision.reason,
            "model": decision.model,
        },
        "outcome": outcome,
        "privacy": {
            "label": validated.privacy.label,
            "egress": validated.privacy.egress,
        },
    })
}

fn sign_trace(kernel: &Kernel, mut body: Value, at: &str) -> Result<(Value, String)> {
    normalize_signed_numbers(&mut body);
    let digest = canonical::digest(&body)?;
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
    let recomputed = canonical::digest(&Value::Object(body))?;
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

/// Signs and stores the trace, records it in the kernel and indexes it.
pub fn publish_solve_trace(
    workbench: &mut Workbench,
    meta: &SolveMeta,
    task: &str,
    validated: &ValidatedSolve,
    decision: &Decision,
) -> Result<TraceSummary> {
    let body = build_trace_body(meta, task, validated, decision);
    let (signed, digest) = sign_trace(workbench.kernel(), body, &meta.at)?;
    let hash = workbench
        .kernel()
        .cas()
        .put(&serde_json::to_vec(&signed)?)?;
    let summary = TraceSummary {
        id: signed
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        record: format!("sha256:{hash}"),
        digest,
    };
    workbench.kernel_mut().record_trace(TraceRecord {
        id: summary.id.clone(),
        at: meta.at.clone(),
        role: decision.role.to_string(),
        model: decision.model.to_string(),
        action: "solve".into(),
        label: task.to_string(),
        score: round_signed_number(decision.score),
        abstained: !decision.accepted,
        source: decision.source.to_string(),
        latency_ms: round_signed_number(decision.latency_ms),
        verified: decision.accepted,
        accepted: Some(decision.accepted),
        cost_usd: round_signed_number(decision.cost_usd),
        prompt_digest: validated.input_digest.clone(),
        proof_digest: Some(decision.proof_record.to_string()).filter(|record| !record.is_empty()),
        digest: Some(summary.digest.clone()),
        privacy: TracePrivacy {
            label: validated.privacy.label.clone(),
            egress: validated.privacy.egress.clone(),
        },
    })?;
    jsonl::append(
        &trace_index_path(workbench.state_dir()),
        &TraceIndexEntry {
            id: summary.id.clone(),
            record: summary.record.clone(),
            digest: summary.digest.clone(),
            task: task.to_string(),
            accepted: decision.accepted,
            cost_usd: decision.cost_usd,
            role: decision.role.to_string(),
            model: decision.model.to_string(),
            source: decision.source.to_string(),
            at: meta.at.clone(),
            proof_record: decision.proof_record.to_string(),
        },
    )?;
    Ok(summary)
}
