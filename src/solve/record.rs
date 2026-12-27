//! Signed solve proofs, their index, and the accepted-answer cache on top.

use super::numbers::normalize_signed_numbers;
use super::types::{SolveProofBody, VerifiedSolveProof, SOLVE_PROOF_FORMAT};
use crate::canonical::sha256_ref;
use crate::error::{Error, Result};
use crate::jsonl;
use crate::proof::{read_signed, write_signed, ProofSummary};
use crate::workbench::Workbench;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use weft::hash::strip_sha256_prefix;
use weft::Kernel;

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

fn solve_index_path(state_dir: &Path) -> PathBuf {
    state_dir.join("loom").join("solves.jsonl")
}

pub fn verify_solve_proof(kernel: &Kernel, record: &str) -> Result<VerifiedSolveProof> {
    let signed = read_signed(kernel, record, "solve proof")?;
    let body: SolveProofBody = serde_json::from_value(signed.body)?;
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
        record: signed.record,
        key_id: signed.key_id,
        digest: signed.digest,
    })
}

pub struct CacheHit {
    pub answer: String,
    pub answer_digest: String,
    pub proof: VerifiedSolveProof,
}

/// The newest accepted answer for `cache_key` that this identity signed and
/// whose bytes are still intact.
pub fn lookup_cache(workbench: &Workbench, cache_key: &str) -> Result<Option<CacheHit>> {
    let entries: Vec<SolveIndexEntry> =
        jsonl::load(&solve_index_path(workbench.state_dir()), "solve index")?;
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
        if sha256_ref(&bytes) != answer_digest {
            continue;
        }
        let Ok(answer) = String::from_utf8(bytes) else {
            continue;
        };
        return Ok(Some(CacheHit {
            answer,
            answer_digest,
            proof: verified,
        }));
    }
    Ok(None)
}

pub fn publish_solve_proof(workbench: &Workbench, body: &SolveProofBody) -> Result<ProofSummary> {
    let mut body_value = serde_json::to_value(body)?;
    normalize_signed_numbers(&mut body_value);
    let published = write_signed(workbench.kernel(), &body_value)?;
    jsonl::append(
        &solve_index_path(workbench.state_dir()),
        &SolveIndexEntry {
            cache_key: body.cache_key.clone(),
            record: published.record.clone(),
            ok: body.ok,
            accepted_rung: body.accepted_rung.clone(),
            recorded_at_ms: body.recorded_at_ms,
        },
    )?;
    Ok(published)
}
