//! The public contract of a solve: request, budget, privacy and results.

use crate::proof::{ManifestRef, ProofSummary};
use crate::workbench::CacheState;
use serde::{Deserialize, Serialize};

pub const SOLVE_PROOF_FORMAT: &str = "loom/v1/solve-proof";
pub const TRACE_FORMAT: &str = "trace/v1";
pub const MANAGED_INPUT_PATH: &str = ".loom/managed/input.txt";
pub const MANAGED_CANDIDATE_PATH: &str = ".loom/managed/candidate.txt";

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
    pub manifest: ManifestRef,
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

impl VerifiedSolveProof {
    pub(super) fn summary(&self) -> ProofSummary {
        ProofSummary {
            record: self.record.clone(),
            key_id: self.key_id.clone(),
            digest: self.digest.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TraceVerification {
    pub digest: String,
    pub signatures: usize,
}
