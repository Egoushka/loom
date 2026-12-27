//! Climbs the ladder: cache first, then each rung until one is accepted or the
//! budget says stop.

use super::managed::ManagedWorkspace;
use super::plan::{rank_name, validate_request, RungConfig, ValidatedSolve};
use super::record::{lookup_cache, publish_solve_proof, CacheHit};
use super::rungs::{run_rung, Allowance, Attempt, Outcome};
use super::trace::{
    next_solve_id, publish_solve_trace, rfc3339_now, source_for_kind, Decision, SolveMeta,
};
use super::types::{RungRecord, SolveProofBody, SolveRequest, SolveSummary, SOLVE_PROOF_FORMAT};
use super::verify::verify_candidate;
use crate::canonical::sha256_ref;
use crate::error::Result;
use crate::proof::ManifestRef;
use crate::workbench::{CacheState, Workbench};
use std::time::Instant;
use weft::event::now_ms;

struct Accepted {
    answer: String,
    answer_digest: String,
    rung_name: String,
    kind: String,
    role: String,
    model: String,
    score: f64,
}

/// What the climb does after a rung.
enum Step {
    Next,
    Stop(String),
    Accept(Accepted),
}

/// The rungs tried, what they spent, and how the climb ended.
struct Climb {
    records: Vec<RungRecord>,
    started: Instant,
    cost_usd: f64,
    model_calls: u32,
    stop_reason: Option<String>,
    accepted: Option<Accepted>,
}

impl Climb {
    fn latency_ms(&self) -> f64 {
        self.started.elapsed().as_secs_f64() * 1000.0
    }

    fn over_latency(&self, request: &SolveRequest) -> bool {
        request
            .budget
            .max_latency_ms
            .is_some_and(|max| self.latency_ms() > max as f64)
    }
}

/// What every rung of one solve shares.
struct Ladder<'a> {
    workbench: &'a mut Workbench,
    request: &'a SolveRequest,
    validated: &'a ValidatedSolve,
    managed: ManagedWorkspace,
}

pub fn execute(workbench: &mut Workbench, request: SolveRequest) -> Result<SolveSummary> {
    let validated = validate_request(workbench, &request)?;
    let started = Instant::now();
    let meta = SolveMeta {
        solve_id: next_solve_id(workbench)?,
        at: rfc3339_now(),
        token_count: request.input.split_whitespace().count() as u64,
    };
    if request.cache {
        if let Some(hit) = lookup_cache(workbench, &validated.cache_key)? {
            return replay(workbench, &request, &validated, meta, started, hit);
        }
    }
    let climbed = climb(workbench, &request, &validated, started)?;
    conclude(workbench, &request, &validated, meta, climbed)
}

/// Answers from the accepted-solve cache; only the trace is new.
fn replay(
    workbench: &mut Workbench,
    request: &SolveRequest,
    validated: &ValidatedSolve,
    meta: SolveMeta,
    started: Instant,
    hit: CacheHit,
) -> Result<SolveSummary> {
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    let reason = "accepted cache entry";
    let rung = RungRecord {
        kind: "cache".into(),
        name: "cache".into(),
        role: "runtime".into(),
        model: "loom-cache".into(),
        status: "accepted".into(),
        score: 1.0,
        latency_ms,
        cost_usd: 0.0,
        reason: Some(reason.into()),
        answer_digest: Some(hit.answer_digest.clone()),
        proof_record: Some(hit.proof.record.clone()),
        verifier_proof: None,
        action_key: None,
        tokens_in: None,
        tokens_out: None,
    };
    let decision = Decision {
        accepted: true,
        role: &rung.role,
        model: &rung.model,
        source: source_for_kind(&rung.kind),
        score: rung.score,
        latency_ms,
        cost_usd: 0.0,
        proof_record: &hit.proof.record,
        reason,
        error: None,
    };
    let trace = publish_solve_trace(workbench, &meta, &request.task, validated, &decision)?;
    Ok(SolveSummary {
        solve_id: meta.solve_id,
        task: request.task.clone(),
        accepted: true,
        answer_digest: Some(hit.answer_digest),
        answer: Some(hit.answer),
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
        proof: hit.proof.summary(),
        trace,
        error: None,
    })
}

fn climb(
    workbench: &mut Workbench,
    request: &SolveRequest,
    validated: &ValidatedSolve,
    started: Instant,
) -> Result<Climb> {
    let mut managed = ManagedWorkspace::new(workbench.workspace())?;
    if validated.needs_managed_input {
        managed.write("input.txt", &request.input)?;
    }
    let mut ladder = Ladder {
        workbench,
        request,
        validated,
        managed,
    };
    let mut climb = Climb {
        records: Vec::new(),
        started,
        cost_usd: 0.0,
        model_calls: 0,
        stop_reason: None,
        accepted: None,
    };
    for cfg in &validated.rungs {
        let mut record = pending_record(cfg);
        let step = ladder.rung(cfg, &mut climb, &mut record)?;
        climb.records.push(record);
        match step {
            Step::Next => {}
            Step::Stop(reason) => {
                climb.stop_reason = Some(reason);
                break;
            }
            Step::Accept(accepted) => {
                climb.accepted = Some(accepted);
                break;
            }
        }
    }
    Ok(climb)
}

impl Ladder<'_> {
    /// Runs one rung unless policy refuses it, and fills in its record.
    fn rung(
        &mut self,
        cfg: &RungConfig,
        climb: &mut Climb,
        record: &mut RungRecord,
    ) -> Result<Step> {
        let rung_started = Instant::now();
        if let Some((reason, step)) = self.refusal(cfg, climb) {
            record.reason = Some(reason);
            return Ok(step);
        }
        let allowance = Allowance {
            remaining_usd: self.request.budget.max_usd - climb.cost_usd,
            started: climb.started,
        };
        let attempt = run_rung(
            self.workbench,
            &mut self.managed,
            cfg,
            self.request,
            &self.validated.privacy,
            allowance,
            &mut climb.model_calls,
        )?;
        record.latency_ms = rung_started.elapsed().as_secs_f64() * 1000.0;
        self.judge(cfg, climb, record, attempt)
    }

    /// Why a rung may not run at all; the skipped record keeps the reason.
    fn refusal(&self, cfg: &RungConfig, climb: &Climb) -> Option<(String, Step)> {
        let budget = &self.request.budget;
        if self.validated.effective_egress_rank < cfg.required_egress {
            let reason = format!(
                "privacy: rung requires {} egress; effective allowance is {}",
                rank_name(cfg.required_egress),
                rank_name(self.validated.effective_egress_rank)
            );
            return Some((reason, Step::Next));
        }
        if cfg.is_http()
            && budget
                .max_model_calls
                .is_some_and(|max| climb.model_calls >= max)
        {
            return Some(("budget: max model calls reached".into(), Step::Next));
        }
        if climb.cost_usd + cfg.estimated_cost_usd > budget.max_usd + 1e-12 {
            let reason = format!(
                "budget: estimated cost {:.6} exceeds remaining {:.6}",
                cfg.estimated_cost_usd,
                (budget.max_usd - climb.cost_usd).max(0.0)
            );
            return Some((reason, Step::Next));
        }
        if climb.over_latency(self.request) {
            return Some((
                "latency budget exceeded before rung".into(),
                Step::Stop("latency budget exceeded".into()),
            ));
        }
        None
    }

    /// Charges an attempt to the budget and decides whether its answer stands.
    fn judge(
        &mut self,
        cfg: &RungConfig,
        climb: &mut Climb,
        record: &mut RungRecord,
        attempt: Attempt,
    ) -> Result<Step> {
        climb.cost_usd += attempt.cost_usd;
        record.cost_usd = attempt.cost_usd;
        record.proof_record = attempt.proof_record;
        record.action_key = attempt.action_key;
        record.tokens_in = attempt.tokens_in;
        record.tokens_out = attempt.tokens_out;
        if let Some(model) = attempt.model {
            record.model = model;
        }
        if climb.cost_usd > self.request.budget.max_usd + 1e-12 {
            let reason = format!(
                "budget exceeded: cost {:.6} > max {:.6}",
                climb.cost_usd, self.request.budget.max_usd
            );
            record.status = "failed".into();
            record.reason = Some(reason.clone());
            return Ok(Step::Stop(reason));
        }
        let (answer, score) = match attempt.outcome {
            Outcome::Answer { answer, score } => (answer, score),
            Outcome::Failed { status, reason } => {
                record.status = status.into();
                record.reason = Some(reason);
                return Ok(Step::Next);
            }
        };
        if climb.over_latency(self.request) {
            record.status = "failed".into();
            record.reason = Some("latency budget exceeded after rung".into());
            return Ok(Step::Stop("latency budget exceeded".into()));
        }
        record.score = score.clamp(0.0, 1.0);
        if score + 1e-12 < cfg.min_score {
            record.status = "below_threshold".into();
            record.reason = Some(format!(
                "score {score:.6} is below rung minScore {:.6}",
                cfg.min_score
            ));
            return Ok(Step::Next);
        }
        let verdict = verify_candidate(
            self.workbench,
            &self.validated.verifier,
            &answer,
            &mut self.managed,
            self.request.grant,
        )?;
        record.verifier_proof = verdict.proof_record;
        record.reason = Some(verdict.detail);
        if !verdict.accepted {
            record.status = "rejected".into();
            return Ok(Step::Next);
        }
        Ok(Step::Accept(accept(cfg, answer, record)))
    }
}

fn pending_record(cfg: &RungConfig) -> RungRecord {
    RungRecord {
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
    }
}

fn accept(cfg: &RungConfig, answer: String, record: &mut RungRecord) -> Accepted {
    let answer_digest = sha256_ref(answer.as_bytes());
    record.status = "accepted".into();
    record.answer_digest = Some(answer_digest.clone());
    Accepted {
        answer,
        answer_digest,
        rung_name: format!("{}:{}", cfg.kind_name, cfg.name),
        kind: cfg.kind_name.clone(),
        role: record.role.clone(),
        model: record.model.clone(),
        score: record.score,
    }
}

/// Signs the proof and trace of a finished climb.
fn conclude(
    workbench: &mut Workbench,
    request: &SolveRequest,
    validated: &ValidatedSolve,
    meta: SolveMeta,
    climbed: Climb,
) -> Result<SolveSummary> {
    let latency_ms = climbed.latency_ms();
    let Climb {
        records,
        cost_usd,
        model_calls,
        stop_reason,
        accepted,
        ..
    } = climbed;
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
        solve_id: meta.solve_id.clone(),
        task: request.task.clone(),
        input_digest: validated.input_digest.clone(),
        tree_digest: validated.tree_digest.clone(),
        cache_key: validated.cache_key.clone(),
        pipeline_digest: validated.pipeline_digest.clone(),
        verifier_digest: validated.verifier_digest.clone(),
        verifier: validated.verifier_label.clone(),
        manifest: ManifestRef::from_manifest(workbench.manifest()),
        ok: accepted.is_some(),
        accepted_rung: accepted.as_ref().map(|entry| entry.rung_name.clone()),
        accepted_kind: accepted.as_ref().map(|entry| entry.kind.clone()),
        answer_digest: answer_digest.clone(),
        rungs: records.clone(),
        cost_usd,
        model_calls,
        latency_ms,
        privacy: validated.privacy.clone(),
        recorded_at_ms: now_ms(),
    };
    let proof = publish_solve_proof(workbench, &proof_body)?;

    let last = records.last();
    let accepted_reason;
    let rejected_reason;
    let decision = match &accepted {
        Some(entry) => {
            accepted_reason = format!("accepted by {}", entry.rung_name);
            Decision {
                accepted: true,
                role: &entry.role,
                model: &entry.model,
                source: source_for_kind(&entry.kind),
                score: entry.score,
                latency_ms,
                cost_usd,
                proof_record: &proof.record,
                reason: &accepted_reason,
                error: None,
            }
        }
        None => {
            rejected_reason = stop_reason
                .or_else(|| last.and_then(|record| record.reason.clone()))
                .unwrap_or_else(|| "no rung accepted the candidate".into());
            Decision {
                accepted: false,
                role: last.map_or("runtime", |record| &record.role),
                model: last.map_or("loom", |record| &record.model),
                source: last.map_or("cache", |record| source_for_kind(&record.kind)),
                score: 0.0,
                latency_ms,
                cost_usd,
                proof_record: &proof.record,
                reason: &rejected_reason,
                error: Some(&rejected_reason),
            }
        }
    };
    let error = decision.error.map(str::to_string);
    let trace = publish_solve_trace(workbench, &meta, &request.task, validated, &decision)?;
    Ok(SolveSummary {
        solve_id: meta.solve_id,
        task: request.task.clone(),
        accepted: accepted.is_some(),
        answer: accepted.as_ref().map(|entry| entry.answer.clone()),
        answer_digest,
        accepted_rung: accepted.as_ref().map(|entry| entry.rung_name.clone()),
        accepted_kind: accepted.map(|entry| entry.kind),
        cache_state,
        cost_usd,
        model_calls,
        latency_ms,
        budget: request.budget.clone(),
        privacy: validated.privacy.clone(),
        verifier: validated.verifier_label.clone(),
        rungs: records,
        proof,
        trace,
        error,
    })
}
