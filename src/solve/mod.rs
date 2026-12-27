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

mod http;
mod ladder;
mod managed;
mod numbers;
mod plan;
mod record;
mod rungs;
mod trace;
mod types;
mod verify;

pub use ladder::execute;
pub use record::verify_solve_proof;
pub use trace::verify_trace_document;
pub use types::*;
