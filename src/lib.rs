//! Loom: a console-first work OS shell over the Weft kernel.
//!
//! Loom composes three public contracts without coupling their internals:
//! `keel/v1` manifests declare actions, `weft` provides the signed event log,
//! CAS, capabilities, and sandboxed job executor, and Loom adds content trees,
//! action keys, a signed proof index, and cache restore.

pub mod action;
pub mod args;
pub mod auth;
pub mod canonical;
pub mod cli;
pub mod client;
mod commands;
pub mod console;
pub mod error;
pub mod graph;
mod jsonl;
pub mod manifest;
pub mod ops;
pub mod proof;
mod render;
pub mod server;
pub mod solve;
pub mod tree;
pub mod workbench;

pub use action::{action_key, key_fields, plan_action, ActionPlan};
pub use error::{Error, Result};
pub use manifest::{Action, CapabilityDef, Manifest};
pub use proof::{IndexEntry, ProofBody, VerifiedProof};
pub use workbench::{CacheState, OutputSummary, ProofSummary, RunOptions, RunSummary, Workbench};
