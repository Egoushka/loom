//! Decides whether a candidate answer is accepted.

use super::managed::ManagedWorkspace;
use super::plan::Verifier;
use crate::error::Result;
use crate::workbench::{RunOptions, Workbench};
use serde_json::Value;

pub struct VerifierVerdict {
    pub accepted: bool,
    pub detail: String,
    pub proof_record: Option<String>,
}

pub fn verify_candidate(
    workbench: &mut Workbench,
    verifier: &Verifier,
    answer: &str,
    managed: &mut ManagedWorkspace,
    grant: bool,
) -> Result<VerifierVerdict> {
    let (accepted, detail) = match verifier {
        Verifier::Action(action) => {
            return verify_by_action(workbench, action, answer, managed, grant)
        }
        Verifier::Equals(expected) => {
            if answer == expected {
                (true, "answer equals expected".to_string())
            } else {
                (false, "answer does not equal expected".to_string())
            }
        }
        Verifier::Contains(needle) => {
            if answer.contains(needle) {
                (true, "answer contains needle".to_string())
            } else {
                (false, "answer does not contain needle".to_string())
            }
        }
        Verifier::Json(required_keys) => match serde_json::from_str::<Value>(answer) {
            Ok(Value::Object(map)) => {
                let missing: Vec<&str> = required_keys
                    .iter()
                    .map(String::as_str)
                    .filter(|key| !map.contains_key(*key))
                    .collect();
                if missing.is_empty() {
                    (true, "answer is valid JSON with required keys".to_string())
                } else {
                    (
                        false,
                        format!("answer JSON is missing keys: {}", missing.join(", ")),
                    )
                }
            }
            Ok(_) => (false, "answer is not a JSON object".to_string()),
            Err(error) => (false, format!("answer is not valid JSON: {error}")),
        },
        Verifier::Numeric {
            expected,
            tolerance,
        } => match answer.trim().parse::<f64>() {
            Ok(value) if value.is_finite() && (value - expected).abs() <= *tolerance => {
                (true, "answer is within numeric tolerance".to_string())
            }
            Ok(value) if value.is_finite() => (
                false,
                format!("answer {value} is outside tolerance for {expected}"),
            ),
            _ => (false, "answer is not a finite number".to_string()),
        },
    };
    Ok(VerifierVerdict {
        accepted,
        detail,
        proof_record: None,
    })
}

fn verify_by_action(
    workbench: &mut Workbench,
    action: &str,
    answer: &str,
    managed: &mut ManagedWorkspace,
    grant: bool,
) -> Result<VerifierVerdict> {
    managed.write("candidate.txt", answer)?;
    let options = RunOptions {
        cache: false,
        grant,
        ..RunOptions::default()
    };
    let summary = workbench.run_action(action, options)?;
    let proof_record = summary.proof.map(|proof| proof.record);
    let detail = if summary.ok {
        format!("verifier action {action} passed")
    } else {
        let reason = summary
            .error
            .unwrap_or_else(|| format!("exit {}", summary.exit_code.unwrap_or(1)));
        format!("verifier action {action} failed: {reason}")
    };
    Ok(VerifierVerdict {
        accepted: summary.ok,
        detail,
        proof_record,
    })
}
