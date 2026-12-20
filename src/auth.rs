//! Optional daemon authentication token loading and constant-time comparison.
//!
//! Resolution order: explicit `--token-file`, `LOOM_TOKEN_FILE`, then
//! `LOOM_TOKEN`. A trailing newline is stripped from token files. Token
//! values are never logged or included in errors.

use crate::error::{Error, Result};
use std::env;
use std::fs;
use std::path::Path;
use weft::hash::sha256_hex;

pub fn load_token(explicit: Option<&Path>) -> Result<Option<String>> {
    if let Some(path) = explicit {
        return read_token_file(path).map(Some);
    }
    if let Some(path) = env::var_os("LOOM_TOKEN_FILE") {
        return read_token_file(Path::new(&path)).map(Some);
    }
    if let Some(token) = env::var_os("LOOM_TOKEN") {
        let token = token
            .to_string_lossy()
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if token.is_empty() {
            return Err(Error::Invalid("LOOM_TOKEN must not be empty".into()));
        }
        return Ok(Some(token));
    }
    Ok(None)
}

fn read_token_file(path: &Path) -> Result<String> {
    let text = fs::read_to_string(path).map_err(|error| {
        Error::Invalid(format!(
            "cannot read token file {}: {}",
            path.display(),
            error.kind()
        ))
    })?;
    let token = text.trim_end_matches(['\r', '\n']).to_string();
    if token.is_empty() {
        return Err(Error::Invalid(format!(
            "token file {} is empty",
            path.display()
        )));
    }
    Ok(token)
}

/// Compare two tokens without data-dependent byte comparisons. Lengths are
/// hidden by comparing SHA-256 digests.
pub fn token_matches(expected: &str, supplied: Option<&str>) -> bool {
    let Some(supplied) = supplied else {
        return false;
    };
    let expected = sha256_hex(expected.as_bytes());
    let supplied = sha256_hex(supplied.as_bytes());
    let mut difference = 0u8;
    for (left, right) in expected.bytes().zip(supplied.bytes()) {
        difference |= left ^ right;
    }
    difference == 0
}
