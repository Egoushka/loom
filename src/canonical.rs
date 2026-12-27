//! RFC 8785-compatible canonical JSON for action keys and tree digests.
//!
//! Key and tree documents contain only strings, booleans, arrays, objects,
//! and integers, so this writer matches Keel's Python canonicalizer on every
//! field used by the contract. Floating-point handling stays close to the
//! RFC 8785/ECMAScript form for completeness.

use crate::error::{Error, Result};
use serde_json::{Number, Value};
use weft::hash::sha256_hex;

pub fn canonical_json(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// `sha256:<hex>` of raw bytes, the reference form used across records.
pub fn sha256_ref(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Digest of a value's canonical JSON.
pub fn digest(value: &Value) -> Result<String> {
    Ok(sha256_ref(canonical_json(value)?.as_bytes()))
}

fn write_value(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&format_number(number)?),
        Value::String(text) => {
            out.push_str(&serde_json::to_string(text).map_err(Error::Json)?);
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).map_err(Error::Json)?);
                out.push(':');
                write_value(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn format_number(number: &Number) -> Result<String> {
    if let Some(value) = number.as_i64() {
        return Ok(value.to_string());
    }
    if let Some(value) = number.as_u64() {
        return Ok(value.to_string());
    }
    let value = number
        .as_f64()
        .ok_or_else(|| Error::Invalid("JSON number is not finite".into()))?;
    if !value.is_finite() {
        return Err(Error::Invalid("JSON number is not finite".into()));
    }
    if value == 0.0 {
        return Ok("0".into());
    }
    let magnitude = value.abs();
    if (1e-6..1e21).contains(&magnitude) {
        let mut text = format!("{value}");
        if let Some(stripped) = text.strip_suffix(".0") {
            text = stripped.to_string();
        }
        return Ok(text);
    }
    let text = format!("{value:e}");
    let Some((mantissa, exponent)) = text.split_once('e') else {
        return Ok(text);
    };
    let exponent_value: i32 = exponent
        .parse()
        .map_err(|_| Error::Invalid(format!("invalid exponent in {text}")))?;
    let sign = if exponent_value >= 0 { "+" } else { "-" };
    Ok(format!("{mantissa}e{sign}{}", exponent_value.abs()))
}
