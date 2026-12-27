//! Float rounding for everything that gets signed.

use serde_json::Value;

/// Rounds to six decimals before a number is signed.
pub fn round_signed_number(raw: f64) -> f64 {
    if !raw.is_finite() {
        return raw;
    }
    let rounded = (raw * 1_000_000.0).round() / 1_000_000.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

pub fn normalize_signed_numbers(value: &mut Value) {
    match value {
        Value::Number(number) => {
            if number.is_f64() {
                if let Some(raw) = number.as_f64() {
                    if raw.is_finite() {
                        if let Some(canonical) =
                            serde_json::Number::from_f64(round_signed_number(raw))
                        {
                            *number = canonical;
                        }
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                normalize_signed_numbers(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                normalize_signed_numbers(item);
            }
        }
        _ => {}
    }
}
