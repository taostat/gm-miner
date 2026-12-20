//! RFC 8785 canonical JSON.
//!
//! Phala's ACI documents and the `KubeTEE` keyset are hashed or signed over
//! the JCS form. They hold strings, integers, booleans and null, so numbers
//! are limited to integers JavaScript represents exactly; any other number
//! is rejected rather than risk a serialization that differs from
//! ECMAScript's.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// The JCS form of `value`.
///
/// # Errors
///
/// Returns the offending number when `value` holds a fraction or an integer
/// outside JavaScript's safe range.
pub fn canonical(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write(value, &mut out)?;
    Ok(out)
}

/// `sha256:<hex>` over the JCS form of `value`.
///
/// # Errors
///
/// As [`canonical`].
pub fn digest(value: &Value) -> Result<String, String> {
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(canonical(value)?.as_bytes()))
    ))
}

fn write(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => out.push_str(&integer(number)?),
        Value::String(text) => out.push_str(&jcs_string(text)),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write(item, out)?;
            }
            out.push(']');
        }
        Value::Object(fields) => {
            let mut fields = fields.iter().collect::<Vec<_>>();
            fields.sort_unstable_by(|(left, _), (right, _)| {
                left.encode_utf16().cmp(right.encode_utf16())
            });
            out.push('{');
            for (index, (key, item)) in fields.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&jcs_string(key));
                out.push(':');
                write(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The JCS form of a string.
pub(crate) fn jcs_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn integer(number: &serde_json::Number) -> Result<String, String> {
    if let Some(value) = number.as_u64() {
        if value <= MAX_SAFE_INTEGER {
            return Ok(value.to_string());
        }
    } else if let Some(value) = number.as_i64() {
        if value.unsigned_abs() <= MAX_SAFE_INTEGER {
            return Ok(value.to_string());
        }
    }
    Err(format!("number {number} has no exact canonical form"))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test values fail the test")]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keys_sort_and_scalars_serialize_compactly() {
        let value = json!({"b": [1, true, null], "a": {"d": "x\n", "c": -2}});
        assert_eq!(
            canonical(&value).unwrap(),
            r#"{"a":{"c":-2,"d":"x\n"},"b":[1,true,null]}"#
        );
    }

    #[test]
    fn keys_sort_by_utf16_code_units() {
        let value = json!({"\u{10000}": 1, "\u{e000}": 2});
        assert_eq!(
            canonical(&value).unwrap(),
            "{\"\u{10000}\":1,\"\u{e000}\":2}"
        );
    }

    #[test]
    fn inexact_numbers_are_rejected() {
        assert!(canonical(&json!(1.5)).is_err());
        assert!(canonical(&json!(MAX_SAFE_INTEGER + 1)).is_err());
        assert!(canonical(&json!(-(1_i64 << 53))).is_err());
        assert_eq!(
            canonical(&json!(MAX_SAFE_INTEGER)).unwrap(),
            "9007199254740991"
        );
    }
}
