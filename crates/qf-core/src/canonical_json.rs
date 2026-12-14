use crate::crypto::sha256_hex;
use crate::error::{QfError, QfResult};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Serializes any JSON-serializable value into deterministic sorted-key canonical JSON bytes.
pub fn to_canonical_json_string<T: Serialize>(value: &T) -> QfResult<String> {
    let val = serde_json::to_value(value)
        .map_err(|e| QfError::config_invalid(format!("canonical json encode: {e}")))?;
    let mut out = String::new();
    write_canonical_value(&val, &mut out);
    Ok(out)
}

/// Computes SHA-256 over the canonical sorted-key JSON encoding of `value`.
pub fn canonical_json_sha256<T: Serialize>(value: &T) -> QfResult<String> {
    let s = to_canonical_json_string(value)?;
    Ok(sha256_hex(s.as_bytes()))
}

fn write_canonical_value(val: &Value, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            let escaped = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
            out.push_str(&escaped);
        }
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let k_esc = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                out.push_str(&k_esc);
                out.push(':');
                write_canonical_value(v, out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_is_key_order_independent() {
        let a: Value = serde_json::json!({"z": 1, "a": {"y": true, "x": "ok"}});
        let b: Value = serde_json::json!({"a": {"x": "ok", "y": true}, "z": 1});
        assert_eq!(
            to_canonical_json_string(&a).unwrap(),
            to_canonical_json_string(&b).unwrap()
        );
        assert_eq!(
            canonical_json_sha256(&a).unwrap(),
            canonical_json_sha256(&b).unwrap()
        );
    }
}
