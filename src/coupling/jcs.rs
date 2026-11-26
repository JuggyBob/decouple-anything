#![forbid(unsafe_code)]

//! RFC 8785 JCS canonicalization restricted to the JSON subset emitted by the
//! analysis stage (strings, booleans, integers, null, arrays, objects).
//! Floating-point numbers are rejected rather than approximated, which keeps
//! content identifiers honest and reproducible.

use crate::contracts::ContentId;
use sha2::{Digest, Sha256};

/// Serialize a string exactly as required by RFC 8785 §3.2.2.2.
fn write_canonical_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                output.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => output.push(other),
        }
    }
    output.push('"');
}

/// JCS orders object properties by their UTF-16 code units.
fn utf16_key(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

fn write_canonical_value(output: &mut String, value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::Null => output.push_str("null"),
        serde_json::Value::Bool(true) => output.push_str("true"),
        serde_json::Value::Bool(false) => output.push_str("false"),
        serde_json::Value::String(text) => write_canonical_string(output, text),
        serde_json::Value::Number(number) => {
            if let Some(integer) = number.as_u64() {
                output.push_str(&integer.to_string());
            } else if let Some(integer) = number.as_i64() {
                output.push_str(&integer.to_string());
            } else {
                return Err(
                    "non-integer JSON numbers are not permitted in canonical analysis data"
                        .to_owned(),
                );
            }
        }
        serde_json::Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical_value(output, item)?;
            }
            output.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by_key(|left| utf16_key(left));
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical_string(output, key);
                output.push(':');
                write_canonical_value(output, &map[*key])?;
            }
            output.push('}');
        }
    }
    Ok(())
}

/// Produce the RFC 8785 JCS serialization of a JSON value.
pub fn canonicalize(value: &serde_json::Value) -> Result<String, String> {
    let mut output = String::new();
    write_canonical_value(&mut output, value)?;
    Ok(output)
}

/// SHA-256 content ID over the RFC 8785 JCS form of a JSON value.
pub fn content_id(value: &serde_json::Value) -> Result<ContentId, String> {
    let canonical = canonicalize(value)?;
    Ok(content_id_bytes(canonical.as_bytes()))
}

/// SHA-256 content ID over raw bytes (used for source file manifests).
pub fn content_id_bytes(bytes: &[u8]) -> ContentId {
    let digest = Sha256::digest(bytes);
    let encoded = hex::encode(digest);
    let mut value = String::with_capacity(encoded.len() + 7);
    value.push_str("sha256:");
    value.push_str(&encoded);
    // `hex::encode` of a 32-byte digest is always 64 lowercase hex characters.
    ContentId::new(value).expect("sha256 digest always forms a valid content ID")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_object_keys_and_control_characters() {
        let value = serde_json::json!({"b": 1, "a": "x\n\"y"});
        assert_eq!(
            canonicalize(&value).unwrap(),
            "{\"a\":\"x\\n\\\"y\",\"b\":1}"
        );
    }

    #[test]
    fn rejects_non_integer_numbers() {
        let value = serde_json::json!({"x": 1.5});
        assert!(canonicalize(&value).is_err());
    }

    #[test]
    fn content_id_is_stable_and_valid() {
        let value = serde_json::json!({"a": [1, 2, null, true]});
        let first = content_id(&value).unwrap();
        let second = content_id(&value).unwrap();
        assert_eq!(first, second);
        assert!(crate::contracts::hash_chain::is_valid(first.as_str()));
    }
}
