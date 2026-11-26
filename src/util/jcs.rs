#![forbid(unsafe_code)]

//! RFC 8785 JSON Canonicalization Scheme (JCS) helpers.
//!
//! Objects are sorted by UTF-16 code units, whitespace is removed, numbers use
//! the ECMAScript shortest form for the finite values emitted by this product,
//! and strings use the minimal JSON escaping required by RFC 8785.

use serde::Serialize;
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

use crate::error::JcsError;

/// Lowercase hexadecimal SHA-256 of the supplied bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Serialize any serializable value to RFC 8785 canonical JSON bytes-as-text.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let value = serde_json::to_value(value).map_err(|error| JcsError::Unsupported {
        reason: error.to_string(),
    })?;
    canonical_json_value(&value)
}

/// Canonicalize an already-parsed JSON value.
pub fn canonical_json_value(value: &Value) -> Result<String, JcsError> {
    match value {
        Value::Null => Ok("null".to_owned()),
        Value::Bool(true) => Ok("true".to_owned()),
        Value::Bool(false) => Ok("false".to_owned()),
        Value::Number(number) => canonical_number(number),
        Value::String(text) => Ok(escape_jcs_string(text)),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json_value(item)?);
            }
            out.push(']');
            Ok(out)
        }
        Value::Object(map) => canonical_object(map),
    }
}

fn canonical_object(map: &Map<String, Value>) -> Result<String, JcsError> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by(|left, right| compare_utf16(left.as_str(), right.as_str()));
    let mut out = String::from("{");
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&escape_jcs_string(key));
        out.push(':');
        let value = map.get(*key).ok_or_else(|| JcsError::Unsupported {
            reason: "missing map key".to_owned(),
        })?;
        out.push_str(&canonical_json_value(value)?);
    }
    out.push('}');
    Ok(out)
}

/// Compare two strings by UTF-16 code units, as required by RFC 8785 section 3.2.2.3.
fn compare_utf16(left: &str, right: &str) -> Ordering {
    let mut left_units = left.encode_utf16();
    let mut right_units = right.encode_utf16();
    loop {
        match (left_units.next(), right_units.next()) {
            (Some(a), Some(b)) => match a.cmp(&b) {
                Ordering::Equal => continue,
                unequal => return unequal,
            },
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
    }
}

fn canonical_number(number: &Number) -> Result<String, JcsError> {
    if let Some(integer) = number.as_i64() {
        return Ok(integer.to_string());
    }
    if let Some(unsigned) = number.as_u64() {
        return Ok(unsigned.to_string());
    }
    if let Some(float) = number.as_f64() {
        if !float.is_finite() {
            return Err(JcsError::NonFiniteNumber {
                value: float.to_string(),
            });
        }
        if float == 0.0 {
            return Ok("0".to_owned());
        }
        if float.fract() == 0.0 && float.abs() < 1e21 {
            return Ok(format!("{float:.0}"));
        }
        return Ok(float.to_string());
    }
    Err(JcsError::Unsupported {
        reason: "number is not representable".to_owned(),
    })
}

/// Minimal RFC 8785 string escaping: quote, reverse solidus and C0 controls only.
pub fn escape_jcs_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// SHA-256 of the RFC 8785 canonical form of a serializable value.
pub fn canonical_sha256_hex<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let canonical = canonical_json(value)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// One executed verification command, as recorded in a handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceCommand {
    pub command: String,
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
    #[serde(rename = "logBytes")]
    pub log_bytes: u64,
    #[serde(rename = "logPath")]
    pub log_path: String,
}

/// SHA-256 over `{ "commands": [ { command, exitCode, logBytes, logPath }, ... ] }`.
///
/// The JSON is canonicalized with RFC 8785 JCS before hashing; object keys are
/// sorted as `command`, `exitCode`, `logBytes`, `logPath` (and `commands` at the
/// top level), with no whitespace.
pub fn evidence_fingerprint(commands: &[EvidenceCommand]) -> Result<String, JcsError> {
    let wrapper = EvidenceCommands { commands };
    canonical_sha256_hex(&wrapper)
}

#[derive(Serialize)]
struct EvidenceCommands<'a> {
    commands: &'a [EvidenceCommand],
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn key_order_is_utf16_sorted_and_compact() {
        let mut map = BTreeMap::new();
        map.insert("b", 2);
        map.insert("a", 1);
        let value = serde_json::to_value(map).expect("serialize map");
        assert_eq!(
            canonical_json_value(&value).expect("canonicalize"),
            "{\"a\":1,\"b\":2}"
        );
    }

    #[test]
    fn strings_use_minimal_escaping() {
        assert_eq!(escape_jcs_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    #[test]
    fn known_sha256_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn evidence_fingerprint_is_deterministic() {
        let commands = vec![EvidenceCommand {
            command: "git rev-parse HEAD".to_owned(),
            exit_code: 0,
            log_bytes: 42,
            log_path: "reports/config-core/w1a/git.log".to_owned(),
        }];
        let first = evidence_fingerprint(&commands).expect("first fingerprint");
        let second = evidence_fingerprint(&commands).expect("second fingerprint");
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
    }

    #[test]
    fn recorded_runner_fingerprint_matches_rust_jcs() {
        let runner = "& 'reports/config-core/w1a/run-verification.ps1'";
        let commands = vec![
            EvidenceCommand {
                command: runner.to_owned(),
                exit_code: 0,
                log_bytes: 1887,
                log_path: "reports/config-core/w1a/input-hashes.txt".to_owned(),
            },
            EvidenceCommand {
                command: runner.to_owned(),
                exit_code: 0,
                log_bytes: 385,
                log_path: "reports/config-core/w1a/cargo-fmt-apply.log".to_owned(),
            },
            EvidenceCommand {
                command: runner.to_owned(),
                exit_code: 0,
                log_bytes: 396,
                log_path: "reports/config-core/w1a/cargo-fmt-check.log".to_owned(),
            },
            EvidenceCommand {
                command: runner.to_owned(),
                exit_code: 0,
                log_bytes: 603,
                log_path: "reports/config-core/w1a/cargo-check-lib.log".to_owned(),
            },
            EvidenceCommand {
                command: runner.to_owned(),
                exit_code: 0,
                log_bytes: 619,
                log_path: "reports/config-core/w1a/cargo-clippy-lib.log".to_owned(),
            },
            EvidenceCommand {
                command: runner.to_owned(),
                exit_code: 0,
                log_bytes: 2718,
                log_path: "reports/config-core/w1a/cargo-test-lib.log".to_owned(),
            },
        ];
        assert_eq!(
            evidence_fingerprint(&commands).expect("fingerprint"),
            "3f742964b888d3475e8271b28ce8a055e0c0746050d5a710893d14a650917b3b"
        );
    }
}
