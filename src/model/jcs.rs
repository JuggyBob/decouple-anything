#![forbid(unsafe_code)]

//! RFC 8785 JSON Canonicalization Scheme (JCS) over `serde_json::Value`.
//!
//! JCS orders object members by their UTF-16 code units, emits arrays in
//! insertion order, uses the shortest round-trippable number form, escapes
//! strings with the JSON minimal escaping rules and rejects non-finite
//! numbers. SHA-256 over these bytes is the only product hash.
//!
//! API references:
//! - <https://docs.rs/serde_json/1.0.154/serde_json/value/enum.Value.html>
//! - <https://docs.rs/sha2/0.11.2/sha2/> (`Sha256`, `Digest`)

use serde::Serialize;
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};

use crate::contracts::hash_chain::ContentId;
use crate::model::error::ModelError;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Canonical RFC 8785 JSON text for any serializable value.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, ModelError> {
    let json = serde_json::to_value(value)?;
    let mut output = String::new();
    write_value(&json, &mut output)?;
    Ok(output)
}

/// UTF-8 bytes of the RFC 8785 canonical form.
pub fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ModelError> {
    Ok(canonical_json(value)?.into_bytes())
}

/// Lowercase hex SHA-256 digest, without the `sha256:` prefix.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest.iter() {
        output.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        output.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Integrity checksum: lowercase hex SHA-256 over canonical JSON.
pub fn integrity_checksum<T: Serialize>(value: &T) -> Result<String, ModelError> {
    Ok(sha256_hex(&canonical_bytes(value)?))
}

/// Content ID of a value: `sha256:` plus the hex SHA-256 of its canonical JSON.
pub fn content_id_of<T: Serialize>(value: &T) -> Result<ContentId, ModelError> {
    parse_content_id(integrity_checksum(value)?)
}

/// Content ID of a stage, excluding its own `contentId` and any derived
/// `integrityChecksum` member so the identifier is stable and self-referential
/// hashes are impossible.
pub fn content_id_without_self<T: Serialize>(value: &T) -> Result<ContentId, ModelError> {
    parse_content_id(checksum_without_self(value)?)
}

/// Hex SHA-256 excluding `contentId` and `integrityChecksum` at the root.
pub fn checksum_without_self<T: Serialize>(value: &T) -> Result<String, ModelError> {
    let mut json = serde_json::to_value(value)?;
    if let Some(object) = json.as_object_mut() {
        object.remove("contentId");
        object.remove("integrityChecksum");
    }
    let mut output = String::new();
    write_value(&json, &mut output)?;
    Ok(sha256_hex(output.as_bytes()))
}

fn parse_content_id(hex: String) -> Result<ContentId, ModelError> {
    ContentId::new(format!("sha256:{hex}")).map_err(|_| ModelError::InvalidContentId)
}

fn write_value(value: &Value, output: &mut String) -> Result<(), ModelError> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => output.push_str(&canonical_number(number)?),
        Value::String(text) => write_string(text, output),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_value(item, output)?;
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by_key(|key| utf16_key(key));
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_string(key, output);
                output.push(':');
                let child = map
                    .get(*key)
                    .ok_or(ModelError::InvalidStructure("object key"))?;
                write_value(child, output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

fn utf16_key(key: &str) -> Vec<u16> {
    key.encode_utf16().collect()
}

fn write_string(text: &str, output: &mut String) {
    output.push('"');
    for character in text.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{09}' => output.push_str("\\t"),
            '\u{0a}' => output.push_str("\\n"),
            '\u{0c}' => output.push_str("\\f"),
            '\u{0d}' => output.push_str("\\r"),
            character if (character as u32) < 0x20 => {
                output.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => output.push(character),
        }
    }
    output.push('"');
}

fn canonical_number(number: &Number) -> Result<String, ModelError> {
    if let Some(integer) = number.as_i64() {
        return Ok(integer.to_string());
    }
    if let Some(unsigned) = number.as_u64() {
        return Ok(unsigned.to_string());
    }
    let float = number.as_f64().ok_or(ModelError::UnsupportedNumber)?;
    if !float.is_finite() {
        return Err(ModelError::NonFiniteNumber);
    }
    if float == 0.0 {
        return Ok("0".to_owned());
    }
    if float.fract() == 0.0 && float.abs() < 1e21 {
        return Ok(format!("{float:.0}"));
    }
    let text = float.to_string();
    if let Some(position) = text.find('e') {
        let (mantissa, exponent) = text.split_at(position);
        let digits = &exponent[1..];
        if let Some(negative) = digits.strip_prefix('-') {
            return Ok(format!("{mantissa}e-{negative}"));
        }
        return Ok(format!("{mantissa}e+{digits}"));
    }
    Ok(text)
}
