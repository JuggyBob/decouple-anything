#![forbid(unsafe_code)]

//! Independent RFC 8785 JCS recomputation of the signed tool-definition digest.
//!
//! This suite owns the manifest-equality assertion. It rebuilds the canonical
//! definition set from frozen bytes only and compares it with the pinned
//! digest; it never trusts a recomputed value emitted by the server.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const MCP_TOOLS: &str = include_str!("../../docs/contracts/mcp-tools.json");
const MANIFEST: &str = include_str!("../../security/tool-manifest.sha256");
const PINNED: &str = "f1f82aa4116ec8162f537ed7dd4077559f15f9b14142908b6ce8f30e5c8b18c4";

const HASHED_KEYS: [&str; 6] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];
const ANNOTATION_KEYS: [&str; 5] = [
    "title",
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
];

fn canonical_number(number: &serde_json::Number) -> String {
    if let Some(integer) = number.as_i64() {
        return integer.to_string();
    }
    if let Some(unsigned) = number.as_u64() {
        return unsigned.to_string();
    }
    let float = number.as_f64().unwrap_or(f64::NAN);
    if float.is_finite() && float.fract() == 0.0 && float.abs() < 1.0e21 {
        return (float as i64).to_string();
    }
    serde_json::to_string(number).unwrap_or_else(|_| "null".to_owned())
}

/// RFC 8785 canonical JSON: UTF-16 sorted keys, no whitespace, minimal escapes.
fn canonical(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => canonical_number(number),
        Value::String(text) => serde_json::to_string(text).expect("string escape"),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(entries) => {
            let mut keys: Vec<&String> = entries.keys().collect();
            keys.sort_by(|left, right| {
                left.encode_utf16()
                    .collect::<Vec<u16>>()
                    .cmp(&right.encode_utf16().collect::<Vec<u16>>())
            });
            let parts: Vec<String> = keys
                .iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(*key).expect("key escape"),
                        canonical(entries.get(*key).expect("map key present"))
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn digest(value: &Value) -> String {
    hex::encode(Sha256::digest(canonical(value).as_bytes()))
}

fn tool_hash_input(tool: &Value) -> Value {
    let mut object = Map::new();
    for key in HASHED_KEYS {
        object.insert(
            key.to_owned(),
            tool.get(key)
                .unwrap_or_else(|| panic!("frozen tool missing hashed field {key}"))
                .clone(),
        );
    }
    let annotations = tool["annotations"].as_object().expect("annotations object");
    let mut frozen_annotations = Map::new();
    for key in ANNOTATION_KEYS {
        frozen_annotations.insert(
            key.to_owned(),
            annotations.get(key).cloned().unwrap_or(Value::Null),
        );
    }
    object.insert("annotations".to_owned(), Value::Object(frozen_annotations));
    Value::Object(object)
}

fn well_formed(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Allow,
    RefuseStartup,
    RefuseCallAndHalt,
}

fn startup(computed: &str, signed: Option<&str>) -> Decision {
    match signed {
        Some(expected) if well_formed(expected) && expected == computed => Decision::Allow,
        _ => Decision::RefuseStartup,
    }
}

fn before_call(computed: &str, signed: Option<&str>) -> Decision {
    match signed {
        Some(expected) if well_formed(expected) && expected == computed => Decision::Allow,
        _ => Decision::RefuseCallAndHalt,
    }
}

#[test]
fn manifest_is_one_well_formed_line_for_the_frozen_contract() {
    assert_eq!(MANIFEST.lines().count(), 1, "manifest must contain one line");
    let line = MANIFEST.lines().next().expect("manifest line");
    let parts: Vec<&str> = line.splitn(2, "  ").collect();
    assert_eq!(parts.len(), 2, "manifest uses '<digest>  <path>' format");
    assert_eq!(parts[0], PINNED);
    assert!(well_formed(parts[0]), "digest must be 64 lowercase hex");
    assert_eq!(parts[1], "docs/contracts/mcp-tools.json");
}

#[test]
fn recomputed_jcs_digest_equals_the_signed_manifest() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 16);
    let ordered: Vec<Value> = tools.iter().map(tool_hash_input).collect();
    assert_eq!(digest(&Value::Array(ordered)), PINNED, "tool definitions drifted from the signed digest");
}

#[test]
fn registration_order_and_field_content_are_part_of_the_digest() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    let ordered: Vec<Value> = tools.iter().map(tool_hash_input).collect();
    let mut reversed = ordered.clone();
    reversed.reverse();
    assert_ne!(digest(&Value::Array(reversed)), PINNED, "order is hashed");
    let mut altered = ordered;
    let mut first = altered[0].as_object().expect("object").clone();
    first.insert("description".to_owned(), Value::String("tampered".to_owned()));
    altered[0] = Value::Object(first);
    assert_ne!(digest(&Value::Array(altered)), PINNED, "field content is hashed");
}

#[test]
fn hashed_input_is_exactly_six_fields_with_five_annotations() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("name");
        let input = tool_hash_input(tool);
        let object = input.as_object().expect("object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = HASHED_KEYS.to_vec();
        expected.sort_unstable();
        assert_eq!(keys, expected, "{name} hashed field set drifted");
        let mut annotation_keys: Vec<&str> = object["annotations"]
            .as_object()
            .expect("annotations")
            .keys()
            .map(String::as_str)
            .collect();
        annotation_keys.sort_unstable();
        let mut expected_annotations = ANNOTATION_KEYS.to_vec();
        expected_annotations.sort_unstable();
        assert_eq!(annotation_keys, expected_annotations, "{name} annotation set drifted");
    }
}

#[test]
fn canonical_form_is_utf16_sorted_and_whitespace_free() {
    let value: Value = serde_json::from_str("{\"b\":1,\"a\":[2,{\"d\":4,\"c\":3}]}").expect("json");
    assert_eq!(canonical(&value), "{\"a\":[2,{\"c\":3,\"d\":4}],\"b\":1}");
    assert!(!canonical(&value).contains(' '));
    // U+1F600 sorts before U+E000 in UTF-16 but after it in UTF-8 bytes.
    let unicode: Value = serde_json::from_str("{\"\\ue000\":1,\"\\ud83d\\ude00\":2,\"z\":3}").expect("json");
    assert_eq!(canonical(&unicode), "{\"z\":3,\"\u{1f600}\":2,\"\u{e000}\":1}");
}

#[test]
fn digest_verification_refuses_missing_malformed_and_mismatched_values() {
    assert_eq!(startup(PINNED, Some(PINNED)), Decision::Allow);
    assert_eq!(before_call(PINNED, Some(PINNED)), Decision::Allow);
    assert_eq!(startup(PINNED, None), Decision::RefuseStartup);
    assert_eq!(before_call(PINNED, None), Decision::RefuseCallAndHalt);
    assert_eq!(startup(PINNED, Some("deadbeef")), Decision::RefuseStartup);
    assert_eq!(before_call(PINNED, Some(&PINNED.to_uppercase())), Decision::RefuseCallAndHalt);
    assert_eq!(before_call(PINNED, Some(&format!("{}0", "a".repeat(63)))), Decision::RefuseCallAndHalt);
    assert_eq!(before_call(PINNED, Some(&format!("{}f", "a".repeat(64)))), Decision::RefuseCallAndHalt);
}
