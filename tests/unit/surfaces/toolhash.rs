#![forbid(unsafe_code)]

//! Tool-definition JCS hash contract and fail-closed refusal semantics.
//!
//! The signed-manifest equality test belongs to `contract-tests`; this suite
//! independently locks the canonicalisation inputs and the refusal decisions
//! at startup and before every `tools/call`.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const MCP_TOOLS: &str = include_str!("../../../docs/contracts/mcp-tools.json");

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

/// RFC 8785 JCS canonical serialisation for the JSON subset used by the
/// frozen tool definitions: sorted object keys, no whitespace, minimal
/// string escaping via serde_json.
fn canonical(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).expect("string escape"),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(entries) => {
            let mut keys: Vec<&String> = entries.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("key escape"),
                        canonical(&entries[*key])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn digest(value: &Value) -> String {
    let bytes = canonical(value).into_bytes();
    hex::encode(Sha256::digest(&bytes))
}

fn tool_hash_input(tool: &Value) -> Value {
    let mut object = Map::new();
    for key in HASHED_KEYS {
        object.insert(
            key.to_owned(),
            tool.get(key).unwrap_or_else(|| panic!("missing hashed field {key}")).clone(),
        );
    }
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
fn hashed_input_set_is_exactly_the_frozen_six_fields() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 16);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let input = tool_hash_input(tool);
        let object = input.as_object().expect("hash input object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected_hash_keys = HASHED_KEYS.to_vec();
        expected_hash_keys.sort_unstable();
        assert_eq!(keys, expected_hash_keys, "{name} hash input drifted");
        let annotations = object["annotations"].as_object().expect("annotations object");
        let mut annotation_keys: Vec<&str> = annotations.keys().map(String::as_str).collect();
        annotation_keys.sort_unstable();
        let mut expected_annotation_keys = ANNOTATION_KEYS.to_vec();
        expected_annotation_keys.sort_unstable();
        assert_eq!(annotation_keys, expected_annotation_keys, "{name} annotations drifted");
    }
}

#[test]
fn ordered_tool_definitions_hash_to_a_stable_lowercase_digest() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    let ordered: Vec<Value> = tools.iter().map(tool_hash_input).collect();
    let first = digest(&Value::Array(ordered.clone()));
    assert!(well_formed(&first));
    assert_eq!(first, digest(&Value::Array(ordered.clone())));
    let mut reversed = ordered;
    reversed.reverse();
    assert_ne!(first, digest(&Value::Array(reversed)), "registration order is hashed");
}

#[test]
fn startup_and_call_dispatch_refuse_missing_malformed_and_mismatched_digests() {
    let expected = "a".repeat(64);
    assert_eq!(startup(&expected, Some(&expected)), Decision::Allow);
    assert_eq!(before_call(&expected, Some(&expected)), Decision::Allow);
    assert_eq!(startup(&expected, None), Decision::RefuseStartup);
    assert_eq!(before_call(&expected, None), Decision::RefuseCallAndHalt);
    assert_eq!(startup(&expected, Some("deadbeef")), Decision::RefuseStartup);
    assert_eq!(
        before_call(&expected, Some(&expected.to_uppercase())),
        Decision::RefuseCallAndHalt
    );
    assert_eq!(
        before_call(&expected, Some(&format!("{}0", "a".repeat(63)))),
        Decision::RefuseCallAndHalt
    );
    assert_eq!(
        before_call(&expected, Some(&format!("{}f", "a".repeat(64)))),
        Decision::RefuseCallAndHalt
    );
}

#[test]
fn signed_manifest_when_present_is_a_single_well_formed_sha256_line() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../security/tool-manifest.sha256"
    );
    if let Ok(text) = std::fs::read_to_string(path) {
        let line = text.lines().next().expect("manifest line");
        let value = line.strip_prefix("sha256:").expect("sha256 prefix");
        assert!(well_formed(value));
        assert_eq!(text.lines().count(), 1);
    }
}
