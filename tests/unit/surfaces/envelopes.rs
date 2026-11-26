#![forbid(unsafe_code)]

//! Object-root result envelope shared by CLI JSON and MCP structuredContent.

use serde_json::Value;

const ENVELOPE: &str = include_str!("../../../contracts/result-envelope.schema.json");
const MCP_TOOLS: &str = include_str!("../../../docs/contracts/mcp-tools.json");
const VOCAB: &str = include_str!("../../../contracts/status-vocabulary.json");

const REQUIRED: [&str; 15] = [
    "contractVersion",
    "layer",
    "verdict",
    "exitCode",
    "status",
    "confidence",
    "honesty",
    "unverified",
    "data",
    "errors",
    "taintBlocked",
    "requiresFreshSession",
    "approvalToken",
    "posted",
    "truncated",
];

fn strings_of(items: &[Value]) -> Vec<String> {
    items
        .iter()
        .map(|item| item.as_str().expect("string entry").to_owned())
        .collect()
}

fn strings(value: &Value) -> Vec<String> {
    strings_of(value.as_array().expect("string array"))
}

fn whole_words(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|token| !token.is_empty())
        .collect()
}

#[test]
fn envelope_is_an_object_root_with_exactly_the_frozen_required_fields() {
    let frozen: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    assert_eq!(frozen.get("type").and_then(Value::as_str), Some("object"));
    assert_eq!(
        frozen.get("additionalProperties").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        strings(frozen.get("required").expect("required array")),
        REQUIRED
    );
    let properties = frozen.get("properties").expect("properties object");
    for field in REQUIRED {
        assert!(properties.get(field).is_some(), "missing {field}");
    }
}

#[test]
fn approval_token_is_null_posted_is_false_and_taint_fields_are_boolean() {
    let frozen: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    let properties = frozen.get("properties").expect("properties object");
    assert_eq!(
        properties.get("approvalToken").and_then(|v| v.get("type")).and_then(Value::as_str),
        Some("null")
    );
    assert_eq!(
        properties.get("posted").and_then(|v| v.get("const")).and_then(Value::as_bool),
        Some(false)
    );
    for field in ["taintBlocked", "requiresFreshSession", "truncated"] {
        assert_eq!(
            properties.get(field).and_then(|v| v.get("type")).and_then(Value::as_str),
            Some("boolean"),
            "{field} must be boolean"
        );
    }
    let layers = strings_of(properties["layer"]["enum"].as_array().expect("layer enum"));
    assert_eq!(layers, vec!["cli", "parity", "perf", "gate"]);
    let error = &frozen["$defs"]["ErrorRecord"]["properties"];
    assert_eq!(error["code"]["pattern"].as_str(), Some(r"^[A-Z][A-Z0-9_]*$"));
    assert_eq!(error["retryable"]["const"].as_bool(), Some(false));
}

#[test]
fn every_tool_output_schema_uses_the_same_object_root_envelope() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tools = frozen.get("tools").and_then(Value::as_array).expect("tools array");
    assert_eq!(tools.len(), 16);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let output = tool.get("outputSchema").expect("output schema");
        assert_eq!(output["type"].as_str(), Some("object"), "{name}");
        assert_eq!(output["additionalProperties"].as_bool(), Some(false), "{name}");
        assert_eq!(
            strings_of(output["required"].as_array().expect("required")),
            REQUIRED,
            "{name} envelope fields drifted"
        );
        assert_eq!(output["properties"]["approvalToken"]["type"].as_str(), Some("null"), "{name}");
        assert_eq!(output["properties"]["posted"]["const"].as_bool(), Some(false), "{name}");
        assert_eq!(
            output["properties"]["errors"]["items"]["properties"]["retryable"]["const"].as_bool(),
            Some(false),
            "{name} error record must not be retryable"
        );
    }
}

#[test]
fn user_facing_contract_text_never_standalone_claims_forbidden_words() {
    let vocab: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    let forbidden = strings_of(vocab["forbiddenUserFacingStandaloneClaims"].as_array().expect("claims"));
    assert_eq!(
        forbidden,
        vec!["success", "pass", "ok", "green", "verified", "likely"]
    );
    for document in [ENVELOPE, MCP_TOOLS] {
        let words = whole_words(document);
        for word in &forbidden {
            assert!(
                !words.contains(&word.as_str()),
                "standalone forbidden claim {word} in frozen contract"
            );
        }
    }
}
