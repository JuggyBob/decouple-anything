#![forbid(unsafe_code)]

//! Strict schemas: closed objects, typed identifiers and sealed envelopes.

use crate::contracts::envelope::ResultEnvelope;
use crate::contracts::mcp::{MCP_TOOLS, PromptContract, ResourceContract, ServerCapabilitiesContract};
use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../../docs/contracts/mcp-tools.json");

const ENVELOPE_REQUIRED: [&str; 15] = [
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

#[test]
fn every_tool_input_and_output_schema_is_a_closed_object() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("tool name");
        for (kind, schema) in [("input", &tool["inputSchema"]), ("output", &tool["outputSchema"])] {
            assert_eq!(schema["type"].as_str(), Some("object"), "{name} {kind} root");
            assert_eq!(
                schema["additionalProperties"].as_bool(),
                Some(false),
                "{name} {kind} allows unknown fields"
            );
        }
    }
}

#[test]
fn tool_schema_titles_match_the_frozen_contract_definitions() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    for (index, tool) in frozen["tools"].as_array().expect("tools").iter().enumerate() {
        let definition = &MCP_TOOLS[index];
        assert_eq!(
            tool["inputSchema"]["title"].as_str(),
            Some(definition.input_schema_title)
        );
        assert_eq!(
            tool["outputSchema"]["title"].as_str(),
            Some(definition.output_schema_title)
        );
        let required = tool["outputSchema"]["required"].as_array().expect("required");
        let fields: Vec<&str> = required
            .iter()
            .map(|value| value.as_str().expect("string"))
            .collect();
        assert_eq!(fields, ENVELOPE_REQUIRED, "{} envelope drift", definition.name);
    }
}

#[test]
fn typed_params_and_content_ids_are_constrained() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("tool name");
        let input = &tool["inputSchema"];
        if let Some(session) = input["properties"]["sessionId"].as_object() {
            assert_eq!(session["minLength"].as_i64(), Some(16), "{name} sessionId");
            assert_eq!(session["maxLength"].as_i64(), Some(128), "{name} sessionId");
        }
        for (key, property) in input["properties"].as_object().expect("properties") {
            if key.contains("ContentId") {
                assert_eq!(
                    property["pattern"].as_str(),
                    Some(r"^sha256:[a-f0-9]{64}$"),
                    "{name}.{key} content id pattern"
                );
            }
        }
        let errors = &tool["outputSchema"]["properties"]["errors"]["items"]["properties"];
        assert_eq!(errors["code"]["type"].as_str(), Some("string"), "{name}");
        assert_eq!(errors["retryable"]["const"].as_bool(), Some(false), "{name}");
    }
}

#[test]
fn serde_rejects_unknown_fields_on_frozen_strict_types() {
    let capabilities = r#"{"toolsListChanged":true,"promptsListChanged":true,"resourcesSubscribe":false,"resourcesListChanged":true,"extra":1}"#;
    assert!(serde_json::from_str::<ServerCapabilitiesContract>(capabilities).is_err());
    let resource = r#"{"uri":"decouple://status","name":"status","title":"Canonical status","description":"x","mimeType":"application/json","extra":1}"#;
    assert!(serde_json::from_str::<ResourceContract>(resource).is_err());
    let prompt = r#"{"name":"decouple_start","title":"t","description":"d","text":"x","extra":1}"#;
    assert!(serde_json::from_str::<PromptContract>(prompt).is_err());
}

#[test]
fn strict_envelope_deserializes_valid_results_and_rejects_drift() {
    let valid = r#"{
        "contractVersion":"v1.0.0","layer":"cli","verdict":"DECOUPLED","exitCode":0,
        "status":"DECOUPLED","confidence":"high",
        "honesty":{"scope":"same on 3 recorded cases, not globally","recordedCases":3},
        "unverified":[],"data":null,"errors":[],"taintBlocked":false,
        "requiresFreshSession":false,"approvalToken":null,"posted":false,"truncated":false
    }"#;
    let envelope: ResultEnvelope<()> = serde_json::from_str(valid).expect("valid envelope");
    assert_eq!(envelope.layer.as_str(), "cli");
    assert_eq!(envelope.verdict, "DECOUPLED");
    assert_eq!(envelope.exit_code, 0);
    assert!(!envelope.posted);
    assert!(envelope.honesty.scope == "same on 3 recorded cases, not globally");

    let extra = valid.replace("\"truncated\":false", "\"truncated\":false,\"approved\":true");
    assert!(serde_json::from_str::<ResultEnvelope<()>>(&extra).is_err());
    let bad_layer = valid.replace("\"layer\":\"cli\"", "\"layer\":\"bogus\"");
    assert!(serde_json::from_str::<ResultEnvelope<()>>(&bad_layer).is_err());
    let bad_scope = valid.replace("same on 3 recorded cases, not globally", "same on 03 recorded cases, not globally");
    let drifted: ResultEnvelope<()> = serde_json::from_str(&bad_scope).expect("wire value accepted");
    assert!(!drifted.honesty.is_valid(), "drifted scope must fail closed");
}
