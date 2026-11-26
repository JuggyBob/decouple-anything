#![forbid(unsafe_code)]

//! Every tool output envelope agrees with the layer vocabulary and the
//! object-root result-envelope schema.

use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../docs/contracts/mcp-tools.json");
const VOCAB: &str = include_str!("../../contracts/status-vocabulary.json");
const ENVELOPE: &str = include_str!("../../contracts/result-envelope.schema.json");

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect()
}

fn expected_layer(name: &str) -> &'static str {
    match name {
        "parity_precheck" | "parity_check" | "parity_postcheck" => "parity",
        "perf_baseline" | "perf_compare" => "perf",
        "gate" => "gate",
        _ => "cli",
    }
}

#[test]
fn tool_output_layers_match_the_cli_mapping() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("name");
        assert_eq!(
            tool["outputSchema"]["properties"]["layer"]["const"].as_str(),
            Some(expected_layer(name)),
            "{name} layer mismatch"
        );
    }
}

#[test]
fn tool_output_verdict_enums_match_the_layer_vocabulary() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let vocab: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("name");
        let layer = expected_layer(name);
        let expected = match layer {
            "parity" => strings(&vocab["parity"]),
            "perf" => strings(&vocab["perf"]),
            "gate" => strings(&vocab["gate"]),
            _ => strings(&vocab["topLevel"]),
        };
        let actual = strings(&tool["outputSchema"]["properties"]["verdict"]["enum"]);
        assert_eq!(actual, expected, "{name} verdict enum drifted for {layer}");
    }
}

#[test]
fn tool_output_required_sets_match_the_result_envelope() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let schema: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    let required = schema["required"].as_array().expect("required");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("name");
        assert_eq!(
            tool["outputSchema"]["required"].as_array().expect("required"),
            required,
            "{name} required set drifted"
        );
    }
}

#[test]
fn export_report_never_posts_and_taint_fields_are_frozen() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let export = frozen["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|t| t["name"] == "export_report")
        .expect("export_report");
    assert_eq!(export["outputSchema"]["properties"]["data"]["properties"]["posted"]["const"].as_bool(), Some(false));
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("name");
        let props = &tool["outputSchema"]["properties"];
        assert_eq!(props["posted"]["const"].as_bool(), Some(false), "{name} posted");
        assert_eq!(props["approvalToken"]["type"].as_str(), Some("null"), "{name} approvalToken");
        assert_eq!(props["taintBlocked"]["type"].as_str(), Some("boolean"), "{name} taintBlocked");
        assert_eq!(props["requiresFreshSession"]["type"].as_str(), Some("boolean"), "{name} requiresFreshSession");
    }
}
