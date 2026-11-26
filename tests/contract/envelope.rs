#![forbid(unsafe_code)]

//! Every result envelope carries layer, verdict, exitCode and the frozen
//! object-root required set; no field may be invented or omitted.

use serde_json::Value;

const ENVELOPE: &str = include_str!("../../contracts/result-envelope.schema.json");
const MCP_TOOLS: &str = include_str!("../../docs/contracts/mcp-tools.json");
const CLI_MCP: &str = include_str!("../../docs/contracts/cli-mcp-contract.json");
const VOCAB: &str = include_str!("../../contracts/status-vocabulary.json");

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

fn required_vec(schema: &Value) -> Vec<&str> {
    schema["required"]
        .as_array()
        .expect("required array")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect()
}

#[test]
fn envelope_is_a_closed_object_root_with_the_frozen_required_set() {
    let schema: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    assert_eq!(schema["type"].as_str(), Some("object"));
    assert_eq!(schema["additionalProperties"].as_bool(), Some(false));
    assert_eq!(required_vec(&schema), REQUIRED);
}

#[test]
fn layer_verdict_and_exitcode_are_typed() {
    let schema: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    let props = &schema["properties"];
    assert_eq!(
        props["layer"]["enum"],
        serde_json::json!(["cli", "parity", "perf", "gate"])
    );
    assert_eq!(props["verdict"]["pattern"].as_str(), Some("^[A-Z][A-Z0-9_]*$"));
    assert_eq!(props["exitCode"]["type"].as_str(), Some("integer"));
    assert_eq!(props["exitCode"]["minimum"].as_i64(), Some(0));
    assert_eq!(props["exitCode"]["maximum"].as_i64(), Some(143));
}

#[test]
fn taint_approval_and_post_fields_are_frozen() {
    let schema: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    let props = &schema["properties"];
    assert_eq!(props["approvalToken"]["type"].as_str(), Some("null"));
    assert_eq!(props["posted"]["const"].as_bool(), Some(false));
    for flag in ["taintBlocked", "requiresFreshSession", "truncated"] {
        assert_eq!(props[flag]["type"].as_str(), Some("boolean"), "{flag}");
    }
}

#[test]
fn verdict_exit_mismatch_is_an_internal_error() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    assert_eq!(
        frozen["envelope"]["verdictExitMismatch"].as_str(),
        Some("internal error")
    );
    assert_eq!(frozen["envelope"]["objectRoot"].as_bool(), Some(true));
    assert_eq!(required_vec(&frozen["envelope"]), REQUIRED);
}

#[test]
fn all_sixteen_tool_outputs_are_object_root_envelopes() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 16);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let output = &tool["outputSchema"];
        assert_eq!(output["type"].as_str(), Some("object"), "{name}");
        assert_eq!(output["additionalProperties"].as_bool(), Some(false), "{name}");
        assert_eq!(required_vec(output), REQUIRED, "{name} required set drifted");
        assert_eq!(output["properties"]["approvalToken"]["type"].as_str(), Some("null"), "{name}");
        assert_eq!(output["properties"]["posted"]["const"].as_bool(), Some(false), "{name}");
    }
}

#[test]
fn layer_verdict_and_exit_enums_align_with_the_vocabulary() {
    let schema: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    let vocab: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");

    // Expected verdict vocabulary and exit-code set for each layer.
    let expected: [(&str, Vec<&str>, Vec<i64>); 4] = [
        ("cli", strings(&vocab["topLevel"]), vec![0, 2, 3, 4, 6, 7, 8, 9]),
        ("parity", strings(&vocab["parity"]), vec![0, 1, 2, 3, 4, 5, 6]),
        ("perf", strings(&vocab["perf"]), vec![0, 7, 8]),
        ("gate", strings(&vocab["gate"]), vec![0, 4, 7, 8, 9]),
    ];
    assert_eq!(schema["properties"]["layer"]["enum"].as_array().expect("layer").len(), expected.len());

    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("name");
        let output = &tool["outputSchema"];
        let layer = output["properties"]["layer"]["const"].as_str().expect("layer const");
        let (_, verdicts, codes) = expected
            .iter()
            .find(|(candidate, _, _)| *candidate == layer)
            .unwrap_or_else(|| panic!("{name} declares unknown layer {layer}"));
        let tool_verdicts: Vec<&str> = output["properties"]["verdict"]["enum"]
            .as_array()
            .expect("verdict enum")
            .iter()
            .map(|v| v.as_str().expect("string"))
            .collect();
        assert_eq!(&tool_verdicts, verdicts, "{name} verdict enum drifted for {layer}");
        let mut tool_codes: Vec<i64> = output["properties"]["exitCode"]["enum"]
            .as_array()
            .expect("exitCode enum")
            .iter()
            .map(|v| v.as_i64().expect("int"))
            .collect();
        tool_codes.sort_unstable();
        assert_eq!(&tool_codes, codes, "{name} exitCode enum drifted for {layer}");
    }
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect()
}
