#![forbid(unsafe_code)]

//! Strict typed schemas reject unknown fields and path/identity escapes.

use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../docs/contracts/mcp-tools.json");

fn parse() -> Value {
    serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract")
}

fn tool<'a>(frozen: &'a Value, name: &str) -> &'a Value {
    frozen["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|t| t["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("frozen tool {name} missing"))
}

#[test]
fn every_input_and_output_schema_closes_unknown_fields() {
    let frozen = parse();
    for entry in frozen["tools"].as_array().expect("tools") {
        let name = entry["name"].as_str().expect("name");
        assert_eq!(entry["inputSchema"]["type"].as_str(), Some("object"), "{name} input");
        assert_eq!(entry["inputSchema"]["additionalProperties"].as_bool(), Some(false), "{name} input");
        assert_eq!(entry["outputSchema"]["type"].as_str(), Some("object"), "{name} output");
        assert_eq!(entry["outputSchema"]["additionalProperties"].as_bool(), Some(false), "{name} output");
        assert!(entry["inputSchema"]["title"].as_str().is_some(), "{name} input title");
        assert!(entry["outputSchema"]["title"].as_str().is_some(), "{name} output title");
    }
}

#[test]
fn every_output_uses_frozen_error_and_honesty_shapes() {
    let frozen = parse();
    for entry in frozen["tools"].as_array().expect("tools") {
        let name = entry["name"].as_str().expect("name");
        let output = &entry["outputSchema"];
        let errors = &output["properties"]["errors"];
        assert_eq!(errors["type"].as_str(), Some("array"), "{name} errors");
        assert_eq!(errors["items"]["properties"]["retryable"]["const"].as_bool(), Some(false), "{name} retryable");
        let honesty = &output["properties"]["honesty"];
        assert_eq!(honesty["type"].as_str(), Some("object"), "{name} honesty");
        assert_eq!(honesty["additionalProperties"].as_bool(), Some(false), "{name} honesty");
        assert_eq!(
            honesty["properties"]["scope"]["pattern"].as_str(),
            Some(r"^same on [1-9][0-9]* recorded cases, not globally$"),
            "{name} scope"
        );
    }
}

#[test]
fn session_identity_and_project_root_are_constrained() {
    let frozen = parse();
    let open = tool(&frozen, "session_open");
    assert_eq!(open["inputSchema"]["properties"]["projectRoot"]["const"].as_str(), Some("."));
    let required: Vec<&str> = open["inputSchema"]["required"]
        .as_array()
        .expect("required")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect();
    assert_eq!(required, vec!["projectRoot", "languages"]);
    assert_eq!(open["inputSchema"]["properties"]["languages"]["minItems"].as_i64(), Some(1));
    assert_eq!(open["inputSchema"]["properties"]["languages"]["uniqueItems"].as_bool(), Some(true));

    let status = tool(&frozen, "status");
    assert_eq!(status["inputSchema"]["properties"]["sessionId"]["minLength"].as_i64(), Some(16));
    assert_eq!(status["inputSchema"]["properties"]["sessionId"]["maxLength"].as_i64(), Some(128));
}

#[test]
fn parity_case_ids_perf_workloads_and_hash_chain_ids_are_pattern_locked() {
    let frozen = parse();
    let precheck = tool(&frozen, "parity_precheck");
    assert_eq!(
        precheck["inputSchema"]["properties"]["caseIds"]["items"]["pattern"].as_str(),
        Some("^[0-9]{2}$")
    );
    let baseline = tool(&frozen, "perf_baseline");
    assert_eq!(
        baseline["inputSchema"]["properties"]["workloadId"]["pattern"].as_str(),
        Some("^[a-z][a-z0-9-]*$")
    );
    assert_eq!(baseline["inputSchema"]["properties"]["runs"]["minimum"].as_i64(), Some(10));
    let gate = tool(&frozen, "gate");
    let chain = &gate["inputSchema"]["properties"]["expectedHashChain"];
    let stages: Vec<&str> = chain["required"]
        .as_array()
        .expect("hash chain required")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect();
    assert_eq!(stages, vec!["graph", "plan", "lock", "baseline", "proof"]);
    for stage in stages {
        assert_eq!(
            chain["properties"][stage]["pattern"].as_str(),
            Some("^sha256:[a-f0-9]{64}$"),
            "{stage} content id pattern drifted"
        );
    }
}

#[test]
fn export_path_pattern_rejects_absolute_traversal_and_device_syntax() {
    let frozen = parse();
    let export = tool(&frozen, "export_report");
    let pattern = export["inputSchema"]["properties"]["outputRelativePath"]["pattern"]
        .as_str()
        .expect("outputRelativePath pattern");
    for guard in ["(?!/)", "\\.\\.", "[\\\\:]"] {
        assert!(pattern.contains(guard), "missing path guard {guard}");
    }
    let undo = tool(&frozen, "undo");
    assert_eq!(
        undo["inputSchema"]["properties"]["receiptContentId"]["pattern"].as_str(),
        Some("^sha256:[a-f0-9]{64}$")
    );
    let cancel = tool(&frozen, "cancel_job");
    assert_eq!(
        cancel["inputSchema"]["properties"]["jobId"]["pattern"].as_str(),
        Some("^[A-Za-z0-9_-]+$")
    );
}
