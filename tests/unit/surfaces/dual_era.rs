#![forbid(unsafe_code)]

//! Both MCP protocol eras are accepted; inspector process exits are not
//! JSON-RPC error codes.

use serde_json::Value;

const MCP_TOOLS: &str = include_str!("../../../docs/contracts/mcp-tools.json");
const VOCAB: &str = include_str!("../../../contracts/status-vocabulary.json");
const MASTER: &str = include_str!("../../../FINAL_BUILD_PROMPT.md");

#[test]
fn frozen_contract_accepts_exactly_two_protocol_lifecycles() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let lifecycles = frozen["server"]["lifecycles"].as_array().expect("lifecycles array");
    let names: Vec<&str> = lifecycles
        .iter()
        .map(|v| v.as_str().expect("lifecycle string"))
        .collect();
    assert_eq!(names, vec!["legacy-initialize", "modern-server-discover"]);
}

#[test]
fn master_prompt_binds_legacy_and_modern_message_shapes() {
    for token in [
        "initialize",
        "notifications/initialized",
        "server/discover.supportedVersions",
        "_meta",
        "supported_protocol_versions()",
        "ClientLifecycleMode",
        "ServiceExt::serve(stdio())",
    ] {
        assert!(MASTER.contains(token), "missing dual-era token {token}");
    }
}

#[test]
fn capabilities_enable_tools_prompts_resources_and_list_changed() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let caps = &frozen["server"]["capabilities"];
    assert_eq!(caps["tools"]["listChanged"].as_bool(), Some(true));
    assert_eq!(caps["prompts"]["listChanged"].as_bool(), Some(true));
    assert_eq!(caps["resources"]["subscribe"].as_bool(), Some(false));
    assert_eq!(caps["resources"]["listChanged"].as_bool(), Some(true));
    assert_eq!(
        crate::contracts::mcp::SERVER_CAPABILITIES.tools_list_changed,
        true
    );
    assert_eq!(
        crate::contracts::mcp::SERVER_CAPABILITIES.prompts_list_changed,
        true
    );
    assert_eq!(
        crate::contracts::mcp::SERVER_CAPABILITIES.resources_subscribe,
        false
    );
    assert_eq!(
        crate::contracts::mcp::SERVER_CAPABILITIES.resources_list_changed,
        true
    );
}

#[test]
fn inspector_process_exits_are_not_json_rpc_error_codes() {
    let vocab: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    let codes: Vec<i64> = vocab["inspectorProcessExitCodesAreNotJsonRpcErrorCodes"]
        .as_array()
        .expect("inspector exit array")
        .iter()
        .map(|v| v.as_i64().expect("integer code"))
        .collect();
    assert_eq!(codes, vec![4, 5, 6, 10]);
    let json_rpc_errors = [-32700i64, -32600, -32601, -32602, -32603];
    for code in codes {
        assert!(code > 0, "inspector process exit must be positive: {code}");
        assert!(
            !json_rpc_errors.contains(&code),
            "process exit {code} must never be hard-coded as a JSON-RPC error code"
        );
    }
}
