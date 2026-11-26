#![forbid(unsafe_code)]

//! Dual-era lifecycle plus `posted:false` and the sixteen-tool boundary.

use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../../docs/contracts/mcp-tools.json");
const CLI_MCP: &str = include_str!("../../../docs/contracts/cli-mcp-contract.json");

#[test]
fn both_protocol_eras_are_registered_and_stdout_is_jsonrpc_only() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let server = &frozen["server"];
    let eras: Vec<&str> = server["lifecycles"]
        .as_array()
        .expect("lifecycles")
        .iter()
        .map(|value| value.as_str().expect("string"))
        .collect();
    assert_eq!(eras, vec!["legacy-initialize", "modern-server-discover"]);
    assert_eq!(server["stdout"].as_str(), Some("compact NDJSON JSON-RPC only"));
    assert_eq!(server["stderr"].as_str(), Some("tracing logs only"));
    assert_eq!(server["posted"].as_bool(), Some(false));
}

#[test]
fn export_report_never_posts_and_sealed_holdouts_are_never_returned() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let export = frozen["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == "export_report")
        .expect("export_report tool");
    assert_eq!(
        export["outputSchema"]["properties"]["data"]["properties"]["posted"]["const"].as_bool(),
        Some(false)
    );
    assert_eq!(
        export["outputSchema"]["properties"]["posted"]["const"].as_bool(),
        Some(false)
    );
    assert!(export["description"].as_str().expect("description").contains("without posting"));
    for tool in frozen["tools"].as_array().expect("tools") {
        assert_ne!(tool["name"].as_str(), Some("parity_holdout"));
        assert_ne!(tool["name"].as_str(), Some("session_status"));
    }
}

#[test]
fn cli_mcp_mapping_and_tool_definitions_agree_on_sixteen_names() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let cli: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let tools: Vec<&str> = frozen["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect();
    let mapped: Vec<&str> = cli["mcpTools"]
        .as_array()
        .expect("mcpTools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect();
    assert_eq!(tools.len(), 16);
    assert_eq!(mapped, tools);
}
