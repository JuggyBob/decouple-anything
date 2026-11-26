#![forbid(unsafe_code)]

//! Exactly sixteen tools in frozen registration order; no session_status.

use crate::contracts::mcp::{MCP_TOOL_NAMES, MCP_TOOLS, SERVER_INSTRUCTIONS, SERVER_NAME, SERVER_VERSION};
use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../docs/contracts/mcp-tools.json");

const EXPECTED: [&str; 16] = [
    "status",
    "session_open",
    "analyze_coupling",
    "list_seams",
    "plan_step",
    "preview_step",
    "apply_step",
    "parity_precheck",
    "parity_check",
    "parity_postcheck",
    "perf_baseline",
    "perf_compare",
    "gate",
    "undo",
    "cancel_job",
    "export_report",
];

#[test]
fn frozen_registration_order_is_exactly_sixteen_unique_tools() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 16);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().expect("name")).collect();
    assert_eq!(names, EXPECTED);
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 16, "tool names must be unique");
}

#[test]
fn source_constants_match_the_frozen_tool_surface() {
    assert_eq!(MCP_TOOL_NAMES, EXPECTED);
    assert_eq!(MCP_TOOLS.len(), 16);
    let names: Vec<&str> = MCP_TOOLS.iter().map(|definition| definition.name).collect();
    assert_eq!(names, EXPECTED);
}

#[test]
fn deprecated_and_invented_tools_are_absent() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let names: Vec<&str> = frozen["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    for invented in [
        "session_status",
        "list_jobs",
        "parity_before",
        "parity_after",
        "apply_all",
        "approve",
    ] {
        assert!(!names.contains(&invented), "invented tool {invented} exposed");
        assert!(!MCP_TOOL_NAMES.contains(&invented));
    }
}

#[test]
fn server_identity_and_instructions_are_frozen() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let server = &frozen["server"];
    assert_eq!(SERVER_NAME, server["name"].as_str().expect("name"));
    assert_eq!(SERVER_VERSION, server["version"].as_str().expect("version"));
    assert_eq!(SERVER_INSTRUCTIONS, server["instructions"].as_str().expect("instructions"));
    assert_eq!(server["transport"].as_str(), Some("stdio"));
    assert_eq!(server["posted"].as_bool(), Some(false));
    let lifecycles: Vec<&str> = server["lifecycles"]
        .as_array()
        .expect("lifecycles")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect();
    assert_eq!(lifecycles, vec!["legacy-initialize", "modern-server-discover"]);
}
