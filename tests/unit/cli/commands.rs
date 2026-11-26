#![forbid(unsafe_code)]

//! The 33 canonical commands, their schemas and their MCP mapping.

use serde_json::Value;

const CLI_MCP: &str = include_str!("../../../docs/contracts/cli-mcp-contract.json");
const MCP_TOOLS: &str = include_str!("../../../docs/contracts/mcp-tools.json");

const COMMANDS: [&str; 33] = [
    "setup",
    "doctor",
    "init",
    "analyze",
    "report",
    "cycles",
    "seams",
    "plan",
    "dry-run",
    "apply-step",
    "parity-plan",
    "parity-record",
    "parity-stabilize",
    "parity-precheck",
    "parity-check",
    "parity-strength",
    "parity-holdout",
    "parity-postcheck",
    "bench",
    "perf-fingerprint",
    "perf-baseline-record",
    "perf-candidate-measure",
    "perf-compare",
    "perf-ci",
    "gate",
    "undo",
    "quarantine",
    "promote",
    "status",
    "metrics",
    "export",
    "config",
    "mcp",
];

const GLOBAL_FLAGS: [&str; 6] = [
    "--project",
    "--config",
    "--format",
    "--no-color",
    "--help",
    "--version",
];

const SCHEMAS: [&str; 8] = [
    "contracts/result-envelope.schema.json",
    "contracts/coupling-graph.schema.json",
    "contracts/seam-plan.schema.json",
    "contracts/parity-lock.schema.json",
    "contracts/perf-report.schema.json",
    "contracts/perf-baseline.schema.json",
    "contracts/gate-result.schema.json",
    "contracts/config.schema.json",
];

#[test]
fn exactly_thirty_three_commands_in_registration_order() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    assert_eq!(frozen["contractVersion"].as_str(), Some("v1.0.0"));
    assert_eq!(frozen["binary"].as_str(), Some("decouple-anything"));
    let commands = frozen["commands"].as_array().expect("commands array");
    assert_eq!(commands.len(), 33);
    let names: Vec<&str> = commands
        .iter()
        .map(|entry| entry["name"].as_str().expect("command name"))
        .collect();
    assert_eq!(names, COMMANDS);
}

#[test]
fn global_flags_are_the_exact_six_with_help_and_version() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let flags = frozen["globalFlags"].as_array().expect("globalFlags array");
    let names: Vec<&str> = flags
        .iter()
        .map(|flag| flag["name"].as_str().expect("flag name"))
        .collect();
    assert_eq!(names, GLOBAL_FLAGS);
    for flag in flags {
        let name = flag["name"].as_str().expect("name");
        let description = flag["description"].as_str().expect("description");
        assert!(!description.is_empty(), "{name} needs a purpose");
        if name == "--help" || name == "--version" {
            assert!(
                description.contains("exits 0"),
                "help/version exit 0 without an envelope"
            );
        }
    }
}

#[test]
fn every_output_schema_is_a_frozen_contract_path() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let commands = frozen["commands"].as_array().expect("commands");
    for command in commands {
        let name = command["name"].as_str().expect("command name");
        let schema = command["outputSchema"].as_str();
        match schema {
            None => assert_eq!(name, "mcp", "only the mcp command has no result schema"),
            Some(path) => assert!(SCHEMAS.contains(&path), "{name} points at {path}"),
        }
    }
}

#[test]
fn every_mcp_mapping_is_null_or_one_of_the_sixteen_tools() {
    let cli: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let mcp: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tool_names: Vec<&str> = mcp["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(tool_names.len(), 16);
    for command in cli["commands"].as_array().expect("commands") {
        let name = command["name"].as_str().expect("command name");
        match command["mcpTool"].as_str() {
            None => {}
            Some(tool) => assert!(tool_names.contains(&tool), "{name} maps to unknown {tool}"),
        }
    }
    let mapping = cli["mcpTools"].as_array().expect("mcpTools array");
    assert_eq!(mapping.len(), 16);
    let mapped: Vec<&str> = mapping
        .iter()
        .map(|entry| entry["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(mapped, tool_names, "MCP mapping order must match registration order");
}

#[test]
fn session_status_is_explicitly_absent() {
    let cli: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let absent: Vec<&str> = cli["absentTools"]
        .as_array()
        .expect("absentTools")
        .iter()
        .map(|value| value.as_str().expect("string"))
        .collect();
    assert_eq!(absent, vec!["session_status"]);
    for command in cli["commands"].as_array().expect("commands") {
        assert_ne!(command["name"].as_str(), Some("session_status"));
    }
    for tool in cli["mcpTools"].as_array().expect("mcpTools") {
        assert_ne!(tool["name"].as_str(), Some("session_status"));
    }
}
