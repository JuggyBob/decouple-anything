#![forbid(unsafe_code)]

//! The CLI surface is exactly the frozen 33-command contract; no deprecated
//! verb or invented command is admitted.

use serde_json::Value;

const CLI_MCP: &str = include_str!("../../docs/contracts/cli-mcp-contract.json");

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

fn parse() -> Value {
    serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract")
}

#[test]
fn commands_are_exactly_thirty_three_in_registration_order() {
    let frozen = parse();
    let names: Vec<&str> = frozen["commands"]
        .as_array()
        .expect("commands array")
        .iter()
        .map(|command| command["name"].as_str().expect("command name"))
        .collect();
    assert_eq!(names, COMMANDS);
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 33, "command names must be unique");
}

#[test]
fn no_deprecated_or_invented_command_is_exposed() {
    let frozen = parse();
    let names: Vec<&str> = frozen["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .map(|command| command["name"].as_str().expect("name"))
        .collect();
    for invented in [
        "session_status",
        "parity_before",
        "parity_after",
        "list_jobs",
        "apply",
        "promote-all",
        "undo-all",
        "config-set",
    ] {
        assert!(!names.contains(&invented), "invented command {invented} exposed");
    }
    let mcp_names: Vec<&str> = frozen["mcpTools"]
        .as_array()
        .expect("mcpTools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect();
    assert!(!mcp_names.contains(&"session_status"));
    assert!(!mcp_names.contains(&"list_jobs"));
}

#[test]
fn global_flags_are_exactly_frozen() {
    let frozen = parse();
    let flags: Vec<&str> = frozen["globalFlags"]
        .as_array()
        .expect("globalFlags")
        .iter()
        .map(|flag| flag["name"].as_str().expect("name"))
        .collect();
    assert_eq!(flags, vec!["--project", "--config", "--format", "--no-color", "--help", "--version"]);
}

#[test]
fn mcp_tool_mapping_is_frozen_and_cancel_job_is_mcp_only() {
    let frozen = parse();
    let tools = frozen["mcpTools"].as_array().expect("mcpTools");
    assert_eq!(tools.len(), 16);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().expect("name")).collect();
    assert_eq!(
        names,
        vec![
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
        ]
    );
    let cancel = &tools[14];
    assert_eq!(cancel["name"].as_str(), Some("cancel_job"));
    assert!(cancel["cliCommand"].is_null(), "cancel_job must have no CLI command");
    assert_eq!(frozen["absentTools"], serde_json::json!(["session_status"]));
}

#[test]
fn every_output_schema_reference_is_a_frozen_schema() {
    let known = [
        "contracts/result-envelope.schema.json",
        "contracts/coupling-graph.schema.json",
        "contracts/seam-plan.schema.json",
        "contracts/parity-lock.schema.json",
        "contracts/perf-report.schema.json",
        "contracts/perf-baseline.schema.json",
        "contracts/gate-result.schema.json",
        "contracts/config.schema.json",
    ];
    let frozen = parse();
    for command in frozen["commands"].as_array().expect("commands") {
        let name = command["name"].as_str().expect("name");
        let schema = command["outputSchema"].as_str();
        if name == "mcp" {
            assert!(schema.is_none(), "mcp serve has no result envelope");
        } else {
            let schema = schema.unwrap_or_else(|| panic!("{name} missing outputSchema"));
            assert!(known.contains(&schema), "{name} references unknown schema {schema}");
        }
    }
}
