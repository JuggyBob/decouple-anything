#![forbid(unsafe_code)]

//! All five annotations on every tool; hints are never authorization.

use crate::contracts::mcp::MCP_TOOLS;
use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../../docs/contracts/mcp-tools.json");

const READ_ONLY: [&str; 8] = [
    "status",
    "analyze_coupling",
    "list_seams",
    "preview_step",
    "parity_check",
    "parity_postcheck",
    "perf_compare",
    "export_report",
];
const DESTRUCTIVE: [&str; 3] = ["apply_step", "undo", "gate"];
const ANNOTATION_KEYS: [&str; 5] = [
    "title",
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
];

#[test]
fn every_tool_sets_exactly_five_annotations() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 16);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let annotations = tool["annotations"].as_object().expect("annotations object");
        let mut keys: Vec<&str> = annotations.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = ANNOTATION_KEYS.to_vec();
        expected.sort_unstable();
        assert_eq!(keys, expected, "{name} missing an annotation");
    }
}

#[test]
fn open_world_is_false_everywhere_and_hints_match_the_frozen_sets() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("tool name");
        let annotations = &tool["annotations"];
        assert_eq!(annotations["openWorldHint"].as_bool(), Some(false), "{name}");
        assert_eq!(
            annotations["readOnlyHint"].as_bool(),
            Some(READ_ONLY.contains(&name)),
            "{name} read-only hint drifted"
        );
        assert_eq!(
            annotations["destructiveHint"].as_bool(),
            Some(DESTRUCTIVE.contains(&name)),
            "{name} destructive hint drifted"
        );
        assert!(
            !(READ_ONLY.contains(&name) && DESTRUCTIVE.contains(&name)),
            "{name} cannot be both read-only and destructive"
        );
    }
}

#[test]
fn source_annotations_match_the_frozen_json_values() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    for (index, tool) in frozen["tools"].as_array().expect("tools").iter().enumerate() {
        let expected = &tool["annotations"];
        let actual = &MCP_TOOLS[index].annotations;
        assert_eq!(actual.title, expected["title"].as_str().expect("title"));
        assert_eq!(actual.read_only_hint, expected["readOnlyHint"].as_bool().expect("readOnlyHint"));
        assert_eq!(actual.destructive_hint, expected["destructiveHint"].as_bool().expect("destructiveHint"));
        assert_eq!(actual.idempotent_hint, expected["idempotentHint"].as_bool().expect("idempotentHint"));
        assert_eq!(actual.open_world_hint, expected["openWorldHint"].as_bool().expect("openWorldHint"));
    }
}

#[test]
fn annotations_are_declared_hints_not_authorization() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let review = frozen["prompts"]
        .as_array()
        .expect("prompts")
        .iter()
        .find(|prompt| prompt["name"] == "review_plan")
        .expect("review_plan prompt");
    assert!(
        review["text"].as_str().expect("text").contains("Annotations are hints, not authorization"),
        "annotation hints must never be treated as a grant"
    );
}
