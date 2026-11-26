#![forbid(unsafe_code)]

//! Resources, resource template and advisory prompts are frozen.

use crate::contracts::mcp::{
    PROMPT_NAMES, RESOURCE_TEMPLATE_URI, RESOURCE_URIS, RESOURCE_VIEWS, SERVER_CAPABILITIES,
};
use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../docs/contracts/mcp-tools.json");

#[test]
fn resources_are_exactly_the_two_frozen_uris() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let resources = frozen["resources"].as_array().expect("resources");
    assert_eq!(resources.len(), 2);
    let uris: Vec<&str> = resources.iter().map(|r| r["uri"].as_str().expect("uri")).collect();
    assert_eq!(uris, vec!["decouple://sessions", "decouple://status"]);
    assert_eq!(RESOURCE_URIS, ["decouple://sessions", "decouple://status"]);
    for resource in resources {
        assert_eq!(resource["mimeType"].as_str(), Some("application/json"));
    }
}

#[test]
fn resource_template_is_rfc6570_with_exact_views_and_no_pipe() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let templates = frozen["resourceTemplates"].as_array().expect("resourceTemplates");
    assert_eq!(templates.len(), 1);
    let template = &templates[0];
    assert_eq!(template["uriTemplate"].as_str(), Some("decouple://sessions/{id}/{view}"));
    assert_eq!(RESOURCE_TEMPLATE_URI, "decouple://sessions/{id}/{view}");
    assert!(!template["uriTemplate"].as_str().expect("uri").contains('|'), "no RFC 6570 pipe expressions");
    let views: Vec<&str> = template["viewEnum"]
        .as_array()
        .expect("viewEnum")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect();
    assert_eq!(views, vec!["coupling", "plan", "parity", "perf", "report"]);
    assert_eq!(RESOURCE_VIEWS, ["coupling", "plan", "parity", "perf", "report"]);
}

#[test]
fn prompts_are_exactly_five_advisory_texts_under_512_chars() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let prompts = frozen["prompts"].as_array().expect("prompts");
    assert_eq!(prompts.len(), 5);
    let names: Vec<&str> = prompts.iter().map(|p| p["name"].as_str().expect("name")).collect();
    const EXPECTED: [&str; 5] = ["decouple_start", "review_plan", "parity_triage", "perf_triage", "gate_signoff"];
    assert_eq!(names, EXPECTED);
    assert_eq!(PROMPT_NAMES, EXPECTED);
    for prompt in prompts {
        let name = prompt["name"].as_str().expect("name");
        let text = prompt["text"].as_str().expect("text");
        assert!(text.len() <= 512, "{name} prompt exceeds 512 characters");
        assert!(!text.is_empty(), "{name} prompt is empty");
        assert!(
            prompt["description"].as_str().expect("description").to_lowercase().contains("advisory")
                || text.to_lowercase().contains("approval")
                || text.to_lowercase().contains("advisory"),
            "{name} must be advisory"
        );
    }
    let signoff = prompts
        .iter()
        .find(|p| p["name"] == "gate_signoff")
        .expect("gate_signoff");
    assert!(signoff["text"].as_str().expect("text").contains("grants no approval"));
}

#[test]
fn capabilities_enable_tools_prompts_resources_and_list_changes() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let caps = &frozen["server"]["capabilities"];
    assert_eq!(caps["tools"]["listChanged"].as_bool(), Some(true));
    assert_eq!(caps["prompts"]["listChanged"].as_bool(), Some(true));
    assert_eq!(caps["resources"]["listChanged"].as_bool(), Some(true));
    assert_eq!(caps["resources"]["subscribe"].as_bool(), Some(false));
    assert!(SERVER_CAPABILITIES.tools_list_changed);
    assert!(SERVER_CAPABILITIES.prompts_list_changed);
    assert!(SERVER_CAPABILITIES.resources_list_changed);
    assert!(!SERVER_CAPABILITIES.resources_subscribe);
}
