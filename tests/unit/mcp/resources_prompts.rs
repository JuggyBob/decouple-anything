#![forbid(unsafe_code)]

//! Frozen resources, RFC 6570 template views and five advisory prompts.

use crate::contracts::mcp::{
    PROMPT_NAMES, RESOURCE_TEMPLATE_URI, RESOURCE_URIS, RESOURCE_VIEWS,
};
use serde_json::Value;

const MCP_TOOLS_JSON: &str = include_str!("../../../docs/contracts/mcp-tools.json");

#[test]
fn resource_uris_and_template_match_the_frozen_contract() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let resources = frozen["resources"].as_array().expect("resources array");
    let uris: Vec<&str> = resources
        .iter()
        .map(|resource| resource["uri"].as_str().expect("uri"))
        .collect();
    assert_eq!(uris, vec!["decouple://sessions", "decouple://status"]);
    assert_eq!(RESOURCE_URIS, uris.as_slice());
    for resource in resources {
        assert_eq!(resource["mimeType"].as_str(), Some("application/json"));
    }
    let templates = frozen["resourceTemplates"].as_array().expect("resourceTemplates");
    assert_eq!(templates.len(), 1);
    let template = &templates[0];
    assert_eq!(template["uriTemplate"].as_str(), Some(RESOURCE_TEMPLATE_URI));
    assert_eq!(RESOURCE_TEMPLATE_URI, "decouple://sessions/{id}/{view}");
    assert!(!RESOURCE_TEMPLATE_URI.contains('|'));
}

#[test]
fn template_views_are_the_exact_five_sorted_view_enum() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let views: Vec<&str> = frozen["resourceTemplates"][0]["viewEnum"]
        .as_array()
        .expect("viewEnum")
        .iter()
        .map(|value| value.as_str().expect("string"))
        .collect();
    assert_eq!(views, vec!["coupling", "plan", "parity", "perf", "report"]);
    assert_eq!(RESOURCE_VIEWS, views.as_slice());
    let mut unique = views;
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 5, "views must be unique");
}

#[test]
fn five_prompts_are_advisory_bounded_and_in_registration_order() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS_JSON).expect("frozen MCP tool contract");
    let prompts = frozen["prompts"].as_array().expect("prompts array");
    let names: Vec<&str> = prompts
        .iter()
        .map(|prompt| prompt["name"].as_str().expect("prompt name"))
        .collect();
    assert_eq!(
        names,
        vec!["decouple_start", "review_plan", "parity_triage", "perf_triage", "gate_signoff"]
    );
    assert_eq!(PROMPT_NAMES, names.as_slice());
    for prompt in prompts {
        let name = prompt["name"].as_str().expect("name");
        let text = prompt["text"].as_str().expect("text");
        assert!(text.chars().count() <= 512, "{name} prompt exceeds 512 characters");
        assert!(!prompt["arguments"].as_array().expect("arguments").is_empty());
        for argument in prompt["arguments"].as_array().expect("arguments") {
            assert_eq!(argument["required"].as_bool(), Some(true), "{name} argument");
        }
    }
    let signoff = prompts.last().expect("gate_signoff");
    assert!(
        signoff["text"].as_str().expect("text").contains("grants no approval"),
        "gate prompt must never be an approval token"
    );
    assert_eq!(signoff["description"].as_str().expect("description").contains("not an approval token"), true);
}
