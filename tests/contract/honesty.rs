#![forbid(unsafe_code)]

//! The honesty scope is byte-equal everywhere; drift is TAMPERED.

use crate::contracts::{
    HonestyScope, PerfHonestyScope, UnverifiedCase, parity_scope, parity_scope_is_valid,
    perf_honesty_scope, perf_honesty_scope_is_valid,
};
use serde_json::Value;

const VOCAB: &str = include_str!("../../contracts/status-vocabulary.json");
const ENVELOPE: &str = include_str!("../../contracts/result-envelope.schema.json");
const MCP_TOOLS: &str = include_str!("../../docs/contracts/mcp-tools.json");

const PARITY_PATTERN: &str = r"^same on [1-9][0-9]* recorded cases, not globally$";

#[test]
fn frozen_templates_are_byte_exact() {
    let vocab: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    let honesty = &vocab["honesty"];
    assert_eq!(
        honesty["parityScopeTemplate"].as_str(),
        Some("same on {N} recorded cases, not globally")
    );
    assert_eq!(
        honesty["perfScopeTemplate"].as_str(),
        Some("same on {N} workloads on this machine, not globally")
    );
    assert_eq!(honesty["minimumRecordedCount"].as_i64(), Some(1));
    assert_eq!(honesty["countIsDecimalWithoutLeadingZero"].as_bool(), Some(true));
    assert_eq!(honesty["missingOrMismatchedScopeVerdict"].as_str(), Some("TAMPERED"));
    assert_eq!(honesty["excludedCasesField"].as_str(), Some("unverified"));
}

#[test]
fn scope_constructors_produce_byte_equal_strings() {
    assert_eq!(parity_scope(1).expect("scope"), "same on 1 recorded cases, not globally");
    assert_eq!(parity_scope(12).expect("scope"), "same on 12 recorded cases, not globally");
    assert_eq!(parity_scope(500).expect("scope"), "same on 500 recorded cases, not globally");
    assert!(parity_scope(0).is_err(), "zero recorded cases is not honest");
    assert_eq!(
        perf_honesty_scope(20).expect("scope"),
        "same on 20 workloads on this machine, not globally"
    );
    assert!(perf_honesty_scope(0).is_err());
    assert_ne!(
        parity_scope(20).expect("scope"),
        perf_honesty_scope(20).expect("scope"),
        "parity and perf scopes must never be interchangeable"
    );
}

#[test]
fn missing_leading_zero_wrong_count_and_altered_wording_are_rejected() {
    assert!(!parity_scope_is_valid("same on 01 recorded cases, not globally", 1));
    assert!(!parity_scope_is_valid("same on 2 recorded cases, not globally", 1));
    assert!(!parity_scope_is_valid("same on 1 recorded cases, not globally.", 1));
    assert!(!parity_scope_is_valid("same on 1 recorded case, not globally", 1));
    assert!(!parity_scope_is_valid("", 1));
    assert!(!parity_scope_is_valid("same on 0 recorded cases, not globally", 0));
    assert!(!perf_honesty_scope_is_valid("same on 20 recorded cases, not globally", 20));
    assert!(parity_scope_is_valid("same on 12 recorded cases, not globally", 12));
    assert!(perf_honesty_scope_is_valid(
        "same on 20 workloads on this machine, not globally",
        20
    ));
}

#[test]
fn schema_pattern_and_excluded_case_shape_are_frozen() {
    let schema: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    let honesty = &schema["$defs"]["Honesty"];
    assert_eq!(honesty["additionalProperties"].as_bool(), Some(false));
    assert_eq!(
        honesty["required"].as_array().expect("required").iter().map(|v| v.as_str().expect("s")).collect::<Vec<_>>(),
        vec!["scope", "recordedCases"]
    );
    assert_eq!(honesty["properties"]["scope"]["pattern"].as_str(), Some(PARITY_PATTERN));
    assert_eq!(honesty["properties"]["recordedCases"]["minimum"].as_i64(), Some(1));
    let unverified = &schema["$defs"]["Unverified"];
    assert_eq!(unverified["additionalProperties"].as_bool(), Some(false));
    assert_eq!(
        unverified["required"].as_array().expect("required").iter().map(|v| v.as_str().expect("s")).collect::<Vec<_>>(),
        vec!["caseId", "reason"]
    );
}

#[test]
fn every_tool_output_locks_the_same_scope_and_unverified_shape() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    for tool in frozen["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("tool name");
        let output = &tool["outputSchema"];
        assert_eq!(
            output["properties"]["honesty"]["properties"]["scope"]["pattern"].as_str(),
            Some(PARITY_PATTERN),
            "{name} scope pattern drifted"
        );
        assert_eq!(
            output["properties"]["honesty"]["required"].as_array().expect("honesty required").len(),
            2,
            "{name} honesty fields drifted"
        );
        assert_eq!(output["properties"]["unverified"]["type"].as_str(), Some("array"), "{name}");
        assert_eq!(
            output["properties"]["unverified"]["items"]["required"].as_array().expect("unverified required").len(),
            2,
            "{name} excluded-case shape drifted"
        );
    }
}

#[test]
fn scope_builder_sorts_and_deduplicates_excluded_cases() {
    let scope = HonestyScope::parity(
        12,
        vec![
            UnverifiedCase { case_id: "b".into(), reason: "z".into() },
            UnverifiedCase { case_id: "a".into(), reason: "y".into() },
            UnverifiedCase { case_id: "a".into(), reason: "y".into() },
        ],
    )
    .expect("honesty scope");
    assert!(scope.is_valid());
    assert_eq!(scope.scope, "same on 12 recorded cases, not globally");
    let perf = PerfHonestyScope::new(20).expect("perf scope");
    assert!(perf.is_valid());
    assert_eq!(perf.scope, "same on 20 workloads on this machine, not globally");
}
