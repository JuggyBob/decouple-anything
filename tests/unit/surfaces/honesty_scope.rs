#![forbid(unsafe_code)]

//! Byte-exact honesty scope across every CLI result and MCP structuredContent.

use crate::contracts::{
    HonestyScope, PerfHonestyScope, UnverifiedCase, parity_scope, parity_scope_is_valid,
    perf_honesty_scope, perf_honesty_scope_is_valid,
};
use serde_json::Value;

const ENVELOPE: &str = include_str!("../../../contracts/result-envelope.schema.json");
const MCP_TOOLS: &str = include_str!("../../../docs/contracts/mcp-tools.json");
const VOCAB: &str = include_str!("../../../contracts/status-vocabulary.json");

const PARITY_PATTERN: &str = r"^same on [1-9][0-9]* recorded cases, not globally$";
const PERF_PATTERN: &str = r"^same on [1-9][0-9]* workloads on this machine, not globally$";

#[test]
fn parity_scope_is_byte_exact_for_decimal_counts_without_leading_zero() {
    assert_eq!(
        parity_scope(1).expect("scope"),
        "same on 1 recorded cases, not globally"
    );
    assert_eq!(
        parity_scope(12).expect("scope"),
        "same on 12 recorded cases, not globally"
    );
    assert_eq!(
        parity_scope(500).expect("scope"),
        "same on 500 recorded cases, not globally"
    );
    assert!(parity_scope(0).is_err());
    assert!(!parity_scope_is_valid("same on 01 recorded cases, not globally", 1));
    assert!(!parity_scope_is_valid("same on 1 recorded cases, not globally.", 1));
    assert!(!parity_scope_is_valid("same on 2 recorded cases, not globally", 1));
}

#[test]
fn perf_scope_is_byte_exact_and_distinct_from_parity_scope() {
    assert_eq!(
        perf_honesty_scope(7).expect("scope"),
        "same on 7 workloads on this machine, not globally"
    );
    assert!(perf_honesty_scope(0).is_err());
    assert!(perf_honesty_scope_is_valid(
        "same on 20 workloads on this machine, not globally",
        20
    ));
    assert!(!perf_honesty_scope_is_valid(
        "same on 20 recorded cases, not globally",
        20
    ));
}

#[test]
fn frozen_schema_patterns_match_the_implementation_scope_rules() {
    let envelope: Value = serde_json::from_str(ENVELOPE).expect("result envelope schema");
    let schema_pattern = envelope["$defs"]["Honesty"]["properties"]["scope"]["pattern"]
        .as_str()
        .expect("honesty scope pattern");
    assert_eq!(schema_pattern, PARITY_PATTERN);

    let vocab: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    assert_eq!(
        vocab["honesty"]["parityScopeTemplate"].as_str(),
        Some("same on {N} recorded cases, not globally")
    );
    assert_eq!(
        vocab["honesty"]["perfScopeTemplate"].as_str(),
        Some("same on {N} workloads on this machine, not globally")
    );
    assert_eq!(vocab["honesty"]["minimumRecordedCount"].as_i64(), Some(1));
    assert_eq!(vocab["honesty"]["countIsDecimalWithoutLeadingZero"].as_bool(), Some(true));
    assert_eq!(
        vocab["honesty"]["missingOrMismatchedScopeVerdict"].as_str(),
        Some("TAMPERED")
    );
    assert_eq!(vocab["honesty"]["excludedCasesField"].as_str(), Some("unverified"));
}

#[test]
fn all_sixteen_tool_output_schemas_lock_the_same_scope_and_unverified_field() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let tools = frozen["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 16);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let output = &tool["outputSchema"];
        assert_eq!(
            output["properties"]["honesty"]["properties"]["scope"]["pattern"].as_str(),
            Some(PARITY_PATTERN),
            "{name} scope pattern drifted"
        );
        assert_eq!(
            output["properties"]["honesty"]["required"]
                .as_array()
                .expect("honesty required")
                .iter()
                .map(|v| v.as_str().expect("string"))
                .collect::<Vec<_>>(),
            vec!["scope", "recordedCases"],
            "{name} honesty fields drifted"
        );
        assert_eq!(output["properties"]["unverified"]["type"].as_str(), Some("array"), "{name}");
        assert_eq!(
            output["properties"]["unverified"]["items"]["required"]
                .as_array()
                .expect("unverified required")
                .iter()
                .map(|v| v.as_str().expect("string"))
                .collect::<Vec<_>>(),
            vec!["caseId", "reason"],
            "{name} excluded-case shape drifted"
        );
    }
}

#[test]
fn scope_constructor_sorts_and_deduplicates_excluded_cases() {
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
