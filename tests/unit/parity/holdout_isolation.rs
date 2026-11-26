#![forbid(unsafe_code)]

//! Holdout isolation: sealed cases are known only by hash and content ID.
//! This role never reads holdout bytes and never re-records to obtain a pass.

use serde_json::Value;

use super::fixtures;

const GOLDEN_MANIFEST: &str = include_str!("../../../contracts/golden-manifest.sha256");
const PARITY_SCHEMA: &str = include_str!("../../../contracts/parity-lock.schema.json");
const OWNERS: &str = include_str!("../../../OWNERS.md");

#[test]
fn golden_manifest_seals_twelve_holdouts_by_hash_only() {
    let lines: Vec<&str> = GOLDEN_MANIFEST.lines().filter(|line| !line.trim().is_empty()).collect();
    assert_eq!(lines.len(), 36, "12 holdouts x 3 hashed files each");
    for line in lines {
        let mut parts = line.split_whitespace();
        let hash = parts.next().expect("sha256 digest");
        let path = parts.next().expect("holdout path");
        assert!(parts.next().is_none());
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(path.starts_with("contracts/holdouts/"));
    }
}

#[test]
fn sealed_holdout_ids_are_exactly_01_through_12() {
    let mut ids = std::collections::BTreeSet::new();
    for line in GOLDEN_MANIFEST.lines().filter(|line| !line.trim().is_empty()) {
        let path = line.split_whitespace().nth(1).expect("path");
        let case_id = path
            .strip_prefix("contracts/holdouts/")
            .and_then(|rest| rest.split('/').next())
            .expect("case directory");
        assert_eq!(case_id.len(), 2);
        assert!(case_id.bytes().all(|b| b.is_ascii_digit()));
        ids.insert(case_id.to_owned());
    }
    let expected: std::collections::BTreeSet<String> = (1..=12).map(|n| format!("{n:02}")).collect();
    assert_eq!(ids, expected);
}

#[test]
fn case_records_carry_only_content_ids_not_holdout_bytes() {
    let schema: Value = serde_json::from_str(PARITY_SCHEMA).expect("parity lock schema");
    let case_def = schema
        .get("$defs")
        .and_then(|defs| defs.get("CaseRecord"))
        .expect("CaseRecord definition");
    let required: Vec<&str> = case_def
        .get("required")
        .and_then(Value::as_array)
        .expect("required fields")
        .iter()
        .map(|item| item.as_str().expect("field name"))
        .collect();
    let expected = [
        "caseId",
        "split",
        "language",
        "seed",
        "stableCaseCountContribution",
        "inputContentId",
        "expectedTraceContentId",
        "observedTraceContentId",
        "stableReplays",
        "excluded",
    ];
    assert_eq!(required.len(), expected.len());
    for field in expected {
        assert!(required.contains(&field), "missing frozen case field {field}");
    }
    assert!(!required.iter().any(|field| {
        field.contains("bytes") || field.contains("source") || field.contains("traceJson")
    }));
}

#[test]
fn a_serialized_holdout_case_has_no_embedded_payload() {
    let mut lock = fixtures::lock();
    lock.cases[1].split = crate::model::common::Split::Holdout;
    let json = serde_json::to_string(&lock).expect("serialize lock");
    assert!(!json.contains("monolith.ts"));
    assert!(!json.contains("monolith.js"));
    assert!(!json.contains("monolith.py"));
    assert!(!json.contains("expected-trace.json"));
    assert!(json.contains("contentId"));
}

#[test]
fn ownership_freezes_the_holdout_read_denial() {
    assert!(OWNERS.contains("Default deny read on `contracts/holdouts/**` for every role"));
    assert!(OWNERS.contains("No implementer, tester, reviewer, auditor or documentation role may read holdout contents"));
}
