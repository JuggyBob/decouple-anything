#![forbid(unsafe_code)]

//! The status vocabulary is a closed set in both published locations.

use serde_json::Value;

const VOCAB: &str = include_str!("../../contracts/status-vocabulary.json");
const VOCAB_DOC: &str = include_str!("../../docs/contracts/status-vocabulary.json");

fn parse(text: &str) -> Value {
    serde_json::from_str(text).expect("frozen status-vocabulary.json must be valid JSON")
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .expect("vocabulary field must be an array")
        .iter()
        .map(|item| item.as_str().expect("vocabulary entry must be a string"))
        .collect()
}

#[test]
fn contract_and_doc_vocabulary_copies_are_byte_identical() {
    assert_eq!(VOCAB, VOCAB_DOC, "published vocabulary drifted from authority");
}

#[test]
fn contract_version_is_frozen() {
    assert_eq!(parse(VOCAB)["contractVersion"].as_str(), Some("v1.0.0"));
}

#[test]
fn top_level_vocabulary_is_the_exact_closed_set() {
    assert_eq!(
        strings(&parse(VOCAB)["topLevel"]),
        vec![
            "DECOUPLED",
            "PARITY_FAILED",
            "PERF_REGRESSED",
            "STRUCTURE_FAILED",
            "INCONCLUSIVE",
            "BLOCKED",
            "NEEDS_INPUT",
            "UNSUPPORTED",
        ]
    );
}

#[test]
fn layer_vocabularies_are_exact_closed_sets() {
    let vocab = parse(VOCAB);
    assert_eq!(
        strings(&vocab["parity"]),
        vec!["PARITY", "DIFF", "INCONCLUSIVE", "STALE", "TAMPERED", "WEAK_LOCK", "BLOCKED"]
    );
    assert_eq!(
        strings(&vocab["perf"]),
        vec!["IMPROVED", "UNCHANGED", "REGRESSED", "INCONCLUSIVE"]
    );
    assert_eq!(
        strings(&vocab["gate"]),
        vec!["PASS", "FAIL_PARITY", "FAIL_PERF", "FAIL_COUPLING", "INCONCLUSIVE"]
    );
    assert_eq!(strings(&vocab["confidence"]), vec!["high", "medium", "low", "unknown"]);
}

#[test]
fn inspector_process_exit_codes_are_distinct_from_jsonrpc_codes() {
    let values: Vec<i64> = parse(VOCAB)["inspectorProcessExitCodesAreNotJsonRpcErrorCodes"]
        .as_array()
        .expect("inspector exit code list")
        .iter()
        .map(|item| item.as_i64().expect("integer"))
        .collect();
    assert_eq!(values, vec![4, 5, 6, 10]);
}

#[test]
fn machine_tokens_and_forbidden_user_claims_are_frozen() {
    let vocab = parse(VOCAB);
    assert_eq!(
        strings(&vocab["forbiddenUserFacingStandaloneClaims"]),
        vec!["success", "pass", "ok", "green", "verified", "likely"]
    );
    assert_eq!(
        strings(&vocab["internalMachineTokens"]),
        vec!["PASS", "FAIL_*", "DONE", "SELF_REPORT"]
    );
}
