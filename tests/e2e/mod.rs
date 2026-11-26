#![forbid(unsafe_code)]

//! Independent, fail-closed end-to-end verification for `decouple-anything`.
//!
//! These tests drive the shipped CLI and stdio MCP binaries as external
//! processes. Target fixture code is never executed by this test process: it
//! is only read as untrusted bytes and passed as relative selectors. No shell,
//! no repository-controlled execution, no retry, no snapshot write and no
//! re-record-to-pass path exists here.

pub mod clean_undo;
pub mod fixture_flow;
pub mod mcp_surface;
pub mod parity_gate_chain;

use serde_json::Value;

/// The three in-scope MVP fixtures (Rust/Go are v2-only by contract).
pub const FIXTURES: [(&str, &str); 3] = [
    ("ts", "tests/fixtures/monolith-ts"),
    ("js", "tests/fixtures/monolith-ts/src/legacy.js"),
    ("py", "tests/fixtures/monolith-python"),
];

pub const TOP_STATUSES: [&str; 8] = [
    "DECOUPLED",
    "PARITY_FAILED",
    "PERF_REGRESSED",
    "STRUCTURE_FAILED",
    "INCONCLUSIVE",
    "BLOCKED",
    "NEEDS_INPUT",
    "UNSUPPORTED",
];

/// Run the canonical CLI binary with JSON output and parse its single envelope.
pub fn cli_json(args: &[&str]) -> (i32, Value) {
    let binary = std::env::var("W3_E2E_CLI_EXE").expect("W3_E2E_CLI_EXE must be set by runner");
    let mut argv: Vec<String> = vec!["--format".to_owned(), "json".to_owned()];
    argv.extend(args.iter().map(|a| (*a).to_owned()));
    let output = std::process::Command::new(&binary)
        .args(&argv)
        .output()
        .expect("CLI child spawn");
    let code = output.status.code().unwrap_or(-1);
    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "CLI JSON mode must emit exactly one line");
    let value: Value = serde_json::from_str(lines[0]).expect("one object-root JSON envelope");
    (code, value)
}

/// The verdict -> exit map is total and disjoint across every layer.
pub fn expected_exit(layer: &str, verdict: &str) -> i32 {
    match (layer, verdict) {
        ("cli", "DECOUPLED") => 0,
        ("cli", "PARITY_FAILED") => 4,
        ("cli", "PERF_REGRESSED") => 7,
        ("cli", "STRUCTURE_FAILED") => 9,
        ("cli", "INCONCLUSIVE") => 8,
        ("cli", "BLOCKED") => 6,
        ("cli", "NEEDS_INPUT") => 2,
        ("cli", "UNSUPPORTED") => 3,
        ("parity", "PARITY") => 0,
        ("parity", "DIFF") => 1,
        ("parity", "INCONCLUSIVE") => 2,
        ("parity", "STALE") => 3,
        ("parity", "TAMPERED") => 4,
        ("parity", "WEAK_LOCK") => 5,
        ("parity", "BLOCKED") => 6,
        ("perf", "IMPROVED") | ("perf", "UNCHANGED") => 0,
        ("perf", "REGRESSED") => 7,
        ("perf", "INCONCLUSIVE") => 8,
        ("gate", "PASS") => 0,
        ("gate", "FAIL_PARITY") => 4,
        ("gate", "FAIL_PERF") => 7,
        ("gate", "FAIL_COUPLING") => 9,
        ("gate", "INCONCLUSIVE") => 8,
        (other_layer, other_verdict) => {
            panic!("non-canonical envelope: {other_layer}/{other_verdict}")
        }
    }
}

/// Assert every frozen envelope invariant on one CLI JSON result.
pub fn assert_canonical_envelope(code: i32, value: &Value) {
    assert!(value.is_object(), "envelope must be object-root");
    for key in [
        "contractVersion",
        "layer",
        "verdict",
        "exitCode",
        "status",
        "confidence",
        "honesty",
        "unverified",
        "data",
        "errors",
        "taintBlocked",
        "requiresFreshSession",
        "approvalToken",
        "posted",
        "truncated",
    ] {
        assert!(value.get(key).is_some(), "missing envelope key {key}");
    }
    assert_eq!(value["contractVersion"], serde_json::json!("v1.0.0"));
    assert!(value["approvalToken"].is_null(), "approvalToken must be JSON null");
    assert_eq!(value["posted"], serde_json::json!(false));
    let layer = value["layer"].as_str().expect("layer string");
    assert!(matches!(layer, "cli" | "parity" | "perf" | "gate"));
    let verdict = value["verdict"].as_str().expect("verdict string");
    let status = value["status"].as_str().expect("status string");
    assert!(TOP_STATUSES.contains(&status), "non-canonical status {status}");
    assert_eq!(code, expected_exit(layer, verdict), "verdict/exit mismatch");
    assert_eq!(
        value["exitCode"].as_i64().expect("exitCode int"),
        code as i64,
        "envelope exitCode disagrees with process exit"
    );
    let scope = value["honesty"]["scope"].as_str().expect("honesty.scope");
    assert!(scope.starts_with("same on "), "bad honesty prefix: {scope}");
    assert!(
        scope.ends_with(" recorded cases, not globally"),
        "bad honesty suffix: {scope}"
    );
    let digits = scope
        .strip_prefix("same on ")
        .and_then(|rest| rest.strip_suffix(" recorded cases, not globally"))
        .expect("scope shape");
    let recorded: u64 = digits.parse().expect("numeric honesty count");
    assert!(recorded >= 1, "honesty count must be at least one");
    assert_eq!(value["honesty"]["recordedCases"], serde_json::json!(recorded));
    assert!(value["unverified"].is_array());
    assert!(matches!(value["confidence"].as_str(), Some("high" | "medium" | "low" | "unknown")));
}

/// Send the 7 canonical pipeline stages plus proofs in frozen execution order.
pub const PIPELINE: [&str; 23] = [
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
];
