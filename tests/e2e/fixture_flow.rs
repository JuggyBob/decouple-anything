#![forbid(unsafe_code)]

//! Monolith -> coupling -> seams -> staged apply -> parity -> perf -> gate,
//! driven through the shipped CLI binary for every in-scope TS/JS/Python
//! fixture. All target bytes stay untrusted relative selectors.

use serde_json::Value;

use super::{FIXTURES, PIPELINE, assert_canonical_envelope, cli_json, expected_exit};

/// Every canonical stage returns one well-formed envelope with a verdict that
/// is consistent with the process exit code and the honesty vocabulary.
#[test]
fn full_pipeline_is_canonical_on_every_fixture() {
    for (name, _root) in FIXTURES {
        let mut saw_analyze = false;
        let mut saw_apply = false;
        let mut saw_parity = false;
        let mut saw_perf = false;
        let mut saw_gate = false;
        for command in PIPELINE {
            let (code, value) = cli_json(&["--project", ".", command]);
            assert_canonical_envelope(code, &value);
            let layer = value["layer"].as_str().unwrap();
            match command {
                "analyze" => {
                    saw_analyze = true;
                    assert_eq!(layer, "cli");
                }
                "apply-step" => {
                    saw_apply = true;
                    assert_eq!(layer, "cli");
                }
                "parity-check" | "parity-postcheck" => {
                    saw_parity = true;
                    assert_eq!(layer, "parity");
                    assert_eq!(code, expected_exit("parity", "INCONCLUSIVE"));
                }
                "perf-compare" | "perf-ci" => {
                    saw_perf = true;
                    assert_eq!(layer, "perf");
                    assert_eq!(code, expected_exit("perf", "INCONCLUSIVE"));
                }
                "gate" => {
                    saw_gate = true;
                    assert_eq!(layer, "gate");
                    assert_eq!(code, expected_exit("gate", "INCONCLUSIVE"));
                }
                _ => {}
            }
            let data_command = value["data"]["command"].as_str().unwrap_or("");
            assert_eq!(data_command, command, "data.command must name the invoked command");
        }
        assert!(saw_analyze && saw_apply && saw_parity && saw_perf && saw_gate, "{name}");
    }
}

/// The engine never claims more than it replayed: with no stored parity lock
/// the closed honest verdict is INCONCLUSIVE on every proof layer, and the
/// unverified list explains exactly why.
#[test]
fn honest_inconclusive_is_not_a_pass() {
    for (name, _root) in FIXTURES {
        for (command, layer, code) in [
            ("parity-check", "parity", expected_exit("parity", "INCONCLUSIVE")),
            ("perf-compare", "perf", expected_exit("perf", "INCONCLUSIVE")),
            ("gate", "gate", expected_exit("gate", "INCONCLUSIVE")),
        ] {
            let (exit, value) = cli_json(&["--project", ".", command]);
            assert_eq!(exit, code, "{name}/{command}");
            assert_eq!(value["verdict"], serde_json::json!("INCONCLUSIVE"));
            assert_eq!(value["status"], serde_json::json!("INCONCLUSIVE"));
            assert_eq!(value["layer"], serde_json::json!(layer));
            let unverified = value["unverified"].as_array().expect("unverified array");
            assert!(!unverified.is_empty(), "{name}/{command} must disclose exclusions");
            let text = serde_json::to_string(&value).unwrap().to_ascii_lowercase();
            for forbidden in ["\"success\"", "\"pass\"", "\"ok\"", "\"green\"", "\"verified\""] {
                assert!(!text.contains(forbidden), "forbidden standalone claim {forbidden}");
            }
        }
    }
}

/// CLI output is deterministic: the same command on the same fixture yields
/// the same envelope and the same process exit, with no mutation of inputs.
#[test]
fn repeated_invocations_are_deterministic() {
    for (name, _root) in FIXTURES {
        for command in ["analyze", "seams", "plan", "gate"] {
            let (first_code, first): (i32, Value) = cli_json(&["--project", ".", command]);
            let (second_code, second): (i32, Value) = cli_json(&["--project", ".", command]);
            assert_eq!(first_code, second_code, "{name}/{command}");
            assert_eq!(first, second, "{name}/{command} envelope drift");
        }
    }
}
