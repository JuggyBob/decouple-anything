#![forbid(unsafe_code)]

//! Canonical CLI surface: help completeness, forbidden-flag fail-closed and
//! text/JSON encoding invariants, verified against the shipped binary.

use crate::tests::e2e::{assert_canonical_envelope, expected_exit};

use super::{COMMANDS, cli_json, cli_raw};

#[test]
fn help_lists_every_canonical_command() {
    let (code, stdout, _stderr) = cli_raw(&["--help"]);
    assert_eq!(code, 0, "clap --help must exit zero");
    for command in COMMANDS {
        assert!(stdout.contains(command), "--help omitted {command}");
    }
    for forbidden in ["--allow-shell", "--no-redact", "--include-pii", "--allow-local-db"] {
        assert!(!stdout.contains(forbidden), "forbidden flag in help: {forbidden}");
    }
}

#[test]
fn forbidden_flags_are_fail_closed_without_an_envelope() {
    for forbidden in ["--allow-shell", "--no-redact", "--include-pii", "--allow-local-db"] {
        let (code, stdout, _stderr) = cli_raw(&[forbidden, "status", "--format", "json"]);
        assert_ne!(code, 0, "{forbidden} was accepted");
        assert!(!stdout.trim_start().starts_with('{'), "{forbidden} emitted an envelope");
    }
}

#[test]
fn text_format_emits_the_frozen_prefix_lines() {
    let (code, stdout, _stderr) = cli_raw(&["--format", "text", "--project", ".", "status"]);
    assert_eq!(code, expected_exit("cli", "INCONCLUSIVE"));
    let lines: Vec<&str> = stdout.lines().collect();
    for (index, prefix) in [
        "status: ",
        "layer: ",
        "verdict: ",
        "exitCode: ",
        "confidence: ",
        "scope: ",
    ]
    .iter()
    .enumerate()
    {
        assert!(lines[index].starts_with(prefix), "line {index}: {line}", line = lines[index]);
    }
}

#[test]
fn json_and_text_modes_report_the_same_verdict_and_exit() {
    let (json_code, json_value) = cli_json(&["--project", ".", "gate"]);
    assert_canonical_envelope(json_code, &json_value);
    let (text_code, text, _stderr) = cli_raw(&["--format", "text", "--project", ".", "gate"]);
    assert_eq!(text_code, json_code);
    let verdict = json_value["verdict"].as_str().unwrap();
    assert!(text.contains(&format!("verdict: {verdict}")));
    assert!(text.contains(&format!("exitCode: {json_code}")));
}
