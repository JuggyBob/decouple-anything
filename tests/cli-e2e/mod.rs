#![forbid(unsafe_code)]

//! Independent CLI-surface end-to-end suite. It treats the binary as a black
//! box and never imports implementation helpers from `src/**`.

pub mod canonical_surface;
pub mod fixture_matrix;

use serde_json::Value;

/// All 33 canonical commands, excluding only the long-lived `mcp` server.
pub const COMMANDS: [&str; 33] = [
    "setup",
    "doctor",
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
    "undo",
    "quarantine",
    "promote",
    "status",
    "metrics",
    "export",
    "config",
    "mcp",
];

pub const PARITY_COMMANDS: [&str; 8] = [
    "parity-plan",
    "parity-record",
    "parity-stabilize",
    "parity-precheck",
    "parity-check",
    "parity-strength",
    "parity-holdout",
    "parity-postcheck",
];

pub const PERF_COMMANDS: [&str; 6] = [
    "bench",
    "perf-fingerprint",
    "perf-baseline-record",
    "perf-candidate-measure",
    "perf-compare",
    "perf-ci",
];

pub const GATE_COMMANDS: [&str; 2] = ["gate", "promote"];

/// Invoke the shipped CLI binary and return process exit, stdout and stderr.
pub fn cli_raw(args: &[&str]) -> (i32, String, String) {
    let binary = std::env::var("W3_E2E_CLI_EXE").expect("W3_E2E_CLI_EXE must be set");
    let output = std::process::Command::new(&binary)
        .args(args)
        .output()
        .expect("CLI child spawn");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// JSON mode must produce exactly one parseable object-root envelope.
pub fn cli_json(args: &[&str]) -> (i32, Value) {
    let mut argv = vec!["--format", "json"];
    argv.extend_from_slice(args);
    let (code, stdout, _stderr) = cli_raw(&argv);
    let lines: Vec<&str> = stdout.lines().filter(|line| !line.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "JSON mode emitted {} lines", lines.len());
    let value: Value = serde_json::from_str(lines[0]).expect("object-root envelope");
    (code, value)
}
