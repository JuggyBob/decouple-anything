#![forbid(unsafe_code)]

//! Every CLI result carries a verdict that agrees with its layer exit code.

use crate::contracts::status::{
    GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus,
};
use serde_json::Value;

const VOCAB: &str = include_str!("../../../contracts/status-vocabulary.json");
const CLI_MCP: &str = include_str!("../../../docs/contracts/cli-mcp-contract.json");

fn code(frozen: &Value, layer: &str, verdict: &str) -> i64 {
    frozen["exitCodes"][layer][verdict]
        .as_i64()
        .unwrap_or_else(|| panic!("missing frozen exit code {layer}.{verdict}"))
}

#[test]
fn parity_perf_gate_and_cli_exit_maps_are_exact() {
    let frozen: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    for (verdict, expected) in [
        ("PARITY", 0),
        ("DIFF", 1),
        ("INCONCLUSIVE", 2),
        ("STALE", 3),
        ("TAMPERED", 4),
        ("WEAK_LOCK", 5),
        ("BLOCKED", 6),
    ] {
        assert_eq!(code(&frozen, "parity", verdict), expected);
    }
    for (verdict, expected) in [
        ("IMPROVED", 0),
        ("UNCHANGED", 0),
        ("REGRESSED", 7),
        ("INCONCLUSIVE", 8),
    ] {
        assert_eq!(code(&frozen, "perf", verdict), expected);
    }
    for (verdict, expected) in [
        ("PASS", 0),
        ("FAIL_PARITY", 4),
        ("FAIL_PERF", 7),
        ("FAIL_COUPLING", 9),
        ("INCONCLUSIVE", 8),
    ] {
        assert_eq!(code(&frozen, "gate", verdict), expected);
    }
    for (status, expected) in [
        ("DECOUPLED", 0),
        ("PARITY_FAILED", 4),
        ("PERF_REGRESSED", 7),
        ("STRUCTURE_FAILED", 9),
        ("INCONCLUSIVE", 8),
        ("BLOCKED", 6),
        ("NEEDS_INPUT", 2),
        ("UNSUPPORTED", 3),
    ] {
        assert_eq!(code(&frozen, "cli", status), expected);
    }
}

#[test]
fn source_exit_codes_match_the_frozen_vocabulary() {
    let frozen: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    for verdict in [
        ParityVerdict::Parity,
        ParityVerdict::Diff,
        ParityVerdict::Inconclusive,
        ParityVerdict::Stale,
        ParityVerdict::Tampered,
        ParityVerdict::WeakLock,
        ParityVerdict::Blocked,
    ] {
        assert_eq!(
            i64::from(verdict.exit_code()),
            code(&frozen, "parity", verdict.as_str())
        );
    }
    for verdict in [
        PerfVerdict::Improved,
        PerfVerdict::Unchanged,
        PerfVerdict::Regressed,
        PerfVerdict::Inconclusive,
    ] {
        assert_eq!(
            i64::from(verdict.exit_code()),
            code(&frozen, "perf", verdict.as_str())
        );
    }
    for verdict in [
        GateVerdict::Pass,
        GateVerdict::FailParity,
        GateVerdict::FailPerf,
        GateVerdict::FailCoupling,
        GateVerdict::Inconclusive,
    ] {
        assert_eq!(
            i64::from(verdict.exit_code()),
            code(&frozen, "gate", verdict.as_str())
        );
    }
    for status in [
        TopLevelStatus::Decoupled,
        TopLevelStatus::ParityFailed,
        TopLevelStatus::PerfRegressed,
        TopLevelStatus::StructureFailed,
        TopLevelStatus::Inconclusive,
        TopLevelStatus::Blocked,
        TopLevelStatus::NeedsInput,
        TopLevelStatus::Unsupported,
    ] {
        assert_eq!(
            i64::from(status.exit_code()),
            code(&frozen, "cli", status.as_str())
        );
    }
}

#[test]
fn reserved_codes_are_documented_and_signals_are_never_verdicts() {
    let frozen: Value = serde_json::from_str(VOCAB).expect("status vocabulary");
    let reserved = &frozen["exitCodes"]["reserved"];
    assert_eq!(reserved["internal"].as_i64(), Some(1));
    assert_eq!(reserved["usageOrConfig"].as_i64(), Some(2));
    assert_eq!(reserved["unsupportedOrParse"].as_i64(), Some(3));
    assert_eq!(reserved["stateConflictOrPartialApply"].as_i64(), Some(6));
    assert_eq!(reserved["sigint"].as_i64(), Some(130));
    assert_eq!(reserved["sigterm"].as_i64(), Some(143));
    for layer in ["parity", "perf", "gate", "cli"] {
        for value in frozen["exitCodes"][layer].as_object().expect("exit map").values() {
            let value = value.as_i64().expect("code");
            assert_ne!(value, 130);
            assert_ne!(value, 143);
        }
    }
}

#[test]
fn verdict_exit_mismatch_is_declared_an_internal_error() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    assert_eq!(
        frozen["envelope"]["verdictExitMismatch"].as_str(),
        Some("internal error")
    );
    assert_eq!(frozen["envelope"]["objectRoot"].as_bool(), Some(true));
    assert!(
        frozen["envelope"]["approvalToken"].is_null(),
        "no approval token may ever be issued"
    );
}
