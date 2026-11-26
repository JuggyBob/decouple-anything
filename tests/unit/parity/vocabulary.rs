#![forbid(unsafe_code)]

//! Closed verdict vocabularies and disjoint, frozen exit codes.

use crate::contracts::status::{
    Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus,
};

/// Frozen JSON is read at compile time only as a binding oracle; holdout
/// bytes are never referenced.
const VOCAB: &str = include_str!("../../../contracts/status-vocabulary.json");

const PARITY: [ParityVerdict; 7] = [
    ParityVerdict::Parity,
    ParityVerdict::Diff,
    ParityVerdict::Inconclusive,
    ParityVerdict::Stale,
    ParityVerdict::Tampered,
    ParityVerdict::WeakLock,
    ParityVerdict::Blocked,
];
const PERF: [PerfVerdict; 4] = [
    PerfVerdict::Improved,
    PerfVerdict::Unchanged,
    PerfVerdict::Regressed,
    PerfVerdict::Inconclusive,
];
const GATE: [GateVerdict; 5] = [
    GateVerdict::Pass,
    GateVerdict::FailParity,
    GateVerdict::FailPerf,
    GateVerdict::FailCoupling,
    GateVerdict::Inconclusive,
];
const TOP: [TopLevelStatus; 8] = [
    TopLevelStatus::Decoupled,
    TopLevelStatus::ParityFailed,
    TopLevelStatus::PerfRegressed,
    TopLevelStatus::StructureFailed,
    TopLevelStatus::Inconclusive,
    TopLevelStatus::Blocked,
    TopLevelStatus::NeedsInput,
    TopLevelStatus::Unsupported,
];
const CONFIDENCE: [Confidence; 4] = [
    Confidence::High,
    Confidence::Medium,
    Confidence::Low,
    Confidence::Unknown,
];

#[test]
fn parity_vocabulary_is_exactly_the_seven_frozen_verdicts() {
    let actual: Vec<&str> = PARITY.iter().map(|v| v.as_str()).collect();
    assert_eq!(
        actual,
        vec![
            "PARITY",
            "DIFF",
            "INCONCLUSIVE",
            "STALE",
            "TAMPERED",
            "WEAK_LOCK",
            "BLOCKED"
        ]
    );
}

#[test]
fn perf_vocabulary_is_exactly_the_four_frozen_verdicts() {
    let actual: Vec<&str> = PERF.iter().map(|v| v.as_str()).collect();
    assert_eq!(
        actual,
        vec!["IMPROVED", "UNCHANGED", "REGRESSED", "INCONCLUSIVE"]
    );
}

#[test]
fn gate_vocabulary_is_exactly_the_five_frozen_verdicts() {
    let actual: Vec<&str> = GATE.iter().map(|v| v.as_str()).collect();
    assert_eq!(
        actual,
        vec!["PASS", "FAIL_PARITY", "FAIL_PERF", "FAIL_COUPLING", "INCONCLUSIVE"]
    );
}

#[test]
fn top_level_and_confidence_vocabularies_are_closed() {
    let top: Vec<&str> = TOP.iter().map(|v| v.as_str()).collect();
    assert_eq!(
        top,
        vec![
            "DECOUPLED",
            "PARITY_FAILED",
            "PERF_REGRESSED",
            "STRUCTURE_FAILED",
            "INCONCLUSIVE",
            "BLOCKED",
            "NEEDS_INPUT",
            "UNSUPPORTED"
        ]
    );
    let confidence: Vec<&str> = CONFIDENCE.iter().map(|v| v.as_str()).collect();
    assert_eq!(confidence, vec!["high", "medium", "low", "unknown"]);
}

#[test]
fn parity_exit_codes_are_exact_and_distinct() {
    let codes: Vec<i32> = PARITY.iter().map(|v| v.exit_code()).collect();
    assert_eq!(codes, vec![0, 1, 2, 3, 4, 5, 6]);
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 7, "no two parity verdicts may share an exit code");
}

#[test]
fn perf_exit_codes_are_exact() {
    let codes: Vec<i32> = PERF.iter().map(|v| v.exit_code()).collect();
    assert_eq!(codes, vec![0, 0, 7, 8]);
    assert_eq!(
        PerfVerdict::Improved.exit_code(),
        PerfVerdict::Unchanged.exit_code(),
        "only IMPROVED and UNCHANGED may share an exit code"
    );
    assert_ne!(PerfVerdict::Regressed.exit_code(), PerfVerdict::Inconclusive.exit_code());
}

#[test]
fn gate_exit_codes_are_exact_and_distinct() {
    let codes: Vec<i32> = GATE.iter().map(|v| v.exit_code()).collect();
    assert_eq!(codes, vec![0, 4, 7, 9, 8]);
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 5, "no two gate verdicts may share an exit code");
}

#[test]
fn signal_exit_codes_are_never_verdicts() {
    for verdict in PARITY {
        assert!(![130, 143].contains(&verdict.exit_code()));
    }
    for verdict in PERF {
        assert!(![130, 143].contains(&verdict.exit_code()));
    }
    for verdict in GATE {
        assert!(![130, 143].contains(&verdict.exit_code()));
    }
    for status in TOP {
        assert!(![130, 143].contains(&status.exit_code()));
    }
}

#[test]
fn serde_rejects_unknown_verdict_wire_values() {
    assert!(serde_json::from_str::<ParityVerdict>("\"PROBABLY_PARITY\"").is_err());
    assert!(serde_json::from_str::<PerfVerdict>("\"EQUAL\"").is_err());
    assert!(serde_json::from_str::<GateVerdict>("\"GREEN\"").is_err());
}

#[test]
fn source_vocabulary_and_exit_codes_match_the_frozen_json() {
    let frozen: serde_json::Value = serde_json::from_str(VOCAB).expect("frozen status vocabulary");
    let strings = |key: &str| -> Vec<String> {
        frozen
            .get(key)
            .and_then(serde_json::Value::as_array)
            .unwrap_or_else(|| panic!("missing frozen array {key}"))
            .iter()
            .map(|v| v.as_str().expect("string entry").to_owned())
            .collect()
    };
    assert_eq!(strings("parity"), PARITY.iter().map(|v| v.as_str()).collect::<Vec<_>>());
    assert_eq!(strings("perf"), PERF.iter().map(|v| v.as_str()).collect::<Vec<_>>());
    assert_eq!(strings("gate"), GATE.iter().map(|v| v.as_str()).collect::<Vec<_>>());
    assert_eq!(strings("topLevel"), TOP.iter().map(|v| v.as_str()).collect::<Vec<_>>());
    assert_eq!(
        strings("confidence"),
        CONFIDENCE.iter().map(|v| v.as_str()).collect::<Vec<_>>()
    );

    let exits = frozen.get("exitCodes").expect("exitCodes object");
    let code = |layer: &str, verdict: &str| -> i64 {
        exits
            .get(layer)
            .and_then(|group| group.get(verdict))
            .and_then(serde_json::Value::as_i64)
            .unwrap_or_else(|| panic!("missing frozen exit {layer}.{verdict}"))
    };
    for verdict in PARITY {
        assert_eq!(code("parity", verdict.as_str()), i64::from(verdict.exit_code()));
    }
    for verdict in PERF {
        assert_eq!(code("perf", verdict.as_str()), i64::from(verdict.exit_code()));
    }
    for verdict in GATE {
        assert_eq!(code("gate", verdict.as_str()), i64::from(verdict.exit_code()));
    }
    for status in TOP {
        assert_eq!(code("cli", status.as_str()), i64::from(status.exit_code()));
    }
}
