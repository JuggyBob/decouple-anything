#![forbid(unsafe_code)]

//! Total, fail-closed gate mapping verified against the frozen ordered rules.

use serde_json::Value;

use crate::contracts::status::{
    Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus, gate_status, gate_verdict,
};

use super::fixtures;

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

fn gate_from_str(text: &str) -> GateVerdict {
    [
        GateVerdict::Pass,
        GateVerdict::FailParity,
        GateVerdict::FailPerf,
        GateVerdict::FailCoupling,
        GateVerdict::Inconclusive,
    ]
    .into_iter()
    .find(|verdict| verdict.as_str() == text)
    .unwrap_or_else(|| panic!("unknown frozen gate verdict {text}"))
}

fn top_from_str(text: &str) -> TopLevelStatus {
    [
        TopLevelStatus::Decoupled,
        TopLevelStatus::ParityFailed,
        TopLevelStatus::PerfRegressed,
        TopLevelStatus::StructureFailed,
        TopLevelStatus::Inconclusive,
        TopLevelStatus::Blocked,
        TopLevelStatus::NeedsInput,
        TopLevelStatus::Unsupported,
    ]
    .into_iter()
    .find(|status| status.as_str() == text)
    .unwrap_or_else(|| panic!("unknown frozen top-level status {text}"))
}

fn spec_matches(spec: Option<&Value>, actual: &str) -> bool {
    match spec {
        None => true,
        Some(Value::String(text)) => text == actual,
        Some(Value::Array(items)) => items.iter().any(|item| item.as_str() == Some(actual)),
        Some(other) => panic!("unexpected frozen rule operand {other}"),
    }
}

/// Evaluate the frozen `gateMapping.orderedRules` data directly, in order,
/// independently of the Rust `gate_verdict` implementation.
fn frozen_mapping(
    coupling: bool,
    parity: ParityVerdict,
    perf: PerfVerdict,
) -> (GateVerdict, TopLevelStatus) {
    let vocab: Value = serde_json::from_str(VOCAB).expect("frozen vocabulary is JSON");
    let mapping = vocab.get("gateMapping").expect("gateMapping");
    assert_eq!(mapping.get("total"), Some(&Value::Bool(true)));
    assert_eq!(mapping.get("failClosed"), Some(&Value::Bool(true)));
    let rules = mapping
        .get("orderedRules")
        .and_then(Value::as_array)
        .expect("orderedRules array");
    for rule in rules {
        let when = rule.get("when").expect("rule when");
        let coupling_ok = when
            .get("couplingAccepted")
            .and_then(Value::as_bool)
            .map(|expected| coupling == expected)
            .unwrap_or(true);
        let parity_ok = spec_matches(when.get("parityVerdict"), parity.as_str());
        let perf_ok = spec_matches(when.get("perfVerdict"), perf.as_str());
        if coupling_ok && parity_ok && perf_ok {
            let verdict = gate_from_str(rule.get("verdict").and_then(Value::as_str).expect("verdict"));
            let status = top_from_str(
                rule.get("topLevelStatus")
                    .and_then(Value::as_str)
                    .expect("topLevelStatus"),
            );
            return (verdict, status);
        }
    }
    panic!("frozen gate mapping is not total");
}

fn frozen_exit(verdict: GateVerdict) -> i64 {
    let vocab: Value = serde_json::from_str(VOCAB).expect("frozen vocabulary is JSON");
    vocab
        .get("exitCodes")
        .and_then(|codes| codes.get("gate"))
        .and_then(|gate| gate.get(verdict.as_str()))
        .and_then(Value::as_i64)
        .unwrap_or_else(|| panic!("missing frozen gate exit for {}", verdict.as_str()))
}

#[test]
fn all_fifty_six_gate_inputs_match_the_frozen_ordered_rules() {
    let mut covered = 0;
    for coupling in [false, true] {
        for parity in PARITY {
            for perf in PERF {
                let (expected_verdict, expected_status) = frozen_mapping(coupling, parity, perf);
                assert_eq!(
                    gate_verdict(coupling, parity, perf),
                    expected_verdict,
                    "coupling={coupling} parity={} perf={}",
                    parity.as_str(),
                    perf.as_str()
                );
                assert_eq!(gate_status(expected_verdict), expected_status);
                assert_eq!(i64::from(expected_verdict.exit_code()), frozen_exit(expected_verdict));
                covered += 1;
            }
        }
    }
    assert_eq!(covered, 56, "2 coupling states x 7 parity x 4 perf");
}

#[test]
fn gate_result_derives_verdict_status_and_exit_from_the_mapping() {
    for coupling in [false, true] {
        for parity in PARITY {
            for perf in PERF {
                let (expected_verdict, expected_status) = frozen_mapping(coupling, parity, perf);
                let result = crate::model::gate::GateResult::new(
                    fixtures::cid(99),
                    Confidence::Low,
                    coupling,
                    parity,
                    perf,
                    fixtures::chain(),
                    Vec::new(),
                    crate::model::gate::GateHonesty::new(2, 3).expect("valid honesty"),
                    Vec::new(),
                );
                assert_eq!(result.verdict, expected_verdict);
                assert_eq!(result.status, expected_status);
                assert_eq!(i64::from(result.exit_code), frozen_exit(expected_verdict));
                assert!(result.validate().is_ok());
            }
        }
    }
}

#[test]
fn tampered_and_weak_lock_are_non_overridable() {
    let vocab: Value = serde_json::from_str(VOCAB).expect("frozen vocabulary is JSON");
    let non_overridable = vocab
        .get("gateMapping")
        .and_then(|mapping| mapping.get("nonOverridableParityVerdicts"))
        .and_then(Value::as_array)
        .expect("nonOverridableParityVerdicts");
    let names: Vec<&str> = non_overridable
        .iter()
        .map(|item| item.as_str().expect("string"))
        .collect();
    assert_eq!(names, vec!["TAMPERED", "WEAK_LOCK"]);

    for parity in [ParityVerdict::Tampered, ParityVerdict::WeakLock] {
        for perf in PERF {
            assert_eq!(gate_verdict(true, parity, perf), GateVerdict::FailParity);
            assert_ne!(gate_verdict(true, parity, perf), GateVerdict::Pass);
            assert_eq!(
                gate_verdict(false, parity, perf),
                GateVerdict::FailCoupling,
                "coupling failure keeps first precedence"
            );
        }
    }
}

#[test]
fn gate_inconclusive_comes_only_from_perf_inconclusive() {
    assert_eq!(
        gate_verdict(true, ParityVerdict::Parity, PerfVerdict::Inconclusive),
        GateVerdict::Inconclusive
    );
    assert_eq!(
        gate_verdict(true, ParityVerdict::Inconclusive, PerfVerdict::Inconclusive),
        GateVerdict::FailParity,
        "parity INCONCLUSIVE is a parity failure, not a gate INCONCLUSIVE"
    );
    assert_eq!(GateVerdict::Inconclusive.exit_code(), 8);
    assert_eq!(gate_status(GateVerdict::Inconclusive), TopLevelStatus::Inconclusive);
}

#[test]
fn passing_gate_requires_parity_and_stable_perf() {
    for perf in [PerfVerdict::Unchanged, PerfVerdict::Improved] {
        assert_eq!(gate_verdict(true, ParityVerdict::Parity, perf), GateVerdict::Pass);
    }
    assert_eq!(
        gate_verdict(true, ParityVerdict::Parity, PerfVerdict::Regressed),
        GateVerdict::FailPerf
    );
    assert_eq!(
        gate_verdict(false, ParityVerdict::Parity, PerfVerdict::Unchanged),
        GateVerdict::FailCoupling
    );
}
