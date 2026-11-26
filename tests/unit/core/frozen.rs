#![forbid(unsafe_code)]

//! Frozen status vocabulary, honest scopes and the result envelope.

use crate::contracts::envelope::{ErrorRecord, Layer, ResultEnvelope};
use crate::contracts::honesty::{
    HonestyError, HonestyScope, PerfHonestyScope, UnverifiedCase, parity_scope,
    parity_scope_is_valid, perf_honesty_scope, perf_honesty_scope_is_valid,
};
use crate::contracts::status::{
    CONTRACT_VERSION, Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus,
    gate_status, gate_verdict,
};

const VOCAB_JSON: &str = include_str!("../../../contracts/status-vocabulary.json");

fn vocab() -> serde_json::Value {
    serde_json::from_str(VOCAB_JSON).expect("frozen status vocabulary is strict JSON")
}

fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .expect("expected a JSON array")
        .iter()
        .map(|entry| entry.as_str().expect("expected a string").to_owned())
        .collect()
}

#[test]
fn top_level_status_strings_match_frozen_vocabulary() {
    let expected = strings(&vocab()["topLevel"]);
    let actual: Vec<&str> = [
        TopLevelStatus::Decoupled,
        TopLevelStatus::ParityFailed,
        TopLevelStatus::PerfRegressed,
        TopLevelStatus::StructureFailed,
        TopLevelStatus::Inconclusive,
        TopLevelStatus::Blocked,
        TopLevelStatus::NeedsInput,
        TopLevelStatus::Unsupported,
    ]
    .iter()
    .map(|status| status.as_str())
    .collect();
    assert_eq!(actual, expected);
}

#[test]
fn parity_perf_gate_and_confidence_strings_match_frozen_vocabulary() {
    let document = vocab();
    assert_eq!(
        strings(&document["parity"]),
        [
            ParityVerdict::Parity.as_str(),
            ParityVerdict::Diff.as_str(),
            ParityVerdict::Inconclusive.as_str(),
            ParityVerdict::Stale.as_str(),
            ParityVerdict::Tampered.as_str(),
            ParityVerdict::WeakLock.as_str(),
            ParityVerdict::Blocked.as_str(),
        ]
    );
    assert_eq!(
        strings(&document["perf"]),
        [
            PerfVerdict::Improved.as_str(),
            PerfVerdict::Unchanged.as_str(),
            PerfVerdict::Regressed.as_str(),
            PerfVerdict::Inconclusive.as_str(),
        ]
    );
    assert_eq!(
        strings(&document["gate"]),
        [
            GateVerdict::Pass.as_str(),
            GateVerdict::FailParity.as_str(),
            GateVerdict::FailPerf.as_str(),
            GateVerdict::FailCoupling.as_str(),
            GateVerdict::Inconclusive.as_str(),
        ]
    );
    assert_eq!(
        strings(&document["confidence"]),
        [
            Confidence::High.as_str(),
            Confidence::Medium.as_str(),
            Confidence::Low.as_str(),
            Confidence::Unknown.as_str(),
        ]
    );
}

#[test]
fn every_exit_code_matches_the_frozen_vocabulary() {
    let exits = &vocab()["exitCodes"];
    for (name, status) in [
        ("DECOUPLED", TopLevelStatus::Decoupled),
        ("PARITY_FAILED", TopLevelStatus::ParityFailed),
        ("PERF_REGRESSED", TopLevelStatus::PerfRegressed),
        ("STRUCTURE_FAILED", TopLevelStatus::StructureFailed),
        ("INCONCLUSIVE", TopLevelStatus::Inconclusive),
        ("BLOCKED", TopLevelStatus::Blocked),
        ("NEEDS_INPUT", TopLevelStatus::NeedsInput),
        ("UNSUPPORTED", TopLevelStatus::Unsupported),
    ] {
        assert_eq!(status.exit_code(), exits["cli"][name].as_i64().unwrap() as i32);
    }
    for (name, verdict) in [
        ("PARITY", ParityVerdict::Parity),
        ("DIFF", ParityVerdict::Diff),
        ("INCONCLUSIVE", ParityVerdict::Inconclusive),
        ("STALE", ParityVerdict::Stale),
        ("TAMPERED", ParityVerdict::Tampered),
        ("WEAK_LOCK", ParityVerdict::WeakLock),
        ("BLOCKED", ParityVerdict::Blocked),
    ] {
        assert_eq!(verdict.exit_code(), exits["parity"][name].as_i64().unwrap() as i32);
    }
    for (name, verdict) in [
        ("IMPROVED", PerfVerdict::Improved),
        ("UNCHANGED", PerfVerdict::Unchanged),
        ("REGRESSED", PerfVerdict::Regressed),
        ("INCONCLUSIVE", PerfVerdict::Inconclusive),
    ] {
        assert_eq!(verdict.exit_code(), exits["perf"][name].as_i64().unwrap() as i32);
    }
    for (name, verdict) in [
        ("PASS", GateVerdict::Pass),
        ("FAIL_PARITY", GateVerdict::FailParity),
        ("FAIL_PERF", GateVerdict::FailPerf),
        ("FAIL_COUPLING", GateVerdict::FailCoupling),
        ("INCONCLUSIVE", GateVerdict::Inconclusive),
    ] {
        assert_eq!(verdict.exit_code(), exits["gate"][name].as_i64().unwrap() as i32);
    }
}

#[test]
fn gate_mapping_is_total_and_fail_closed_for_every_combination() {
    let mapping = &vocab()["gateMapping"];
    assert_eq!(mapping["total"], true);
    assert_eq!(mapping["failClosed"], true);

    // Coupling failure has first precedence, even for otherwise passing inputs.
    for parity in [
        ParityVerdict::Parity,
        ParityVerdict::Diff,
        ParityVerdict::Tampered,
        ParityVerdict::WeakLock,
    ] {
        for perf in [
            PerfVerdict::Improved,
            PerfVerdict::Unchanged,
            PerfVerdict::Regressed,
            PerfVerdict::Inconclusive,
        ] {
            assert_eq!(gate_verdict(false, parity, perf), GateVerdict::FailCoupling);
            assert_eq!(gate_status(GateVerdict::FailCoupling), TopLevelStatus::StructureFailed);
        }
    }

    let bad_parity = [
        ParityVerdict::Diff,
        ParityVerdict::Inconclusive,
        ParityVerdict::Stale,
        ParityVerdict::Tampered,
        ParityVerdict::WeakLock,
        ParityVerdict::Blocked,
    ];
    assert_eq!(
        strings(&mapping["orderedRules"][1]["when"]["parityVerdict"]),
        bad_parity.iter().map(|p| p.as_str().to_owned()).collect::<Vec<_>>()
    );
    for parity in bad_parity {
        for perf in [
            PerfVerdict::Improved,
            PerfVerdict::Unchanged,
            PerfVerdict::Regressed,
            PerfVerdict::Inconclusive,
        ] {
            assert_eq!(gate_verdict(true, parity, perf), GateVerdict::FailParity);
            assert_eq!(gate_status(GateVerdict::FailParity), TopLevelStatus::ParityFailed);
        }
    }

    assert_eq!(
        gate_verdict(true, ParityVerdict::Parity, PerfVerdict::Regressed),
        GateVerdict::FailPerf
    );
    assert_eq!(gate_status(GateVerdict::FailPerf), TopLevelStatus::PerfRegressed);
    assert_eq!(
        gate_verdict(true, ParityVerdict::Parity, PerfVerdict::Inconclusive),
        GateVerdict::Inconclusive
    );
    assert_eq!(gate_status(GateVerdict::Inconclusive), TopLevelStatus::Inconclusive);
    for perf in [PerfVerdict::Unchanged, PerfVerdict::Improved] {
        assert_eq!(gate_verdict(true, ParityVerdict::Parity, perf), GateVerdict::Pass);
        assert_eq!(gate_status(GateVerdict::Pass), TopLevelStatus::Decoupled);
    }
    assert_eq!(
        strings(&mapping["nonOverridableParityVerdicts"]),
        vec!["TAMPERED".to_owned(), "WEAK_LOCK".to_owned()]
    );
}

#[test]
fn parity_honesty_scope_is_exact_and_rejects_alterations() {
    let honesty = &vocab()["honesty"];
    let template = honesty["parityScopeTemplate"].as_str().unwrap();
    assert_eq!(parity_scope(7).unwrap(), template.replace("{N}", "7"));
    assert_eq!(
        parity_scope(12).unwrap(),
        "same on 12 recorded cases, not globally"
    );
    assert_eq!(parity_scope(0), Err(HonestyError::ZeroCount));
    assert!(parity_scope_is_valid("same on 12 recorded cases, not globally", 12));
    assert!(!parity_scope_is_valid("same on 12 recorded cases, not globally", 13));
    assert!(!parity_scope_is_valid("same on 12 recorded case, not globally", 12));
    assert!(!parity_scope_is_valid("same on 12 recorded cases, globally", 12));
    assert!(!parity_scope_is_valid("", 12));
    assert_eq!(honesty["minimumRecordedCount"].as_u64().unwrap(), 1);
    assert_eq!(honesty["excludedCasesField"].as_str().unwrap(), "unverified");
}

#[test]
fn perf_honesty_scope_is_exact_and_rejects_alterations() {
    let document = vocab();
    let template = document["honesty"]["perfScopeTemplate"].as_str().unwrap();
    assert_eq!(perf_honesty_scope(20).unwrap(), template.replace("{N}", "20"));
    assert_eq!(
        perf_honesty_scope(20).unwrap(),
        "same on 20 workloads on this machine, not globally"
    );
    assert_eq!(perf_honesty_scope(0), Err(HonestyError::ZeroCount));
    assert!(perf_honesty_scope_is_valid(
        "same on 20 workloads on this machine, not globally",
        20
    ));
    assert!(!perf_honesty_scope_is_valid(
        "same on 20 workloads on this machine, globally",
        20
    ));
}

#[test]
fn honesty_scope_from_str_is_strict_about_decimal_shape() {
    let parsed = "same on 9 recorded cases, not globally"
        .parse::<HonestyScope>()
        .expect("valid scope");
    assert_eq!(parsed.recorded_cases, 9);
    assert!(parsed.is_valid());

    for bad in [
        "same on 09 recorded cases, not globally",
        "same on 0 recorded cases, not globally",
        "same on x recorded cases, not globally",
        "same on 9 recorded case, not globally",
        "same on 9 recorded cases globally",
        "",
    ] {
        assert!(bad.parse::<HonestyScope>().is_err(), "must reject {bad:?}");
    }
}

#[test]
fn perf_honesty_scope_newtype_roundtrips() {
    let scope = PerfHonestyScope::new(3).expect("scope");
    assert_eq!(scope.scope, "same on 3 workloads on this machine, not globally");
    assert_eq!(scope.recorded_workloads, 3);
    assert!(scope.is_valid());
}

#[test]
fn envelope_carries_the_frozen_fields_and_exact_honesty() {
    let honesty = HonestyScope::parity(12, vec![]).expect("honesty");
    let envelope = ResultEnvelope::new(
        Layer::Gate,
        GateVerdict::Pass.as_str(),
        0,
        TopLevelStatus::Decoupled.as_str(),
        Confidence::High,
        honesty,
        vec![],
        serde_json::json!({"ok": true}),
    );
    let value = serde_json::to_value(&envelope).expect("serialize envelope");
    assert_eq!(value["contractVersion"], CONTRACT_VERSION);
    assert_eq!(value["layer"], "gate");
    assert_eq!(value["verdict"], "PASS");
    assert_eq!(value["exitCode"], 0);
    assert_eq!(value["status"], "DECOUPLED");
    assert_eq!(value["confidence"], "high");
    assert_eq!(
        value["honesty"]["scope"],
        "same on 12 recorded cases, not globally"
    );
    assert_eq!(value["honesty"]["recordedCases"], 12);
    assert_eq!(value["unverified"], serde_json::json!([]));
    assert_eq!(value["errors"], serde_json::json!([]));
    assert!(value.get("injectionSignals").is_none());
    assert_eq!(value["taintBlocked"], false);
    assert_eq!(value["requiresFreshSession"], false);
    assert_eq!(value["approvalToken"], serde_json::Value::Null);
    assert_eq!(value["posted"], false);
    assert_eq!(value["truncated"], false);

    let mut unknown = value;
    unknown["extraField"] = serde_json::json!(1);
    assert!(serde_json::from_value::<ResultEnvelope<serde_json::Value>>(unknown).is_err());
}

#[test]
fn unverified_case_and_error_record_reject_unknown_fields() {
    let case = UnverifiedCase {
        case_id: "13".to_owned(),
        reason: "excluded".to_owned(),
    };
    let value = serde_json::to_value(&case).expect("serialize case");
    let mut unknown = value.clone();
    unknown["injected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<UnverifiedCase>(unknown).is_err());
    assert!(serde_json::from_value::<UnverifiedCase>(value).is_ok());

    let error = ErrorRecord::new("TAMPERED", "scope mismatch");
    assert_eq!(error.retryable, false);
    let mut bad = serde_json::to_value(&error).expect("serialize error");
    bad["unexpected"] = serde_json::json!(1);
    assert!(serde_json::from_value::<ErrorRecord>(bad).is_err());
}
