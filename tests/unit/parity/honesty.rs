#![forbid(unsafe_code)]

//! Byte-equal honesty scope, recorded-count accounting and `TAMPERED` on a
//! missing or altered scope.

use crate::contracts::honesty::{
    HonestyError, HonestyScope, PerfHonestyScope, UnverifiedCase, parity_scope,
    parity_scope_is_valid, perf_honesty_scope, perf_honesty_scope_is_valid,
};
use crate::model::error::ModelError;
use crate::model::parity::parity_honesty_is_canonical;

use super::fixtures;

#[test]
fn parity_scope_is_byte_exact_for_small_and_large_counts() {
    assert_eq!(
        parity_scope(1).expect("one case"),
        "same on 1 recorded cases, not globally"
    );
    assert_eq!(
        parity_scope(12).expect("twelve cases"),
        "same on 12 recorded cases, not globally"
    );
    let large = parity_scope(9_876_543).expect("large count");
    assert_eq!(large, "same on 9876543 recorded cases, not globally");
}

#[test]
fn parity_scope_rejects_zero_count() {
    assert_eq!(parity_scope(0), Err(HonestyError::ZeroCount));
    assert!(!parity_scope_is_valid("same on 0 recorded cases, not globally", 0));
}

#[test]
fn altered_or_missing_scope_is_not_valid() {
    let canonical = "same on 3 recorded cases, not globally";
    assert!(parity_scope_is_valid(canonical, 3));

    let tampered = [
        "",
        "same on 3 recorded cases",
        "same on 3 recorded cases, not globally.",
        "Same on 3 recorded cases, not globally",
        "same on 03 recorded cases, not globally",
        "same on  3 recorded cases, not globally",
        "same on 4 recorded cases, not globally",
        "same on 3 recorded case, not globally",
        "same on 3 recorded cases, globally",
    ];
    for scope in tampered {
        assert!(
            !parity_scope_is_valid(scope, 3),
            "altered scope must be invalid: {scope:?}"
        );
    }
}

#[test]
fn from_str_parses_canonical_and_rejects_leading_zero() {
    let parsed: HonestyScope = "same on 7 recorded cases, not globally"
        .parse()
        .expect("canonical scope");
    assert_eq!(parsed.recorded_cases, 7);
    assert!(parsed.is_valid());

    assert_eq!(
        "same on 007 recorded cases, not globally".parse::<HonestyScope>(),
        Err(HonestyError::Mismatch)
    );
    assert!(matches!(
        "same on 0 recorded cases, not globally".parse::<HonestyScope>(),
        Err(HonestyError::Mismatch)
    ));
    assert!(matches!(
        "nonsense".parse::<HonestyScope>(),
        Err(HonestyError::Mismatch)
    ));
}

#[test]
fn honesty_scope_parity_sorts_and_dedups_unverified() {
    let unverified = vec![
        UnverifiedCase { case_id: "09".into(), reason: "b".into() },
        UnverifiedCase { case_id: "03".into(), reason: "c".into() },
        UnverifiedCase { case_id: "03".into(), reason: "a".into() },
        UnverifiedCase { case_id: "03".into(), reason: "a".into() },
    ];
    let scope = HonestyScope::parity(2, unverified).expect("two stable cases");
    assert!(scope.is_valid());
    assert_eq!(scope.scope, "same on 2 recorded cases, not globally");
    assert_eq!(scope.recorded_cases, 2);
}

#[test]
fn unverified_case_denies_unknown_fields() {
    let json = r#"{"caseId":"03","reason":"excluded","extra":"x"}"#;
    assert!(serde_json::from_str::<UnverifiedCase>(json).is_err());
}

#[test]
fn perf_honesty_scope_is_byte_exact_and_rejects_alteration() {
    let scope = PerfHonestyScope::new(4).expect("four workloads");
    assert_eq!(scope.scope, "same on 4 workloads on this machine, not globally");
    assert!(scope.is_valid());
    assert_eq!(perf_honesty_scope(1).expect("one workload"), "same on 1 workloads on this machine, not globally");
    assert_eq!(perf_honesty_scope(0), Err(HonestyError::ZeroCount));
    assert!(!perf_honesty_scope_is_valid("same on 4 workloads, not globally", 4));
    assert!(!perf_honesty_scope_is_valid(
        "same on 4 workloads on this machine, not globally",
        5
    ));
}

#[test]
fn gate_honesty_requires_both_nonzero_counts() {
    assert!(crate::model::gate::GateHonesty::new(0, 3).is_err());
    assert!(crate::model::gate::GateHonesty::new(2, 0).is_err());
    let honesty = crate::model::gate::GateHonesty::new(2, 3).expect("valid counts");
    assert!(honesty.is_valid());
    assert_eq!(honesty.scope, "same on 2 recorded cases, not globally");
    assert_eq!(honesty.recorded_cases, 2);
    assert_eq!(honesty.recorded_workloads, 3);
}

#[test]
fn tampered_gate_scope_fails_closed() {
    let mut result = fixtures::gate();
    assert!(result.validate().is_ok());
    result.honesty.scope = "same on 9 recorded cases, not globally".to_owned();
    assert!(matches!(result.validate(), Err(ModelError::Honesty(_))));

    let mut missing = fixtures::gate();
    missing.honesty.scope = String::new();
    assert!(matches!(missing.validate(), Err(ModelError::Honesty(_))));
}

#[test]
fn tampered_lock_scope_fails_closed() {
    let mut lock = fixtures::lock();
    assert!(lock.validate().is_ok());

    lock.honesty.scope = "same on 20 recorded cases, not globally".to_owned();
    lock.integrity_checksum = lock.compute_integrity_checksum().expect("recomputed checksum");
    assert!(matches!(lock.validate(), Err(ModelError::Honesty(_))));
}

#[test]
fn tampered_scope_also_breaks_the_integrity_checksum() {
    let mut lock = fixtures::lock();
    assert!(lock.integrity_is_valid());
    lock.honesty.scope = "same on 2 recorded cases, not globally!".to_owned();
    assert!(
        !lock.integrity_is_valid(),
        "a scope edit without checksum recomputation is detectable"
    );
}

#[test]
fn recorded_cases_must_equal_stable_case_count() {
    let mut lock = fixtures::lock();
    assert_eq!(lock.stable_case_count(), 2);
    lock.honesty = HonestyScope::parity(3, Vec::new()).expect("three claimed cases");
    lock.integrity_checksum = lock.compute_integrity_checksum().expect("recomputed checksum");
    assert!(matches!(lock.validate(), Err(ModelError::Honesty(_))));
}

#[test]
fn canonical_helper_agrees_with_the_contract_predicate() {
    assert!(parity_honesty_is_canonical("same on 5 recorded cases, not globally", 5));
    assert!(!parity_honesty_is_canonical("same on 5 recorded cases, not globally", 6));
}
