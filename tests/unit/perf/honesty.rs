#![forbid(unsafe_code)]

//! Exact perf honesty scope oracles against the frozen status vocabulary.

use super::fixtures::{cid, constant_pair, perf_baseline};
use crate::contracts::honesty::{HonestyError, perf_honesty_scope, perf_honesty_scope_is_valid};
use crate::perf::{Honesty, compare_all};

const VOCABULARY: &str = include_str!("../../../contracts/status-vocabulary.json");

fn perf_template() -> String {
    let value: serde_json::Value = serde_json::from_str(VOCABULARY).expect("valid vocabulary JSON");
    value["honesty"]["perfScopeTemplate"]
        .as_str()
        .expect("perfScopeTemplate")
        .to_owned()
}

#[test]
fn scope_is_byte_exact_for_every_recorded_count() {
    let template = perf_template();
    assert_eq!(template, "same on {N} workloads on this machine, not globally");
    for count in [1_u64, 2, 10, 123] {
        let expected = template.replace("{N}", &count.to_string());
        let honesty = Honesty::new(count).expect("nonzero count");
        assert_eq!(honesty.scope, expected);
        assert_eq!(honesty.recorded_workloads, count);
        assert!(honesty.is_valid());
        assert_eq!(perf_honesty_scope(count).expect("nonzero count"), expected);
        assert!(perf_honesty_scope_is_valid(&expected, count));
    }
}

#[test]
fn zero_count_leading_zero_and_wording_drift_fail_closed() {
    let template = perf_template();
    assert!(matches!(Honesty::new(0), Err(HonestyError::ZeroCount)));
    assert!(perf_honesty_scope(0).is_err());

    let leading_zero = template.replace("{N}", "03");
    let wrong_wording = "same on 3 recorded cases, not globally".to_owned();
    let wrong_machine = "same on 3 workloads, not globally".to_owned();
    let count_mismatch = template.replace("{N}", "4");
    let empty = "".to_owned();

    for drift in [
        leading_zero,
        wrong_wording,
        wrong_machine,
        count_mismatch,
        empty,
    ] {
        assert!(
            !perf_honesty_scope_is_valid(&drift, 3),
            "drifted scope was accepted: {drift}"
        );
    }
}

#[test]
fn vocabulary_flags_force_decimal_without_leading_zero() {
    let value: serde_json::Value = serde_json::from_str(VOCABULARY).expect("valid vocabulary JSON");
    assert_eq!(value["honesty"]["minimumRecordedCount"], 1);
    assert_eq!(value["honesty"]["countIsDecimalWithoutLeadingZero"], true);
    assert_eq!(value["honesty"]["missingOrMismatchedScopeVerdict"], "TAMPERED");
    assert_eq!(value["honesty"]["excludedCasesField"], "unverified");
}

#[test]
fn report_honesty_counts_only_replayed_workloads() {
    let (workload, candidate) = constant_pair("alpha", 12, 0, 0.0);
    let mut missing = workload.clone();
    missing.workload_id = "beta".to_owned();
    let baseline = perf_baseline(vec![workload, missing]);
    let report = compare_all(&baseline, &[candidate], cid(b"honesty-report"));
    assert_eq!(report.honesty.recorded_workloads, 1);
    assert_eq!(
        report.honesty.scope,
        perf_template().replace("{N}", "1")
    );
    assert!(report.honesty.is_valid());
    assert!(report
        .unverified
        .iter()
        .any(|entry| entry.workload_id == "beta"));
}
