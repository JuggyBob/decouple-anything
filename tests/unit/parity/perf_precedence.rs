#![forbid(unsafe_code)]

//! Performance verdict precedence and `INCONCLUSIVE` defaults. Missing or
//! drifted evidence never becomes a pass, and `p > 0.05` never proves equality.

use crate::contracts::honesty::PerfHonestyScope;
use crate::contracts::status::{GateVerdict, ParityVerdict, PerfVerdict, gate_verdict};
use crate::model::error::ModelError;
use crate::model::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, UPPER_EQUIVALENCE_BOUND,
    bounds_are_canonical, required_fields_present,
};

use super::fixtures;

#[test]
fn a_complete_report_has_every_required_field() {
    let value = serde_json::to_value(fixtures::perf_report()).expect("serialize report");
    assert!(required_fields_present(&value));
}

#[test]
fn any_missing_top_level_field_defaults_to_inconclusive() {
    const REQUIRED: [&str; 17] = [
        "contractVersion",
        "contentId",
        "baselineContentId",
        "previousContentId",
        "layer",
        "verdict",
        "exitCode",
        "candidateFingerprint",
        "alpha",
        "holmAcrossWorkloads",
        "lowerEquivalenceBound",
        "upperEquivalenceBound",
        "hardUpperCiCap",
        "workloads",
        "reasonCodes",
        "honesty",
        "unverified",
    ];
    for field in REQUIRED {
        let mut value = serde_json::to_value(fixtures::perf_report()).expect("serialize report");
        value
            .as_object_mut()
            .expect("object root")
            .remove(field);
        assert!(
            !required_fields_present(&value),
            "missing {field} must be INCONCLUSIVE"
        );
    }
}

#[test]
fn missing_nested_evidence_defaults_to_inconclusive() {
    let mut value = serde_json::to_value(fixtures::perf_report()).expect("serialize report");
    value
        .get_mut("honesty")
        .and_then(serde_json::Value::as_object_mut)
        .expect("honesty object")
        .remove("scope");
    assert!(!required_fields_present(&value));

    let mut value = serde_json::to_value(fixtures::perf_report()).expect("serialize report");
    value
        .get_mut("workloads")
        .and_then(serde_json::Value::as_array_mut)
        .expect("workloads array")[0]
        .as_object_mut()
        .expect("workload object")
        .remove("tostUpperPValue");
    assert!(!required_fields_present(&value));

    let mut value = serde_json::to_value(fixtures::perf_report()).expect("serialize report");
    value
        .as_object_mut()
        .expect("object root")
        .insert("workloads".to_owned(), serde_json::json!([]));
    assert!(!required_fields_present(&value));

    assert!(!required_fields_present(&serde_json::json!([1, 2, 3])));
}

#[test]
fn equivalence_bounds_are_the_frozen_log_values() {
    assert!((LOWER_EQUIVALENCE_BOUND - (0.95_f64).ln()).abs() < 1e-12);
    assert!((UPPER_EQUIVALENCE_BOUND - (1.05_f64).ln()).abs() < 1e-12);
    assert!((HARD_UPPER_CI_CAP - (1.10_f64).ln()).abs() < 1e-12);
    assert_eq!(ALPHA, 0.05);
    assert!(bounds_are_canonical(
        LOWER_EQUIVALENCE_BOUND,
        UPPER_EQUIVALENCE_BOUND,
        HARD_UPPER_CI_CAP
    ));
    assert!(!bounds_are_canonical(
        0.0,
        UPPER_EQUIVALENCE_BOUND,
        HARD_UPPER_CI_CAP
    ));
    assert!(!bounds_are_canonical(
        LOWER_EQUIVALENCE_BOUND,
        UPPER_EQUIVALENCE_BOUND,
        0.2
    ));
}

#[test]
fn verdict_exit_pairs_are_frozen_and_mismatch_is_rejected() {
    assert_eq!(PerfVerdict::Improved.exit_code(), 0);
    assert_eq!(PerfVerdict::Unchanged.exit_code(), 0);
    assert_eq!(PerfVerdict::Regressed.exit_code(), 7);
    assert_eq!(PerfVerdict::Inconclusive.exit_code(), 8);

    let mut report = fixtures::perf_report();
    assert!(report.validate().is_ok());
    for (verdict, exit) in [
        (PerfVerdict::Regressed, 7),
        (PerfVerdict::Inconclusive, 8),
        (PerfVerdict::Improved, 0),
    ] {
        report.verdict = verdict;
        report.exit_code = exit;
        assert!(report.validate().is_ok());
    }
    report.exit_code = 7;
    assert!(matches!(
        report.validate(),
        Err(ModelError::InvalidStructure("verdict/exitCode mismatch"))
    ));
}

#[test]
fn perf_honesty_must_match_workload_count_and_exact_scope() {
    let mut report = fixtures::perf_report();
    report.honesty = PerfHonestyScope::new(2).expect("two workloads claimed");
    assert!(matches!(report.validate(), Err(ModelError::Honesty(_))));

    let mut report = fixtures::perf_report();
    report.honesty.scope = "same on 1 workloads, not globally".to_owned();
    assert!(matches!(report.validate(), Err(ModelError::Honesty(_))));
}

#[test]
fn paired_ratio_sample_size_is_at_least_ten() {
    let mut report = fixtures::perf_report();
    report.workloads[0].paired_log_ratios = vec![0.0; 9];
    assert!(matches!(
        report.validate(),
        Err(ModelError::InvalidStructure("paired log ratios or CI"))
    ));
}

/// Independent precedence oracle for the frozen perf decision order:
/// regression → inconclusive → improvement → unchanged.
#[derive(Clone, Copy)]
struct Evidence {
    complete: bool,
    upper_ci: f64,
    drift: bool,
    cv: f64,
    tost_lower_p: f64,
    tost_upper_p: f64,
    difference_p: f64,
    improvements: u32,
    regressions: u32,
}

fn perf_verdict(e: Evidence) -> PerfVerdict {
    // Frozen precedence: an upper CI above +10% is REGRESSED before any
    // INCONCLUSIVE condition is considered.
    if e.upper_ci > HARD_UPPER_CI_CAP {
        return PerfVerdict::Regressed;
    }
    if !e.complete || e.drift || e.cv > 0.10 {
        return PerfVerdict::Inconclusive;
    }
    if e.tost_lower_p >= ALPHA || e.tost_upper_p >= ALPHA {
        return PerfVerdict::Inconclusive;
    }
    if e.improvements > 0 && e.regressions == 0 && e.difference_p < ALPHA {
        return PerfVerdict::Improved;
    }
    PerfVerdict::Unchanged
}

fn evidence() -> Evidence {
    Evidence {
        complete: true,
        upper_ci: 0.02,
        drift: false,
        cv: 0.01,
        tost_lower_p: 0.01,
        tost_upper_p: 0.01,
        difference_p: 0.9,
        improvements: 0,
        regressions: 0,
    }
}

#[test]
fn precedence_puts_regression_before_everything() {
    let mut e = evidence();
    e.upper_ci = HARD_UPPER_CI_CAP + 0.0001;
    e.drift = true;
    assert_eq!(perf_verdict(e), PerfVerdict::Regressed);
}

#[test]
fn missing_drifted_or_high_cv_evidence_is_inconclusive() {
    let mut e = evidence();
    e.complete = false;
    assert_eq!(perf_verdict(e), PerfVerdict::Inconclusive);
    let mut e = evidence();
    e.drift = true;
    assert_eq!(perf_verdict(e), PerfVerdict::Inconclusive);
    let mut e = evidence();
    e.cv = 0.1001;
    assert_eq!(perf_verdict(e), PerfVerdict::Inconclusive);
}

#[test]
fn p_above_alpha_never_establishes_equivalence() {
    let mut e = evidence();
    e.tost_upper_p = 0.06;
    assert_eq!(perf_verdict(e), PerfVerdict::Inconclusive);
    let mut e = evidence();
    e.tost_lower_p = 0.05;
    assert_eq!(perf_verdict(e), PerfVerdict::Inconclusive);
    assert_eq!(perf_verdict(evidence()), PerfVerdict::Unchanged);
}

#[test]
fn improvement_requires_significance_and_no_worse_workload() {
    let mut e = evidence();
    e.improvements = 1;
    assert_eq!(perf_verdict(e), PerfVerdict::Unchanged, "difference p is 0.9");
    e.difference_p = 0.01;
    assert_eq!(perf_verdict(e), PerfVerdict::Improved);
    e.regressions = 1;
    assert_eq!(perf_verdict(e), PerfVerdict::Unchanged);
}

#[test]
fn perf_inconclusive_cannot_become_a_gate_pass() {
    assert_eq!(
        gate_verdict(true, ParityVerdict::Parity, PerfVerdict::Inconclusive),
        GateVerdict::Inconclusive
    );
    assert_ne!(
        gate_verdict(true, ParityVerdict::Parity, PerfVerdict::Inconclusive),
        GateVerdict::Pass
    );
}
