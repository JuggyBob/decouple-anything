#![forbid(unsafe_code)]

//! Independent tests for fail-closed branches, filler statistics and fallback
//! paths revealed by the W3 cargo-llvm-cov per-file report for `src/perf/**`.

use super::fixtures::{
    candidate, cid, constant_pair, fingerprint, pair_with_ratios, parts, perf_baseline,
};
use crate::contracts::status::{PerfVerdict, TopLevelStatus};
use crate::perf::stats::{
    ln_gamma, regularized_incomplete_beta, students_t_inverse_cdf,
};
use crate::perf::{
    CandidateMeasurement, Sample, compare_all, compare_workload, perf_top_level_status,
    tost_p_values, two_sided_t_p_value,
};

fn has(report: &crate::perf::PerfReport, code: &str) -> bool {
    report.reason_codes.iter().any(|entry| entry == code)
}

#[test]
fn zero_paired_ratios_fail_closed_on_every_derived_statistic() {
    let (baseline, candidate) = constant_pair("no-ratios", 12, 0, 0.0);
    let mut empty = candidate;
    empty.samples = Vec::new();
    let outcome = compare_workload(&baseline, &empty, 0.05);
    assert!(outcome.report.paired_log_ratios.is_empty());
    assert!(outcome.report.mean_log_ratio.is_nan());
    assert!(outcome.report.difference_p_value.is_nan());
    assert!(outcome.report.tost_lower_p_value.is_nan());
    assert!(outcome.report.tost_upper_p_value.is_nan());
    assert!(outcome.report.ci95_lower.is_nan() && outcome.report.ci95_upper.is_nan());
    assert!(outcome.report.cv.is_nan());
    assert!(outcome.bootstrap.is_none());
    assert!(outcome.inconclusive);
    for code in [
        "NONFINITE_STATISTIC",
        "BOOTSTRAP_UNAVAILABLE",
        "HIGH_CV",
        "FAILED_EQUIVALENCE",
    ] {
        assert!(
            outcome.report.reason_codes.iter().any(|entry| entry == code),
            "missing {code}: {:?}",
            outcome.report.reason_codes
        );
    }
}

#[test]
fn all_zero_candidate_readings_are_not_equivalence() {
    let (baseline, _) = constant_pair("zero-readings", 12, 0, 0.0);
    let mut measurement = candidate("zero-readings", &vec![0u64; 12]);
    measurement.workload_id = "zero-readings".to_owned();
    let outcome = compare_workload(&baseline, &measurement, 0.05);
    assert!(outcome.report.paired_log_ratios.is_empty());
    assert!(outcome.inconclusive);
    assert!(outcome.report.reason_codes.iter().any(|code| code == "HIGH_CV"));
}

#[test]
fn compare_all_without_candidates_uses_baseline_fingerprint() {
    let (first, _) = constant_pair("alpha", 12, 0, 0.0);
    let (second, _) = constant_pair("beta", 12, 0, 0.0);
    let baseline = perf_baseline(vec![first, second]);
    let report = compare_all(&baseline, &[], cid(b"no-candidates"));
    assert_eq!(report.verdict, PerfVerdict::Inconclusive);
    assert_eq!(report.candidate_fingerprint, fingerprint());
    assert_eq!(report.unverified.len(), 2);
    assert!(has(&report, "MISSING_WORKLOAD"));
}

#[test]
fn unverified_entries_sort_and_dedup_deterministically() {
    let (a, _) = constant_pair("zed", 12, 0, 0.0);
    let (b, _) = constant_pair("alpha", 12, 0, 0.0);
    let (c, _) = constant_pair("alpha", 12, 0, 0.0);
    let baseline = perf_baseline(vec![a, b, c]);
    let report = compare_all(&baseline, &[], cid(b"sort-dedup"));
    let ids: Vec<&str> = report
        .unverified
        .iter()
        .map(|entry| entry.workload_id.as_str())
        .collect();
    assert_eq!(ids, vec!["alpha", "zed"]);
}

#[test]
fn holm_defaults_when_equivalence_p_value_is_non_finite() {
    let (baseline, measurement) = constant_pair("nonfinite", 12, 0, 0.0);
    let mut empty = measurement;
    empty.samples = Vec::new();
    let report = compare_all(&perf_baseline(vec![baseline]), &[empty], cid(b"nonfinite-holm"));
    assert_eq!(report.verdict, PerfVerdict::Inconclusive);
    assert!((report.workloads[0].holm_adjusted_alpha - 0.05).abs() < 1e-15);
}

#[test]
fn perf_top_level_status_is_total_over_all_verdicts() {
    assert_eq!(
        perf_top_level_status(PerfVerdict::Regressed),
        TopLevelStatus::PerfRegressed
    );
    assert_eq!(
        perf_top_level_status(PerfVerdict::Inconclusive),
        TopLevelStatus::Inconclusive
    );
    assert_eq!(
        perf_top_level_status(PerfVerdict::Unchanged),
        TopLevelStatus::Decoupled
    );
    assert_eq!(
        perf_top_level_status(PerfVerdict::Improved),
        TopLevelStatus::Decoupled
    );
}

#[test]
fn ln_gamma_reflection_and_half_integer_identity() {
    let half_pi_ln = (std::f64::consts::PI).ln() / 2.0;
    assert!((ln_gamma(0.5) - half_pi_ln).abs() < 1e-9);
    assert!((ln_gamma(1.5) - (half_pi_ln - 2.0_f64.ln())).abs() < 1e-9);
    let reflected = ln_gamma(0.25);
    assert!(reflected.is_finite());
    assert!(reflected > 0.0);
}

#[test]
fn incomplete_beta_fail_closed_and_boundary_values() {
    assert!(regularized_incomplete_beta(f64::NAN, 2.0, 0.5).is_nan());
    assert!(regularized_incomplete_beta(2.0, f64::NAN, 0.5).is_nan());
    assert!(regularized_incomplete_beta(2.0, 3.0, f64::NAN).is_nan());
    assert!(regularized_incomplete_beta(0.0, 3.0, 0.5).is_nan());
    assert!(regularized_incomplete_beta(2.0, -1.0, 0.5).is_nan());
    assert_eq!(regularized_incomplete_beta(2.0, 3.0, 0.0), 0.0);
    assert_eq!(regularized_incomplete_beta(2.0, 3.0, 1.0), 1.0);
    let middle = regularized_incomplete_beta(2.0, 3.0, 0.5);
    assert!((0.0..=1.0).contains(&middle));
}

#[test]
fn inverse_t_lower_and_upper_tails_bisect_correctly() {
    for probability in [0.025_f64, 0.1, 0.5, 0.9] {
        let quantile = students_t_inverse_cdf(probability, 8.0);
        assert!((crate::perf::students_t_cdf(quantile, 8.0) - probability).abs() < 2e-4);
    }
    assert!(students_t_inverse_cdf(f64::NAN, 8.0).is_nan());
}

#[test]
fn each_invalid_tost_argument_fails_closed() {
    let (lo, hi) = tost_p_values(0.0, f64::NAN, 9.0, -0.05, 0.05);
    assert!(lo.is_nan() && hi.is_nan());
    let (lo, hi) = tost_p_values(0.0, 0.0, 9.0, -0.05, 0.05);
    assert!(lo.is_nan() && hi.is_nan());
    let (lo, hi) = tost_p_values(0.0, 0.01, f64::INFINITY, -0.05, 0.05);
    assert!(lo.is_nan() && hi.is_nan());
    let (lo, hi) = tost_p_values(0.0, 0.01, 0.0, -0.05, 0.05);
    assert!(lo.is_nan() && hi.is_nan());
    let (lo, hi) = tost_p_values(0.0, 0.01, 9.0, f64::NAN, 0.05);
    assert!(lo.is_nan() && hi.is_nan());
    let (lo, hi) = tost_p_values(0.0, 0.01, 9.0, -0.05, f64::NEG_INFINITY);
    assert!(lo.is_nan() && hi.is_nan());
    assert!(two_sided_t_p_value(f64::INFINITY, 0.01, 9.0).is_nan());
    assert!(two_sided_t_p_value(0.0, -0.01, 9.0).is_nan());
}

#[test]
fn cache_and_fingerprint_parts_are_deterministic() {
    let first = crate::perf::candidate_fingerprint(&parts());
    let second = crate::perf::candidate_fingerprint(&parts());
    assert_eq!(first, second);
    assert_eq!(crate::perf::sha256_content_id(b"same"), crate::perf::content_id(b"same"));
}

#[test]
fn bootstrap_rejects_non_finite_resampled_means() {
    let huge = vec![1e308_f64, 1e308, 1e308, 1e308];
    assert!(crate::perf::block_bootstrap(&huge, 1, 100).is_none());
}

#[test]
fn wilcoxon_tie_correction_handles_repeated_absolute_ranks() {
    let differences = [0.01_f64, -0.01, 0.02, -0.02, 0.03, -0.03, 0.04, -0.04];
    let p = crate::perf::paired_wilcoxon_sensitivity(&differences);
    assert!((0.0..=1.0).contains(&p));
    assert!(p.is_finite());
}

#[test]
fn candidate_measurement_alias_is_the_same_type() {
    let (_baseline, measurement) = pair_with_ratios("alias", 0, &[0.01; 12]);
    let candidate: CandidateMeasurement = measurement;
    assert_eq!(candidate.workload_id, "alias");
    let sample = Sample {
        sample_id: "s".to_owned(),
        block_index: 0,
        position: 0,
        nanoseconds: 1,
    };
    assert_eq!(sample.position, 0);
}
