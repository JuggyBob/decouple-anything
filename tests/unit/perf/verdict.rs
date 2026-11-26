#![forbid(unsafe_code)]

//! Total, fail-closed perf verdict precedence and cap/honesty oracles.

use super::fixtures::{
    candidate, cid, constant_pair, fingerprint, fingerprint_with_cpu, pair_with_ratios, parts,
    perf_baseline,
};
use crate::contracts::envelope::Layer;
use crate::contracts::status::{
    GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus, gate_verdict,
};
use crate::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, UPPER_EQUIVALENCE_BOUND,
    CandidateMeasurement, PerfReport, WorkloadBaseline, candidate_fingerprint, compare_all,
    compare_workload, fingerprint_drift, perf_exit_code, perf_top_level_status,
};

const VOCABULARY: &str = include_str!("../../../contracts/status-vocabulary.json");

type Pair = (WorkloadBaseline, Option<CandidateMeasurement>);

fn run(pairs: &[Pair]) -> PerfReport {
    let baselines: Vec<WorkloadBaseline> = pairs.iter().map(|(baseline, _)| baseline.clone()).collect();
    let candidates: Vec<CandidateMeasurement> = pairs
        .iter()
        .filter_map(|(_, candidate)| candidate.clone())
        .collect();
    compare_all(&perf_baseline(baselines), &candidates, cid(b"verdict-report"))
}

fn single(workload: WorkloadBaseline, candidate: CandidateMeasurement) -> PerfReport {
    run(&[(workload, Some(candidate))])
}

fn has(report: &PerfReport, code: &str) -> bool {
    report.reason_codes.iter().any(|entry| entry == code)
}

#[test]
fn hard_cap_precedence_regression_beats_inconclusive() {
    let (baseline, mut measurement) = constant_pair("regressed", 12, 0, 0.15);
    measurement.tool_failed = true;
    let report = single(baseline, measurement);
    assert_eq!(report.verdict, PerfVerdict::Regressed);
    assert!(has(&report, "CAP_EXCEEDED"));
    assert!(has(&report, "TOOL_FAILURE"), "lower-precedence evidence is retained");
    assert_eq!(report.exit_code, 7);
    assert_eq!(perf_exit_code(report.verdict), 7);
    assert_eq!(perf_top_level_status(report.verdict), TopLevelStatus::PerfRegressed);
    assert_eq!(report.layer, Layer::Perf);
}

#[test]
fn hard_cap_boundary_distinguishes_inconclusive_from_regressed() {
    let (below_base, below_candidate) = constant_pair("below-cap", 12, 0, 0.094);
    let below = single(below_base, below_candidate);
    assert_eq!(below.verdict, PerfVerdict::Inconclusive);
    assert!(!has(&below, "CAP_EXCEEDED"));
    assert!(has(&below, "FAILED_EQUIVALENCE"));

    let (above_base, above_candidate) = constant_pair("above-cap", 12, 0, 0.11);
    let above = single(above_base, above_candidate);
    assert_eq!(above.verdict, PerfVerdict::Regressed);
    assert!(has(&above, "CAP_EXCEEDED"));
    assert!(above.workloads[0].ci95_upper > HARD_UPPER_CI_CAP);
}

#[test]
fn coefficient_of_variation_above_ten_percent_is_inconclusive() {
    let (baseline, _) = constant_pair("cv", 12, 0, 0.0);
    let mut measurement = candidate(
        "cv",
        &(0..12)
            .map(|index| super::fixtures::candidate_value(index, 0.0))
            .collect::<Vec<u64>>(),
    );
    for entry in &mut measurement.samples {
        if entry.position == 0 || entry.position == 3 {
            entry.nanoseconds = if entry.block_index % 2 == 0 { 1 } else { 10_000_000 };
        }
    }
    let report = single(baseline, measurement);
    assert_eq!(report.verdict, PerfVerdict::Inconclusive);
    assert!(has(&report, "HIGH_CV"));
    assert!(!has(&report, "CAP_EXCEEDED"));
    assert!(report.workloads[0].cv > 0.10);
}

#[test]
fn insufficient_samples_missing_tool_failure_and_drift_are_inconclusive() {
    let (short_base, short_candidate) = constant_pair("short", 8, 0, 0.0);
    let short = single(short_base, short_candidate);
    assert_eq!(short.verdict, PerfVerdict::Inconclusive);
    assert!(has(&short, "INSUFFICIENT_SAMPLES"));
    assert_eq!(short.workloads[0].paired_log_ratios.len(), 8);

    let (missing_base, _) = constant_pair("missing", 12, 0, 0.0);
    let missing = run(&[(missing_base, None)]);
    assert_eq!(missing.verdict, PerfVerdict::Inconclusive);
    assert!(has(&missing, "MISSING_WORKLOAD"));
    assert!(missing.unverified.iter().any(|entry| entry.workload_id == "missing"));

    let (failed_base, mut failed_candidate) = constant_pair("failed", 12, 0, 0.0);
    failed_candidate.tool_failed = true;
    let failed = single(failed_base, failed_candidate);
    assert_eq!(failed.verdict, PerfVerdict::Inconclusive);
    assert!(has(&failed, "TOOL_FAILURE"));

    let (drift_base, mut drift_candidate) = constant_pair("drift", 12, 0, 0.0);
    drift_candidate.fingerprint = fingerprint_with_cpu("cpu-model-b");
    let drift = single(drift_base, drift_candidate);
    assert_eq!(drift.verdict, PerfVerdict::Inconclusive);
    assert!(has(&drift, "FINGERPRINT_DRIFT"));
    assert!(drift.workloads[0].fingerprint_drift);
}

#[test]
fn fingerprint_drift_compares_machine_fields_only() {
    let baseline = fingerprint();
    let drifted = fingerprint_with_cpu("cpu-model-b");
    assert!(fingerprint_drift(&baseline, &drifted));

    let mut changed_identity = parts();
    changed_identity.workload = "workload-beta".to_owned();
    changed_identity.binary = "candidate-binary-v2".to_owned();
    let identity = candidate_fingerprint(&changed_identity);
    assert!(!fingerprint_drift(&baseline, &identity));
}

#[test]
fn verdict_precedence_is_total_regressed_then_inconclusive_then_improved() {
    let (regressed_base, regressed_candidate) = constant_pair("regressed", 12, 0, 0.15);
    let (improved_base, improved_candidate) = constant_pair("improved", 12, 0, -0.02);
    let (stable_base, stable_candidate) = constant_pair("stable", 12, 0, 0.0);
    let (drift_base, mut drift_candidate) = constant_pair("drifted", 12, 0, -0.02);
    drift_candidate.fingerprint = fingerprint_with_cpu("cpu-model-z");

    let regression_wins = run(&[
        (regressed_base, Some(regressed_candidate)),
        (improved_base.clone(), Some(improved_candidate.clone())),
    ]);
    assert_eq!(regression_wins.verdict, PerfVerdict::Regressed);

    let inconclusive_wins = run(&[
        (improved_base.clone(), Some(improved_candidate.clone())),
        (drift_base, Some(drift_candidate)),
    ]);
    assert_eq!(inconclusive_wins.verdict, PerfVerdict::Inconclusive);

    let improved = run(&[(improved_base, Some(improved_candidate))]);
    assert_eq!(improved.verdict, PerfVerdict::Improved);
    assert_eq!(improved.exit_code, 0);

    let unchanged = run(&[(stable_base, Some(stable_candidate))]);
    assert_eq!(unchanged.verdict, PerfVerdict::Unchanged);
    assert_eq!(unchanged.exit_code, 0);
}

#[test]
fn non_significant_difference_with_failed_tost_is_inconclusive_not_equal() {
    let ratios: Vec<f64> = (0..12)
        .map(|index| if index < 6 { 0.098 } else { -0.098 })
        .collect();
    let (baseline, candidate) = pair_with_ratios("wide", 0, &ratios);
    let report = single(baseline, candidate);
    let workload = &report.workloads[0];
    assert!(
        workload.difference_p_value > ALPHA,
        "ordinary difference p = {}",
        workload.difference_p_value
    );
    assert_eq!(report.verdict, PerfVerdict::Inconclusive);
    assert!(has(&report, "FAILED_EQUIVALENCE"));
    assert!(!has(&report, "CAP_EXCEEDED"));
    assert!(!has(&report, "SIGNIFICANT_IMPROVEMENT"));
}

#[test]
fn report_constants_and_ordering_match_the_frozen_vocabulary() {
    let (base, candidate) = constant_pair("report", 12, 0, 0.0);
    let report = single(base, candidate);
    let value: serde_json::Value = serde_json::from_str(VOCABULARY).expect("valid vocabulary JSON");
    let verdict_name = report.verdict.as_str();
    let expected_exit = value["exitCodes"]["perf"][verdict_name]
        .as_i64()
        .expect("perf exit code");
    assert_eq!(report.exit_code as i64, expected_exit);
    assert_eq!(report.contract_version, "v1.0.0");
    assert_eq!(report.alpha, ALPHA);
    assert!(report.holm_across_workloads);
    assert_eq!(report.lower_equivalence_bound, LOWER_EQUIVALENCE_BOUND);
    assert_eq!(report.upper_equivalence_bound, UPPER_EQUIVALENCE_BOUND);
    assert_eq!(report.hard_upper_ci_cap, HARD_UPPER_CI_CAP);

    let mut sorted = report.reason_codes.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(report.reason_codes, sorted);
    let ids: Vec<&str> = report.workloads.iter().map(|item| item.workload_id.as_str()).collect();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort_unstable();
    assert_eq!(ids, sorted_ids);
}

#[test]
fn perf_verdict_maps_to_gate_fail_closed() {
    let cases = [
        (PerfVerdict::Improved, GateVerdict::Pass),
        (PerfVerdict::Unchanged, GateVerdict::Pass),
        (PerfVerdict::Regressed, GateVerdict::FailPerf),
        (PerfVerdict::Inconclusive, GateVerdict::Inconclusive),
    ];
    for (perf, expected) in cases {
        assert_eq!(gate_verdict(true, ParityVerdict::Parity, perf), expected);
    }
    for tampered in [ParityVerdict::Tampered, ParityVerdict::WeakLock, ParityVerdict::Inconclusive] {
        assert_eq!(
            gate_verdict(true, tampered, PerfVerdict::Unchanged),
            GateVerdict::FailParity
        );
    }
    assert_eq!(
        gate_verdict(false, ParityVerdict::Parity, PerfVerdict::Unchanged),
        GateVerdict::FailCoupling
    );
}

#[test]
fn compare_workload_retains_evidence_for_audit() {
    let (baseline, candidate) = constant_pair("audit", 12, 0, -0.02);
    let outcome = compare_workload(&baseline, &candidate, ALPHA);
    assert_eq!(outcome.report.workload_id, "audit");
    assert_eq!(outcome.report.paired_log_ratios.len(), 12);
    assert!(outcome.report.mean_log_ratio.is_finite());
    assert!(outcome.report.tost_lower_p_value.is_finite());
    assert!(outcome.report.tost_upper_p_value.is_finite());
    assert!(outcome.report.ci95_lower <= outcome.report.ci95_upper);
    assert!((outcome.report.holm_adjusted_alpha - ALPHA).abs() < 1e-15);
    assert!(outcome.bootstrap.is_some());
    assert!(!outcome.improved || !outcome.worse);
}
