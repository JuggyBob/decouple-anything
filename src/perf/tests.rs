#![forbid(unsafe_code)]

//! Unit tests for `src/perf`, including independent `statrs@0.18.0` checks.

use statrs::distribution::{ContinuousCDF, Normal, StudentsT};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::{PerfVerdict, TopLevelStatus};
use crate::perf::analyze::{
    CandidateMeasurement, compare_all, compare_workload, paired_log_ratios,
};
use crate::perf::bootstrap::block_bootstrap;
use crate::perf::fingerprint::{
    Fingerprint, FingerprintParts, candidate_fingerprint, content_id, fingerprint_drift,
};
use crate::perf::holm::{holm_adjusted_alpha, holm_step_down};
use crate::perf::model::{Honesty, PercentileEstimator, Sample, WorkloadBaseline};
use crate::perf::rng::SplitMix64;
use crate::perf::stats::{
    coefficient_of_variation, difference_p_value, ln_gamma, mean, nearest_rank_index,
    nearest_rank_percentile, normal_cdf, paired_wilcoxon_sensitivity, regularized_incomplete_beta,
    sample_standard_deviation, sample_variance, students_t_cdf, students_t_inverse_cdf,
    tost_p_values, two_sided_t_p_value,
};
use crate::perf::{
    ALPHA, BOOTSTRAP_ITERATIONS, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND,
    MAX_COEFFICIENT_OF_VARIATION, MIN_RETAINED_RUNS, UPPER_EQUIVALENCE_BOUND,
};

fn test_fingerprint(environment: &str) -> Fingerprint {
    candidate_fingerprint(&FingerprintParts {
        workload: "workload".to_owned(),
        binary: "binary".to_owned(),
        environment: environment.to_owned(),
        toolchain: "1.88.0".to_owned(),
        os: "windows".to_owned(),
        cpu: "x86_64".to_owned(),
    })
}

fn make_samples(base: u64, candidate: u64, blocks: u64, jitter: u64) -> Vec<Sample> {
    let mut samples = Vec::new();
    for block in 0..blocks {
        let wobble = (block % 7) * jitter;
        let positions = [
            (0, base + wobble),
            (1, candidate + wobble),
            (2, candidate + wobble + 1),
            (3, base + wobble + 1),
        ];
        for (position, nanoseconds) in positions {
            samples.push(Sample {
                sample_id: format!("s-{block}-{position}"),
                block_index: block,
                position,
                nanoseconds,
            });
        }
    }
    samples
}

fn baseline_for(id: &str, samples: Vec<Sample>, warmup: u64, seed: u64) -> WorkloadBaseline {
    let abba_blocks = (samples.len() / 4) as u64;
    let stats = crate::perf::analyze::stats_from_samples(&samples);
    WorkloadBaseline {
        workload_id: id.to_owned(),
        fingerprint: test_fingerprint("env-A"),
        seed: 7,
        bootstrap_seed: seed,
        run_count: samples.len() as u64,
        warmup_count: warmup,
        abba_blocks,
        delay_milliseconds: 0,
        samples,
        stats,
    }
}

fn candidate_for(samples: Vec<Sample>, seed: u64, environment: &str) -> CandidateMeasurement {
    CandidateMeasurement {
        workload_id: "case".to_owned(),
        fingerprint: test_fingerprint(environment),
        bootstrap_seed: seed,
        samples,
        tool_failed: false,
    }
}

fn runtime_bounds() -> (f64, f64, f64) {
    (
        LOWER_EQUIVALENCE_BOUND,
        UPPER_EQUIVALENCE_BOUND,
        HARD_UPPER_CI_CAP,
    )
}

#[test]
fn frozen_constants_are_the_exact_logarithms() {
    let (lower, upper, cap) = runtime_bounds();
    assert!((lower - 0.95_f64.ln()).abs() < 1e-15);
    assert!((upper - 1.05_f64.ln()).abs() < 1e-15);
    assert!((cap - 1.10_f64.ln()).abs() < 1e-15);
    assert_eq!(ALPHA, 0.05);
    assert_eq!(MIN_RETAINED_RUNS, 10);
    assert!(lower < 0.0);
    assert!(upper > 0.0);
    assert!(lower.abs() > upper);
    assert!(cap > upper);
    assert_eq!(MAX_COEFFICIENT_OF_VARIATION, 0.10);
}

#[test]
fn nearest_rank_is_one_based_ceil_and_clamped() {
    assert_eq!(nearest_rank_index(0, 0.95), None);
    assert_eq!(nearest_rank_index(20, 0.95), Some(18));
    assert_eq!(nearest_rank_index(10, 0.95), Some(9));
    assert_eq!(nearest_rank_index(40, 0.025), Some(0));
    assert_eq!(nearest_rank_index(3, 0.0), None);
    assert_eq!(nearest_rank_index(3, 1.01), None);
    let sorted = [1.0, 2.0, 3.0, 4.0, 5.0];
    assert_eq!(nearest_rank_percentile(&sorted, 0.95), Some(5.0));
    assert_eq!(nearest_rank_percentile(&sorted, 0.5), Some(3.0));
}

#[test]
fn descriptive_statistics_and_cv() {
    let values = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0];
    assert_eq!(mean(&values), 5.0);
    assert!((sample_variance(&values) - 32.0 / 7.0).abs() < 1e-12);
    assert!((sample_standard_deviation(&values) - (32.0_f64 / 7.0).sqrt()).abs() < 1e-12);
    assert!((coefficient_of_variation(&values) - (32.0_f64 / 7.0).sqrt() / 5.0).abs() < 1e-12);
    assert!(mean(&[]).is_nan());
    assert!(coefficient_of_variation(&[0.0, 0.0]).is_nan());
}

#[test]
fn log_gamma_and_incomplete_beta_match_known_values() {
    assert!(ln_gamma(1.0).abs() < 1e-10);
    assert!((ln_gamma(5.0) - 24_f64.ln()).abs() < 1e-10);
    assert!((regularized_incomplete_beta(1.0, 1.0, 0.5) - 0.5).abs() < 1e-12);
    let x = 0.25;
    assert!(
        (regularized_incomplete_beta(1.0, 2.0, x) - (1.0 - (1.0 - x) * (1.0 - x))).abs() < 1e-12
    );
    assert_eq!(regularized_incomplete_beta(1.0, 1.0, 0.0), 0.0);
    assert_eq!(regularized_incomplete_beta(1.0, 1.0, 1.0), 1.0);
    assert!(regularized_incomplete_beta(0.0, 1.0, 0.5).is_nan());
}

#[test]
fn students_t_cdf_matches_statrs_studentst_and_continuouscdf() {
    for freedom in [1.0_f64, 2.0, 5.0, 10.0, 30.0] {
        let distribution = StudentsT::new(0.0, 1.0, freedom).expect("valid StudentsT");
        for x in [-3.0_f64, -1.0, -0.25, 0.0, 0.5, 1.0, 2.5] {
            let ours = students_t_cdf(x, freedom);
            let reference = distribution.cdf(x);
            assert!(
                (ours - reference).abs() < 5e-10,
                "x={x} df={freedom}: ours={ours} statrs={reference}"
            );
        }
    }
    assert!(students_t_cdf(0.0, 0.0).is_nan());
    assert!((students_t_cdf(0.0, 10.0) - 0.5).abs() < 1e-12);
}

#[test]
fn inverse_students_t_matches_statrs_inverse_cdf() {
    for freedom in [5.0_f64, 10.0, 30.0] {
        let distribution = StudentsT::new(0.0, 1.0, freedom).expect("valid StudentsT");
        for probability in [0.9_f64, 0.95, 0.975] {
            let ours = students_t_inverse_cdf(probability, freedom);
            let reference = distribution.inverse_cdf(probability);
            assert!(
                (ours - reference).abs() < 2e-4,
                "p={probability} df={freedom}: ours={ours} statrs={reference}"
            );
        }
    }
    assert!(students_t_inverse_cdf(1.0, 10.0).is_nan());
}

#[test]
fn p_values_match_statrs_and_p_greater_than_005_is_not_equivalence() {
    let observation: f64 = 0.03;
    let error: f64 = 0.03;
    let freedom = 9.0_f64;
    let distribution = StudentsT::new(0.0, 1.0, freedom).expect("valid StudentsT");
    let statistic = (observation / error).abs();
    let reference_difference = 2.0 * (1.0 - distribution.cdf(statistic));
    assert!(
        (two_sided_t_p_value(observation, error, freedom) - reference_difference).abs() < 5e-10
    );

    let lower_reference = 1.0 - distribution.cdf((observation - LOWER_EQUIVALENCE_BOUND) / error);
    let upper_reference = distribution.cdf((observation - UPPER_EQUIVALENCE_BOUND) / error);
    let (lower, upper) = tost_p_values(
        observation,
        error,
        freedom,
        LOWER_EQUIVALENCE_BOUND,
        UPPER_EQUIVALENCE_BOUND,
    );
    assert!((lower - lower_reference).abs() < 5e-10);
    assert!((upper - upper_reference).abs() < 5e-10);

    // The ordinary difference test is non-significant here, yet TOST rejects
    // equivalence: p > 0.05 must never be read as proof of equality.
    assert!(difference_p_value(observation, error, freedom) > ALPHA);
    assert!(upper > ALPHA);
    let (nan_lower, nan_upper) = tost_p_values(0.0, 0.0, freedom, -1.0, 1.0);
    assert!(nan_lower.is_nan() && nan_upper.is_nan());
}

#[test]
fn normal_cdf_and_wilcoxon_sensitivity_match_statrs_and_expectation() {
    let normal = Normal::new(0.0, 1.0).expect("valid Normal");
    for x in [-2.5_f64, -0.5, 0.0, 0.75, 2.0] {
        assert!((normal_cdf(x) - normal.cdf(x)).abs() < 3e-7);
    }
    let symmetric = [-2.0_f64, -1.0, 1.0, 2.0, -0.5, 0.5];
    let sensitivity = paired_wilcoxon_sensitivity(&symmetric);
    assert!(sensitivity > 0.9 && sensitivity <= 1.0);
    let shifted = [1.0_f64, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
    assert!(paired_wilcoxon_sensitivity(&shifted) < 0.05);
    assert!(paired_wilcoxon_sensitivity(&[1.0, 2.0]).is_nan());
}

#[test]
fn splitmix64_is_replayable_and_index_is_bounded() {
    let mut first = SplitMix64::new(42);
    let mut second = SplitMix64::new(42);
    for _ in 0..64 {
        assert_eq!(first.next_u64(), second.next_u64());
    }
    let mut generator = SplitMix64::new(0);
    for _ in 0..128 {
        let index = generator.next_index(17).expect("non-empty range");
        assert!(index < 17);
    }
    assert_eq!(generator.next_index(0), None);
}

#[test]
fn block_bootstrap_is_deterministic_and_ordered() {
    let ratios: Vec<f64> = (0..24)
        .map(|index| (index as f64 - 12.0) / 1000.0)
        .collect();
    let first = block_bootstrap(&ratios, 99, 2000).expect("bootstrap");
    let second = block_bootstrap(&ratios, 99, 2000).expect("bootstrap");
    let different = block_bootstrap(&ratios, 100, 2000).expect("bootstrap");
    assert_eq!(first, second);
    assert_ne!(first, different);
    assert!(first.ci95_lower <= first.bootstrap_mean);
    assert!(first.bootstrap_mean <= first.ci95_upper);
    assert_eq!(first.iterations, 2000);
    assert_eq!(first.seed, 99);
    assert!(first.block_length >= 1);
    assert!(block_bootstrap(&[1.0], 1, 10).is_none());
    assert!(block_bootstrap(&ratios, 1, 0).is_none());
}

#[test]
fn holm_correction_is_monotone_and_total() {
    assert_eq!(holm_adjusted_alpha(ALPHA, 0, 4), Some(0.0125));
    assert_eq!(holm_adjusted_alpha(ALPHA, 3, 4), Some(0.05));
    assert_eq!(holm_adjusted_alpha(ALPHA, 4, 4), None);
    assert_eq!(holm_adjusted_alpha(0.0, 0, 1), None);
    let adjusted = holm_step_down(&[0.04, 0.01, 0.03], ALPHA).expect("holm");
    assert_eq!(adjusted, vec![(1, 0.05 / 3.0), (2, 0.025), (0, 0.05)]);
    assert!(holm_step_down(&[f64::NAN], ALPHA).is_none());
}

#[test]
fn fingerprints_are_deterministic_and_detect_drift() {
    let first = test_fingerprint("env-A");
    let second = test_fingerprint("env-A");
    let drifted = test_fingerprint("env-B");
    assert_eq!(first, second);
    assert!(!fingerprint_drift(&first, &second));
    assert!(fingerprint_drift(&first, &drifted));
    assert_eq!(content_id(b"abc").as_str().len(), 71);
    assert!(content_id(b"abc").as_str().starts_with("sha256:"));
}

#[test]
fn abba_pairing_uses_nearest_rank_and_discards_warmup() {
    let samples = make_samples(1000, 1050, 5, 10);
    let all = paired_log_ratios(&samples, &samples, 0);
    assert_eq!(all.len(), 5);
    for ratio in &all {
        assert!(*ratio > 0.0);
    }
    let warm = paired_log_ratios(&samples, &samples, 2);
    assert_eq!(warm.len(), 3);
    let mut malformed = samples.clone();
    malformed.retain(|sample| sample.position != 2);
    assert_eq!(paired_log_ratios(&malformed, &malformed, 0).len(), 0);
    assert_eq!(paired_log_ratios(&samples, &[], 0).len(), 0);
}

#[test]
fn equivalent_workload_is_unchanged_when_not_improved() {
    let baseline_samples = make_samples(1000, 1000, 20, 2);
    let candidate_samples = make_samples(1000, 1002, 20, 2);
    let baseline = baseline_for("case", baseline_samples, 3, 11);
    let candidate = candidate_for(candidate_samples, 11, "env-A");
    let outcome = compare_workload(&baseline, &candidate, ALPHA);
    assert!(!outcome.regressed);
    assert!(!outcome.inconclusive);
    assert!(!outcome.improved);
    assert_eq!(outcome.report.workload_id, "case");
    assert_eq!(outcome.report.paired_log_ratios.len(), 17);
    assert!(outcome.report.holm_adjusted_alpha <= ALPHA);
    assert!(outcome.report.ci95_upper < UPPER_EQUIVALENCE_BOUND);
    assert!(outcome.wilcoxon_p_value.is_finite());
}

#[test]
fn regression_cap_has_precedence_over_everything() {
    let baseline_samples = make_samples(1000, 1000, 20, 2);
    let candidate_samples = make_samples(1000, 1400, 20, 2);
    let mut baseline = baseline_for("case", baseline_samples, 3, 12);
    baseline.samples[0].sample_id = "drifted".to_owned();
    let mut candidate = candidate_for(candidate_samples, 12, "env-B");
    candidate.tool_failed = true;
    let outcome = compare_workload(&baseline, &candidate, ALPHA);
    assert!(outcome.regressed);
    assert!(
        outcome
            .report
            .reason_codes
            .contains(&"CAP_EXCEEDED".to_owned())
    );
    assert!(outcome.report.fingerprint_drift);
    assert!(
        outcome
            .report
            .reason_codes
            .contains(&"TOOL_FAILURE".to_owned())
    );
}

#[test]
fn missing_power_drift_and_tool_failure_default_to_inconclusive() {
    let short = make_samples(1000, 1000, 4, 2);
    let baseline = baseline_for("case", short.clone(), 0, 13);
    let candidate = candidate_for(short, 13, "env-A");
    let outcome = compare_workload(&baseline, &candidate, ALPHA);
    assert!(outcome.inconclusive);
    assert!(
        outcome
            .report
            .reason_codes
            .contains(&"INSUFFICIENT_SAMPLES".to_owned())
    );

    let long = make_samples(1000, 1000, 20, 2);
    let baseline = baseline_for("case", long.clone(), 3, 14);
    let drifted = candidate_for(long.clone(), 14, "env-Z");
    assert!(compare_workload(&baseline, &drifted, ALPHA).inconclusive);
    let mut failed = candidate_for(long, 14, "env-A");
    failed.tool_failed = true;
    assert!(compare_workload(&baseline, &failed, ALPHA).inconclusive);
}

#[test]
fn high_cv_defaults_to_inconclusive() {
    let mut baseline_samples = Vec::new();
    let mut candidate_samples = Vec::new();
    for block in 0..20_u64 {
        let wobble = if block % 2 == 0 { 400 } else { 1200 };
        for position in 0..4_u8 {
            let baseline_ns = 1000 + wobble;
            let candidate_ns = baseline_ns + 2;
            baseline_samples.push(Sample {
                sample_id: format!("b-{block}-{position}"),
                block_index: block,
                position,
                nanoseconds: baseline_ns,
            });
            candidate_samples.push(Sample {
                sample_id: format!("c-{block}-{position}"),
                block_index: block,
                position,
                nanoseconds: candidate_ns,
            });
        }
    }
    let baseline = baseline_for("case", baseline_samples, 3, 15);
    let candidate = candidate_for(candidate_samples, 15, "env-A");
    let outcome = compare_workload(&baseline, &candidate, ALPHA);
    assert!(outcome.report.cv > MAX_COEFFICIENT_OF_VARIATION);
    assert!(outcome.inconclusive);
    assert!(outcome.report.reason_codes.contains(&"HIGH_CV".to_owned()));
}

#[test]
fn improvement_requires_significance_and_no_regression() {
    let baseline_samples = make_samples(1000, 1000, 24, 1);
    let candidate_samples = make_samples(1000, 970, 24, 1);
    let baseline = baseline_for("case", baseline_samples, 3, 16);
    let candidate = candidate_for(candidate_samples, 16, "env-A");
    let outcome = compare_workload(&baseline, &candidate, ALPHA);
    assert!(outcome.improved);
    assert!(!outcome.worse);
    assert!(!outcome.regressed);
    assert!(!outcome.inconclusive);
    assert!(outcome.report.ci95_upper < 0.0);
}

fn perf_baseline(workloads: Vec<WorkloadBaseline>) -> crate::perf::PerfBaseline {
    crate::perf::PerfBaseline {
        contract_version: crate::perf::CONTRACT_VERSION_ID.to_owned(),
        content_id: content_id(b"baseline"),
        previous_content_id: None,
        workloads,
        default_warmup_count: 3,
        percentile_estimator: PercentileEstimator::NearestRank,
    }
}

#[test]
fn compare_all_applies_holm_and_total_precedence() {
    let mut workloads = Vec::new();
    let mut candidates = Vec::new();
    for (index, ratio) in [(1_u64, 1002_u64), (2, 1400)] {
        let id = format!("workload-{index}");
        let base_samples = make_samples(1000, 1000, 20, 1);
        let candidate_samples = make_samples(1000, ratio, 20, 1);
        let mut baseline = baseline_for(&id, base_samples, 3, 20 + index);
        baseline.workload_id = id.clone();
        let mut candidate = candidate_for(candidate_samples, 20 + index, "env-A");
        candidate.workload_id = id;
        workloads.push(baseline);
        candidates.push(candidate);
    }
    let report = compare_all(
        &perf_baseline(workloads),
        &candidates,
        content_id(b"report"),
    );
    assert_eq!(report.verdict, PerfVerdict::Regressed);
    assert_eq!(report.exit_code, 7);
    assert!(report.reason_codes.contains(&"REGRESSED".to_owned()));
    assert!(
        report
            .workloads
            .iter()
            .any(|w| w.holm_adjusted_alpha == ALPHA / 2.0)
    );
    assert!(report.honesty.is_valid());
    assert_eq!(report.honesty.recorded_workloads, 2);
}

#[test]
fn compare_all_is_inconclusive_when_a_candidate_is_missing() {
    let baseline = baseline_for("case", make_samples(1000, 1000, 20, 2), 3, 21);
    let report = compare_all(
        &perf_baseline(vec![baseline]),
        &[],
        content_id(b"missing-report"),
    );
    assert_eq!(report.verdict, PerfVerdict::Inconclusive);
    assert_eq!(report.exit_code, 8);
    assert!(report.reason_codes.contains(&"MISSING_WORKLOAD".to_owned()));
    assert!(
        report
            .unverified
            .iter()
            .any(|entry| entry.workload_id == "case")
    );
    assert_eq!(
        report.honesty.scope,
        "same on 1 workloads on this machine, not globally"
    );
}

#[test]
fn exit_codes_and_top_level_statuses_are_total() {
    assert_eq!(crate::perf::perf_exit_code(PerfVerdict::Improved), 0);
    assert_eq!(crate::perf::perf_exit_code(PerfVerdict::Unchanged), 0);
    assert_eq!(crate::perf::perf_exit_code(PerfVerdict::Regressed), 7);
    assert_eq!(crate::perf::perf_exit_code(PerfVerdict::Inconclusive), 8);
    assert_eq!(
        crate::perf::perf_top_level_status(PerfVerdict::Regressed),
        TopLevelStatus::PerfRegressed
    );
    assert_eq!(
        crate::perf::perf_top_level_status(PerfVerdict::Inconclusive),
        TopLevelStatus::Inconclusive
    );
    assert_eq!(
        crate::perf::perf_top_level_status(PerfVerdict::Unchanged),
        TopLevelStatus::Decoupled
    );
}

#[test]
fn honesty_scope_and_json_contract_are_byte_exact() {
    let honesty = Honesty::new(3).expect("honesty");
    assert_eq!(
        honesty.scope,
        "same on 3 workloads on this machine, not globally"
    );
    assert!(honesty.is_valid());
    assert!(Honesty::new(0).is_err());
    assert!(
        !Honesty {
            scope: honesty.scope.clone(),
            recorded_workloads: 4
        }
        .is_valid()
    );
}

#[test]
fn serde_contract_types_reject_unknown_fields_and_round_trip() {
    let baseline = baseline_for("case", make_samples(1000, 1000, 4, 1), 0, 1);
    let json = serde_json::to_string(&baseline).expect("serialize baseline");
    assert!(json.contains("\"workloadId\":\"case\""));
    assert!(!json.contains("\"percentileEstimator\""));
    let decoded: WorkloadBaseline = serde_json::from_str(&json).expect("decode baseline");
    assert_eq!(decoded, baseline);
    let unknown = json.replace("\"workloadId\"", "\"surprise\":1,\"workloadId\"");
    assert!(serde_json::from_str::<WorkloadBaseline>(&unknown).is_err());
    let id: ContentId = content_id(b"x");
    assert!(crate::contracts::hash_chain::is_valid(id.as_str()));
    assert_eq!(BOOTSTRAP_ITERATIONS, 10_000);
}
