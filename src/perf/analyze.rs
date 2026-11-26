#![forbid(unsafe_code)]

//! End-to-end perf comparison: ABBA pairing, TOST, bootstrap and total verdict.

use std::collections::{BTreeMap, BTreeSet};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::{PerfVerdict, TopLevelStatus};
use crate::perf::bootstrap::{BootstrapResult, block_bootstrap};
use crate::perf::fingerprint::{Fingerprint, fingerprint_drift};
use crate::perf::holm::holm_step_down;
use crate::perf::model::{
    Honesty, PerfBaseline, PerfMethod, PerfReport, Sample, Stats, Unverified, WorkloadBaseline,
    WorkloadReport,
};
use crate::perf::stats::{
    coefficient_of_variation, mean, nearest_rank_percentile, paired_wilcoxon_sensitivity,
    sample_standard_deviation, students_t_inverse_cdf, tost_p_values, two_sided_t_p_value,
};
use crate::perf::{
    ALPHA, BOOTSTRAP_ITERATIONS, CONTRACT_VERSION_ID, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND,
    MAX_COEFFICIENT_OF_VARIATION, MIN_RETAINED_RUNS, UPPER_EQUIVALENCE_BOUND,
};

/// Candidate samples and recorded provenance for one workload.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateMeasurement {
    pub workload_id: String,
    pub fingerprint: Fingerprint,
    pub bootstrap_seed: u64,
    pub samples: Vec<Sample>,
    /// A failed measurement tool is always INCONCLUSIVE, never a pass.
    pub tool_failed: bool,
}

/// Candidate samples and recorded provenance for one workload.
pub type CandidateSamples = CandidateMeasurement;

/// Internal decision flags for one workload, retained for aggregate precedence.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkloadOutcome {
    pub report: WorkloadReport,
    pub equivalence_p_value: f64,
    pub regressed: bool,
    pub inconclusive: bool,
    pub improved: bool,
    pub worse: bool,
    /// Sensitivity evidence only; never establishes equivalence on its own.
    pub wilcoxon_p_value: f64,
    pub bootstrap: Option<BootstrapResult>,
}

/// Group samples into `block -> position -> nanoseconds`, ignoring invalid
/// ABBA positions. Duplicate positions are resolved deterministically by the
/// last recorded sample, which keeps the input total and reproducible.
fn group_samples(samples: &[Sample]) -> BTreeMap<u64, BTreeMap<u8, u64>> {
    let mut blocks: BTreeMap<u64, BTreeMap<u8, u64>> = BTreeMap::new();
    for sample in samples {
        if sample.position > 3 {
            continue;
        }
        blocks
            .entry(sample.block_index)
            .or_default()
            .insert(sample.position, sample.nanoseconds);
    }
    blocks
}

/// Nearest-rank p50/p95/p99 of the raw nanoseconds in a baseline or candidate.
pub fn stats_from_samples(samples: &[Sample]) -> Stats {
    let mut values: Vec<f64> = samples
        .iter()
        .map(|sample| sample.nanoseconds as f64)
        .collect();
    values.sort_by(|left, right| left.total_cmp(right));
    let pick = |percentile: f64| -> u64 {
        nearest_rank_percentile(&values, percentile)
            .map(|value| value.round() as u64)
            .unwrap_or(0)
    };
    Stats {
        p50: pick(0.50),
        p95: pick(0.95),
        p99: pick(0.99),
    }
}

/// Paired log p95 ratios `ln(p95_candidate / p95_baseline)`, one per ABBA
/// block. Leading blocks with `block_index < warmup_count` are discarded.
///
/// Within a block, positions 0 and 3 are the baseline (A) readings and
/// positions 1 and 2 the candidate (B) readings; the nearest-rank p95 of each
/// pair of readings supplies the paired p95 latency. Blocks missing any of the
/// four positions are skipped rather than filled with synthetic values.
pub fn paired_log_ratios(baseline: &[Sample], candidate: &[Sample], warmup_count: u64) -> Vec<f64> {
    let baseline_blocks = group_samples(baseline);
    let candidate_blocks = group_samples(candidate);
    let mut ratios = Vec::new();
    for (block_index, baseline_positions) in &baseline_blocks {
        if *block_index < warmup_count {
            continue;
        }
        let candidate_positions = match candidate_blocks.get(block_index) {
            Some(positions) => positions,
            None => continue,
        };
        if ![0, 1, 2, 3].iter().all(|position| {
            baseline_positions.contains_key(position) && candidate_positions.contains_key(position)
        }) {
            continue;
        }
        let mut baseline_pair = [baseline_positions[&0] as f64, baseline_positions[&3] as f64];
        let mut candidate_pair = [
            candidate_positions[&1] as f64,
            candidate_positions[&2] as f64,
        ];
        baseline_pair.sort_by(|left, right| left.total_cmp(right));
        candidate_pair.sort_by(|left, right| left.total_cmp(right));
        let baseline_p95 = nearest_rank_percentile(&baseline_pair, 0.95);
        let candidate_p95 = nearest_rank_percentile(&candidate_pair, 0.95);
        if let (Some(base), Some(candidate)) = (baseline_p95, candidate_p95) {
            if base > 0.0 && candidate > 0.0 {
                let ratio = (candidate / base).ln();
                if ratio.is_finite() {
                    ratios.push(ratio);
                }
            }
        }
    }
    ratios
}

fn retained_cv(samples: &[Sample], warmup_count: u64) -> f64 {
    let values: Vec<f64> = samples
        .iter()
        .filter(|sample| sample.block_index >= warmup_count)
        .map(|sample| sample.nanoseconds as f64)
        .collect();
    coefficient_of_variation(&values)
}

/// Compare one workload. `holm_alpha` is the workload-specific Holm-adjusted
/// alpha; pass `ALPHA` for a single-workload comparison.
pub fn compare_workload(
    baseline: &WorkloadBaseline,
    candidate: &CandidateMeasurement,
    holm_alpha: f64,
) -> WorkloadOutcome {
    let mut reasons: BTreeSet<String> = BTreeSet::new();
    let mut inconclusive = false;
    let mut regressed = false;

    let drift = fingerprint_drift(&baseline.fingerprint, &candidate.fingerprint);
    if drift {
        reasons.insert("FINGERPRINT_DRIFT".to_owned());
        inconclusive = true;
    }
    if candidate.tool_failed {
        reasons.insert("TOOL_FAILURE".to_owned());
        inconclusive = true;
    }

    let ratios = paired_log_ratios(&baseline.samples, &candidate.samples, baseline.warmup_count);
    if ratios.len() < MIN_RETAINED_RUNS {
        reasons.insert("INSUFFICIENT_SAMPLES".to_owned());
        inconclusive = true;
    }

    let observation = mean(&ratios);
    let standard_error = sample_standard_deviation(&ratios) / (ratios.len() as f64).sqrt();
    let freedom = ratios.len().saturating_sub(1) as f64;
    let (difference_p, tost_pair) = if observation.is_finite()
        && standard_error.is_finite()
        && standard_error > 0.0
        && freedom > 0.0
    {
        (
            two_sided_t_p_value(observation, standard_error, freedom),
            tost_p_values(
                observation,
                standard_error,
                freedom,
                LOWER_EQUIVALENCE_BOUND,
                UPPER_EQUIVALENCE_BOUND,
            ),
        )
    } else {
        (f64::NAN, (f64::NAN, f64::NAN))
    };
    let (tost_lower_p, tost_upper_p) = tost_pair;
    if !observation.is_finite()
        || !difference_p.is_finite()
        || !tost_lower_p.is_finite()
        || !tost_upper_p.is_finite()
    {
        reasons.insert("NONFINITE_STATISTIC".to_owned());
        inconclusive = true;
    }

    let bootstrap = block_bootstrap(&ratios, candidate.bootstrap_seed, BOOTSTRAP_ITERATIONS);
    let (ci95_lower, ci95_upper) = match &bootstrap {
        Some(result) => (result.ci95_lower, result.ci95_upper),
        None => {
            reasons.insert("BOOTSTRAP_UNAVAILABLE".to_owned());
            inconclusive = true;
            (observation, observation)
        }
    };
    if !ci95_lower.is_finite() || !ci95_upper.is_finite() {
        reasons.insert("NONFINITE_STATISTIC".to_owned());
        inconclusive = true;
    }

    // Student's t CI is a cross-check on the bootstrap interval. Both upper
    // bounds are subject to the hard +10% cap.
    let critical = students_t_inverse_cdf(0.975, freedom);
    let t_ci_upper = if critical.is_finite() {
        observation + critical * standard_error
    } else {
        f64::NEG_INFINITY
    };

    let baseline_cv = retained_cv(&baseline.samples, baseline.warmup_count);
    let candidate_cv = retained_cv(&candidate.samples, baseline.warmup_count);
    let cv = if baseline_cv.is_finite() && candidate_cv.is_finite() {
        baseline_cv.max(candidate_cv)
    } else {
        f64::NAN
    };
    if !cv.is_finite() || cv > MAX_COEFFICIENT_OF_VARIATION {
        reasons.insert("HIGH_CV".to_owned());
        inconclusive = true;
    }

    if ci95_upper > HARD_UPPER_CI_CAP || t_ci_upper > HARD_UPPER_CI_CAP {
        reasons.insert("CAP_EXCEEDED".to_owned());
        regressed = true;
    }

    let equivalent = tost_lower_p < holm_alpha
        && tost_upper_p < holm_alpha
        && ci95_lower > LOWER_EQUIVALENCE_BOUND
        && ci95_upper < UPPER_EQUIVALENCE_BOUND;
    if !equivalent && !regressed {
        reasons.insert("FAILED_EQUIVALENCE".to_owned());
        inconclusive = true;
    }

    let improved = equivalent && ci95_upper < 0.0 && difference_p < holm_alpha;
    let worse = ci95_lower > 0.0 && difference_p < holm_alpha;
    if improved {
        reasons.insert("SIGNIFICANT_IMPROVEMENT".to_owned());
    }
    if worse {
        reasons.insert("SIGNIFICANT_WORSE".to_owned());
    }

    let wilcoxon_p_value = paired_wilcoxon_sensitivity(&ratios);
    if wilcoxon_p_value.is_finite() && wilcoxon_p_value < holm_alpha && worse {
        reasons.insert("SENSITIVITY_WORSE".to_owned());
    }

    let report = WorkloadReport {
        workload_id: baseline.workload_id.clone(),
        paired_log_ratios: ratios,
        mean_log_ratio: observation,
        difference_p_value: difference_p,
        tost_lower_p_value: tost_lower_p,
        tost_upper_p_value: tost_upper_p,
        ci95_lower,
        ci95_upper,
        cv,
        holm_adjusted_alpha: holm_alpha,
        bootstrap_seed: candidate.bootstrap_seed,
        method: PerfMethod::PairedTostBlockBootstrap,
        fingerprint_drift: drift,
        reason_codes: reasons.into_iter().collect(),
    };

    WorkloadOutcome {
        report,
        equivalence_p_value: tost_lower_p.max(tost_upper_p),
        regressed,
        inconclusive,
        improved,
        worse,
        wilcoxon_p_value,
        bootstrap,
    }
}

/// Perf exit code: `IMPROVED|UNCHANGED=0`, `REGRESSED=7`, `INCONCLUSIVE=8`.
pub const fn perf_exit_code(verdict: PerfVerdict) -> i32 {
    verdict.exit_code()
}

/// Canonical top-level status for a perf verdict.
pub const fn perf_top_level_status(verdict: PerfVerdict) -> TopLevelStatus {
    match verdict {
        PerfVerdict::Regressed => TopLevelStatus::PerfRegressed,
        PerfVerdict::Inconclusive => TopLevelStatus::Inconclusive,
        PerfVerdict::Unchanged | PerfVerdict::Improved => TopLevelStatus::Decoupled,
    }
}

/// Compare all workloads, apply Holm correction and emit the canonical report.
///
/// Verdict precedence is total and fail-closed: any `REGRESSED` workload wins;
/// otherwise any `INCONCLUSIVE` condition wins; otherwise `IMPROVED` requires
/// at least one improvement and no worse workload; otherwise `UNCHANGED`.
pub fn compare_all(
    baseline: &PerfBaseline,
    candidates: &[CandidateMeasurement],
    report_content_id: ContentId,
) -> PerfReport {
    let by_id: BTreeMap<&str, &CandidateMeasurement> = candidates
        .iter()
        .map(|candidate| (candidate.workload_id.as_str(), candidate))
        .collect();

    let mut paired: Vec<(&WorkloadBaseline, &CandidateMeasurement)> = Vec::new();
    let mut unverified: Vec<Unverified> = Vec::new();
    for workload in &baseline.workloads {
        match by_id.get(workload.workload_id.as_str()) {
            Some(candidate) => paired.push((workload, candidate)),
            None => unverified.push(Unverified {
                workload_id: workload.workload_id.clone(),
                reason: "missing candidate measurement".to_owned(),
            }),
        }
    }
    paired.sort_by(|left, right| left.0.workload_id.cmp(&right.0.workload_id));

    // First pass obtains equivalence p-values for the Holm step-down.
    let first_pass: Vec<WorkloadOutcome> = paired
        .iter()
        .map(|(workload, candidate)| compare_workload(workload, candidate, ALPHA))
        .collect();
    let p_values: Vec<f64> = first_pass
        .iter()
        .map(|outcome| outcome.equivalence_p_value)
        .collect();
    let adjustment = holm_step_down(&p_values, ALPHA).unwrap_or_default();

    let mut outcomes: Vec<WorkloadOutcome> = Vec::new();
    for (rank, (workload, candidate)) in paired.iter().enumerate() {
        let adjusted_alpha = adjustment
            .iter()
            .find(|(index, _)| *index == rank)
            .map(|(_, alpha)| *alpha)
            .unwrap_or(ALPHA);
        outcomes.push(compare_workload(workload, candidate, adjusted_alpha));
    }

    let mut aggregate_reasons: BTreeSet<String> = BTreeSet::new();
    let mut any_regressed = false;
    let mut any_inconclusive = !unverified.is_empty();
    let mut any_improved = false;
    let mut any_worse = false;
    if !unverified.is_empty() {
        aggregate_reasons.insert("MISSING_WORKLOAD".to_owned());
    }
    for outcome in &outcomes {
        if outcome.regressed {
            any_regressed = true;
        }
        if outcome.inconclusive {
            any_inconclusive = true;
        }
        if outcome.improved {
            any_improved = true;
        }
        if outcome.worse {
            any_worse = true;
        }
        for code in &outcome.report.reason_codes {
            aggregate_reasons.insert(code.clone());
        }
    }

    let verdict = if any_regressed {
        aggregate_reasons.insert("REGRESSED".to_owned());
        PerfVerdict::Regressed
    } else if any_inconclusive {
        aggregate_reasons.insert("INCONCLUSIVE_AGGREGATE".to_owned());
        PerfVerdict::Inconclusive
    } else if any_improved && !any_worse {
        PerfVerdict::Improved
    } else {
        PerfVerdict::Unchanged
    };

    for (workload, candidate) in &paired {
        let outcome = outcomes
            .iter()
            .find(|outcome| outcome.report.workload_id == workload.workload_id);
        if let Some(outcome) = outcome {
            if outcome.inconclusive {
                unverified.push(Unverified {
                    workload_id: workload.workload_id.clone(),
                    reason: format!("perf comparison inconclusive for {}", candidate.workload_id),
                });
            }
        }
    }
    unverified.sort_by(|left, right| {
        left.workload_id
            .cmp(&right.workload_id)
            .then_with(|| left.reason.cmp(&right.reason))
    });
    unverified.dedup_by(|left, right| {
        left.workload_id == right.workload_id && left.reason == right.reason
    });

    let recorded = outcomes.len().max(1) as u64;
    let honesty = Honesty::new(recorded).expect("recorded workload count is at least one");
    let candidate_fingerprint = candidates
        .iter()
        .min_by(|left, right| left.workload_id.cmp(&right.workload_id))
        .map(|candidate| candidate.fingerprint.clone())
        .or_else(|| {
            baseline
                .workloads
                .first()
                .map(|workload| workload.fingerprint.clone())
        })
        .expect("a perf baseline requires at least one workload");

    PerfReport {
        contract_version: CONTRACT_VERSION_ID.to_owned(),
        content_id: report_content_id,
        baseline_content_id: baseline.content_id.clone(),
        previous_content_id: baseline.content_id.clone(),
        layer: crate::contracts::envelope::Layer::Perf,
        verdict,
        exit_code: perf_exit_code(verdict),
        candidate_fingerprint,
        alpha: ALPHA,
        holm_across_workloads: true,
        lower_equivalence_bound: LOWER_EQUIVALENCE_BOUND,
        upper_equivalence_bound: UPPER_EQUIVALENCE_BOUND,
        hard_upper_ci_cap: HARD_UPPER_CI_CAP,
        workloads: outcomes.into_iter().map(|outcome| outcome.report).collect(),
        reason_codes: aggregate_reasons.into_iter().collect(),
        honesty,
        unverified,
    }
}
