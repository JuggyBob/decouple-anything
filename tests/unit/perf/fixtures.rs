#![forbid(unsafe_code)]

//! Constructors for independently derived ABBA inputs.
//!
//! Nothing here calls the verdict engine: every sample value is computed from
//! the test's own `ln(candidate/baseline)` intent so assertions can compare
//! against numbers derived outside the implementation.

use crate::contracts::hash_chain::ContentId;
use crate::perf::{
    CandidateMeasurement, Fingerprint, FingerprintParts, PercentileEstimator, PerfBaseline, Sample,
    Stats, WorkloadBaseline, candidate_fingerprint, sha256_content_id, stats_from_samples,
};

pub fn cid(label: &'static [u8]) -> ContentId {
    sha256_content_id(label)
}

pub fn parts() -> FingerprintParts {
    FingerprintParts {
        workload: "workload-alpha".to_owned(),
        binary: "candidate-binary".to_owned(),
        environment: "machine-1".to_owned(),
        toolchain: "rust-1.88".to_owned(),
        os: "windows-x86_64".to_owned(),
        cpu: "cpu-model-a".to_owned(),
    }
}

pub fn fingerprint() -> Fingerprint {
    candidate_fingerprint(&parts())
}

pub fn fingerprint_with_cpu(cpu: &str) -> Fingerprint {
    let mut p = parts();
    p.cpu = cpu.to_owned();
    candidate_fingerprint(&p)
}

pub fn sample(prefix: &str, block: u64, position: u8, nanoseconds: u64) -> Sample {
    Sample {
        sample_id: format!("{prefix}-{block}-{position}"),
        block_index: block,
        position,
        nanoseconds,
    }
}

/// One full ABBA block: A at positions 0 and 3, B at positions 1 and 2.
pub fn block(prefix: &str, index: u64, a0: u64, b1: u64, b2: u64, a3: u64) -> Vec<Sample> {
    vec![
        sample(prefix, index, 0, a0),
        sample(prefix, index, 1, b1),
        sample(prefix, index, 2, b2),
        sample(prefix, index, 3, a3),
    ]
}

/// A baseline whose block `i` places `values[i].0` at both A positions.
pub fn baseline(workload_id: &str, warmup: u64, values: &[u64]) -> WorkloadBaseline {
    let samples: Vec<Sample> = values
        .iter()
        .enumerate()
        .flat_map(|(index, value)| block("base", index as u64, *value, *value, *value, *value))
        .collect();
    let stats: Stats = stats_from_samples(&samples);
    WorkloadBaseline {
        workload_id: workload_id.to_owned(),
        fingerprint: fingerprint(),
        seed: 7,
        bootstrap_seed: 42,
        run_count: values.len() as u64 * 4,
        warmup_count: warmup,
        abba_blocks: values.len() as u64,
        delay_milliseconds: 0,
        samples,
        stats,
    }
}

/// A candidate whose block `i` places `values[i]` at every position.
pub fn candidate(workload_id: &str, values: &[u64]) -> CandidateMeasurement {
    let samples: Vec<Sample> = values
        .iter()
        .enumerate()
        .flat_map(|(index, value)| block("cand", index as u64, *value, *value, *value, *value))
        .collect();
    CandidateMeasurement {
        workload_id: workload_id.to_owned(),
        fingerprint: fingerprint(),
        bootstrap_seed: 42,
        samples,
        tool_failed: false,
    }
}

/// Baseline A-value for block `index`, shared by both sides of a controlled pair.
pub fn base_value(index: usize) -> u64 {
    1_000_000 + index as u64 * 1_000
}

/// Candidate B-value for block `index` at the requested log ratio.
///
/// Deterministic sub-nanosecond jitter prevents a zero sample standard error
/// while keeping the mean ratio equal to `ratio` to within rounding.
pub fn candidate_value(index: usize, ratio: f64) -> u64 {
    let jitter = (index % 3) as i64 - 1;
    let target = (base_value(index) as f64 * ratio.exp()).round() as i64 + jitter;
    target.max(1) as u64
}

/// Build a matched baseline/candidate pair with one log ratio per block.
pub fn pair_with_ratios(
    workload_id: &str,
    warmup: u64,
    ratios: &[f64],
) -> (WorkloadBaseline, CandidateMeasurement) {
    let base_values: Vec<u64> = (0..ratios.len()).map(base_value).collect();
    let candidate_values: Vec<u64> = ratios
        .iter()
        .enumerate()
        .map(|(index, ratio)| candidate_value(index, *ratio))
        .collect();
    (
        baseline(workload_id, warmup, &base_values),
        candidate(workload_id, &candidate_values),
    )
}

/// Build a matched pair where every retained block targets the same ratio.
pub fn constant_pair(
    workload_id: &str,
    blocks: usize,
    warmup: u64,
    ratio: f64,
) -> (WorkloadBaseline, CandidateMeasurement) {
    pair_with_ratios(workload_id, warmup, &vec![ratio; blocks])
}

pub fn perf_baseline(workloads: Vec<WorkloadBaseline>) -> PerfBaseline {
    PerfBaseline {
        contract_version: "v1.0.0".to_owned(),
        content_id: cid(b"independent-perf-baseline"),
        previous_content_id: None,
        workloads,
        default_warmup_count: 3,
        percentile_estimator: PercentileEstimator::NearestRank,
    }
}
