#![forbid(unsafe_code)]

//! Deterministic moving-block bootstrap over paired log p95 ratios.
//!
//! Each input ratio is one ABBA block, so resampling contiguous overlapping
//! runs of ratios preserves the local dependence introduced by interleaving.
//! The seed is recorded in the perf report, making the interval replayable.

use serde::{Deserialize, Serialize};

use crate::perf::rng::SplitMix64;
use crate::perf::stats::nearest_rank_index;

/// Result of a reproducible block bootstrap.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootstrapResult {
    /// Nearest-rank 2.5th percentile of the bootstrapped means.
    pub ci95_lower: f64,
    /// Nearest-rank 97.5th percentile of the bootstrapped means.
    pub ci95_upper: f64,
    /// Mean of the bootstrapped means.
    pub bootstrap_mean: f64,
    /// Number of resamples actually drawn.
    pub iterations: usize,
    /// Moving-block length used for each resample.
    pub block_length: usize,
    /// Seed that reproduces this result exactly.
    pub seed: u64,
}

/// Compute a percentile bootstrap 95% CI for the mean paired log ratio.
///
/// Returns `None` on any missing-power or non-finite condition; callers must
/// turn that into `INCONCLUSIVE` rather than a pass.
pub fn block_bootstrap(ratios: &[f64], seed: u64, iterations: usize) -> Option<BootstrapResult> {
    let count = ratios.len();
    if count < 2 || iterations == 0 || ratios.iter().any(|value| !value.is_finite()) {
        return None;
    }
    let lower_index = nearest_rank_index(iterations, 0.025)?;
    let upper_index = nearest_rank_index(iterations, 0.975)?;
    let block_length = ((count as f64).sqrt().ceil() as usize).clamp(1, count);
    let mut generator = SplitMix64::new(seed);
    let mut means = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let mut sum = 0.0;
        let mut collected = 0;
        while collected < count {
            let start = generator.next_index(count)?;
            for offset in 0..block_length {
                if collected == count {
                    break;
                }
                sum += ratios[(start + offset) % count];
                collected += 1;
            }
        }
        means.push(sum / count as f64);
    }
    if means.iter().any(|value| !value.is_finite()) {
        return None;
    }
    means.sort_by(|left, right| left.total_cmp(right));
    let bootstrap_mean = means.iter().sum::<f64>() / means.len() as f64;
    Some(BootstrapResult {
        ci95_lower: means[lower_index],
        ci95_upper: means[upper_index],
        bootstrap_mean,
        iterations,
        block_length,
        seed,
    })
}
