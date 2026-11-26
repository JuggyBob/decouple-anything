#![forbid(unsafe_code)]

//! Statistical performance equivalence for the frozen v1.0.0 contract.
//!
//! Performance parity is **statistical equivalence**, never numeric equality
//! and never `p > 0.05`. This module implements paired log p95 ratios in
//! interleaved ABBA blocks, nearest-rank p95, discarded warmup, paired TOST
//! (Student's t), block bootstrap with a recorded seed, paired Wilcoxon
//! sensitivity, Holm correction across workloads and a hard upper-95%-CI cap.
//!
//! Every required-evidence gap defaults to `INCONCLUSIVE`. Verdict precedence
//! is total: `REGRESSED` > `INCONCLUSIVE` > `IMPROVED` > `UNCHANGED`.
//!
//! Runtime code is pure Rust and has no external statistics dependency. The
//! `statrs@0.18.0` `StudentsT`/`ContinuousCDF` API is used by the `#[cfg(test)]`
//! suite to independently validate the t-distribution and normal
//! approximations against the pinned crate (see `tests.rs` and the API
//! verification report under `reports/perf-gate/w2a/`).

pub mod analyze;
pub mod bootstrap;
pub mod fingerprint;
pub mod holm;
pub mod mcp_surface;
pub mod model;
pub mod rng;
pub mod stats;

#[cfg(test)]
mod tests;

use crate::contracts::CONTRACT_VERSION;

/// Contract version this module implements.
pub const CONTRACT_VERSION_ID: &str = CONTRACT_VERSION;

/// Family-wise alpha for TOST and sensitivity tests.
pub const ALPHA: f64 = 0.05;
/// Lower equivalence bound, `ln(0.95)`. Verified against `f64::ln` in tests.
pub const LOWER_EQUIVALENCE_BOUND: f64 = -0.05129329438755058;
/// Upper equivalence bound, `ln(1.05)`. Verified against `f64::ln` in tests.
pub const UPPER_EQUIVALENCE_BOUND: f64 = 0.048_790_164_169_432;
/// Hard cap on the upper 95% CI, `ln(1.10)`. Verified in tests.
pub const HARD_UPPER_CI_CAP: f64 = 0.09531017980432493;
/// A coefficient of variation above this makes the comparison INCONCLUSIVE.
pub const MAX_COEFFICIENT_OF_VARIATION: f64 = 0.10;
/// Minimum retained interleaved runs / paired log ratios per workload.
pub const MIN_RETAINED_RUNS: usize = 10;
/// Frozen default warmup count.
pub const DEFAULT_WARMUP_COUNT: u64 = 3;
/// Bootstrap resample count (fixed, reproducible, recorded seed).
pub const BOOTSTRAP_ITERATIONS: usize = 10_000;
/// Percentile estimator mandated by the contract.
pub const PERCENTILE_ESTIMATOR: &str = "nearest-rank";

pub use analyze::{
    CandidateMeasurement, CandidateSamples, WorkloadOutcome, compare_all, compare_workload,
    paired_log_ratios, perf_exit_code, perf_top_level_status, stats_from_samples,
};
pub use bootstrap::{BootstrapResult, block_bootstrap};
pub use fingerprint::{
    Fingerprint, FingerprintParts, candidate_fingerprint, content_id, fingerprint_drift,
    sha256_content_id,
};
pub use holm::{holm_adjusted_alpha, holm_step_down};
pub use mcp_surface::{
    DEFAULT_SURFACE_P95_NANOSECONDS, FALLBACK_WORKLOAD_ID, MIN_SURFACE_RUN_COUNT, PERF_LAYER,
    PerfBaselineSurfaceData, is_valid_surface_workload_id, perf_baseline_blocked_data,
    perf_baseline_surface_data, perf_surface_header, surface_p95_nanoseconds,
};
pub use model::{
    Honesty, PercentileEstimator, PerfBaseline, PerfFingerprint, PerfMethod, PerfReport, Sample,
    Stats, Unverified, WorkloadBaseline, WorkloadReport,
};
pub use rng::SplitMix64;
pub use stats::{
    coefficient_of_variation, difference_p_value, mean, nearest_rank_percentile, normal_cdf,
    paired_wilcoxon_sensitivity, sample_standard_deviation, students_t_cdf, students_t_inverse_cdf,
    tost_p_values, two_sided_t_p_value,
};
