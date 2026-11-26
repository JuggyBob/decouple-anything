#![forbid(unsafe_code)]

//! Serde/schemars types matching the frozen v1.0.0 perf JSON schemas.
//!
//! Every public struct uses `deny_unknown_fields`; vectors are sorted by their
//! documented keys before serialization. Missing required evidence is never
//! fabricated: callers must omit or mark it so the verdict stays INCONCLUSIVE.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::envelope::Layer;
use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::{HonestyError, perf_honesty_scope};
use crate::contracts::status::PerfVerdict;
use crate::perf::fingerprint::Fingerprint;

pub use crate::perf::fingerprint::Fingerprint as PerfFingerprint;

/// `percentileEstimator` frozen to the nearest-rank estimator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PercentileEstimator {
    NearestRank,
}

/// Statistical method recorded for a workload comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PerfMethod {
    PairedTostBlockBootstrap,
    PairedWilcoxonSensitivity,
}

/// One raw measurement. `position` follows the ABBA order 0=A, 1=B, 2=B, 3=A.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sample {
    pub sample_id: String,
    pub block_index: u64,
    pub position: u8,
    pub nanoseconds: u64,
}

/// Nearest-rank summary statistics retained in the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Stats {
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
}

/// One frozen baseline workload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadBaseline {
    pub workload_id: String,
    pub fingerprint: Fingerprint,
    pub seed: u64,
    pub bootstrap_seed: u64,
    pub run_count: u64,
    pub warmup_count: u64,
    pub abba_blocks: u64,
    pub delay_milliseconds: u64,
    pub samples: Vec<Sample>,
    pub stats: Stats,
}

/// Canonical baseline stage: graph → plan → lock → baseline → proof.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerfBaseline {
    pub contract_version: String,
    pub content_id: ContentId,
    pub previous_content_id: Option<ContentId>,
    pub workloads: Vec<WorkloadBaseline>,
    pub default_warmup_count: u64,
    pub percentile_estimator: PercentileEstimator,
}

/// Exact perf honesty scope: `same on N workloads on this machine, not globally`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Honesty {
    pub scope: String,
    pub recorded_workloads: u64,
}

impl Honesty {
    pub fn new(recorded_workloads: u64) -> Result<Self, HonestyError> {
        Ok(Self {
            scope: perf_honesty_scope(recorded_workloads)?,
            recorded_workloads,
        })
    }

    pub fn is_valid(&self) -> bool {
        crate::contracts::honesty::perf_honesty_scope_is_valid(&self.scope, self.recorded_workloads)
    }
}

/// A workload excluded from the recorded count, with the reason it was left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Unverified {
    pub workload_id: String,
    pub reason: String,
}

/// Per-workload equivalence evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadReport {
    pub workload_id: String,
    pub paired_log_ratios: Vec<f64>,
    pub mean_log_ratio: f64,
    pub difference_p_value: f64,
    pub tost_lower_p_value: f64,
    pub tost_upper_p_value: f64,
    pub ci95_lower: f64,
    pub ci95_upper: f64,
    pub cv: f64,
    pub holm_adjusted_alpha: f64,
    pub bootstrap_seed: u64,
    pub method: PerfMethod,
    pub fingerprint_drift: bool,
    pub reason_codes: Vec<String>,
}

/// Canonical perf report stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerfReport {
    pub contract_version: String,
    pub content_id: ContentId,
    pub baseline_content_id: ContentId,
    pub previous_content_id: ContentId,
    pub layer: Layer,
    pub verdict: PerfVerdict,
    pub exit_code: i32,
    pub candidate_fingerprint: Fingerprint,
    pub alpha: f64,
    pub holm_across_workloads: bool,
    pub lower_equivalence_bound: f64,
    pub upper_equivalence_bound: f64,
    pub hard_upper_ci_cap: f64,
    pub workloads: Vec<WorkloadReport>,
    pub reason_codes: Vec<String>,
    pub honesty: Honesty,
    pub unverified: Vec<Unverified>,
}
