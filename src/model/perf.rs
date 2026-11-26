#![forbid(unsafe_code)]

//! Canonical performance baseline and statistical equivalence report.
//! Missing evidence is `INCONCLUSIVE`, never a pass.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::contracts::envelope::Layer;
use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::PerfHonestyScope;
use crate::contracts::status::{CONTRACT_VERSION, PerfVerdict};
use crate::model::common::{PerfMethod, reason_codes_are_canonical};
use crate::model::error::ModelError;
use crate::model::jcs::content_id_without_self;
use crate::model::validate::{
    is_nonnegative, is_probability, is_sorted_unique_by, is_sorted_unique_strings,
    is_valid_kebab_id, is_valid_sample_id, nearest_rank,
};

/// `ln(0.95)`; TOST lower equivalence bound.
pub const LOWER_EQUIVALENCE_BOUND: f64 = -0.05129329438755058;
/// `ln(1.05)`; TOST upper equivalence bound.
pub const UPPER_EQUIVALENCE_BOUND: f64 = 0.048790164169432;
/// `ln(1.10)`; hard cap on the upper 95% confidence interval.
pub const HARD_UPPER_CI_CAP: f64 = 0.09531017980432487;
/// Frozen significance level.
pub const ALPHA: f64 = 0.05;
const BOUND_TOLERANCE: f64 = 1e-9;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerfBaseline {
    pub contract_version: String,
    pub content_id: ContentId,
    pub previous_content_id: Option<ContentId>,
    pub workloads: Vec<WorkloadBaseline>,
    pub default_warmup_count: u64,
    pub percentile_estimator: String,
}

impl PerfBaseline {
    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|id| id == self.content_id)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.contract_version != CONTRACT_VERSION {
            return Err(ModelError::InvalidStructure("contractVersion"));
        }
        if self.previous_content_id.is_some() {
            return Err(ModelError::InvalidStructure("previousContentId"));
        }
        if self.default_warmup_count != 3 {
            return Err(ModelError::InvalidStructure("defaultWarmupCount"));
        }
        if self.percentile_estimator != "nearest-rank" {
            return Err(ModelError::InvalidStructure("percentileEstimator"));
        }
        if self.workloads.is_empty()
            || !is_sorted_unique_by(&self.workloads, |left, right| {
                left.workload_id.cmp(&right.workload_id)
            })
        {
            return Err(ModelError::InvalidStructure(
                "workloads x-ordering workloadId",
            ));
        }
        for workload in &self.workloads {
            workload.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fingerprint {
    pub workload: ContentId,
    pub binary: ContentId,
    pub environment: ContentId,
    pub toolchain: ContentId,
    pub os: ContentId,
    pub cpu: ContentId,
}

impl Fingerprint {
    pub fn as_array(&self) -> [&ContentId; 6] {
        [
            &self.workload,
            &self.binary,
            &self.environment,
            &self.toolchain,
            &self.os,
            &self.cpu,
        ]
    }

    pub fn equals(&self, other: &Self) -> bool {
        self.as_array() == other.as_array()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sample {
    pub sample_id: String,
    pub block_index: u64,
    pub position: u8,
    pub nanoseconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Stats {
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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

impl WorkloadBaseline {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_valid_kebab_id(&self.workload_id) {
            return Err(ModelError::InvalidStructure("workloadId"));
        }
        if self.run_count < 10 || self.abba_blocks < 3 {
            return Err(ModelError::InvalidStructure("runCount or abbaBlocks"));
        }
        if self.samples.len() < 10
            || !is_sorted_unique_by(&self.samples, |left, right| {
                left.block_index
                    .cmp(&right.block_index)
                    .then_with(|| left.position.cmp(&right.position))
            })
        {
            return Err(ModelError::InvalidStructure("samples x-ordering"));
        }
        for sample in &self.samples {
            if !is_valid_sample_id(&sample.sample_id)
                || sample.position > 3
                || sample.nanoseconds == 0
            {
                return Err(ModelError::InvalidStructure("sample"));
            }
        }
        if self.stats != expected_stats(&self.samples, self.warmup_count) {
            return Err(ModelError::InvalidStructure("stats"));
        }
        Ok(())
    }
}

/// Discard the first `warmup_count` samples in ABBA order.
pub fn samples_after_warmup(samples: &[Sample], warmup_count: u64) -> &[Sample] {
    let skip = (warmup_count as usize).min(samples.len());
    &samples[skip..]
}

/// Nearest-rank p50/p95/p99 over observed nanoseconds.
pub fn stats_from_nanoseconds(mut values: Vec<u64>) -> Option<Stats> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    Some(Stats {
        p50: nearest_rank(&values, 50)?,
        p95: nearest_rank(&values, 95)?,
        p99: nearest_rank(&values, 99)?,
    })
}

/// Nearest-rank stats for a workload baseline after warmup discard.
pub fn expected_stats(samples: &[Sample], warmup_count: u64) -> Stats {
    let values: Vec<u64> = samples_after_warmup(samples, warmup_count)
        .iter()
        .map(|sample| sample.nanoseconds)
        .collect();
    stats_from_nanoseconds(values).unwrap_or(Stats {
        p50: 0,
        p95: 0,
        p99: 0,
    })
}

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
    pub honesty: PerfHonestyScope,
    pub unverified: Vec<PerfUnverified>,
}

impl PerfReport {
    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|id| id == self.content_id)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.contract_version != CONTRACT_VERSION {
            return Err(ModelError::InvalidStructure("contractVersion"));
        }
        if self.layer != Layer::Perf {
            return Err(ModelError::InvalidStructure("layer"));
        }
        if self.exit_code != self.verdict.exit_code() {
            return Err(ModelError::InvalidStructure("verdict/exitCode mismatch"));
        }
        if self.alpha != ALPHA || !self.holm_across_workloads {
            return Err(ModelError::InvalidStructure("alpha or holmAcrossWorkloads"));
        }
        if !bounds_are_canonical(
            self.lower_equivalence_bound,
            self.upper_equivalence_bound,
            self.hard_upper_ci_cap,
        ) {
            return Err(ModelError::InvalidStructure("equivalence bounds"));
        }
        if self.workloads.is_empty()
            || !is_sorted_unique_strings(
                &self
                    .workloads
                    .iter()
                    .map(|w| w.workload_id.clone())
                    .collect::<Vec<_>>(),
            )
        {
            return Err(ModelError::InvalidStructure(
                "workloads x-ordering workloadId",
            ));
        }
        for workload in &self.workloads {
            workload.validate()?;
        }
        if !reason_codes_are_canonical(&self.reason_codes) {
            return Err(ModelError::InvalidStructure("reasonCodes"));
        }
        if !self.honesty.is_valid() {
            return Err(ModelError::Honesty(self.honesty.scope.clone()));
        }
        if self.honesty.recorded_workloads != self.workloads.len() as u64 {
            return Err(ModelError::Honesty(
                "recordedWorkloads does not match workloads".into(),
            ));
        }
        if !is_sorted_unique_by(&self.unverified, |left, right| {
            left.workload_id
                .cmp(&right.workload_id)
                .then_with(|| left.reason.cmp(&right.reason))
        }) {
            return Err(ModelError::InvalidStructure("unverified x-ordering"));
        }
        Ok(())
    }
}

/// True when every field required by `contracts/perf-report.schema.json` is
/// present, including nested honesty and per-workload evidence. A report
/// missing any required field must be an `INCONCLUSIVE` outcome.
pub fn required_fields_present(value: &Value) -> bool {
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
    const WORKLOAD_REQUIRED: [&str; 14] = [
        "workloadId",
        "pairedLogRatios",
        "meanLogRatio",
        "differencePValue",
        "tostLowerPValue",
        "tostUpperPValue",
        "ci95Lower",
        "ci95Upper",
        "cv",
        "holmAdjustedAlpha",
        "bootstrapSeed",
        "method",
        "fingerprintDrift",
        "reasonCodes",
    ];
    let Some(object) = value.as_object() else {
        return false;
    };
    if !REQUIRED.iter().all(|field| object.contains_key(*field)) {
        return false;
    }
    let Some(honesty) = value.get("honesty").and_then(Value::as_object) else {
        return false;
    };
    if !honesty.contains_key("scope") || !honesty.contains_key("recordedWorkloads") {
        return false;
    }
    let Some(workloads) = value.get("workloads").and_then(Value::as_array) else {
        return false;
    };
    !workloads.is_empty()
        && workloads.iter().all(|workload| {
            workload.as_object().is_some_and(|object| {
                WORKLOAD_REQUIRED
                    .iter()
                    .all(|field| object.contains_key(*field))
            })
        })
}

pub fn bounds_are_canonical(lower: f64, upper: f64, cap: f64) -> bool {
    near(lower, LOWER_EQUIVALENCE_BOUND)
        && near(upper, UPPER_EQUIVALENCE_BOUND)
        && near(cap, HARD_UPPER_CI_CAP)
}

fn near(left: f64, right: f64) -> bool {
    (left - right).abs() <= BOUND_TOLERANCE
}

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

impl WorkloadReport {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.workload_id.is_empty() || self.workload_id.len() > 128 {
            return Err(ModelError::InvalidStructure("workloadId"));
        }
        if self.paired_log_ratios.len() < 10
            || self
                .paired_log_ratios
                .iter()
                .any(|ratio| !ratio.is_finite())
            || !self.mean_log_ratio.is_finite()
            || !self.ci95_lower.is_finite()
            || !self.ci95_upper.is_finite()
        {
            return Err(ModelError::InvalidStructure("paired log ratios or CI"));
        }
        if !is_probability(self.difference_p_value)
            || !is_probability(self.tost_lower_p_value)
            || !is_probability(self.tost_upper_p_value)
        {
            return Err(ModelError::InvalidStructure("p-values"));
        }
        if !is_nonnegative(self.cv)
            || !is_probability(self.holm_adjusted_alpha)
            || !is_nonnegative(self.ci95_upper - self.ci95_lower)
        {
            return Err(ModelError::InvalidStructure("cv, alpha or CI width"));
        }
        if !reason_codes_are_canonical(&self.reason_codes) {
            return Err(ModelError::InvalidStructure("workload reasonCodes"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerfUnverified {
    pub workload_id: String,
    pub reason: String,
}

impl PerfUnverified {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.workload_id.is_empty()
            || self.workload_id.len() > 128
            || self.reason.is_empty()
            || self.reason.len() > 1024
        {
            return Err(ModelError::InvalidStructure("perf unverified"));
        }
        Ok(())
    }
}
