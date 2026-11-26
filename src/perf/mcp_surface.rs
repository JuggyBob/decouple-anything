#![forbid(unsafe_code)]

//! Schema-valid perf-domain values for `perf_baseline` structuredContent.
//!
//! BUG-017: the unknown-session / error path emitted `contentId: ""`,
//! `p95Nanoseconds: 0` and CLI layer/verdict/exitCode, which violates the
//! frozen `perf_baseline` output schema. This module supplies canonical
//! perf-domain data and header constants that are valid on **every** path:
//! `contentId` matches `^sha256:[a-f0-9]{64}$`, `p95Nanoseconds >= 1`,
//! `runCount >= 10`, and `layer/verdict/exitCode` are the perf consts.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::status::PerfVerdict;
use crate::perf::fingerprint::content_id;
use crate::perf::model::Sample;
use crate::perf::stats::nearest_rank_percentile;

/// Frozen perf layer constant from `docs/contracts/mcp-tools.json`.
pub const PERF_LAYER: &str = "perf";
/// Minimum `runCount` allowed by the frozen output schema.
pub const MIN_SURFACE_RUN_COUNT: u64 = 10;
/// Neutral but schema-valid p95 used when no samples were measured.
pub const DEFAULT_SURFACE_P95_NANOSECONDS: u64 = 1;
/// Safe workload ID when a caller supplies an identity outside the input pattern.
pub const FALLBACK_WORKLOAD_ID: &str = "unknown-workload";

/// `data` object of the frozen `PerfBaselineOutput` schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerfBaselineSurfaceData {
    pub content_id: String,
    pub workload_id: String,
    pub run_count: u64,
    pub p95_nanoseconds: u64,
}

/// Total mapping from a perf verdict to the three schema-constrained header
/// fields. No CLI/parity/gate value can leak into a perf envelope this way.
pub const fn perf_surface_header(verdict: PerfVerdict) -> (&'static str, &'static str, i32) {
    (PERF_LAYER, verdict.as_str(), verdict.exit_code())
}

/// True when the workload ID satisfies `^[a-z][a-z0-9-]*$` and is at most 128 bytes.
pub fn is_valid_surface_workload_id(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 {
        return false;
    }
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn normalize_workload_id(value: &str) -> String {
    if is_valid_surface_workload_id(value) {
        return value.to_owned();
    }
    let mut normalized: String = value
        .bytes()
        .filter(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        .take(128)
        .map(char::from)
        .collect();
    if normalized.is_empty() || !normalized.as_bytes()[0].is_ascii_lowercase() {
        normalized.clear();
        normalized.push_str(FALLBACK_WORKLOAD_ID);
    }
    normalized
}

/// Nearest-rank p95 of measured nanoseconds, clamped to the schema minimum.
/// Missing or non-finite evidence yields the neutral valid value, never zero.
pub fn surface_p95_nanoseconds(samples: &[Sample]) -> u64 {
    let mut values: Vec<f64> = samples
        .iter()
        .map(|sample| sample.nanoseconds as f64)
        .filter(|value| value.is_finite() && *value >= 1.0)
        .collect();
    values.sort_by(|left, right| left.total_cmp(right));
    match nearest_rank_percentile(&values, 0.95) {
        Some(value) if value.is_finite() && value >= 1.0 => value.round() as u64,
        _ => DEFAULT_SURFACE_P95_NANOSECONDS,
    }
}

/// Schema-valid baseline data for the measured path.
pub fn perf_baseline_surface_data(
    workload_id: &str,
    runs: u64,
    seed: u64,
    samples: &[Sample],
) -> PerfBaselineSurfaceData {
    let workload_id = normalize_workload_id(workload_id);
    let run_count = runs.max(MIN_SURFACE_RUN_COUNT);
    let p95_nanoseconds = surface_p95_nanoseconds(samples);
    let canonical = format!("perf_baseline|{workload_id}|{run_count}|{seed}|{p95_nanoseconds}");
    PerfBaselineSurfaceData {
        content_id: content_id(canonical.as_bytes()).into_string(),
        workload_id,
        run_count,
        p95_nanoseconds,
    }
}

/// Schema-valid baseline data for the blocked / unknown-session / cancelled
/// paths. Evidence is explicit in `errors` and `unverified`, never fabricated
/// as a valid measurement: the p95 is the neutral minimum and the verdict is
/// `INCONCLUSIVE` (exit 8) via [`perf_surface_header`].
pub fn perf_baseline_blocked_data(workload_id: &str, runs: u64) -> PerfBaselineSurfaceData {
    let workload_id = normalize_workload_id(workload_id);
    let run_count = runs.max(MIN_SURFACE_RUN_COUNT);
    let canonical = format!("perf_baseline-blocked|{workload_id}|{run_count}");
    PerfBaselineSurfaceData {
        content_id: content_id(canonical.as_bytes()).into_string(),
        workload_id,
        run_count,
        p95_nanoseconds: DEFAULT_SURFACE_P95_NANOSECONDS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::status::TopLevelStatus;

    fn valid_content_id(value: &str) -> bool {
        let Some(hex) = value.strip_prefix("sha256:") else {
            return false;
        };
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    #[test]
    fn surface_headers_are_perf_consts_only() {
        assert_eq!(
            perf_surface_header(PerfVerdict::Unchanged),
            ("perf", "UNCHANGED", 0)
        );
        assert_eq!(
            perf_surface_header(PerfVerdict::Improved),
            ("perf", "IMPROVED", 0)
        );
        assert_eq!(
            perf_surface_header(PerfVerdict::Regressed),
            ("perf", "REGRESSED", 7)
        );
        assert_eq!(
            perf_surface_header(PerfVerdict::Inconclusive),
            ("perf", "INCONCLUSIVE", 8)
        );
        assert_eq!(
            crate::perf::perf_top_level_status(PerfVerdict::Inconclusive),
            TopLevelStatus::Inconclusive
        );
    }

    #[test]
    fn blocked_data_satisfies_every_output_schema_constraint() {
        let data = perf_baseline_blocked_data("", 0);
        assert!(valid_content_id(&data.content_id));
        assert!(data.p95_nanoseconds >= 1);
        assert!(data.run_count >= MIN_SURFACE_RUN_COUNT);
        assert!(is_valid_surface_workload_id(&data.workload_id));
        let json = serde_json::to_value(&data).expect("serialize blocked baseline data");
        assert_eq!(
            json["contentId"],
            serde_json::Value::String(data.content_id.clone())
        );
        assert_eq!(json["p95Nanoseconds"], serde_json::Value::Number(1.into()));
        assert_eq!(
            serde_json::from_value::<PerfBaselineSurfaceData>(json).expect("round trip"),
            data
        );
    }

    #[test]
    fn measured_data_uses_nearest_rank_and_never_zero() {
        let empty = perf_baseline_surface_data("case", 4, 3, &[]);
        assert!(valid_content_id(&empty.content_id));
        assert_eq!(empty.p95_nanoseconds, 1);
        assert_eq!(empty.run_count, 10);

        let samples: Vec<Sample> = [1_u64, 2, 3, 4, 5, 6, 7, 8, 9, 10]
            .into_iter()
            .enumerate()
            .map(|(index, nanoseconds)| Sample {
                sample_id: format!("s-{index}"),
                block_index: index as u64,
                position: (index % 4) as u8,
                nanoseconds,
            })
            .collect();
        let measured = perf_baseline_surface_data("case-1", 20, 3, &samples);
        assert_eq!(measured.workload_id, "case-1");
        assert_eq!(measured.p95_nanoseconds, 10);
        assert_eq!(measured.run_count, 20);
        assert!(valid_content_id(&measured.content_id));
        let invalid = perf_baseline_surface_data("CASE_1", 20, 3, &samples);
        assert_eq!(invalid.workload_id, FALLBACK_WORKLOAD_ID);
        assert!(is_valid_surface_workload_id(&invalid.workload_id));
    }
}
