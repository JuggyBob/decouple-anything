#![forbid(unsafe_code)]

//! Schema-valid parity-domain values for `parity_precheck` structuredContent.
//!
//! BUG-016: the unknown-session / cancelled path emitted the CLI layer and
//! verdict with a CLI exit code, violating the frozen `parity_precheck`
//! output schema (`layer` const "parity", parity verdict enum, parity exit
//! codes). This module supplies canonical parity-domain header constants and
//! `data` values that satisfy the schema on **every** path, including a
//! `BLOCKED` observation where no target program ran. No contract, status
//! vocabulary or suppression is changed.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::status::ParityVerdict;
use crate::parity::lock::content_id_for;
use crate::parity::vocabulary::top_level_status;

/// Frozen parity layer constant from `docs/contracts/mcp-tools.json`.
pub const PARITY_LAYER: &str = "parity";

/// Schema minimum for `data.mutationKillRate`.
pub const MIN_SURFACE_KILL_RATE: f64 = 0.0;
/// Schema maximum for `data.mutationKillRate`.
pub const MAX_SURFACE_KILL_RATE: f64 = 1.0;
/// Neutral, schema-valid stable case count for a blocked observation.
pub const BLOCKED_SURFACE_STABLE_CASES: u64 = 0;
/// Neutral, schema-valid kill rate for a blocked observation.
pub const BLOCKED_SURFACE_KILL_RATE: f64 = 0.0;

/// `data` object of the frozen `ParityPrecheckOutput` schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParityPrecheckSurfaceData {
    pub content_id: String,
    pub stable_cases: u64,
    pub mutation_kill_rate: f64,
}

/// Total mapping from a parity verdict to the three schema-constrained header
/// fields. No CLI, perf or gate value can leak into a parity envelope this way.
pub const fn parity_surface_header(verdict: ParityVerdict) -> (&'static str, &'static str, i32) {
    (PARITY_LAYER, verdict.as_str(), verdict.exit_code())
}

/// Canonical top-level status for the same verdict.
pub fn parity_surface_status(verdict: ParityVerdict) -> &'static str {
    top_level_status(verdict).as_str()
}

/// Clamp a kill rate into the frozen `[0, 1]` schema range. Non-finite input
/// becomes the neutral minimum, never `NaN` or an out-of-range number.
pub fn clamp_kill_rate(rate: f64) -> f64 {
    if !rate.is_finite() || rate < MIN_SURFACE_KILL_RATE {
        MIN_SURFACE_KILL_RATE
    } else if rate > MAX_SURFACE_KILL_RATE {
        MAX_SURFACE_KILL_RATE
    } else {
        rate
    }
}

/// True when a content identifier matches `^sha256:[a-f0-9]{64}$`.
pub fn is_valid_surface_content_id(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Schema-valid baseline data for an executed precheck observation.
pub fn parity_precheck_surface_data(
    session_id: &str,
    stable_cases: u64,
    mutation_kill_rate: f64,
) -> ParityPrecheckSurfaceData {
    let rate = clamp_kill_rate(mutation_kill_rate);
    let canonical = format!(
        "parity_precheck|{session_id}|{stable_cases}|{:016x}",
        rate.to_bits()
    );
    ParityPrecheckSurfaceData {
        content_id: content_id_for(canonical.as_bytes()).into_string(),
        stable_cases,
        mutation_kill_rate: rate,
    }
}

/// Schema-valid baseline data for the blocked / unknown-session / cancelled
/// paths. Evidence is explicit in `errors` and `unverified`, never fabricated
/// as a successful replay: the stable count and kill rate are the neutral
/// schema minima and the header must come from
/// [`parity_surface_header`] with `ParityVerdict::Blocked`.
pub fn parity_precheck_blocked_data(session_id: &str) -> ParityPrecheckSurfaceData {
    let canonical = format!("parity_precheck-blocked|{session_id}");
    ParityPrecheckSurfaceData {
        content_id: content_id_for(canonical.as_bytes()).into_string(),
        stable_cases: BLOCKED_SURFACE_STABLE_CASES,
        mutation_kill_rate: BLOCKED_SURFACE_KILL_RATE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::status::TopLevelStatus;
    use crate::parity::vocabulary::is_closed;

    const ALL: [ParityVerdict; 7] = [
        ParityVerdict::Parity,
        ParityVerdict::Diff,
        ParityVerdict::Inconclusive,
        ParityVerdict::Stale,
        ParityVerdict::Tampered,
        ParityVerdict::WeakLock,
        ParityVerdict::Blocked,
    ];

    #[test]
    fn surface_headers_are_parity_consts_only() {
        let expected = [
            ("parity", "PARITY", 0),
            ("parity", "DIFF", 1),
            ("parity", "INCONCLUSIVE", 2),
            ("parity", "STALE", 3),
            ("parity", "TAMPERED", 4),
            ("parity", "WEAK_LOCK", 5),
            ("parity", "BLOCKED", 6),
        ];
        for (verdict, expected_header) in ALL.iter().zip(expected) {
            let (layer, verdict_token, exit_code) = parity_surface_header(*verdict);
            assert_eq!((layer, verdict_token, exit_code), expected_header);
            assert_eq!(layer, PARITY_LAYER);
            assert!(is_closed(verdict_token));
        }
        assert_eq!(
            parity_surface_status(ParityVerdict::Blocked),
            TopLevelStatus::Blocked.as_str()
        );
    }

    #[test]
    fn blocked_header_satisfies_frozen_output_schema() {
        let (layer, verdict, exit_code) = parity_surface_header(ParityVerdict::Blocked);
        assert_eq!(layer, "parity");
        assert_eq!(verdict, "BLOCKED");
        assert_eq!(exit_code, 6);
        assert!((0..=6).contains(&exit_code));
        assert_eq!(
            parity_surface_header(ParityVerdict::Tampered).2,
            4,
            "TAMPERED cannot be downgraded"
        );
    }

    #[test]
    fn blocked_data_satisfies_every_output_schema_constraint() {
        let data = parity_precheck_blocked_data("session-1234567890abcdef");
        assert!(is_valid_surface_content_id(&data.content_id));
        assert_eq!(data.stable_cases, BLOCKED_SURFACE_STABLE_CASES);
        assert!(data.mutation_kill_rate >= MIN_SURFACE_KILL_RATE);
        assert!(data.mutation_kill_rate <= MAX_SURFACE_KILL_RATE);
        let json = serde_json::to_value(&data).expect("serialize blocked data");
        assert_eq!(json["stableCases"], serde_json::Value::from(0));
        assert_eq!(json["mutationKillRate"], serde_json::Value::from(0.0));
        assert_eq!(
            serde_json::from_value::<ParityPrecheckSurfaceData>(json).expect("round trip"),
            data
        );
    }

    #[test]
    fn measured_data_clamps_rate_and_keeps_valid_content_id() {
        let data = parity_precheck_surface_data("session-1234567890abcdef", 20, 0.95);
        assert!(is_valid_surface_content_id(&data.content_id));
        assert_eq!(data.stable_cases, 20);
        assert_eq!(data.mutation_kill_rate, 0.95);
        assert_eq!(
            parity_precheck_surface_data("s", 1, f64::NAN).mutation_kill_rate,
            MIN_SURFACE_KILL_RATE
        );
        assert_eq!(
            parity_precheck_surface_data("s", 1, 4.2).mutation_kill_rate,
            MAX_SURFACE_KILL_RATE
        );
        assert!(!is_valid_surface_content_id(""));
        assert!(!is_valid_surface_content_id("sha256:xyz"));
    }
}
