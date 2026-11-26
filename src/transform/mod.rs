#![forbid(unsafe_code)]

//! Deterministic transformation stage.
//!
//! Turns a validated `SeamPlan` into an ordered staged view, enforces the
//! frozen public API and bridge lifetimes, and provides dry-run previews.
//! This module never touches the filesystem and never executes a process.
//!
//! API references:
//! - <https://docs.rs/serde/1.0.229/serde/>
//! - <https://docs.rs/schemars/1.2.3/schemars/derive.JsonSchema.html>
//! - <https://docs.rs/serde_json/1.0.154/serde_json/>

pub mod error;
pub mod stage;

pub use error::TransformError;
pub use stage::{
    StagePlan, StagedStep, build_stage_plan, expired_bridges, frozen_api_is_preserved,
    stage_plan_from_json, stage_plan_to_json, validate_bridge_lifetimes,
};

pub use crate::contracts::status::CONTRACT_VERSION;

/// Names of the stable, frozen public API of this stage.
pub const FROZEN_PUBLIC_API: &[&str] = &[
    "build_stage_plan",
    "stage_plan_from_json",
    "stage_plan_to_json",
    "validate_bridge_lifetimes",
    "frozen_api_is_preserved",
    "expired_bridges",
    "preview_step",
    "preview_all",
    "next_step",
    "dry_run",
    "plan_digest",
    "collect_watched_paths",
    "atomic_write",
    "capture_pre_state",
    "verify_pre_state",
    "restore_pre_state",
    "build_apply_session",
    "apply_step",
    "undo_step",
    "promote_locked",
    "quarantine_worktree",
];

/// Sorted copy of the frozen API names, for JCS-hashed receipts.
pub fn frozen_api_names() -> Vec<String> {
    let mut names: Vec<String> = FROZEN_PUBLIC_API
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_api_is_sorted_unique_and_nonempty() {
        let names = frozen_api_names();
        assert_eq!(names.len(), FROZEN_PUBLIC_API.len());
        assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(names.iter().all(|name| !name.is_empty()));
    }

    #[test]
    fn contract_version_is_frozen() {
        assert_eq!(CONTRACT_VERSION, "v1.0.0");
    }
}
