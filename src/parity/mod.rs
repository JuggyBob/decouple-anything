#![forbid(unsafe_code)]

//! Behavior-parity engine for `decouple-anything`.
//!
//! The module implements a closed verdict vocabulary, byte-equal honesty
//! scopes, tool-owned hash-manifested shims, contained child replay, two-replay
//! stabilization with disclosed masks, train/holdout split metadata, mutation
//! strength and total fail-closed evaluation. Target code is never interpreted
//! on the verifier path, and no function here reads sealed holdout bytes.

pub mod cases;
pub mod child;
pub mod error;
pub mod evaluate;
pub mod honesty;
pub mod lock;
pub mod mcp_surface;
pub mod mutation;
pub mod shim;
pub mod vocabulary;

pub use cases::{
    ADVERSARIAL_CASE_SLOTS, CaseSlot, DisclosedMask, MaskKind, SEALED_HOLDOUT_SLOTS,
    StabilizedCase, adversarial_slots, stabilize, validate_masks,
};
pub use child::{ContainedChildSpec, PERMITTED_FLAGS, ReplayTrace};
pub use error::ParityError;
pub use evaluate::{ParityEvidence, ParityOutcome, blocked_by_taint, evaluate};
pub use lock::{
    CaseRecord, Effect, EffectKind, Language, MutationSummary, ParityLock, Split, Survivor,
    SurvivorClassification, ValueRecord, content_id_for,
};
pub use mcp_surface::{
    BLOCKED_SURFACE_KILL_RATE, BLOCKED_SURFACE_STABLE_CASES, MAX_SURFACE_KILL_RATE,
    MIN_SURFACE_KILL_RATE, PARITY_LAYER, ParityPrecheckSurfaceData, clamp_kill_rate,
    is_valid_surface_content_id, parity_precheck_blocked_data, parity_precheck_surface_data,
    parity_surface_header, parity_surface_status,
};
pub use mutation::{
    MIN_KILL_RATE, kill_rate, strength_verdict, survivor_is_kill, validate_summary,
};
pub use shim::{ShimEntry, ShimManifest, reject_repository_controlled};
pub use vocabulary::{
    confidence, exit_code, is_closed, mapped_gate, mapped_gate_status, parity_layer,
    top_level_status, verdict_str, verify_verdict_exit,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::status::{GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus};

    #[test]
    fn public_surface_is_closed() {
        assert_eq!(ADVERSARIAL_CASE_SLOTS, 20);
        assert_eq!(SEALED_HOLDOUT_SLOTS, 12);
        assert_eq!(MIN_KILL_RATE, 0.90);
        assert_eq!(ParityVerdict::Tampered.exit_code(), 4);
        assert_eq!(
            mapped_gate(false, ParityVerdict::Parity, PerfVerdict::Unchanged),
            GateVerdict::FailCoupling
        );
        assert_eq!(
            mapped_gate_status(GateVerdict::FailParity),
            TopLevelStatus::ParityFailed
        );
    }

    #[test]
    fn honesty_scope_is_byte_equal_across_the_module() {
        let scope = honesty::build(20, Vec::new()).expect("scope");
        assert_eq!(
            scope.scope.as_bytes(),
            b"same on 20 recorded cases, not globally"
        );
        assert_eq!(honesty::verify(&scope), Ok(20));
    }
}
