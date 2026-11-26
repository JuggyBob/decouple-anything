#![forbid(unsafe_code)]

//! Total, fail-closed gate engine for the v1.0.0 pipeline.
//!
//! This module consumes the frozen verdicts and content IDs produced by the
//! coupling, parity and performance layers. It never reads untrusted input as
//! instructions, never accepts an approval token, and never exposes holdout
//! bytes: holdouts are opened atomically by runtime code only after the frozen
//! golden manifest seal has been verified.
//!
//! API references:
//! - <https://docs.rs/serde/1.0.229/serde/>
//! - <https://docs.rs/schemars/1.2.3/schemars/>
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/struct.Dir.html>

pub mod evidence;
pub mod holdout;
pub mod mapping;
pub mod result;

pub use evidence::GateEvidence;
pub use holdout::{
    AtomicHoldoutOpening, GOLDEN_MANIFEST_RELATIVE, GOLDEN_MANIFEST_SHA256, HOLDOUT_CASE_COUNT,
    HOLDOUT_FILE_COUNT, HoldoutCaseDigest, HoldoutError, SealedEntry, open_sealed_holdouts,
    open_with_frozen_seal, verify_manifest_seal,
};
pub use mapping::{
    GateControls, fail_closed_parity, is_non_overridable, mapping_reason_code, total_mapping,
};
pub use result::{GateError, GateEvaluation, GateInputs, evaluate, evaluate_under_lock};
