#![forbid(unsafe_code)]

//! Frozen security primitives for `decouple-anything`.
//!
//! Repositories, tool output and model output are untrusted data. This module
//! enforces the frozen budgets, a single capability directory, argv-only
//! execution with a watchdog, deterministic redaction, taint detection and
//! byte-exact undo under a global promotion lock. There is no runtime network,
//! hosted model, shell, or unsafe code.

pub mod capability;
pub mod error;
pub mod limits;
pub mod process;
pub mod promotion;
pub mod redaction;
pub mod taint;
pub mod tool_hash;

pub use capability::{SafePath, WorktreeDir};
pub use error::SecurityError;
pub use process::{Argument, FixedEnv, Program, RunnerOutput, SpawnBudget, run};
pub use promotion::{
    GlobalPromotionLock, PreStateManifest, PromotionGuard, UndoCheck, hash_bytes, promote,
    verify_undo,
};
pub use redaction::{Redacted, SECRET_CLASS_COUNT, SecretClass, redact};
pub use taint::{InjectionSignal, TaintState, classify, detect};
pub use tool_hash::{verify_before_call, verify_tool_definition_hash};
