#![forbid(unsafe_code)]

//! Retained core orchestration: pinned tokenizer, deterministic pipeline
//! session state and the explicit offline grammar prefetch command.

pub mod error;
pub mod pipeline;
pub mod prefetch;
pub mod tokenizer;

pub use error::CoreError;
pub use pipeline::{SessionState, Stage, StageKind, StageRecord};
