#![forbid(unsafe_code)]

//! Errors raised by the retained core pipeline and embedded assets.

use thiserror::Error;

use crate::contracts::hash_chain::InvalidContentId;
use crate::core::pipeline::StageKind;
use crate::model::error::ModelError;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("embedded tokenizer byte length {actual} != pinned {expected}")]
    TokenizerLength { actual: usize, expected: usize },

    #[error("embedded tokenizer SHA-256 does not match the pinned digest")]
    TokenizerHash,

    #[error("invalid content identifier: {0}")]
    ContentId(#[from] InvalidContentId),

    #[error("model validation failed: {0}")]
    Model(#[from] ModelError),

    #[error("duplicate pipeline stage: {0:?}")]
    DuplicateStage(StageKind),

    #[error("stage {actual:?} is out of order; expected {expected:?}")]
    StageOrder {
        expected: StageKind,
        actual: StageKind,
    },

    #[error("stage {kind:?} predecessor mismatch: expected {expected}, got {actual:?}")]
    StagePredecessor {
        kind: StageKind,
        expected: String,
        actual: Option<String>,
    },

    #[error("required stage is missing: {0:?}")]
    MissingStage(StageKind),

    #[error("static grammar unavailable for {0}: {1}")]
    ParserUnavailable(String, String),
}
