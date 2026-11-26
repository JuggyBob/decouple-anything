#![forbid(unsafe_code)]

//! Errors for the static analysis stage. These are local to `src/coupling`;
//! shared contract types (statuses, confidence, content IDs) are imported
//! from `crate::contracts` and are never redefined here.

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnalysisError {
    #[error("unsupported language for path: {0}")]
    UnsupportedLanguage(String),
    #[error("parser unavailable for {0}: {1}")]
    ParserUnavailable(String, String),
    #[error("parse produced no tree for {0}")]
    ParseFailed(String),
    #[error("source exceeds configured entry limit: {path} ({actual} > {limit})")]
    EntryTooLarge {
        path: String,
        actual: usize,
        limit: usize,
    },
    #[error("analysis input exceeds configured file limit: {actual} > {limit}")]
    TooManyFiles { actual: usize, limit: usize },
    #[error("duplicate input path: {0}")]
    DuplicatePath(String),
    #[error("invalid path for analysis input: {0}")]
    InvalidPath(String),
    #[error("canonical JSON failure: {0}")]
    CanonicalJson(String),
    #[error("invalid content identifier: {0}")]
    InvalidContentId(String),
}
