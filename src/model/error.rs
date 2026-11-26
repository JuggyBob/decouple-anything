#![forbid(unsafe_code)]

//! Pure model errors. This module performs no I/O, spawns no process and
//! contains no network or shell interaction.

use std::fmt;

/// Errors produced by model construction, validation and canonical hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    /// A value could not be represented as JSON or canonicalized per RFC 8785.
    Json(String),
    /// A content ID did not match `sha256:` plus 64 lowercase hex digits.
    InvalidContentId,
    /// RFC 8785 forbids NaN and infinities.
    NonFiniteNumber,
    /// A JSON number was outside the supported representation.
    UnsupportedNumber,
    /// A documented structural invariant was violated.
    InvalidStructure(&'static str),
    /// An honesty scope did not match its count and exact wording.
    Honesty(String),
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(message) => write!(formatter, "canonical JSON error: {message}"),
            Self::InvalidContentId => formatter.write_str(
                "content ID must be sha256: followed by 64 lowercase hexadecimal characters",
            ),
            Self::NonFiniteNumber => formatter.write_str("non-finite number is not valid JCS JSON"),
            Self::UnsupportedNumber => {
                formatter.write_str("unsupported JSON number representation")
            }
            Self::InvalidStructure(field) => write!(formatter, "invalid model structure: {field}"),
            Self::Honesty(message) => write!(formatter, "invalid honesty scope: {message}"),
        }
    }
}

impl std::error::Error for ModelError {}

impl From<serde_json::Error> for ModelError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error.to_string())
    }
}
