#![forbid(unsafe_code)]

//! Fail-closed errors for the seam stage. Implemented without proc-macros so
//! the module can be type-checked in isolation with a minimal extern set.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeamError {
    ContractVersion(String),
    InvalidContentId(String),
    EmptyGraph,
    MissingNode(String),
    MissingFile(String),
    DuplicateStepId(String),
    InvalidPlan(String),
    Serialization(String),
}

impl fmt::Display for SeamError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContractVersion(value) => {
                write!(formatter, "contract version must be v1.0.0, found {value}")
            }
            Self::InvalidContentId(value) => write!(formatter, "invalid content id: {value}"),
            Self::EmptyGraph => formatter.write_str("graph contains no nodes"),
            Self::MissingNode(value) => {
                write!(formatter, "missing node for edge endpoint: {value}")
            }
            Self::MissingFile(value) => {
                write!(formatter, "missing monolith file entry for path: {value}")
            }
            Self::DuplicateStepId(value) => write!(formatter, "duplicate step id: {value}"),
            Self::InvalidPlan(value) => {
                write!(formatter, "generated plan failed validation: {value}")
            }
            Self::Serialization(value) => write!(formatter, "serialization failure: {value}"),
        }
    }
}

impl std::error::Error for SeamError {}

impl From<serde_json::Error> for SeamError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialization(error.to_string())
    }
}
