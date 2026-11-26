#![forbid(unsafe_code)]

//! Closed error vocabulary for staged apply, undo and quarantine.

use thiserror::Error;

use crate::contracts::hash_chain::InvalidContentId;
use crate::model::ModelError;
use crate::plan::error::PlanError;
use crate::security::SecurityError;
use crate::transform::TransformError;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApplyError {
    #[error("invalid plan: {field}")]
    InvalidPlan { field: &'static str },
    #[error("malformed content id: {reason}")]
    InvalidContentId { reason: String },
    #[error("model error: {reason}")]
    Model { reason: String },
    #[error("transform error: {reason}")]
    Transform { reason: String },
    #[error("plan error: {reason}")]
    Plan { reason: String },
    #[error("security primitive rejected operation: {0}")]
    Security(#[from] SecurityError),
    #[error("filesystem operation failed: {reason}")]
    Io { reason: String },
    #[error("content id mismatch at {path}")]
    ContentMismatch { path: String },
    #[error("pre-state mismatch at {path}")]
    ManifestMismatch { path: String },
    #[error("frozen API symbol absent: {symbol}")]
    FrozenApiViolation { symbol: String },
    #[error("undo verification failed: {reason}")]
    Undo { reason: String },
    #[error("unsupported on this platform: {kind}")]
    Unsupported { kind: &'static str },
    #[error("global promotion lock is held")]
    LockContention,
    #[error("worktree is quarantined: {id}")]
    Quarantined { id: String },
}

impl From<std::io::Error> for ApplyError {
    fn from(error: std::io::Error) -> Self {
        Self::Io {
            reason: error.to_string(),
        }
    }
}

impl From<ModelError> for ApplyError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::InvalidStructure(field) => Self::InvalidPlan { field },
            other => Self::Model {
                reason: other.to_string(),
            },
        }
    }
}

impl From<InvalidContentId> for ApplyError {
    fn from(error: InvalidContentId) -> Self {
        Self::InvalidContentId {
            reason: error.to_string(),
        }
    }
}

impl From<TransformError> for ApplyError {
    fn from(error: TransformError) -> Self {
        Self::Transform {
            reason: error.to_string(),
        }
    }
}

impl From<PlanError> for ApplyError {
    fn from(error: PlanError) -> Self {
        Self::Plan {
            reason: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_are_total() {
        let structural: ApplyError = ModelError::InvalidStructure("steps").into();
        assert_eq!(structural, ApplyError::InvalidPlan { field: "steps" });
        let security: ApplyError = SecurityError::LockContention.into();
        assert_eq!(
            security,
            ApplyError::Security(SecurityError::LockContention)
        );
        let io: ApplyError = std::io::Error::other("disk").into();
        assert!(matches!(io, ApplyError::Io { .. }));
    }
}
