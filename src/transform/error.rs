#![forbid(unsafe_code)]

//! Closed error vocabulary for the deterministic transformation stage.

use thiserror::Error;

use crate::model::ModelError;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransformError {
    #[error("model validation failed: {field}")]
    InvalidPlan { field: &'static str },
    #[error("model error: {reason}")]
    Model { reason: String },
    #[error("step content id does not match its change set: {step_id}")]
    ContentIdMismatch { step_id: String },
    #[error("duplicate step id: {step_id}")]
    DuplicateStep { step_id: String },
    #[error("frozen API symbol is absent: {symbol}")]
    FrozenApiMissing { symbol: String },
    #[error("bridge expires before its installing step: {path}")]
    BridgeExpired { path: String },
    #[error("bridge expires after the final step: {path}")]
    BridgeOutOfRange { path: String },
    #[error("step not found: {step_id}")]
    StepNotFound { step_id: String },
    #[error("JSON is not a canonical seam plan: {reason}")]
    Json { reason: String },
}

impl From<ModelError> for TransformError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::InvalidStructure(field) => Self::InvalidPlan { field },
            other => Self::Model {
                reason: other.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_stable() {
        assert_eq!(
            TransformError::BridgeExpired {
                path: "bridges/a.ts".to_owned()
            }
            .to_string(),
            "bridge expires before its installing step: bridges/a.ts"
        );
        let structural: TransformError = ModelError::InvalidStructure("steps").into();
        assert_eq!(structural, TransformError::InvalidPlan { field: "steps" });
        let other: TransformError = ModelError::InvalidContentId.into();
        assert!(matches!(other, TransformError::Model { .. }));
    }
}
