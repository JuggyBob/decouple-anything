#![forbid(unsafe_code)]

//! Closed error vocabulary for plan inspection and dry-run staging.

use thiserror::Error;

use crate::model::ModelError;
use crate::transform::TransformError;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlanError {
    #[error("invalid plan structure: {field}")]
    InvalidPlan { field: &'static str },
    #[error("model error: {reason}")]
    Model { reason: String },
    #[error("transform error: {reason}")]
    Transform { reason: String },
    #[error("step not found: {step_id}")]
    StepNotFound { step_id: String },
    #[error("no applicable step remains")]
    NoApplicableStep,
}

impl From<ModelError> for PlanError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::InvalidStructure(field) => Self::InvalidPlan { field },
            other => Self::Model {
                reason: other.to_string(),
            },
        }
    }
}

impl From<TransformError> for PlanError {
    fn from(error: TransformError) -> Self {
        Self::Transform {
            reason: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_are_total() {
        let plan: PlanError = ModelError::InvalidStructure("steps").into();
        assert_eq!(plan, PlanError::InvalidPlan { field: "steps" });
        let transform: PlanError = TransformError::StepNotFound {
            step_id: "x".to_owned(),
        }
        .into();
        assert!(matches!(transform, PlanError::Transform { .. }));
        assert_eq!(
            PlanError::NoApplicableStep.to_string(),
            "no applicable step remains"
        );
    }
}
