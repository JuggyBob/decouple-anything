#![forbid(unsafe_code)]

//! Deterministic staging of a frozen `SeamPlan` into ordered, verifiable steps.
//!
//! This module performs no I/O: it only derives a staged view from validated
//! model data and enforces the frozen API and bridge-lifetime invariants.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::model::{
    Bridge, ChangeSet, SeamPlan, StepContract, Verification, canonical_json, content_id_of,
};
use crate::transform::error::TransformError;

/// One step promoted from a `StepContract` in canonical index order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StagedStep {
    pub step_id: String,
    pub index: u64,
    pub frozen_api: Vec<String>,
    pub change_set: ChangeSet,
    pub verification: Verification,
}

impl StagedStep {
    fn from_step(step: &StepContract) -> Self {
        Self {
            step_id: step.step_id.clone(),
            index: step.index,
            frozen_api: step.frozen_api.clone(),
            change_set: step.change_set.clone(),
            verification: step.verification.clone(),
        }
    }
}

/// The deterministic staged view of one plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StagePlan {
    pub plan_content_id: ContentId,
    pub steps: Vec<StagedStep>,
}

impl StagePlan {
    /// SHA-256 content ID of the staged view (RFC 8785 canonical JSON).
    pub fn digest(&self) -> Result<ContentId, TransformError> {
        Ok(content_id_of(self)?)
    }

    /// Steps are stored in ascending `index` order by construction.
    pub fn is_ordered(&self) -> bool {
        self.steps
            .windows(2)
            .all(|pair| pair[0].index < pair[1].index)
    }

    pub fn find(&self, step_id: &str) -> Option<&StagedStep> {
        self.steps.iter().find(|step| step.step_id == step_id)
    }
}

/// Validate a plan and derive its staged view.
pub fn build_stage_plan(plan: &SeamPlan) -> Result<StagePlan, TransformError> {
    plan.validate()?;

    let last_index = plan
        .steps
        .last()
        .map(|step| step.index)
        .ok_or(TransformError::InvalidPlan { field: "steps" })?;
    let mut seen = BTreeSet::new();
    let mut steps = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        if !seen.insert(step.step_id.clone()) {
            return Err(TransformError::DuplicateStep {
                step_id: step.step_id.clone(),
            });
        }
        validate_bridge_lifetimes(&step.change_set.bridges, step.index, last_index)?;
        steps.push(StagedStep::from_step(step));
    }

    let staged = StagePlan {
        plan_content_id: plan.content_id.clone(),
        steps,
    };
    if !staged.is_ordered() {
        return Err(TransformError::InvalidPlan {
            field: "steps x-ordering index",
        });
    }
    Ok(staged)
}

/// Parse strict JSON into a staged plan.
pub fn stage_plan_from_json(json: &str) -> Result<StagePlan, TransformError> {
    let plan: SeamPlan = serde_json::from_str(json).map_err(|error| TransformError::Json {
        reason: error.to_string(),
    })?;
    build_stage_plan(&plan)
}

/// Emit the RFC 8785 canonical JSON form of a staged plan.
pub fn stage_plan_to_json(staged: &StagePlan) -> Result<String, TransformError> {
    Ok(canonical_json(staged)?)
}

/// A bridge must be installed before it expires and must not outlive the plan.
pub fn validate_bridge_lifetimes(
    bridges: &[Bridge],
    installed_at: u64,
    last_index: u64,
) -> Result<(), TransformError> {
    for bridge in bridges {
        if bridge.expires_at_step <= installed_at {
            return Err(TransformError::BridgeExpired {
                path: bridge.path.clone(),
            });
        }
        if bridge.expires_at_step > last_index.saturating_add(1) {
            return Err(TransformError::BridgeOutOfRange {
                path: bridge.path.clone(),
            });
        }
    }
    Ok(())
}

/// True when every frozen API symbol is still present in the observed set.
pub fn frozen_api_is_preserved(step: &StepContract, observed: &[String]) -> bool {
    step.frozen_api
        .iter()
        .all(|symbol| observed.iter().any(|value| value == symbol))
}

/// Bridges due for removal at or before `current_index`, sorted by path.
pub fn expired_bridges(staged: &StagePlan, current_index: u64) -> Vec<Bridge> {
    let mut unique: BTreeMap<String, Bridge> = BTreeMap::new();
    for step in &staged.steps {
        for bridge in &step.change_set.bridges {
            if bridge.expires_at_step <= current_index {
                unique.insert(bridge.path.clone(), bridge.clone());
            }
        }
    }
    unique.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROZEN_PLAN: &str = include_str!("../../contracts/seams.json");

    #[test]
    fn stages_the_frozen_plan_deterministically() {
        let plan: SeamPlan = serde_json::from_str(FROZEN_PLAN).expect("seam plan");
        let staged = build_stage_plan(&plan).expect("staged plan");
        assert_eq!(staged.steps.len(), 3);
        assert!(staged.is_ordered());
        assert_eq!(staged.steps[0].step_id, "extract-app-run");
        assert_eq!(staged.plan_content_id, plan.content_id);
        assert_eq!(stage_plan_from_json(FROZEN_PLAN).expect("json"), staged);
        assert_eq!(staged.digest().expect("digest").as_str().len(), 71);
    }

    #[test]
    fn rejects_expired_and_out_of_range_bridges() {
        let bridge = Bridge {
            path: "bridges/a.ts".to_owned(),
            target: "src/a.ts".to_owned(),
            content_id: ContentId::new(format!("sha256:{}", "1".repeat(64))).expect("id"),
            expires_at_step: 1,
        };
        assert_eq!(
            validate_bridge_lifetimes(&[bridge.clone()], 1, 2),
            Err(TransformError::BridgeExpired {
                path: "bridges/a.ts".to_owned()
            })
        );
        let late = Bridge {
            expires_at_step: 9,
            ..bridge
        };
        assert_eq!(
            validate_bridge_lifetimes(&[late], 0, 2),
            Err(TransformError::BridgeOutOfRange {
                path: "bridges/a.ts".to_owned()
            })
        );
    }

    #[test]
    fn frozen_api_and_expiry_are_total() {
        let plan: SeamPlan = serde_json::from_str(FROZEN_PLAN).expect("seam plan");
        let staged = build_stage_plan(&plan).expect("staged");
        let first = plan.steps.first().expect("step");
        assert!(frozen_api_is_preserved(first, &first.frozen_api));
        assert!(!frozen_api_is_preserved(first, &[]));
        assert!(expired_bridges(&staged, 0).is_empty());
        assert!(expired_bridges(&staged, 2).len() >= 2);
        assert_eq!(expired_bridges(&staged, 100).len(), 3);
    }
}
