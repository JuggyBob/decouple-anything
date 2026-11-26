#![forbid(unsafe_code)]

//! Plan inspection, preview and deterministic dry-run.
//!
//! Every helper here is pure: it reads a validated `SeamPlan` and derives
//! ordered previews. No filesystem access, process spawn or network call is
//! performed in this stage.
//!
//! API references:
//! - <https://docs.rs/serde/1.0.229/serde/>
//! - <https://docs.rs/serde_json/1.0.154/serde_json/>

pub mod error;

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{ContentId, SeamPlan, StepContract, content_id_of, content_id_without_self};
use crate::plan::error::PlanError;
use crate::transform::build_stage_plan;

pub use error::PlanError as Error;

/// A single file write as shown in a preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WritePreview {
    pub path: String,
    pub content_id: ContentId,
    pub mode: String,
}

/// A single symlink as shown in a preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SymlinkPreview {
    pub path: String,
    pub target: String,
}

/// A single expiring bridge as shown in a preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BridgePreview {
    pub path: String,
    pub target: String,
    pub expires_at_step: u64,
}

/// Everything one step would change, in canonical order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StepPreview {
    pub step_id: String,
    pub index: u64,
    pub writes: Vec<WritePreview>,
    pub deletes: Vec<String>,
    pub symlinks: Vec<SymlinkPreview>,
    pub bridges: Vec<BridgePreview>,
    pub frozen_api: Vec<String>,
    pub parity_precheck: bool,
    pub parity_postcheck: bool,
    pub perf_compare: bool,
}

impl StepPreview {
    fn from_step(step: &StepContract) -> Self {
        let changes = &step.change_set;
        Self {
            step_id: step.step_id.clone(),
            index: step.index,
            writes: changes
                .writes
                .iter()
                .map(|write| WritePreview {
                    path: write.path.clone(),
                    content_id: write.content_id.clone(),
                    mode: write.mode.clone(),
                })
                .collect(),
            deletes: changes.deletes.clone(),
            symlinks: changes
                .symlinks
                .iter()
                .map(|link| SymlinkPreview {
                    path: link.path.clone(),
                    target: link.target.clone(),
                })
                .collect(),
            bridges: changes
                .bridges
                .iter()
                .map(|bridge| BridgePreview {
                    path: bridge.path.clone(),
                    target: bridge.target.clone(),
                    expires_at_step: bridge.expires_at_step,
                })
                .collect(),
            frozen_api: step.frozen_api.clone(),
            parity_precheck: step.verification.parity_precheck,
            parity_postcheck: step.verification.parity_postcheck,
            perf_compare: step.verification.perf_compare,
        }
    }
}

/// Deterministic full-plan preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DryRunReport {
    pub plan_content_id: ContentId,
    pub steps: Vec<StepPreview>,
    pub step_count: u64,
    pub change_count: u64,
    pub dry_run: bool,
}

impl DryRunReport {
    /// Content ID of the preview under RFC 8785 canonical JSON.
    pub fn digest(&self) -> Result<ContentId, PlanError> {
        Ok(content_id_of(self)?)
    }
}

fn require_plan(plan: &SeamPlan) -> Result<(), PlanError> {
    plan.validate()?;
    build_stage_plan(plan)?;
    Ok(())
}

/// Preview one step by ID.
pub fn preview_step(plan: &SeamPlan, step_id: &str) -> Result<StepPreview, PlanError> {
    require_plan(plan)?;
    let step = plan
        .steps
        .iter()
        .find(|step| step.step_id == step_id)
        .ok_or_else(|| PlanError::StepNotFound {
            step_id: step_id.to_owned(),
        })?;
    Ok(StepPreview::from_step(step))
}

/// Preview every step in canonical index order.
pub fn preview_all(plan: &SeamPlan) -> Result<Vec<StepPreview>, PlanError> {
    require_plan(plan)?;
    Ok(plan.steps.iter().map(StepPreview::from_step).collect())
}

/// First not-yet-completed step, or `None` when the plan is exhausted.
pub fn next_step<'a>(
    plan: &'a SeamPlan,
    completed: &[String],
) -> Result<Option<&'a StepContract>, PlanError> {
    require_plan(plan)?;
    let done: BTreeSet<&String> = completed.iter().collect();
    Ok(plan.steps.iter().find(|step| !done.contains(&step.step_id)))
}

/// Build a deterministic dry-run report without applying any change.
pub fn dry_run(plan: &SeamPlan) -> Result<DryRunReport, PlanError> {
    let steps = preview_all(plan)?;
    let change_count = steps
        .iter()
        .map(|step| {
            (step.writes.len() + step.deletes.len() + step.symlinks.len() + step.bridges.len())
                as u64
        })
        .sum();
    Ok(DryRunReport {
        plan_content_id: plan.content_id.clone(),
        step_count: steps.len() as u64,
        steps,
        change_count,
        dry_run: true,
    })
}

/// Content ID of a plan under RFC 8785 canonical JSON.
pub fn plan_digest(plan: &SeamPlan) -> Result<ContentId, PlanError> {
    require_plan(plan)?;
    Ok(content_id_without_self(plan)?)
}

/// Every relative path a plan may touch, sorted and deduplicated.
pub fn collect_watched_paths(plan: &SeamPlan) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for step in &plan.steps {
        let changes = &step.change_set;
        for write in &changes.writes {
            paths.insert(write.path.clone());
        }
        for delete in &changes.deletes {
            paths.insert(delete.clone());
        }
        for link in &changes.symlinks {
            paths.insert(link.path.clone());
        }
        for bridge in &changes.bridges {
            paths.insert(bridge.path.clone());
        }
    }
    paths.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROZEN_PLAN: &str = include_str!("../../contracts/seams.json");

    fn plan() -> SeamPlan {
        serde_json::from_str(FROZEN_PLAN).expect("seam plan")
    }

    #[test]
    fn preview_and_dry_run_are_deterministic() {
        let plan = plan();
        let preview = preview_step(&plan, "extract-app-run").expect("preview");
        assert_eq!(preview.index, 0);
        assert_eq!(preview.writes.len(), 1);
        assert_eq!(preview.bridges.len(), 1);
        assert!(preview.parity_precheck && preview.parity_postcheck && preview.perf_compare);
        let report = dry_run(&plan).expect("dry run");
        assert_eq!(report.step_count, 3);
        assert_eq!(report.steps.len(), 3);
        assert_eq!(
            report.digest().expect("digest"),
            dry_run(&plan).expect("again").digest().expect("digest 2")
        );
    }

    #[test]
    fn stepping_and_watched_paths_are_total() {
        let plan = plan();
        let first = next_step(&plan, &[])
            .expect("ok")
            .expect("first")
            .step_id
            .clone();
        assert_eq!(first, "extract-app-run");
        let all: Vec<String> = plan.steps.iter().map(|step| step.step_id.clone()).collect();
        assert_eq!(next_step(&plan, &all).expect("ok"), None);
        assert!(preview_step(&plan, "missing").is_err());
        let watched = collect_watched_paths(&plan);
        assert!(watched.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(watched.contains(&"src/app.ts".to_owned()));
        let digest = plan_digest(&plan).expect("digest");
        assert!(digest.as_str().starts_with("sha256:"));
        assert_eq!(digest, plan_digest(&plan).expect("digest again"));
    }
}
