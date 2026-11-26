#![forbid(unsafe_code)]

//! Validation of the canonical `graph -> plan -> lock -> baseline -> proof`
//! chain. Every stage records its predecessor content ID; `GateResult`
//! carries all five.

use crate::contracts::hash_chain::HashChain;
use crate::model::coupling::CouplingGraph;
use crate::model::error::ModelError;
use crate::model::parity::ParityLock;
use crate::model::perf::{PerfBaseline, PerfReport};
use crate::model::plan::SeamPlan;
use crate::model::proof::Proof;

/// Assembled canonical chain, borrowed from the stage models.
#[derive(Debug, Clone, Copy)]
pub struct ChainStages<'a> {
    pub graph: &'a CouplingGraph,
    pub plan: &'a SeamPlan,
    pub lock: &'a ParityLock,
    pub baseline: &'a PerfBaseline,
    pub proof: &'a Proof,
}

/// Build the frozen `HashChain` from five validated stage models.
pub fn validate_chain(stages: ChainStages<'_>) -> Result<HashChain, ModelError> {
    stages.graph.validate()?;
    stages.plan.validate()?;
    stages.lock.validate()?;
    stages.baseline.validate()?;
    stages.proof.validate()?;

    if !stages.graph.content_id_is_valid()
        || !stages.plan.content_id_is_valid()
        || !stages.lock.content_id_is_valid()
        || !stages.baseline.content_id_is_valid()
        || !stages.proof.content_id_is_valid()
    {
        return Err(ModelError::InvalidStructure("stage contentId"));
    }
    if stages.plan.graph_content_id != stages.graph.content_id {
        return Err(ModelError::InvalidStructure("plan.graphContentId"));
    }
    if stages.lock.graph_content_id != stages.graph.content_id
        || stages.lock.plan_content_id != stages.plan.content_id
    {
        return Err(ModelError::InvalidStructure(
            "lock graphContentId or planContentId",
        ));
    }
    if stages.proof.baseline_content_id != stages.baseline.content_id
        || stages.proof.lock_content_id != stages.lock.content_id
    {
        return Err(ModelError::InvalidStructure(
            "proof baselineContentId or lockContentId",
        ));
    }

    let chain = build_hash_chain(stages);
    if !chain.has_unique_stages() {
        return Err(ModelError::InvalidStructure(
            "hash chain stages must be unique",
        ));
    }
    Ok(chain)
}

/// Unchecked assembly of a `HashChain` from stage content IDs.
pub fn build_hash_chain(stages: ChainStages<'_>) -> HashChain {
    HashChain {
        graph: stages.graph.content_id.clone(),
        plan: stages.plan.content_id.clone(),
        lock: stages.lock.content_id.clone(),
        baseline: stages.baseline.content_id.clone(),
        proof: stages.proof.content_id.clone(),
    }
}

/// A performance report must point back to the same baseline stage.
pub fn report_matches_baseline(report: &PerfReport, baseline: &PerfBaseline) -> bool {
    report.baseline_content_id == baseline.content_id
}

/// True when all five stage IDs are distinct and in canonical order.
pub fn chain_is_ordered(chain: &HashChain) -> bool {
    chain.has_unique_stages()
        && chain
            .stages()
            .iter()
            .all(|id| id.as_str().starts_with("sha256:"))
}
