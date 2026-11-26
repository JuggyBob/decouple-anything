#![forbid(unsafe_code)]

//! Deterministic seam scoring and canonical staged plan generation (v1.0.0).
//!
//! The public surface is frozen: all scoring weights are published constants,
//! every contribution is recorded, and all ordering is total and stable. The
//! module has no ambient reads, no hidden heuristics and no target execution.

pub mod canonical;
pub mod error;
pub mod model;
pub mod plan;
pub mod score;

pub use canonical::{CValue, ToCValue, canonicalize, content_id, content_id_of};
pub use error::SeamError;
pub use model::{
    Bridge, ChangeSet, CommandSpec, Confidence, EdgeKind, EdgeView, FileEntryView, FileWrite,
    GraphView, MetricsView, MonolithView, NodeKind, NodeView, NullPredecessor, Rollback,
    ScoreContribution, ScoredCandidate, SeamPlan, SpanView, StepContract, SymlinkWrite,
    Verification,
};
pub use plan::{
    CONTRACT_VERSION, VERIFICATION_PROGRAM, build_plan, graph_content_id, is_content_id,
    plan_from_json, plan_hash_view, plan_to_json, validate_plan,
};
pub use score::{
    SCORE_MILLIS_MAX, SCORE_WEIGHTS, ScoreWeights, contributions_text, format_score,
    format_score_millis, score_graph, step_id_for,
};

/// Frozen public API names. New names require a contract version bump.
pub const FROZEN_PUBLIC_API: &[&str] = &[
    "seams::build_plan",
    "seams::plan_from_json",
    "seams::plan_to_json",
    "seams::validate_plan",
    "seams::score_graph",
    "seams::step_id_for",
    "seams::format_score",
    "seams::format_score_millis",
    "seams::contributions_text",
    "seams::canonicalize",
    "seams::content_id",
    "seams::content_id_of",
    "seams::graph_content_id",
    "seams::is_content_id",
    "seams::plan_hash_view",
    "seams::SeamPlan",
    "seams::StepContract",
    "seams::ChangeSet",
    "seams::ScoredCandidate",
    "seams::ScoreContribution",
    "seams::GraphView",
    "seams::SeamError",
    "seams::SCORE_WEIGHTS",
    "seams::SCORE_MILLIS_MAX",
    "seams::CONTRACT_VERSION",
    "seams::VERIFICATION_PROGRAM",
    "seams::FROZEN_PUBLIC_API",
];

/// Contribution names in their fixed, visible order.
pub const CONTRIBUTION_NAMES: [&str; 7] = [
    "fanIn",
    "fanOut",
    "runtime",
    "crossFile",
    "typeOnly",
    "confidence",
    "scc",
];
