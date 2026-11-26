#![forbid(unsafe_code)]

//! Frozen v1.0.0 seam-plan models.
//!
//! Input types mirror `contracts/coupling-graph.schema.json` so the planner can
//! consume a serialized `CouplingGraph` without depending on another owner's
//! Rust type. Output types mirror `contracts/seam-plan.schema.json` exactly.
//! Every public type uses `deny_unknown_fields`, sorted vectors and content IDs.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The null-only predecessor field shared by the graph and plan stages.
pub type NullPredecessor = ();

// ---------------------------------------------------------------------------
// Input view (CouplingGraph)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphView {
    pub contract_version: String,
    pub content_id: String,
    pub input_content_id: String,
    pub previous_content_id: NullPredecessor,
    pub monolith: MonolithView,
    pub nodes: Vec<NodeView>,
    pub edges: Vec<EdgeView>,
    pub sccs: Vec<Vec<String>>,
    pub metrics: MetricsView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MonolithView {
    pub files: Vec<FileEntryView>,
    pub languages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileEntryView {
    pub path: String,
    pub content_id: String,
    pub language: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeView {
    pub id: String,
    pub path: String,
    pub symbol: String,
    pub kind: NodeKind,
    pub span: SpanView,
    pub exports: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Module,
    Function,
    Class,
    Variable,
    Type,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpanView {
    pub start_line: u64,
    pub start_column: u64,
    pub end_line: u64,
    pub end_column: u64,
    pub start_byte: u64,
    pub end_byte: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EdgeView {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub runtime: bool,
    pub evidence_id: String,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum EdgeKind {
    #[serde(rename = "import")]
    Import,
    #[serde(rename = "call")]
    Call,
    #[serde(rename = "shared-state")]
    SharedState,
    #[serde(rename = "type-only")]
    TypeOnly,
    #[serde(rename = "reexport")]
    Reexport,
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
}

impl Confidence {
    pub const fn weight(self) -> u32 {
        match self {
            Self::High => 3,
            Self::Medium => 2,
            Self::Low => 1,
            Self::Unknown => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MetricsView {
    pub node_count: u64,
    pub edge_count: u64,
    pub runtime_edge_count: u64,
    pub type_only_edge_count: u64,
    pub scc_count: u64,
    pub cycle_edge_count: u64,
}

// ---------------------------------------------------------------------------
// Scoring output (visible contributions, not part of the JSON schema)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScoreContribution {
    pub name: String,
    pub raw: u32,
    pub weight: u32,
    pub value: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScoredCandidate {
    pub node_id: String,
    pub step_id: String,
    pub score_millis: u32,
    pub contributions: Vec<ScoreContribution>,
}

// ---------------------------------------------------------------------------
// Output view (SeamPlan)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeamPlan {
    pub contract_version: String,
    pub content_id: String,
    pub graph_content_id: String,
    pub previous_content_id: NullPredecessor,
    pub steps: Vec<StepContract>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StepContract {
    pub step_id: String,
    pub index: u32,
    pub title: String,
    pub rationale: String,
    pub seam_score: f64,
    pub frozen_api: Vec<String>,
    pub input_node_ids: Vec<String>,
    pub change_set: ChangeSet,
    pub verification: Verification,
    pub rollback: Rollback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeSet {
    pub content_id: String,
    pub writes: Vec<FileWrite>,
    pub deletes: Vec<String>,
    pub symlinks: Vec<SymlinkWrite>,
    pub bridges: Vec<Bridge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileWrite {
    pub path: String,
    pub content_id: String,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SymlinkWrite {
    pub path: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Bridge {
    pub path: String,
    pub target: String,
    pub content_id: String,
    pub expires_at_step: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Verification {
    pub parity_precheck: bool,
    pub parity_postcheck: bool,
    pub perf_compare: bool,
    pub commands: Vec<CommandSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rollback {
    pub pre_state_manifest_content_id: String,
    pub byte_exact: bool,
    pub global_promotion_lock: bool,
}
