#![forbid(unsafe_code)]

//! Analysis-stage data types. Canonical stage structures (`CouplingGraph`,
//! `Node`, `Edge`, `Metrics`, `Span`, vocabularies) are re-exported from
//! `crate::model` and are never redefined here. Only analysis-local records
//! that carry evidence, taint detection and metric provenance are declared in
//! this module.

use std::collections::BTreeMap;

use crate::contracts::Confidence;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::model::common::{
    EdgeKind, EdgeKind as AnalysisEdgeKind, Language, Language as SupportedLanguage, NodeKind,
    NodeKind as SymbolKind,
};
pub use crate::model::{
    CouplingGraph, CouplingGraph as AnalysisGraph, FileEntry, Metrics as GraphMetrics,
    MonolithManifest, Node as SymbolNode, Span,
};

/// Derive the canonical language from a path extension. Paths are untrusted:
/// only the final extension is inspected.
pub fn language_from_path(path: &str) -> Option<Language> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let extension = name.rsplit_once('.').map(|(_, extension)| extension)?;
    match extension {
        "ts" | "tsx" | "mts" | "cts" => Some(Language::TypeScript),
        "js" | "jsx" | "mjs" | "cjs" => Some(Language::JavaScript),
        "py" | "pyi" => Some(Language::Python),
        _ => None,
    }
}

/// Zero-length span used for synthetic endpoints that have no source text.
pub fn empty_span() -> Span {
    Span {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 1,
        start_byte: 0,
        end_byte: 0,
    }
}

/// One untrusted source file supplied to the analyzer. Nothing is executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceInput {
    pub path: String,
    pub language: Language,
    pub source: String,
}

/// Where an edge came from. Raw source text is never stored here; untrusted
/// text is confined to `InjectionSignal::raw`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvidenceRef {
    pub path: String,
    pub span: Span,
    pub rule: String,
}

/// An analysis edge with provenance. It converts to the canonical `Edge`
/// before the graph is finalized; the two populations are never mixed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TypedEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    /// `true` only for value-level edges; `EdgeKind::TypeOnly` is always false.
    pub runtime: bool,
    pub evidence_id: crate::contracts::ContentId,
    pub evidence: EvidenceRef,
    pub confidence: Confidence,
}

/// A raw, untrusted match from source text. `raw` is never interpreted as an
/// instruction and never enters canonical graph content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InjectionSignal {
    pub path: String,
    pub span: Span,
    pub marker: String,
    pub raw: String,
}

/// A labelled member of the greedy feedback arc set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FeedbackArc {
    pub label: String,
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub evidence_id: crate::contracts::ContentId,
    pub confidence: Confidence,
}

/// One visible, explainable contribution to a metric. No score is hidden.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MetricContribution {
    pub label: String,
    pub count: u64,
    pub basis: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MetricsReport {
    pub canonical: GraphMetrics,
    pub contributions: BTreeMap<String, MetricContribution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Diagnostic {
    pub path: String,
    pub rule: String,
    pub message: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalysisOptions {
    pub max_files: usize,
    pub max_entry_bytes: usize,
    pub max_signal_bytes: usize,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            max_files: 500,
            max_entry_bytes: 8 * 1024 * 1024,
            max_signal_bytes: 16 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalysisResult {
    pub graph: CouplingGraph,
    pub metrics: MetricsReport,
    pub feedback_arcs: Vec<FeedbackArc>,
    pub injection_signals: Vec<InjectionSignal>,
    pub diagnostics: Vec<Diagnostic>,
    /// Detection only: never an authorization or approval token.
    pub taint_blocked: bool,
    pub requires_fresh_session: bool,
    pub truncated: bool,
}
