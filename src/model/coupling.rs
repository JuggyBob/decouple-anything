#![forbid(unsafe_code)]

//! Canonical coupling graph: the first stage of the hash chain.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::CONTRACT_VERSION;
use crate::model::common::{EdgeKind, Language, NodeKind};
use crate::model::error::ModelError;
use crate::model::jcs::content_id_without_self;
use crate::model::validate::{
    is_sorted_unique_by, is_sorted_unique_strings, is_valid_node_id, is_valid_relative_path,
};

/// Frozen graph stage. Maps are `BTreeMap`-ordered by serde where present;
/// every vector is sorted by its documented `x-ordering` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CouplingGraph {
    pub contract_version: String,
    pub content_id: ContentId,
    pub input_content_id: ContentId,
    pub previous_content_id: Option<ContentId>,
    pub monolith: MonolithManifest,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub sccs: Vec<Vec<String>>,
    pub metrics: Metrics,
}

impl CouplingGraph {
    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|id| id == self.content_id)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.contract_version != CONTRACT_VERSION {
            return Err(ModelError::InvalidStructure("contractVersion"));
        }
        if self.previous_content_id.is_some() {
            return Err(ModelError::InvalidStructure("previousContentId"));
        }
        self.monolith.validate()?;
        if self.nodes.is_empty() {
            return Err(ModelError::InvalidStructure("nodes"));
        }
        if !is_sorted_unique_by(&self.nodes, |left, right| left.id.cmp(&right.id)) {
            return Err(ModelError::InvalidStructure("nodes x-ordering id"));
        }
        for node in &self.nodes {
            if !is_valid_node_id(&node.id) || !is_valid_relative_path(&node.path) {
                return Err(ModelError::InvalidStructure("node id or path"));
            }
            if !is_sorted_unique_strings(&node.exports) {
                return Err(ModelError::InvalidStructure("node exports"));
            }
            node.span.validate()?;
        }
        if !is_sorted_unique_by(&self.edges, |left, right| {
            left.from
                .cmp(&right.from)
                .then_with(|| left.to.cmp(&right.to))
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.evidence_id.cmp(&right.evidence_id))
        }) {
            return Err(ModelError::InvalidStructure("edges x-ordering"));
        }
        for edge in &self.edges {
            if edge.from.is_empty()
                || edge.to.is_empty()
                || edge.evidence_id.is_empty()
                || edge.evidence_id.len() > 256
            {
                return Err(ModelError::InvalidStructure("edge fields"));
            }
        }
        let scc_keys: Vec<(String, Vec<String>)> = self
            .sccs
            .iter()
            .map(|component| {
                (
                    component.first().cloned().unwrap_or_default(),
                    component.clone(),
                )
            })
            .collect();
        if !is_sorted_unique_by(&scc_keys, |left, right| left.cmp(right)) {
            return Err(ModelError::InvalidStructure("sccs x-ordering"));
        }
        for component in &self.sccs {
            if component.is_empty() || !is_sorted_unique_strings(component) {
                return Err(ModelError::InvalidStructure("scc member"));
            }
        }
        self.metrics.validate(self)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MonolithManifest {
    pub files: Vec<FileEntry>,
    pub languages: Vec<Language>,
}

impl MonolithManifest {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.files.is_empty() || self.languages.is_empty() {
            return Err(ModelError::InvalidStructure("monolith files or languages"));
        }
        if !is_sorted_unique_by(&self.files, |left, right| left.path.cmp(&right.path)) {
            return Err(ModelError::InvalidStructure("files x-ordering path"));
        }
        if !is_sorted_unique_by(&self.languages, |left, right| left.cmp(right)) {
            return Err(ModelError::InvalidStructure("languages x-ordering"));
        }
        for file in &self.files {
            if !is_valid_relative_path(&file.path) {
                return Err(ModelError::InvalidStructure("file path"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub content_id: ContentId,
    pub language: Language,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Span {
    pub start_line: u64,
    pub start_column: u64,
    pub end_line: u64,
    pub end_column: u64,
    pub start_byte: u64,
    pub end_byte: u64,
}

impl Span {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.start_line == 0
            || self.start_column == 0
            || self.end_line == 0
            || self.end_column == 0
            || self.start_byte > self.end_byte
        {
            return Err(ModelError::InvalidStructure("span"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Node {
    pub id: String,
    pub path: String,
    pub symbol: String,
    pub kind: NodeKind,
    pub span: Span,
    pub exports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub runtime: bool,
    pub evidence_id: String,
    pub confidence: crate::contracts::status::Confidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metrics {
    pub node_count: u64,
    pub edge_count: u64,
    pub runtime_edge_count: u64,
    pub type_only_edge_count: u64,
    pub scc_count: u64,
    pub cycle_edge_count: u64,
}

impl Metrics {
    pub fn from_graph_parts(nodes: &[Node], edges: &[Edge], sccs: &[Vec<String>]) -> Self {
        let cycle_edge_count = edges
            .iter()
            .filter(|edge| {
                sccs.iter()
                    .any(|component| component.contains(&edge.from) && component.contains(&edge.to))
            })
            .count() as u64;
        Self {
            node_count: nodes.len() as u64,
            edge_count: edges.len() as u64,
            runtime_edge_count: edges.iter().filter(|edge| edge.runtime).count() as u64,
            type_only_edge_count: edges
                .iter()
                .filter(|edge| edge.kind == EdgeKind::TypeOnly)
                .count() as u64,
            scc_count: sccs.len() as u64,
            cycle_edge_count,
        }
    }

    fn validate(&self, graph: &CouplingGraph) -> Result<(), ModelError> {
        let expected = Self::from_graph_parts(&graph.nodes, &graph.edges, &graph.sccs);
        if self.node_count != expected.node_count
            || self.edge_count != expected.edge_count
            || self.runtime_edge_count != expected.runtime_edge_count
            || self.type_only_edge_count != expected.type_only_edge_count
            || self.scc_count != expected.scc_count
            || self.cycle_edge_count != expected.cycle_edge_count
        {
            return Err(ModelError::InvalidStructure("metrics"));
        }
        Ok(())
    }
}
