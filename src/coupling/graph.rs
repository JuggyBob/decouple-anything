#![forbid(unsafe_code)]

//! Deterministic petgraph SCC and feedback-arc analysis.
//!
//! Verified against docs.rs on 2026-11-25:
//! - <https://docs.rs/petgraph/0.8.1/petgraph/algo/fn.tarjan_scc.html>
//!   `tarjan_scc<G>(g: G) -> Vec<Vec<G::NodeId>>`.
//! - <https://docs.rs/petgraph/0.8.1/petgraph/algo/feedback_arc_set/fn.greedy_feedback_arc_set.html>
//!   `greedy_feedback_arc_set<G>(g: G) -> impl Iterator<Item = G::EdgeRef>`.
//!
//! Both algorithms are fed edges in canonical sorted insertion order, so the
//! heuristic output is reproducible. Returned SCCs and feedback arcs are then
//! explicitly sorted, independently of petgraph's internal ordering.

use std::collections::{BTreeMap, BTreeSet};

use petgraph::algo::feedback_arc_set::greedy_feedback_arc_set;
use petgraph::algo::tarjan_scc;
use petgraph::graph::{DiGraph, EdgeIndex, NodeIndex};
use petgraph::visit::EdgeRef;

use crate::coupling::types::{FeedbackArc, GraphMetrics, SymbolNode, TypedEdge};

pub struct GraphAnalysis {
    pub sccs: Vec<Vec<String>>,
    pub feedback_arcs: Vec<FeedbackArc>,
    pub cycle_edge_count: u64,
    pub cyclic_scc_count: u64,
    pub singleton_scc_count: u64,
}

/// Build the directed graph, compute sorted Tarjan SCCs and a labelled greedy
/// feedback arc set. Edges whose endpoints are absent from `nodes` are skipped;
/// `analyze_with_options` materializes such endpoints first.
pub fn analyze_graph(nodes: &[SymbolNode], edges: &[TypedEdge]) -> GraphAnalysis {
    let mut graph: DiGraph<usize, usize> = DiGraph::with_capacity(nodes.len(), edges.len());
    let mut by_id: BTreeMap<&str, NodeIndex> = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        let node_index = graph.add_node(index);
        by_id.insert(node.id.as_str(), node_index);
    }

    for (index, edge) in edges.iter().enumerate() {
        if let (Some(from), Some(to)) = (by_id.get(edge.from.as_str()), by_id.get(edge.to.as_str()))
        {
            graph.add_edge(*from, *to, index);
        }
    }

    let mut sccs: Vec<Vec<String>> = tarjan_scc(&graph)
        .into_iter()
        .map(|component| {
            let mut ids: Vec<String> = component
                .iter()
                .map(|index| nodes[graph[*index]].id.clone())
                .collect();
            ids.sort();
            ids
        })
        .collect();
    sccs.sort_by(|left, right| {
        left.first()
            .cmp(&right.first())
            .then_with(|| left.cmp(right))
    });

    let mut component_of: BTreeMap<&str, usize> = BTreeMap::new();
    for (component_index, component) in sccs.iter().enumerate() {
        for id in component {
            component_of.insert(id.as_str(), component_index);
        }
    }
    let mut cyclic_components: BTreeSet<usize> = BTreeSet::new();
    for (component_index, component) in sccs.iter().enumerate() {
        if component.len() > 1 {
            cyclic_components.insert(component_index);
        }
    }

    let cycle_edge_count = edges
        .iter()
        .filter(|edge| {
            if edge.from == edge.to {
                return true;
            }
            match (
                component_of.get(edge.from.as_str()),
                component_of.get(edge.to.as_str()),
            ) {
                (Some(left), Some(right)) => left == right && cyclic_components.contains(left),
                _ => false,
            }
        })
        .count() as u64;

    let feedback_indices: Vec<EdgeIndex> = greedy_feedback_arc_set(&graph)
        .map(|edge_reference| edge_reference.id())
        .collect();
    let mut feedback_arcs: Vec<FeedbackArc> = feedback_indices
        .iter()
        .filter_map(|edge_index| graph.edge_weight(*edge_index))
        .filter_map(|edge_index| edges.get(*edge_index))
        .map(|edge| FeedbackArc {
            label: format!(
                "cycle-break:{}:{}->{}",
                edge.kind.as_str(),
                edge.from,
                edge.to
            ),
            from: edge.from.clone(),
            to: edge.to.clone(),
            kind: edge.kind,
            evidence_id: edge.evidence_id.clone(),
            confidence: edge.confidence,
        })
        .collect();
    feedback_arcs.sort_by(|left, right| {
        left.label
            .cmp(&right.label)
            .then_with(|| left.from.cmp(&right.from))
            .then_with(|| left.to.cmp(&right.to))
            .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
            .then_with(|| left.evidence_id.as_str().cmp(right.evidence_id.as_str()))
    });
    feedback_arcs.dedup();

    let cyclic_scc_count = cyclic_components.len() as u64;
    let singleton_scc_count = sccs.iter().filter(|component| component.len() == 1).count() as u64;

    GraphAnalysis {
        sccs,
        feedback_arcs,
        cycle_edge_count,
        cyclic_scc_count,
        singleton_scc_count,
    }
}

pub fn canonical_metrics(
    nodes: &[SymbolNode],
    edges: &[TypedEdge],
    analysis: &GraphAnalysis,
) -> GraphMetrics {
    GraphMetrics {
        node_count: nodes.len() as u64,
        edge_count: edges.len() as u64,
        runtime_edge_count: edges.iter().filter(|edge| edge.runtime).count() as u64,
        type_only_edge_count: edges
            .iter()
            .filter(|edge| matches!(edge.kind, crate::coupling::types::EdgeKind::TypeOnly))
            .count() as u64,
        scc_count: analysis.sccs.len() as u64,
        cycle_edge_count: analysis.cycle_edge_count,
    }
}
