#![forbid(unsafe_code)]

//! Honest metrics: every number is accompanied by the rule that produced it.
//! Contributions are stored in a `BTreeMap`, so their serialized order is
//! deterministic and no weighting is hidden inside an opaque score.

use std::collections::BTreeMap;

use crate::coupling::graph::GraphAnalysis;
use crate::coupling::types::{
    EdgeKind, GraphMetrics, MetricContribution, MetricsReport, SymbolKind, SymbolNode, TypedEdge,
};

fn add(map: &mut BTreeMap<String, MetricContribution>, label: &str, count: u64, basis: &str) {
    map.insert(
        label.to_owned(),
        MetricContribution {
            label: label.to_owned(),
            count,
            basis: basis.to_owned(),
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub fn build_report(
    nodes: &[SymbolNode],
    edges: &[TypedEdge],
    analysis: &GraphAnalysis,
    canonical: GraphMetrics,
    injection_signal_count: u64,
    parser_diagnostic_count: u64,
    feedback_arc_count: u64,
    unresolved_target_count: u64,
) -> MetricsReport {
    let mut contributions = BTreeMap::new();

    add(
        &mut contributions,
        "node.module",
        nodes
            .iter()
            .filter(|node| node.kind == SymbolKind::Module)
            .count() as u64,
        "symbol.kind == module; one per analyzed file",
    );
    add(
        &mut contributions,
        "node.function",
        nodes
            .iter()
            .filter(|node| node.kind == SymbolKind::Function)
            .count() as u64,
        "symbol.kind == function from a declaration or arrow initializer",
    );
    add(
        &mut contributions,
        "node.class",
        nodes
            .iter()
            .filter(|node| node.kind == SymbolKind::Class)
            .count() as u64,
        "symbol.kind == class from a class declaration",
    );
    add(
        &mut contributions,
        "node.variable",
        nodes
            .iter()
            .filter(|node| node.kind == SymbolKind::Variable)
            .count() as u64,
        "symbol.kind == variable from a declarator or assignment",
    );
    add(
        &mut contributions,
        "node.type",
        nodes
            .iter()
            .filter(|node| node.kind == SymbolKind::Type)
            .count() as u64,
        "symbol.kind == type from a type alias or interface",
    );
    add(
        &mut contributions,
        "node.unknown",
        nodes
            .iter()
            .filter(|node| node.kind == SymbolKind::Unknown)
            .count() as u64,
        "symbol.kind == unknown; synthetic endpoint for an unresolved target",
    );

    for (label, kind, basis) in [
        ("edge.import", EdgeKind::Import, "edge.kind == import"),
        ("edge.call", EdgeKind::Call, "edge.kind == call"),
        (
            "edge.shared-state",
            EdgeKind::SharedState,
            "edge.kind == shared-state",
        ),
        (
            "edge.type-only",
            EdgeKind::TypeOnly,
            "edge.kind == type-only",
        ),
        ("edge.reexport", EdgeKind::Reexport, "edge.kind == reexport"),
        ("edge.unknown", EdgeKind::Unknown, "edge.kind == unknown"),
    ] {
        add(
            &mut contributions,
            label,
            edges.iter().filter(|edge| edge.kind == kind).count() as u64,
            basis,
        );
    }

    add(
        &mut contributions,
        "edge.runtime",
        canonical.runtime_edge_count,
        "edge.runtime == true; disjoint from type-only edges in this analysis",
    );
    add(
        &mut contributions,
        "edge.type-only-runtime-false",
        edges
            .iter()
            .filter(|edge| matches!(edge.kind, EdgeKind::TypeOnly) && !edge.runtime)
            .count() as u64,
        "edge.kind == type-only AND edge.runtime == false",
    );
    add(
        &mut contributions,
        "edge.target-unresolved",
        unresolved_target_count,
        "edge.to begins with unresolved::; target was not in the input manifest",
    );

    add(
        &mut contributions,
        "scc.total",
        canonical.scc_count,
        "petgraph tarjan_scc component count, including singletons",
    );
    add(
        &mut contributions,
        "scc.cyclic",
        analysis.cyclic_scc_count,
        "Tarjan components with two or more members",
    );
    add(
        &mut contributions,
        "scc.singleton",
        analysis.singleton_scc_count,
        "Tarjan components with exactly one member",
    );
    add(
        &mut contributions,
        "cycle.edge",
        canonical.cycle_edge_count,
        "edges internal to a cyclic component plus self-loops",
    );
    add(
        &mut contributions,
        "feedback.arc",
        feedback_arc_count,
        "labelled arcs returned by petgraph greedy_feedback_arc_set",
    );
    add(
        &mut contributions,
        "signal.injection.raw",
        injection_signal_count,
        "raw untrusted text matches; detection only, never authorization",
    );
    add(
        &mut contributions,
        "diagnostic.parser-error",
        parser_diagnostic_count,
        "tree-sitter reported a syntax error in a source file",
    );

    MetricsReport {
        canonical,
        contributions,
    }
}
