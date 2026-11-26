#![forbid(unsafe_code)]

//! Deterministic, fully visible seam scoring.
//!
//! Every contribution is recorded with its raw count, fixed weight and integer
//! value. Candidates are ordered by descending `score_millis` and then by
//! `step_id`; there are no hidden heuristics, environment reads or tie-breakers.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{
    Confidence, EdgeKind, EdgeView, GraphView, NodeView, ScoreContribution, ScoredCandidate,
};

/// Fixed, published weights. Changing them requires a contract version bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoreWeights {
    pub fan_in: u32,
    pub fan_out: u32,
    pub runtime: u32,
    pub cross_file: u32,
    pub type_only: u32,
    pub confidence: u32,
    pub scc: u32,
}

impl ScoreWeights {
    pub const fn contribution_names(self) -> [&'static str; 7] {
        [
            "fanIn",
            "fanOut",
            "runtime",
            "crossFile",
            "typeOnly",
            "confidence",
            "scc",
        ]
    }
}

pub const SCORE_WEIGHTS: ScoreWeights = ScoreWeights {
    fan_in: 100,
    fan_out: 100,
    runtime: 120,
    cross_file: 80,
    type_only: 20,
    confidence: 10,
    scc: 60,
};

pub const SCORE_MILLIS_MAX: u32 = 1_000;

/// Canonical decimal text for a score in `[0, 1]`, JCS-stable across platforms.
pub fn format_score(score: f64) -> String {
    let clamped = if score.is_finite() {
        score.clamp(0.0, 1.0)
    } else {
        0.0
    };
    format_score_millis((clamped * 1_000.0).round() as u64)
}

/// Canonical decimal text for an integer count of thousandths.
pub fn format_score_millis(millis: u64) -> String {
    let whole = millis / 1_000;
    let fraction = millis % 1_000;
    if fraction == 0 {
        return whole.to_string();
    }
    let mut text = format!("{whole}.{fraction:03}");
    while text.ends_with('0') {
        text.pop();
    }
    text
}

/// Stable lowercase `stepId` derived only from a node ID.
pub fn step_id_for(node_id: &str) -> String {
    let mut result = String::from("extract-");
    let mut previous_dash = false;
    for character in node_id.chars() {
        let lowered = character.to_ascii_lowercase();
        if lowered.is_ascii_lowercase() || lowered.is_ascii_digit() {
            result.push(lowered);
            previous_dash = false;
        } else if !previous_dash {
            result.push('-');
            previous_dash = true;
        }
    }
    while result.ends_with('-') {
        result.pop();
    }
    if result == "extract-" {
        result.push_str("node");
    }
    result
}

fn edge_confidence(edge: &EdgeView) -> u32 {
    match edge.confidence {
        Confidence::High => 3,
        Confidence::Medium => 2,
        Confidence::Low => 1,
        Confidence::Unknown => 0,
    }
}

fn accumulate(edge: &EdgeView, node: &NodeView, peer_path: &str, counters: &mut Counters) {
    if edge.runtime {
        counters.runtime += 1;
    }
    if peer_path != node.path {
        counters.cross_file += 1;
    }
    if matches!(edge.kind, EdgeKind::TypeOnly) {
        counters.type_only += 1;
    }
    counters.confidence += edge_confidence(edge);
}

#[derive(Default)]
struct Counters {
    fan_in: BTreeSet<String>,
    fan_out: BTreeSet<String>,
    neighbors: BTreeSet<String>,
    runtime: u32,
    cross_file: u32,
    type_only: u32,
    confidence: u32,
}

fn contribution(name: &str, raw: u32, weight: u32) -> ScoreContribution {
    ScoreContribution {
        name: name.to_owned(),
        raw,
        weight,
        value: raw.saturating_mul(weight),
    }
}

/// Score every node and return candidates in deterministic order.
pub fn score_graph(graph: &GraphView) -> Vec<ScoredCandidate> {
    let nodes: BTreeMap<&str, &NodeView> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let scc_members: BTreeSet<&str> = graph
        .sccs
        .iter()
        .filter(|members| members.len() > 1)
        .flat_map(|members| members.iter().map(String::as_str))
        .collect();
    let weights = SCORE_WEIGHTS;

    let mut candidates: Vec<ScoredCandidate> = graph
        .nodes
        .iter()
        .map(|node| {
            let mut counters = Counters::default();
            for edge in &graph.edges {
                if edge.to == node.id {
                    counters.fan_in.insert(edge.from.clone());
                    counters.neighbors.insert(edge.from.clone());
                    if let Some(peer) = nodes.get(edge.from.as_str()) {
                        accumulate(edge, node, &peer.path, &mut counters);
                    }
                }
                if edge.from == node.id {
                    counters.fan_out.insert(edge.to.clone());
                    counters.neighbors.insert(edge.to.clone());
                    if let Some(peer) = nodes.get(edge.to.as_str()) {
                        accumulate(edge, node, &peer.path, &mut counters);
                    }
                }
            }
            let in_scc = u32::from(scc_members.contains(node.id.as_str()));
            let contributions = vec![
                contribution("fanIn", counters.fan_in.len() as u32, weights.fan_in),
                contribution("fanOut", counters.fan_out.len() as u32, weights.fan_out),
                contribution("runtime", counters.runtime, weights.runtime),
                contribution("crossFile", counters.cross_file, weights.cross_file),
                contribution("typeOnly", counters.type_only, weights.type_only),
                contribution("confidence", counters.confidence, weights.confidence),
                contribution("scc", in_scc, weights.scc),
            ];
            let total: u32 = contributions.iter().map(|item| item.value).sum();
            ScoredCandidate {
                node_id: node.id.clone(),
                step_id: step_id_for(&node.id),
                score_millis: total.min(SCORE_MILLIS_MAX),
                contributions,
            }
        })
        .collect();

    candidates.sort_by(|left, right| {
        right
            .score_millis
            .cmp(&left.score_millis)
            .then_with(|| left.step_id.cmp(&right.step_id))
            .then_with(|| left.node_id.cmp(&right.node_id))
    });
    candidates
}

/// Human-readable, deterministic contribution record used in `rationale`.
pub fn contributions_text(candidate: &ScoredCandidate) -> String {
    let items: Vec<String> = candidate
        .contributions
        .iter()
        .map(|item| format!("{}={}", item.name, item.value))
        .collect();
    format!(
        "Deterministic seam for {} with contributions: {}; scoreMillis={}.",
        candidate.node_id,
        items.join(";"),
        candidate.score_millis
    )
}
