#![forbid(unsafe_code)]

//! Canonical, staged `SeamPlan` generation from a coupling graph.

use std::collections::{BTreeMap, BTreeSet};

use super::canonical::{CValue, ToCValue, content_id};
use super::error::SeamError;
use super::model::{
    Bridge, ChangeSet, CommandSpec, FileWrite, GraphView, NodeView, Rollback, SeamPlan,
    StepContract, Verification,
};
use super::score::{SCORE_MILLIS_MAX, contributions_text, score_graph};

pub const CONTRACT_VERSION: &str = "v1.0.0";

/// Absolute, tool-owned program recorded in every verification command.
pub const VERIFICATION_PROGRAM: &str =
    "A:/ToolCache/target/decouple-anything/debug/decouple-anything.exe";

/// `sha256:` plus 64 lowercase hexadecimal characters, without a hash crate.
pub fn is_content_id(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .map(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .unwrap_or(false)
}

fn is_step_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn neighbors_of(graph: &GraphView, node_id: &str) -> Vec<String> {
    let mut ids = BTreeSet::new();
    for edge in &graph.edges {
        if edge.from == node_id {
            ids.insert(edge.to.clone());
        }
        if edge.to == node_id {
            ids.insert(edge.from.clone());
        }
    }
    ids.into_iter().collect()
}

fn verification() -> Verification {
    let mut commands: Vec<CommandSpec> = ["parity-postcheck", "parity-precheck", "perf-compare"]
        .iter()
        .map(|argument| CommandSpec {
            program: VERIFICATION_PROGRAM.to_owned(),
            args: vec![(*argument).to_owned()],
        })
        .collect();
    commands.sort_by(|left, right| {
        left.args
            .cmp(&right.args)
            .then(left.program.cmp(&right.program))
    });
    Verification {
        parity_precheck: true,
        parity_postcheck: true,
        perf_compare: true,
        commands,
    }
}

/// The hash view of a plan: all canonical fields except its own content ID.
pub fn plan_hash_view(plan: &SeamPlan) -> CValue {
    CValue::obj([
        ("kind", CValue::Str("SeamPlan".to_owned())),
        ("contractVersion", plan.contract_version.to_cvalue()),
        ("graphContentId", plan.graph_content_id.to_cvalue()),
        ("previousContentId", CValue::Null),
        ("steps", plan.steps.to_cvalue()),
    ])
}

/// Total, fail-closed validation of a generated plan.
pub fn validate_plan(plan: &SeamPlan) -> Result<(), SeamError> {
    if plan.contract_version != CONTRACT_VERSION {
        return Err(SeamError::ContractVersion(plan.contract_version.clone()));
    }
    if !is_content_id(&plan.content_id) {
        return Err(SeamError::InvalidContentId(plan.content_id.clone()));
    }
    if !is_content_id(&plan.graph_content_id) {
        return Err(SeamError::InvalidContentId(plan.graph_content_id.clone()));
    }
    if plan.steps.is_empty() {
        return Err(SeamError::InvalidPlan("steps must not be empty".to_owned()));
    }
    let mut step_ids = BTreeSet::new();
    for (position, step) in plan.steps.iter().enumerate() {
        if step.index as usize != position {
            return Err(SeamError::InvalidPlan(
                "step index is not contiguous".to_owned(),
            ));
        }
        if !is_step_id(&step.step_id) {
            return Err(SeamError::InvalidPlan(format!(
                "invalid stepId {}",
                step.step_id
            )));
        }
        if !step_ids.insert(step.step_id.clone()) {
            return Err(SeamError::DuplicateStepId(step.step_id.clone()));
        }
        if !step.seam_score.is_finite() || !(0.0..=1.0).contains(&step.seam_score) {
            return Err(SeamError::InvalidPlan("seamScore out of range".to_owned()));
        }
        if step.title.is_empty() || step.rationale.is_empty() {
            return Err(SeamError::InvalidPlan(
                "empty title or rationale".to_owned(),
            ));
        }
        if !step.frozen_api.windows(2).all(|pair| pair[0] <= pair[1]) {
            return Err(SeamError::InvalidPlan("frozenApi is not sorted".to_owned()));
        }
        if !step
            .input_node_ids
            .windows(2)
            .all(|pair| pair[0] <= pair[1])
        {
            return Err(SeamError::InvalidPlan(
                "inputNodeIds is not sorted".to_owned(),
            ));
        }
        if !is_content_id(&step.change_set.content_id) {
            return Err(SeamError::InvalidContentId(
                step.change_set.content_id.clone(),
            ));
        }
        for write in &step.change_set.writes {
            if !is_content_id(&write.content_id) {
                return Err(SeamError::InvalidContentId(write.content_id.clone()));
            }
        }
        for bridge in &step.change_set.bridges {
            if !is_content_id(&bridge.content_id) {
                return Err(SeamError::InvalidContentId(bridge.content_id.clone()));
            }
        }
        if !is_content_id(&step.rollback.pre_state_manifest_content_id) {
            return Err(SeamError::InvalidContentId(
                step.rollback.pre_state_manifest_content_id.clone(),
            ));
        }
        if !step.rollback.byte_exact || !step.rollback.global_promotion_lock {
            return Err(SeamError::InvalidPlan(
                "rollback flags must both be true".to_owned(),
            ));
        }
    }
    if content_id(&plan_hash_view(plan)) != plan.content_id {
        return Err(SeamError::InvalidPlan("plan contentId mismatch".to_owned()));
    }
    Ok(())
}

/// Generate the canonical staged plan from a coupling-graph view.
pub fn build_plan(graph: &GraphView) -> Result<SeamPlan, SeamError> {
    if graph.contract_version != CONTRACT_VERSION {
        return Err(SeamError::ContractVersion(graph.contract_version.clone()));
    }
    if !is_content_id(&graph.content_id) {
        return Err(SeamError::InvalidContentId(graph.content_id.clone()));
    }
    if graph.nodes.is_empty() {
        return Err(SeamError::EmptyGraph);
    }
    let node_ids: BTreeSet<&str> = graph.nodes.iter().map(|node| node.id.as_str()).collect();
    for edge in &graph.edges {
        if !node_ids.contains(edge.from.as_str()) {
            return Err(SeamError::MissingNode(edge.from.clone()));
        }
        if !node_ids.contains(edge.to.as_str()) {
            return Err(SeamError::MissingNode(edge.to.clone()));
        }
    }
    let nodes: BTreeMap<&str, &NodeView> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let files: BTreeMap<&str, &str> = graph
        .monolith
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.content_id.as_str()))
        .collect();
    let candidates = score_graph(graph);
    let checks = verification();
    let mut steps = Vec::with_capacity(candidates.len());

    for (index, candidate) in candidates.iter().enumerate() {
        let node = nodes
            .get(candidate.node_id.as_str())
            .ok_or_else(|| SeamError::MissingNode(candidate.node_id.clone()))?;
        let file_content_id = files
            .get(node.path.as_str())
            .ok_or_else(|| SeamError::MissingFile(node.path.clone()))?;
        if !is_content_id(file_content_id) {
            return Err(SeamError::InvalidContentId((*file_content_id).to_owned()));
        }

        let write = FileWrite {
            path: node.path.clone(),
            content_id: (*file_content_id).to_owned(),
            mode: "644".to_owned(),
        };
        let bridge_path = format!("bridges/{}.ts", candidate.step_id);
        let bridge_content_id = content_id(&CValue::obj([
            ("kind", CValue::Str("Bridge".to_owned())),
            ("path", CValue::Str(bridge_path.clone())),
            ("target", CValue::Str(node.path.clone())),
            ("expiresAtStep", CValue::Int((index + 1) as u64)),
        ]));
        let bridge = Bridge {
            path: bridge_path,
            target: node.path.clone(),
            content_id: bridge_content_id,
            expires_at_step: (index + 1) as u32,
        };
        let change_set_hash = CValue::obj([
            ("kind", CValue::Str("ChangeSet".to_owned())),
            ("writes", vec![write.clone()].to_cvalue()),
            ("deletes", Vec::<String>::new().to_cvalue()),
            (
                "symlinks",
                Vec::<super::model::SymlinkWrite>::new().to_cvalue(),
            ),
            ("bridges", vec![bridge.clone()].to_cvalue()),
        ]);
        let change_set = ChangeSet {
            content_id: content_id(&change_set_hash),
            writes: vec![write],
            deletes: Vec::new(),
            symlinks: Vec::new(),
            bridges: vec![bridge],
        };
        let pre_state_manifest_content_id = content_id(&CValue::obj([
            ("kind", CValue::Str("PreStateManifest".to_owned())),
            ("graph", CValue::Str(graph.content_id.clone())),
            ("stepId", CValue::Str(candidate.step_id.clone())),
        ]));
        let rollback = Rollback {
            pre_state_manifest_content_id,
            byte_exact: true,
            global_promotion_lock: true,
        };
        let frozen_api: Vec<String> = {
            let sorted: BTreeSet<String> = node.exports.iter().cloned().collect();
            sorted.into_iter().collect()
        };
        let title: String = format!("Extract {} seam", node.symbol)
            .chars()
            .take(256)
            .collect();
        let rationale: String = contributions_text(candidate).chars().take(4096).collect();
        steps.push(StepContract {
            step_id: candidate.step_id.clone(),
            index: index as u32,
            title,
            rationale,
            seam_score: f64::from(candidate.score_millis) / f64::from(SCORE_MILLIS_MAX),
            frozen_api,
            input_node_ids: neighbors_of(graph, &candidate.node_id),
            change_set,
            verification: checks.clone(),
            rollback,
        });
    }

    let plan = SeamPlan {
        contract_version: CONTRACT_VERSION.to_owned(),
        content_id: String::new(),
        graph_content_id: graph.content_id.clone(),
        previous_content_id: (),
        steps,
    };
    let content_id_value = content_id(&plan_hash_view(&plan));
    let mut plan = plan;
    plan.content_id = content_id_value;
    validate_plan(&plan)?;
    Ok(plan)
}

/// Convenience entry point accepting a serialized `CouplingGraph` JSON value.
pub fn plan_from_json(value: serde_json::Value) -> Result<SeamPlan, SeamError> {
    let graph: GraphView = serde_json::from_value(value)?;
    build_plan(&graph)
}

/// Serialize a plan as a JSON value using the frozen camelCase field names.
pub fn plan_to_json(plan: &SeamPlan) -> Result<serde_json::Value, SeamError> {
    Ok(serde_json::to_value(plan)?)
}

/// Deterministic content ID for the canonical graph used to seed `seams.json`.
///
/// The graph's own `contentId` is excluded from its hash, as required by the
/// predecessor-hash chain. This reproduces the value recorded in the seed
/// graph report and in `seams.json`.
pub fn graph_content_id(graph: &GraphView) -> String {
    content_id(&CValue::obj([
        ("contractVersion", graph.contract_version.to_cvalue()),
        ("inputContentId", graph.input_content_id.to_cvalue()),
        ("previousContentId", CValue::Null),
        ("monolith", graph.monolith.to_cvalue()),
        ("nodes", graph.nodes.to_cvalue()),
        ("edges", graph.edges.to_cvalue()),
        ("sccs", graph.sccs.to_cvalue()),
        ("metrics", graph.metrics.to_cvalue()),
    ]))
}
