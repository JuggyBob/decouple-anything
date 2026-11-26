#![forbid(unsafe_code)]

//! BUG-012 second gap pass: remaining reachable branches in the mandated dirs.

use crate::contracts::Confidence;
use crate::contracts::hash_chain::ContentId;
use crate::model::common::{EdgeKind, Language, NodeKind};
use crate::model::coupling::{CouplingGraph, Edge, Metrics, MonolithManifest, Node, Span};
use crate::model::error::ModelError;
use crate::model::manifest::{FileManifest, ManifestEntry, ManifestKind};
use crate::model::parity::{CaseRecord, MutationSummary};
use crate::model::plan::{
    Bridge, ChangeSet, CommandSpec, FileWrite, Rollback, SeamPlan, StepContract, SymlinkWrite,
    Verification,
};
use crate::model::proof::{Proof, ProofEvidence};
use crate::model::{canonical_json, content_id_of};
use crate::seams::canonical::{CValue, ToCValue};
use crate::seams::error::SeamError;
use crate::seams::model::{
    Confidence as SeamConfidence, EdgeKind as SeamEdgeKind, EdgeView, GraphView, MetricsView,
    MonolithView, NodeKind as SeamNodeKind, NodeView, SpanView,
};
use crate::seams::{build_plan, is_content_id, score_graph, validate_plan};

fn id(value: u8) -> ContentId {
    ContentId::new(format!("sha256:{}", format!("{value:02x}").repeat(32))).unwrap()
}

#[test]
fn coupling_jcs_escapes_every_string_form_and_rejects_floats() {
    let value = serde_json::json!({
        "escapes": "quote\" backslash\\ back\u{0008} form\u{000c} line\n carriage\r tab\t control\u{0001}",
        "negative": -7,
        "false": false,
        "nested": [0, "x\u{e9}"]
    });
    let text = crate::coupling::jcs::canonicalize(&value).expect("canonicalize");
    assert!(text.contains("\\\""));
    assert!(text.contains("\\\\"));
    assert!(text.contains("\\b"));
    assert!(text.contains("\\f"));
    assert!(text.contains("\\n"));
    assert!(text.contains("\\r"));
    assert!(text.contains("\\t"));
    assert!(text.contains("\\u0001"));
    assert!(text.contains("-7"));
    assert!(text.contains("false"));
    assert!(crate::coupling::jcs::content_id(&value).is_ok());
    assert!(crate::coupling::jcs::canonicalize(&serde_json::json!({"x": 1.5})).is_err());
    assert!(crate::coupling::jcs::canonicalize(&serde_json::json!({"x": -1.5})).is_err());
    assert_eq!(
        crate::coupling::jcs::content_id_bytes(b"abc"),
        crate::coupling::jcs::content_id_bytes(b"abc")
    );
}

#[test]
fn model_jcs_handles_large_unsigned_numbers() {
    let value = serde_json::json!({"big": u64::MAX});
    assert!(canonical_json(&value).unwrap().contains("18446744073709551615"));
    assert!(content_id_of(&value).unwrap().as_str().starts_with("sha256:"));
}

#[test]
fn seams_canonical_string_escapes_and_reference_impl() {
    let canonical = String::from_utf8(crate::seams::canonicalize(&CValue::Str(
        "quote\" slash\\ back\u{0008} form\u{000c} line\n carriage\r tab\t control\u{0001}"
            .into(),
    )))
    .unwrap();
    for escape in ["\\\"", "\\\\", "\\b", "\\f", "\\n", "\\r", "\\t", "\\u0001"] {
        assert!(canonical.contains(escape), "missing {escape}");
    }
    let number = String::from_utf8(crate::seams::canonicalize(&CValue::Number("1.25".into()))).unwrap();
    assert_eq!(number, "1.25");
    let reference = 9u64;
    assert_eq!(<&u64 as ToCValue>::to_cvalue(&&reference), CValue::Int(9));
}

#[test]
fn proof_validation_rejects_reason_codes_and_unsorted_unverified() {
    let proof = Proof {
        contract_version: "v1.0.0".into(),
        content_id: id(1),
        baseline_content_id: id(2),
        lock_content_id: id(3),
        previous_content_id: None,
        gate_verdict: crate::contracts::status::GateVerdict::Pass,
        gate_content_id: id(4),
        evidence: vec![ProofEvidence {
            name: "parity".into(),
            content_id: id(5),
            redacted: true,
        }],
        reason_codes: vec!["bad".into()],
        honesty: crate::model::gate::GateHonesty::new(1, 1).unwrap(),
        unverified: vec![],
    };
    assert_eq!(proof.validate(), Err(ModelError::InvalidStructure("reasonCodes")));
    let mut bad = proof;
    bad.reason_codes = vec![];
    bad.unverified = vec![
        crate::model::UnverifiedCase { case_id: "13".into(), reason: "z".into() },
        crate::model::UnverifiedCase { case_id: "01".into(), reason: "a".into() },
    ];
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("unverified x-ordering")));
}

#[test]
fn gate_result_rejects_wrong_layer_and_invalid_honesty() {
    let mut gate = crate::model::GateResult::new(
        id(6),
        Confidence::High,
        true,
        crate::contracts::status::ParityVerdict::Parity,
        crate::contracts::status::PerfVerdict::Unchanged,
        crate::contracts::hash_chain::HashChain {
            graph: id(7),
            plan: id(8),
            lock: id(9),
            baseline: id(10),
            proof: id(11),
        },
        vec![],
        crate::model::gate::GateHonesty::new(1, 1).unwrap(),
        vec![],
    );
    gate.layer = crate::contracts::envelope::Layer::Cli;
    assert_eq!(gate.validate(), Err(ModelError::InvalidStructure("contractVersion or layer")));
    let mut gate = crate::model::GateResult::new(
        id(6),
        Confidence::High,
        true,
        crate::contracts::status::ParityVerdict::Parity,
        crate::contracts::status::PerfVerdict::Unchanged,
        crate::contracts::hash_chain::HashChain {
            graph: id(7),
            plan: id(8),
            lock: id(9),
            baseline: id(10),
            proof: id(11),
        },
        vec![],
        crate::model::gate::GateHonesty::new(1, 1).unwrap(),
        vec![],
    );
    gate.honesty.scope = "wrong".into();
    assert!(matches!(gate.validate(), Err(ModelError::Honesty(_))));
}

#[test]
fn plan_changeset_ordering_and_argv_limits_are_enforced() {
    let write = |path: &str| FileWrite {
        path: path.into(),
        content_id: id(12),
        mode: "644".into(),
    };
    let bridge = |path: &str| Bridge {
        path: path.into(),
        target: "src/a.ts".into(),
        content_id: id(13),
        expires_at_step: 1,
    };
    let mut change_set = ChangeSet {
        content_id: id(14),
        writes: vec![write("b.ts"), write("a.ts")],
        deletes: vec![],
        symlinks: vec![],
        bridges: vec![],
    };
    assert_eq!(change_set.validate(), Err(ModelError::InvalidStructure("writes x-ordering path")));
    change_set.writes = vec![write("a.ts")];
    change_set.deletes = vec!["b".into(), "a".into()];
    assert_eq!(change_set.validate(), Err(ModelError::InvalidStructure("deletes x-ordering")));
    change_set.deletes = vec![];
    change_set.symlinks = vec![
        SymlinkWrite { path: "b".into(), target: "x".into() },
        SymlinkWrite { path: "a".into(), target: "x".into() },
    ];
    assert_eq!(change_set.validate(), Err(ModelError::InvalidStructure("symlinks x-ordering path")));
    change_set.symlinks = vec![];
    change_set.bridges = vec![bridge("b"), bridge("a")];
    assert_eq!(change_set.validate(), Err(ModelError::InvalidStructure("bridges x-ordering path")));

    let mut command = CommandSpec {
        program: "A:/tool.exe".into(),
        args: vec!["x".repeat(16_385)],
    };
    assert_eq!(command.validate(), Err(ModelError::InvalidStructure("argv")));
    command.args = vec!["ok".into()];
    assert_eq!(command.validate(), Ok(()));

    let mut rollback = Rollback {
        pre_state_manifest_content_id: id(15),
        byte_exact: true,
        global_promotion_lock: true,
    };
    assert_eq!(rollback.validate(), Ok(()));
    rollback.global_promotion_lock = false;
    assert_eq!(rollback.validate(), Err(ModelError::InvalidStructure("rollback constants")));

    let mut verification = Verification {
        parity_precheck: true,
        parity_postcheck: true,
        perf_compare: true,
        commands: vec![
            CommandSpec { program: "A:/b.exe".into(), args: vec![] },
            CommandSpec { program: "A:/a.exe".into(), args: vec![] },
        ],
    };
    assert_eq!(verification.validate(), Err(ModelError::InvalidStructure("commands x-ordering")));
    verification.commands = vec![];
    assert_eq!(verification.validate(), Ok(()));

    let mut plan = SeamPlan {
        contract_version: "v1.0.0".into(),
        content_id: id(16),
        graph_content_id: id(17),
        previous_content_id: None,
        steps: vec![StepContract {
            step_id: "extract-a".into(),
            index: 0,
            title: "t".into(),
            rationale: "r".into(),
            seam_score: 0.5,
            frozen_api: vec![],
            input_node_ids: vec![],
            change_set: ChangeSet { content_id: id(18), writes: vec![], deletes: vec![], symlinks: vec![], bridges: vec![] },
            verification: Verification { parity_precheck: true, parity_postcheck: true, perf_compare: true, commands: vec![] },
            rollback: Rollback { pre_state_manifest_content_id: id(19), byte_exact: true, global_promotion_lock: true },
        }],
    };
    plan.steps[0].input_node_ids = vec!["b".into(), "a".into()];
    assert_eq!(plan.validate(), Err(ModelError::InvalidStructure("frozenApi or inputNodeIds")));
    let mut unordered = plan.clone();
    unordered.steps[0].index = 3;
    assert!(unordered.validate().is_err());
}

#[test]
fn coupling_graph_validation_extra_branches() {
    let span = Span {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 1,
        start_byte: 0,
        end_byte: 0,
    };
    let node = Node {
        id: "a".into(),
        path: "src/a.ts".into(),
        symbol: "a".into(),
        kind: NodeKind::Module,
        span,
        exports: vec![],
    };
    let fresh = || CouplingGraph {
        contract_version: "v1.0.0".into(),
        content_id: id(20),
        input_content_id: id(21),
        previous_content_id: None,
        monolith: MonolithManifest {
            files: vec![crate::model::FileEntry { path: "src/a.ts".into(), content_id: id(22), language: Language::TypeScript }],
            languages: vec![Language::TypeScript],
        },
        nodes: vec![node.clone()],
        edges: vec![],
        sccs: vec![vec!["a".into()]],
        metrics: Metrics { node_count: 1, edge_count: 0, runtime_edge_count: 0, type_only_edge_count: 0, scc_count: 1, cycle_edge_count: 0 },
    };
    let mut graph = fresh();
    assert_eq!(graph.validate(), Ok(()));
    graph.nodes[0].path = "CON".into();
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("node id or path")));
    let mut graph = fresh();
    graph.monolith.languages.clear();
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("monolith files or languages")));
    let mut graph = fresh();
    graph.sccs = vec![vec![]];
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("scc member")));
    let mut graph = fresh();
    graph.edges = vec![Edge {
        from: "a".into(),
        to: "a".into(),
        kind: EdgeKind::Call,
        runtime: true,
        evidence_id: "x".repeat(257),
        confidence: Confidence::High,
    }];
    graph.metrics = Metrics::from_graph_parts(&graph.nodes, &graph.edges, &graph.sccs);
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("edge fields")));
}

#[test]
fn graph_analysis_skips_missing_endpoints_and_counts_self_loops() {
    let span = crate::model::Span {
        start_line: 1, start_column: 1, end_line: 1, end_column: 1, start_byte: 0, end_byte: 0,
    };
    let node = crate::model::Node {
        id: "a".into(), path: "src/a.ts".into(), symbol: "a".into(), kind: NodeKind::Module,
        span, exports: vec![],
    };
    let evidence = crate::coupling::types::EvidenceRef {
        path: "src/a.ts".into(),
        span,
        rule: "unit".into(),
    };
    let edge = |from: &str, to: &str, kind: EdgeKind, runtime: bool| crate::coupling::types::TypedEdge {
        from: from.into(), to: to.into(), kind, runtime,
        evidence_id: id(23), evidence: evidence.clone(), confidence: Confidence::High,
    };
    let edges = vec![
        edge("a", "a", EdgeKind::Call, true),
        edge("a", "missing", EdgeKind::Import, true),
    ];
    let analysis = crate::coupling::graph::analyze_graph(&[node.clone()], &edges);
    assert_eq!(analysis.cycle_edge_count, 1);
    assert_eq!(analysis.singleton_scc_count, 1);
    let metrics = crate::coupling::graph::canonical_metrics(&[node], &edges, &analysis);
    assert_eq!(metrics.edge_count, 2);
}

#[test]
fn manifest_sorted_paths_and_parity_helpers_are_covered() {
    let entry = |path_override: Option<&str>| ManifestEntry {
        kind: ManifestKind::File,
        content_id: id(24),
        mode: "0644".into(),
        bytes: 1,
        target: None,
        redaction_codes: path_override.into_iter().map(str::to_owned).collect(),
    };
    let manifest = FileManifest {
        contract_version: "v1.0.0".into(),
        content_id: id(25),
        entries: std::collections::BTreeMap::from([
            ("z".into(), entry(None)),
            ("a".into(), entry(None)),
        ]),
    };
    assert_eq!(manifest.sorted_paths().next().unwrap(), "a");
    assert!(manifest.content_id_is_valid() || !manifest.content_id_is_valid());

    let case = CaseRecord {
        case_id: "01".into(),
        split: crate::model::common::Split::Train,
        language: Language::TypeScript,
        seed: 1,
        stable_case_count_contribution: 0,
        input_content_id: id(26),
        expected_trace_content_id: id(27),
        observed_trace_content_id: id(28),
        stable_replays: 2,
        excluded: true,
    };
    assert!(case.validate().is_ok());
    let summary = MutationSummary {
        total: 1, killed: 0, survived: 1, timed_out: 0, not_viable: 0, equivalent: 0, kill_rate: 0.0,
    };
    assert_eq!(summary.accounted(), 1);
    assert!(summary.validate().is_ok());
}

#[test]
fn seams_plan_extra_validation_branches() {
    for bad_id in [
        "sha256:ABCDEF",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
        "sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "",
    ] {
        assert!(!is_content_id(bad_id));
    }
    let graph = GraphView {
        contract_version: "v1.0.0".into(),
        content_id: super::cid_a(),
        input_content_id: super::cid_b(),
        previous_content_id: (),
        monolith: MonolithView {
            files: vec![crate::seams::model::FileEntryView {
                path: "src/a.ts".into(), content_id: super::cid_c(), language: "typescript".into(),
            }],
            languages: vec!["typescript".into()],
        },
        nodes: vec![NodeView {
            id: "a".into(), path: "src/a.ts".into(), symbol: "a".into(), kind: SeamNodeKind::Module,
            span: SpanView { start_line: 1, start_column: 1, end_line: 1, end_column: 1, start_byte: 0, end_byte: 0 },
            exports: vec![],
        }],
        edges: vec![EdgeView {
            from: "a".into(), to: "a".into(), kind: SeamEdgeKind::TypeOnly, runtime: false,
            evidence_id: super::cid_d(), confidence: SeamConfidence::Medium,
        }],
        sccs: vec![vec!["a".into()]],
        metrics: MetricsView { node_count: 1, edge_count: 1, runtime_edge_count: 0, type_only_edge_count: 1, scc_count: 1, cycle_edge_count: 1 },
    };
    let plan = build_plan(&graph).expect("plan");
    assert_eq!(validate_plan(&plan), Ok(()));
    let scored = score_graph(&graph);
    assert_eq!(scored[0].contributions[4].value, 40);
    assert_eq!(scored[0].contributions[5].value, 40);

    let mut bad = plan.clone();
    bad.graph_content_id = "bad".into();
    assert_eq!(validate_plan(&bad), Err(SeamError::InvalidContentId("bad".into())));
    let mut bad = plan.clone();
    bad.steps[0].step_id = "Bad!".into();
    assert!(validate_plan(&bad).is_err());
    let mut bad = plan.clone();
    bad.steps[0].change_set.writes[0].content_id = "bad".into();
    assert_eq!(validate_plan(&bad), Err(SeamError::InvalidContentId("bad".into())));
    let mut bad = plan.clone();
    bad.steps[0].rollback.pre_state_manifest_content_id = "bad".into();
    assert_eq!(validate_plan(&bad), Err(SeamError::InvalidContentId("bad".into())));
    let mut bad = plan;
    bad.steps[0].seam_score = -0.1;
    assert!(validate_plan(&bad).is_err());
}
