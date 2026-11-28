#![forbid(unsafe_code)]

//! BUG-012 fix round 2: cover remaining reachable branches from the recorded
//! uncovered-lines.json. Structurally unreachable lines are not fabricated.

use crate::contracts::Confidence;
use crate::contracts::hash_chain::ContentId;
use crate::model::common::{EdgeKind, Language, NodeKind, Split, SurvivorClass, PerfMethod};
use crate::model::coupling::{CouplingGraph, Metrics, MonolithManifest, Node, Span};
use crate::model::error::ModelError;
use crate::model::manifest::{FileManifest, ManifestEntry, ManifestKind};
use crate::model::parity::{CaseRecord, ParityLock, ValueRecord};
use crate::model::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, PerfBaseline, PerfReport,
    PerfUnverified, Sample, UPPER_EQUIVALENCE_BOUND, WorkloadBaseline, WorkloadReport,
    expected_stats, required_fields_present,
};
use crate::model::plan::{ChangeSet, FileWrite, Rollback, SeamPlan, StepContract, Verification};
use crate::model::proof::{Proof, ProofEvidence};
use crate::seams::canonical::{CValue, ToCValue};
use crate::seams::error::SeamError;
use crate::seams::model::{
    Bridge as SeamBridge, Confidence as SeamConfidence, EdgeKind as SeamEdgeKind, EdgeView,
    FileEntryView, GraphView, MetricsView, MonolithView, NodeKind as SeamNodeKind, NodeView,
    SeamPlan as SeamPlanView, SpanView, StepContract as SeamStep,
};
use crate::seams::{build_plan, validate_plan};

fn id(value: u8) -> ContentId {
    ContentId::new(format!("sha256:{}", format!("{value:02x}").repeat(32))).unwrap()
}

fn span() -> Span {
    Span { start_line: 1, start_column: 1, end_line: 1, end_column: 1, start_byte: 0, end_byte: 0 }
}

#[test]
fn feedback_arc_sort_comparator_runs_with_two_cycles() {
    let nodes: Vec<crate::model::Node> = ["a", "b", "c", "d"]
        .iter()
        .map(|name| Node {
            id: (*name).into(), path: format!("src/{name}.ts"), symbol: (*name).into(),
            kind: NodeKind::Module, span: span(), exports: vec![],
        })
        .collect();
    let evidence = crate::coupling::types::EvidenceRef {
        path: "src/a.ts".into(), span: span(), rule: "unit".into(),
    };
    let edge = |from: &str, to: &str| crate::coupling::types::TypedEdge {
        from: from.into(), to: to.into(), kind: EdgeKind::Call, runtime: true,
        evidence_id: id(1), evidence: evidence.clone(), confidence: Confidence::High,
    };
    let edges = vec![
        edge("a", "b"), edge("b", "a"), edge("c", "d"), edge("d", "c"),
    ];
    let analysis = crate::coupling::graph::analyze_graph(&nodes, &edges);
    assert_eq!(analysis.feedback_arcs.len(), 2);
    assert!(analysis.feedback_arcs.windows(2).all(|pair| pair[0].label <= pair[1].label));
}

#[test]
fn static_analysis_covers_unknown_external_edges_duplicates_types_and_diagnostics() {
    let input = |path: &str, source: &str| crate::coupling::types::SourceInput {
        path: path.into(), language: Language::TypeScript, source: source.into(),
    };
    let unknown = crate::coupling::analyze(&[input(
        "src/unknown.ts",
        "import candidate from '.';\n",
    )])
    .expect("analyze unknown module");
    assert!(unknown.graph.nodes.iter().any(|node| node.path == "external/unknown"));

    let duplicates = crate::coupling::analyze(&[input(
        "src/dup.ts",
        "import a from './b';\nimport c from './b';\n",
    )])
    .expect("analyze duplicate imports");
    assert!(duplicates.graph.edges.len() >= 2);

    let types = crate::coupling::analyze(&[input(
        "src/types.ts",
        "type Alias = string;\ninterface Shape { x: number }\n",
    )])
    .expect("analyze type symbols");
    assert!(types.graph.nodes.iter().any(|node| node.kind == NodeKind::Type));

    let broken = crate::coupling::analyze(&[
        input("src/broken-a.ts", "export function {\n"),
        input("src/broken-b.ts", "export function {\n"),
    ])
    .expect("analyze malformed sources");
    assert!(broken.diagnostics.len() >= 2);
    assert!(broken.diagnostics.windows(2).all(|pair| pair[0].path <= pair[1].path));
}

#[test]
fn seams_canonical_public_constructors_and_false_are_covered() {
    assert_eq!(CValue::string("x"), CValue::Str("x".into()));
    assert_eq!(
        String::from_utf8(crate::seams::canonicalize(&CValue::Bool(false))).unwrap(),
        "false"
    );
}

#[test]
fn seams_validation_remaining_reachable_branches() {
    let graph_view = || GraphView {
        contract_version: "v1.0.0".into(),
        content_id: super::cid_a(),
        input_content_id: super::cid_b(),
        previous_content_id: (),
        monolith: MonolithView {
            files: vec![FileEntryView {
                path: "src/a.ts".into(), content_id: super::cid_c(), language: "typescript".into(),
            }],
            languages: vec!["typescript".into()],
        },
        nodes: vec![NodeView {
            id: "a".into(), path: "src/a.ts".into(), symbol: "a".into(), kind: SeamNodeKind::Module,
            span: SpanView { start_line: 1, start_column: 1, end_line: 1, end_column: 1, start_byte: 0, end_byte: 0 },
            exports: vec![],
        }],
        edges: vec![],
        sccs: vec![vec!["a".into()]],
        metrics: MetricsView { node_count: 1, edge_count: 0, runtime_edge_count: 0, type_only_edge_count: 0, scc_count: 1, cycle_edge_count: 0 },
    };
    let plan = build_plan(&graph_view()).expect("plan");

    let mut bad = plan.clone();
    bad.content_id = "bad".into();
    assert_eq!(validate_plan(&bad), Err(SeamError::InvalidContentId("bad".into())));

    let mut bad = plan.clone();
    bad.steps[0].input_node_ids = vec!["z".into(), "a".into()];
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps[0].change_set.content_id = "bad".into();
    assert_eq!(validate_plan(&bad), Err(SeamError::InvalidContentId("bad".into())));

    let mut bad = plan.clone();
    bad.steps[0].change_set.bridges[0].content_id = "bad".into();
    assert_eq!(validate_plan(&bad), Err(SeamError::InvalidContentId("bad".into())));

    let mut bad = graph_view();
    bad.edges.push(EdgeView {
        from: "a".into(), to: "missing".into(), kind: SeamEdgeKind::Call, runtime: true,
        evidence_id: super::cid_d(), confidence: SeamConfidence::Low,
    });
    assert_eq!(build_plan(&bad), Err(SeamError::MissingNode("missing".into())));
}

#[test]
fn model_graph_validation_remaining_ordering_branches() {
    let node = |id: &str| Node {
        id: id.into(), path: format!("src/{id}.ts"), symbol: id.into(),
        kind: NodeKind::Module, span: span(), exports: vec![],
    };
    let fresh = || CouplingGraph {
        contract_version: "v1.0.0".into(), content_id: id(2), input_content_id: id(3),
        previous_content_id: None,
        monolith: MonolithManifest {
            files: vec![crate::model::FileEntry {
                path: "src/a.ts".into(), content_id: id(4), language: Language::TypeScript,
            }],
            languages: vec![Language::TypeScript],
        },
        nodes: vec![node("a")], edges: vec![], sccs: vec![vec!["a".into()]],
        metrics: Metrics { node_count: 1, edge_count: 0, runtime_edge_count: 0, type_only_edge_count: 0, scc_count: 1, cycle_edge_count: 0 },
    };
    let mut graph = fresh();
    graph.nodes = vec![node("z"), node("a")];
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("nodes x-ordering id")));
    let mut graph = fresh();
    graph.sccs = vec![vec!["z".into()], vec!["a".into()]];
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("sccs x-ordering")));
    let mut graph = fresh();
    graph.monolith.files.push(crate::model::FileEntry {
        path: "src/z.ts".into(), content_id: id(5), language: Language::TypeScript,
    });
    graph.monolith.files.reverse();
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("files x-ordering path")));
    let mut graph = fresh();
    graph.monolith.languages = vec![Language::TypeScript, Language::JavaScript, Language::Python];
    graph.monolith.languages.reverse();
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("languages x-ordering")));
    let mut graph = fresh();
    graph.monolith.files[0].path = "CON".into();
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("file path")));
}

#[test]
fn parity_remaining_branches_and_public_helper() {
    let mut lock = ParityLock {
        contract_version: "v1.0.0".into(), content_id: id(6), graph_content_id: id(7),
        plan_content_id: id(8), previous_content_id: id(9),
        pre_call_inputs: vec![ValueRecord { name: "a".into(), content_id: id(10), redacted: true }],
        post_call_arg_state: vec![],
        effects: vec![],
        cases: vec![CaseRecord {
            case_id: "01".into(), split: Split::Train, language: Language::TypeScript, seed: 1,
            stable_case_count_contribution: 1, input_content_id: id(11),
            expected_trace_content_id: id(12), observed_trace_content_id: id(12),
            stable_replays: 2, excluded: false,
        }],
        mutation: crate::model::parity::MutationSummary {
            total: 10, killed: 9, survived: 1, timed_out: 0, not_viable: 0, equivalent: 0, kill_rate: 0.9,
        },
        survivors: vec![],
        integrity_checksum: String::new(),
        honesty: crate::model::HonestyScope::parity(1, vec![]).unwrap(),
        unverified: vec![],
    };
    let recheck = |mut value: ParityLock| {
        value.integrity_checksum = value.compute_integrity_checksum().unwrap();
        value
    };
    lock.integrity_checksum = lock.compute_integrity_checksum().unwrap();
    assert_eq!(lock.validate(), Ok(()));

    let mut bad = lock.clone();
    bad.post_call_arg_state.push(ValueRecord { name: "z".into(), content_id: id(13), redacted: true });
    bad.post_call_arg_state.push(ValueRecord { name: "a".into(), content_id: id(14), redacted: true });
    assert_eq!(
        recheck(bad).validate(),
        Err(ModelError::InvalidStructure("value records x-ordering name"))
    );
    let mut bad = lock.clone();
    bad.cases.clear();
    assert_eq!(recheck(bad).validate(), Err(ModelError::InvalidStructure("cases x-ordering caseId")));
    let mut bad = lock.clone();
    bad.honesty.scope = "wrong".into();
    assert!(matches!(recheck(bad).validate(), Err(ModelError::Honesty(_))));
    let mut bad = lock.clone();
    bad.unverified.push(crate::model::UnverifiedCase { case_id: "13".into(), reason: "z".into() });
    bad.unverified.push(crate::model::UnverifiedCase { case_id: "01".into(), reason: "a".into() });
    assert_eq!(recheck(bad).validate(), Err(ModelError::InvalidStructure("unverified x-ordering")));

    assert!(crate::model::parity::parity_honesty_is_canonical(
        "same on 1 recorded cases, not globally", 1
    ));
    assert!(!crate::model::parity::parity_honesty_is_canonical(
        "same on 1 recorded cases, globally", 1
    ));
    let survivor = crate::model::parity::Survivor {
        mutation_id: "m".into(), function_id: "f".into(), touched_function: true,
        reviewed: false, classification: SurvivorClass::Equivalent,
    };
    assert_eq!(survivor.validate(), Ok(()));
}

#[test]
fn perf_remaining_branches_and_required_field_probes() {
    let samples: Vec<Sample> = (0..10u64).map(|index| Sample {
        sample_id: format!("s{index}"), block_index: index / 4, position: (index % 4) as u8,
        nanoseconds: 100 + index,
    }).collect();
    let fingerprint = crate::model::perf::Fingerprint {
        workload: id(15), binary: id(16), environment: id(17), toolchain: id(18), os: id(19), cpu: id(20),
    };
    assert_eq!(fingerprint.as_array().len(), 6);
    assert!(fingerprint.equals(&fingerprint));
    let baseline = PerfBaseline {
        contract_version: "v1.0.0".into(), content_id: id(21), previous_content_id: None,
        workloads: vec![WorkloadBaseline {
            workload_id: "bench-a".into(), fingerprint, seed: 1, bootstrap_seed: 2,
            run_count: 10, warmup_count: 3, abba_blocks: 3, delay_milliseconds: 0,
            stats: expected_stats(&samples, 3), samples,
        }],
        default_warmup_count: 3, percentile_estimator: "nearest-rank".into(),
    };
    assert_eq!(baseline.validate(), Ok(()));
    let mut bad = baseline.clone();
    bad.workloads.push(bad.workloads[0].clone());
    bad.workloads[1].workload_id = "aaa".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("workloads x-ordering workloadId")));

    let workload = WorkloadReport {
        workload_id: "bench-a".into(), paired_log_ratios: vec![0.0; 10], mean_log_ratio: 0.0,
        difference_p_value: 0.5, tost_lower_p_value: 0.01, tost_upper_p_value: 0.01,
        ci95_lower: -0.01, ci95_upper: 0.01, cv: 0.01, holm_adjusted_alpha: 0.05,
        bootstrap_seed: 3, method: PerfMethod::PairedTostBlockBootstrap,
        fingerprint_drift: false, reason_codes: vec![],
    };
    let report = PerfReport {
        contract_version: "v1.0.0".into(), content_id: id(22), baseline_content_id: id(23),
        previous_content_id: id(24), layer: crate::contracts::envelope::Layer::Perf,
        verdict: crate::contracts::status::PerfVerdict::Unchanged, exit_code: 0,
        candidate_fingerprint: crate::model::perf::Fingerprint {
            workload: id(25), binary: id(26), environment: id(27), toolchain: id(28), os: id(29), cpu: id(30),
        },
        alpha: ALPHA, holm_across_workloads: true,
        lower_equivalence_bound: LOWER_EQUIVALENCE_BOUND,
        upper_equivalence_bound: UPPER_EQUIVALENCE_BOUND, hard_upper_ci_cap: HARD_UPPER_CI_CAP,
        workloads: vec![workload], reason_codes: vec![],
        honesty: crate::model::PerfHonestyScope::new(1).unwrap(), unverified: vec![],
    };
    assert_eq!(report.validate(), Ok(()));
    let mut bad = report.clone();
    bad.contract_version = "bad".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("contractVersion")));
    let mut bad = report.clone();
    bad.workloads.push(bad.workloads[0].clone());
    bad.workloads[1].workload_id = "aaa".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("workloads x-ordering workloadId")));
    let mut bad = report.clone();
    bad.reason_codes = vec!["bad".into()];
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("reasonCodes")));
    let mut bad = report.clone();
    bad.unverified = vec![
        PerfUnverified { workload_id: "z".into(), reason: "z".into() },
        PerfUnverified { workload_id: "a".into(), reason: "a".into() },
    ];
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("unverified x-ordering")));

    let value = serde_json::to_value(&report).unwrap();
    assert!(required_fields_present(&value));
    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("honesty");
    assert!(!required_fields_present(&missing));
    let mut missing = value.clone();
    missing["honesty"] = serde_json::json!([]);
    assert!(!required_fields_present(&missing));
    let mut missing = value;
    missing["honesty"] = serde_json::json!({"scope": "x"});
    assert!(!required_fields_present(&missing));
}

#[test]
fn model_delete_path_proof_honesty_manifest_version_and_chain_stage_id() {
    let write = FileWrite { path: "src/a.ts".into(), content_id: id(31), mode: "644".into() };
    let change_set = ChangeSet {
        content_id: id(32), writes: vec![write], deletes: vec!["../bad".into()],
        symlinks: vec![], bridges: vec![],
    };
    assert_eq!(change_set.validate(), Err(ModelError::InvalidStructure("delete path")));

    let mut proof = Proof {
        contract_version: "v1.0.0".into(), content_id: id(33), baseline_content_id: id(34),
        lock_content_id: id(35), previous_content_id: None,
        gate_verdict: crate::contracts::status::GateVerdict::Pass, gate_content_id: id(36),
        evidence: vec![ProofEvidence { name: "parity".into(), content_id: id(37), redacted: true }],
        reason_codes: vec![], honesty: crate::model::gate::GateHonesty::new(1, 1).unwrap(),
        unverified: vec![],
    };
    assert_eq!(proof.validate(), Ok(()));
    proof.honesty.scope = "wrong".into();
    assert!(matches!(proof.validate(), Err(ModelError::Honesty(_))));

    let mut manifest = FileManifest {
        contract_version: "bad".into(), content_id: id(38),
        entries: std::collections::BTreeMap::from([("a".into(), ManifestEntry {
            kind: ManifestKind::File, content_id: id(39), mode: "0644".into(), bytes: 1,
            target: None, redaction_codes: vec![],
        })]),
    };
    assert_eq!(manifest.validate(), Err(ModelError::InvalidStructure("contractVersion")));

    let node = Node { id: "a".into(), path: "src/a.ts".into(), symbol: "a".into(), kind: NodeKind::Module, span: span(), exports: vec![] };
    let mut graph = CouplingGraph {
        contract_version: "v1.0.0".into(), content_id: id(40), input_content_id: id(41),
        previous_content_id: None,
        monolith: MonolithManifest {
            files: vec![crate::model::FileEntry { path: "src/a.ts".into(), content_id: id(42), language: Language::TypeScript }],
            languages: vec![Language::TypeScript],
        },
        nodes: vec![node], edges: vec![], sccs: vec![vec!["a".into()]],
        metrics: Metrics { node_count: 1, edge_count: 0, runtime_edge_count: 0, type_only_edge_count: 0, scc_count: 1, cycle_edge_count: 0 },
    };
    graph.content_id = graph.compute_content_id().unwrap();
    let plan = SeamPlan {
        contract_version: "v1.0.0".into(), content_id: id(43), graph_content_id: graph.content_id.clone(),
        previous_content_id: None,
        steps: vec![StepContract {
            step_id: "extract-a".into(), index: 0, title: "t".into(), rationale: "r".into(),
            seam_score: 0.5, frozen_api: vec![], input_node_ids: vec![],
            change_set: ChangeSet { content_id: id(44), writes: vec![], deletes: vec![], symlinks: vec![], bridges: vec![] },
            verification: Verification { parity_precheck: true, parity_postcheck: true, perf_compare: true, commands: vec![] },
            rollback: Rollback { pre_state_manifest_content_id: id(45), byte_exact: true, global_promotion_lock: true },
        }],
    };
    assert_eq!(plan.validate(), Ok(()));
    let mut tampered = graph.clone();
    tampered.content_id = id(99);
    let stages = crate::model::chain::ChainStages {
        graph: &tampered, plan: &plan, lock: &lock_for_chain(&graph, &plan),
        baseline: &baseline_for_chain(), proof: &proof_for_chain(),
    };
    assert_eq!(
        crate::model::chain::validate_chain(stages),
        Err(ModelError::InvalidStructure("stage contentId"))
    );
}

fn lock_for_chain(graph: &CouplingGraph, plan: &SeamPlan) -> ParityLock {
    let mut lock = ParityLock {
        contract_version: "v1.0.0".into(), content_id: id(46), graph_content_id: graph.content_id.clone(),
        plan_content_id: plan.content_id.clone(), previous_content_id: id(47),
        pre_call_inputs: vec![ValueRecord { name: "a".into(), content_id: id(48), redacted: true }],
        post_call_arg_state: vec![], effects: vec![],
        cases: vec![CaseRecord {
            case_id: "01".into(), split: Split::Train, language: Language::TypeScript, seed: 1,
            stable_case_count_contribution: 1, input_content_id: id(49),
            expected_trace_content_id: id(50), observed_trace_content_id: id(50),
            stable_replays: 2, excluded: false,
        }],
        mutation: crate::model::parity::MutationSummary {
            total: 1, killed: 1, survived: 0, timed_out: 0, not_viable: 0, equivalent: 0, kill_rate: 1.0,
        },
        survivors: vec![], integrity_checksum: String::new(),
        honesty: crate::model::HonestyScope::parity(1, vec![]).unwrap(), unverified: vec![],
    };
    lock.integrity_checksum = lock.compute_integrity_checksum().unwrap();
    lock.content_id = lock.compute_content_id().unwrap();
    lock
}

fn baseline_for_chain() -> PerfBaseline {
    let samples: Vec<Sample> = (0..10u64).map(|index| Sample {
        sample_id: format!("s{index}"), block_index: index / 4, position: (index % 4) as u8,
        nanoseconds: 100 + index,
    }).collect();
    let mut baseline = PerfBaseline {
        contract_version: "v1.0.0".into(), content_id: id(51), previous_content_id: None,
        workloads: vec![WorkloadBaseline {
            workload_id: "bench-a".into(),
            fingerprint: crate::model::perf::Fingerprint {
                workload: id(52), binary: id(53), environment: id(54), toolchain: id(55), os: id(56), cpu: id(57),
            },
            seed: 1, bootstrap_seed: 2, run_count: 10, warmup_count: 3, abba_blocks: 3, delay_milliseconds: 0,
            stats: expected_stats(&samples, 3), samples,
        }],
        default_warmup_count: 3, percentile_estimator: "nearest-rank".into(),
    };
    baseline.content_id = baseline.compute_content_id().unwrap();
    baseline
}

fn proof_for_chain() -> Proof {
    let mut proof = Proof {
        contract_version: "v1.0.0".into(), content_id: id(58), baseline_content_id: id(59),
        lock_content_id: id(60), previous_content_id: None,
        gate_verdict: crate::contracts::status::GateVerdict::Pass, gate_content_id: id(61),
        evidence: vec![], reason_codes: vec![],
        honesty: crate::model::gate::GateHonesty::new(1, 1).unwrap(), unverified: vec![],
    };
    proof.content_id = proof.compute_content_id().unwrap();
    proof
}
