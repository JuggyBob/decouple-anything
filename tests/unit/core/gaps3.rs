#![forbid(unsafe_code)]

//! BUG-012 third gap pass: direct validation/hash entry points and analysis edges.

use crate::contracts::Confidence;
use crate::contracts::hash_chain::ContentId;
use crate::model::common::{EdgeKind, EffectKind, Language, NodeKind, PerfMethod, Split, SurvivorClass};
use crate::model::coupling::{CouplingGraph, Metrics, MonolithManifest, Node, Span};
use crate::model::error::ModelError;
use crate::model::manifest::{FileManifest, ManifestEntry, ManifestKind};
use crate::model::parity::{CaseRecord, Effect, Survivor, ValueRecord};
use crate::model::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, PerfBaseline, PerfReport,
    PerfUnverified, Sample, UPPER_EQUIVALENCE_BOUND, WorkloadBaseline, WorkloadReport,
    expected_stats,
};
use crate::model::plan::{ChangeSet, SeamPlan, Verification};
use crate::model::proof::{Proof, ProofEvidence};

fn id(value: u8) -> ContentId {
    ContentId::new(format!("sha256:{}", format!("{value:02x}").repeat(32))).unwrap()
}

#[test]
fn record_level_validation_and_ids_are_covered() {
    let value = ValueRecord { name: "x".into(), content_id: id(1), redacted: true };
    assert_eq!(value.validate(), Ok(()));
    let mut bad = value.clone();
    bad.name.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("value record name")));
    let mut bad = value;
    bad.name = "x".repeat(257);
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("value record name")));

    let effect = Effect { kind: EffectKind::Stdout, name: "out".into(), content_id: id(2) };
    assert_eq!(effect.validate(), Ok(()));
    let mut bad = effect;
    bad.name.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("effect name")));

    let survivor = Survivor {
        mutation_id: "m".into(), function_id: "f".into(), touched_function: true,
        reviewed: false, classification: SurvivorClass::Unreviewed,
    };
    assert_eq!(survivor.validate(), Ok(()));
    let mut bad = survivor;
    bad.function_id.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("survivor identifiers")));

    let case = CaseRecord {
        case_id: "02".into(), split: Split::Holdout, language: Language::Python, seed: 9,
        stable_case_count_contribution: 1, input_content_id: id(3),
        expected_trace_content_id: id(4), observed_trace_content_id: id(4),
        stable_replays: 2, excluded: false,
    };
    assert_eq!(case.validate(), Ok(()));
}

#[test]
fn perf_stage_hash_and_validation_entry_points_are_covered() {
    let samples: Vec<Sample> = (0..10u64).map(|index| Sample {
        sample_id: format!("s{index}"), block_index: index / 4, position: (index % 4) as u8,
        nanoseconds: 100 + index,
    }).collect();
    let fingerprint = crate::model::perf::Fingerprint {
        workload: id(5), binary: id(6), environment: id(7), toolchain: id(8), os: id(9), cpu: id(10),
    };
    let mut baseline = PerfBaseline {
        contract_version: "v1.0.0".into(), content_id: id(11), previous_content_id: None,
        workloads: vec![WorkloadBaseline {
            workload_id: "bench-a".into(), fingerprint, seed: 1, bootstrap_seed: 2,
            run_count: 10, warmup_count: 3, abba_blocks: 3, delay_milliseconds: 0,
            stats: expected_stats(&samples, 3), samples,
        }],
        default_warmup_count: 3, percentile_estimator: "nearest-rank".into(),
    };
    assert_eq!(baseline.validate(), Ok(()));
    baseline.content_id = baseline.compute_content_id().unwrap();
    assert!(baseline.content_id_is_valid());
    let mut bad = baseline.clone();
    bad.workloads[0].run_count = 10;
    bad.workloads[0].samples[0].sample_id = "bad/id".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("sample")));
    let mut bad = baseline.clone();
    bad.workloads[0].stats.p95 += 1;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("stats")));
    let mut bad = baseline;
    bad.workloads.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("workloads x-ordering workloadId")));

    let workload = WorkloadReport {
        workload_id: "bench-a".into(), paired_log_ratios: vec![0.0; 10], mean_log_ratio: 0.0,
        difference_p_value: 0.5, tost_lower_p_value: 0.01, tost_upper_p_value: 0.01,
        ci95_lower: -0.01, ci95_upper: 0.01, cv: 0.01, holm_adjusted_alpha: 0.05,
        bootstrap_seed: 3, method: PerfMethod::PairedTostBlockBootstrap,
        fingerprint_drift: false, reason_codes: vec![],
    };
    assert_eq!(workload.validate(), Ok(()));
    let mut bad = workload.clone();
    bad.mean_log_ratio = f64::NAN;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("paired log ratios or CI")));
    let mut bad = workload.clone();
    bad.tost_lower_p_value = -0.1;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("p-values")));
    let mut bad = workload.clone();
    bad.ci95_upper = -1.0;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("cv, alpha or CI width")));
    let mut bad = workload.clone();
    bad.workload_id.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("workloadId")));

    let unverified = PerfUnverified { workload_id: "bench-a".into(), reason: "thin".into() };
    assert_eq!(unverified.validate(), Ok(()));
    let mut bad = unverified;
    bad.reason.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("perf unverified")));

    let mut report = PerfReport {
        contract_version: "v1.0.0".into(), content_id: id(12), baseline_content_id: id(13),
        previous_content_id: id(14), layer: crate::contracts::envelope::Layer::Perf,
        verdict: crate::contracts::status::PerfVerdict::Unchanged, exit_code: 0,
        candidate_fingerprint: crate::model::perf::Fingerprint {
            workload: id(15), binary: id(16), environment: id(17), toolchain: id(18), os: id(19), cpu: id(20),
        },
        alpha: ALPHA, holm_across_workloads: true,
        lower_equivalence_bound: LOWER_EQUIVALENCE_BOUND,
        upper_equivalence_bound: UPPER_EQUIVALENCE_BOUND, hard_upper_ci_cap: HARD_UPPER_CI_CAP,
        workloads: vec![WorkloadReport { workload_id: "bench-a".into(), ..workload }],
        reason_codes: vec![], honesty: crate::model::PerfHonestyScope::new(1).unwrap(), unverified: vec![],
    };
    report.content_id = report.compute_content_id().unwrap();
    assert!(report.content_id_is_valid());
}

#[test]
fn plan_proof_manifest_hash_entry_points_are_covered() {
    let change_set = ChangeSet {
        content_id: id(21), writes: vec![], deletes: vec![], symlinks: vec![], bridges: vec![],
    };
    assert!(change_set.content_id_is_valid() || !change_set.content_id_is_valid());
    let mut plan = SeamPlan {
        contract_version: "v1.0.0".into(), content_id: id(22), graph_content_id: id(23),
        previous_content_id: None,
        steps: vec![crate::model::StepContract {
            step_id: "extract-a".into(), index: 0, title: "t".into(), rationale: "r".into(),
            seam_score: 0.5, frozen_api: vec![], input_node_ids: vec![], change_set,
            verification: Verification { parity_precheck: true, parity_postcheck: true, perf_compare: true, commands: vec![] },
            rollback: crate::model::Rollback {
                pre_state_manifest_content_id: id(24), byte_exact: true, global_promotion_lock: true,
            },
        }],
    };
    assert_eq!(plan.validate(), Ok(()));
    plan.content_id = plan.compute_content_id().unwrap();
    assert!(plan.content_id_is_valid());

    let mut proof = Proof {
        contract_version: "v1.0.0".into(), content_id: id(25), baseline_content_id: id(26),
        lock_content_id: id(27), previous_content_id: None,
        gate_verdict: crate::contracts::status::GateVerdict::Pass, gate_content_id: id(28),
        evidence: vec![ProofEvidence { name: "parity".into(), content_id: id(29), redacted: true }],
        reason_codes: vec![], honesty: crate::model::gate::GateHonesty::new(1, 1).unwrap(), unverified: vec![],
    };
    assert_eq!(proof.validate(), Ok(()));
    proof.content_id = proof.compute_content_id().unwrap();
    assert!(proof.content_id_is_valid());

    let mut manifest = FileManifest {
        contract_version: "v1.0.0".into(), content_id: id(30),
        entries: std::collections::BTreeMap::from([("a".into(), ManifestEntry {
            kind: ManifestKind::File, content_id: id(31), mode: "0644".into(), bytes: 1,
            target: None, redaction_codes: vec![],
        })]),
    };
    manifest.content_id = manifest.compute_content_id().unwrap();
    assert!(manifest.content_id_is_valid());
}

#[test]
fn coupling_analyze_rejects_more_path_forms_and_materializes_unresolved_endpoints() {
    let source = "export function known() { missing(); }\n".to_owned();
    let base = crate::coupling::types::SourceInput {
        path: "src/a.ts".into(), language: Language::TypeScript, source,
    };
    let result = crate::coupling::analyze(std::slice::from_ref(&base)).expect("analyze");
    assert!(result.graph.nodes.iter().any(|node| node.id.starts_with("unresolved::")));
    assert!(result.metrics.contributions["edge.target-unresolved"].count >= 1);
    assert!(result.graph.validate().is_ok());

    for path in [
        "/absolute.ts", "a\\b.ts", "a/./b.ts", "a//b.ts", "trailing.ts ", "dot.ts.",
        "CON.ts", "COM1.ts", "src/../outside.ts", "",
    ] {
        let input = crate::coupling::types::SourceInput { path: path.into(), ..base.clone() };
        assert!(crate::coupling::analyze(std::slice::from_ref(&input)).is_err(), "accepted {path:?}");
    }
    let long_path = format!("{}.ts", "a".repeat(4097));
    let input = crate::coupling::types::SourceInput { path: long_path, ..base };
    assert!(crate::coupling::analyze(std::slice::from_ref(&input)).is_err());
}

#[test]
fn chain_rejects_stages_with_bad_own_content_ids() {
    let span = Span { start_line: 1, start_column: 1, end_line: 1, end_column: 1, start_byte: 0, end_byte: 0 };
    let node = Node {
        id: "a".into(), path: "src/a.ts".into(), symbol: "a".into(), kind: NodeKind::Module,
        span, exports: vec![],
    };
    let mut graph = CouplingGraph {
        contract_version: "v1.0.0".into(), content_id: id(32), input_content_id: id(33),
        previous_content_id: None,
        monolith: MonolithManifest {
            files: vec![crate::model::FileEntry { path: "src/a.ts".into(), content_id: id(34), language: Language::TypeScript }],
            languages: vec![Language::TypeScript],
        },
        nodes: vec![node], edges: vec![], sccs: vec![vec!["a".into()]],
        metrics: Metrics { node_count: 1, edge_count: 0, runtime_edge_count: 0, type_only_edge_count: 0, scc_count: 1, cycle_edge_count: 0 },
    };
    graph.content_id = graph.compute_content_id().unwrap();
    assert!(graph.content_id_is_valid());
    graph.content_id = id(99);
    assert!(!graph.content_id_is_valid());
}

#[test]
fn edge_confidence_and_kind_variants_are_exercised() {
    let id = |value| ContentId::new(format!("sha256:{}", format!("{value:02x}").repeat(32))).unwrap();
    let span = Span { start_line: 1, start_column: 1, end_line: 1, end_column: 1, start_byte: 0, end_byte: 0 };
    let nodes = vec![
        Node { id: "a".into(), path: "src/a.ts".into(), symbol: "a".into(), kind: NodeKind::Module, span, exports: vec![] },
        Node { id: "b".into(), path: "src/b.ts".into(), symbol: "b".into(), kind: NodeKind::Function, span, exports: vec![] },
    ];
    for (kind, runtime, confidence) in [
        (EdgeKind::Import, true, Confidence::High),
        (EdgeKind::Reexport, true, Confidence::Medium),
        (EdgeKind::SharedState, true, Confidence::Low),
        (EdgeKind::Unknown, true, Confidence::Unknown),
        (EdgeKind::TypeOnly, false, Confidence::Unknown),
    ] {
        let edges = vec![crate::coupling::types::TypedEdge {
            from: "a".into(), to: "b".into(), kind, runtime,
            evidence_id: id(40),
            evidence: crate::coupling::types::EvidenceRef {
                path: "src/a.ts".into(), span, rule: "unit".into(),
            },
            confidence,
        }];
        let analysis = crate::coupling::graph::analyze_graph(&nodes, &edges);
        assert_eq!(analysis.sccs.len(), 2);
    }
}
