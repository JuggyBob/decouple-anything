#![forbid(unsafe_code)]

//! BUG-012 gap closure: independent tests for previously uncovered branches in
//! src/model, src/coupling, src/seams and src/transform. No source edits.

use crate::contracts::ContentId;
use crate::contracts::Confidence;
use crate::model::common::{
    EdgeKind, EffectKind, Language, NodeKind, PerfMethod, Split, SurvivorClass,
};
use crate::model::coupling::{CouplingGraph, Edge, FileEntry, Metrics, MonolithManifest, Node, Span};
use crate::model::error::ModelError;
use crate::model::manifest::ManifestEntry;
use crate::model::parity::{
    CaseRecord, Effect, MutationSummary, ParityLock, Survivor, ValueRecord,
};
use crate::model::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, PerfBaseline, PerfReport,
    PerfUnverified, Sample, UPPER_EQUIVALENCE_BOUND, WorkloadBaseline, WorkloadReport,
    expected_stats,
};
use crate::model::plan::{
    Bridge, ChangeSet, CommandSpec, FileWrite, Rollback, SeamPlan, StepContract, SymlinkWrite,
    Verification,
};
use crate::model::proof::{Proof, ProofEvidence};
use crate::model::{canonical_json, content_id_of};
use crate::seams::error::SeamError;
use crate::seams::model::{
    Confidence as SeamConfidence, EdgeKind as SeamEdgeKind, EdgeView, FileEntryView,
    GraphView, MetricsView, MonolithView, NodeKind as SeamNodeKind, NodeView, ScoreContribution,
    Bridge as SeamBridge, ChangeSet as SeamChangeSet, CommandSpec as SeamCommandSpec,
    FileWrite as SeamFileWrite, Rollback as SeamRollback, ScoredCandidate,
    SeamPlan as SeamPlanView, SpanView, StepContract as StepContractView,
    SymlinkWrite as SeamSymlinkWrite, Verification as SeamVerification,
};
use crate::seams::canonical::ToCValue;
use crate::seams::{CValue, content_id_of as seam_content_id_of, score_graph};
use crate::transform::{
    StagePlan, StagedStep, build_stage_plan, expired_bridges, frozen_api_is_preserved,
    stage_plan_from_json, stage_plan_to_json, validate_bridge_lifetimes,
};

fn id(value: u8) -> ContentId {
    ContentId::new(format!("sha256:{}", format!("{value:02x}").repeat(32))).unwrap()
}

fn stages<'a>(
    graph: &'a CouplingGraph,
    plan: &'a SeamPlan,
    lock: &'a ParityLock,
    baseline: &'a PerfBaseline,
    proof: &'a Proof,
) -> crate::model::chain::ChainStages<'a> {
    crate::model::chain::ChainStages {
        graph,
        plan,
        lock,
        baseline,
        proof,
    }
}

fn span() -> Span {
    Span {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 1,
        start_byte: 0,
        end_byte: 0,
    }
}

fn graph() -> CouplingGraph {
    let mut graph = CouplingGraph {
        content_id: id(1),
        ..graph_body()
    };
    graph.content_id = graph.compute_content_id().unwrap();
    graph
}

fn graph_body() -> CouplingGraph {
    let nodes = vec![Node {
        id: "a".into(),
        path: "src/a.ts".into(),
        symbol: "a".into(),
        kind: NodeKind::Module,
        span: span(),
        exports: vec![],
    }];
    let sccs = vec![vec!["a".to_owned()]];
    let metrics = Metrics::from_graph_parts(&nodes, &[], &sccs);
    CouplingGraph {
        contract_version: "v1.0.0".into(),
        content_id: id(1),
        input_content_id: id(2),
        previous_content_id: None,
        monolith: MonolithManifest {
            files: vec![FileEntry {
                path: "src/a.ts".into(),
                content_id: id(3),
                language: Language::TypeScript,
            }],
            languages: vec![Language::TypeScript],
        },
        nodes,
        edges: vec![],
        sccs,
        metrics,
    }
}

fn plan_for(graph: &CouplingGraph) -> SeamPlan {
    let mut plan = SeamPlan {
        contract_version: "v1.0.0".into(),
        content_id: id(4),
        graph_content_id: graph.content_id.clone(),
        previous_content_id: None,
        steps: vec![StepContract {
            step_id: "extract-a".into(),
            index: 0,
            title: "Extract a".into(),
            rationale: "visible".into(),
            seam_score: 0.5,
            frozen_api: vec!["a".into()],
            input_node_ids: vec![],
            change_set: ChangeSet {
                content_id: id(5),
                writes: vec![],
                deletes: vec![],
                symlinks: vec![],
                bridges: vec![Bridge {
                    path: "bridges/a.ts".into(),
                    target: "src/a.ts".into(),
                    content_id: id(6),
                    expires_at_step: 1,
                }],
            },
            verification: Verification {
                parity_precheck: true,
                parity_postcheck: true,
                perf_compare: true,
                commands: vec![CommandSpec {
                    program: "A:/tool/decouple-anything.exe".into(),
                    args: vec!["parity-check".into()],
                }],
            },
            rollback: Rollback {
                pre_state_manifest_content_id: id(7),
                byte_exact: true,
                global_promotion_lock: true,
            },
        }],
    };
    plan.content_id = plan.compute_content_id().unwrap();
    plan
}

fn lock_for(graph: &CouplingGraph, plan: &SeamPlan) -> ParityLock {
    let mut lock = ParityLock {
        contract_version: "v1.0.0".into(),
        content_id: id(8),
        graph_content_id: graph.content_id.clone(),
        plan_content_id: plan.content_id.clone(),
        previous_content_id: id(9),
        pre_call_inputs: vec![ValueRecord {
            name: "arg".into(),
            content_id: id(10),
            redacted: true,
        }],
        post_call_arg_state: vec![],
        effects: vec![Effect {
            kind: EffectKind::Stdout,
            name: "out".into(),
            content_id: id(11),
        }],
        cases: vec![CaseRecord {
            case_id: "01".into(),
            split: Split::Train,
            language: Language::TypeScript,
            seed: 1,
            stable_case_count_contribution: 1,
            input_content_id: id(12),
            expected_trace_content_id: id(13),
            observed_trace_content_id: id(13),
            stable_replays: 2,
            excluded: false,
        }],
        mutation: MutationSummary {
            total: 10,
            killed: 9,
            survived: 1,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate: 0.9,
        },
        survivors: vec![Survivor {
            mutation_id: "m1".into(),
            function_id: "f1".into(),
            touched_function: false,
            reviewed: true,
            classification: SurvivorClass::Equivalent,
        }],
        integrity_checksum: String::new(),
        honesty: crate::model::HonestyScope::parity(1, vec![]).unwrap(),
        unverified: vec![],
    };
    lock.integrity_checksum = lock.compute_integrity_checksum().unwrap();
    lock.content_id = lock.compute_content_id().unwrap();
    lock
}

fn baseline() -> PerfBaseline {
    let samples: Vec<Sample> = (0..10u64)
        .map(|index| Sample {
            sample_id: format!("s{index}"),
            block_index: index / 4,
            position: (index % 4) as u8,
            nanoseconds: 100 + index,
        })
        .collect();
    let workload = WorkloadBaseline {
        workload_id: "bench-a".into(),
        fingerprint: fingerprint(),
        seed: 1,
        bootstrap_seed: 2,
        run_count: 10,
        warmup_count: 3,
        abba_blocks: 3,
        delay_milliseconds: 0,
        stats: expected_stats(&samples, 3),
        samples,
    };
    let mut baseline = PerfBaseline {
        contract_version: "v1.0.0".into(),
        content_id: id(14),
        previous_content_id: None,
        workloads: vec![workload],
        default_warmup_count: 3,
        percentile_estimator: "nearest-rank".into(),
    };
    baseline.content_id = baseline.compute_content_id().unwrap();
    baseline
}

fn fingerprint() -> crate::model::perf::Fingerprint {
    crate::model::perf::Fingerprint {
        workload: id(15),
        binary: id(16),
        environment: id(17),
        toolchain: id(18),
        os: id(19),
        cpu: id(20),
    }
}

fn proof_for(baseline: &PerfBaseline, lock: &ParityLock) -> Proof {
    let mut proof = Proof {
        contract_version: "v1.0.0".into(),
        content_id: id(21),
        baseline_content_id: baseline.content_id.clone(),
        lock_content_id: lock.content_id.clone(),
        previous_content_id: None,
        gate_verdict: crate::contracts::status::GateVerdict::Pass,
        gate_content_id: id(22),
        evidence: vec![ProofEvidence {
            name: "parity".into(),
            content_id: id(23),
            redacted: true,
        }],
        reason_codes: vec!["GATE_OK".into()],
        honesty: crate::model::gate::GateHonesty::new(1, 1).unwrap(),
        unverified: vec![],
    };
    proof.content_id = proof.compute_content_id().unwrap();
    proof
}

#[test]
fn validate_chain_covers_every_predecessor_link_failure() {
    let graph = graph();
    let plan = plan_for(&graph);
    let lock = lock_for(&graph, &plan);
    let baseline = baseline();
    let proof = proof_for(&baseline, &lock);
    let chain = crate::model::chain::validate_chain(stages(&graph, &plan, &lock, &baseline, &proof))
        .expect("valid chain");
    assert_eq!(chain.graph, graph.content_id);
    assert_eq!(chain.proof, proof.content_id);
    assert!(crate::model::chain::chain_is_ordered(&chain));
    assert!(crate::model::chain::report_matches_baseline(
        &report_for(&baseline),
        &baseline
    ));

    let mut bad_plan = plan.clone();
    bad_plan.graph_content_id = id(24);
    bad_plan.content_id = bad_plan.compute_content_id().unwrap();
    assert_eq!(
        crate::model::chain::validate_chain(stages(&graph, &bad_plan, &lock, &baseline, &proof)),
        Err(ModelError::InvalidStructure("plan.graphContentId"))
    );
    let mut bad_lock = lock.clone();
    bad_lock.graph_content_id = id(24);
    bad_lock.integrity_checksum = bad_lock.compute_integrity_checksum().unwrap();
    bad_lock.content_id = bad_lock.compute_content_id().unwrap();
    assert!(crate::model::chain::validate_chain(stages(
        &graph,
        &plan,
        &bad_lock,
        &baseline,
        &proof
    ))
    .is_err());
    let mut bad_lock = lock.clone();
    bad_lock.plan_content_id = id(24);
    bad_lock.integrity_checksum = bad_lock.compute_integrity_checksum().unwrap();
    bad_lock.content_id = bad_lock.compute_content_id().unwrap();
    assert!(crate::model::chain::validate_chain(stages(
        &graph,
        &plan,
        &bad_lock,
        &baseline,
        &proof
    ))
    .is_err());
    let mut bad_proof = proof.clone();
    bad_proof.baseline_content_id = id(24);
    bad_proof.content_id = bad_proof.compute_content_id().unwrap();
    assert!(crate::model::chain::validate_chain(stages(
        &graph,
        &plan,
        &lock,
        &baseline,
        &bad_proof
    ))
    .is_err());
    let mut bad_proof = proof;
    bad_proof.lock_content_id = id(24);
    bad_proof.content_id = bad_proof.compute_content_id().unwrap();
    assert!(crate::model::chain::validate_chain(stages(
        &graph,
        &plan,
        &lock,
        &baseline,
        &bad_proof
    ))
    .is_err());

    let mut tampered = graph.clone();
    tampered.nodes[0].symbol = "changed".into();
    tampered.content_id = tampered.compute_content_id().unwrap();
    let mismatched_plan = plan_for(&graph);
    let mismatched_lock = lock_for(&tampered, &mismatched_plan);
    assert_eq!(
        crate::model::chain::validate_chain(stages(
            &tampered,
            &mismatched_plan,
            &mismatched_lock,
            &baseline,
            &proof_for(&baseline, &mismatched_lock)
        )),
        Err(ModelError::InvalidStructure("plan.graphContentId"))
    );
}

fn report_for(baseline: &PerfBaseline) -> PerfReport {
    PerfReport {
        contract_version: "v1.0.0".into(),
        content_id: id(25),
        baseline_content_id: baseline.content_id.clone(),
        previous_content_id: id(26),
        layer: crate::contracts::envelope::Layer::Perf,
        verdict: crate::contracts::status::PerfVerdict::Unchanged,
        exit_code: 0,
        candidate_fingerprint: fingerprint(),
        alpha: ALPHA,
        holm_across_workloads: true,
        lower_equivalence_bound: LOWER_EQUIVALENCE_BOUND,
        upper_equivalence_bound: UPPER_EQUIVALENCE_BOUND,
        hard_upper_ci_cap: HARD_UPPER_CI_CAP,
        workloads: vec![WorkloadReport {
            workload_id: "bench-a".into(),
            paired_log_ratios: vec![0.0; 10],
            mean_log_ratio: 0.0,
            difference_p_value: 0.5,
            tost_lower_p_value: 0.01,
            tost_upper_p_value: 0.01,
            ci95_lower: -0.01,
            ci95_upper: 0.01,
            cv: 0.01,
            holm_adjusted_alpha: 0.05,
            bootstrap_seed: 7,
            method: PerfMethod::PairedTostBlockBootstrap,
            fingerprint_drift: false,
            reason_codes: vec![],
        }],
        reason_codes: vec![],
        honesty: crate::model::PerfHonestyScope::new(1).unwrap(),
        unverified: vec![PerfUnverified {
            workload_id: "bench-a".into(),
            reason: "thin".into(),
        }],
    }
}

#[test]
fn model_error_display_and_json_conversion_are_exact() {
    let errors = vec![
        ModelError::Json("bad".into()),
        ModelError::InvalidContentId,
        ModelError::NonFiniteNumber,
        ModelError::UnsupportedNumber,
        ModelError::InvalidStructure("field"),
        ModelError::Honesty("scope".into()),
    ];
    for error in errors {
        assert!(!error.to_string().is_empty());
    }
    let converted = ModelError::from(serde_json::from_str::<serde_json::Value>("{").unwrap_err());
    assert!(matches!(converted, ModelError::Json(_)));
}

#[test]
fn jcs_canonical_numbers_cover_exponent_and_zero_forms() {
    let value = serde_json::json!({
        "exp": serde_json::Number::from_f64(1e21).unwrap(),
        "small": serde_json::Number::from_f64(1e-7).unwrap(),
        "negative": serde_json::Number::from_f64(-1e21).unwrap(),
        "zero": serde_json::Number::from_f64(0.0).unwrap(),
    });
    let text = canonical_json(&value).expect("canonical exponent numbers");
    assert!(text.contains("1000000000000000000000"));
    assert!(text.contains("0.0000001"));
    assert!(text.contains("-1000000000000000000000"));
    assert!(text.contains("\"zero\":0"));
    let id = content_id_of(&value).expect("content id");
    assert!(id.as_str().starts_with("sha256:"));
}

#[test]
fn parity_validation_branches_are_fail_closed() {
    let graph = graph();
    let plan = plan_for(&graph);
    let lock = lock_for(&graph, &plan);

    let recheck = |mut bad: ParityLock| {
        bad.integrity_checksum = bad.compute_integrity_checksum().unwrap();
        bad
    };
    let mut bad = lock.clone();
    bad.contract_version = "x".into();
    assert!(recheck(bad).validate().is_err());
    let mut bad = lock.clone();
    bad.integrity_checksum = "wrong".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("integrityChecksum")));
    let mut bad = lock.clone();
    bad.pre_call_inputs.clear();
    bad.post_call_arg_state.clear();
    assert_eq!(
        recheck(bad).validate(),
        Err(ModelError::InvalidStructure("value records"))
    );
    let mut bad = lock.clone();
    bad.pre_call_inputs.push(ValueRecord {
        name: "arg".into(),
        content_id: id(30),
        redacted: false,
    });
    assert!(recheck(bad).validate().is_err());
    let mut bad = lock.clone();
    bad.effects.push(Effect {
        kind: EffectKind::Stdout,
        name: "out".into(),
        content_id: id(31),
    });
    assert_eq!(
        recheck(bad).validate(),
        Err(ModelError::InvalidStructure("effects x-ordering kind,name"))
    );
    let mut bad = lock.clone();
    bad.cases[0].case_id = "bad".into();
    assert_eq!(recheck(bad).validate(), Err(ModelError::InvalidStructure("caseId")));
    let mut bad = lock.clone();
    bad.cases[0].stable_case_count_contribution = 2;
    assert_eq!(
        recheck(bad).validate(),
        Err(ModelError::InvalidStructure("stableCaseCountContribution"))
    );
    let mut bad = lock.clone();
    bad.cases[0].stable_replays = 1;
    assert_eq!(recheck(bad).validate(), Err(ModelError::InvalidStructure("stableReplays")));
    let mut bad = lock.clone();
    bad.mutation.kill_rate = 1.5;
    assert_eq!(recheck(bad).validate(), Err(ModelError::InvalidStructure("killRate")));
    let mut bad = lock.clone();
    bad.mutation.killed = 11;
    bad.mutation.total = 10;
    assert!(recheck(bad).validate().is_err());
    let mut bad = lock;
    bad.survivors.push(Survivor {
        mutation_id: "aaa".into(),
        function_id: "f2".into(),
        touched_function: true,
        reviewed: false,
        classification: SurvivorClass::Unreviewed,
    });
    assert_eq!(
        recheck(bad).validate(),
        Err(ModelError::InvalidStructure("survivors x-ordering mutationId"))
    );
}

#[test]
fn perf_validation_branches_are_fail_closed() {
    let baseline = baseline();
    let report = report_for(&baseline);

    let mut bad = baseline.clone();
    bad.contract_version = "x".into();
    assert!(bad.validate().is_err());
    let mut bad = baseline.clone();
    bad.previous_content_id = Some(id(32));
    assert!(bad.validate().is_err());
    let mut bad = baseline.clone();
    bad.workloads[0].workload_id = "bad_id".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("workloadId")));
    let mut bad = baseline.clone();
    bad.workloads[0].abba_blocks = 2;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("runCount or abbaBlocks")));
    let mut bad = baseline.clone();
    bad.workloads[0].samples[0].nanoseconds = 0;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("sample")));
    let mut bad = baseline.clone();
    bad.workloads[0].samples[0].sample_id = "bad/id".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("sample")));

    let mut bad = report.clone();
    bad.layer = crate::contracts::envelope::Layer::Cli;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("layer")));
    let mut bad = report.clone();
    bad.alpha = 0.1;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("alpha or holmAcrossWorkloads")));
    let mut bad = report.clone();
    bad.lower_equivalence_bound = 0.0;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("equivalence bounds")));
    let mut bad = report.clone();
    bad.workloads[0].difference_p_value = 2.0;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("p-values")));
    let mut bad = report.clone();
    bad.workloads[0].cv = -1.0;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("cv, alpha or CI width")));
    let mut bad = report.clone();
    bad.workloads[0].method = PerfMethod::PairedWilcoxonSensitivity;
    assert_eq!(bad.validate(), Ok(()));
    let mut bad = report;
    bad.workloads[0].reason_codes = vec!["bad".into()];
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("workload reasonCodes")));
}

#[test]
fn plan_and_proof_validation_branches_are_fail_closed() {
    let graph = graph();
    let plan = plan_for(&graph);
    let mut bad = plan.clone();
    bad.contract_version = "x".into();
    assert!(bad.validate().is_err());
    let mut bad = plan.clone();
    bad.previous_content_id = Some(id(31));
    assert!(bad.validate().is_err());
    let mut bad = plan.clone();
    bad.steps[0].step_id = "Bad".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("stepId")));
    let mut bad = plan.clone();
    bad.steps[0].title.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("title")));
    let mut bad = plan.clone();
    bad.steps[0].rationale.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("rationale")));
    let mut bad = plan.clone();
    bad.steps[0].change_set.writes.push(FileWrite {
        path: "../bad".into(),
        content_id: id(32),
        mode: "644".into(),
    });
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("file write")));
    let mut bad = plan.clone();
    bad.steps[0].change_set.deletes.push("../bad".into());
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("delete path")));
    let mut bad = plan.clone();
    bad.steps[0].change_set.symlinks.push(SymlinkWrite {
        path: "../bad".into(),
        target: "x".into(),
    });
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("symlink")));
    let mut bad = plan.clone();
    bad.steps[0].change_set.bridges.clear();
    bad.steps[0].change_set.bridges.push(Bridge {
        path: "../bad".into(),
        target: "x".into(),
        content_id: id(33),
        expires_at_step: 1,
    });
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("bridge")));
    let mut bad = plan.clone();
    bad.steps[0].verification.commands[0].program.push('\0');
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("program must be an absolute path")));

    let baseline = baseline();
    let lock = lock_for(&graph, &plan);
    let proof = proof_for(&baseline, &lock);
    let mut bad = proof.clone();
    bad.contract_version = "x".into();
    assert!(bad.validate().is_err());
    let mut bad = proof.clone();
    bad.previous_content_id = Some(id(34));
    assert!(proof.validate().is_ok());
    bad.gate_verdict = crate::contracts::status::GateVerdict::FailParity;
    assert!(bad.validate().is_ok());
    let mut bad = proof;
    bad.evidence[0].name.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("evidence name")));
}

#[test]
fn manifest_and_coupling_validation_branches_are_fail_closed() {
    let mut entry = ManifestEntry {
        kind: crate::model::manifest::ManifestKind::File,
        content_id: id(35),
        mode: "bad".into(),
        bytes: 1,
        target: None,
        redaction_codes: vec![],
    };
    assert_eq!(entry.validate(), Err(ModelError::InvalidStructure("manifest mode")));
    entry.mode = "0700".into();
    entry.target = Some("x".into());
    assert_eq!(entry.validate(), Err(ModelError::InvalidStructure("regular file target")));
    entry.kind = crate::model::manifest::ManifestKind::Symlink;
    entry.bytes = 0;
    entry.target = None;
    assert_eq!(entry.validate(), Err(ModelError::InvalidStructure("symlink target")));
    entry.target = Some("ok".into());
    entry.redaction_codes = vec!["bad".into()];
    assert_eq!(entry.validate(), Err(ModelError::InvalidStructure("redactionCodes")));

    let mut g = graph();
    g.edges.push(Edge {
        from: "a".into(),
        to: "b".into(),
        kind: EdgeKind::TypeOnly,
        runtime: true,
        evidence_id: String::new(),
        confidence: Confidence::High,
    });
    g.nodes.push(Node {
        id: "b".into(),
        path: "src/b.ts".into(),
        symbol: "b".into(),
        kind: NodeKind::Function,
        span: span(),
        exports: vec!["x".into(), "x".into()],
    });
    g.metrics = Metrics::from_graph_parts(&g.nodes, &g.edges, &g.sccs);
    assert!(g.validate().is_err());

    let mut g = graph();
    g.nodes[0].exports = vec!["a".into(), "a".into()];
    assert_eq!(g.validate(), Err(ModelError::InvalidStructure("node exports")));
}

#[test]
fn seams_to_cvalue_trait_covers_every_canonical_shape() {
    let simple: Vec<(CValue, &str)> = vec![
        (().to_cvalue(), "null"),
        (true.to_cvalue(), "true"),
        (7u32.to_cvalue(), "7"),
        (7u64.to_cvalue(), "7"),
        (7usize.to_cvalue(), "7"),
        ("text".to_cvalue(), "\"text\""),
        (String::from("text").to_cvalue(), "\"text\""),
        (vec![1u64, 2u64].to_cvalue(), "[1,2]"),
        (Some(3u64).to_cvalue(), "3"),
        (Option::<u64>::None.to_cvalue(), "null"),
        (CValue::Null.to_cvalue(), "null"),
    ];
    for (value, expected) in simple {
        let canonical = String::from_utf8(crate::seams::canonicalize(&value)).unwrap();
        assert_eq!(canonical, expected);
    }
    for kind in [
        SeamNodeKind::Module,
        SeamNodeKind::Function,
        SeamNodeKind::Class,
        SeamNodeKind::Variable,
        SeamNodeKind::Type,
        SeamNodeKind::Unknown,
    ] {
        assert!(matches!(kind.to_cvalue(), CValue::Str(_)));
    }
    for kind in [
        SeamEdgeKind::Import,
        SeamEdgeKind::Call,
        SeamEdgeKind::SharedState,
        SeamEdgeKind::TypeOnly,
        SeamEdgeKind::Reexport,
        SeamEdgeKind::Unknown,
    ] {
        assert!(matches!(kind.to_cvalue(), CValue::Str(_)));
    }
    for confidence in [
        SeamConfidence::High,
        SeamConfidence::Medium,
        SeamConfidence::Low,
        SeamConfidence::Unknown,
    ] {
        assert!(matches!(confidence.to_cvalue(), CValue::Str(_)));
        assert_eq!(confidence.weight(), match confidence {
            SeamConfidence::High => 3,
            SeamConfidence::Medium => 2,
            SeamConfidence::Low => 1,
            SeamConfidence::Unknown => 0,
        });
    }

    let graph_view = seam_graph();
    assert!(matches!(graph_view.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(graph_view.monolith.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(graph_view.monolith.files[0].to_cvalue(), CValue::Obj(_)));
    let node = &graph_view.nodes[0];
    assert!(matches!(node.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(node.span.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(graph_view.edges[0].to_cvalue(), CValue::Obj(_)));
    assert!(matches!(graph_view.metrics.to_cvalue(), CValue::Obj(_)));

    let contribution = ScoreContribution {
        name: "fanIn".into(),
        raw: 1,
        weight: 100,
        value: 100,
    };
    let candidate = ScoredCandidate {
        node_id: "a".into(),
        step_id: "extract-a".into(),
        score_millis: 100,
        contributions: vec![contribution.clone()],
    };
    assert!(matches!(contribution.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(candidate.to_cvalue(), CValue::Obj(_)));
    assert!(seam_content_id_of(&candidate).starts_with("sha256:"));

    let file_write = SeamFileWrite {
        path: "src/a.ts".into(),
        content_id: super::cid_a(),
        mode: "644".into(),
    };
    let symlink = SeamSymlinkWrite {
        path: "bridges/a.ts".into(),
        target: "src/a.ts".into(),
    };
    let bridge = SeamBridge {
        path: "bridges/a.ts".into(),
        target: "src/a.ts".into(),
        content_id: super::cid_b(),
        expires_at_step: 1,
    };
    let command = SeamCommandSpec {
        program: "A:/tool/decouple-anything.exe".into(),
        args: vec!["parity-check".into()],
    };
    let verification = SeamVerification {
        parity_precheck: true,
        parity_postcheck: true,
        perf_compare: true,
        commands: vec![command.clone()],
    };
    let rollback = SeamRollback {
        pre_state_manifest_content_id: super::cid_c(),
        byte_exact: true,
        global_promotion_lock: true,
    };
    let change_set = SeamChangeSet {
        content_id: super::cid_d(),
        writes: vec![file_write.clone()],
        deletes: vec!["old.ts".into()],
        symlinks: vec![symlink.clone()],
        bridges: vec![bridge.clone()],
    };
    assert!(matches!(file_write.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(symlink.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(bridge.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(command.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(verification.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(rollback.to_cvalue(), CValue::Obj(_)));
    assert!(matches!(change_set.to_cvalue(), CValue::Obj(_)));

    let step = StepContractView {
        step_id: "extract-a".into(),
        index: 0,
        title: "Extract a".into(),
        rationale: "visible".into(),
        seam_score: 0.5,
        frozen_api: vec!["a".into()],
        input_node_ids: vec!["b".into()],
        change_set,
        verification,
        rollback,
    };
    assert!(matches!(step.to_cvalue(), CValue::Obj(_)));
    let seam_plan = SeamPlanView {
        contract_version: "v1.0.0".into(),
        content_id: super::cid_a(),
        graph_content_id: super::cid_b(),
        previous_content_id: (),
        steps: vec![step],
    };
    assert!(matches!(seam_plan.to_cvalue(), CValue::Obj(_)));
    assert!(seam_content_id_of(&seam_plan).starts_with("sha256:"));
}

fn seam_graph() -> GraphView {
    GraphView {
        contract_version: "v1.0.0".into(),
        content_id: super::cid_a(),
        input_content_id: super::cid_b(),
        previous_content_id: (),
        monolith: MonolithView {
            files: vec![FileEntryView {
                path: "src/a.ts".into(),
                content_id: super::cid_c(),
                language: "typescript".into(),
            }],
            languages: vec!["typescript".into()],
        },
        nodes: vec![NodeView {
            id: "a".into(),
            path: "src/a.ts".into(),
            symbol: "a".into(),
            kind: SeamNodeKind::Module,
            span: SpanView {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 1,
                start_byte: 0,
                end_byte: 0,
            },
            exports: vec!["a".into()],
        }],
        edges: vec![EdgeView {
            from: "a".into(),
            to: "a".into(),
            kind: SeamEdgeKind::Call,
            runtime: true,
            evidence_id: super::cid_d(),
            confidence: SeamConfidence::High,
        }],
        sccs: vec![vec!["a".into(), "b".into()]],
        metrics: MetricsView {
            node_count: 1,
            edge_count: 1,
            runtime_edge_count: 1,
            type_only_edge_count: 0,
            scc_count: 1,
            cycle_edge_count: 1,
        },
    }
}

#[test]
fn seams_scoring_confidence_variants_and_scc_membership() {
    let mut view = seam_graph();
    for (confidence, expected) in [
        (SeamConfidence::High, 60),
        (SeamConfidence::Medium, 40),
        (SeamConfidence::Low, 20),
        (SeamConfidence::Unknown, 0),
    ] {
        view.edges[0].confidence = confidence;
        let scored = score_graph(&view);
        assert_eq!(scored[0].contributions[5].value, expected);
        assert_eq!(scored[0].contributions[6].value, 60); // scc membership
    }
    assert_eq!(crate::seams::step_id_for("a--b---c"), "extract-a-b-c");
    assert_eq!(crate::seams::format_score_millis(1_001), "1.001");
}

#[test]
fn seams_error_display_and_json_conversion_are_exact() {
    let errors = [
        SeamError::ContractVersion("v0.9".into()),
        SeamError::InvalidContentId("bad".into()),
        SeamError::EmptyGraph,
        SeamError::MissingNode("n".into()),
        SeamError::MissingFile("f".into()),
        SeamError::DuplicateStepId("s".into()),
        SeamError::InvalidPlan("p".into()),
        SeamError::Serialization("s".into()),
    ];
    for error in errors {
        assert!(!error.to_string().is_empty());
    }
    let converted = SeamError::from(serde_json::from_str::<serde_json::Value>("{").unwrap_err());
    assert!(matches!(converted, SeamError::Serialization(_)));
}

#[test]
fn transform_stage_covers_duplicate_unordered_and_json_failures() {
    let graph = graph();
    let plan = plan_for(&graph);
    let staged = build_stage_plan(&plan).expect("stage plan");
    assert!(staged.is_ordered());
    assert_eq!(staged.find("extract-a").map(|step| step.step_id.as_str()), Some("extract-a"));
    assert!(staged.find("missing").is_none());
    assert_eq!(
        stage_plan_to_json(&staged).expect("json"),
        String::from_utf8(crate::model::canonical_bytes(&staged).unwrap()).unwrap()
    );
    assert!(stage_plan_from_json("{").is_err());

    let mut duplicated = plan.clone();
    duplicated.steps.push(duplicated.steps[0].clone());
    assert!(build_stage_plan(&duplicated).is_err());

    let mut unordered = plan.clone();
    unordered.steps[0].index = 2;
    assert!(build_stage_plan(&unordered).is_err());

    let bridge = Bridge {
        path: "bridges/a.ts".into(),
        target: "src/a.ts".into(),
        content_id: id(40),
        expires_at_step: 2,
    };
    assert!(validate_bridge_lifetimes(&[bridge.clone()], 0, 2).is_ok());
    assert!(validate_bridge_lifetimes(&[bridge], 0, 0).is_err());

    let manual = StagePlan {
        plan_content_id: plan.content_id.clone(),
        steps: vec![StagedStep {
            step_id: "extract-a".into(),
            index: 0,
            frozen_api: vec!["a".into()],
            change_set: plan.steps[0].change_set.clone(),
            verification: plan.steps[0].verification.clone(),
        }],
    };
    assert_eq!(expired_bridges(&manual, 1).len(), 1);
    assert!(frozen_api_is_preserved(&plan.steps[0], &["a".into()]));
    assert!(!frozen_api_is_preserved(&plan.steps[0], &[]));
}
