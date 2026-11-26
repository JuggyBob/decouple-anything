#![forbid(unsafe_code)]

//! Pure validation invariants: relative paths, closed vocabularies, sorted
//! collections and every canonical model stage.

use crate::contracts::envelope::Layer;
use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::{HonestyScope, PerfHonestyScope, UnverifiedCase};
use crate::contracts::status::{Confidence, PerfVerdict};
use crate::model::common::{
    EdgeKind, EffectKind, Language, NodeKind, PerfMethod, Split, SurvivorClass,
    normalize_reason_codes, reason_codes_are_canonical,
};
use crate::model::coupling::{CouplingGraph, Edge, FileEntry, Metrics, MonolithManifest, Node, Span};
use crate::model::error::ModelError;
use crate::model::manifest::{FileManifest, ManifestEntry, ManifestKind};
use crate::model::parity::{
    CaseRecord, Effect, MutationSummary, ParityLock, Survivor, ValueRecord,
};
use crate::model::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, PerfBaseline, PerfReport,
    PerfUnverified, Sample, Stats, UPPER_EQUIVALENCE_BOUND, WorkloadBaseline, WorkloadReport,
    bounds_are_canonical, expected_stats, required_fields_present, samples_after_warmup,
    stats_from_nanoseconds,
};
use crate::model::plan::{
    Bridge, ChangeSet, CommandSpec, FileWrite, Rollback, SeamPlan, StepContract, SymlinkWrite,
    Verification,
};
use crate::model::proof::{Proof, ProofEvidence};
use crate::model::validate::{
    is_nonnegative, is_probability, is_sorted_by, is_sorted_unique_by, is_sorted_unique_strings,
    is_unit_closed, is_valid_case_id, is_valid_kebab_id, is_valid_mode, is_valid_node_id,
    is_valid_reason_code, is_valid_relative_path, is_valid_sample_id, nearest_rank,
};

fn id(value: &str) -> ContentId {
    ContentId::new(value).expect("valid content id")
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

fn valid_graph() -> CouplingGraph {
    let nodes = vec![Node {
        id: "a".to_owned(),
        path: "src/a.ts".to_owned(),
        symbol: "a".to_owned(),
        kind: NodeKind::Module,
        span: span(),
        exports: vec![],
    }];
    let edges: Vec<Edge> = Vec::new();
    let sccs = vec![vec!["a".to_owned()]];
    let metrics = Metrics::from_graph_parts(&nodes, &edges, &sccs);
    CouplingGraph {
        contract_version: "v1.0.0".to_owned(),
        content_id: id(&super::cid_a()),
        input_content_id: id(&super::cid_b()),
        previous_content_id: None,
        monolith: MonolithManifest {
            files: vec![FileEntry {
                path: "src/a.ts".to_owned(),
                content_id: id(&super::cid_c()),
                language: Language::TypeScript,
            }],
            languages: vec![Language::TypeScript],
        },
        nodes,
        edges,
        sccs,
        metrics,
    }
}

#[test]
fn relative_path_guard_rejects_every_escape_form() {
    assert!(is_valid_relative_path(".decouple/worktree"));
    assert!(is_valid_relative_path("src/core/o200k_base.tiktoken"));
    for bad in [
        "",
        "/etc/passwd",
        "a/../b",
        "..",
        "a/./b",
        "a//b",
        "C:\\secret",
        "\\\\?\\C:\\secret",
        "a:b",
        "CON.txt",
        "src/lpt9",
        "trailing.",
        "trailing ",
        "tab\tname",
        "a\u{007f}b",
    ] {
        assert!(!is_valid_relative_path(bad), "model guard accepted {bad:?}");
        assert!(
            crate::util::path::validate_relative_path(bad).is_err(),
            "util guard accepted {bad:?}"
        );
    }
    assert!(crate::util::path::validate_relative_path("state/data.json").is_ok());
    let too_long = "a".repeat(4097);
    assert!(!is_valid_relative_path(&too_long));
    assert_eq!(
        crate::util::path::validate_relative_path(&too_long),
        Err(crate::error::PathGuardError::TooLong)
    );
}

#[test]
fn closed_identifier_vocabularies_are_exact() {
    assert!(is_valid_node_id("a/b.c:d@e_f-0"));
    for bad in ["", "bad space", "bad!", &"x".repeat(257)] {
        assert!(!is_valid_node_id(bad), "accepted node id {bad:?}");
    }
    assert!(is_valid_kebab_id("extract-app-run"));
    assert!(is_valid_kebab_id("a1-b2"));
    for bad in ["", "Upper", "1abc", "under_score"] {
        assert!(!is_valid_kebab_id(bad), "accepted kebab id {bad:?}");
    }
    assert!(is_valid_case_id("01"));
    assert!(is_valid_case_id("12"));
    for bad in ["1", "001", "1a", "ab", ""] {
        assert!(!is_valid_case_id(bad));
    }
    assert!(is_valid_sample_id("s:1.2-3_4"));
    assert!(!is_valid_sample_id(""));
    assert!(!is_valid_sample_id("bad/sample"));
    assert!(is_valid_mode("0700"));
    assert!(is_valid_mode("644"));
    for bad in ["07", "07000", "0888", "0777x", ""] {
        assert!(!is_valid_mode(bad));
    }
    assert!(is_valid_reason_code("GATE_OK"));
    assert!(is_valid_reason_code("A1_B2"));
    for bad in ["lower", "1BAD", "BAD-CODE", ""] {
        assert!(!is_valid_reason_code(bad));
    }
}

#[test]
fn sorting_probability_and_nearest_rank_helpers_are_total() {
    assert!(is_sorted_unique_by(&[1, 2, 3], |a, b| a.cmp(b)));
    assert!(!is_sorted_unique_by(&[1, 1], |a, b| a.cmp(b)));
    assert!(!is_sorted_unique_by(&[2, 1], |a, b| a.cmp(b)));
    assert!(is_sorted_by(&[1, 1, 2], |a, b| a.cmp(b)));
    assert!(!is_sorted_by(&[2, 1], |a, b| a.cmp(b)));
    assert!(is_sorted_unique_strings(&[]));
    assert!(is_sorted_unique_strings(&["a".into(), "b".into()]));
    assert!(!is_sorted_unique_strings(&["b".into(), "a".into()]));

    assert!(is_probability(0.0));
    assert!(is_probability(1.0));
    assert!(!is_probability(-0.1));
    assert!(!is_probability(1.1));
    assert!(!is_probability(f64::NAN));
    assert!(is_unit_closed(0.0));
    assert!(!is_unit_closed(f64::INFINITY));
    assert!(is_nonnegative(0.0));
    assert!(!is_nonnegative(-1.0));
    assert!(!is_nonnegative(f64::NAN));

    let samples: Vec<u64> = (1..=10).collect();
    assert_eq!(nearest_rank(&samples, 50), Some(5));
    assert_eq!(nearest_rank(&samples, 95), Some(10));
    assert_eq!(nearest_rank(&[5], 1), Some(5));
    assert_eq!(nearest_rank(&[], 50), None);
    assert_eq!(nearest_rank(&samples, 0), None);
    assert_eq!(nearest_rank(&samples, 101), None);
}

#[test]
fn closed_common_enums_have_exact_wire_names() {
    assert_eq!(Language::TypeScript.as_str(), "typescript");
    assert_eq!(Language::JavaScript.as_str(), "javascript");
    assert_eq!(Language::Python.as_str(), "python");
    assert_eq!(EdgeKind::SharedState.as_str(), "shared-state");
    assert_eq!(EdgeKind::TypeOnly.as_str(), "type-only");
    assert_eq!(EffectKind::NetworkDenied.as_str(), "network-denied");
    assert_eq!(Split::Holdout.as_str(), "holdout");
    assert_eq!(SurvivorClass::NotViable.as_str(), "not_viable");
    assert_eq!(PerfMethod::PairedTostBlockBootstrap.as_str(), "paired-tost-block-bootstrap");
    assert_eq!(
        normalize_reason_codes(vec![
            "Z".into(),
            "lowercase".into(),
            "A".into(),
            "A".into(),
            "BAD-CODE".into(),
        ]),
        vec!["A".to_owned(), "Z".to_owned()]
    );
    assert!(reason_codes_are_canonical(&["A".into(), "Z".into()]));
    assert!(!reason_codes_are_canonical(&["Z".into(), "A".into()]));
}

#[test]
fn coupling_graph_validation_is_strict_and_content_addressed() {
    let mut graph = valid_graph();
    assert_eq!(graph.validate(), Ok(()));

    graph.content_id = graph.compute_content_id().expect("content id");
    assert!(graph.content_id_is_valid());

    let mut bad = graph.clone();
    bad.contract_version = "v0.9.0".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("contractVersion")));

    let mut bad = graph.clone();
    bad.previous_content_id = Some(id(&super::cid_d()));
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("previousContentId")));

    let mut bad = graph.clone();
    bad.nodes.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("nodes")));

    let mut bad = graph.clone();
    bad.nodes[0].id = "bad id".into();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("node id or path")));

    let mut bad = graph.clone();
    bad.nodes[0].span.start_line = 0;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("span")));

    let mut bad = graph.clone();
    bad.sccs.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("metrics")));

    let mut bad = graph.clone();
    bad.metrics.node_count = 99;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("metrics")));

    let mut bad = graph.clone();
    bad.monolith.files.clear();
    assert_eq!(
        bad.validate(),
        Err(ModelError::InvalidStructure("monolith files or languages"))
    );
    assert!(graph.validate().is_ok());
}

#[test]
fn edge_ordering_and_evidence_limits_are_enforced() {
    let mut graph = valid_graph();
    let mk = |from: &str, to: &str, evidence: &str| Edge {
        from: from.to_owned(),
        to: to.to_owned(),
        kind: EdgeKind::Import,
        runtime: true,
        evidence_id: evidence.to_owned(),
        confidence: Confidence::High,
    };
    graph.nodes.push(Node {
        id: "b".to_owned(),
        path: "src/b.ts".to_owned(),
        symbol: "b".to_owned(),
        kind: NodeKind::Module,
        span: span(),
        exports: vec![],
    });
    graph.edges = vec![mk("b", "a", "e2"), mk("a", "b", "e1")];
    let metrics = Metrics::from_graph_parts(&graph.nodes, &graph.edges, &graph.sccs);
    graph.metrics = metrics;
    assert_eq!(
        graph.validate(),
        Err(ModelError::InvalidStructure("edges x-ordering"))
    );
    graph.edges.reverse();
    graph.metrics = Metrics::from_graph_parts(&graph.nodes, &graph.edges, &graph.sccs);
    assert_eq!(graph.validate(), Ok(()));

    graph.edges[0].evidence_id = "x".repeat(257);
    assert_eq!(graph.validate(), Err(ModelError::InvalidStructure("edge fields")));
}

#[test]
fn file_manifest_rejects_bad_entries_and_keeps_btree_order() {
    let entry = |kind: ManifestKind, target: Option<String>, bytes: u64| ManifestEntry {
        kind,
        content_id: id(&super::cid_a()),
        mode: "0700".to_owned(),
        bytes,
        target,
        redaction_codes: vec!["REDACTED".to_owned()],
    };
    let mut manifest = FileManifest {
        contract_version: "v1.0.0".to_owned(),
        content_id: id(&super::cid_a()),
        entries: std::collections::BTreeMap::from([
            ("b.ts".to_owned(), entry(ManifestKind::File, None, 10)),
            ("a.ts".to_owned(), entry(ManifestKind::File, None, 5)),
        ]),
    };
    assert_eq!(manifest.validate(), Ok(()));
    assert_eq!(
        manifest.sorted_paths().cloned().collect::<Vec<_>>(),
        vec!["a.ts".to_owned(), "b.ts".to_owned()]
    );
    manifest.content_id = manifest.compute_content_id().unwrap();
    assert!(manifest.content_id_is_valid());

    let mut bad = manifest.clone();
    bad.entries.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("manifest entries")));

    let mut bad = manifest.clone();
    bad.entries.insert(
        "CON".to_owned(),
        entry(ManifestKind::File, None, 1),
    );
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("manifest path")));

    let mut bad = manifest.clone();
    bad.entries.insert(
        "c.link".to_owned(),
        entry(ManifestKind::Symlink, Some("target".to_owned()), 1),
    );
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("symlink entry")));

    let mut bad = manifest.clone();
    bad.entries.insert(
        "d.bin".to_owned(),
        entry(ManifestKind::File, None, 8 * 1024 * 1024 + 1),
    );
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("manifest entry bytes")));
}

#[test]
fn parity_lock_tracks_stable_cases_and_weak_lock() {
    let case = |case_id: &str, stable: u8, excluded: bool| CaseRecord {
        case_id: case_id.to_owned(),
        split: Split::Train,
        language: Language::TypeScript,
        seed: 1,
        stable_case_count_contribution: stable,
        input_content_id: id(&super::cid_a()),
        expected_trace_content_id: id(&super::cid_a()),
        observed_trace_content_id: id(&super::cid_a()),
        stable_replays: 2,
        excluded,
    };
    let build = |kill_rate: f64, survivors: Vec<Survivor>| {
        let mut lock = ParityLock {
            contract_version: "v1.0.0".to_owned(),
            content_id: id(&super::cid_a()),
            graph_content_id: id(&super::cid_b()),
            plan_content_id: id(&super::cid_c()),
            previous_content_id: id(&super::cid_d()),
            pre_call_inputs: vec![ValueRecord {
                name: "arg".to_owned(),
                content_id: id(&super::cid_a()),
                redacted: true,
            }],
            post_call_arg_state: vec![],
            effects: vec![Effect {
                kind: EffectKind::Stdout,
                name: "out".to_owned(),
                content_id: id(&super::cid_b()),
            }],
            cases: vec![case("01", 1, false), case("02", 0, true)],
            mutation: MutationSummary {
                total: 10,
                killed: 9,
                survived: 1,
                timed_out: 0,
                not_viable: 0,
                equivalent: 0,
                kill_rate,
            },
            survivors,
            integrity_checksum: String::new(),
            honesty: HonestyScope::parity(1, vec![]).expect("honesty"),
            unverified: vec![UnverifiedCase {
                case_id: "02".to_owned(),
                reason: "flaky".to_owned(),
            }],
        };
        lock.integrity_checksum = lock.compute_integrity_checksum().unwrap();
        lock
    };

    let lock = build(0.9, vec![]);
    assert_eq!(lock.validate(), Ok(()));
    assert!(lock.integrity_is_valid());
    assert_eq!(lock.stable_case_count(), 1);
    assert!(!lock.is_weak_lock());

    assert!(build(0.89, vec![]).is_weak_lock());
    let unreviewed = Survivor {
        mutation_id: "m1".to_owned(),
        function_id: "f1".to_owned(),
        touched_function: true,
        reviewed: false,
        classification: SurvivorClass::Unreviewed,
    };
    assert!(build(0.9, vec![unreviewed]).is_weak_lock());
    let reviewed = Survivor {
        mutation_id: "m1".to_owned(),
        function_id: "f1".to_owned(),
        touched_function: true,
        reviewed: true,
        classification: SurvivorClass::Unreviewed,
    };
    assert!(!build(0.9, vec![reviewed]).is_weak_lock());
    let equivalent = Survivor {
        mutation_id: "m1".to_owned(),
        function_id: "f1".to_owned(),
        touched_function: true,
        reviewed: false,
        classification: SurvivorClass::Equivalent,
    };
    assert!(!build(0.9, vec![equivalent]).is_weak_lock());

    let mut bad = lock.clone();
    bad.honesty = HonestyScope::parity(2, vec![]).unwrap();
    bad.integrity_checksum = bad.compute_integrity_checksum().unwrap();
    assert!(matches!(bad.validate(), Err(ModelError::Honesty(_))));
}

fn fingerprint() -> crate::model::perf::Fingerprint {
    crate::model::perf::Fingerprint {
        workload: id(&super::cid_a()),
        binary: id(&super::cid_b()),
        environment: id(&super::cid_c()),
        toolchain: id(&super::cid_d()),
        os: id(&super::cid(0x55)),
        cpu: id(&super::cid(0x66)),
    }
}

fn samples() -> Vec<Sample> {
    let mut out = Vec::new();
    for block in 0..3u64 {
        for position in 0..4u8 {
            if out.len() >= 10 {
                break;
            }
            out.push(Sample {
                sample_id: format!("s-{block}-{position}"),
                block_index: block,
                position,
                nanoseconds: 100 + out.len() as u64,
            });
        }
    }
    out
}

#[test]
fn perf_baseline_requires_frozen_warmup_estimator_and_sorted_samples() {
    let samples = samples();
    let baseline = PerfBaseline {
        contract_version: "v1.0.0".to_owned(),
        content_id: id(&super::cid_a()),
        previous_content_id: None,
        workloads: vec![WorkloadBaseline {
            workload_id: "bench-a".to_owned(),
            fingerprint: fingerprint(),
            seed: 1,
            bootstrap_seed: 2,
            run_count: 10,
            warmup_count: 3,
            abba_blocks: 3,
            delay_milliseconds: 0,
            stats: expected_stats(&samples, 3),
            samples,
        }],
        default_warmup_count: 3,
        percentile_estimator: "nearest-rank".to_owned(),
    };
    assert_eq!(baseline.validate(), Ok(()));

    let mut bad = baseline.clone();
    bad.default_warmup_count = 2;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("defaultWarmupCount")));

    let mut bad = baseline.clone();
    bad.percentile_estimator = "mean".to_owned();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("percentileEstimator")));

    let mut bad = baseline.clone();
    bad.workloads[0].run_count = 9;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("runCount or abbaBlocks")));

    let mut bad = baseline.clone();
    bad.workloads[0].samples.reverse();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("samples x-ordering")));

    assert_eq!(samples_after_warmup(&baseline.workloads[0].samples, 3).len(), 7);
    assert_eq!(stats_from_nanoseconds(vec![]), None);
    assert_eq!(stats_from_nanoseconds(vec![5]), Some(Stats { p50: 5, p95: 5, p99: 5 }));
}

#[test]
fn perf_report_validates_bounds_counts_exit_and_required_fields() {
    let workload = WorkloadReport {
        workload_id: "bench-a".to_owned(),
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
    };
    let report = PerfReport {
        contract_version: "v1.0.0".to_owned(),
        content_id: id(&super::cid_a()),
        baseline_content_id: id(&super::cid_b()),
        previous_content_id: id(&super::cid_c()),
        layer: Layer::Perf,
        verdict: PerfVerdict::Unchanged,
        exit_code: 0,
        candidate_fingerprint: fingerprint(),
        alpha: ALPHA,
        holm_across_workloads: true,
        lower_equivalence_bound: LOWER_EQUIVALENCE_BOUND,
        upper_equivalence_bound: UPPER_EQUIVALENCE_BOUND,
        hard_upper_ci_cap: HARD_UPPER_CI_CAP,
        workloads: vec![workload.clone()],
        reason_codes: vec![],
        honesty: PerfHonestyScope::new(1).unwrap(),
        unverified: vec![],
    };
    assert_eq!(report.validate(), Ok(()));
    assert!(bounds_are_canonical(
        LOWER_EQUIVALENCE_BOUND,
        UPPER_EQUIVALENCE_BOUND,
        HARD_UPPER_CI_CAP
    ));
    assert!(!bounds_are_canonical(0.05, 0.05, 0.05));

    let value = serde_json::to_value(&report).expect("serialize perf report");
    assert!(required_fields_present(&value));
    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("hardUpperCiCap");
    assert!(!required_fields_present(&missing));
    let mut empty = value.clone();
    empty["workloads"] = serde_json::json!([]);
    assert!(!required_fields_present(&empty));
    assert!(!required_fields_present(&serde_json::json!([])));

    let mut bad = report.clone();
    bad.exit_code = 7;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("verdict/exitCode mismatch")));

    let mut bad = report.clone();
    bad.honesty = PerfHonestyScope::new(2).unwrap();
    assert!(matches!(bad.validate(), Err(ModelError::Honesty(_))));

    let mut bad = report.clone();
    bad.workloads[0].paired_log_ratios = vec![0.0; 9];
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("paired log ratios or CI")));

    let mut bad = report.clone();
    bad.unverified = vec![PerfUnverified {
        workload_id: "bench-a".to_owned(),
        reason: "missing".to_owned(),
    }];
    assert_eq!(report.validate(), Ok(()));
    assert!(bad.validate().is_ok());
}

#[test]
fn plan_stage_requires_absolute_argv_and_byte_exact_rollback() {
    let mut plan = valid_plan();
    assert_eq!(plan.validate(), Ok(()));
    plan.content_id = plan.compute_content_id().unwrap();
    assert!(plan.content_id_is_valid());

    let mut bad = plan.clone();
    bad.steps[0].verification.commands[0].program = "bash".to_owned();
    assert_eq!(
        bad.validate(),
        Err(ModelError::InvalidStructure("program must be an absolute path"))
    );

    let mut bad = plan.clone();
    bad.steps[0].rollback.byte_exact = false;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("rollback constants")));

    let mut bad = plan.clone();
    bad.steps[0].seam_score = 1.1;
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("seamScore")));

    let mut bad = plan.clone();
    bad.steps[0].frozen_api = vec!["z".to_owned(), "a".to_owned()];
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("frozenApi or inputNodeIds")));

    let mut bad = plan.clone();
    bad.steps.clear();
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("steps")));
}

fn valid_plan() -> SeamPlan {
    SeamPlan {
        contract_version: "v1.0.0".to_owned(),
        content_id: id(&super::cid_a()),
        graph_content_id: id(&super::cid_b()),
        previous_content_id: None,
        steps: vec![StepContract {
            step_id: "extract-a".to_owned(),
            index: 0,
            title: "Extract a".to_owned(),
            rationale: "visible contributions".to_owned(),
            seam_score: 0.42,
            frozen_api: vec!["a".to_owned()],
            input_node_ids: vec!["b".to_owned()],
            change_set: ChangeSet {
                content_id: id(&super::cid_c()),
                writes: vec![FileWrite {
                    path: "src/a.ts".to_owned(),
                    content_id: id(&super::cid_d()),
                    mode: "644".to_owned(),
                }],
                deletes: vec![],
                symlinks: vec![SymlinkWrite {
                    path: "bridges/a.ts".to_owned(),
                    target: "src/a.ts".to_owned(),
                }],
                bridges: vec![Bridge {
                    path: "bridges/a.ts".to_owned(),
                    target: "src/a.ts".to_owned(),
                    content_id: id(&super::cid(0x55)),
                    expires_at_step: 1,
                }],
            },
            verification: Verification {
                parity_precheck: true,
                parity_postcheck: true,
                perf_compare: true,
                commands: vec![CommandSpec {
                    program: "A:/ToolCache/target/decouple-anything/debug/decouple-anything.exe".to_owned(),
                    args: vec!["parity-check".to_owned()],
                }],
            },
            rollback: Rollback {
                pre_state_manifest_content_id: id(&super::cid(0x66)),
                byte_exact: true,
                global_promotion_lock: true,
            },
        }],
    }
}

#[test]
fn proof_stage_is_content_addressed_and_sorted() {
    let mut proof = Proof {
        contract_version: "v1.0.0".to_owned(),
        content_id: id(&super::cid_a()),
        baseline_content_id: id(&super::cid_b()),
        lock_content_id: id(&super::cid_c()),
        previous_content_id: None,
        gate_verdict: crate::contracts::status::GateVerdict::Pass,
        gate_content_id: id(&super::cid_d()),
        evidence: vec![ProofEvidence {
            name: "parity".to_owned(),
            content_id: id(&super::cid(0x55)),
            redacted: true,
        }],
        reason_codes: vec!["GATE_OK".to_owned()],
        honesty: crate::model::gate::GateHonesty::new(1, 1).unwrap(),
        unverified: vec![],
    };
    assert_eq!(proof.validate(), Ok(()));
    proof.content_id = proof.compute_content_id().unwrap();
    assert!(proof.content_id_is_valid());

    let mut bad = proof.clone();
    bad.reason_codes = vec!["lowercase".to_owned()];
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("reasonCodes")));

    let mut bad = proof;
    bad.evidence.push(ProofEvidence {
        name: "aaa".to_owned(),
        content_id: id(&super::cid(0x66)),
        redacted: true,
    });
    assert_eq!(bad.validate(), Err(ModelError::InvalidStructure("evidence x-ordering name")));
}

#[test]
fn public_model_structs_reject_unknown_json_fields() {
    macro_rules! rejects_unknown {
        ($value:expr, $ty:ty) => {{
            let mut v = serde_json::to_value(&$value).expect("serialize");
            v["unknownFieldForTest"] = serde_json::json!(1);
            assert!(
                serde_json::from_value::<$ty>(v).is_err(),
                concat!(stringify!($ty), " accepted an unknown field")
            );
        }};
    }
    rejects_unknown!(valid_graph(), CouplingGraph);
    rejects_unknown!(span(), Span);
    rejects_unknown!(valid_plan(), SeamPlan);
    rejects_unknown!(valid_plan().steps[0].clone(), StepContract);
    rejects_unknown!(valid_plan().steps[0].rollback.clone(), Rollback);
    rejects_unknown!(fingerprint(), crate::model::perf::Fingerprint);
    rejects_unknown!(Stats { p50: 1, p95: 2, p99: 3 }, Stats);
    rejects_unknown!(ValueRecord {
        name: "n".to_owned(),
        content_id: id(&super::cid_a()),
        redacted: true,
    }, ValueRecord);
    rejects_unknown!(
        ManifestEntry {
            kind: ManifestKind::File,
            content_id: id(&super::cid_a()),
            mode: "0644".to_owned(),
            bytes: 1,
            target: None,
            redaction_codes: vec![],
        },
        ManifestEntry
    );
}
