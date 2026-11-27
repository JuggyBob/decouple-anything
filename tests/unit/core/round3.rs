#![forbid(unsafe_code)]

//! BUG-012 round-2 final reachable branches from uncovered-lines.json.

use crate::contracts::Confidence;
use crate::contracts::envelope::Layer;
use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::PerfVerdict;
use crate::model::common::PerfMethod;
use crate::model::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, PerfReport, UPPER_EQUIVALENCE_BOUND,
    WorkloadReport, required_fields_present,
};
use crate::model::plan::{ChangeSet, FileWrite};
use crate::seams::error::SeamError;
use crate::seams::model::{
    Confidence as SeamConfidence, EdgeKind as SeamEdgeKind, EdgeView, FileEntryView, GraphView,
    MetricsView, MonolithView, NodeKind as SeamNodeKind, NodeView, SpanView,
};
use crate::seams::build_plan;

fn id(value: u8) -> ContentId {
    ContentId::new(format!("sha256:{}", format!("{value:02x}").repeat(32))).unwrap()
}

#[test]
fn valid_delete_path_continues_change_set_validation() {
    let change_set = ChangeSet {
        content_id: id(1),
        writes: vec![FileWrite { path: "src/a.ts".into(), content_id: id(2), mode: "644".into() }],
        deletes: vec!["old/a.ts".into()],
        symlinks: vec![],
        bridges: vec![],
    };
    assert_eq!(change_set.validate(), Ok(()));
}

#[test]
fn perf_report_rejects_invalid_honesty_and_non_array_workloads() {
    let workload = WorkloadReport {
        workload_id: "bench-a".into(), paired_log_ratios: vec![0.0; 10], mean_log_ratio: 0.0,
        difference_p_value: 0.5, tost_lower_p_value: 0.01, tost_upper_p_value: 0.01,
        ci95_lower: -0.01, ci95_upper: 0.01, cv: 0.01, holm_adjusted_alpha: 0.05,
        bootstrap_seed: 3, method: PerfMethod::PairedTostBlockBootstrap,
        fingerprint_drift: false, reason_codes: vec![],
    };
    let mut report = PerfReport {
        contract_version: "v1.0.0".into(), content_id: id(3), baseline_content_id: id(4),
        previous_content_id: id(5), layer: Layer::Perf, verdict: PerfVerdict::Unchanged, exit_code: 0,
        candidate_fingerprint: crate::model::perf::Fingerprint {
            workload: id(6), binary: id(7), environment: id(8), toolchain: id(9), os: id(10), cpu: id(11),
        },
        alpha: ALPHA, holm_across_workloads: true,
        lower_equivalence_bound: LOWER_EQUIVALENCE_BOUND,
        upper_equivalence_bound: UPPER_EQUIVALENCE_BOUND, hard_upper_ci_cap: HARD_UPPER_CI_CAP,
        workloads: vec![workload], reason_codes: vec![],
        honesty: crate::model::PerfHonestyScope::new(1).unwrap(), unverified: vec![],
    };
    assert_eq!(report.validate(), Ok(()));
    report.honesty.scope = "same on 1 recorded cases, not globally".into();
    assert!(matches!(report.validate(), Err(crate::model::error::ModelError::Honesty(_))));

    let value = serde_json::json!({
        "contractVersion": "v1.0.0", "contentId": "x", "baselineContentId": "x",
        "previousContentId": "x", "layer": "perf", "verdict": "UNCHANGED", "exitCode": 0,
        "candidateFingerprint": {}, "alpha": 0.05, "holmAcrossWorkloads": true,
        "lowerEquivalenceBound": -0.05, "upperEquivalenceBound": 0.05, "hardUpperCiCap": 0.1,
        "reasonCodes": [], "honesty": {"scope": "s", "recordedWorkloads": 1}, "unverified": [],
        "workloads": "not-an-array"
    });
    assert!(!required_fields_present(&value));
}

#[test]
fn seams_plan_rejects_edge_with_missing_source_endpoint() {
    let graph = GraphView {
        contract_version: "v1.0.0".into(), content_id: super::cid_a(),
        input_content_id: super::cid_b(), previous_content_id: (),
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
        edges: vec![EdgeView {
            from: "missing".into(), to: "a".into(), kind: SeamEdgeKind::Call, runtime: true,
            evidence_id: super::cid_d(), confidence: SeamConfidence::High,
        }],
        sccs: vec![vec!["a".into()]],
        metrics: MetricsView { node_count: 1, edge_count: 1, runtime_edge_count: 1, type_only_edge_count: 0, scc_count: 1, cycle_edge_count: 0 },
    };
    assert_eq!(build_plan(&graph), Err(SeamError::MissingNode("missing".into())));
    let _ = Confidence::High;
}
