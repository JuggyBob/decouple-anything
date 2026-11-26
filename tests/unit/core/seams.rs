#![forbid(unsafe_code)]

//! Deterministic seam scoring and canonical staged plan generation.

use crate::seams::model::{
    Confidence, EdgeKind, EdgeView, FileEntryView, GraphView, MetricsView, MonolithView, NodeKind,
    NodeView, SpanView,
};
use crate::seams::{
    CONTRACT_VERSION, CONTRIBUTION_NAMES, FROZEN_PUBLIC_API, SCORE_MILLIS_MAX, SCORE_WEIGHTS,
    VERIFICATION_PROGRAM, build_plan, contributions_text, format_score, format_score_millis,
    graph_content_id, is_content_id, plan_from_json, plan_to_json, score_graph, step_id_for,
    validate_plan,
};

fn node(node_id: &str, path: &str) -> NodeView {
    NodeView {
        id: node_id.to_owned(),
        path: path.to_owned(),
        symbol: node_id.to_owned(),
        kind: NodeKind::Module,
        span: SpanView {
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 1,
            start_byte: 0,
            end_byte: 0,
        },
        exports: vec!["exported".to_owned()],
    }
}

fn graph() -> GraphView {
    let mut view = GraphView {
        contract_version: "v1.0.0".to_owned(),
        content_id: super::cid_a(),
        input_content_id: super::cid_b(),
        previous_content_id: (),
        monolith: MonolithView {
            files: vec![
                FileEntryView {
                    path: "src/a.ts".to_owned(),
                    content_id: super::cid_c(),
                    language: "typescript".to_owned(),
                },
                FileEntryView {
                    path: "src/b.ts".to_owned(),
                    content_id: super::cid_d(),
                    language: "typescript".to_owned(),
                },
            ],
            languages: vec!["typescript".to_owned()],
        },
        nodes: vec![node("a", "src/a.ts"), node("b", "src/b.ts")],
        edges: vec![EdgeView {
            from: "a".to_owned(),
            to: "b".to_owned(),
            kind: EdgeKind::Call,
            runtime: true,
            evidence_id: super::cid(0x55),
            confidence: Confidence::High,
        }],
        sccs: vec![vec!["a".to_owned()], vec!["b".to_owned()]],
        metrics: MetricsView {
            node_count: 2,
            edge_count: 1,
            runtime_edge_count: 1,
            type_only_edge_count: 0,
            scc_count: 2,
            cycle_edge_count: 0,
        },
    };
    view.content_id = graph_content_id(&view);
    view
}

#[test]
fn frozen_scoring_constants_and_public_api_are_stable() {
    assert_eq!(CONTRACT_VERSION, "v1.0.0");
    assert_eq!(SCORE_MILLIS_MAX, 1_000);
    assert_eq!(SCORE_WEIGHTS.fan_in, 100);
    assert_eq!(SCORE_WEIGHTS.fan_out, 100);
    assert_eq!(SCORE_WEIGHTS.runtime, 120);
    assert_eq!(SCORE_WEIGHTS.cross_file, 80);
    assert_eq!(SCORE_WEIGHTS.type_only, 20);
    assert_eq!(SCORE_WEIGHTS.confidence, 10);
    assert_eq!(SCORE_WEIGHTS.scc, 60);
    assert_eq!(CONTRIBUTION_NAMES, SCORE_WEIGHTS.contribution_names());
    for expected in [
        "seams::build_plan",
        "seams::score_graph",
        "seams::validate_plan",
        "seams::plan_from_json",
        "seams::plan_to_json",
        "seams::FROZEN_PUBLIC_API",
    ] {
        assert!(FROZEN_PUBLIC_API.contains(&expected), "missing frozen API {expected}");
    }
    assert!(VERIFICATION_PROGRAM.starts_with("A:/"));
    assert!(VERIFICATION_PROGRAM.ends_with("decouple-anything.exe"));
}

#[test]
fn score_text_and_step_ids_are_canonical() {
    assert_eq!(format_score(0.42), "0.42");
    assert_eq!(format_score(1.5), "1");
    assert_eq!(format_score(-0.2), "0");
    assert_eq!(format_score(f64::NAN), "0");
    assert_eq!(format_score_millis(1_000), "1");
    assert_eq!(format_score_millis(310), "0.31");
    assert_eq!(format_score_millis(5), "0.005");
    assert_eq!(format_score_millis(0), "0");
    assert_eq!(step_id_for("src/a.ts"), "extract-src-a-ts");
    assert_eq!(step_id_for("A::B"), "extract-a-b");
    assert_eq!(step_id_for("***"), "extract");
    assert_eq!(step_id_for("a--b"), "extract-a-b");
}

#[test]
fn score_graph_records_all_contributions_and_total_order() {
    let candidates = score_graph(&graph());
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].node_id, "a");
    assert_eq!(candidates[1].node_id, "b");
    assert_eq!(candidates[0].step_id, "extract-a");
    assert_eq!(candidates[0].score_millis, 330);
    assert_eq!(candidates[1].score_millis, 330);
    let names: Vec<&str> = candidates[0]
        .contributions
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    assert_eq!(names, CONTRIBUTION_NAMES);
    assert_eq!(candidates[0].contributions[0].raw, 0); // fanIn
    assert_eq!(candidates[0].contributions[1].raw, 1); // fanOut
    assert_eq!(candidates[0].contributions[2].raw, 1); // runtime
    assert_eq!(candidates[0].contributions[3].raw, 1); // crossFile
    assert_eq!(candidates[0].contributions[5].raw, 3); // confidence (high)
    assert_eq!(candidates[0].contributions[5].value, 30);
    assert_eq!(
        candidates[0].contributions.iter().map(|item| item.value).sum::<u32>(),
        330
    );

    let text = contributions_text(&candidates[0]);
    assert!(text.contains("Deterministic seam for a with contributions:"));
    assert!(text.contains("fanIn=0"));
    assert!(text.contains("runtime=120"));
    assert!(text.ends_with("scoreMillis=330."));
}

#[test]
fn build_plan_is_deterministic_and_passes_total_validation() {
    let graph = graph();
    let plan = build_plan(&graph).expect("build plan");
    assert_eq!(validate_plan(&plan), Ok(()));
    assert_eq!(plan.contract_version, "v1.0.0");
    assert_eq!(plan.graph_content_id, graph.content_id);
    assert_eq!(plan.previous_content_id, ());
    assert_eq!(plan.steps.len(), 2);
    assert_eq!(plan.steps[0].index, 0);
    assert_eq!(plan.steps[1].index, 1);
    assert_eq!(plan.steps[0].step_id, "extract-a");
    assert_eq!(plan.steps[1].step_id, "extract-b");
    assert!(is_content_id(&plan.content_id));

    for step in &plan.steps {
        assert!(is_content_id(&step.change_set.content_id));
        assert!(is_content_id(&step.rollback.pre_state_manifest_content_id));
        assert!(step.rollback.byte_exact && step.rollback.global_promotion_lock);
        assert!(step.verification.parity_precheck);
        assert!(step.verification.parity_postcheck);
        assert!(step.verification.perf_compare);
        for command in &step.verification.commands {
            assert!(command.program.starts_with("A:/"));
            assert!(command.program.ends_with("decouple-anything.exe"));
        }
        let args: Vec<&String> = step.verification.commands.iter().map(|c| &c.args[0]).collect();
        let mut sorted = args.clone();
        sorted.sort();
        assert_eq!(args, sorted);
        assert!(step.frozen_api.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(step.input_node_ids.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    assert_eq!(plan, build_plan(&graph).expect("rebuild plan"));
    let from_json = plan_from_json(serde_json::to_value(&graph).unwrap()).expect("from json");
    assert_eq!(from_json, plan);
    assert_eq!(
        serde_json::from_value::<crate::seams::model::SeamPlan>(plan_to_json(&plan).unwrap()).unwrap(),
        plan
    );
}

#[test]
fn plan_hash_view_excludes_the_plan_content_id() {
    let plan = build_plan(&graph()).unwrap();
    let view = crate::seams::plan_hash_view(&plan);
    let bytes = crate::seams::canonicalize(&view);
    let canonical = String::from_utf8(bytes).expect("canonical JSON is UTF-8");
    assert_eq!(crate::seams::content_id(&view), plan.content_id);
    assert!(!canonical.contains(&plan.content_id));
    assert!(canonical.contains("\"kind\":\"SeamPlan\""));
}

#[test]
fn build_plan_fails_closed_on_bad_graphs() {
    let mut bad = graph();
    bad.contract_version = "v0.9.0".into();
    assert!(build_plan(&bad).is_err());

    let mut bad = graph();
    bad.content_id = "not-a-content-id".into();
    assert!(build_plan(&bad).is_err());

    let mut bad = graph();
    bad.nodes.clear();
    assert!(build_plan(&bad).is_err());

    let mut bad = graph();
    bad.edges[0].to = "missing".into();
    assert!(build_plan(&bad).is_err());

    let mut bad = graph();
    bad.monolith.files.clear();
    assert!(build_plan(&bad).is_err());

    let mut bad = graph();
    bad.monolith.files[0].content_id = "sha256:ZZ".into();
    assert!(build_plan(&bad).is_err());
}

#[test]
fn validate_plan_rejects_every_tampering_form() {
    let plan = build_plan(&graph()).unwrap();

    let mut bad = plan.clone();
    bad.contract_version = "v0.9.0".into();
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.content_id = super::cid_a();
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps.clear();
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps[0].index = 7;
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps[1].step_id = bad.steps[0].step_id.clone();
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps[0].seam_score = 1.2;
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps[0].title.clear();
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps[0].frozen_api = vec!["z".into(), "a".into()];
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan.clone();
    bad.steps[0].change_set.content_id = super::cid_a();
    assert!(validate_plan(&bad).is_err());

    let mut bad = plan;
    bad.steps[0].rollback.global_promotion_lock = false;
    assert!(validate_plan(&bad).is_err());
}

#[test]
fn content_ids_and_input_views_are_strict() {
    assert!(is_content_id(&super::cid_a()));
    for bad in [
        "sha256:ABCDEF",
        "sha256:gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
        "",
    ] {
        assert!(!is_content_id(bad), "accepted {bad:?}");
    }

    let value = serde_json::to_value(graph()).unwrap();
    assert!(plan_from_json(value.clone()).is_ok());
    let mut unknown = value.clone();
    unknown["extraField"] = serde_json::json!(1);
    assert!(plan_from_json(unknown).is_err());
    let mut unknown_edge = value;
    unknown_edge["edges"][0]["extraField"] = serde_json::json!(1);
    assert!(plan_from_json(unknown_edge).is_err());
}
