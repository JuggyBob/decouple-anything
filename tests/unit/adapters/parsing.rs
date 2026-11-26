#![forbid(unsafe_code)]

//! Static TS/JS and Python parsing checks driven only by W1a fixture bytes.
//!
//! The fixture manifest is the authoritative typed-fact record; the analyzer
//! is exercised as an independent implementation over the same bytes.

use crate::coupling::languages::{SymbolIndex, parse_source};
use crate::coupling::types::{AnalysisOptions, Language, SourceInput};
use crate::coupling::{analyze, canonical_json, population_counts};
use crate::model::common::EdgeKind;

const MANIFEST_JSON: &str = include_str!("../../../tests/fixtures/manifest.json");

const TS_SOURCES: [(&str, Language, &str); 7] = [
    (
        "cart.ts",
        Language::TypeScript,
        include_str!("../../../tests/fixtures/monolith-ts/src/cart.ts"),
    ),
    (
        "checkout.ts",
        Language::TypeScript,
        include_str!("../../../tests/fixtures/monolith-ts/src/checkout.ts"),
    ),
    (
        "index.ts",
        Language::TypeScript,
        include_str!("../../../tests/fixtures/monolith-ts/src/index.ts"),
    ),
    (
        "legacy.js",
        Language::JavaScript,
        include_str!("../../../tests/fixtures/monolith-ts/src/legacy.js"),
    ),
    (
        "logger.ts",
        Language::TypeScript,
        include_str!("../../../tests/fixtures/monolith-ts/src/logger.ts"),
    ),
    (
        "pricing.ts",
        Language::TypeScript,
        include_str!("../../../tests/fixtures/monolith-ts/src/pricing.ts"),
    ),
    (
        "types.ts",
        Language::TypeScript,
        include_str!("../../../tests/fixtures/monolith-ts/src/types.ts"),
    ),
];

const PY_SOURCES: [(&str, &str); 8] = [
    (
        "__init__.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/__init__.py"),
    ),
    (
        "__main__.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/__main__.py"),
    ),
    (
        "cart.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/cart.py"),
    ),
    (
        "checkout.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/checkout.py"),
    ),
    (
        "logging_util.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/logging_util.py"),
    ),
    (
        "pricing.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/pricing.py"),
    ),
    (
        "registry.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/registry.py"),
    ),
    (
        "types.py",
        include_str!("../../../tests/fixtures/monolith-python/src/monolith/types.py"),
    ),
];

fn ts_inputs() -> Vec<SourceInput> {
    TS_SOURCES
        .iter()
        .map(|(name, language, source)| SourceInput {
            path: format!("tests/fixtures/monolith-ts/src/{name}"),
            language: *language,
            source: (*source).to_owned(),
        })
        .collect()
}

fn py_inputs() -> Vec<SourceInput> {
    PY_SOURCES
        .iter()
        .map(|(name, source)| SourceInput {
            path: format!("tests/fixtures/monolith-python/src/monolith/{name}"),
            language: Language::Python,
            source: (*source).to_owned(),
        })
        .collect()
}

fn manifest() -> serde_json::Value {
    serde_json::from_str(MANIFEST_JSON).expect("W1a manifest is valid JSON")
}

fn scoped_cases() -> Vec<serde_json::Value> {
    manifest()["cases"]
        .as_array()
        .expect("cases is an array")
        .iter()
        .filter(|case| case["inScopeG1G4"] == true)
        .cloned()
        .collect()
}

#[test]
fn manifest_typed_edge_counts_classes_and_seeds_are_consistent() {
    let cases = scoped_cases();
    assert_eq!(cases.len(), 3, "ts-mvp-001, js-mvp-001, py-mvp-001");
    assert_eq!(manifest()["seed"].as_str(), Some("decouple-w1a-fixtures-v1"));

    for case in cases {
        let expected = &case["expected"];
        let edges = expected["edges"].as_array().expect("edges array");
        let total = edges.len() as u64;
        let runtime = edges
            .iter()
            .filter(|edge| edge["runtime"] == true)
            .count() as u64;
        let type_only = edges
            .iter()
            .filter(|edge| edge["kind"] == "type-only")
            .count() as u64;

        assert_eq!(expected["edgeCount"].as_u64(), Some(total), "{}", case["id"]);
        assert_eq!(expected["runtimeEdgeCount"].as_u64(), Some(runtime));
        assert_eq!(expected["typeOnlyEdgeCount"].as_u64(), Some(type_only));
        assert_eq!(runtime + type_only, total, "edge classes partition the set");
        assert!(
            edges.iter().all(|edge| {
                let kind = edge["kind"].as_str().unwrap_or_default();
                let is_runtime = edge["runtime"].as_bool().unwrap_or(true);
                (kind == "type-only") == !is_runtime
            }),
            "type-only is exactly the non-runtime edge class"
        );
        assert_eq!(
            expected["nodeCount"].as_u64(),
            Some(expected["nodes"].as_array().unwrap().len() as u64)
        );
        assert_eq!(
            expected["sccCount"].as_u64(),
            Some(expected["sccs"].as_array().unwrap().len() as u64)
        );
        let expected_cycle = if case["id"] == "js-mvp-001" { 0 } else { 2 };
        assert_eq!(
            expected["cycleEdgeCount"].as_u64(),
            Some(expected_cycle),
            "TS and Python share exactly one cart<->pricing cycle; JS has none"
        );
        let seeds = expected["sccs"].as_array().expect("sccs array");
        if expected_cycle > 0 {
            assert_eq!(seeds.len(), 1);
            assert_eq!(seeds[0].as_array().unwrap().len(), 2);
        } else {
            assert!(seeds.is_empty());
        }
    }
}

#[test]
fn manifest_v2_fixtures_are_excluded_from_g1_g4() {
    let manifest = manifest();
    let excluded = manifest["v2Excluded"].as_array().expect("v2Excluded array");
    assert_eq!(excluded.len(), 2);
    assert!(excluded.iter().any(|id| id == "go-v2-001"));
    assert!(excluded.iter().any(|id| id == "rust-v2-001"));
    let cases = manifest["cases"].as_array().expect("cases array");
    for case in cases.iter().filter(|case| !case["inScopeG1G4"].as_bool().unwrap_or(true)) {
        assert!(case["excludedFrom"].as_str().unwrap_or_default().contains("G1-G4"));
    }
}

#[test]
fn ts_fixture_parses_without_execution_and_yields_valid_canonical_graph() {
    let result = analyze(&ts_inputs()).expect("static analysis of fixture bytes");
    // BUG-005 rerun: the full ts-mvp-001 fixture (including the explicit-
    // extension ./legacy.js import) must produce a canonical graph that
    // validates, resolves that module, and never emits a dot-segment path.
    assert!(
        result.graph.validate().is_ok(),
        "full TS fixture graph satisfies its schema: {:?}",
        result.graph.validate()
    );
    assert!(result.graph.content_id_is_valid(), "content id matches graph bytes");
    let legacy = "tests/fixtures/monolith-ts/src/legacy.js";
    assert!(
        result.graph.nodes.iter().any(|node| node.id == legacy),
        "./legacy.js resolves to the legacy.js module node"
    );
    assert!(
        !result
            .graph
            .nodes
            .iter()
            .any(|node| node.id.starts_with("unresolved::./")),
        "no synthetic unresolved node for an explicit-extension import"
    );
    assert!(
        result.graph.edges.iter().any(|edge| {
            edge.from == "tests/fixtures/monolith-ts/src/index.ts" && edge.to == legacy
        }),
        "index.ts reaches legacy.js through a resolved module edge"
    );
    for node in &result.graph.nodes {
        assert!(
            node.path.split('/').all(|segment| segment != "." && segment != ".."),
            "node path has no dot segment: {}",
            node.path
        );
    }
    assert_eq!(result.graph.contract_version, "v1.0.0");
    assert_eq!(result.graph.monolith.files.len(), TS_SOURCES.len());
    assert!(result.diagnostics.iter().all(|d| !d.truncated || result.truncated));
    let json = canonical_json(&result).expect("RFC 8785 JCS graph serialization");
    assert!(json.starts_with('{') && json.ends_with('}'));
    assert_eq!(json, canonical_json(&result).expect("deterministic JCS"));
}

#[test]
fn py_fixture_parses_without_execution_and_yields_valid_canonical_graph() {
    let result = analyze(&py_inputs()).expect("static analysis of fixture bytes");
    assert!(result.graph.validate().is_ok());
    assert!(result.graph.content_id_is_valid());
    assert_eq!(result.graph.monolith.files.len(), PY_SOURCES.len());
    assert!(result.graph.monolith.languages.iter().all(|l| l.as_str() == "python"));
}

#[test]
fn runtime_and_type_only_edge_populations_are_separated() {
    for inputs in [ts_inputs(), py_inputs()] {
        let result = analyze(&inputs).expect("analysis completes");
        let edges = &result.graph.edges;
        let runtime = edges.iter().filter(|edge| edge.runtime).count() as u64;
        let type_only = edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::TypeOnly)
            .count() as u64;

        assert_eq!(result.graph.metrics.edge_count, edges.len() as u64);
        assert_eq!(result.graph.metrics.runtime_edge_count, runtime);
        assert_eq!(result.graph.metrics.type_only_edge_count, type_only);
        assert!(
            edges
                .iter()
                .all(|edge| edge.kind != EdgeKind::TypeOnly || !edge.runtime),
            "a type-only edge is never a runtime edge"
        );
        assert!(type_only > 0, "both MVP fixtures contain type-only edges");
        assert!(runtime > 0, "both MVP fixtures contain runtime edges");

        // Exercise the explicit analysis-local population counter too.
        let first = parse_source(&inputs[0]).expect("statically compiled grammar");
        let (local_edges, _, _) = crate::coupling::languages::collect_edges(
            &first,
            &SymbolIndex::default(),
            &AnalysisOptions::default(),
        )
        .expect("edge extraction");
        let (total, local_runtime, local_type_only) = population_counts(&local_edges);
        assert_eq!(total as usize, local_edges.len());
        assert_eq!(local_runtime, local_edges.iter().filter(|e| e.runtime).count() as u64);
        assert_eq!(
            local_type_only,
            local_edges
                .iter()
                .filter(|e| e.kind == EdgeKind::TypeOnly)
                .count() as u64
        );
    }
}

#[test]
fn cart_pricing_is_the_runtime_cycle_seed_in_both_fixtures() {
    let cases = [
        (
            ts_inputs(),
            "tests/fixtures/monolith-ts/src/cart.ts",
            "tests/fixtures/monolith-ts/src/pricing.ts",
        ),
        (
            py_inputs(),
            "tests/fixtures/monolith-python/src/monolith/cart.py",
            "tests/fixtures/monolith-python/src/monolith/pricing.py",
        ),
    ];
    for (inputs, cart, pricing) in cases {
        let result = analyze(&inputs).expect("analysis completes");
        assert!(
            result.graph.sccs.iter().any(|component| {
                component.len() > 1
                    && component.iter().any(|node| node == cart)
                    && component.iter().any(|node| node == pricing)
            }),
            "the only multi-node runtime SCC is cart<->pricing"
        );
        assert!(
            result.graph.sccs.windows(2).all(|pair| pair[0] < pair[1]),
            "SCCs are sorted"
        );
        assert_eq!(
            result.graph.metrics.scc_count as usize,
            result.graph.sccs.len()
        );
        let cycle_edges = result
            .graph
            .edges
            .iter()
            .filter(|edge| {
                result.graph.sccs.iter().any(|component| {
                    component.len() > 1
                        && component.contains(&edge.from)
                        && component.contains(&edge.to)
                })
            })
            .count() as u64;
        assert_eq!(result.graph.metrics.cycle_edge_count, cycle_edges);
        assert!(
            result
                .feedback_arcs
                .windows(2)
                .all(|pair| pair[0].label <= pair[1].label),
            "labelled feedback arcs are sorted"
        );
    }
}

#[test]
fn analysis_is_byte_deterministic_across_replays() {
    let a = analyze(&ts_inputs()).expect("first replay");
    let b = analyze(&ts_inputs()).expect("second replay");
    assert_eq!(a.graph.content_id, b.graph.content_id);
    assert_eq!(canonical_json(&a).expect("first JCS"), canonical_json(&b).expect("second JCS"));
    assert_eq!(a.metrics.canonical, b.metrics.canonical);
}
