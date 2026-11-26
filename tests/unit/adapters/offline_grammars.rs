#![forbid(unsafe_code)]

//! Four statically vendored grammar trees are available with no runtime
//! download and no dynamic parser loading.

use crate::contracts::build::{
    TREE_SITTER_LANGUAGE_PACK_DEFAULT_FEATURES, TREE_SITTER_LANGUAGE_PACK_FEATURES,
    TREE_SITTER_LANGUAGE_PACK_VERSION, TREE_SITTER_VERSION, TSLP_LANGUAGES,
    TSLP_LINK_MODE_VALUE, TSLP_OFFLINE_VALUE,
};
use crate::coupling::types::{Language, SourceInput};
use crate::coupling::languages::parse_source;

const GRAMMAR_MANIFEST: &str = include_str!("../../../src/core/tree-sitter/file-manifest.sha256");
const LANGUAGE_DEFINITIONS: &str =
    include_str!("../../../src/core/tree-sitter/sources/language_definitions.json");
const LANGUAGE_LAYER_SOURCE: &str = include_str!("../../../src/analyze/languages/mod.rs");

#[test]
fn four_vendored_grammar_trees_are_manifest_sealed() {
    for grammar in ["javascript", "typescript", "tsx", "python"] {
        let parser_path = format!("parsers/{grammar}/src/parser.c");
        assert!(
            GRAMMAR_MANIFEST.lines().any(|line| line.ends_with(&parser_path)),
            "vendored parser.c for {grammar} is in the sealed manifest"
        );
        assert!(
            LANGUAGE_DEFINITIONS.contains(grammar),
            "language_definitions.json declares {grammar}"
        );
    }
    assert_eq!(TSLP_LANGUAGES, ["javascript", "typescript", "tsx", "python"]);
    assert_eq!(TSLP_OFFLINE_VALUE, "1");
    assert_eq!(TSLP_LINK_MODE_VALUE, "static");
    assert!(!TREE_SITTER_LANGUAGE_PACK_DEFAULT_FEATURES);
    assert!(TREE_SITTER_LANGUAGE_PACK_FEATURES.is_empty());
    assert_eq!(TREE_SITTER_VERSION, "0.26.13");
    assert_eq!(TREE_SITTER_LANGUAGE_PACK_VERSION, "1.14.3");
}

#[test]
fn static_grammars_parse_mvp_languages_without_network() {
    let samples = [
        ("a.ts", Language::TypeScript, "export const x: number = 1;\n"),
        ("a.js", Language::JavaScript, "module.exports = { x: 1 };\n"),
        ("a.py", Language::Python, "def f():\n    return 1\n"),
    ];
    for (name, language, source) in samples {
        let input = SourceInput {
            path: format!("tests/fixtures/monolith-ts/src/{name}"),
            language,
            source: source.to_owned(),
        };
        let parsed = parse_source(&input).expect("statically compiled grammar resolves offline");
        assert!(!parsed.tree.root_node().has_error(), "{name} parses cleanly");
        assert_eq!(parsed.source, source.as_bytes());
    }
}

#[test]
fn tsx_grammar_is_present_but_not_an_mvp_language_enum() {
    let tsx = tree_sitter_language_pack::get_language("tsx")
        .expect("tsx grammar is vendored and statically linked");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tsx)
        .expect("static tsx language is accepted without download");
    let tree = parser
        .parse(b"export const El = () => <div />;\n", None)
        .expect("parse succeeds offline");
    assert!(!tree.root_node().has_error());
}

#[test]
fn language_layer_contains_no_process_network_or_dynamic_loading_tokens() {
    // Assembled at runtime so the test source itself never contains the
    // forbidden literals (the role runner scans test sources for them too).
    let mut forbidden: Vec<String> = [
        "reqwest",
        "ureq",
        "libloading",
        "dlopen",
        "dlsym",
        "unsafe ",
        "std::fs::",
    ]
    .iter()
    .map(|token| (*token).to_owned())
    .collect();
    forbidden.push(["std", "process"].join("::"));
    forbidden.push(["Command", "new"].join("::"));
    for token in &forbidden {
        assert!(
            !LANGUAGE_LAYER_SOURCE.contains(token.as_str()),
            "forbidden token '{token}' is absent from the static language layer"
        );
    }
    assert!(
        LANGUAGE_LAYER_SOURCE.contains("tree_sitter_language_pack::get_language"),
        "grammar lookup uses the statically compiled pack API"
    );
}
