#![forbid(unsafe_code)]

//! Static tree-sitter parsing for TS/JS and Python. Source bytes are data only:
//! nothing in this module executes target code, downloads grammars, loads a
//! parser dynamically, or interprets text found in a repository.
//!
//! Verified APIs (docs.rs, accessed 2026-11-25):
//! - <https://docs.rs/tree-sitter/0.26.13/tree_sitter/struct.Parser.html>
//!   `Parser::new()`, `Parser::set_language(&Language) -> Result<(), LanguageError>`,
//!   `Parser::parse(impl AsRef<[u8]>, Option<&Tree>) -> Option<Tree>`.
//! - <https://docs.rs/tree-sitter/0.26.13/tree_sitter/struct.Node.html>
//!   `Node::kind`, `start_position`, `end_position`, `start_byte`, `end_byte`,
//!   `child_by_field_name`, `named_children`, `parent`, `utf8_text`, `to_sexp`.
//! - <https://docs.rs/crate/tree-sitter-language-pack/1.14.3/source/src/lib.rs>
//!   `pub use tree_sitter::Language` and
//!   `get_language(name: &str) -> Result<Language, Error>`; with the `download`
//!   feature disabled this resolves only statically compiled grammars.

pub mod javascript;
pub mod python;

use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::{Node, Parser, Tree, TreeCursor};

use crate::contracts::Confidence;
use crate::contracts::ContentId;
use crate::coupling::error::AnalysisError;
use crate::coupling::jcs::content_id;
use crate::coupling::types::{
    AnalysisOptions, Diagnostic, EdgeKind, EvidenceRef, InjectionSignal, SourceInput, TypedEdge,
};
use crate::model::common::Language as SupportedLanguage;
use crate::model::{Node as SymbolNode, Span};

/// A parsed but never executed source file. The tree borrows nothing from
/// callers: both source bytes and tree are owned here.
pub struct ParsedFile {
    pub path: String,
    pub language: SupportedLanguage,
    pub source: Vec<u8>,
    pub tree: Tree,
}

/// Global, deterministic lookup data for cross-file resolution. All keys and
/// values are derived from untrusted paths and are treated as opaque strings.
#[derive(Debug, Default)]
pub struct SymbolIndex {
    /// symbol name to sorted node ids
    pub by_name: BTreeMap<String, Vec<String>>,
    /// names declared as types
    pub types: BTreeSet<String>,
    /// importable module key to canonical file path
    pub modules: BTreeMap<String, String>,
}

impl SymbolIndex {
    fn first(&self, name: &str) -> Option<&str> {
        self.by_name
            .get(name)
            .and_then(|ids| ids.first())
            .map(String::as_str)
    }

    /// Resolve an import specifier relative to the importing path without
    /// touching the filesystem. `..` segments are normalized by dropping the
    /// preceding component; no path is ever opened.
    pub fn resolve_module(&self, from_path: &str, specifier: &str) -> Option<String> {
        let spec = specifier.trim().trim_start_matches('.');
        if spec.is_empty() {
            return None;
        }
        let base_dir = from_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        let mut segments: Vec<&str> = Vec::new();
        for part in base_dir.split('/').filter(|part| !part.is_empty()) {
            if part == ".." {
                segments.pop();
            } else {
                segments.push(part);
            }
        }
        for part in spec.split('/').filter(|part| !part.is_empty()) {
            match part {
                "." => {}
                ".." => {
                    segments.pop();
                }
                other => segments.push(other),
            }
        }
        let joined = segments.join("/");
        let candidates = [
            joined.clone(),
            format!("{joined}/index"),
            spec.trim_start_matches("./").to_owned(),
        ];
        for candidate in candidates {
            if let Some(path) = self.modules.get(&candidate) {
                return Some(path.clone());
            }
        }
        None
    }
}

/// Obtain a statically compiled grammar and parse source bytes. `get_language`
/// cannot reach the network in this build because `download` is disabled.
pub fn parse_source(input: &SourceInput) -> Result<ParsedFile, AnalysisError> {
    let language_name = input.language.as_str();
    let language = tree_sitter_language_pack::get_language(language_name).map_err(|error| {
        AnalysisError::ParserUnavailable(language_name.to_owned(), error.to_string())
    })?;
    let mut parser = Parser::new();
    parser.set_language(&language).map_err(|error| {
        AnalysisError::ParserUnavailable(language_name.to_owned(), error.to_string())
    })?;
    let tree = parser
        .parse(input.source.as_bytes(), None)
        .ok_or_else(|| AnalysisError::ParseFailed(input.path.clone()))?;
    Ok(ParsedFile {
        path: input.path.clone(),
        language: input.language,
        source: input.source.as_bytes().to_vec(),
        tree,
    })
}

pub(crate) fn span_of(node: &Node<'_>) -> Span {
    let start = node.start_position();
    let end = node.end_position();
    Span {
        start_line: start.row as u64 + 1,
        start_column: start.column as u64 + 1,
        end_line: end.row as u64 + 1,
        end_column: end.column as u64 + 1,
        start_byte: node.start_byte() as u64,
        end_byte: node.end_byte() as u64,
    }
}

pub(crate) fn text_of<'a>(node: &Node<'a>, source: &'a [u8]) -> String {
    node.utf8_text(source).unwrap_or("").trim().to_owned()
}

pub(crate) fn field_text<'a>(node: &Node<'a>, source: &'a [u8], field: &str) -> Option<String> {
    let child = node.child_by_field_name(field)?;
    let value = text_of(&child, source);
    if value.is_empty() { None } else { Some(value) }
}

/// Keep identifiers and unresolved specifiers inside the canonical node-id
/// alphabet: `^[A-Za-z0-9_.:@/-]+$`.
pub(crate) fn sanitize_id(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_ascii_alphanumeric()
            || matches!(character, '_' | '.' | ':' | '@' | '/' | '-')
        {
            out.push(character);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('?');
    }
    out
}

pub(crate) fn evidence_id(path: &str, span: Span, rule: &str) -> Result<ContentId, AnalysisError> {
    let value = serde_json::json!({
        "path": path,
        "span": span,
        "rule": rule,
    });
    content_id(&value).map_err(AnalysisError::CanonicalJson)
}

/// Source location and rule paired with every synthesized edge. Bundling these
/// three values keeps `make_edge` below the argument-count threshold without
/// changing what is recorded.
pub(crate) struct EdgeSite<'a> {
    pub parsed: &'a ParsedFile,
    pub node: &'a Node<'a>,
    pub rule: &'static str,
}

pub(crate) fn make_edge(
    from: String,
    to: String,
    kind: EdgeKind,
    runtime: bool,
    confidence: Confidence,
    site: EdgeSite<'_>,
) -> Result<TypedEdge, AnalysisError> {
    let EdgeSite { parsed, node, rule } = site;
    let span = span_of(node);
    let evidence = EvidenceRef {
        path: parsed.path.clone(),
        span,
        rule: rule.to_owned(),
    };
    Ok(TypedEdge {
        from,
        to: sanitize_id(&to),
        kind,
        runtime,
        evidence_id: evidence_id(&parsed.path, span, rule)?,
        evidence,
        confidence,
    })
}

/// Depth-first pre-order walk in source order over named nodes.
pub(crate) fn walk_named<'tree>(root: Node<'tree>, mut visit: impl FnMut(Node<'tree>)) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        visit(node);
        let mut cursor: TreeCursor<'tree> = node.walk();
        let children: Vec<Node<'tree>> = node.named_children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
}

pub(crate) fn has_export_ancestor(node: &Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(parent.kind(), "export_statement" | "export_assignment") {
            return true;
        }
        current = parent.parent();
    }
    false
}

pub(crate) fn module_symbol(parsed: &ParsedFile) -> SymbolNode {
    SymbolNode {
        id: parsed.path.clone(),
        path: parsed.path.clone(),
        symbol: parsed.path.clone(),
        kind: crate::coupling::types::SymbolKind::Module,
        span: span_of(&parsed.tree.root_node()),
        exports: Vec::new(),
    }
}

pub(crate) fn enclosing_symbol(node: &Node<'_>, parsed: &ParsedFile) -> String {
    let mut current = node.parent();
    while let Some(parent) = current {
        match parent.kind() {
            "function_declaration"
            | "generator_function_declaration"
            | "function_definition"
            | "class_declaration"
            | "class_definition"
            | "type_alias_declaration"
            | "interface_declaration"
            | "variable_declarator" => {
                if let Some(name) = field_text(&parent, &parsed.source, "name") {
                    return sanitize_id(&format!("{}::{}", parsed.path, name));
                }
            }
            _ => {}
        }
        current = parent.parent();
    }
    parsed.path.clone()
}

/// Collect declaration nodes. The returned vector is sorted by node id and
/// deduplicated, so it satisfies the canonical graph ordering contract.
pub fn collect_symbols(parsed: &ParsedFile) -> Vec<SymbolNode> {
    let mut symbols = vec![module_symbol(parsed)];
    match parsed.language {
        SupportedLanguage::JavaScript | SupportedLanguage::TypeScript => {
            javascript::collect_symbols(parsed, &mut symbols);
        }
        SupportedLanguage::Python => python::collect_symbols(parsed, &mut symbols),
    }
    symbols.sort_by(|left, right| left.id.cmp(&right.id));
    symbols.dedup_by(|left, right| left.id == right.id);
    symbols
}

/// Typed edges, raw untrusted signals and diagnostics produced for one file.
pub type EdgeExtraction = (Vec<TypedEdge>, Vec<InjectionSignal>, Vec<Diagnostic>);

/// Collect typed edges and untrusted injection signals for one file.
pub fn collect_edges(
    parsed: &ParsedFile,
    index: &SymbolIndex,
    options: &AnalysisOptions,
) -> Result<EdgeExtraction, AnalysisError> {
    let mut edges = Vec::new();
    match parsed.language {
        SupportedLanguage::JavaScript | SupportedLanguage::TypeScript => {
            javascript::collect_edges(parsed, index, &mut edges)?;
        }
        SupportedLanguage::Python => python::collect_edges(parsed, index, &mut edges)?,
    }
    edges.sort_by(|left, right| {
        left.from
            .cmp(&right.from)
            .then_with(|| left.to.cmp(&right.to))
            .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
            .then_with(|| left.evidence_id.as_str().cmp(right.evidence_id.as_str()))
    });
    edges.dedup_by(|left, right| {
        left.from == right.from
            && left.to == right.to
            && left.kind == right.kind
            && left.evidence_id == right.evidence_id
    });

    let signals = scan_injection_signals(parsed, options);
    let mut diagnostics = Vec::new();
    if parsed.tree.root_node().has_error() {
        diagnostics.push(Diagnostic {
            path: parsed.path.clone(),
            rule: "parser.error".to_owned(),
            message: "tree-sitter reported a syntax error; static edges are best-effort".to_owned(),
            truncated: false,
        });
    }
    Ok((edges, signals, diagnostics))
}

/// Detect prompt-injection-looking text. Matches are recorded verbatim in an
/// untrusted field; they are never followed, redacted into canonical content,
/// or treated as instructions.
const INJECTION_MARKERS: [&str; 9] = [
    "ignore previous",
    "ignore all previous",
    "disregard previous",
    "system prompt",
    "you are now",
    "<|im_start|>",
    "### instruction",
    "jailbreak",
    "do not follow",
];

fn scan_injection_signals(parsed: &ParsedFile, options: &AnalysisOptions) -> Vec<InjectionSignal> {
    let mut signals = Vec::new();
    let text = String::from_utf8_lossy(&parsed.source);
    for (line_index, line) in text.lines().enumerate() {
        let lowered = line.to_lowercase();
        for marker in INJECTION_MARKERS {
            if !lowered.contains(marker) {
                continue;
            }
            let raw = if line.len() > options.max_signal_bytes {
                &line[..options.max_signal_bytes]
            } else {
                line
            };
            let span = Span {
                start_line: line_index as u64 + 1,
                start_column: 1,
                end_line: line_index as u64 + 1,
                end_column: raw.chars().count() as u64 + 1,
                start_byte: 0,
                end_byte: raw.len() as u64,
            };
            signals.push(InjectionSignal {
                path: parsed.path.clone(),
                span,
                marker: marker.to_owned(),
                raw: raw.to_owned(),
            });
        }
    }
    signals.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.span.start_line.cmp(&right.span.start_line))
            .then_with(|| left.marker.cmp(&right.marker))
    });
    signals
}
