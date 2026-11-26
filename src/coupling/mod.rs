#![forbid(unsafe_code)]

//! Static coupling analysis. Source bytes are parsed with tree-sitter and are
//! never executed. Typed edges carry confidence and evidence; runtime and
//! type-only edges are separated; SCCs and feedback arcs are sorted; metrics
//! expose every contributing rule.
//!
//! The language layer lives under `src/analyze/languages/**` but is attached
//! here with an explicit `#[path]` attribute so it stays reachable from the
//! crate root without another role needing to edit `src/analyze/mod.rs`.

#[path = "../analyze/languages/mod.rs"]
pub mod languages;

pub mod error;
pub mod graph;
pub mod jcs;
pub mod metrics;
pub mod types;

use std::collections::BTreeSet;

use crate::contracts::CONTRACT_VERSION;
use error::AnalysisError;

pub use error::AnalysisError as AnalyzeError;
pub use types::*;

/// Reserved device names are rejected on every path segment (Windows
/// compatibility), together with traversal, absolute, UNC and trailing
/// space/period forms. Paths are untrusted strings and are never opened here.
fn validate_relative_path(path: &str) -> Result<(), AnalysisError> {
    if path.is_empty() || path.len() > 4096 || path.starts_with('/') || path.contains('\\') {
        return Err(AnalysisError::InvalidPath(path.to_owned()));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(AnalysisError::InvalidPath(path.to_owned()));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(AnalysisError::InvalidPath(path.to_owned()));
        }
        let stem = segment.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved_generic = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL");
        let reserved_numbered = stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0';
        if reserved_generic || reserved_numbered {
            return Err(AnalysisError::InvalidPath(path.to_owned()));
        }
    }
    Ok(())
}

/// Build a canonical relative path for a synthetic endpoint. Dot and empty
/// segments are dropped and trailing periods removed so the result satisfies
/// `crate::model::validate::is_valid_relative_path`.
fn canonical_external_path(local: &str) -> String {
    let sanitized = languages::sanitize_id(local).replace(':', "_");
    let segments: Vec<String> = sanitized
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != "." && *segment != "..")
        .map(|segment| segment.trim_end_matches('.').to_owned())
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.is_empty() {
        "external/unknown".to_owned()
    } else {
        format!("external/{}", segments.join("/"))
    }
}

fn sort_edges(edges: &mut Vec<TypedEdge>) {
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
}

/// Analyze a set of source inputs with the frozen default limits.
pub fn analyze(inputs: &[SourceInput]) -> Result<AnalysisResult, AnalysisError> {
    analyze_with_options(inputs, &AnalysisOptions::default())
}

/// Analyze with explicit, auditable resource limits. Failure is fail-closed:
/// an over-limit input produces an error, never silent truncation.
pub fn analyze_with_options(
    inputs: &[SourceInput],
    options: &AnalysisOptions,
) -> Result<AnalysisResult, AnalysisError> {
    if inputs.len() > options.max_files {
        return Err(AnalysisError::TooManyFiles {
            actual: inputs.len(),
            limit: options.max_files,
        });
    }
    let mut seen = BTreeSet::new();
    for input in inputs {
        validate_relative_path(&input.path)?;
        if !seen.insert(input.path.as_str()) {
            return Err(AnalysisError::DuplicatePath(input.path.clone()));
        }
        if input.source.len() > options.max_entry_bytes {
            return Err(AnalysisError::EntryTooLarge {
                path: input.path.clone(),
                actual: input.source.len(),
                limit: options.max_entry_bytes,
            });
        }
        if types::language_from_path(&input.path) != Some(input.language) {
            return Err(AnalysisError::UnsupportedLanguage(input.path.clone()));
        }
    }

    let parsed = inputs
        .iter()
        .map(languages::parse_source)
        .collect::<Result<Vec<_>, _>>()?;

    let mut symbols: Vec<SymbolNode> = Vec::new();
    for file in &parsed {
        symbols.extend(languages::collect_symbols(file));
    }

    let mut index = languages::SymbolIndex::default();
    for symbol in &symbols {
        index
            .by_name
            .entry(symbol.symbol.clone())
            .or_default()
            .push(symbol.id.clone());
        if symbol.kind == SymbolKind::Type {
            index.types.insert(symbol.symbol.clone());
        }
    }
    for ids in index.by_name.values_mut() {
        ids.sort();
        ids.dedup();
    }
    for file in &parsed {
        let full_key = file
            .path
            .rsplit_once('.')
            .map(|(stem, _)| stem.to_owned())
            .unwrap_or_else(|| file.path.clone());
        index.modules.insert(full_key, file.path.clone());
        let basename = file.path.rsplit('/').next().unwrap_or(&file.path);
        let base_key = basename
            .rsplit_once('.')
            .map(|(stem, _)| stem.to_owned())
            .unwrap_or_else(|| basename.to_owned());
        index
            .modules
            .entry(base_key)
            .or_insert_with(|| file.path.clone());
        // Explicit-extension specifiers (for example `./legacy.js`) must
        // resolve to the registered file, not to a synthetic endpoint.
        index
            .modules
            .entry(file.path.clone())
            .or_insert_with(|| file.path.clone());
        index
            .modules
            .entry(basename.to_owned())
            .or_insert_with(|| file.path.clone());
    }

    let mut edges: Vec<TypedEdge> = Vec::new();
    let mut signals = Vec::new();
    let mut diagnostics = Vec::new();
    for file in &parsed {
        let (mut file_edges, mut file_signals, mut file_diagnostics) =
            languages::collect_edges(file, &index, options)?;
        edges.append(&mut file_edges);
        signals.append(&mut file_signals);
        diagnostics.append(&mut file_diagnostics);
    }

    let mut node_ids: BTreeSet<String> = symbols.iter().map(|node| node.id.clone()).collect();
    let mut unresolved_target_count = 0u64;
    let mut synthetic = Vec::new();
    let endpoints: Vec<(String, String)> = edges
        .iter()
        .map(|edge| (edge.from.clone(), edge.to.clone()))
        .collect();
    for (from, to) in endpoints {
        for id in [from, to] {
            if node_ids.contains(&id) {
                continue;
            }
            let local = id.rsplit("::").next().unwrap_or(&id);
            let safe_path = canonical_external_path(local);
            synthetic.push(SymbolNode {
                id: id.clone(),
                path: safe_path,
                symbol: local.to_owned(),
                kind: SymbolKind::Unknown,
                span: types::empty_span(),
                exports: Vec::new(),
            });
            node_ids.insert(id.clone());
            if id.starts_with("unresolved::") {
                unresolved_target_count += 1;
            }
        }
    }
    symbols.extend(synthetic);

    let exported: Vec<(String, Vec<String>)> = symbols
        .iter()
        .filter(|node| !node.exports.is_empty())
        .map(|node| (node.path.clone(), node.exports.clone()))
        .collect();
    for (path, names) in exported {
        if let Some(module) = symbols
            .iter_mut()
            .find(|node| node.kind == SymbolKind::Module && node.path == path)
        {
            module.exports.extend(names);
        }
    }
    for node in &mut symbols {
        if node.kind == SymbolKind::Module {
            node.exports.sort();
            node.exports.dedup();
        }
    }
    symbols.sort_by(|left, right| left.id.cmp(&right.id));
    symbols.dedup_by(|left, right| left.id == right.id);
    sort_edges(&mut edges);
    diagnostics.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.rule.cmp(&right.rule))
            .then_with(|| left.message.cmp(&right.message))
    });

    let graph_analysis = graph::analyze_graph(&symbols, &edges);
    let canonical = graph::canonical_metrics(&symbols, &edges, &graph_analysis);

    let files: Vec<FileEntry> = parsed
        .iter()
        .map(|file| FileEntry {
            path: file.path.clone(),
            content_id: jcs::content_id_bytes(&file.source),
            language: file.language,
        })
        .collect();
    let mut language_set: Vec<SupportedLanguage> =
        files.iter().map(|entry| entry.language).collect();
    language_set.sort();
    language_set.dedup();
    let manifest = MonolithManifest {
        files,
        languages: language_set,
    };
    let input_content_id = crate::model::jcs::content_id_of(&manifest)
        .map_err(|error| AnalysisError::CanonicalJson(error.to_string()))?;

    // Convert analysis-local evidence edges to the canonical model edge shape.
    let canonical_edges: Vec<crate::model::Edge> = edges
        .iter()
        .map(|edge| crate::model::Edge {
            from: edge.from.clone(),
            to: edge.to.clone(),
            kind: edge.kind,
            runtime: edge.runtime,
            evidence_id: edge.evidence_id.as_str().to_owned(),
            confidence: edge.confidence,
        })
        .collect();

    let mut analysis_graph = AnalysisGraph {
        contract_version: CONTRACT_VERSION.to_owned(),
        content_id: jcs::content_id_bytes(b"placeholder"),
        input_content_id,
        previous_content_id: None,
        monolith: manifest,
        nodes: symbols.clone(),
        edges: canonical_edges,
        sccs: graph_analysis.sccs.clone(),
        metrics: canonical,
    };
    analysis_graph.content_id = crate::model::jcs::content_id_without_self(&analysis_graph)
        .map_err(|error| AnalysisError::CanonicalJson(error.to_string()))?;

    let parser_diagnostic_count = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.rule == "parser.error")
        .count() as u64;
    let metrics = metrics::build_report(
        &symbols,
        &edges,
        &graph_analysis,
        canonical,
        signals.len() as u64,
        parser_diagnostic_count,
        graph_analysis.feedback_arcs.len() as u64,
        unresolved_target_count,
    );
    let taint_blocked = !signals.is_empty();

    Ok(AnalysisResult {
        graph: analysis_graph,
        metrics,
        feedback_arcs: graph_analysis.feedback_arcs,
        injection_signals: signals,
        diagnostics,
        taint_blocked,
        requires_fresh_session: taint_blocked,
        truncated: false,
    })
}

/// RFC 8785 JCS serialization of the canonical graph, for downstream hashing.
pub fn canonical_json(result: &AnalysisResult) -> Result<String, AnalysisError> {
    crate::model::jcs::canonical_json(&result.graph)
        .map_err(|error| AnalysisError::CanonicalJson(error.to_string()))
}

/// Count runtime versus type-only edges as an explicit, testable invariant.
pub fn population_counts(edges: &[TypedEdge]) -> (u64, u64, u64) {
    let runtime = edges.iter().filter(|edge| edge.runtime).count() as u64;
    let type_only = edges
        .iter()
        .filter(|edge| matches!(edge.kind, EdgeKind::TypeOnly))
        .count() as u64;
    (edges.len() as u64, runtime, type_only)
}
