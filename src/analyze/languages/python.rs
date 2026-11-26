#![forbid(unsafe_code)]

//! Static extraction for Python. Files are parsed as bytes only; imports are
//! resolved against the supplied manifest, never against the host filesystem.

use tree_sitter::Node;

use super::{
    EdgeSite, SymbolIndex, enclosing_symbol, field_text, has_export_ancestor, make_edge,
    sanitize_id, text_of, walk_named,
};
use crate::contracts::Confidence;
use crate::coupling::error::AnalysisError;
use crate::coupling::types::{EdgeKind, SymbolKind, SymbolNode, TypedEdge};

use super::ParsedFile;

fn push_named_symbol(
    parsed: &ParsedFile,
    node: &Node<'_>,
    kind: SymbolKind,
    symbols: &mut Vec<SymbolNode>,
) {
    let Some(name) = field_text(node, &parsed.source, "name") else {
        return;
    };
    let mut exports = Vec::new();
    if has_export_ancestor(node) {
        exports.push(name.clone());
    }
    symbols.push(SymbolNode {
        id: sanitize_id(&format!("{}::{}", parsed.path, name)),
        path: parsed.path.clone(),
        symbol: name,
        kind,
        span: super::span_of(node),
        exports,
    });
}

pub(super) fn collect_symbols(parsed: &ParsedFile, symbols: &mut Vec<SymbolNode>) {
    walk_named(parsed.tree.root_node(), |node| match node.kind() {
        "function_definition" | "decorated_function_definition" => {
            push_named_symbol(parsed, &node, SymbolKind::Function, symbols);
        }
        "class_definition" | "decorated_class_definition" => {
            push_named_symbol(parsed, &node, SymbolKind::Class, symbols);
        }
        "assignment" | "augmented_assignment" => {
            if let Some(left) = node.child_by_field_name("left") {
                if left.kind() == "identifier" {
                    push_named_symbol_from_node(parsed, &left, SymbolKind::Variable, symbols);
                }
            }
        }
        _ => {}
    });
}

fn push_named_symbol_from_node(
    parsed: &ParsedFile,
    node: &Node<'_>,
    kind: SymbolKind,
    symbols: &mut Vec<SymbolNode>,
) {
    let name = text_of(node, &parsed.source);
    if name.is_empty() {
        return;
    }
    symbols.push(SymbolNode {
        id: sanitize_id(&format!("{}::{}", parsed.path, name)),
        path: parsed.path.clone(),
        symbol: name,
        kind,
        span: super::span_of(node),
        exports: Vec::new(),
    });
}

fn module_target(
    parsed: &ParsedFile,
    index: &SymbolIndex,
    specifier: &str,
) -> (String, Confidence) {
    match index.resolve_module(&parsed.path, specifier) {
        Some(path) => (path, Confidence::High),
        None => (format!("unresolved::{specifier}"), Confidence::Medium),
    }
}

fn call_target(index: &SymbolIndex, callee: &str) -> (String, Confidence) {
    match index.first(callee) {
        Some(id) => (id.to_owned(), Confidence::High),
        None => (format!("unresolved::{callee}"), Confidence::Low),
    }
}

fn is_type_checking(parsed: &ParsedFile, node: &Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.kind() == "if_statement"
            && text_of(&parent, &parsed.source)
                .to_lowercase()
                .contains("type_checking")
        {
            return true;
        }
        current = parent.parent();
    }
    false
}

fn push_type_reference_edges(
    parsed: &ParsedFile,
    index: &SymbolIndex,
    node: &Node<'_>,
    edges: &mut Vec<TypedEdge>,
) {
    let mut seen: Vec<String> = Vec::new();
    let mut cursor = node.walk();
    for descendant in node.named_children(&mut cursor) {
        let name = text_of(&descendant, &parsed.source);
        if !name.is_empty() && index.types.contains(&name) && !seen.contains(&name) {
            seen.push(name.clone());
            let result = make_edge(
                enclosing_symbol(node, parsed),
                format!("type::{name}"),
                EdgeKind::TypeOnly,
                false,
                Confidence::Medium,
                EdgeSite {
                    parsed,
                    node: &descendant,
                    rule: "py.type-only",
                },
            );
            if let Ok(edge) = result {
                edges.push(edge);
            }
        }
    }
}

pub(super) fn collect_edges(
    parsed: &ParsedFile,
    index: &SymbolIndex,
    edges: &mut Vec<TypedEdge>,
) -> Result<(), AnalysisError> {
    walk_named(parsed.tree.root_node(), |node| match node.kind() {
        "import_statement" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                let specifier = match child.kind() {
                    "dotted_name" => text_of(&child, &parsed.source),
                    "aliased_import" => {
                        field_text(&child, &parsed.source, "name").unwrap_or_default()
                    }
                    _ => String::new(),
                };
                if specifier.is_empty() {
                    continue;
                }
                let (target, confidence) = module_target(parsed, index, &specifier);
                if let Ok(edge) = make_edge(
                    parsed.path.clone(),
                    target,
                    EdgeKind::Import,
                    true,
                    confidence,
                    EdgeSite {
                        parsed,
                        node: &node,
                        rule: "py.import",
                    },
                ) {
                    edges.push(edge);
                }
            }
        }
        "import_from_statement" => {
            let specifier = field_text(&node, &parsed.source, "module_name").unwrap_or_default();
            if specifier.is_empty() {
                return;
            }
            let type_only = is_type_checking(parsed, &node);
            let (target, confidence) = module_target(parsed, index, &specifier);
            if let Ok(edge) = make_edge(
                parsed.path.clone(),
                target,
                if type_only {
                    EdgeKind::TypeOnly
                } else {
                    EdgeKind::Import
                },
                !type_only,
                if type_only {
                    Confidence::Low
                } else {
                    confidence
                },
                EdgeSite {
                    parsed,
                    node: &node,
                    rule: "py.import-from",
                },
            ) {
                edges.push(edge);
            }
        }
        "call" => {
            let Some(function) = node.child_by_field_name("function") else {
                return;
            };
            let callee = match function.kind() {
                "identifier" => text_of(&function, &parsed.source),
                "attribute" => {
                    field_text(&function, &parsed.source, "attribute").unwrap_or_default()
                }
                _ => String::new(),
            };
            if callee.is_empty() {
                return;
            }
            let (target, confidence) = call_target(index, &callee);
            if let Ok(edge) = make_edge(
                enclosing_symbol(&node, parsed),
                target,
                EdgeKind::Call,
                true,
                confidence,
                EdgeSite {
                    parsed,
                    node: &node,
                    rule: "py.call",
                },
            ) {
                edges.push(edge);
            }
        }
        "type" => {
            push_type_reference_edges(parsed, index, &node, edges);
        }
        "assignment" => {
            let Some(left) = node.child_by_field_name("left") else {
                return;
            };
            if left.kind() != "identifier" {
                return;
            }
            let name = text_of(&left, &parsed.source);
            let Some(ids) = index.by_name.get(&name) else {
                return;
            };
            let Some(target) = ids
                .iter()
                .find(|id| !id.starts_with(&format!("{}::", parsed.path)))
            else {
                return;
            };
            if let Ok(edge) = make_edge(
                enclosing_symbol(&node, parsed),
                target.clone(),
                EdgeKind::SharedState,
                true,
                Confidence::Low,
                EdgeSite {
                    parsed,
                    node: &node,
                    rule: "py.shared-state",
                },
            ) {
                edges.push(edge);
            }
        }
        _ => {}
    });
    Ok(())
}
