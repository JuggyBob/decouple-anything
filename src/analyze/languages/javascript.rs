#![forbid(unsafe_code)]

//! Static extraction for JavaScript, TypeScript and TSX. Only syntax-tree
//! structure and source text are inspected; no code is evaluated.

use tree_sitter::Node;

use super::{
    EdgeSite, SymbolIndex, enclosing_symbol, field_text, has_export_ancestor, make_edge,
    sanitize_id, text_of, walk_named,
};
use crate::contracts::Confidence;
use crate::coupling::types::{EdgeKind, SymbolKind, SymbolNode, TypedEdge};

use super::ParsedFile;

fn strip_quotes(value: &str) -> String {
    value
        .trim()
        .trim_matches(|character| matches!(character, '"' | '\'' | '`'))
        .to_owned()
}

/// Add one declaration symbol derived from a named child field.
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
        "function_declaration" | "generator_function_declaration" => {
            push_named_symbol(parsed, &node, SymbolKind::Function, symbols);
        }
        "class_declaration" => {
            push_named_symbol(parsed, &node, SymbolKind::Class, symbols);
        }
        "type_alias_declaration" | "interface_declaration" => {
            push_named_symbol(parsed, &node, SymbolKind::Type, symbols);
        }
        "variable_declarator" => {
            let kind = node
                .child_by_field_name("value")
                .map(|value| {
                    if matches!(value.kind(), "arrow_function" | "function_expression") {
                        SymbolKind::Function
                    } else {
                        SymbolKind::Variable
                    }
                })
                .unwrap_or(SymbolKind::Variable);
            push_named_symbol(parsed, &node, kind, symbols);
        }
        _ => {}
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

fn callee_name<'a>(node: &Node<'a>, source: &'a [u8]) -> Option<String> {
    match node.kind() {
        "identifier" | "shorthand_property_identifier" => Some(text_of(node, source)),
        "member_expression" => node
            .child_by_field_name("property")
            .and_then(|property| {
                let value = text_of(&property, source);
                (!value.is_empty()).then_some(value)
            })
            .or_else(|| field_text(node, source, "object")),
        _ => field_text(node, source, "name").or_else(|| {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find(|child| child.kind() == "identifier")
                .map(|child| text_of(&child, source))
        }),
    }
    .filter(|value| !value.is_empty())
}

fn push_import_edge(
    parsed: &ParsedFile,
    index: &SymbolIndex,
    node: &Node<'_>,
    edges: &mut Vec<TypedEdge>,
) -> Result<(), crate::coupling::error::AnalysisError> {
    let Some(source_node) = node.child_by_field_name("source") else {
        return Ok(());
    };
    let specifier = strip_quotes(&text_of(&source_node, &parsed.source));
    if specifier.is_empty() {
        return Ok(());
    }
    let statement = text_of(node, &parsed.source);
    let type_only = statement.starts_with("import type");
    let (target, confidence) = module_target(parsed, index, &specifier);
    let edge = make_edge(
        parsed.path.clone(),
        target,
        if type_only {
            EdgeKind::TypeOnly
        } else {
            EdgeKind::Import
        },
        !type_only,
        confidence,
        EdgeSite {
            parsed,
            node,
            rule: "js.import",
        },
    )?;
    edges.push(edge);
    Ok(())
}

pub(super) fn collect_edges(
    parsed: &ParsedFile,
    index: &SymbolIndex,
    edges: &mut Vec<TypedEdge>,
) -> Result<(), crate::coupling::error::AnalysisError> {
    walk_named(parsed.tree.root_node(), |node| match node.kind() {
        "import_statement" => {
            let _ = push_import_edge(parsed, index, &node, edges);
        }
        "export_statement" => {
            if node.child_by_field_name("source").is_some() {
                let Some(source_node) = node.child_by_field_name("source") else {
                    return;
                };
                let specifier = strip_quotes(&text_of(&source_node, &parsed.source));
                if specifier.is_empty() {
                    return;
                }
                let statement = text_of(&node, &parsed.source);
                let type_only = statement.starts_with("export type");
                let (target, confidence) = module_target(parsed, index, &specifier);
                let result = make_edge(
                    parsed.path.clone(),
                    target,
                    if type_only {
                        EdgeKind::TypeOnly
                    } else {
                        EdgeKind::Reexport
                    },
                    !type_only,
                    confidence,
                    EdgeSite {
                        parsed,
                        node: &node,
                        rule: "js.reexport",
                    },
                );
                if let Ok(edge) = result {
                    edges.push(edge);
                }
            }
        }
        "call_expression" => {
            let Some(function) = node.child_by_field_name("function") else {
                return;
            };
            let Some(callee) = callee_name(&function, &parsed.source) else {
                return;
            };
            let (target, confidence) = call_target(index, &callee);
            let result = make_edge(
                enclosing_symbol(&node, parsed),
                target,
                EdgeKind::Call,
                true,
                confidence,
                EdgeSite {
                    parsed,
                    node: &node,
                    rule: "js.call",
                },
            );
            if let Ok(edge) = result {
                edges.push(edge);
            }
        }
        "type_identifier" => {
            let name = text_of(&node, &parsed.source);
            if index.types.contains(&name) && !name.is_empty() {
                let result = make_edge(
                    enclosing_symbol(&node, parsed),
                    format!("type::{name}"),
                    EdgeKind::TypeOnly,
                    false,
                    Confidence::Medium,
                    EdgeSite {
                        parsed,
                        node: &node,
                        rule: "js.type-only",
                    },
                );
                if let Ok(edge) = result {
                    edges.push(edge);
                }
            }
        }
        "assignment_expression" => {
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
            let result = make_edge(
                enclosing_symbol(&node, parsed),
                target.clone(),
                EdgeKind::SharedState,
                true,
                Confidence::Low,
                EdgeSite {
                    parsed,
                    node: &node,
                    rule: "js.shared-state",
                },
            );
            if let Ok(edge) = result {
                edges.push(edge);
            }
        }
        _ => {}
    });
    Ok(())
}
