#![forbid(unsafe_code)]

//! Compact NDJSON stdout purity for the stdio MCP transport.
//!
//! The recognised grammar is `^\{"jsonrpc":"2\.0",.*\}$` with exactly one
//! of `method`, `result` or `error`, no batch array, BOM or ANSI escape.

use serde_json::Value;
use std::collections::BTreeMap;

const MCP_TOOLS: &str = include_str!("../../../docs/contracts/mcp-tools.json");

/// True when the whole line is compact JSON: whitespace is permitted only
/// inside JSON strings.
fn compact_whitespace_free(line: &str) -> bool {
    let mut in_string = false;
    let mut escaped = false;
    for character in line.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        if character == '"' {
            in_string = true;
        } else if character.is_whitespace() {
            return false;
        }
    }
    !in_string
}

/// Fail-closed recogniser of one compact JSON-RPC stdout line.
fn is_pure_stdout_line(line: &str) -> bool {
    if line.is_empty()
        || line.starts_with(' ')
        || line.starts_with('\t')
        || !line.starts_with("{\"jsonrpc\":\"2.0\",")
        || !line.ends_with('}')
    {
        return false;
    }
    if line
        .chars()
        .any(|c| c == '\n' || c == '\r' || c == '\u{feff}' || c == '\u{1b}')
    {
        return false;
    }
    if !compact_whitespace_free(line) {
        return false;
    }
    let value: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let object = match value.as_object() {
        Some(object) => object,
        None => return false,
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return false;
    }
    ["method", "result", "error"]
        .iter()
        .filter(|key| object.contains_key(**key))
        .count()
        == 1
}

#[test]
fn compact_jsonrpc_request_response_and_error_lines_are_accepted() {
    assert!(is_pure_stdout_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#
    ));
    assert!(is_pure_stdout_line(
        r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#
    ));
    assert!(is_pure_stdout_line(
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#
    ));
}

#[test]
fn batch_arrays_bom_ansi_and_pretty_printing_are_rejected() {
    assert!(!is_pure_stdout_line(""));
    assert!(!is_pure_stdout_line(
        r#"[{"jsonrpc":"2.0","id":1,"method":"status"}]"#
    ));
    assert!(!is_pure_stdout_line(
        "\u{feff}{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status\"}"
    ));
    assert!(!is_pure_stdout_line(
        "\u{1b}[31m{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status\"}"
    ));
    assert!(!is_pure_stdout_line(
        "{\"jsonrpc\":\"2.0\",\n\"id\":1,\"method\":\"status\"}"
    ));
    assert!(!is_pure_stdout_line(
        "{\"jsonrpc\": \"2.0\",\"id\":1,\"method\":\"status\"}"
    ));
    assert!(!is_pure_stdout_line(
        " {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status\"}"
    ));
}

#[test]
fn a_line_without_or_with_multiple_message_kinds_is_rejected() {
    assert!(!is_pure_stdout_line(r#"{"jsonrpc":"2.0","id":1}"#));
    assert!(!is_pure_stdout_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"status","result":{}}"#
    ));
    assert!(!is_pure_stdout_line(
        r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}"#
    ));
    assert!(!is_pure_stdout_line(r#"{"jsonrpc":"1.0","id":1,"method":"status"}"#));
    assert!(!is_pure_stdout_line(r#""jsonrpc 2.0""#));
    assert!(!is_pure_stdout_line(r#"null"#));
}

#[test]
fn frozen_server_contract_declares_ndjson_stdout_and_stderr_logs() {
    let frozen: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let server = frozen.get("server").expect("server object");
    assert_eq!(
        server.get("stdout").and_then(Value::as_str),
        Some("compact NDJSON JSON-RPC only")
    );
    assert_eq!(
        server.get("stderr").and_then(Value::as_str),
        Some("tracing logs only")
    );
    assert_eq!(
        server.get("transport").and_then(Value::as_str),
        Some("stdio")
    );
    assert_eq!(server.get("posted").and_then(Value::as_bool), Some(false));
}

#[test]
fn canonical_serialization_is_deterministic_under_key_insertion_order() {
    let mut first = BTreeMap::new();
    first.insert("method", "tools/list");
    first.insert("jsonrpc", "2.0");
    let mut second = BTreeMap::new();
    second.insert("jsonrpc", "2.0");
    second.insert("method", "tools/list");
    let left = format!("{{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}}");
    let right = serde_json::to_string(&second).expect("serialize canonical message");
    assert_eq!(left, right);
    assert_eq!(serde_json::to_string(&first).expect("serialize"), right);
    assert!(is_pure_stdout_line(&right));
    assert!(!right.contains("timestamp"));
    assert!(!right.contains(' '));
}
