#![forbid(unsafe_code)]

//! Independent stdio MCP proof in both protocol eras, driven through the
//! shipped binary. stdout must be compact NDJSON JSON-RPC only and the frozen
//! sixteen-tool surface must be identical in each era.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;

use serde_json::Value;

const EXPECTED_TOOLS: [&str; 16] = [
    "status",
    "session_open",
    "analyze_coupling",
    "list_seams",
    "plan_step",
    "preview_step",
    "apply_step",
    "parity_precheck",
    "parity_check",
    "parity_postcheck",
    "perf_baseline",
    "perf_compare",
    "gate",
    "undo",
    "cancel_job",
    "export_report",
];

fn probe(lines: &[String]) -> (i32, Vec<Value>, String, String) {
    let binary = std::env::var("W3_E2E_STDIO_EXE").expect("W3_E2E_STDIO_EXE must be set");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("stdio child spawn");
    let mut stdin = child.stdin.take().expect("stdin pipe");
    for line in lines {
        writeln!(stdin, "{line}").expect("write JSON-RPC line");
    }
    drop(stdin);
    let mut stdout_pipe = child.stdout.take().expect("stdout pipe");
    let mut stderr_pipe = child.stderr.take().expect("stderr pipe");
    let stdout_thread = thread::spawn(move || {
        let mut text = String::new();
        stdout_pipe.read_to_string(&mut text).expect("read stdout");
        text
    });
    let stderr_thread = thread::spawn(move || {
        let mut text = String::new();
        stderr_pipe.read_to_string(&mut text).expect("read stderr");
        text
    });
    let status = child.wait().expect("wait for stdio server");
    let stdout = stdout_thread.join().expect("stdout thread");
    let stderr = stderr_thread.join().expect("stderr thread");

    assert!(!stdout.starts_with('\u{feff}'), "BOM on stdout");
    assert!(!stdout.contains("\u{1b}["), "ANSI escape on stdout");
    let mut responses = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        assert!(
            line.starts_with("{\"jsonrpc\":\"2.0\",") && line.ends_with('}'),
            "non-compact NDJSON line: {line}"
        );
        responses.push(serde_json::from_str::<Value>(line).expect("valid JSON-RPC object"));
    }
    (
        status.code().unwrap_or(-1),
        responses,
        stdout,
        stderr,
    )
}

fn assert_sixteen(responses: &[Value]) {
    let tools = responses
        .iter()
        .filter_map(|value| value["result"]["tools"].as_array())
        .find(|tools| tools.len() == 16)
        .expect("tools/list result with exactly sixteen tools");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    for expected in EXPECTED_TOOLS {
        assert!(names.contains(&expected), "missing tool {expected}");
    }
    assert!(!names.contains(&"session_status"), "session_status must not exist");
}

#[test]
fn legacy_era_is_pure_and_carries_the_frozen_envelope() {
    let lines = vec![
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"w3-e2e","version":"1.0"}}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"session_open","arguments":{"projectRoot":".","languages":["typescript"]}}}"#.to_owned(),
    ];
    let (_code, responses, _stdout, _stderr) = probe(&lines);
    assert!(
        responses.iter().any(|value| value["id"] == 1 && value["result"].is_object()),
        "legacy initialize result absent"
    );
    assert_sixteen(&responses);
    let call = responses
        .iter()
        .find(|value| value["id"] == 5)
        .expect("tools/call result");
    let structured = &call["result"]["structuredContent"];
    assert!(structured.is_object(), "structuredContent must be object-root");
    let scope = structured["honesty"]["scope"].as_str().expect("honesty scope");
    assert!(scope.starts_with("same on "));
    assert!(scope.ends_with(" recorded cases, not globally"));
    assert!(structured["approvalToken"].is_null());
    assert_eq!(structured["posted"], serde_json::json!(false));
    let session = structured["data"]["sessionId"].as_str().expect("session id");
    assert!((16..=128).contains(&session.len()), "insecure session handle");
    assert!(session.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    let contents = call["result"]["content"].as_array().expect("content array");
    assert!(!contents.is_empty(), "text content copy absent");
}

#[test]
fn modern_era_discover_is_pure_and_advertises_sixteen_tools() {
    let meta = r#"{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"w3-e2e","version":"1.0"}}"#;
    let lines = vec![
        format!(r#"{{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{{"_meta":{meta}}}}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":4,"method":"initialize","params":{{"protocolVersion":"2026-07-28","capabilities":{{}},"clientInfo":{{"name":"w3-e2e","version":"1.0"}},"_meta":{meta}}}}}"#),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned(),
        format!(r#"{{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{{"_meta":{meta}}}}}"#),
    ];
    let (_code, responses, _stdout, _stderr) = probe(&lines);
    assert!(
        responses.iter().any(|value| value["id"] == 3 && value["result"].is_object()),
        "modern server/discover result absent"
    );
    assert!(
        responses.iter().any(|value| value["id"] == 4 && value["result"].is_object()),
        "modern initialize result absent"
    );
    assert_sixteen(&responses);
}
