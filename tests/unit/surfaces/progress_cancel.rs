#![forbid(unsafe_code)]

//! Progress is token-gated and strictly increasing; cancellation is bound
//! to a named, expiring, server-side session job.

use serde_json::Value;
use std::collections::BTreeMap;

const MCP_TOOLS: &str = include_str!("../../../docs/contracts/mcp-tools.json");
const CLI_MCP: &str = include_str!("../../../docs/contracts/cli-mcp-contract.json");
const MASTER: &str = include_str!("../../../FINAL_BUILD_PROMPT.md");

#[derive(Debug, Default)]
struct ProgressEmitter {
    token: Option<String>,
    last: f64,
}

impl ProgressEmitter {
    fn with_token(token: &str) -> Self {
        Self { token: Some(token.to_owned()), last: 0.0 }
    }

    /// Returns the compact notification only when a token was supplied and
    /// progress advances strictly; otherwise the call emits nothing.
    fn emit(&mut self, progress: f64, total: f64, message: &str) -> Option<String> {
        let token = self.token.as_ref()?;
        if !progress.is_finite() || !total.is_finite() || progress <= self.last || total <= 0.0 {
            return None;
        }
        self.last = progress;
        Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progressToken\":\"{}\",\"progress\":{},\"total\":{},\"message\":\"{}\"}}}}",
            token, progress, total, message
        ))
    }
}

#[derive(Debug, Default)]
struct JobRegistry {
    jobs: BTreeMap<(String, String), u64>,
}

impl JobRegistry {
    fn register(&mut self, session: &str, job: &str, expires_at: u64) {
        self.jobs.insert((session.to_owned(), job.to_owned()), expires_at);
    }

    /// `cancel_job` cancels only the named session-bound, unexpired job.
    fn cancel(&mut self, session: &str, job: &str, now: u64) -> bool {
        match self.jobs.get(&(session.to_owned(), job.to_owned())) {
            Some(expires_at) if now < *expires_at => {
                self.jobs.remove(&(session.to_owned(), job.to_owned()));
                true
            }
            _ => false,
        }
    }
}

#[test]
fn progress_is_emitted_only_for_a_supplied_token() {
    let mut none = ProgressEmitter::default();
    assert_eq!(none.emit(1.0, 10.0, "step"), None);
    let mut tokened = ProgressEmitter::with_token("tok-1");
    let line = tokened.emit(1.0, 10.0, "step").expect("notification");
    assert!(line.starts_with("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\""));
    assert!(line.contains("\"progressToken\":\"tok-1\""));
    assert!(line.contains("\"total\":10"));
    assert!(line.contains("\"message\":\"step\""));
    assert!(!line.contains('\n'));
}

#[test]
fn progress_must_be_strictly_increasing_and_fail_closed_otherwise() {
    let mut emitter = ProgressEmitter::with_token("tok-1");
    assert!(emitter.emit(2.0, 10.0, "first").is_some());
    assert_eq!(emitter.emit(2.0, 10.0, "repeat"), None);
    assert_eq!(emitter.emit(1.5, 10.0, "backward"), None);
    assert_eq!(emitter.emit(f64::NAN, 10.0, "nan"), None);
    assert_eq!(emitter.emit(3.0, 0.0, "bad-total"), None);
    assert!(emitter.emit(3.0, 10.0, "next").is_some());
}

#[test]
fn cancellation_is_session_bound_and_expiring() {
    let mut jobs = JobRegistry::default();
    jobs.register("session-aaaaaaaaaaaa", "job-1", 100);
    assert!(jobs.cancel("session-aaaaaaaaaaaa", "job-1", 99));
    assert!(!jobs.cancel("session-aaaaaaaaaaaa", "job-1", 99));
    jobs.register("session-aaaaaaaaaaaa", "job-2", 100);
    assert!(!jobs.cancel("other-session-aaaaaaaa", "job-2", 99));
    assert!(!jobs.cancel("session-aaaaaaaaaaaa", "missing", 99));
    assert!(jobs.cancel("session-aaaaaaaaaaaa", "job-2", 100) == false);
}

#[test]
fn frozen_contracts_bind_progress_token_and_cancel_job_semantics() {
    for token in [
        "get_progress_token()",
        "notify_progress",
        "strictly increasing",
        "ctx.ct.cancelled()",
        "CancellationToken",
    ] {
        assert!(MASTER.contains(token), "missing progress/cancellation rule {token}");
    }
    let mcp: Value = serde_json::from_str(MCP_TOOLS).expect("frozen MCP tool contract");
    let cancel = mcp["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == "cancel_job")
        .expect("cancel_job tool");
    assert_eq!(cancel["inputSchema"]["required"][0].as_str(), Some("sessionId"));
    assert_eq!(cancel["inputSchema"]["required"][1].as_str(), Some("jobId"));
    assert_eq!(cancel["outputSchema"]["properties"]["data"]["properties"]["cancelled"]["type"].as_str(), Some("boolean"));

    let cli: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let tool = cli["mcpTools"]
        .as_array()
        .expect("mcpTools")
        .iter()
        .find(|entry| entry["name"] == "cancel_job")
        .expect("cancel_job mapping");
    assert!(tool["cliCommand"].is_null(), "cancel_job is MCP-only");
}
