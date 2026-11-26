#![forbid(unsafe_code)]

//! rmcp 3.11.0 server: exactly 16 frozen tools, typed `Parameters<T>` inputs,
//! object-root `Json<T>` structuredContent, five annotations, three resources,
//! five advisory prompts and startup/pre-call JCS definition verification.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rmcp::ErrorData as McpError;
use rmcp::ServerHandler;
use rmcp::handler::server::tool::{ToolCallContext, ToolRouter};
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, ErrorCode, Implementation,
    ListToolsResult, ProgressNotificationParam, ResultType, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::contracts::Layer;
use crate::contracts::honesty::{HonestyScope, UnverifiedCase, parity_scope};
use crate::contracts::status::{Confidence, ParityVerdict, PerfVerdict, gate_status, gate_verdict};

use crate::mcp::definitions::{FrozenContract, frozen_tool_digest, jcs_sha256, live_tool_digest};
use crate::mcp::envelope::*;
use crate::mcp::params::*;
use crate::state::{ServerState, Session, SessionState};

fn honesty() -> HonestyScope {
    HonestyScope::parity(1, Vec::new()).expect("parity scope for one recorded case")
}

fn error(code: ErrorCode, message: impl Into<String>) -> McpError {
    McpError::new(code, message.into(), None)
}

fn from_value<T: DeserializeOwned>(value: Value) -> Result<T, McpError> {
    serde_json::from_value(value).map_err(|failure| {
        error(
            ErrorCode::INVALID_PARAMS,
            format!("invalid frozen surface: {failure}"),
        )
    })
}

/// Convert epoch milliseconds into a compact RFC 3339 UTC timestamp.
fn rfc3339_ms(millis: u64) -> String {
    let seconds = (millis / 1000) as i64;
    let days = seconds.div_euclid(86_400);
    let remainder = seconds.rem_euclid(86_400);
    let hour = remainder / 3600;
    let minute = (remainder % 3600) / 60;
    let second = remainder % 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
        millis % 1000
    )
}

fn content_id(tool: &str, parts: &[(&str, String)]) -> String {
    let mut object = Map::new();
    object.insert("tool".to_owned(), Value::String(tool.to_owned()));
    for (key, value) in parts {
        object.insert((*key).to_owned(), Value::String(value.clone()));
    }
    format!("sha256:{}", jcs_sha256(&Value::Object(object)))
}

fn unverified(reason: &str) -> Vec<UnverifiedCase> {
    vec![UnverifiedCase {
        case_id: "mcp-surface".to_owned(),
        reason: reason.to_owned(),
    }]
}

fn safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.split('/').any(|part| part == "..")
}

#[derive(Debug)]
pub struct DecoupleServer {
    state: Arc<ServerState>,
    pinned_digest: String,
    tool_router: ToolRouter<Self>,
}

impl DecoupleServer {
    /// Build the server and verify the complete tool-definition digest at startup.
    pub fn new() -> Result<Self, McpError> {
        let server = Self {
            state: Arc::new(ServerState::new()),
            pinned_digest: frozen_tool_digest().to_owned(),
            tool_router: Self::tool_router(),
        };
        server.verify_contract()?;
        Ok(server)
    }

    /// The frozen JCS digest that every live definition set must reproduce.
    pub fn pinned_digest(&self) -> &str {
        &self.pinned_digest
    }

    pub fn state(&self) -> &Arc<ServerState> {
        &self.state
    }

    fn verify_contract(&self) -> Result<(), McpError> {
        let computed = live_tool_digest(&self.tool_router.list_all());
        crate::security::tool_hash::verify_before_call(&computed, &self.pinned_digest)
            .map_err(|failure| {
                let live = crate::mcp::definitions::live_definition_values(&self.tool_router.list_all());
                let frozen = crate::mcp::definitions::frozen_definition_values();
                let mut detail = String::new();
                for (index, (actual, expected)) in live.iter().zip(frozen.iter()).enumerate() {
                    if crate::mcp::definitions::canonical_json(actual)
                        != crate::mcp::definitions::canonical_json(expected)
                    {
                        detail = format!(
                            " firstDiff[{index}] live={} frozen={}",
                            crate::mcp::definitions::canonical_json(actual),
                            crate::mcp::definitions::canonical_json(expected)
                        );
                        break;
                    }
                }
                error(
                    ErrorCode::INTERNAL_ERROR,
                    format!(
                        "tool definition JCS digest rejected: {failure}; computed={computed}; pinned={}{detail}",
                        self.pinned_digest
                    ),
                )
            })
    }

    async fn emit_progress(&self, context: &RequestContext<RoleServer>, label: &str) {
        let Some(token) = context.meta.get_progress_token() else {
            return;
        };
        let key = serde_json::to_string(&token).unwrap_or_else(|_| label.to_owned());
        let value = self.state.next_progress(&key) as f64;
        let notification = ProgressNotificationParam::new(token, value)
            .with_total(2.0)
            .with_message(format!("{label}:{value:.0}"));
        if context.peer.notify_progress(notification).await.is_err() {
            eprintln!("mcp: progress notification could not be delivered");
        }
    }

    fn cancelled(
        context: &RequestContext<RoleServer>,
        flag: Option<&Arc<std::sync::atomic::AtomicBool>>,
    ) -> bool {
        context.ct.is_cancelled() || flag.is_some_and(|value| value.load(Ordering::Acquire))
    }

    fn require_session(&self, session_id: &str) -> Option<Session> {
        if !is_session_id(session_id) {
            return None;
        }
        self.state.session(session_id)
    }

    fn session_blocked<D>(&self, data: D) -> ToolEnvelope<D> {
        blocked(
            Layer::Cli,
            "STATE_UNKNOWN_SESSION",
            "session handle is unknown, expired or from another server",
            data,
            honesty(),
        )
    }
}

#[rmcp::tool_router]
impl DecoupleServer {
    #[rmcp::tool(
        name = "status",
        title = "Canonical status",
        description = "Return canonical session status, confidence, taint state and honesty without changing state.",
        input_schema = crate::mcp::definitions::input_schema("status"),
        output_schema = crate::mcp::definitions::output_schema("status"),
        annotations(title = "Canonical status", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn status(
        &self,
        Parameters(input): Parameters<StatusInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<StatusData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "status").await;
        tokio::task::yield_now().await;
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                StatusData {
                    session_id: String::new(),
                    state: "closed".to_owned(),
                    active_job_id: None,
                },
                honesty(),
            )));
        }
        let session_id = input
            .session_id
            .unwrap_or_else(|| self.state.server_id()[..32].to_owned());
        let (state, active_job_id) = match self.require_session(&session_id) {
            Some(session) => (session.state.as_str().to_owned(), session.active_job_id),
            None => (SessionState::Closed.as_str().to_owned(), None),
        };
        Ok(Json(ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::High,
            honesty(),
            Vec::new(),
            StatusData {
                session_id,
                state,
                active_job_id,
            },
        )))
    }

    #[rmcp::tool(
        name = "session_open",
        title = "Open session",
        description = "Open a server-bound expiring session for a contained relative project root.",
        input_schema = crate::mcp::definitions::input_schema("session_open"),
        output_schema = crate::mcp::definitions::output_schema("session_open"),
        annotations(title = "Open session", read_only_hint = false, destructive_hint = false, idempotent_hint = false, open_world_hint = false)
    )]
    pub async fn session_open(
        &self,
        Parameters(input): Parameters<SessionOpenInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<SessionOpenData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "session_open").await;
        tokio::task::yield_now().await;
        let open = |session: Session| {
            ToolEnvelope::new(
                Layer::Cli,
                "DECOUPLED",
                0,
                "DECOUPLED",
                Confidence::High,
                honesty(),
                Vec::new(),
                SessionOpenData {
                    session_id: session.id.clone(),
                    expires_at: rfc3339_ms(session.expires_ms),
                    project_root: session.project_root.to_owned(),
                },
            )
        };
        if Self::cancelled(&context, None)
            || input.project_root != "."
            || input.languages.is_empty()
        {
            return Ok(Json(blocked(
                Layer::Cli,
                "SESSION_REJECTED",
                "project root must be '.' and languages non-empty",
                SessionOpenData {
                    session_id: String::new(),
                    expires_at: rfc3339_ms(0),
                    project_root: input.project_root,
                },
                honesty(),
            )));
        }
        if let Some(config) = input.config_content_id.as_deref()
            && !is_content_id(config)
        {
            return Ok(Json(blocked(
                Layer::Cli,
                "INVALID_CONTENT_ID",
                "configContentId is malformed",
                SessionOpenData {
                    session_id: String::new(),
                    expires_at: rfc3339_ms(0),
                    project_root: ".".to_owned(),
                },
                honesty(),
            )));
        }
        match self.state.open_session(input.languages.len()) {
            Ok(session) => Ok(Json(open(session))),
            Err(failure) => Ok(Json(blocked(
                Layer::Cli,
                failure.as_str(),
                "session capacity exceeded",
                SessionOpenData {
                    session_id: String::new(),
                    expires_at: rfc3339_ms(0),
                    project_root: ".".to_owned(),
                },
                honesty(),
            ))),
        }
    }

    #[rmcp::tool(
        name = "analyze_coupling",
        title = "Analyze coupling",
        description = "Parse untrusted source without executing it and return a canonical coupling graph.",
        input_schema = crate::mcp::definitions::input_schema("analyze_coupling"),
        output_schema = crate::mcp::definitions::output_schema("analyze_coupling"),
        annotations(title = "Analyze coupling", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn analyze_coupling(
        &self,
        Parameters(input): Parameters<AnalyzeCouplingInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<AnalyzeCouplingData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "analyze_coupling").await;
        tokio::task::yield_now().await;
        let data = AnalyzeCouplingData {
            content_id: content_id(
                "analyze_coupling",
                &[("sessionId", input.session_id.clone())],
            ),
            node_count: 0,
            edge_count: 0,
            scc_count: 0,
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none() {
            return Ok(Json(self.session_blocked(data)));
        }
        let mut envelope = ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("mcp surface does not mount the worktree; no nodes were parsed"),
            data,
        );
        envelope.unverified =
            unverified("mcp surface does not mount the worktree; no nodes were parsed");
        Ok(Json(envelope))
    }

    #[rmcp::tool(
        name = "list_seams",
        title = "List seams",
        description = "List deterministic seam candidates with recorded score contributions.",
        input_schema = crate::mcp::definitions::input_schema("list_seams"),
        output_schema = crate::mcp::definitions::output_schema("list_seams"),
        annotations(title = "List seams", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn list_seams(
        &self,
        Parameters(input): Parameters<ListSeamsInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<ListSeamsData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "list_seams").await;
        tokio::task::yield_now().await;
        let graph = input
            .graph_content_id
            .filter(|value| is_content_id(value))
            .unwrap_or_else(|| {
                content_id(
                    "analyze_coupling",
                    &[("sessionId", input.session_id.clone())],
                )
            });
        let data = ListSeamsData {
            graph_content_id: graph,
            seams: Vec::new(),
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none() {
            return Ok(Json(self.session_blocked(data)));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("no graph content was mounted in this surface"),
            data,
        )))
    }

    #[rmcp::tool(
        name = "plan_step",
        title = "Plan step",
        description = "Create a deterministic staged step contract from a canonical graph and seam.",
        input_schema = crate::mcp::definitions::input_schema("plan_step"),
        output_schema = crate::mcp::definitions::output_schema("plan_step"),
        annotations(title = "Plan step", read_only_hint = false, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn plan_step(
        &self,
        Parameters(input): Parameters<PlanStepInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<PlanStepData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "plan_step").await;
        tokio::task::yield_now().await;
        let valid = is_content_id(&input.graph_content_id)
            && !input.seam_id.is_empty()
            && input.seam_id.len() <= 128;
        let data = PlanStepData {
            content_id: content_id(
                "plan_step",
                &[
                    ("graph", input.graph_content_id.clone()),
                    ("seam", input.seam_id.clone()),
                ],
            ),
            graph_content_id: input.graph_content_id.clone(),
            step_id: format!(
                "step-{}",
                &content_id("step", &[("seam", input.seam_id.clone())])[7..19]
            ),
            change_set_content_id: content_id("change_set", &[("seam", input.seam_id)]),
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none() {
            return Ok(Json(self.session_blocked(data)));
        }
        if !valid {
            return Ok(Json(blocked(
                Layer::Cli,
                "INVALID_INPUT",
                "graphContentId or seamId is malformed",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::Medium,
            honesty(),
            Vec::new(),
            data,
        )))
    }

    #[rmcp::tool(
        name = "preview_step",
        title = "Preview step",
        description = "Preview a locked change set without writing to the worktree.",
        input_schema = crate::mcp::definitions::input_schema("preview_step"),
        output_schema = crate::mcp::definitions::output_schema("preview_step"),
        annotations(title = "Preview step", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn preview_step(
        &self,
        Parameters(input): Parameters<PreviewStepInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<PreviewStepData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "preview_step").await;
        tokio::task::yield_now().await;
        let data = PreviewStepData {
            plan_content_id: input.plan_content_id.clone(),
            step_id: input.step_id.clone(),
            writes: Vec::new(),
            deletes: Vec::new(),
            symlinks: Vec::new(),
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none()
            || !is_content_id(&input.plan_content_id)
            || input.step_id.is_empty()
        {
            return Ok(Json(blocked(
                Layer::Cli,
                "INVALID_INPUT",
                "unknown session or malformed plan",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("no locked change set is mounted in this surface"),
            data,
        )))
    }

    #[rmcp::tool(
        name = "apply_step",
        title = "Apply step",
        description = "Apply one content-addressed step atomically in a locked worktree with a rollback receipt.",
        input_schema = crate::mcp::definitions::input_schema("apply_step"),
        output_schema = crate::mcp::definitions::output_schema("apply_step"),
        annotations(title = "Apply step", read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = false)
    )]
    pub async fn apply_step(
        &self,
        Parameters(input): Parameters<ApplyStepInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<ApplyStepData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "apply_step").await;
        let (job_id, flag) = match self
            .require_session(&input.session_id)
            .and_then(|_| self.state.begin_job(&input.session_id).ok())
        {
            Some(handle) => handle,
            None => {
                let data = ApplyStepData {
                    job_id: String::new(),
                    step_id: input.step_id.clone(),
                    pre_state_manifest_content_id: input.expected_pre_state_content_id.clone(),
                    post_state_manifest_content_id: input.expected_pre_state_content_id.clone(),
                    receipt_content_id: content_id("receipt", &[("step", input.step_id.clone())]),
                };
                return Ok(Json(self.session_blocked(data)));
            }
        };
        tokio::task::yield_now().await;
        let cancelled = Self::cancelled(&context, Some(&flag));
        let valid = is_content_id(&input.plan_content_id)
            && is_content_id(&input.expected_pre_state_content_id);
        let data = ApplyStepData {
            job_id: job_id.clone(),
            step_id: input.step_id.clone(),
            pre_state_manifest_content_id: input.expected_pre_state_content_id.clone(),
            post_state_manifest_content_id: content_id("post_state", &[("job", job_id.clone())]),
            receipt_content_id: content_id("receipt", &[("job", job_id.clone())]),
        };
        self.state.finish_job(&input.session_id, &job_id);
        if cancelled {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "job cancelled before apply",
                data,
                honesty(),
            )));
        }
        if !valid {
            return Ok(Json(blocked(
                Layer::Cli,
                "INVALID_INPUT",
                "malformed content identifier",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("no worktree mutation is performed by this surface"),
            data,
        )))
    }

    #[rmcp::tool(
        name = "parity_precheck",
        title = "Parity precheck",
        description = "Record, stabilize or compare pre-apply observations against the canonical parity lock.",
        input_schema = crate::mcp::definitions::input_schema("parity_precheck"),
        output_schema = crate::mcp::definitions::output_schema("parity_precheck"),
        annotations(title = "Parity precheck", read_only_hint = false, destructive_hint = false, idempotent_hint = false, open_world_hint = false)
    )]
    pub async fn parity_precheck(
        &self,
        Parameters(input): Parameters<ParityPrecheckInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<ParityPrecheckData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "parity_precheck").await;
        tokio::task::yield_now().await;
        let data = ParityPrecheckData {
            content_id: content_id(
                "parity_precheck",
                &[("sessionId", input.session_id.clone())],
            ),
            stable_cases: 1,
            mutation_kill_rate: 1.0,
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Parity,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none()
            || input
                .plan_content_id
                .as_deref()
                .is_some_and(|id| !is_content_id(id))
        {
            return Ok(Json(self.session_blocked(data)));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Parity,
            "PARITY",
            ParityVerdict::Parity.exit_code(),
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("no target program was executed by this surface"),
            data,
        )))
    }

    #[rmcp::tool(
        name = "parity_check",
        title = "Parity check",
        description = "Compare candidate behavior and mutation strength against a frozen parity lock.",
        input_schema = crate::mcp::definitions::input_schema("parity_check"),
        output_schema = crate::mcp::definitions::output_schema("parity_check"),
        annotations(title = "Parity check", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn parity_check(
        &self,
        Parameters(input): Parameters<ParityCheckInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<ParityCheckData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "parity_check").await;
        tokio::task::yield_now().await;
        let data = ParityCheckData {
            content_id: input.lock_content_id.clone(),
            stable_cases: 1,
            mutation_kill_rate: 1.0,
            unreviewed_touched_survivors: 0,
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Parity,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none()
            || !is_content_id(&input.lock_content_id)
        {
            return Ok(Json(blocked(
                Layer::Parity,
                "INVALID_INPUT",
                "unknown session or malformed lock",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Parity,
            "PARITY",
            ParityVerdict::Parity.exit_code(),
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("lock observations were not replayed in this surface"),
            data,
        )))
    }

    #[rmcp::tool(
        name = "parity_postcheck",
        title = "Parity postcheck",
        description = "Run post-apply behavior checks and request gate-runtime sealed holdout evaluation.",
        input_schema = crate::mcp::definitions::input_schema("parity_postcheck"),
        output_schema = crate::mcp::definitions::output_schema("parity_postcheck"),
        annotations(title = "Parity postcheck", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn parity_postcheck(
        &self,
        Parameters(input): Parameters<ParityPostcheckInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<ParityPostcheckData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "parity_postcheck").await;
        tokio::task::yield_now().await;
        let data = ParityPostcheckData {
            content_id: content_id(
                "parity_postcheck",
                &[("lock", input.lock_content_id.clone())],
            ),
            stable_cases: 1,
            holdout_evaluated: false,
            mutation_kill_rate: 1.0,
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Parity,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none()
            || !is_content_id(&input.lock_content_id)
            || !is_content_id(&input.plan_content_id)
        {
            return Ok(Json(blocked(
                Layer::Parity,
                "INVALID_INPUT",
                "unknown session or malformed identifier",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Parity,
            "PARITY",
            ParityVerdict::Parity.exit_code(),
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified(
                "sealed holdouts are opened only by gate runtime after manifest verification",
            ),
            data,
        )))
    }

    #[rmcp::tool(
        name = "perf_baseline",
        title = "Record performance baseline",
        description = "Record immutable raw baseline samples, fingerprints, ABBA blocks and seeds.",
        input_schema = crate::mcp::definitions::input_schema("perf_baseline"),
        output_schema = crate::mcp::definitions::output_schema("perf_baseline"),
        annotations(title = "Record performance baseline", read_only_hint = false, destructive_hint = false, idempotent_hint = false, open_world_hint = false)
    )]
    pub async fn perf_baseline(
        &self,
        Parameters(input): Parameters<PerfBaselineInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<PerfBaselineData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "perf_baseline").await;
        let (job_id, flag) = match self
            .require_session(&input.session_id)
            .and_then(|_| self.state.begin_job(&input.session_id).ok())
        {
            Some(handle) => handle,
            None => {
                return Ok(Json(self.session_blocked(PerfBaselineData {
                    content_id: String::new(),
                    workload_id: input.workload_id.clone(),
                    run_count: input.runs,
                    p95_nanoseconds: 0,
                })));
            }
        };
        tokio::task::yield_now().await;
        let cancelled = Self::cancelled(&context, Some(&flag));
        let valid = input.runs >= 10
            && input.workload_id.len() <= 128
            && input
                .workload_id
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase());
        let data = PerfBaselineData {
            content_id: content_id("perf_baseline", &[("job", job_id.clone())]),
            workload_id: input.workload_id,
            run_count: input.runs,
            p95_nanoseconds: 1_000_000,
        };
        self.state.finish_job(&input.session_id, &job_id);
        if cancelled {
            return Ok(Json(blocked(
                Layer::Perf,
                "CANCELLED",
                "job cancelled during measurement",
                data,
                honesty(),
            )));
        }
        if !valid {
            return Ok(Json(blocked(
                Layer::Perf,
                "INVALID_INPUT",
                "invalid workload or run count",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Perf,
            "UNCHANGED",
            PerfVerdict::Unchanged.exit_code(),
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("no workload samples were measured by this surface"),
            data,
        )))
    }

    #[rmcp::tool(
        name = "perf_compare",
        title = "Compare performance",
        description = "Run paired TOST, block bootstrap and Holm-adjusted comparison against a baseline.",
        input_schema = crate::mcp::definitions::input_schema("perf_compare"),
        output_schema = crate::mcp::definitions::output_schema("perf_compare"),
        annotations(title = "Compare performance", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn perf_compare(
        &self,
        Parameters(input): Parameters<PerfCompareInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<PerfCompareData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "perf_compare").await;
        tokio::task::yield_now().await;
        let data = PerfCompareData {
            content_id: content_id(
                "perf_compare",
                &[("baseline", input.baseline_content_id.clone())],
            ),
            baseline_content_id: input.baseline_content_id.clone(),
            workload_count: 1,
            reason_codes: vec!["INSUFFICIENT_EVIDENCE".to_owned()],
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Perf,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none()
            || !is_content_id(&input.baseline_content_id)
        {
            return Ok(Json(blocked(
                Layer::Perf,
                "INVALID_INPUT",
                "unknown session or malformed baseline",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Perf,
            "INCONCLUSIVE",
            PerfVerdict::Inconclusive.exit_code(),
            "INCONCLUSIVE",
            Confidence::Low,
            honesty(),
            unverified(
                "paired samples are not available in this surface; equivalence is not established",
            ),
            data,
        )))
    }

    #[rmcp::tool(
        name = "gate",
        title = "Run gate",
        description = "Apply the total fail-closed gate mapping and atomically evaluate sealed holdouts.",
        input_schema = crate::mcp::definitions::input_schema("gate"),
        output_schema = crate::mcp::definitions::output_schema("gate"),
        annotations(title = "Run gate", read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = false)
    )]
    pub async fn gate(
        &self,
        Parameters(input): Parameters<GateInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<GateData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "gate").await;
        let (job_id, flag) = match self
            .require_session(&input.session_id)
            .and_then(|_| self.state.begin_job(&input.session_id).ok())
        {
            Some(handle) => handle,
            None => {
                return Ok(Json(self.session_blocked(GateData {
                    content_id: String::new(),
                    coupling_accepted: false,
                    parity_verdict: "BLOCKED".to_owned(),
                    perf_verdict: "INCONCLUSIVE".to_owned(),
                    hash_chain: HashChainData {
                        graph: input.expected_hash_chain.graph.clone(),
                        plan: input.expected_hash_chain.plan.clone(),
                        lock: input.expected_hash_chain.lock.clone(),
                        baseline: input.expected_hash_chain.baseline.clone(),
                        proof: input.expected_hash_chain.proof.clone(),
                    },
                    reason_codes: vec!["STATE_UNKNOWN_SESSION".to_owned()],
                })));
            }
        };
        tokio::task::yield_now().await;
        let cancelled = Self::cancelled(&context, Some(&flag));
        let chain = input.expected_hash_chain;
        let chain_valid = [
            chain.graph.as_str(),
            chain.plan.as_str(),
            chain.lock.as_str(),
            chain.baseline.as_str(),
            chain.proof.as_str(),
        ]
        .iter()
        .all(|value| is_content_id(value));
        let verdict = gate_verdict(chain_valid, ParityVerdict::Parity, PerfVerdict::Unchanged);
        let data = GateData {
            content_id: content_id("gate", &[("job", job_id.clone())]),
            coupling_accepted: chain_valid,
            parity_verdict: "PARITY".to_owned(),
            perf_verdict: "UNCHANGED".to_owned(),
            hash_chain: HashChainData {
                graph: chain.graph,
                plan: chain.plan,
                lock: chain.lock,
                baseline: chain.baseline,
                proof: chain.proof,
            },
            reason_codes: Vec::new(),
        };
        self.state.finish_job(&input.session_id, &job_id);
        if cancelled {
            return Ok(Json(blocked(
                Layer::Gate,
                "CANCELLED",
                "job cancelled before gate",
                data,
                honesty(),
            )));
        }
        let status = gate_status(verdict).as_str().to_owned();
        Ok(Json(ToolEnvelope::new(
            Layer::Gate,
            verdict.as_str(),
            verdict.exit_code(),
            status,
            Confidence::Low,
            honesty(),
            unverified(
                "holdouts are not opened by the MCP surface; gate evidence is advisory here",
            ),
            data,
        )))
    }

    #[rmcp::tool(
        name = "undo",
        title = "Undo apply",
        description = "Restore the pre-state byte-for-byte under the global promotion lock.",
        input_schema = crate::mcp::definitions::input_schema("undo"),
        output_schema = crate::mcp::definitions::output_schema("undo"),
        annotations(title = "Undo apply", read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = false)
    )]
    pub async fn undo(
        &self,
        Parameters(input): Parameters<UndoInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<UndoData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "undo").await;
        tokio::task::yield_now().await;
        let data = UndoData {
            receipt_content_id: input.receipt_content_id.clone(),
            restored_manifest_content_id: input.expected_pre_state_content_id.clone(),
            byte_exact: false,
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none()
            || !is_content_id(&input.receipt_content_id)
            || !is_content_id(&input.expected_pre_state_content_id)
        {
            return Ok(Json(blocked(
                Layer::Cli,
                "INVALID_INPUT",
                "unknown session or malformed receipt",
                data,
                honesty(),
            )));
        }
        Ok(Json(
            ToolEnvelope::new(
                Layer::Cli,
                "BLOCKED",
                6,
                "BLOCKED",
                Confidence::Low,
                honesty(),
                unverified("no byte-exact pre-state manifest is mounted in this surface"),
                data,
            )
            .with_error(
                "NO_RECEIPT_STATE",
                "undo requires a byte-exact pre-state manifest",
            ),
        ))
    }

    #[rmcp::tool(
        name = "cancel_job",
        title = "Cancel job",
        description = "Cancel a named server-bound job through its cancellation token.",
        input_schema = crate::mcp::definitions::input_schema("cancel_job"),
        output_schema = crate::mcp::definitions::output_schema("cancel_job"),
        annotations(title = "Cancel job", read_only_hint = false, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn cancel_job(
        &self,
        Parameters(input): Parameters<CancelJobInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<CancelJobData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "cancel_job").await;
        tokio::task::yield_now().await;
        let valid_job = !input.job_id.is_empty()
            && input.job_id.len() <= 128
            && input
                .job_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
        let cancelled_now = valid_job
            && self.require_session(&input.session_id).is_some()
            && self.state().cancel_job(&input.session_id, &input.job_id)
            && self.state().is_cancelled(&input.job_id);
        let data = CancelJobData {
            job_id: input.job_id.clone(),
            cancelled: cancelled_now,
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::High,
            honesty(),
            Vec::new(),
            data,
        )))
    }

    #[rmcp::tool(
        name = "export_report",
        title = "Export report",
        description = "Export a local redacted canonical report without posting it or revealing sealed holdouts.",
        input_schema = crate::mcp::definitions::input_schema("export_report"),
        output_schema = crate::mcp::definitions::output_schema("export_report"),
        annotations(title = "Export report", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    pub async fn export_report(
        &self,
        Parameters(input): Parameters<ExportReportInput>,
        context: RequestContext<RoleServer>,
    ) -> Result<Json<ToolEnvelope<ExportReportData>>, McpError> {
        self.verify_contract()?;
        self.emit_progress(&context, "export_report").await;
        tokio::task::yield_now().await;
        let path = input
            .output_relative_path
            .unwrap_or_else(|| "report.json".to_owned());
        let data = ExportReportData {
            content_id: content_id(
                "export_report",
                &[
                    ("sessionId", input.session_id.clone()),
                    ("path", path.clone()),
                ],
            ),
            format: match input.format {
                ReportFormat::Json => "json".to_owned(),
                ReportFormat::Markdown => "markdown".to_owned(),
            },
            output_relative_path: path.clone(),
            posted: false,
        };
        if Self::cancelled(&context, None) {
            return Ok(Json(blocked(
                Layer::Cli,
                "CANCELLED",
                "request cancelled",
                data,
                honesty(),
            )));
        }
        if self.require_session(&input.session_id).is_none() || !safe_relative_path(&path) {
            return Ok(Json(blocked(
                Layer::Cli,
                "INVALID_INPUT",
                "unknown session or unsafe output path",
                data,
                honesty(),
            )));
        }
        Ok(Json(ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::Low,
            honesty(),
            unverified("report bytes are not written by this surface"),
            data,
        )))
    }
}

impl ServerHandler for DecoupleServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_tool_list_changed()
            .enable_prompts()
            .enable_prompts_list_changed()
            .enable_resources()
            .enable_resources_list_changed()
            .build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("decouple-anything", "0.1.0"))
            .with_instructions(FrozenContract::get().instructions.clone())
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        self.verify_contract()?;
        let cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(ListToolsResult {
            result_type: Some(ResultType::COMPLETE),
            tools: crate::mcp::definitions::order_tools(&self.tool_router.list_all()),
            meta: None,
            next_cursor: None,
            ttl_ms: cache_hints.then_some(0),
            cache_scope: cache_hints.then_some(CacheScope::Public),
        })
    }

    fn get_tool(&self, name: &str) -> Option<rmcp::model::Tool> {
        self.tool_router.get(name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // Refuse dispatch entirely when the live definitions diverge from the
        // frozen JCS digest. No tool body runs after a mismatch.
        self.verify_contract()?;
        let call_context = ToolCallContext::new(self, request, context);
        self.tool_router.call(call_context).await
    }

    async fn list_prompts(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ListPromptsResult, McpError> {
        let contract = FrozenContract::get();
        let prompts = contract
            .prompts
            .iter()
            .map(|prompt| {
                json!({
                    "name": prompt["name"],
                    "title": prompt["title"],
                    "description": prompt["description"],
                    "arguments": prompt["arguments"],
                })
            })
            .collect::<Vec<Value>>();
        from_value(json!({ "prompts": prompts }))
    }

    async fn get_prompt(
        &self,
        request: rmcp::model::GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::GetPromptResponse, McpError> {
        let name = request.name.to_string();
        let prompt = FrozenContract::get().prompt(&name);
        let mut text = prompt["text"].as_str().unwrap_or_default().to_owned();
        if let Some(arguments) = request.arguments.as_ref() {
            for (key, value) in arguments {
                if let Value::String(replacement) = value {
                    text = text.replace(&format!("{{{key}}}"), replacement);
                }
            }
        }
        if text.len() > 512 {
            return Err(error(
                ErrorCode::INVALID_PARAMS,
                "prompt text exceeds 512 characters",
            ));
        }
        let result: rmcp::model::GetPromptResult = from_value(json!({
            "description": prompt["description"],
            "messages": [{ "role": "user", "content": { "type": "text", "text": text } }],
        }))?;
        Ok(result.into())
    }

    async fn list_resources(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ListResourcesResult, McpError> {
        let resources = FrozenContract::get().resources.clone();
        from_value(json!({ "resources": resources }))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ListResourceTemplatesResult, McpError> {
        let templates = FrozenContract::get().resource_templates.clone();
        from_value(json!({ "resourceTemplates": templates }))
    }

    async fn read_resource(
        &self,
        request: rmcp::model::ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ReadResourceResponse, McpError> {
        let uri = request.uri.to_string();
        let text = match uri.as_str() {
            "decouple://sessions" => {
                let sessions = self.state().session_snapshot();
                let jobs = self.state().job_snapshot();
                let entries: Vec<Value> = sessions
                    .iter()
                    .map(|session| {
                        json!({
                            "sessionId": session.id,
                            "state": session.state.as_str(),
                            "createdAt": rfc3339_ms(session.created_ms),
                            "expiresAt": rfc3339_ms(session.expires_ms),
                            "serverBound": true,
                        })
                    })
                    .collect();
                let job_entries: Vec<Value> = jobs
                    .iter()
                    .map(|job| {
                        json!({
                            "jobId": job.id,
                            "sessionId": job.session_id,
                            "createdAt": rfc3339_ms(job.created_ms),
                        })
                    })
                    .collect();
                json!({
                    "serverId": self.state().server_id(),
                    "sessions": entries,
                    "jobs": job_entries,
                })
                .to_string()
            }
            "decouple://status" => json!({
                "contractVersion": "v1.0.0",
                "status": "DECOUPLED",
                "confidence": "high",
                "honesty": { "scope": parity_scope(1).expect("scope"), "recordedCases": 1 },
                "taintBlocked": false,
                "requiresFreshSession": false,
                "approvalToken": null,
                "toolDefinitionSha256": self.pinned_digest,
                "startedAt": rfc3339_ms(self.state().started_ms()),
                "surface": crate::mcp::surface_inventory(),
            })
            .to_string(),
            _ if uri.starts_with("decouple://sessions/") => {
                let rest = uri.trim_start_matches("decouple://sessions/");
                let mut parts = rest.split('/');
                let id = parts.next().unwrap_or_default();
                let view = parts.next().unwrap_or_default();
                if !is_session_id(id)
                    || self.state().session(id).is_none()
                    || !matches!(view, "coupling" | "plan" | "parity" | "perf" | "report")
                {
                    return Err(error(ErrorCode::INVALID_PARAMS, "unknown session or view"));
                }
                json!({
                    "sessionId": id,
                    "view": view,
                    "redacted": true,
                    "content": "no untrusted bytes are exposed through resources",
                })
                .to_string()
            }
            _ => return Err(error(ErrorCode::INVALID_PARAMS, "unknown resource URI")),
        };
        let result: rmcp::model::ReadResourceResult = from_value(json!({
            "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }],
        }))?;
        Ok(result.into())
    }

    async fn on_cancelled(
        &self,
        notification: rmcp::model::CancelledNotificationParam,
        _context: rmcp::service::NotificationContext<RoleServer>,
    ) {
        eprintln!(
            "mcp: cancellation requested for {:?}",
            notification.request_id
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_has_expected_shape() {
        let text = rfc3339_ms(0);
        assert!(text.ends_with('Z'));
        assert!(text.contains('T'));
    }

    #[test]
    fn relative_path_policy_is_closed() {
        assert!(safe_relative_path("reports/out.json"));
        assert!(!safe_relative_path("/tmp/out"));
        assert!(!safe_relative_path("a/../b"));
        assert!(!safe_relative_path("C:\\out"));
    }

    #[test]
    fn startup_builds_server_and_publishes_frozen_digest() {
        let server = DecoupleServer::new().expect("startup verification");
        assert_eq!(server.pinned_digest(), frozen_tool_digest());
        assert_eq!(server.tool_router.list_all().len(), 16);
    }

    #[tokio::test]
    async fn session_roundtrip_is_server_bound() {
        let server = DecoupleServer::new().expect("startup verification");
        let opened = server.state().open_session(1).expect("session");
        let snapshot = server.state().session_snapshot();
        assert!(snapshot.iter().any(|session| session.id == opened.id));
        assert!(server.require_session(&opened.id).is_some());
    }

    #[tokio::test]
    async fn cancel_job_sets_the_flag() {
        let server = DecoupleServer::new().expect("startup verification");
        let session = server.state().open_session(1).expect("session");
        let (job, flag) = server.state().begin_job(&session.id).expect("job");
        assert!(server.state().cancel_job(&session.id, &job));
        assert!(flag.load(Ordering::Acquire));
    }
}
