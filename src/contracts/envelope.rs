#![forbid(unsafe_code)]

//! Object-root CLI JSON and MCP structuredContent envelope.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::honesty::{HonestyScope, UnverifiedCase};
use crate::contracts::status::Confidence;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    Cli,
    Parity,
    Perf,
    Gate,
}

impl Layer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Parity => "parity",
            Self::Perf => "perf",
            Self::Gate => "gate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorRecord {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl ErrorRecord {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResultEnvelope<T> {
    pub contract_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub layer: Layer,
    pub verdict: String,
    pub exit_code: i32,
    pub status: String,
    pub confidence: Confidence,
    pub honesty: HonestyScope,
    pub unverified: Vec<UnverifiedCase>,
    pub data: T,
    pub errors: Vec<ErrorRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_signals: Vec<String>,
    pub taint_blocked: bool,
    pub requires_fresh_session: bool,
    pub approval_token: (),
    pub posted: bool,
    pub truncated: bool,
}

impl<T> ResultEnvelope<T> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        layer: Layer,
        verdict: impl Into<String>,
        exit_code: i32,
        status: impl Into<String>,
        confidence: Confidence,
        honesty: HonestyScope,
        unverified: Vec<UnverifiedCase>,
        data: T,
    ) -> Self {
        Self {
            contract_version: crate::contracts::CONTRACT_VERSION.to_owned(),
            content_id: None,
            session_id: None,
            layer,
            verdict: verdict.into(),
            exit_code,
            status: status.into(),
            confidence,
            honesty,
            unverified,
            data,
            errors: Vec::new(),
            injection_signals: Vec::new(),
            taint_blocked: false,
            requires_fresh_session: false,
            approval_token: (),
            posted: false,
            truncated: false,
        }
    }
}
