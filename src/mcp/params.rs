#![forbid(unsafe_code)]

//! Strict typed inputs. Every struct denies unknown fields; schemas advertised
//! on the wire come from the frozen contract, not from these derive macros.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub fn is_content_id(value: &str) -> bool {
    crate::contracts::hash_chain::is_valid(value)
}

pub fn is_session_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (16..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Typescript,
    Javascript,
    Python,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AnalysisLanguage {
    Typescript,
    Javascript,
    Python,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ParityMode {
    Plan,
    Record,
    Stabilize,
    Precheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Json,
    Markdown,
}

pub fn default_precheck() -> ParityMode {
    ParityMode::Precheck
}

pub fn default_true() -> bool {
    true
}

pub fn default_runs() -> u64 {
    20
}

pub fn default_format() -> ReportFormat {
    ReportFormat::Json
}

macro_rules! input {
    ($name:ident { $($(#[$meta:meta])* $field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name {
            $(
                $(#[$meta])*
                pub $field: $ty,
            )*
        }
    };
}

input!(StatusInput {
    session_id: Option<String>,
});

input!(SessionOpenInput {
    project_root: String,
    languages: Vec<Language>,
    config_content_id: Option<String>,
});

input!(AnalyzeCouplingInput {
    session_id: String,
    language: Option<AnalysisLanguage>,
    include: Option<Vec<String>>,
    exclude: Option<Vec<String>>,
});

input!(ListSeamsInput {
    session_id: String,
    graph_content_id: Option<String>,
    limit: Option<u64>,
});

input!(PlanStepInput {
    session_id: String,
    graph_content_id: String,
    seam_id: String,
});

input!(PreviewStepInput {
    session_id: String,
    plan_content_id: String,
    step_id: String,
});

input!(ApplyStepInput {
    session_id: String,
    plan_content_id: String,
    step_id: String,
    expected_pre_state_content_id: String,
});

input!(ParityPrecheckInput {
    session_id: String,
    plan_content_id: Option<String>,
    case_ids: Option<Vec<String>>,
    #[serde(default = "default_precheck")]
    mode: ParityMode,
});

input!(ParityCheckInput {
    session_id: String,
    lock_content_id: String,
});

input!(ParityPostcheckInput {
    session_id: String,
    lock_content_id: String,
    plan_content_id: String,
    #[serde(default = "default_true")]
    include_holdout: bool,
});

input!(PerfBaselineInput {
    session_id: String,
    workload_id: String,
    seed: Option<u64>,
    #[serde(default = "default_runs")]
    runs: u64,
});

input!(PerfCompareInput {
    session_id: String,
    baseline_content_id: String,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashChainInput {
    pub graph: String,
    pub plan: String,
    pub lock: String,
    pub baseline: String,
    pub proof: String,
}

input!(GateInput {
    session_id: String,
    expected_hash_chain: HashChainInput,
});

input!(UndoInput {
    session_id: String,
    receipt_content_id: String,
    expected_pre_state_content_id: String,
});

input!(CancelJobInput {
    session_id: String,
    job_id: String,
});

input!(ExportReportInput {
    session_id: String,
    #[serde(default = "default_format")]
    format: ReportFormat,
    output_relative_path: Option<String>,
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_and_content_id_grammars_are_strict() {
        let id = "a".repeat(32);
        assert!(is_session_id(&id));
        assert!(!is_session_id("short"));
        assert!(!is_session_id(&"!".repeat(32)));
        assert!(is_content_id(&format!("sha256:{}", "a".repeat(64))));
        assert!(!is_content_id(&format!("SHA256:{}", "a".repeat(64))));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let json = format!("{{\"sessionId\":\"{}\",\"extra\":1}}", "a".repeat(32));
        assert!(serde_json::from_str::<StatusInput>(&json).is_err());
    }

    #[test]
    fn defaults_are_applied() {
        let json = format!(
            "{{\"sessionId\":\"{}\",\"workloadId\":\"parse\"}}",
            "a".repeat(32)
        );
        let input: PerfBaselineInput = serde_json::from_str(&json).expect("valid");
        assert_eq!(input.runs, 20);
        assert_eq!(input.seed, None);
    }
}
