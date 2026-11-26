#![forbid(unsafe_code)]

//! Object-root structuredContent envelopes. Every field required by the
//! frozen contract is present, including `posted:false` and `approvalToken:null`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::CONTRACT_VERSION;
use crate::contracts::envelope::{ErrorRecord, Layer};
use crate::contracts::honesty::{HonestyScope, UnverifiedCase};
use crate::contracts::status::Confidence;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolEnvelope<D> {
    pub contract_version: String,
    pub layer: Layer,
    pub verdict: String,
    pub exit_code: i32,
    pub status: String,
    pub confidence: Confidence,
    pub honesty: HonestyScope,
    pub unverified: Vec<UnverifiedCase>,
    pub data: D,
    pub errors: Vec<ErrorRecord>,
    pub taint_blocked: bool,
    pub requires_fresh_session: bool,
    pub approval_token: (),
    pub posted: bool,
    pub truncated: bool,
}

impl<D> ToolEnvelope<D> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        layer: Layer,
        verdict: impl Into<String>,
        exit_code: i32,
        status: impl Into<String>,
        confidence: Confidence,
        honesty: HonestyScope,
        unverified: Vec<UnverifiedCase>,
        data: D,
    ) -> Self {
        Self {
            contract_version: CONTRACT_VERSION.to_owned(),
            layer,
            verdict: verdict.into(),
            exit_code,
            status: status.into(),
            confidence,
            honesty,
            unverified,
            data,
            errors: Vec::new(),
            taint_blocked: false,
            requires_fresh_session: false,
            approval_token: (),
            posted: false,
            truncated: false,
        }
    }

    pub fn with_error(mut self, code: impl Into<String>, message: impl Into<String>) -> Self {
        self.errors.push(ErrorRecord::new(code, message));
        self
    }
}

pub fn blocked<D>(
    layer: Layer,
    code: &str,
    message: &str,
    data: D,
    honesty: HonestyScope,
) -> ToolEnvelope<D> {
    ToolEnvelope::new(
        layer,
        "BLOCKED",
        6,
        "BLOCKED",
        Confidence::High,
        honesty,
        Vec::new(),
        data,
    )
    .with_error(code, message)
}

macro_rules! data {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name {
            $(
                pub $field: $ty,
            )*
        }
    };
}

data!(StatusData {
    session_id: String,
    state: String,
    active_job_id: Option<String>,
});

data!(SessionOpenData {
    session_id: String,
    expires_at: String,
    project_root: String,
});

data!(AnalyzeCouplingData {
    content_id: String,
    node_count: u64,
    edge_count: u64,
    scc_count: u64,
});

data!(Contribution {
    name: String,
    value: f64,
});

data!(Seam {
    seam_id: String,
    score: f64,
    contributions: Vec<Contribution>,
});

data!(ListSeamsData {
    graph_content_id: String,
    seams: Vec<Seam>,
});

data!(PlanStepData {
    content_id: String,
    graph_content_id: String,
    step_id: String,
    change_set_content_id: String,
});

data!(PreviewStepData {
    plan_content_id: String,
    step_id: String,
    writes: Vec<String>,
    deletes: Vec<String>,
    symlinks: Vec<String>,
});

data!(ApplyStepData {
    job_id: String,
    step_id: String,
    pre_state_manifest_content_id: String,
    post_state_manifest_content_id: String,
    receipt_content_id: String,
});

data!(ParityPrecheckData {
    content_id: String,
    stable_cases: u64,
    mutation_kill_rate: f64,
});

data!(ParityCheckData {
    content_id: String,
    stable_cases: u64,
    mutation_kill_rate: f64,
    unreviewed_touched_survivors: u64,
});

data!(ParityPostcheckData {
    content_id: String,
    stable_cases: u64,
    holdout_evaluated: bool,
    mutation_kill_rate: f64,
});

data!(PerfBaselineData {
    content_id: String,
    workload_id: String,
    run_count: u64,
    p95_nanoseconds: u64,
});

data!(PerfCompareData {
    content_id: String,
    baseline_content_id: String,
    workload_count: u64,
    reason_codes: Vec<String>,
});

data!(HashChainData {
    graph: String,
    plan: String,
    lock: String,
    baseline: String,
    proof: String,
});

data!(GateData {
    content_id: String,
    coupling_accepted: bool,
    parity_verdict: String,
    perf_verdict: String,
    hash_chain: HashChainData,
    reason_codes: Vec<String>,
});

data!(UndoData {
    receipt_content_id: String,
    restored_manifest_content_id: String,
    byte_exact: bool,
});

data!(CancelJobData {
    job_id: String,
    cancelled: bool,
});

data!(ExportReportData {
    content_id: String,
    format: String,
    output_relative_path: String,
    posted: bool,
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::honesty::parity_scope;

    #[test]
    fn envelope_serializes_required_fields() {
        let honesty = HonestyScope::parity(1, Vec::new()).expect("honesty");
        let envelope = ToolEnvelope::new(
            Layer::Cli,
            "DECOUPLED",
            0,
            "DECOUPLED",
            Confidence::High,
            honesty,
            Vec::new(),
            StatusData {
                session_id: "a".repeat(32),
                state: "open".to_owned(),
                active_job_id: None,
            },
        );
        let json = serde_json::to_value(&envelope).expect("serializes");
        for key in [
            "contractVersion",
            "layer",
            "verdict",
            "exitCode",
            "status",
            "confidence",
            "honesty",
            "unverified",
            "data",
            "errors",
            "taintBlocked",
            "requiresFreshSession",
            "approvalToken",
            "posted",
            "truncated",
        ] {
            assert!(json.get(key).is_some(), "missing {key}");
        }
        assert_eq!(json["approvalToken"], serde_json::Value::Null);
        assert_eq!(json["posted"], serde_json::Value::Bool(false));
        assert_eq!(
            json["honesty"]["scope"],
            serde_json::Value::String(parity_scope(1).expect("scope"))
        );
    }
}
