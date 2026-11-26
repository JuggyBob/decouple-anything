#![forbid(unsafe_code)]

//! RFC 8785 JCS canonical JSON and SHA-256 content IDs for the seam stage.
//!
//! Only the JSON subset used by the frozen schema is represented: null,
//! booleans, unsigned integers, exact decimal numbers, strings, arrays and
//! objects with lexicographically sorted keys. Floating values are never
//! serialized from `f64` directly: callers pass their exact decimal text via
//! [`CValue::Number`], so byte output is identical on every platform.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::model::{
    Bridge, ChangeSet, CommandSpec, Confidence, EdgeKind, EdgeView, FileEntryView, FileWrite,
    GraphView, MetricsView, MonolithView, NodeKind, NodeView, Rollback, ScoreContribution,
    ScoredCandidate, SeamPlan, SpanView, StepContract, SymlinkWrite, Verification,
};

/// A canonical JSON value restricted to the schema's JSON subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CValue {
    Null,
    Bool(bool),
    Int(u64),
    /// Exact, already-canonical decimal text (no leading zeros, no exponent).
    Number(String),
    Str(String),
    Arr(Vec<CValue>),
    Obj(BTreeMap<String, CValue>),
}

impl CValue {
    pub fn obj<const N: usize>(entries: [(&str, CValue); N]) -> Self {
        let mut map = BTreeMap::new();
        for (key, value) in entries {
            map.insert(key.to_owned(), value);
        }
        Self::Obj(map)
    }

    pub fn string(value: impl Into<String>) -> Self {
        Self::Str(value.into())
    }
}

/// Append a JCS-escaped JSON string (RFC 8785 §3.2.2.2).
fn push_json_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{0009}' => output.push_str("\\t"),
            '\u{000a}' => output.push_str("\\n"),
            '\u{000c}' => output.push_str("\\f"),
            '\u{000d}' => output.push_str("\\r"),
            other if (other as u32) < 0x20 => {
                let _ = write!(output, "\\u{:04x}", other as u32);
            }
            other => output.push(other),
        }
    }
    output.push('"');
}

/// Serialize a canonical value to compact RFC 8785 JSON bytes.
pub fn canonicalize(value: &CValue) -> Vec<u8> {
    let mut output = String::new();
    push_canonical(&mut output, value);
    output.into_bytes()
}

fn push_canonical(output: &mut String, value: &CValue) {
    match value {
        CValue::Null => output.push_str("null"),
        CValue::Bool(true) => output.push_str("true"),
        CValue::Bool(false) => output.push_str("false"),
        CValue::Int(number) => {
            let _ = write!(output, "{number}");
        }
        CValue::Number(text) => output.push_str(text),
        CValue::Str(text) => push_json_string(output, text),
        CValue::Arr(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                push_canonical(output, item);
            }
            output.push(']');
        }
        CValue::Obj(entries) => {
            output.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                push_json_string(output, key);
                output.push(':');
                push_canonical(output, item);
            }
            output.push('}');
        }
    }
}

/// SHA-256 over canonical JSON bytes, rendered as `sha256:` + lowercase hex.
pub fn content_id(value: &CValue) -> String {
    use sha2::{Digest, Sha256};
    let bytes = canonicalize(value);
    let digest = Sha256::digest(&bytes);
    let mut result = String::with_capacity(71);
    result.push_str("sha256:");
    for byte in digest {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

/// Convert a value into its canonical JSON form.
pub trait ToCValue {
    fn to_cvalue(&self) -> CValue;
}

impl<T: ToCValue + ?Sized> ToCValue for &T {
    fn to_cvalue(&self) -> CValue {
        (*self).to_cvalue()
    }
}

impl ToCValue for CValue {
    fn to_cvalue(&self) -> CValue {
        self.clone()
    }
}

impl ToCValue for () {
    fn to_cvalue(&self) -> CValue {
        CValue::Null
    }
}

impl ToCValue for bool {
    fn to_cvalue(&self) -> CValue {
        CValue::Bool(*self)
    }
}

impl ToCValue for u32 {
    fn to_cvalue(&self) -> CValue {
        CValue::Int(u64::from(*self))
    }
}

impl ToCValue for u64 {
    fn to_cvalue(&self) -> CValue {
        CValue::Int(*self)
    }
}

impl ToCValue for usize {
    fn to_cvalue(&self) -> CValue {
        CValue::Int(*self as u64)
    }
}

impl ToCValue for str {
    fn to_cvalue(&self) -> CValue {
        CValue::Str(self.to_owned())
    }
}

impl ToCValue for String {
    fn to_cvalue(&self) -> CValue {
        CValue::Str(self.clone())
    }
}

impl<T: ToCValue> ToCValue for Vec<T> {
    fn to_cvalue(&self) -> CValue {
        CValue::Arr(self.iter().map(ToCValue::to_cvalue).collect())
    }
}

impl<T: ToCValue> ToCValue for Option<T> {
    fn to_cvalue(&self) -> CValue {
        match self {
            Some(value) => value.to_cvalue(),
            None => CValue::Null,
        }
    }
}

impl ToCValue for GraphView {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("contractVersion", self.contract_version.to_cvalue()),
            ("contentId", self.content_id.to_cvalue()),
            ("inputContentId", self.input_content_id.to_cvalue()),
            ("previousContentId", CValue::Null),
            ("monolith", self.monolith.to_cvalue()),
            ("nodes", self.nodes.to_cvalue()),
            ("edges", self.edges.to_cvalue()),
            ("sccs", self.sccs.to_cvalue()),
            ("metrics", self.metrics.to_cvalue()),
        ])
    }
}

impl ToCValue for MonolithView {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("files", self.files.to_cvalue()),
            ("languages", self.languages.to_cvalue()),
        ])
    }
}

impl ToCValue for FileEntryView {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("path", self.path.to_cvalue()),
            ("contentId", self.content_id.to_cvalue()),
            ("language", self.language.to_cvalue()),
        ])
    }
}

impl ToCValue for NodeView {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("id", self.id.to_cvalue()),
            ("path", self.path.to_cvalue()),
            ("symbol", self.symbol.to_cvalue()),
            ("kind", self.kind.to_cvalue()),
            ("span", self.span.to_cvalue()),
            ("exports", self.exports.to_cvalue()),
        ])
    }
}

impl ToCValue for SpanView {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("startLine", self.start_line.to_cvalue()),
            ("startColumn", self.start_column.to_cvalue()),
            ("endLine", self.end_line.to_cvalue()),
            ("endColumn", self.end_column.to_cvalue()),
            ("startByte", self.start_byte.to_cvalue()),
            ("endByte", self.end_byte.to_cvalue()),
        ])
    }
}

impl ToCValue for EdgeView {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("from", self.from.to_cvalue()),
            ("to", self.to.to_cvalue()),
            ("kind", self.kind.to_cvalue()),
            ("runtime", self.runtime.to_cvalue()),
            ("evidenceId", self.evidence_id.to_cvalue()),
            ("confidence", self.confidence.to_cvalue()),
        ])
    }
}

impl ToCValue for MetricsView {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("nodeCount", self.node_count.to_cvalue()),
            ("edgeCount", self.edge_count.to_cvalue()),
            ("runtimeEdgeCount", self.runtime_edge_count.to_cvalue()),
            ("typeOnlyEdgeCount", self.type_only_edge_count.to_cvalue()),
            ("sccCount", self.scc_count.to_cvalue()),
            ("cycleEdgeCount", self.cycle_edge_count.to_cvalue()),
        ])
    }
}

impl ToCValue for NodeKind {
    fn to_cvalue(&self) -> CValue {
        let text = match self {
            Self::Module => "module",
            Self::Function => "function",
            Self::Class => "class",
            Self::Variable => "variable",
            Self::Type => "type",
            Self::Unknown => "unknown",
        };
        CValue::Str(text.to_owned())
    }
}

impl ToCValue for EdgeKind {
    fn to_cvalue(&self) -> CValue {
        let text = match self {
            Self::Import => "import",
            Self::Call => "call",
            Self::SharedState => "shared-state",
            Self::TypeOnly => "type-only",
            Self::Reexport => "reexport",
            Self::Unknown => "unknown",
        };
        CValue::Str(text.to_owned())
    }
}

impl ToCValue for Confidence {
    fn to_cvalue(&self) -> CValue {
        let text = match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        };
        CValue::Str(text.to_owned())
    }
}

impl ToCValue for ScoreContribution {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("name", self.name.to_cvalue()),
            ("raw", self.raw.to_cvalue()),
            ("weight", self.weight.to_cvalue()),
            ("value", self.value.to_cvalue()),
        ])
    }
}

impl ToCValue for ScoredCandidate {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("nodeId", self.node_id.to_cvalue()),
            ("stepId", self.step_id.to_cvalue()),
            ("scoreMillis", self.score_millis.to_cvalue()),
            ("contributions", self.contributions.to_cvalue()),
        ])
    }
}

impl ToCValue for FileWrite {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("path", self.path.to_cvalue()),
            ("contentId", self.content_id.to_cvalue()),
            ("mode", self.mode.to_cvalue()),
        ])
    }
}

impl ToCValue for SymlinkWrite {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("path", self.path.to_cvalue()),
            ("target", self.target.to_cvalue()),
        ])
    }
}

impl ToCValue for Bridge {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("path", self.path.to_cvalue()),
            ("target", self.target.to_cvalue()),
            ("contentId", self.content_id.to_cvalue()),
            ("expiresAtStep", self.expires_at_step.to_cvalue()),
        ])
    }
}

impl ToCValue for ChangeSet {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("contentId", self.content_id.to_cvalue()),
            ("writes", self.writes.to_cvalue()),
            ("deletes", self.deletes.to_cvalue()),
            ("symlinks", self.symlinks.to_cvalue()),
            ("bridges", self.bridges.to_cvalue()),
        ])
    }
}

impl ToCValue for CommandSpec {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("program", self.program.to_cvalue()),
            ("args", self.args.to_cvalue()),
        ])
    }
}

impl ToCValue for Verification {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("parityPrecheck", self.parity_precheck.to_cvalue()),
            ("parityPostcheck", self.parity_postcheck.to_cvalue()),
            ("perfCompare", self.perf_compare.to_cvalue()),
            ("commands", self.commands.to_cvalue()),
        ])
    }
}

impl ToCValue for Rollback {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            (
                "preStateManifestContentId",
                self.pre_state_manifest_content_id.to_cvalue(),
            ),
            ("byteExact", self.byte_exact.to_cvalue()),
            (
                "globalPromotionLock",
                self.global_promotion_lock.to_cvalue(),
            ),
        ])
    }
}

impl ToCValue for StepContract {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("stepId", self.step_id.to_cvalue()),
            ("index", self.index.to_cvalue()),
            ("title", self.title.to_cvalue()),
            ("rationale", self.rationale.to_cvalue()),
            (
                "seamScore",
                CValue::Number(super::score::format_score(self.seam_score)),
            ),
            ("frozenApi", self.frozen_api.to_cvalue()),
            ("inputNodeIds", self.input_node_ids.to_cvalue()),
            ("changeSet", self.change_set.to_cvalue()),
            ("verification", self.verification.to_cvalue()),
            ("rollback", self.rollback.to_cvalue()),
        ])
    }
}

impl ToCValue for SeamPlan {
    fn to_cvalue(&self) -> CValue {
        CValue::obj([
            ("contractVersion", self.contract_version.to_cvalue()),
            ("contentId", self.content_id.to_cvalue()),
            ("graphContentId", self.graph_content_id.to_cvalue()),
            ("previousContentId", CValue::Null),
            ("steps", self.steps.to_cvalue()),
        ])
    }
}

/// Hash any value that implements [`ToCValue`] into a content ID.
pub fn content_id_of<T: ToCValue>(value: &T) -> String {
    content_id(&value.to_cvalue())
}
