#![forbid(unsafe_code)]

//! Canonical domain models for the v1.0.0 graph → plan → lock → baseline →
//! proof pipeline. All structs are strict (`deny_unknown_fields`), use
//! `BTreeMap` for maps and sorted vectors for ordered collections, and carry
//! stable SHA-256 content IDs computed over RFC 8785 canonical JSON.
//!
//! Frozen cross-cutting constants, statuses, envelopes and honesty helpers
//! live in `src/contracts` and are imported, never redefined here. This module
//! performs no I/O, executes no process and has no network access.

pub mod chain;
pub mod common;
pub mod coupling;
pub mod error;
pub mod gate;
pub mod jcs;
pub mod manifest;
pub mod parity;
pub mod perf;
pub mod plan;
pub mod proof;
pub mod validate;

pub use chain::{
    ChainStages, build_hash_chain, chain_is_ordered, report_matches_baseline, validate_chain,
};
pub use common::{
    EdgeKind, EffectKind, Language, NodeKind, PerfMethod, Split, SurvivorClass,
    normalize_reason_codes, reason_codes_are_canonical,
};
pub use coupling::{CouplingGraph, Edge, FileEntry, Metrics, MonolithManifest, Node, Span};
pub use error::ModelError;
pub use gate::{GateHonesty, GateResult};
pub use jcs::{
    canonical_bytes, canonical_json, checksum_without_self, content_id_of, content_id_without_self,
    integrity_checksum, sha256_hex,
};
pub use manifest::{FileManifest, ManifestEntry, ManifestKind};
pub use parity::{
    CaseRecord, Effect, MINIMUM_KILL_RATE, MutationSummary, ParityLock, Survivor, ValueRecord,
    parity_honesty_is_canonical,
};
pub use perf::{
    ALPHA, Fingerprint, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, PerfBaseline, PerfReport,
    PerfUnverified, Sample, Stats, UPPER_EQUIVALENCE_BOUND, WorkloadBaseline, WorkloadReport,
    bounds_are_canonical, expected_stats, required_fields_present, samples_after_warmup,
    stats_from_nanoseconds,
};
pub use plan::{
    Bridge, ChangeSet, CommandSpec, FileWrite, Rollback, SeamPlan, StepContract, SymlinkWrite,
    Verification,
};
pub use proof::{Proof, ProofEvidence};
pub use validate::{
    is_nonnegative, is_probability, is_sorted_by, is_sorted_unique_by, is_sorted_unique_strings,
    is_unit_closed, is_valid_case_id, is_valid_kebab_id, is_valid_mode, is_valid_node_id,
    is_valid_reason_code, is_valid_relative_path, is_valid_sample_id, nearest_rank,
};

// Frozen contract types are re-exported for model consumers; they are never
// redefined here.
pub use crate::contracts::hash_chain::{ContentId, HashChain, InvalidContentId};
pub use crate::contracts::honesty::{HonestyScope, PerfHonestyScope, UnverifiedCase};
pub use crate::contracts::status::{
    Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus,
};
