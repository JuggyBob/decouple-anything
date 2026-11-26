#![forbid(unsafe_code)]

//! Deterministic stage vocabulary, stage trait and session state for the
//! `analyze -> seams -> apply -> parity -> perf -> gate -> undo` pipeline.
//!
//! This module is deliberately independent of future implementation crates:
//! it carries only stage identity, predecessor links, content IDs and the
//! frozen five-stage hash chain assembled from the canonical model types that
//! already exist in W1a.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::{ContentId, HashChain};
use crate::core::error::CoreError;

/// The seven pipeline stages in their fixed execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StageKind {
    Analyze,
    Seams,
    Apply,
    Parity,
    Perf,
    Gate,
    Undo,
}

impl StageKind {
    pub const ORDER: [Self; 7] = [
        Self::Analyze,
        Self::Seams,
        Self::Apply,
        Self::Parity,
        Self::Perf,
        Self::Gate,
        Self::Undo,
    ];

    /// The five stages of the frozen canonical content chain.
    pub const CHAIN: [Self; 5] = [
        Self::Analyze,
        Self::Seams,
        Self::Parity,
        Self::Perf,
        Self::Gate,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::Analyze => 0,
            Self::Seams => 1,
            Self::Apply => 2,
            Self::Parity => 3,
            Self::Perf => 4,
            Self::Gate => 5,
            Self::Undo => 6,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Analyze => "analyze",
            Self::Seams => "seams",
            Self::Apply => "apply",
            Self::Parity => "parity",
            Self::Perf => "perf",
            Self::Gate => "gate",
            Self::Undo => "undo",
        }
    }

    /// The immediately preceding stage; `Analyze` has none.
    pub const fn predecessor_kind(self) -> Option<Self> {
        match self {
            Self::Analyze => None,
            Self::Seams => Some(Self::Analyze),
            Self::Apply => Some(Self::Seams),
            Self::Parity => Some(Self::Apply),
            Self::Perf => Some(Self::Parity),
            Self::Gate => Some(Self::Perf),
            Self::Undo => Some(Self::Gate),
        }
    }
}

/// One deterministic pipeline stage. Implementors own their input and output
/// content IDs; the session records them and checks the predecessor link.
pub trait Stage {
    fn kind(&self) -> StageKind;
    fn predecessor(&self) -> Option<&ContentId>;
    fn output(&self) -> &ContentId;

    /// Extra invariants; the default is no additional constraint.
    fn verify(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageRecord {
    pub kind: StageKind,
    pub predecessor: Option<ContentId>,
    pub output: ContentId,
}

/// Immutable-once-written stage log for one session. Stages must be recorded
/// in canonical order and each record must name its predecessor's output ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionState {
    records: BTreeMap<StageKind, StageRecord>,
}

impl SessionState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record<S: Stage>(&mut self, stage: &S) -> Result<StageRecord, CoreError> {
        stage.verify()?;
        let kind = stage.kind();
        if self.records.contains_key(&kind) {
            return Err(CoreError::DuplicateStage(kind));
        }
        if let Some((later, _)) = self.records.iter().find(|(recorded, _)| **recorded > kind) {
            return Err(CoreError::StageOrder {
                expected: *later,
                actual: kind,
            });
        }
        if let Some(previous) = kind.predecessor_kind() {
            let expected = &self
                .records
                .get(&previous)
                .ok_or(CoreError::MissingStage(previous))?
                .output;
            if stage.predecessor() != Some(expected) {
                return Err(CoreError::StagePredecessor {
                    kind,
                    expected: expected.to_string(),
                    actual: stage.predecessor().map(ContentId::to_string),
                });
            }
        } else if stage.predecessor().is_some() {
            return Err(CoreError::StagePredecessor {
                kind,
                expected: "none".to_owned(),
                actual: stage.predecessor().map(ContentId::to_string),
            });
        }
        let record = StageRecord {
            kind,
            predecessor: stage.predecessor().cloned(),
            output: stage.output().clone(),
        };
        self.records.insert(kind, record.clone());
        Ok(record)
    }

    pub fn get(&self, kind: StageKind) -> Option<&StageRecord> {
        self.records.get(&kind)
    }

    pub fn stage_count(&self) -> usize {
        self.records.len()
    }

    pub fn is_complete(&self) -> bool {
        StageKind::ORDER
            .iter()
            .all(|kind| self.records.contains_key(kind))
    }

    /// Assemble the frozen `graph -> plan -> lock -> baseline -> proof` chain
    /// from recorded stage outputs. Fails closed if any chain stage is absent.
    pub fn hash_chain(&self) -> Result<HashChain, CoreError> {
        let id = |kind: StageKind| -> Result<ContentId, CoreError> {
            Ok(self
                .records
                .get(&kind)
                .ok_or(CoreError::MissingStage(kind))?
                .output
                .clone())
        };
        let chain = HashChain {
            graph: id(StageKind::Analyze)?,
            plan: id(StageKind::Seams)?,
            lock: id(StageKind::Parity)?,
            baseline: id(StageKind::Perf)?,
            proof: id(StageKind::Gate)?,
        };
        if !chain.has_unique_stages() {
            return Err(CoreError::Model(
                crate::model::error::ModelError::InvalidStructure(
                    "hash chain stages must be unique",
                ),
            ));
        }
        Ok(chain)
    }
}
