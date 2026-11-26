#![forbid(unsafe_code)]

//! Case planning, disclosed masks and two-replay stabilization.
//!
//! Twenty adversarial slots are planned deterministically. Twelve sealed
//! holdout slots are represented by identifiers only; their bytes are never
//! read or copied here. A case is stable only when two replays agree and the
//! applied masks were disclosed before the replays ran.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::UnverifiedCase;
use crate::parity::child::ReplayTrace;
use crate::parity::error::ParityError;
use crate::parity::lock::{Language, Split};

pub const ADVERSARIAL_CASE_SLOTS: u32 = 20;
pub const SEALED_HOLDOUT_SLOTS: u32 = 12;
pub const MIN_STABLE_REPLAYS: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseSlot {
    pub case_id: String,
    pub split: Split,
    pub language: Language,
    pub seed: u64,
    pub adversarial: bool,
}

/// Deterministic plan for the twenty adversarial slots. Slots 01..12 are the
/// sealed holdout set; slots 13..20 are train cases.
pub fn adversarial_slots() -> Vec<CaseSlot> {
    let mut slots = Vec::with_capacity(ADVERSARIAL_CASE_SLOTS as usize);
    for index in 0..ADVERSARIAL_CASE_SLOTS {
        let number = index + 1;
        let split = if number <= SEALED_HOLDOUT_SLOTS {
            Split::Holdout
        } else {
            Split::Train
        };
        let language = match index % 3 {
            0 => Language::TypeScript,
            1 => Language::JavaScript,
            _ => Language::Python,
        };
        slots.push(CaseSlot {
            case_id: format!("{number:02}"),
            split,
            language,
            seed: 0x9e37_79b9_7f4a_7c15u64.wrapping_add(u64::from(number) * 0x9e37_79b9),
            adversarial: true,
        });
    }
    slots
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum MaskKind {
    Clock,
    Random,
    Network,
    Environment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosedMask {
    pub kind: MaskKind,
    pub content_id: ContentId,
    pub description: String,
}

/// Masks must be non-empty and unique by kind, and carry valid content
/// identifiers. Every applied mask is disclosed before stabilization.
pub fn validate_masks(masks: &[DisclosedMask]) -> Result<(), ParityError> {
    if masks.is_empty() {
        return Err(ParityError::Containment {
            reason: "undisclosed-mask".to_owned(),
        });
    }
    for (index, left) in masks.iter().enumerate() {
        for right in masks.iter().skip(index + 1) {
            if left.kind == right.kind {
                return Err(ParityError::Containment {
                    reason: "duplicate-mask".to_owned(),
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StabilizedCase {
    pub case_id: String,
    pub stable: bool,
    pub stable_replays: u32,
    pub trace_content_id: ContentId,
    pub unverified: Option<UnverifiedCase>,
}

/// Two disclosed-mask replays must produce byte-identical redacted traces and
/// the same exit code. Anything less is published as `unverified`, never as a
/// stable count contribution.
pub fn stabilize(
    case_id: &str,
    first: &ReplayTrace,
    second: &ReplayTrace,
    masks: &[DisclosedMask],
    replays: u32,
) -> Result<StabilizedCase, ParityError> {
    validate_masks(masks)?;
    let agree = first == second;
    let stable = replays >= MIN_STABLE_REPLAYS && agree && !first.truncated;
    let reason = if replays < MIN_STABLE_REPLAYS {
        "insufficient replays"
    } else if first.truncated || second.truncated {
        "captured output was clipped"
    } else {
        "replays disagree"
    };
    let unverified = if stable {
        None
    } else {
        Some(UnverifiedCase {
            case_id: case_id.to_owned(),
            reason: reason.to_owned(),
        })
    };
    Ok(StabilizedCase {
        case_id: case_id.to_owned(),
        stable,
        stable_replays: replays,
        trace_content_id: first.stdout_content_id.clone(),
        unverified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parity::lock::content_id_for;

    fn trace(seed: u8) -> ReplayTrace {
        ReplayTrace {
            stdout_content_id: content_id_for(&[seed; 16]),
            stderr_content_id: content_id_for(&[seed + 1; 16]),
            exit_code: 0,
            redacted: false,
            truncated: false,
        }
    }

    fn masks() -> Vec<DisclosedMask> {
        vec![
            DisclosedMask {
                kind: MaskKind::Clock,
                content_id: content_id_for(b"clock"),
                description: "clock fixed".to_owned(),
            },
            DisclosedMask {
                kind: MaskKind::Random,
                content_id: content_id_for(b"random"),
                description: "random fixed".to_owned(),
            },
            DisclosedMask {
                kind: MaskKind::Network,
                content_id: content_id_for(b"network"),
                description: "network denied".to_owned(),
            },
        ]
    }

    #[test]
    fn twenty_slots_are_deterministic_and_split() {
        let slots = adversarial_slots();
        assert_eq!(slots.len(), ADVERSARIAL_CASE_SLOTS as usize);
        assert_eq!(slots[0].case_id, "01");
        assert_eq!(slots[19].case_id, "20");
        assert_eq!(slots[0].split, Split::Holdout);
        assert_eq!(slots[11].split, Split::Holdout);
        assert_eq!(slots[12].split, Split::Train);
        assert!(slots.iter().all(|slot| slot.adversarial));
        assert_eq!(slots, adversarial_slots());
        assert_eq!(
            slots
                .iter()
                .filter(|slot| slot.split == Split::Holdout)
                .count(),
            SEALED_HOLDOUT_SLOTS as usize
        );
    }

    #[test]
    fn two_agreeing_replays_are_stable() {
        let result = stabilize("13", &trace(1), &trace(1), &masks(), 2).expect("stable");
        assert!(result.stable);
        assert_eq!(result.stable_replays, 2);
        assert!(result.unverified.is_none());
        assert_eq!(result.trace_content_id, trace(1).stdout_content_id);
    }

    #[test]
    fn disagreement_short_replay_and_clipping_are_unverified() {
        let disagree = stabilize("14", &trace(1), &trace(2), &masks(), 2).expect("unstable");
        assert!(!disagree.stable);
        assert_eq!(disagree.unverified.expect("case").case_id, "14");

        let short = stabilize("15", &trace(1), &trace(1), &masks(), 1).expect("short");
        assert!(!short.stable);

        let mut clipped = trace(1);
        clipped.truncated = true;
        let clipped = stabilize("16", &clipped, &clipped, &masks(), 2).expect("clipped");
        assert!(!clipped.stable);
    }

    #[test]
    fn undisclosed_or_duplicate_masks_are_refused() {
        assert!(validate_masks(&[]).is_err());
        let mut duplicated = masks();
        duplicated.push(duplicated[0].clone());
        assert!(validate_masks(&duplicated).is_err());
        assert!(stabilize("17", &trace(1), &trace(1), &[], 2).is_err());
    }
}
