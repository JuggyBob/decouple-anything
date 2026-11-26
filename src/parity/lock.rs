#![forbid(unsafe_code)]

//! Canonical `ParityLock` stage and its integrity checks.
//!
//! The struct mirrors `contracts/parity-lock.schema.json` exactly: closed
//! enums, `deny_unknown_fields`, sorted vectors and content identifiers only.
//! Holdout bytes never appear; sealed cases contribute content IDs alone.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::CONTRACT_VERSION;
use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::{HonestyScope, UnverifiedCase};
use crate::contracts::status::ParityVerdict;
use crate::parity::error::ParityError;
use crate::util::jcs::canonical_sha256_hex;

/// SHA-256 of raw bytes expressed as a frozen content identifier.
pub fn content_id_for(bytes: &[u8]) -> ContentId {
    ContentId::new(format!("sha256:{}", crate::util::jcs::sha256_hex(bytes)))
        .expect("sha256 hex is a valid content identifier")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValueRecord {
    pub name: String,
    pub content_id: ContentId,
    pub redacted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum EffectKind {
    Stdout,
    Stderr,
    Return,
    File,
    NetworkDenied,
    ClockMasked,
    RandomMasked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Effect {
    pub kind: EffectKind,
    pub name: String,
    pub content_id: ContentId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Split {
    Train,
    Holdout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Language {
    TypeScript,
    JavaScript,
    Python,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseRecord {
    pub case_id: String,
    pub split: Split,
    pub language: Language,
    pub seed: u64,
    pub stable_case_count_contribution: u8,
    pub input_content_id: ContentId,
    pub expected_trace_content_id: ContentId,
    pub observed_trace_content_id: ContentId,
    pub stable_replays: u32,
    pub excluded: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MutationSummary {
    pub total: u32,
    pub killed: u32,
    pub survived: u32,
    pub timed_out: u32,
    pub not_viable: u32,
    pub equivalent: u32,
    pub kill_rate: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SurvivorClassification {
    Unreviewed,
    Equivalent,
    NotViable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Survivor {
    pub mutation_id: String,
    pub function_id: String,
    pub touched_function: bool,
    pub reviewed: bool,
    pub classification: SurvivorClassification,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParityLock {
    pub contract_version: String,
    pub content_id: ContentId,
    pub graph_content_id: ContentId,
    pub plan_content_id: ContentId,
    pub previous_content_id: ContentId,
    pub pre_call_inputs: Vec<ValueRecord>,
    pub post_call_arg_state: Vec<ValueRecord>,
    pub effects: Vec<Effect>,
    pub cases: Vec<CaseRecord>,
    pub mutation: MutationSummary,
    pub survivors: Vec<Survivor>,
    pub integrity_checksum: String,
    pub honesty: HonestyScope,
    pub unverified: Vec<UnverifiedCase>,
}

/// JCS body used for the integrity checksum. The checksum field is excluded
/// so that recomputation cannot depend on itself.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IntegrityBody<'a> {
    contract_version: &'a str,
    content_id: &'a ContentId,
    graph_content_id: &'a ContentId,
    plan_content_id: &'a ContentId,
    previous_content_id: &'a ContentId,
    pre_call_inputs: &'a [ValueRecord],
    post_call_arg_state: &'a [ValueRecord],
    effects: &'a [Effect],
    cases: &'a [CaseRecord],
    mutation: &'a MutationSummary,
    survivors: &'a [Survivor],
    honesty: &'a HonestyScope,
    unverified: &'a [UnverifiedCase],
}

impl ParityLock {
    fn integrity_body(&self) -> IntegrityBody<'_> {
        IntegrityBody {
            contract_version: &self.contract_version,
            content_id: &self.content_id,
            graph_content_id: &self.graph_content_id,
            plan_content_id: &self.plan_content_id,
            previous_content_id: &self.previous_content_id,
            pre_call_inputs: &self.pre_call_inputs,
            post_call_arg_state: &self.post_call_arg_state,
            effects: &self.effects,
            cases: &self.cases,
            mutation: &self.mutation,
            survivors: &self.survivors,
            honesty: &self.honesty,
            unverified: &self.unverified,
        }
    }

    pub fn compute_integrity(&self) -> Result<String, ParityError> {
        canonical_sha256_hex(&self.integrity_body()).map_err(|error| ParityError::Internal {
            reason: error.to_string(),
        })
    }

    pub fn verify_integrity(&self) -> Result<(), ParityVerdict> {
        match self.compute_integrity() {
            Ok(expected) if expected.as_bytes() == self.integrity_checksum.as_bytes() => Ok(()),
            _ => Err(ParityVerdict::Tampered),
        }
    }

    pub fn verify_chain(&self, expected_previous: &ContentId) -> Result<(), ParityVerdict> {
        if self.previous_content_id == *expected_previous {
            Ok(())
        } else {
            Err(ParityVerdict::Stale)
        }
    }

    pub fn content_id(&self) -> Result<ContentId, ParityError> {
        let canonical =
            crate::util::jcs::canonical_json(self).map_err(|error| ParityError::Internal {
                reason: error.to_string(),
            })?;
        Ok(content_id_for(canonical.as_bytes()))
    }

    /// Return the number of stable cases that contribute to the honesty count.
    pub fn stable_case_count(&self) -> u64 {
        self.cases
            .iter()
            .filter(|case| case.stable_case_count_contribution == 1 && !case.excluded)
            .count() as u64
    }

    /// Structural checks that do not depend on an observed replay.
    pub fn verify_structure(&self) -> Result<u64, ParityVerdict> {
        if self.contract_version != CONTRACT_VERSION || self.cases.is_empty() {
            return Err(ParityVerdict::Tampered);
        }
        self.verify_integrity()?;
        let recorded = crate::parity::honesty::verify(&self.honesty)?;
        if !self
            .pre_call_inputs
            .windows(2)
            .all(|pair| pair[0].name <= pair[1].name)
        {
            return Err(ParityVerdict::Tampered);
        }
        if !self
            .post_call_arg_state
            .windows(2)
            .all(|pair| pair[0].name <= pair[1].name)
        {
            return Err(ParityVerdict::Tampered);
        }
        if !self.effects.windows(2).all(|pair| {
            let left = (&pair[0].kind, pair[0].name.as_str());
            let right = (&pair[1].kind, pair[1].name.as_str());
            effect_sort_key(left) <= effect_sort_key(right)
        }) {
            return Err(ParityVerdict::Tampered);
        }
        if !self
            .cases
            .windows(2)
            .all(|pair| pair[0].case_id <= pair[1].case_id)
        {
            return Err(ParityVerdict::Tampered);
        }
        if !self
            .survivors
            .windows(2)
            .all(|pair| pair[0].mutation_id <= pair[1].mutation_id)
        {
            return Err(ParityVerdict::Tampered);
        }
        if !self.unverified.windows(2).all(|pair| {
            (pair[0].case_id.as_str(), pair[0].reason.as_str())
                <= (pair[1].case_id.as_str(), pair[1].reason.as_str())
        }) {
            return Err(ParityVerdict::Tampered);
        }
        for case in &self.cases {
            if !is_two_digits(&case.case_id)
                || case.stable_case_count_contribution > 1
                || case.stable_replays < 2
            {
                return Err(ParityVerdict::Tampered);
            }
            if case.excluded
                && !self
                    .unverified
                    .iter()
                    .any(|item| item.case_id == case.case_id)
            {
                return Err(ParityVerdict::Tampered);
            }
        }
        let stable = self.stable_case_count();
        if recorded != stable {
            return Err(ParityVerdict::Tampered);
        }
        Ok(stable)
    }
}

fn effect_sort_key<'a>(kind_and_name: (&'a EffectKind, &'a str)) -> (u8, &'a str) {
    let code = match kind_and_name.0 {
        EffectKind::Stdout => 0,
        EffectKind::Stderr => 1,
        EffectKind::Return => 2,
        EffectKind::File => 3,
        EffectKind::NetworkDenied => 4,
        EffectKind::ClockMasked => 5,
        EffectKind::RandomMasked => 6,
    };
    (code, kind_and_name.1)
}

fn is_two_digits(value: &str) -> bool {
    value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parity::honesty::build as build_honesty;

    fn id(seed: u8) -> ContentId {
        content_id_for(&[seed; 32])
    }

    fn case(number: u8, contribution: u8, excluded: bool) -> CaseRecord {
        CaseRecord {
            case_id: format!("{number:02}"),
            split: Split::Train,
            language: Language::TypeScript,
            seed: 7,
            stable_case_count_contribution: contribution,
            input_content_id: id(number),
            expected_trace_content_id: id(number + 20),
            observed_trace_content_id: id(number + 20),
            stable_replays: 2,
            excluded,
        }
    }

    fn mutation() -> MutationSummary {
        MutationSummary {
            total: 10,
            killed: 10,
            survived: 0,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate: 1.0,
        }
    }

    fn lock(cases: Vec<CaseRecord>) -> ParityLock {
        let stable = cases
            .iter()
            .filter(|case| case.stable_case_count_contribution == 1 && !case.excluded)
            .count() as u64;
        let honesty = build_honesty(stable, Vec::new()).expect("honesty");
        let mut value = ParityLock {
            contract_version: CONTRACT_VERSION.to_owned(),
            content_id: id(1),
            graph_content_id: id(2),
            plan_content_id: id(3),
            previous_content_id: id(4),
            pre_call_inputs: Vec::new(),
            post_call_arg_state: Vec::new(),
            effects: Vec::new(),
            cases,
            mutation: mutation(),
            survivors: Vec::new(),
            integrity_checksum: String::new(),
            honesty,
            unverified: Vec::new(),
        };
        value.integrity_checksum = value.compute_integrity().expect("integrity");
        value
    }

    #[test]
    fn content_id_is_frozen_format() {
        let value = content_id_for(b"abc");
        assert!(value.as_str().starts_with("sha256:"));
        assert_eq!(value.as_str().len(), 71);
        assert_eq!(
            value.as_str(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn integrity_is_byte_exact_and_detects_change() {
        let value = lock(vec![case(1, 1, false), case(2, 1, false)]);
        assert_eq!(value.verify_integrity(), Ok(()));
        assert_eq!(value.verify_structure(), Ok(2));
        let mut changed = value.clone();
        changed.previous_content_id = id(99);
        assert_eq!(changed.verify_integrity(), Err(ParityVerdict::Tampered));
        assert_eq!(value.verify_chain(&id(4)), Ok(()));
        assert_eq!(value.verify_chain(&id(5)), Err(ParityVerdict::Stale));
        assert!(value.content_id().is_ok());
    }

    #[test]
    fn honesty_count_must_match_stable_cases() {
        let mut value = lock(vec![case(1, 1, false)]);
        value.honesty = build_honesty(2, Vec::new()).expect("honesty");
        value.integrity_checksum = value.compute_integrity().expect("integrity");
        assert_eq!(value.verify_structure(), Err(ParityVerdict::Tampered));
    }

    #[test]
    fn excluded_case_must_be_disclosed() {
        // One stable train case and one excluded case: the honesty count is 1.
        let value = lock(vec![case(1, 1, false), case(2, 0, true)]);
        assert_eq!(value.stable_case_count(), 1);
        assert_eq!(value.verify_structure(), Err(ParityVerdict::Tampered));
    }

    #[test]
    fn malformed_case_ids_are_tampered() {
        let mut bad = case(1, 1, false);
        bad.case_id = "1x".to_owned();
        bad.stable_replays = 1;
        let value = lock(vec![bad]);
        assert_eq!(value.verify_structure(), Err(ParityVerdict::Tampered));
    }

    #[test]
    fn ordering_helpers_are_total() {
        assert!(is_two_digits("09"));
        assert!(!is_two_digits("9"));
        assert!(!is_two_digits("001"));
        assert_eq!(effect_sort_key((&EffectKind::RandomMasked, "x")).0, 6);
        assert_eq!(effect_sort_key((&EffectKind::Stdout, "x")).0, 0);
    }
}
