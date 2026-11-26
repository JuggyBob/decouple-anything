#![forbid(unsafe_code)]

//! Content IDs and the canonical graph → plan → lock → baseline → proof chain.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ContentId(String);

impl ContentId {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidContentId> {
        let value = value.into();
        if !is_valid(&value) {
            return Err(InvalidContentId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl FromStr for ContentId {
    type Err = InvalidContentId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl AsRef<str> for ContentId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ContentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidContentId;

impl fmt::Display for InvalidContentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("content ID must be sha256: plus 64 lowercase hexadecimal characters")
    }
}

impl std::error::Error for InvalidContentId {}

pub fn is_valid(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .map(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashChain {
    pub graph: ContentId,
    pub plan: ContentId,
    pub lock: ContentId,
    pub baseline: ContentId,
    pub proof: ContentId,
}

impl HashChain {
    pub const fn stages(&self) -> [&ContentId; 5] {
        [
            &self.graph,
            &self.plan,
            &self.lock,
            &self.baseline,
            &self.proof,
        ]
    }

    pub fn has_unique_stages(&self) -> bool {
        let stages = self.stages();
        (1..stages.len()).all(|index| !stages[..index].contains(&stages[index]))
    }
}
