#![forbid(unsafe_code)]

//! Content identifiers and environment/toolchain fingerprints.
//!
//! A comparison is only meaningful when environment, toolchain, operating
//! system and CPU identifiers agree between baseline and candidate. Those
//! fields are hashed with RFC 8785 JCS so a report can detect machine drift.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::util::jcs::{canonical_sha256_hex, sha256_hex};

/// Six-field fingerprint stored on both baseline workloads and reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fingerprint {
    pub workload: ContentId,
    pub binary: ContentId,
    pub environment: ContentId,
    pub toolchain: ContentId,
    pub os: ContentId,
    pub cpu: ContentId,
}

/// Raw inputs hashed into a [`Fingerprint`]. No field may be inferred from
/// ambient process state by this module; callers supply the recorded values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FingerprintParts {
    pub workload: String,
    pub binary: String,
    pub environment: String,
    pub toolchain: String,
    pub os: String,
    pub cpu: String,
}

/// Wrap a lowercase SHA-256 digest as a validated content ID.
pub fn content_id(bytes: &[u8]) -> ContentId {
    make_content_id(sha256_hex(bytes))
}

/// Hash an arbitrary byte slice into a `sha256:` content ID.
pub fn sha256_content_id(bytes: &[u8]) -> ContentId {
    content_id(bytes)
}

fn make_content_id(hex: String) -> ContentId {
    ContentId::new(format!("sha256:{hex}")).expect("sha256 digest is a valid content id")
}

fn hash_field(label: &str, value: &str) -> ContentId {
    let mut map = BTreeMap::new();
    map.insert(label.to_owned(), value.to_owned());
    match canonical_sha256_hex(&map) {
        Ok(hex) => make_content_id(hex),
        Err(_) => content_id(format!("{label}\0{value}").as_bytes()),
    }
}

/// Derive the six canonical content IDs from recorded raw inputs.
pub fn candidate_fingerprint(parts: &FingerprintParts) -> Fingerprint {
    Fingerprint {
        workload: hash_field("workload", &parts.workload),
        binary: hash_field("binary", &parts.binary),
        environment: hash_field("environment", &parts.environment),
        toolchain: hash_field("toolchain", &parts.toolchain),
        os: hash_field("os", &parts.os),
        cpu: hash_field("cpu", &parts.cpu),
    }
}

/// True when environment, toolchain, OS or CPU drifted between measurements.
/// Binary and workload IDs are expected to differ and are not compared.
pub fn fingerprint_drift(baseline: &Fingerprint, candidate: &Fingerprint) -> bool {
    baseline.environment != candidate.environment
        || baseline.toolchain != candidate.toolchain
        || baseline.os != candidate.os
        || baseline.cpu != candidate.cpu
}
