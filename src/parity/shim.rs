#![forbid(unsafe_code)]

//! Tool-owned, hash-manifested shims.
//!
//! The verifier owns every executable it may invoke. A shim is admitted only
//! when its bytes have a frozen content identifier and its absolute program
//! is supplied by the tool owner. Repository-controlled programs, holdout
//! paths and traversal are refused before any child is spawned.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::ParityVerdict;
use crate::parity::error::ParityError;
use crate::util::jcs::canonical_sha256_hex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShimEntry {
    pub name: String,
    pub content_id: ContentId,
    pub program: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimManifest {
    entries: BTreeMap<String, ShimEntry>,
    digest: String,
}

/// Refuse any program that is repository-controlled or resembles a holdout.
/// This is the only gate between untrusted paths and child execution.
pub fn reject_repository_controlled(program: &str) -> Result<(), ParityError> {
    let lower = program.to_ascii_lowercase();
    if lower.contains("holdout")
        || lower.contains("contracts/")
        || lower.contains("contracts\\")
        || program.contains("..")
        || program.contains('\0')
        || program.chars().any(char::is_control)
    {
        return Err(ParityError::RepositoryShim {
            reason: "non-tool-owned".to_owned(),
        });
    }
    let absolute = program.starts_with('/')
        || program.starts_with('\\')
        || (program.len() >= 3
            && program.as_bytes()[1] == b':'
            && (program.as_bytes()[2] == b'/' || program.as_bytes()[2] == b'\\'));
    if !absolute {
        return Err(ParityError::RepositoryShim {
            reason: "relative-program".to_owned(),
        });
    }
    Ok(())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

impl ShimManifest {
    pub fn new(entries: Vec<ShimEntry>) -> Result<Self, ParityError> {
        let mut map = BTreeMap::new();
        for entry in entries {
            if entry.name.is_empty() {
                return Err(ParityError::ShimManifest {
                    name: "<empty>".to_owned(),
                });
            }
            reject_repository_controlled(&entry.program)?;
            if map.insert(entry.name.clone(), entry).is_some() {
                return Err(ParityError::ShimManifest {
                    name: "duplicate".to_owned(),
                });
            }
        }
        if map.is_empty() {
            return Err(ParityError::ShimManifest {
                name: "<none>".to_owned(),
            });
        }
        let digest = canonical_sha256_hex(&map).map_err(|error| ParityError::Internal {
            reason: error.to_string(),
        })?;
        Ok(Self {
            entries: map,
            digest,
        })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&ShimEntry> {
        self.entries.get(name)
    }

    /// Verify the whole manifest; called once at startup.
    pub fn verify_at_startup(&self) -> Result<(), ParityVerdict> {
        self.verify_digest()
    }

    /// Verify the manifest and the named shim before each invocation.
    pub fn verify_before_call(&self, name: &str) -> Result<&ShimEntry, ParityVerdict> {
        self.verify_digest()?;
        match self.entries.get(name) {
            Some(entry) => Ok(entry),
            None => Err(ParityVerdict::Tampered),
        }
    }

    fn verify_digest(&self) -> Result<(), ParityVerdict> {
        let recomputed =
            canonical_sha256_hex(&self.entries).map_err(|_| ParityVerdict::Tampered)?;
        if constant_time_eq(recomputed.as_bytes(), self.digest.as_bytes()) {
            Ok(())
        } else {
            Err(ParityVerdict::Tampered)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parity::lock::content_id_for;

    fn entry(name: &str, program: &str) -> ShimEntry {
        ShimEntry {
            name: name.to_owned(),
            content_id: content_id_for(format!("shim:{name}").as_bytes()),
            program: program.to_owned(),
        }
    }

    #[test]
    fn tool_owned_manifest_verifies() {
        let manifest = ShimManifest::new(vec![
            entry("replay", "C:/tools/decouple/shim.exe"),
            entry("record", "C:/tools/decouple/record.exe"),
        ])
        .expect("manifest");
        assert_eq!(manifest.len(), 2);
        assert!(!manifest.is_empty());
        assert_eq!(manifest.digest().len(), 64);
        assert_eq!(manifest.verify_at_startup(), Ok(()));
        assert_eq!(
            manifest
                .verify_before_call("replay")
                .map(|e| e.name.as_str()),
            Ok("replay")
        );
        assert_eq!(
            manifest.verify_before_call("missing"),
            Err(ParityVerdict::Tampered)
        );
    }

    #[test]
    fn tampered_digest_is_detected() {
        let mut manifest =
            ShimManifest::new(vec![entry("replay", "C:/tools/shim.exe")]).expect("manifest");
        manifest.digest.push('0');
        assert_eq!(manifest.verify_at_startup(), Err(ParityVerdict::Tampered));
        assert_eq!(
            manifest.verify_before_call("replay"),
            Err(ParityVerdict::Tampered)
        );
    }

    #[test]
    fn repository_controlled_programs_are_refused() {
        for path in [
            "contracts/holdouts/01/run.js",
            "C:/repo/contracts/holdouts/01/run.js",
            "C:/repo/../tools/shim.exe",
            "./shim.exe",
            "shim.exe",
            "C:/repo/holdout.shim",
        ] {
            assert!(
                reject_repository_controlled(path).is_err(),
                "admitted {path}"
            );
        }
        assert!(reject_repository_controlled("C:/tools/shim.exe").is_ok());
        assert!(reject_repository_controlled("/usr/local/bin/shim").is_ok());
    }

    #[test]
    fn manifest_rejects_empty_duplicate_and_bad_entries() {
        assert!(ShimManifest::new(Vec::new()).is_err());
        assert!(ShimManifest::new(vec![entry("", "C:/tools/shim.exe")]).is_err());
        assert!(
            ShimManifest::new(vec![
                entry("same", "C:/tools/a.exe"),
                entry("same", "C:/tools/b.exe"),
            ])
            .is_err()
        );
        assert!(ShimManifest::new(vec![entry("bad", "relative.exe")]).is_err());
    }

    #[test]
    fn constant_time_eq_is_exact() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
