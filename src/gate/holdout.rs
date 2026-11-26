#![forbid(unsafe_code)]

//! Atomic opening of the sealed holdout set.
//!
//! No agent-facing read path exists. Runtime opens one capability directory,
//! verifies `contracts/golden-manifest.sha256` against the frozen digest, then
//! verifies every listed holdout file. Only on complete success does it return
//! content IDs; every failure returns no partial opening and no bytes.
//!
//! API references:
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/struct.Dir.html>
//! - <https://docs.rs/cap-fs-ext/4.0.3/cap_fs_ext/trait.DirExt.html>
//! - <https://docs.rs/sha2/0.11.2/sha2/>

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::contracts::hash_chain::{ContentId, is_valid as is_valid_content_id};
use crate::model::error::ModelError;
use crate::model::jcs::sha256_hex;
use crate::security::capability::{SafePath, WorktreeDir};
use crate::security::error::SecurityError;

pub const GOLDEN_MANIFEST_RELATIVE: &str = "contracts/golden-manifest.sha256";
pub const GOLDEN_MANIFEST_SHA256: &str =
    "a727bcb9a786178f89e51b0c96ca40021ea592daf3a79fb6d525d68d9525c06b";
pub const HOLDOUT_CASE_COUNT: usize = 12;
pub const HOLDOUT_FILE_COUNT: usize = 36;

const HOLDOUT_PREFIX: &str = "contracts/holdouts/";
const EXPECTED_TRACE: &str = "expected-trace.json";
const MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HoldoutError {
    #[error("golden manifest digest mismatch")]
    ManifestDigestMismatch,
    #[error("invalid golden manifest: {reason}")]
    InvalidManifest { reason: String },
    #[error("holdout seal mismatch: {path}")]
    SealMismatch { path: String },
    #[error("capability I/O error: {0}")]
    Capability(#[from] SecurityError),
    #[error("content identifier error: {0}")]
    ContentId(#[from] ModelError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HoldoutFileKind {
    Input,
    ExpectedTrace,
    Manifest,
}

impl HoldoutFileKind {
    fn from_filename(filename: &str) -> Option<Self> {
        if filename == EXPECTED_TRACE {
            Some(Self::ExpectedTrace)
        } else if filename == MANIFEST_FILE {
            Some(Self::Manifest)
        } else if matches!(filename, "monolith.ts" | "monolith.js" | "monolith.py") {
            Some(Self::Input)
        } else {
            None
        }
    }
}

/// One verified manifest line. Bytes stay behind the capability; only the
/// relative path and the pinned digest are retained here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEntry {
    path: SafePath,
    hex: String,
    case_id: String,
    kind: HoldoutFileKind,
}

impl SealedEntry {
    pub fn path(&self) -> &SafePath {
        &self.path
    }

    pub fn hex(&self) -> &str {
        &self.hex
    }

    pub fn case_id(&self) -> &str {
        &self.case_id
    }
}

/// Content IDs from a complete, verified opening. There is intentionally no
/// accessor for holdout bytes, expected traces or case-specific metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HoldoutCaseDigest {
    pub case_id: String,
    pub input_content_id: ContentId,
    pub expected_trace_content_id: ContentId,
}

impl HoldoutCaseDigest {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_valid_case_id(&self.case_id)
            || !is_valid_content_id(self.input_content_id.as_str())
            || !is_valid_content_id(self.expected_trace_content_id.as_str())
        {
            return Err(ModelError::InvalidStructure("holdout case digest"));
        }
        Ok(())
    }
}

/// The atomic result: produced only after every entry verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicHoldoutOpening {
    cases: Vec<HoldoutCaseDigest>,
    manifest_digest: String,
}

impl AtomicHoldoutOpening {
    pub fn cases(&self) -> &[HoldoutCaseDigest] {
        &self.cases
    }

    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    pub fn into_cases(self) -> Vec<HoldoutCaseDigest> {
        self.cases
    }

    /// Assemble an opening from already-verified content IDs. This is the only
    /// constructor besides the atomic runtime opening; it cannot accept bytes.
    pub fn from_digests(
        mut cases: Vec<HoldoutCaseDigest>,
        manifest_digest: String,
    ) -> Result<Self, HoldoutError> {
        if !is_lowercase_hex(&manifest_digest) || cases.len() != HOLDOUT_CASE_COUNT {
            return Err(invalid("invalid opening digests"));
        }
        cases.sort_by(|left, right| left.case_id.cmp(&right.case_id));
        cases.dedup_by(|left, right| left.case_id == right.case_id);
        if cases.len() != HOLDOUT_CASE_COUNT {
            return Err(invalid("duplicate holdout case"));
        }
        for case in &cases {
            case.validate()?;
        }
        Ok(Self {
            cases,
            manifest_digest,
        })
    }
}

fn constant_time_hex_equal(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.bytes().zip(right.bytes()) {
        difference |= a ^ b;
    }
    difference == 0
}

fn is_lowercase_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_valid_case_id(case_id: &str) -> bool {
    if case_id.len() != 2 || !case_id.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    matches!(case_id.parse::<u8>(), Ok(1..=12))
}

fn invalid(reason: impl Into<String>) -> HoldoutError {
    HoldoutError::InvalidManifest {
        reason: reason.into(),
    }
}

/// Verify the seal and parse it. No holdout file is read by this function.
pub fn verify_manifest_seal(
    directory: &WorktreeDir,
    expected_digest: &str,
) -> Result<Vec<SealedEntry>, HoldoutError> {
    if !is_lowercase_hex(expected_digest) {
        return Err(invalid("expected digest is not lowercase hex"));
    }
    let manifest_path =
        SafePath::new(GOLDEN_MANIFEST_RELATIVE).map_err(|error| invalid(error.to_string()))?;
    let bytes = directory.read(&manifest_path)?;
    let actual_digest = sha256_hex(&bytes);
    if !constant_time_hex_equal(&actual_digest, expected_digest) {
        return Err(HoldoutError::ManifestDigestMismatch);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("manifest is not UTF-8"))?;
    let mut entries = Vec::with_capacity(HOLDOUT_FILE_COUNT);
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (hex, rest) = line
            .split_once("  ")
            .ok_or_else(|| invalid("manifest separator"))?;
        if rest.starts_with(' ') || rest.contains("  ") {
            return Err(invalid("manifest separator"));
        }
        if !is_lowercase_hex(hex) {
            return Err(invalid("manifest hash"));
        }
        let path = SafePath::new(rest).map_err(|error| invalid(error.to_string()))?;
        let relative = path.as_str();
        let segments: Vec<&str> = relative.split('/').collect();
        if !relative.starts_with(HOLDOUT_PREFIX) || segments.len() != 4 {
            return Err(invalid("manifest path grammar"));
        }
        let case_id = segments[2].to_owned();
        if !is_valid_case_id(&case_id) {
            return Err(invalid("manifest case path"));
        }
        let kind = HoldoutFileKind::from_filename(segments[3])
            .ok_or_else(|| invalid("manifest filename"))?;
        entries.push(SealedEntry {
            path,
            hex: hex.to_owned(),
            case_id,
            kind,
        });
    }
    if entries.len() != HOLDOUT_FILE_COUNT {
        return Err(invalid("manifest entry count"));
    }
    if !entries.windows(2).all(|pair| pair[0].path < pair[1].path) {
        return Err(invalid("manifest x-ordering"));
    }
    let mut by_case: BTreeMap<&str, Vec<HoldoutFileKind>> = BTreeMap::new();
    for entry in &entries {
        by_case
            .entry(entry.case_id.as_str())
            .or_default()
            .push(entry.kind);
    }
    if by_case.len() != HOLDOUT_CASE_COUNT {
        return Err(invalid("manifest case count"));
    }
    for (case_id, kinds) in &by_case {
        if !is_valid_case_id(case_id) || kinds.len() != 3 {
            return Err(invalid("manifest case files"));
        }
        for required in [
            HoldoutFileKind::Input,
            HoldoutFileKind::ExpectedTrace,
            HoldoutFileKind::Manifest,
        ] {
            if kinds.iter().filter(|kind| **kind == required).count() != 1 {
                return Err(invalid("manifest case files"));
            }
        }
    }
    Ok(entries)
}

fn read_verified(directory: &WorktreeDir, entry: &SealedEntry) -> Result<String, HoldoutError> {
    let bytes = directory.read(entry.path())?;
    let actual = sha256_hex(&bytes);
    if !constant_time_hex_equal(&actual, entry.hex()) {
        return Err(HoldoutError::SealMismatch {
            path: entry.path().as_str().to_owned(),
        });
    }
    drop(bytes);
    Ok(actual)
}

/// Atomically open the sealed holdout set. All entries are verified before any
/// content ID is released; a failure yields no partial opening.
pub fn open_sealed_holdouts(
    directory: &WorktreeDir,
    expected_digest: &str,
) -> Result<AtomicHoldoutOpening, HoldoutError> {
    let entries = verify_manifest_seal(directory, expected_digest)?;
    let mut verified: BTreeMap<(String, HoldoutFileKind), String> = BTreeMap::new();
    for entry in &entries {
        let hex = read_verified(directory, entry)?;
        verified.insert((entry.case_id().to_owned(), entry.kind), hex);
    }
    let mut cases = Vec::with_capacity(HOLDOUT_CASE_COUNT);
    for number in 1..=HOLDOUT_CASE_COUNT {
        let case_id = format!("{number:02}");
        let input = verified
            .get(&(case_id.clone(), HoldoutFileKind::Input))
            .ok_or_else(|| invalid("missing input entry"))?;
        let trace = verified
            .get(&(case_id.clone(), HoldoutFileKind::ExpectedTrace))
            .ok_or_else(|| invalid("missing expected trace entry"))?;
        cases.push(HoldoutCaseDigest {
            case_id,
            input_content_id: ContentId::new(format!("sha256:{input}"))
                .map_err(|_| ModelError::InvalidContentId)?,
            expected_trace_content_id: ContentId::new(format!("sha256:{trace}"))
                .map_err(|_| ModelError::InvalidContentId)?,
        });
    }
    AtomicHoldoutOpening::from_digests(cases, expected_digest.to_owned())
}

/// Runtime entry point using the architect-frozen manifest digest.
pub fn open_with_frozen_seal(
    directory: &WorktreeDir,
) -> Result<AtomicHoldoutOpening, HoldoutError> {
    open_sealed_holdouts(directory, GOLDEN_MANIFEST_SHA256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(path: &std::path::Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("directory");
        }
        fs::write(path, bytes).expect("write");
    }

    fn fixture(root: &std::path::Path) -> String {
        let mut lines = Vec::with_capacity(HOLDOUT_FILE_COUNT);
        for number in 1..=HOLDOUT_CASE_COUNT {
            let case = format!("{number:02}");
            let filenames = [
                (EXPECTED_TRACE, format!("trace-{case}")),
                (MANIFEST_FILE, format!("case-manifest-{case}")),
                ("monolith.ts", format!("monolith-{case}")),
            ];
            for (filename, contents) in filenames {
                let relative = format!("{HOLDOUT_PREFIX}{case}/{filename}");
                write(&root.join(&relative), contents.as_bytes());
                lines.push(format!("{}  {}", sha256_hex(contents.as_bytes()), relative));
            }
        }
        let manifest = format!("{}\n", lines.join("\n"));
        write(&root.join(GOLDEN_MANIFEST_RELATIVE), manifest.as_bytes());
        sha256_hex(manifest.as_bytes())
    }

    #[test]
    fn atomic_opening_returns_only_content_ids() {
        let temp = tempfile::tempdir().expect("tempdir");
        let digest = fixture(temp.path());
        let directory = WorktreeDir::open(temp.path()).expect("capability");
        let opening = open_sealed_holdouts(&directory, &digest).expect("open");
        assert_eq!(opening.cases().len(), HOLDOUT_CASE_COUNT);
        assert_eq!(opening.manifest_digest(), digest);
        for (index, case) in opening.cases().iter().enumerate() {
            let expected = format!("{:02}", index + 1);
            assert_eq!(case.case_id, expected);
            assert!(case.validate().is_ok());
            assert!(is_valid_content_id(case.input_content_id.as_str()));
        }
        assert!(format!("{opening:?}").contains("sha256:"));
        assert_eq!(opening.clone().into_cases().len(), HOLDOUT_CASE_COUNT);
    }

    #[test]
    fn from_digests_rejects_bad_digest_and_duplicates() {
        let case = HoldoutCaseDigest {
            case_id: "01".to_owned(),
            input_content_id: ContentId::new(format!("sha256:{}", "a".repeat(64)))
                .expect("content id"),
            expected_trace_content_id: ContentId::new(format!("sha256:{}", "b".repeat(64)))
                .expect("content id"),
        };
        assert!(AtomicHoldoutOpening::from_digests(vec![case.clone()], "abc".to_owned()).is_err());
        let repeated: Vec<HoldoutCaseDigest> = (1..=HOLDOUT_CASE_COUNT)
            .map(|number| {
                if number == 2 {
                    case.clone()
                } else {
                    HoldoutCaseDigest {
                        case_id: format!("{number:02}"),
                        input_content_id: case.input_content_id.clone(),
                        expected_trace_content_id: case.expected_trace_content_id.clone(),
                    }
                }
            })
            .collect();
        assert!(AtomicHoldoutOpening::from_digests(repeated, "a".repeat(64)).is_err());
    }

    #[test]
    fn wrong_manifest_digest_opens_nothing() {
        let temp = tempfile::tempdir().expect("tempdir");
        fixture(temp.path());
        let directory = WorktreeDir::open(temp.path()).expect("capability");
        let wrong = "1".repeat(64);
        assert_eq!(
            open_sealed_holdouts(&directory, &wrong),
            Err(HoldoutError::ManifestDigestMismatch)
        );
        assert_eq!(
            verify_manifest_seal(&directory, "abc"),
            Err(HoldoutError::InvalidManifest {
                reason: "expected digest is not lowercase hex".to_owned()
            })
        );
    }

    #[test]
    fn tampered_holdout_file_blocks_opening() {
        let temp = tempfile::tempdir().expect("tempdir");
        let digest = fixture(temp.path());
        let tampered = temp.path().join(format!("{HOLDOUT_PREFIX}01/monolith.ts"));
        write(&tampered, b"changed");
        let directory = WorktreeDir::open(temp.path()).expect("capability");
        assert!(matches!(
            open_sealed_holdouts(&directory, &digest),
            Err(HoldoutError::SealMismatch { .. })
        ));
    }

    #[test]
    fn malformed_manifest_is_rejected() {
        let temp = tempfile::tempdir().expect("tempdir");
        let _digest = fixture(temp.path());
        let manifest = format!(
            "{}  contracts/holdouts/01/../02/monolith.ts\n",
            "a".repeat(64)
        );
        write(
            &temp.path().join(GOLDEN_MANIFEST_RELATIVE),
            manifest.as_bytes(),
        );
        let directory = WorktreeDir::open(temp.path()).expect("capability");
        let recomputed = sha256_hex(manifest.as_bytes());
        assert!(matches!(
            verify_manifest_seal(&directory, &recomputed),
            Err(HoldoutError::InvalidManifest { .. })
        ));
    }

    #[test]
    fn missing_entry_is_rejected() {
        let temp = tempfile::tempdir().expect("tempdir");
        let digest = fixture(temp.path());
        fs::remove_file(temp.path().join(format!("{HOLDOUT_PREFIX}01/monolith.ts")))
            .expect("remove");
        let directory = WorktreeDir::open(temp.path()).expect("capability");
        assert!(matches!(
            open_sealed_holdouts(&directory, &digest),
            Err(HoldoutError::Capability(_))
        ));
    }

    #[test]
    fn frozen_digest_is_well_formed() {
        assert!(is_lowercase_hex(GOLDEN_MANIFEST_SHA256));
    }
}
