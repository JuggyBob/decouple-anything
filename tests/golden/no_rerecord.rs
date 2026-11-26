#![forbid(unsafe_code)]

//! No re-record-to-pass: the seal is frozen, every sealed file is verified
//! before any opening is released, and a substituted manifest cannot open with
//! the frozen digest. Only hashes and content IDs are handled here.

use std::fs;
use std::path::PathBuf;

use crate::contracts::hash_chain::ContentId;
use crate::gate::holdout::{
    AtomicHoldoutOpening, GOLDEN_MANIFEST_SHA256, HOLDOUT_CASE_COUNT, HOLDOUT_FILE_COUNT,
    HoldoutCaseDigest, HoldoutError, open_sealed_holdouts, verify_manifest_seal,
};
use crate::security::capability::WorktreeDir;
use sha2::{Digest, Sha256};

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if manifest_dir
        .join("contracts/golden-manifest.sha256")
        .is_file()
    {
        manifest_dir
    } else {
        manifest_dir.join("../../../../")
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn frozen_seal_constant_equals_the_published_manifest_hash() {
    let published = fs::read(repo_root().join("tests/_golden-manifest.sha256"))
        .expect("published manifest bytes");
    assert_eq!(sha256_hex(&published), GOLDEN_MANIFEST_SHA256);
}

#[test]
fn seal_verification_lists_all_thirty_six_files_before_opening() {
    let directory = WorktreeDir::open(&repo_root()).expect("capability root");
    let entries = verify_manifest_seal(&directory, GOLDEN_MANIFEST_SHA256).expect("verified seal");
    assert_eq!(entries.len(), HOLDOUT_FILE_COUNT);
    let mut cases = std::collections::BTreeSet::new();
    for entry in &entries {
        let path = entry.path().as_str();
        assert!(path.starts_with("contracts/holdouts/"));
        assert_eq!(path.split('/').count(), 4);
        assert_eq!(entry.hex().len(), 64);
        cases.insert(entry.case_id().to_owned());
    }
    assert_eq!(cases.len(), HOLDOUT_CASE_COUNT);
}

fn one_case() -> HoldoutCaseDigest {
    HoldoutCaseDigest {
        case_id: "01".to_owned(),
        input_content_id: ContentId::new(format!("sha256:{}", "a".repeat(64))).expect("content id"),
        expected_trace_content_id: ContentId::new(format!("sha256:{}", "b".repeat(64)))
            .expect("content id"),
    }
}

#[test]
fn an_incomplete_or_duplicated_case_set_cannot_forge_an_opening() {
    let case = one_case();
    // A single verified case is not a complete opening.
    assert!(
        AtomicHoldoutOpening::from_digests(vec![case.clone()], GOLDEN_MANIFEST_SHA256.to_owned())
            .is_err()
    );

    // Twelve slots with a duplicated case id are still rejected.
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
    assert!(
        AtomicHoldoutOpening::from_digests(repeated, GOLDEN_MANIFEST_SHA256.to_owned()).is_err()
    );
}

fn synthetic_fixture(root: &std::path::Path) -> String {
    let mut lines = Vec::with_capacity(HOLDOUT_FILE_COUNT);
    for number in 1..=HOLDOUT_CASE_COUNT {
        let case = format!("{number:02}");
        for (filename, contents) in [
            ("expected-trace.json", format!("trace-{case}")),
            ("manifest.json", format!("case-manifest-{case}")),
            ("monolith.ts", format!("monolith-{case}")),
        ] {
            let relative = format!("contracts/holdouts/{case}/{filename}");
            let full = root.join(&relative);
            fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
            fs::write(&full, contents.as_bytes()).expect("write fixture");
            lines.push(format!("{}  {}", sha256_hex(contents.as_bytes()), relative));
        }
    }
    let manifest = format!("{}\n", lines.join("\n"));
    fs::write(
        root.join("contracts/golden-manifest.sha256"),
        manifest.as_bytes(),
    )
    .expect("write manifest");
    sha256_hex(manifest.as_bytes())
}

#[test]
fn tampering_or_a_missing_file_blocks_the_entire_opening() {
    let temp = tempfile::tempdir().expect("tempdir");
    let digest = synthetic_fixture(temp.path());
    let target = temp.path().join("contracts/holdouts/01/monolith.ts");
    fs::write(&target, b"changed").expect("tamper");
    let directory = WorktreeDir::open(temp.path()).expect("capability root");
    assert!(matches!(
        open_sealed_holdouts(&directory, &digest),
        Err(HoldoutError::SealMismatch { .. })
    ));

    fs::remove_file(&target).expect("remove");
    assert!(matches!(
        open_sealed_holdouts(&directory, &digest),
        Err(HoldoutError::Capability(_))
    ));
}

#[test]
fn a_rerecorded_manifest_cannot_open_under_the_frozen_seal() {
    let temp = tempfile::tempdir().expect("tempdir");
    let _digest = synthetic_fixture(temp.path());
    let directory = WorktreeDir::open(temp.path()).expect("capability root");
    assert!(matches!(
        open_sealed_holdouts(&directory, GOLDEN_MANIFEST_SHA256),
        Err(HoldoutError::ManifestDigestMismatch)
    ));
}
