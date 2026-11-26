#![forbid(unsafe_code)]

//! Independent checks of atomic, seal-first gate-runtime holdout opening.
//!
//! No test here reads a real holdout file directly. The real sealed set is
//! exercised only through `gate::holdout`, which verifies the frozen manifest
//! and all 36 files behind one capability directory before releasing content
//! IDs. Synthetic fixtures use invented bytes and never touch the sealed set.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use crate::gate::holdout::{
    GOLDEN_MANIFEST_SHA256, HOLDOUT_CASE_COUNT, HOLDOUT_FILE_COUNT, HoldoutError,
    open_sealed_holdouts, open_with_frozen_seal,
};
use crate::security::capability::WorktreeDir;
use sha2::{Digest, Sha256};

const PUBLISHED: &str = "tests/_golden-manifest.sha256";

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

fn manifest_digest_map(root: &std::path::Path) -> BTreeMap<String, String> {
    let text = fs::read_to_string(root.join(PUBLISHED)).expect("published manifest");
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (hash, path) = line.split_once("  ").expect("separator");
        assert!(
            map.insert(path.to_owned(), hash.to_owned()).is_none(),
            "duplicate manifest path {path}"
        );
    }
    assert_eq!(map.len(), HOLDOUT_FILE_COUNT);
    map
}

#[test]
fn frozen_seal_opens_all_twelve_cases_and_releases_only_sealed_content_ids() {
    let root = repo_root();
    let directory = WorktreeDir::open(&root).expect("capability root");
    let opening = open_with_frozen_seal(&directory).expect("atomic opening");
    assert_eq!(opening.manifest_digest(), GOLDEN_MANIFEST_SHA256);
    assert_eq!(opening.cases().len(), HOLDOUT_CASE_COUNT);

    let map = manifest_digest_map(&root);
    for case in opening.cases() {
        let prefix = format!("contracts/holdouts/{}/", case.case_id);
        let mut input_hex: Option<&String> = None;
        let mut trace_hex: Option<&String> = None;
        for (path, hex) in &map {
            if !path.starts_with(&prefix) {
                continue;
            }
            let filename = path.rsplit('/').next().unwrap_or("");
            if filename.starts_with("monolith.") {
                input_hex = Some(hex);
            }
            if filename == "expected-trace.json" {
                trace_hex = Some(hex);
            }
        }
        assert_eq!(
            case.input_content_id.as_str(),
            format!("sha256:{}", input_hex.expect("input digest")),
            "input content id for case {}",
            case.case_id
        );
        assert_eq!(
            case.expected_trace_content_id.as_str(),
            format!("sha256:{}", trace_hex.expect("trace digest")),
            "trace content id for case {}",
            case.case_id
        );
    }
}

#[test]
fn wrong_manifest_digest_releases_no_opening() {
    let root = repo_root();
    let directory = WorktreeDir::open(&root).expect("capability root");
    let wrong = "1".repeat(64);
    assert!(matches!(
        open_sealed_holdouts(&directory, &wrong),
        Err(HoldoutError::ManifestDigestMismatch)
    ));
}

/// Build a synthetic holdout-shaped fixture from invented bytes. The marker is
/// unique and must never appear in anything the opening returns.
fn synthetic_fixture(root: &std::path::Path) -> String {
    const MARKER: &str = "LEAK_MARKER_9F3C2A";
    let mut lines = Vec::with_capacity(HOLDOUT_FILE_COUNT);
    for number in 1..=HOLDOUT_CASE_COUNT {
        let case = format!("{number:02}");
        for (filename, contents) in [
            ("expected-trace.json", format!("trace-{case}-{MARKER}")),
            ("manifest.json", format!("case-manifest-{case}-{MARKER}")),
            ("monolith.ts", format!("monolith-{case}-{MARKER}")),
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
fn successful_opening_never_releases_any_file_bytes() {
    const MARKER: &str = "LEAK_MARKER_9F3C2A";
    let temp = tempfile::tempdir().expect("tempdir");
    let digest = synthetic_fixture(temp.path());
    let directory = WorktreeDir::open(temp.path()).expect("capability root");
    let opening = open_sealed_holdouts(&directory, &digest).expect("atomic opening");
    let rendered = format!("{opening:?}");
    assert!(!rendered.contains(MARKER), "file bytes leaked from opening");
    assert!(
        rendered.contains("sha256:"),
        "opening must expose content ids"
    );
    assert_eq!(opening.cases().len(), HOLDOUT_CASE_COUNT);
    assert_eq!(opening.manifest_digest(), digest);
}
