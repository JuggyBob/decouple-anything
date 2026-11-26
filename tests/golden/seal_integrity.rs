#![forbid(unsafe_code)]

//! Independent golden seal integrity checks.
//!
//! This suite reads only hash manifests. It never reads a holdout file and
//! never inspects or logs holdout bytes. SHA-256 is computed here with the
//! frozen `sha2` pin, independent of any implementation helper.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

const AUTHORITATIVE: &str = "contracts/golden-manifest.sha256";
const PUBLISHED: &str = "tests/_golden-manifest.sha256";
const FROZEN_SEAL: &str = "a727bcb9a786178f89e51b0c96ca40021ea592daf3a79fb6d525d68d9525c06b";
const EXPECTED_FILE_COUNT: usize = 36;
const EXPECTED_CASE_COUNT: usize = 12;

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

fn is_lowercase_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[test]
fn published_copy_is_byte_equal_to_authoritative_seal() {
    let root = repo_root();
    let authoritative = fs::read(root.join(AUTHORITATIVE)).expect("authoritative manifest bytes");
    let published = fs::read(root.join(PUBLISHED)).expect("published manifest bytes");
    assert_eq!(
        published, authoritative,
        "published hash copy diverged from the authoritative seal"
    );
}

#[test]
fn both_manifests_hash_to_the_frozen_digest() {
    let root = repo_root();
    for relative in [AUTHORITATIVE, PUBLISHED] {
        let bytes = fs::read(root.join(relative)).expect("manifest bytes");
        assert_eq!(
            sha256_hex(&bytes),
            FROZEN_SEAL,
            "manifest digest mismatch for {relative}"
        );
    }
}

#[test]
fn manifest_seals_exactly_twelve_cases_with_three_files_each() {
    let root = repo_root();
    let text = fs::read_to_string(root.join(PUBLISHED)).expect("published manifest text");
    let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), EXPECTED_FILE_COUNT);

    let mut cases = BTreeSet::new();
    let mut per_case: BTreeSet<String> = BTreeSet::new();
    for line in &lines {
        let (hash, path) = line.split_once("  ").expect("manifest separator");
        assert!(is_lowercase_hex64(hash), "bad content hash: {hash}");
        let segments: Vec<&str> = path.split('/').collect();
        assert_eq!(segments.len(), 4, "bad manifest path: {path}");
        assert_eq!(segments[0], "contracts");
        assert_eq!(segments[1], "holdouts");
        let case = segments[2];
        let case_number: u8 = case.parse().expect("case number");
        assert!((1..=12).contains(&case_number), "bad case id: {case}");
        assert!(matches!(
            segments[3],
            "manifest.json" | "expected-trace.json" | "monolith.ts" | "monolith.js" | "monolith.py"
        ));
        cases.insert(case.to_owned());
        per_case.insert(format!("{case}/{}", segments[3]));
    }
    assert_eq!(cases.len(), EXPECTED_CASE_COUNT);
    assert_eq!(per_case.len(), EXPECTED_FILE_COUNT);
    for case in &cases {
        assert_eq!(
            per_case
                .iter()
                .filter(|entry| entry.starts_with(&format!("{case}/")))
                .count(),
            3,
            "case {case} must seal exactly three files"
        );
    }
}

#[test]
fn manifest_entries_are_strictly_x_ordered() {
    let root = repo_root();
    let text = fs::read_to_string(root.join(PUBLISHED)).expect("published manifest text");
    let paths: Vec<&str> = text
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split_once("  ").expect("separator").1)
        .collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(paths, sorted, "manifest paths must be sorted and unique");
}
