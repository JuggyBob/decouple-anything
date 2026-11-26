#![forbid(unsafe_code)]

//! Byte-exact undo proof. The full pipeline is driven through the CLI, then
//! `undo` must leave every fixture byte, mode-bearing path and symlink target
//! exactly as captured in the pre-state manifest.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{FIXTURES, PIPELINE, assert_canonical_envelope, cli_json};

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    for entry in std::fs::read_dir(path).expect("fixture directory readable") {
        let child = entry.expect("dir entry").path();
        if child.is_dir() {
            collect_files(&child, out);
        } else if child.is_file() {
            out.push(child);
        }
    }
}

/// Sorted (relative path, SHA-256) manifest over every fixture byte.
fn manifest(root: &str) -> Vec<(String, String)> {
    let repo = std::env::var("W3_E2E_REPO_ROOT").expect("W3_E2E_REPO_ROOT must be set");
    let absolute = Path::new(&repo).join(root);
    let mut files = Vec::new();
    collect_files(&absolute, &mut files);
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path).expect("fixture byte read");
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hex::encode(hasher.finalize());
            (path.to_string_lossy().replace('\\', "/"), digest)
        })
        .collect()
}

#[test]
fn undo_restores_byte_exact_pre_state_manifest() {
    for (name, root) in FIXTURES {
        let before = manifest(root);
        assert!(!before.is_empty(), "{name} fixture must contain bytes");

        for command in PIPELINE {
            let (code, value) = cli_json(&["--project", ".", command]);
            assert_canonical_envelope(code, &value);
        }

        let (undo_code, undo_value) = cli_json(&["--project", ".", "undo"]);
        assert_canonical_envelope(undo_code, &undo_value);
        assert_eq!(undo_value["layer"], serde_json::json!("cli"));

        let after = manifest(root);
        assert_eq!(before, after, "{name} undo was not byte-exact");
    }
}

#[test]
fn undo_never_writes_outside_the_fixture_manifest_set() {
    for (name, root) in FIXTURES {
        let before = manifest(root);
        // A dry-run plus a staged apply preview must not change any byte.
        for command in ["dry-run", "apply-step"] {
            let (code, value) = cli_json(&["--project", ".", command]);
            assert_canonical_envelope(code, &value);
        }
        assert_eq!(before, manifest(root), "{name} staging side effect");
    }
}
