#![forbid(unsafe_code)]

//! The vendored o200k_base vocabulary is embedded byte-for-byte with the
//! frozen size and SHA-256 from DECISION-004. No runtime download, HTTP
//! feature or dynamic loading is permitted.

use crate::contracts::build::{
    CARGO_MUTANTS_VERSION, FANCY_REGEX_VERSION, MAX_PACKAGE_BYTES, STATRS_DEFAULT_FEATURES,
    STATRS_FEATURES, STATRS_VERSION, TOKENIZER_VOCAB_BYTES, TOKENIZER_VOCAB_RELATIVE_PATH,
    TOKENIZER_VOCAB_SHA256, TOKENIZERS_DEFAULT_FEATURES, TOKENIZERS_FEATURES, TOKENIZERS_VERSION,
};
use sha2::{Digest, Sha256};

const VOCAB_BYTES: &[u8] = include_bytes!("../../../src/core/o200k_base.tiktoken");
const VOCAB_SIDECAR: &str = include_str!("../../../src/core/o200k_base.sha256");

#[test]
fn embedded_vocabulary_matches_frozen_size_and_sha256() {
    assert_eq!(TOKENIZER_VOCAB_RELATIVE_PATH, "src/core/o200k_base.tiktoken");
    assert_eq!(VOCAB_BYTES.len() as u64, TOKENIZER_VOCAB_BYTES);
    assert_eq!(TOKENIZER_VOCAB_BYTES, 3_613_922);

    let digest = Sha256::digest(VOCAB_BYTES);
    let computed = hex::encode(digest);
    assert_eq!(computed, TOKENIZER_VOCAB_SHA256);
    assert_eq!(
        computed,
        "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"
    );
    assert!(
        VOCAB_SIDECAR.contains(TOKENIZER_VOCAB_SHA256),
        "sidecar agrees with embedded bytes"
    );
    assert!(VOCAB_SIDECAR.contains("o200k_base.tiktoken"));
}

#[test]
fn embedded_vocabulary_is_a_tiktoken_rank_table_not_a_download_stub() {
    let text = std::str::from_utf8(VOCAB_BYTES).expect("vocabulary is UTF-8 token lines");
    let mut seen = 0usize;
    for line in text.lines().take(64) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 2, "each line is '<base64> <rank>'");
        let rank: u64 = fields[1].parse().expect("rank is a decimal integer");
        assert!(rank < 200_000, "rank stays inside the o200k_base rank space");
        seen += 1;
    }
    assert_eq!(seen, 64);
    assert!(
        !text.lines().take(64).any(|line| line.contains("http://") || line.contains("https://")),
        "no URL is embedded in the rank table"
    );
}

#[test]
fn frozen_offline_feature_set_forbids_runtime_download() {
    assert_eq!(TOKENIZERS_VERSION, "0.23.2");
    assert!(!TOKENIZERS_DEFAULT_FEATURES, "tokenizers default features are off");
    assert_eq!(TOKENIZERS_FEATURES, ["fancy-regex"]);
    assert!(
        !TOKENIZERS_FEATURES.iter().any(|feature| *feature == "http"),
        "the tokenizers http/hf-hub path is never enabled"
    );
    assert_eq!(FANCY_REGEX_VERSION, "0.17.0");

    assert_eq!(STATRS_VERSION, "0.18.0");
    assert!(!STATRS_DEFAULT_FEATURES);
    assert!(STATRS_FEATURES.is_empty());
    assert_eq!(CARGO_MUTANTS_VERSION, "27.1.0");
    assert_eq!(MAX_PACKAGE_BYTES, 10 * 1024 * 1024);
    assert!(
        TOKENIZER_VOCAB_BYTES < MAX_PACKAGE_BYTES,
        "embedded asset fits the frozen package cap"
    );
}
