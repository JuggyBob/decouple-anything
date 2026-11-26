#![forbid(unsafe_code)]

//! DECISION-004 build and offline-asset constants. Dependency versions are
//! frozen; these constants describe the verified feature and vendoring rules.

pub const STATRS_VERSION: &str = "0.18.0";
pub const STATRS_DEFAULT_FEATURES: bool = false;
pub const STATRS_FEATURES: [&str; 0] = [];

pub const TOKENIZERS_VERSION: &str = "0.23.2";
pub const TOKENIZERS_DEFAULT_FEATURES: bool = false;
pub const TOKENIZERS_FEATURES: [&str; 1] = ["fancy-regex"];
pub const FANCY_REGEX_VERSION: &str = "0.17.0";
pub const TOKENIZER_VOCAB_RELATIVE_PATH: &str = "src/core/o200k_base.tiktoken";
pub const TOKENIZER_VOCAB_SHA256: &str =
    "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d";
pub const TOKENIZER_VOCAB_BYTES: u64 = 3_613_922;

pub const TREE_SITTER_VERSION: &str = "0.26.13";
pub const TREE_SITTER_LANGUAGE_PACK_VERSION: &str = "1.14.3";
pub const TREE_SITTER_LANGUAGE_PACK_DEFAULT_FEATURES: bool = false;
pub const TREE_SITTER_LANGUAGE_PACK_FEATURES: [&str; 0] = [];
pub const TSLP_SOURCE_ROOT_RELATIVE_PATH: &str = "src/core/tree-sitter";
pub const TSLP_LANGUAGES: [&str; 4] = ["javascript", "typescript", "tsx", "python"];
pub const TSLP_LANGUAGES_ENV: &str = "javascript,typescript,tsx,python";
pub const TSLP_OFFLINE_ENV: &str = "TSLP_OFFLINE";
pub const TSLP_OFFLINE_VALUE: &str = "1";
pub const TSLP_LINK_MODE_ENV: &str = "TSLP_LINK_MODE";
pub const TSLP_LINK_MODE_VALUE: &str = "static";
pub const TSLP_PROJECT_ROOT_ENV: &str = "PROJECT_ROOT";
pub const CARGO_NET_OFFLINE_ENV: &str = "CARGO_NET_OFFLINE";
pub const CARGO_NET_OFFLINE_VALUE: &str = "true";

pub const CARGO_MUTANTS_VERSION: &str = "27.1.0";
pub const MAX_PACKAGE_BYTES: u64 = 10 * 1024 * 1024;
