#![forbid(unsafe_code)]

//! Frozen v1.0.0 interface constants and small contract types.
//!
//! Domain models belong to their owning modules; this module defines only
//! cross-cutting status, honesty, envelope, hash-chain and MCP surface rules.

pub mod build;
pub mod envelope;
pub mod hash_chain;
pub mod honesty;
pub mod mcp;
pub mod status;

pub use build::{
    CARGO_MUTANTS_VERSION, CARGO_NET_OFFLINE_ENV, CARGO_NET_OFFLINE_VALUE, FANCY_REGEX_VERSION,
    MAX_PACKAGE_BYTES, STATRS_DEFAULT_FEATURES, STATRS_FEATURES, STATRS_VERSION,
    TOKENIZER_VOCAB_BYTES, TOKENIZER_VOCAB_RELATIVE_PATH, TOKENIZER_VOCAB_SHA256,
    TOKENIZERS_DEFAULT_FEATURES, TOKENIZERS_FEATURES, TOKENIZERS_VERSION,
    TREE_SITTER_LANGUAGE_PACK_DEFAULT_FEATURES, TREE_SITTER_LANGUAGE_PACK_FEATURES,
    TREE_SITTER_LANGUAGE_PACK_VERSION, TREE_SITTER_VERSION, TSLP_LANGUAGES, TSLP_LANGUAGES_ENV,
    TSLP_LINK_MODE_ENV, TSLP_LINK_MODE_VALUE, TSLP_OFFLINE_ENV, TSLP_OFFLINE_VALUE,
    TSLP_PROJECT_ROOT_ENV, TSLP_SOURCE_ROOT_RELATIVE_PATH,
};
pub use envelope::{ErrorRecord, Layer, ResultEnvelope};
pub use hash_chain::{ContentId, HashChain};
pub use honesty::{
    HonestyError, HonestyScope, PerfHonestyScope, UnverifiedCase, parity_scope,
    parity_scope_is_valid, perf_honesty_scope, perf_honesty_scope_is_valid,
};
pub use mcp::{
    MCP_TOOL_NAMES, MCP_TOOLS, McpToolDefinition, PROMPT_NAMES, PromptContract,
    RESOURCE_TEMPLATE_URI, RESOURCE_URIS, RESOURCE_VIEWS, ResourceContract, SERVER_CAPABILITIES,
    SERVER_INSTRUCTIONS, ServerCapabilitiesContract, ToolAnnotations,
};
pub use status::{
    CONTRACT_VERSION, Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus,
    gate_status, gate_verdict,
};
