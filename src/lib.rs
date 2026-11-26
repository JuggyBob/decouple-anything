#![forbid(unsafe_code)]

pub mod apply;
pub mod cli;
pub mod config;
pub mod contracts;
pub mod core;
pub mod coupling;
pub mod error;
pub mod gate;
pub mod mcp;
pub mod model;
pub mod parity;
pub mod perf;
pub mod plan;
pub mod seams;
pub mod security;
pub mod state;
pub mod transform;
pub mod util;

/// Stable crate-root alias for the retained core pipeline API.
pub use core as pipeline_core;

// The W1a language-analysis layer is not a separate crate-root module: per
// reports/coupling-analyzer/w1a/api.md it is attached from `src/coupling/mod.rs`
// with `#[path = "../analyze/languages/mod.rs"] pub mod languages;` and is
// therefore reachable as `crate::coupling::languages`. No placeholder
// `src/analyze/mod.rs` is created.
