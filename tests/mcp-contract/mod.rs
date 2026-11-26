#![forbid(unsafe_code)]

//! Independent, fail-closed MCP surface contract tests derived only from
//! `docs/contracts/mcp-tools.json`, `docs/contracts/cli-mcp-contract.json`,
//! `contracts/status-vocabulary.json`, `contracts/result-envelope.schema.json`
//! and the frozen `src/contracts/**` constants.

pub mod annotations;
pub mod envelope_consistency;
pub mod resources_prompts;
pub mod schemas;
pub mod tools;
