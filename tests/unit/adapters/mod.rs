#![forbid(unsafe_code)]

//! Independent W1b adapter unit suite.
//!
//! Every input is W1a fixture bytes captured at compile time with
//! `include_str!` / `include_bytes!`. No fixture source is executed, no
//! grammar is downloaded and no parser is loaded dynamically. This module is
//! compiled through the role-scoped harness at
//! `reports/unit-tests-adapters/w1b/typecheck-crate`, which attaches it as
//! `tests::unit::adapters::*`.

#[cfg(test)]
mod injection_taint;
#[cfg(test)]
mod offline_grammars;
#[cfg(test)]
mod parsing;
#[cfg(test)]
mod tokenizer_asset;
