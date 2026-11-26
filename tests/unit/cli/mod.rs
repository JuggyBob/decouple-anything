#![forbid(unsafe_code)]

//! Independent, fail-closed assertions over the frozen CLI surface.

pub mod commands;
pub mod exit_codes;
pub mod flags;
pub mod precedence;
