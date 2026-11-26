#![forbid(unsafe_code)]

//! Offline grammar prefetch for the pinned TS/TSX/JS/Python sources.
//!
//! This binary never opens a socket. It verifies the embedded tokenizer asset
//! and resolves each statically compiled grammar, emitting one deterministic
//! `language contentId` line per grammar on stdout.

use std::process::ExitCode;

use decouple_anything::pipeline_core::{prefetch, tokenizer};

fn main() -> ExitCode {
    match run() {
        Ok(records) => {
            for record in records {
                println!("{} {}", record.language, record.content_id);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("prefetch-parsers: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<Vec<prefetch::GrammarRecord>, decouple_anything::pipeline_core::CoreError> {
    tokenizer::verify()?;
    prefetch::prefetch()
}
