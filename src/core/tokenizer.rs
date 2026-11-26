#![forbid(unsafe_code)]

//! Pinned offline tokenizer vocabulary embedded in the product binary.
//!
//! The byte blob is the exact one-time G0 asset from DECISION-004; it is never
//! fetched at runtime and its length and SHA-256 are verified on access.

use crate::core::error::CoreError;

pub const VOCAB_BYTES: usize = 3_613_922;
pub const VOCAB_SHA256: &str = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d";

/// The frozen o200k_base vocabulary, embedded at compile time.
pub static TOKENIZER: &[u8] = include_bytes!("o200k_base.tiktoken");

/// Verify the embedded bytes against the pinned size and digest.
pub fn verify() -> Result<(), CoreError> {
    if TOKENIZER.len() != VOCAB_BYTES {
        return Err(CoreError::TokenizerLength {
            actual: TOKENIZER.len(),
            expected: VOCAB_BYTES,
        });
    }
    if crate::util::jcs::sha256_hex(TOKENIZER) != VOCAB_SHA256 {
        return Err(CoreError::TokenizerHash);
    }
    Ok(())
}

/// One line of the embedded vocabulary: raw base64 token plus its rank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenEntry<'a> {
    pub token: &'a [u8],
    pub rank: u32,
}

/// Deterministic iterator over the embedded vocabulary lines.
pub fn entries() -> impl Iterator<Item = Result<TokenEntry<'static>, CoreError>> {
    TOKENIZER.split(|byte| *byte == b'\n').filter_map(|line| {
        if line.is_empty() {
            return None;
        }
        let separator = line.iter().rposition(|byte| *byte == b' ')?;
        let token = &line[..separator];
        let rank_text = std::str::from_utf8(&line[separator + 1..]).ok()?;
        let rank = match rank_text.trim().parse::<u32>() {
            Ok(rank) => rank,
            Err(_) => return Some(Err(CoreError::TokenizerHash)),
        };
        Some(Ok(TokenEntry { token, rank }))
    })
}

/// Number of embedded vocabulary entries.
pub fn vocabulary_size() -> usize {
    TOKENIZER
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .count()
}
