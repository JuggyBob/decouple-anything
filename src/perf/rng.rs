#![forbid(unsafe_code)]

//! Deterministic split-mix64 pseudo-random generator for the block bootstrap.
//!
//! No OS entropy, wall clock or ambient state is consulted: a recorded seed is
//! the only input, so a report can be replayed byte-for-byte on any machine.

/// SplitMix64 generator. The state is a single `u64` and the output mixer is
/// the well-known bijective three-xor-shift construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Seed the generator. Zero is a valid state.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advance the state and return the next `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    /// Uniform index in `[0, upper)` using rejection to avoid modulo bias.
    pub fn next_index(&mut self, upper: usize) -> Option<usize> {
        if upper == 0 {
            return None;
        }
        let range = upper as u64;
        // Largest multiple of `range` that fits below u64::MAX; samples below
        // this threshold map uniformly onto `range` buckets.
        let limit = u64::MAX - (u64::MAX % range);
        loop {
            let sample = self.next_u64();
            if sample < limit {
                return Some((sample % range) as usize);
            }
        }
    }
}
