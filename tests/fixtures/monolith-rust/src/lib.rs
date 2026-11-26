// SPDX-License-Identifier: MIT
// v2-only fixture. EXCLUDED from G1-G4: the MVP analyzer neither parses nor executes this file.
// No unsafe code, no dependencies, no network, no process spawning.

/// Deterministic price transform used by the v2 extraction demonstration.
pub fn price(amount: u64) -> u64 {
    amount.saturating_add(1)
}

/// Deterministic subtotal used by the v2 cycle demonstration.
pub fn subtotal(items: usize) -> u64 {
    items as u64
}
