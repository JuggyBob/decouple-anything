#![forbid(unsafe_code)]

//! Staged apply, byte-exact undo and quarantine in a locked worktree.
//!
//! Every file write goes through one startup `cap_std::fs::Dir`, is synced with
//! `File::sync_all`, and is published by an atomic `Dir::rename`. File bytes,
//! modes and symlinks are captured in a W1b pre-state manifest; undo restores
//! them and promotion is permitted only under the global promotion lock.
//! Quarantine preserves bytes and never force-removes a worktree.
//!
//! API references:
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/struct.Dir.html>
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/struct.File.html>
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fn.ambient_authority.html>
//! - <https://docs.rs/serde_json/1.0.154/serde_json/>

pub mod atomic;
pub mod error;
pub mod manifest;
pub mod receipt;
pub mod session;

pub use atomic::{AtomicWriter, EntryKind};
pub use error::ApplyError;
pub use manifest::{PreState, capture_pre_state, restore_pre_state, verify_pre_state};
pub use receipt::{ApplyReceipt, ApplyReceiptParts, QuarantineRecord, UndoReceipt};
pub use session::{ApplyRequest, ApplySession, build_apply_session};

use crate::apply::error::ApplyError as Error;
use crate::contracts::hash_chain::ContentId;
use crate::model::Bridge;
use crate::model::{canonical_json, content_id_of};

/// Deterministic, tool-owned shim bytes for one expiring bridge.
pub fn bridge_shim_bytes(bridge: &Bridge) -> Result<Vec<u8>, Error> {
    Ok(canonical_json(&shim_value(bridge))?.into_bytes())
}

/// Content ID of the deterministic shim, independently recomputable by audits.
pub fn bridge_shim_content_id(bridge: &Bridge) -> Result<ContentId, Error> {
    Ok(content_id_of(&shim_value(bridge))?)
}

fn shim_value(bridge: &Bridge) -> serde_json::Value {
    serde_json::json!({
        "contractVersion": crate::contracts::status::CONTRACT_VERSION,
        "kind": "expiring-bridge-shim",
        "path": bridge.path,
        "target": bridge.target,
        "expiresAtStep": bridge.expires_at_step,
        "contentId": bridge.content_id.as_str(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge() -> Bridge {
        Bridge {
            path: "bridges/a.ts".to_owned(),
            target: "src/a.ts".to_owned(),
            content_id: ContentId::new(format!("sha256:{}", "a".repeat(64))).expect("id"),
            expires_at_step: 2,
        }
    }

    #[test]
    fn shim_bytes_are_deterministic_and_content_addressed() {
        let shim = bridge();
        assert_eq!(
            bridge_shim_bytes(&shim).expect("bytes"),
            bridge_shim_bytes(&shim).expect("again")
        );
        let id = bridge_shim_content_id(&shim).expect("id");
        assert!(id.as_str().starts_with("sha256:"));
        let mut changed = bridge();
        changed.expires_at_step = 3;
        assert_ne!(bridge_shim_content_id(&changed).expect("id"), id);
    }
}
