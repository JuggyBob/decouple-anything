#![forbid(unsafe_code)]

//! Full tool-definition digest verification at startup and before every call.

use crate::security::error::SecurityError;

/// Digest context is the complete ordered tool definition as RFC 8785 JCS.
pub const TOOL_DEFINITION_CONTEXT: &str = "rfc8785-jcs:complete-ordered-tool-definition";

fn is_lowercase_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Compare two 64-character lowercase SHA-256 digests without early exit.
pub fn verify_tool_definition_hash(computed: &str, pinned: &str) -> Result<(), SecurityError> {
    if !is_lowercase_hex(computed) || !is_lowercase_hex(pinned) {
        return Err(SecurityError::MalformedDigest);
    }
    let mut difference = 0u8;
    for (left, right) in computed.bytes().zip(pinned.bytes()) {
        difference |= left ^ right;
    }
    if difference == 0 {
        Ok(())
    } else {
        Err(SecurityError::ToolHashMismatch)
    }
}

/// The exact check invoked before each `tools/call` dispatch.
pub fn verify_before_call(computed: &str, pinned: &str) -> Result<(), SecurityError> {
    verify_tool_definition_hash(computed, pinned)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "a1e296bdf4bc9c076769bc6aa90dfdafb8d3d7778027b5769d61b2e22cbd02e3";

    #[test]
    fn matching_digest_is_accepted() {
        assert!(verify_tool_definition_hash(DIGEST, DIGEST).is_ok());
        assert!(verify_before_call(DIGEST, DIGEST).is_ok());
    }

    #[test]
    fn mismatch_and_malformed_are_rejected() {
        let other = "b".repeat(64);
        assert_eq!(
            verify_tool_definition_hash(DIGEST, &other),
            Err(SecurityError::ToolHashMismatch)
        );
        assert_eq!(
            verify_tool_definition_hash("short", DIGEST),
            Err(SecurityError::MalformedDigest)
        );
        assert_eq!(
            verify_before_call(&"A".repeat(64), DIGEST),
            Err(SecurityError::MalformedDigest)
        );
    }
}
