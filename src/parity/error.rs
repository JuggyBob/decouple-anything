#![forbid(unsafe_code)]

//! Closed parity errors.
//!
//! No variant carries an executable, a shell, a URL, an authentication value
//! or a path that escapes the capability root. Every variant maps to one of
//! the closed parity verdicts in `crate::contracts::status`.

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParityError {
    #[error("content identifier is invalid")]
    ContentId,
    #[error("honesty scope is byte-inequal: {reason}")]
    Honesty { reason: String },
    #[error("tool-owned shim manifest mismatch: {name}")]
    ShimManifest { name: String },
    #[error("repository-controlled execution is refused: {reason}")]
    RepositoryShim { reason: String },
    #[error("containment guard rejected the child: {reason}")]
    Containment { reason: String },
    #[error("canonical predecessor identifier is stale: {reason}")]
    Stale { reason: String },
    #[error("integrity checksum is byte-inequal")]
    Integrity,
    #[error("mutation accounting is inconsistent: {reason}")]
    Mutation { reason: String },
    #[error("taint blocked with {count} injection signal(s)")]
    Taint { count: usize },
    #[error("verdict and exit code disagree")]
    VerdictExitMismatch,
    #[error("internal parity error: {reason}")]
    Internal { reason: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_stable_and_transportable() {
        let error = ParityError::Containment {
            reason: "program".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "containment guard rejected the child: program"
        );
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ParityError>();
    }

    #[test]
    fn every_variant_is_distinct() {
        let variants = [
            ParityError::ContentId,
            ParityError::Honesty {
                reason: "a".to_owned(),
            },
            ParityError::Honesty {
                reason: "b".to_owned(),
            },
            ParityError::ShimManifest {
                name: "s".to_owned(),
            },
            ParityError::RepositoryShim {
                reason: "r".to_owned(),
            },
            ParityError::Containment {
                reason: "c".to_owned(),
            },
            ParityError::Stale {
                reason: "x".to_owned(),
            },
            ParityError::Integrity,
            ParityError::Mutation {
                reason: "m".to_owned(),
            },
            ParityError::Taint { count: 1 },
            ParityError::VerdictExitMismatch,
            ParityError::Internal {
                reason: "i".to_owned(),
            },
        ];
        assert_eq!(variants.len(), 12);
        for (index, left) in variants.iter().enumerate() {
            for right in variants.iter().skip(index + 1) {
                assert_ne!(left, right);
            }
        }
    }
}
