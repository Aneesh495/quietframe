use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable error codes emitted across CLI, API, and evidence bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ConfigVersionMismatch,
    ConfigValidationFailed,
    InvalidUrl,
    InvalidDomainOrIdna,
    DialectSyntaxError,
    UnsupportedRuleConstruct,
    RegexComplexityExceeded,
    ListSignatureInvalid,
    ListDigestMismatch,
    ListExpired,
    CorruptCacheDetected,
    PartialUpdateInterrupted,
    QuotaExceeded,
    AtomicIoFailure,
    DnsPacketMalformed,
    DnsUpstreamUnavailable,
    ReputationFeedInvalid,
    VerificationInvariantFailed,
    NegativeControlUnexpectedPass,
    ResourceLimitExceeded,
}

/// Describes whether an error can be recovered gracefully without dropping active policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recoverability {
    RejectBeforeMutation,
    FallbackToLastKnownGood,
    SkipWithDiagnostic,
    Fatal,
}

/// Primary typed error used across all Quietframe crates.
#[derive(Debug, Error, Clone, Serialize, Deserialize)]
#[error("[{code:?}] {message}")]
pub struct QfError {
    pub code: ErrorCode,
    pub recoverability: Recoverability,
    pub message: String,
    pub hint: Option<String>,
}

impl QfError {
    pub fn new(
        code: ErrorCode,
        recoverability: Recoverability,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            recoverability,
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn config_version(expected: u32, actual: u32) -> Self {
        Self::new(
            ErrorCode::ConfigVersionMismatch,
            Recoverability::RejectBeforeMutation,
            format!("incompatible PolicyConfig version: expected {expected}, got {actual}"),
        )
        .with_hint("Upgrade or regenerate the configuration file to match schema version 1.")
    }

    pub fn config_invalid(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::ConfigValidationFailed,
            Recoverability::RejectBeforeMutation,
            msg,
        )
    }

    pub fn invalid_url(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidUrl, Recoverability::RejectBeforeMutation, msg)
    }

    pub fn invalid_idna(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::InvalidDomainOrIdna,
            Recoverability::RejectBeforeMutation,
            msg,
        )
    }

    pub fn regex_bound(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::RegexComplexityExceeded,
            Recoverability::SkipWithDiagnostic,
            msg,
        )
        .with_hint("Simplify the regex or replace it with an anchored domain/token filter.")
    }

    pub fn signature_invalid(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::ListSignatureInvalid,
            Recoverability::FallbackToLastKnownGood,
            msg,
        )
        .with_hint("Active last-known-good policy remains intact; verify list signing key.")
    }

    pub fn list_expired(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::ListExpired,
            Recoverability::FallbackToLastKnownGood,
            msg,
        )
        .with_hint("Refresh the signed list feed or acknowledge the pinned baseline.")
    }

    pub fn corrupt_cache(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::CorruptCacheDetected,
            Recoverability::FallbackToLastKnownGood,
            msg,
        )
    }

    pub fn atomic_io(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::AtomicIoFailure,
            Recoverability::FallbackToLastKnownGood,
            msg,
        )
    }

    pub fn dns_malformed(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::DnsPacketMalformed,
            Recoverability::RejectBeforeMutation,
            msg,
        )
    }

    pub fn verification_failed(msg: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::VerificationInvariantFailed,
            Recoverability::Fatal,
            msg,
        )
    }
}

pub type QfResult<T> = Result<T, QfError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_serialization_round_trip() {
        let err = QfError::config_version(1, 9);
        let json = serde_json::to_string(&err).expect("serialize");
        let parsed: QfError = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.code, ErrorCode::ConfigVersionMismatch);
        assert_eq!(parsed.recoverability, Recoverability::RejectBeforeMutation);
        assert!(parsed.hint.is_some());
    }
}
