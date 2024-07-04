use crate::canonical_json::canonical_json_sha256;
use crate::crypto::sha256_hex;
use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Severity levels for structured local security & runtime audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSeverity {
    Debug,
    Info,
    Notice,
    Warning,
    Error,
}

/// Functional subsystem emitting a structured event record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSubsystem {
    Compiler,
    ListUpdater,
    DnsPolicy,
    ProtectiveWarning,
    OverrideManager,
    LabServer,
    Verifier,
}

/// Single tamper-evident event record containing hash-chain linkage and scrubbed attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredLogEvent {
    pub seq: u64,
    pub timestamp_unix: u64,
    pub severity: LogSeverity,
    pub subsystem: LogSubsystem,
    pub event_code: String,
    pub message: String,
    pub attributes: BTreeMap<String, String>,
    pub prev_chain_sha256: String,
    pub event_chain_sha256: String,
}

/// Keys scrubbed automatically from structured attributes to uphold privacy defaults.
const SENSITIVE_ATTR_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "authorization",
    "cookie",
    "raw_query",
    "query_string",
    "private_key",
];

/// Fixed-capacity ring-buffered event logger maintaining a monotonic SHA-256 hash chain
/// and automatically scrubbing query strings or sensitive keys unless explicitly permitted.
#[derive(Debug, Clone)]
pub struct StructuredAuditRing {
    max_entries: usize,
    next_seq: u64,
    redact_queries: bool,
    chain_head_sha256: String,
    entries: VecDeque<StructuredLogEvent>,
}

impl StructuredAuditRing {
    pub fn new(max_entries: usize, redact_queries: bool) -> Self {
        Self {
            max_entries: max_entries.max(16),
            next_seq: 1,
            redact_queries,
            chain_head_sha256: sha256_hex(b"QF-AUDIT-GENESIS-V1"),
            entries: VecDeque::with_capacity(max_entries.max(16)),
        }
    }

    /// Appends a new event to the ring buffer, scrubbing sensitive keys and query components,
    /// and updates the rolling SHA-256 integrity chain.
    pub fn record(
        &mut self,
        timestamp_unix: u64,
        severity: LogSeverity,
        subsystem: LogSubsystem,
        event_code: impl Into<String>,
        message: impl Into<String>,
        raw_attrs: BTreeMap<String, String>,
    ) -> StructuredLogEvent {
        let mut scrubbed = BTreeMap::new();
        for (k, v) in raw_attrs {
            let lower_k = k.to_ascii_lowercase();
            if SENSITIVE_ATTR_KEYS.iter().any(|s| lower_k.contains(s)) {
                scrubbed.insert(k, "[REDACTED_KEY]".to_string());
                continue;
            }
            if self.redact_queries && (lower_k == "url" || lower_k.ends_with("_url")) {
                scrubbed.insert(k, redact_url_query(&v));
            } else {
                scrubbed.insert(k, v);
            }
        }

        let seq = self.next_seq;
        self.next_seq += 1;
        let event_code_s = event_code.into();
        let message_s = message.into();
        let prev = self.chain_head_sha256.clone();

        let event_chain_sha256 = canonical_json_sha256(&serde_json::json!({
            "seq": seq,
            "timestamp_unix": timestamp_unix,
            "severity": severity,
            "subsystem": subsystem,
            "event_code": event_code_s,
            "message": message_s,
            "attributes": scrubbed,
            "prev_chain_sha256": prev,
        }))
        .unwrap_or_default();
        self.chain_head_sha256 = event_chain_sha256.clone();

        let evt = StructuredLogEvent {
            seq,
            timestamp_unix,
            severity,
            subsystem,
            event_code: event_code_s,
            message: message_s,
            attributes: scrubbed,
            prev_chain_sha256: prev,
            event_chain_sha256,
        };

        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(evt.clone());
        evt
    }

    /// Re-verifies sequential hash-chain continuity across every retained entry in the ring.
    pub fn verify_retained_chain(&self) -> QfResult<usize> {
        let mut prev_expected: Option<&str> = None;
        for evt in &self.entries {
            if let Some(prev) = prev_expected {
                if evt.prev_chain_sha256 != prev {
                    return Err(QfError::verification_failed(format!(
                        "audit chain discontinuity at seq {}",
                        evt.seq
                    )));
                }
            }
            let expected_hash = canonical_json_sha256(&serde_json::json!({
                "seq": evt.seq,
                "timestamp_unix": evt.timestamp_unix,
                "severity": evt.severity,
                "subsystem": evt.subsystem,
                "event_code": evt.event_code,
                "message": evt.message,
                "attributes": evt.attributes,
                "prev_chain_sha256": evt.prev_chain_sha256,
            }))
            .unwrap_or_default();
            if expected_hash != evt.event_chain_sha256 {
                return Err(QfError::verification_failed(format!(
                    "audit chain digest tamper detected at seq {}",
                    evt.seq
                )));
            }
            prev_expected = Some(&evt.event_chain_sha256);
        }
        Ok(self.entries.len())
    }

    /// Filters retained entries by minimum severity and formats them as JSONL lines.
    pub fn export_jsonl(&self, min_severity: LogSeverity) -> String {
        let mut out = String::new();
        for evt in &self.entries {
            if evt.severity >= min_severity {
                if let Ok(line) = serde_json::to_string(evt) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn chain_head_sha256(&self) -> &str {
        &self.chain_head_sha256
    }
}

fn redact_url_query(raw: &str) -> String {
    match raw.split_once('?') {
        Some((prefix, _)) => format!("{prefix}?[REDACTED]"),
        None => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_queries_and_verifies_hash_chain() {
        let mut ring = StructuredAuditRing::new(16, true);
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "request_url".to_string(),
            "https://ads.qf.test/collect?session_token=secret123".to_string(),
        );
        attrs.insert("auth_token".to_string(), "super-secret".to_string());

        let evt = ring.record(
            1_000,
            LogSeverity::Notice,
            LogSubsystem::DnsPolicy,
            "DNS_BLOCK_NX",
            "Blocked tracking host",
            attrs,
        );
        assert_eq!(
            evt.attributes.get("request_url").map(String::as_str),
            Some("https://ads.qf.test/collect?[REDACTED]")
        );
        assert_eq!(
            evt.attributes.get("auth_token").map(String::as_str),
            Some("[REDACTED_KEY]")
        );

        ring.record(
            1_001,
            LogSeverity::Warning,
            LogSubsystem::ListUpdater,
            "SIG_REJECT",
            "Rejected tampered list",
            BTreeMap::new(),
        );

        assert_eq!(ring.verify_retained_chain().expect("chain ok"), 2);
        let jsonl = ring.export_jsonl(LogSeverity::Warning);
        assert_eq!(jsonl.lines().count(), 1);
    }
}
