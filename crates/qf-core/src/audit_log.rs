use crate::crypto::sha256_hex;
use crate::error::{QfError, QfResult};
use crate::url::CanonicalUrl;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    ListUpdateAccepted,
    ListUpdateRejected,
    RollbackExecuted,
    TemporaryOverrideAdded,
    TemporaryOverrideExpired,
    ProtectiveWarningEvaluated,
    PolicyCompiled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub sequence: u64,
    pub timestamp_unix: u64,
    pub kind: AuditEventKind,
    pub actor: String,
    pub redacted_subject: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Tamper-evident hash-chained local audit log enforcing query-private URL redaction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashChainedAuditLog {
    pub entries: Vec<AuditLogEntry>,
    pub keep_query_details_private: bool,
}

impl HashChainedAuditLog {
    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    pub fn new(keep_query_details_private: bool) -> Self {
        Self {
            entries: Vec::new(),
            keep_query_details_private,
        }
    }

    /// Appends a new hash-chained audit record, stripping URL query strings when privacy is active.
    pub fn append(
        &mut self,
        timestamp_unix: u64,
        kind: AuditEventKind,
        actor: &str,
        raw_subject: &str,
        detail: &str,
    ) -> &AuditLogEntry {
        let sequence = self.entries.len() as u64 + 1;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| Self::GENESIS_HASH.to_string());

        let redacted_subject = if raw_subject.contains("://") {
            match CanonicalUrl::parse(raw_subject) {
                Ok(u) if self.keep_query_details_private => u.redacted_origin(),
                Ok(u) => u.redacted_path_only(),
                Err(_) => "[invalid-url]".to_string(),
            }
        } else {
            raw_subject.to_string()
        };

        let payload = format!(
            "{sequence}|{timestamp_unix}|{kind:?}|{actor}|{redacted_subject}|{detail}|{prev_hash}"
        );
        let entry_hash = sha256_hex(payload.as_bytes());
        self.entries.push(AuditLogEntry {
            sequence,
            timestamp_unix,
            kind,
            actor: actor.to_string(),
            redacted_subject,
            detail: detail.to_string(),
            prev_hash,
            entry_hash,
        });
        self.entries.last().expect("pushed entry")
    }

    /// Verifies sequence monotonicity, prev_hash linking, and SHA-256 chain integrity.
    pub fn verify_chain(&self) -> QfResult<()> {
        let mut expected_prev = Self::GENESIS_HASH.to_string();
        for (idx, e) in self.entries.iter().enumerate() {
            let expected_seq = idx as u64 + 1;
            if e.sequence != expected_seq {
                return Err(QfError::verification_failed(format!(
                    "audit log sequence mismatch at index {idx}: expected {expected_seq}, got {}",
                    e.sequence
                )));
            }
            if e.prev_hash != expected_prev {
                return Err(QfError::verification_failed(format!(
                    "audit log chain break at sequence {}",
                    e.sequence
                )));
            }
            let payload = format!(
                "{}|{}|{:?}|{}|{}|{}|{}",
                e.sequence,
                e.timestamp_unix,
                e.kind,
                e.actor,
                e.redacted_subject,
                e.detail,
                e.prev_hash
            );
            let recomputed = sha256_hex(payload.as_bytes());
            if recomputed != e.entry_hash {
                return Err(QfError::verification_failed(format!(
                    "audit log hash tampered at sequence {}",
                    e.sequence
                )));
            }
            expected_prev = e.entry_hash.clone();
        }
        Ok(())
    }

    pub fn write_jsonl(&self, path: &Path) -> QfResult<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| QfError::atomic_io(format!("create audit parent: {e}")))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| QfError::atomic_io(format!("open audit jsonl: {e}")))?;
        for e in &self.entries {
            let line = serde_json::to_string(e)
                .map_err(|err| QfError::atomic_io(format!("serialize audit entry: {err}")))?;
            writeln!(file, "{line}")
                .map_err(|err| QfError::atomic_io(format!("write audit line: {err}")))?;
        }
        Ok(())
    }

    pub fn read_jsonl(path: &Path, keep_query_details_private: bool) -> QfResult<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| QfError::corrupt_cache(format!("read audit jsonl: {e}")))?;
        let mut entries = Vec::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditLogEntry = serde_json::from_str(line)
                .map_err(|e| QfError::corrupt_cache(format!("parse audit line: {e}")))?;
            entries.push(entry);
        }
        let log = Self {
            entries,
            keep_query_details_private,
        };
        log.verify_chain()?;
        Ok(log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_redacts_queries_and_detects_tampering() {
        let mut log = HashChainedAuditLog::new(true);
        log.append(
            1000,
            AuditEventKind::ProtectiveWarningEvaluated,
            "local-tree",
            "https://malvertising-sim.qf.test/click?secret=xyz",
            "flagged inert fixture",
        );
        log.append(
            1005,
            AuditEventKind::TemporaryOverrideAdded,
            "ui",
            "watch.qf.test",
            "ttl=900",
        );
        assert!(!log.entries[0].redacted_subject.contains("secret"));
        assert!(log.verify_chain().is_ok());

        let mut tampered = log.clone();
        tampered.entries[0].detail = "forged".to_string();
        assert!(tampered.verify_chain().is_err());
    }
}
