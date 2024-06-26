use qf_core::crypto::sha256_hex;
use qf_core::{QfError, QfResult, RuleAction};
use qf_lab::har_recorder::HarLog;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Outcome of auditing a HAR 1.2 archive produced by the QuietFrame lab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarAuditReport {
    pub har_version: String,
    pub total_entries: usize,
    pub blocked_entries: usize,
    pub cosmetic_entries: usize,
    pub archive_digest_verified: bool,
    pub cosmetic_zero_bytes_invariant: bool,
    pub query_redaction_invariant: bool,
    pub passed: bool,
    pub violations: Vec<String>,
}

/// Validates a HAR 1.2 file on disk against all QuietFrame security & telemetry invariants.
pub fn audit_har_file(path: &Path) -> QfResult<HarAuditReport> {
    let raw = fs::read_to_string(path)
        .map_err(|e| QfError::verification_failed(format!("read HAR {}: {e}", path.display())))?;
    let har: HarLog = serde_json::from_str(&raw)
        .map_err(|e| QfError::verification_failed(format!("parse HAR JSON: {e}")))?;
    audit_har_log(&har)
}

/// Audits an in-memory `HarLog` for:
/// 1. HAR 1.2 version tag & non-empty creator metadata,
/// 2. Exact SHA-256 entries digest match (`_qfArchiveSha256`),
/// 3. Cosmetic actions never reporting nonzero `_qfNetworkBytesSaved`,
/// 4. Query-string redaction enforcement whenever `queryStringRedacted == true`,
/// 5. Transfer-blocked flag consistency (`status == 0` for blocked entries).
pub fn audit_har_log(har: &HarLog) -> QfResult<HarAuditReport> {
    let mut violations = Vec::new();
    if har.log.version != "1.2" {
        violations.push(format!("expected HAR version 1.2, got `{}`", har.log.version));
    }
    if har.log.creator.name.trim().is_empty() {
        violations.push("HAR creator name cannot be empty".to_string());
    }

    let computed_sha = sha256_hex(&serde_json::to_vec(&har.log.entries).unwrap_or_default());
    let archive_digest_verified = computed_sha == har.log.qf_archive_sha256;
    if !archive_digest_verified {
        violations.push(format!(
            "HAR _qfArchiveSha256 mismatch: expected {}, computed {}",
            har.log.qf_archive_sha256, computed_sha
        ));
    }

    let mut blocked_entries = 0usize;
    let mut cosmetic_entries = 0usize;
    let mut cosmetic_zero_bytes_invariant = true;
    let mut query_redaction_invariant = true;

    for (idx, entry) in har.log.entries.iter().enumerate() {
        if entry.qf_cosmetic_hidden_count > 0 {
            cosmetic_entries += 1;
            if entry.qf_network_bytes_saved != 0 {
                cosmetic_zero_bytes_invariant = false;
                violations.push(format!(
                    "HAR entry #{idx} ({}) reported cosmetic hides={} with nonzero network_bytes_saved={}",
                    entry.request.url, entry.qf_cosmetic_hidden_count, entry.qf_network_bytes_saved
                ));
            }
        }

        let is_blocked_act = matches!(
            entry.qf_policy_action,
            RuleAction::Block | RuleAction::BlockPopup
        );
        if is_blocked_act {
            blocked_entries += 1;
            if !entry.response.qf_transfer_blocked || entry.response.status != 0 {
                violations.push(format!(
                    "HAR blocked entry #{idx} must have status=0 and _qfTransferBlocked=true"
                ));
            }
        }

        if entry.request.query_string_redacted {
            if let Some((_, query)) = entry.request.url.split_once('?') {
                if query != "[REDACTED]" {
                    query_redaction_invariant = false;
                    violations.push(format!(
                        "HAR entry #{idx} claims query_string_redacted=true yet exposes `{query}`"
                    ));
                }
            }
        }
    }

    let passed = violations.is_empty();
    Ok(HarAuditReport {
        har_version: har.log.version.clone(),
        total_entries: har.log.entries.len(),
        blocked_entries,
        cosmetic_entries,
        archive_digest_verified,
        cosmetic_zero_bytes_invariant,
        query_redaction_invariant,
        passed,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lab::har_recorder::build_har_from_replay;
    use qf_lab::run_site_owner_breakage_replay;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn passes_valid_har_and_rejects_cosmetic_byte_inflation() {
        let bundle = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");
        let replay = run_site_owner_breakage_replay(
            &policy,
            "http://shared-media.qf.test",
            BUILTIN_ISSUED_UNIX + 10,
        )
        .expect("replay");

        let valid_har = build_har_from_replay(&replay, true);
        let ok_audit = audit_har_log(&valid_har).expect("audit");
        assert!(ok_audit.passed, "unexpected violations: {:?}", ok_audit.violations);

        let mut corrupted = valid_har;
        for e in &mut corrupted.log.entries {
            if e.qf_cosmetic_hidden_count > 0 {
                e.qf_network_bytes_saved = 8192;
            }
        }
        // Recompute archive digest just like semantic negative control to prove domain check catches it!
        corrupted.log.qf_archive_sha256 =
            sha256_hex(&serde_json::to_vec(&corrupted.log.entries).unwrap());
        let bad_audit = audit_har_log(&corrupted).expect("bad audit");
        assert!(!bad_audit.passed);
        assert!(!bad_audit.cosmetic_zero_bytes_invariant);
    }
}
