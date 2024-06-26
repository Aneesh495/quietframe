use crate::replay::BreakageReplayReport;
use qf_core::crypto::sha256_hex;
use qf_core::{ResourceType, RuleAction};
use serde::{Deserialize, Serialize};

/// Custom QuietFrame audit metadata attached cleanly as HAR 1.2 underscore extensions (`_qf*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarLog {
    pub log: HarRoot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarRoot {
    pub version: String,
    pub creator: HarCreator,
    pub pages: Vec<HarPage>,
    pub entries: Vec<HarEntry>,
    #[serde(rename = "_qfArchiveSha256")]
    pub qf_archive_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarCreator {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarPage {
    pub id: String,
    #[serde(rename = "startedDateTime")]
    pub started_date_time: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarRequest {
    pub method: String,
    pub url: String,
    #[serde(rename = "httpVersion")]
    pub http_version: String,
    #[serde(rename = "queryStringRedacted")]
    pub query_string_redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarResponse {
    pub status: u16,
    #[serde(rename = "statusText")]
    pub status_text: String,
    #[serde(rename = "httpVersion")]
    pub http_version: String,
    #[serde(rename = "bodySize")]
    pub body_size: u64,
    #[serde(rename = "_qfTransferBlocked")]
    pub qf_transfer_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarEntry {
    #[serde(rename = "pageref")]
    pub page_ref: String,
    #[serde(rename = "startedDateTime")]
    pub started_date_time: String,
    pub time: u64,
    pub request: HarRequest,
    pub response: HarResponse,
    #[serde(rename = "_qfResourceType")]
    pub qf_resource_type: ResourceType,
    #[serde(rename = "_qfPolicyAction")]
    pub qf_policy_action: RuleAction,
    #[serde(rename = "_qfMatchedRuleId")]
    pub qf_matched_rule_id: Option<String>,
    #[serde(rename = "_qfCosmeticHiddenCount")]
    pub qf_cosmetic_hidden_count: u64,
    #[serde(rename = "_qfNetworkBytesSaved")]
    pub qf_network_bytes_saved: u64,
}

/// Converts a `BreakageReplayReport` into a deterministic HAR 1.2 document with strict
/// query-string redaction and explicit separation between blocked HTTP bytes and cosmetic hides.
pub fn build_har_from_replay(
    report: &BreakageReplayReport,
    redact_queries: bool,
) -> HarLog {
    let page_id = "page_qf_lab_1".to_string();
    let timestamp = "2026-12-14T00:00:00.000Z".to_string();

    let mut entries = Vec::with_capacity(report.checks.len());
    for (idx, chk) in report.checks.iter().enumerate() {
        let display_url = if redact_queries {
            strip_query_component(&chk.request_url)
        } else {
            chk.request_url.clone()
        };

        let blocked = matches!(
            chk.observed_action,
            RuleAction::Block | RuleAction::BlockPopup
        );
        let (status, status_text, body_size) = if blocked {
            (0, "ERR_BLOCKED_BY_CLIENT".to_string(), 0)
        } else {
            (200, "OK".to_string(), 0)
        };

        entries.push(HarEntry {
            page_ref: page_id.clone(),
            started_date_time: timestamp.clone(),
            time: ((idx as u64) + 1) * 2,
            request: HarRequest {
                method: "GET".to_string(),
                url: display_url,
                http_version: "HTTP/1.1".to_string(),
                query_string_redacted: redact_queries,
            },
            response: HarResponse {
                status,
                status_text,
                http_version: "HTTP/1.1".to_string(),
                body_size,
                qf_transfer_blocked: blocked,
            },
            qf_resource_type: chk.resource_type,
            qf_policy_action: chk.observed_action,
            qf_matched_rule_id: chk.matched_rule_id.clone(),
            qf_cosmetic_hidden_count: chk.cosmetic_hidden_count,
            qf_network_bytes_saved: if chk.cosmetic_hidden_count > 0 {
                0
            } else {
                chk.network_bytes_saved
            },
        });
    }

    let entries_digest = sha256_hex(&serde_json::to_vec(&entries).unwrap_or_default());

    HarLog {
        log: HarRoot {
            version: "1.2".to_string(),
            creator: HarCreator {
                name: "QuietFrame Breakage Lab".to_string(),
                version: "0.1.0".to_string(),
            },
            pages: vec![HarPage {
                id: page_id,
                started_date_time: timestamp,
                title: "QuietFrame Deterministic Replay Archive".to_string(),
            }],
            entries,
            qf_archive_sha256: entries_digest,
        },
    }
}

fn strip_query_component(url: &str) -> String {
    match url.split_once('?') {
        Some((base, _)) => format!("{base}?[REDACTED]"),
        None => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::run_site_owner_breakage_replay;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn builds_har_12_archive_preserving_cosmetic_vs_network_separation() {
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

        let har = build_har_from_replay(&replay, true);
        assert_eq!(har.log.version, "1.2");
        assert!(!har.log.entries.is_empty());
        for e in &har.log.entries {
            if e.qf_cosmetic_hidden_count > 0 {
                assert_eq!(e.qf_network_bytes_saved, 0);
            }
            assert!(!e.request.url.contains("token="));
        }
    }
}
