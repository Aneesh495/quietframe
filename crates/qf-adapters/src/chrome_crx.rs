use crate::chromium_dnr::DnrRule;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromiumManifestAudit {
    pub valid: bool,
    pub manifest_version: u32,
    pub has_dnr_permission: bool,
    pub has_storage_permission: bool,
    pub ruleset_ids: Vec<String>,
    pub issues: Vec<String>,
}

/// Audits a Chromium `manifest.json` and estimates static DNR complexity budget.
pub fn audit_chromium_manifest(manifest_json: &str) -> ChromiumManifestAudit {
    let val: serde_json::Value = match serde_json::from_str(manifest_json) {
        Ok(v) => v,
        Err(e) => {
            return ChromiumManifestAudit {
                valid: false,
                manifest_version: 0,
                has_dnr_permission: false,
                has_storage_permission: false,
                ruleset_ids: Vec::new(),
                issues: vec![format!("invalid manifest JSON: {e}")],
            };
        }
    };

    let mv = val
        .get("manifest_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let perms: Vec<String> = val
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let has_dnr = perms.iter().any(|p| p == "declarativeNetRequest");
    let has_storage = perms.iter().any(|p| p == "storage");
    let ruleset_ids: Vec<String> = val
        .pointer("/declarative_net_request/rule_resources")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.get("id").and_then(|id| id.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut issues = Vec::new();
    if mv != 3 {
        issues.push(format!("expected manifest_version 3, got {mv}"));
    }
    if !has_dnr {
        issues.push("missing declarativeNetRequest permission".to_string());
    }
    if ruleset_ids.is_empty() {
        issues.push("no static declarative_net_request rule_resources declared".to_string());
    }

    ChromiumManifestAudit {
        valid: issues.is_empty(),
        manifest_version: mv,
        has_dnr_permission: has_dnr,
        has_storage_permission: has_storage,
        ruleset_ids,
        issues,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnrComplexitySummary {
    pub total_rules: usize,
    pub url_filter_rules: usize,
    pub regex_filter_rules: usize,
    pub domain_scoped_rules: usize,
    pub max_priority: u32,
}

pub fn summarize_dnr_complexity(rules: &[DnrRule]) -> DnrComplexitySummary {
    let mut url_filter_rules = 0usize;
    let mut regex_filter_rules = 0usize;
    let mut domain_scoped_rules = 0usize;
    let mut max_priority = 0u32;

    for r in rules {
        if r.condition.url_filter.is_some() {
            url_filter_rules += 1;
        }
        if r.condition.regex_filter.is_some() {
            regex_filter_rules += 1;
        }
        if r.condition.initiator_domains.is_some() || r.condition.excluded_initiator_domains.is_some() {
            domain_scoped_rules += 1;
        }
        if r.priority > max_priority {
            max_priority = r.priority;
        }
    }

    DnrComplexitySummary {
        total_rules: rules.len(),
        url_filter_rules,
        regex_filter_rules,
        domain_scoped_rules,
        max_priority,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_chromium_mv3_manifest_and_dnr_summary() {
        let m = r#"{
            "manifest_version": 3,
            "name": "Quietframe",
            "version": "0.1.0",
            "permissions": ["declarativeNetRequest", "storage"],
            "declarative_net_request": { "rule_resources": [{ "id": "ruleset_main", "enabled": true, "path": "rulesets/ruleset_main.json" }] }
        }"#;
        let audit = audit_chromium_manifest(m);
        assert!(audit.valid);
        assert_eq!(audit.ruleset_ids, vec!["ruleset_main"]);
    }
}
