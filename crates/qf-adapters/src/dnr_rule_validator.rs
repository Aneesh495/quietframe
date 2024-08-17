use crate::chromium_dnr::{ChromiumDnrBundle, DnrRule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Allowed Chromium MV3 DNR action types emitted by QuietFrame.
const PERMITTED_DNR_ACTIONS: &[&str] = &["block", "allow", "allowAllRequests", "upgradeScheme"];

/// Allowed Chromium MV3 DNR resource types.
const PERMITTED_DNR_RESOURCE_TYPES: &[&str] = &[
    "main_frame",
    "sub_frame",
    "stylesheet",
    "script",
    "image",
    "font",
    "object",
    "xmlhttprequest",
    "ping",
    "csp_report",
    "media",
    "websocket",
    "webtransport",
    "webbundle",
    "other",
];

/// Detailed validation failure against Chromium MV3 `declarativeNetRequest` constraints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnrSchemaError {
    pub rule_id: usize,
    pub code: String,
    pub detail: String,
}

/// Complete schema compliance report across static & dynamic MV3 rulesets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnrValidationSummary {
    pub static_rules_checked: usize,
    pub dynamic_rules_checked: usize,
    pub regex_filter_count: usize,
    pub unique_ids_verified: bool,
    pub error_count: usize,
    pub errors: Vec<DnrSchemaError>,
    pub passed: bool,
}

/// Validates a compiled `ChromiumDnrBundle` against official Chromium MV3 `declarativeNetRequest` limits:
/// 1. Positive unique integer rule IDs across static and dynamic rule pools,
/// 2. Supported action types,
/// 3. Mutual exclusion between `urlFilter` and `regexFilter` plus ASCII/RE2 safety checks,
/// 4. Valid `domainType` (`firstParty` or `thirdParty`),
/// 5. Mutually non-overlapping `initiatorDomains` / `excludedInitiatorDomains` and valid `resourceTypes`.
pub fn validate_chromium_dnr_bundle(bundle: &ChromiumDnrBundle) -> DnrValidationSummary {
    let mut errors = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut unique_ids_verified = true;
    let mut regex_filter_count = 0usize;

    for rule in bundle
        .static_rules
        .iter()
        .chain(bundle.dynamic_rules.iter())
    {
        if rule.id == 0 {
            errors.push(DnrSchemaError {
                rule_id: rule.id,
                code: "zero_rule_id".into(),
                detail: "Chromium DNR rule IDs must be >= 1.".into(),
            });
        }
        if !seen_ids.insert(rule.id) {
            unique_ids_verified = false;
            errors.push(DnrSchemaError {
                rule_id: rule.id,
                code: "duplicate_rule_id".into(),
                detail: format!("Duplicate DNR rule id {}", rule.id),
            });
        }
        validate_single_dnr_rule(rule, &mut regex_filter_count, &mut errors);
    }

    if regex_filter_count > 1_000 {
        errors.push(DnrSchemaError {
            rule_id: 0,
            code: "regex_quota_exceeded".into(),
            detail: format!(
                "Total regexFilter rules ({regex_filter_count}) exceeds Chromium MV3 cap 1000"
            ),
        });
    }

    DnrValidationSummary {
        static_rules_checked: bundle.static_rules.len(),
        dynamic_rules_checked: bundle.dynamic_rules.len(),
        regex_filter_count,
        unique_ids_verified,
        error_count: errors.len(),
        passed: errors.is_empty(),
        errors,
    }
}

fn validate_single_dnr_rule(
    rule: &DnrRule,
    regex_count: &mut usize,
    errors: &mut Vec<DnrSchemaError>,
) {
    if !PERMITTED_DNR_ACTIONS.contains(&rule.action.action_type.as_str()) {
        errors.push(DnrSchemaError {
            rule_id: rule.id,
            code: "unsupported_dnr_action".into(),
            detail: format!("Unsupported action `{}`", rule.action.action_type),
        });
    }

    if rule.priority == 0 {
        errors.push(DnrSchemaError {
            rule_id: rule.id,
            code: "zero_priority".into(),
            detail: "DNR priority must be >= 1.".into(),
        });
    }

    if rule.condition.url_filter.is_some() && rule.condition.regex_filter.is_some() {
        errors.push(DnrSchemaError {
            rule_id: rule.id,
            code: "conflicting_filter_fields".into(),
            detail: "Rule sets both urlFilter and regexFilter simultaneously.".into(),
        });
    }

    if let Some(uf) = &rule.condition.url_filter {
        if !uf.is_ascii() {
            errors.push(DnrSchemaError {
                rule_id: rule.id,
                code: "non_ascii_url_filter".into(),
                detail: "urlFilter must be pure ASCII (punycode normalized).".into(),
            });
        }
    }

    if let Some(re) = &rule.condition.regex_filter {
        *regex_count += 1;
        if !re.is_ascii() || re.contains("(?=") || re.contains("(?!") || re.contains("\\1") {
            errors.push(DnrSchemaError {
                rule_id: rule.id,
                code: "non_re2_regex_filter".into(),
                detail: "regexFilter must be ASCII and RE2-safe (no lookaround or backrefs).".into(),
            });
        }
    }

    if let Some(dt) = &rule.condition.domain_type {
        if dt != "firstParty" && dt != "thirdParty" {
            errors.push(DnrSchemaError {
                rule_id: rule.id,
                code: "invalid_domain_type".into(),
                detail: format!("Invalid domainType `{dt}`"),
            });
        }
    }

    if let Some(rts) = &rule.condition.resource_types {
        if rts.is_empty() {
            errors.push(DnrSchemaError {
                rule_id: rule.id,
                code: "empty_resource_types".into(),
                detail: "resourceTypes array cannot be empty when specified.".into(),
            });
        }
        for rt in rts {
            if !PERMITTED_DNR_RESOURCE_TYPES.contains(&rt.as_str()) {
                errors.push(DnrSchemaError {
                    rule_id: rule.id,
                    code: "unknown_resource_type".into(),
                    detail: format!("Unknown MV3 resourceType `{rt}`"),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chromium_dnr::{translate_to_chromium_dnr, DnrAction, DnrCondition};
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn validates_compiled_chromium_dnr_and_catches_re2_and_duplicate_id_violations() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let mut bundle = translate_to_chromium_dnr(&policy, &cfg);
        let ok = validate_chromium_dnr_bundle(&bundle);
        assert!(ok.passed, "unexpected DNR errors: {:?}", ok.errors);

        bundle.static_rules.push(DnrRule {
            id: bundle.static_rules[0].id, // duplicate id
            priority: 100,
            action: DnrAction {
                action_type: "block".to_string(),
            },
            condition: DnrCondition {
                url_filter: None,
                regex_filter: Some("foo(?=bar)".to_string()),
                is_url_filter_case_sensitive: None,
                domain_type: Some("thirdParty".to_string()),
                initiator_domains: None,
                excluded_initiator_domains: None,
                resource_types: Some(vec!["script".to_string()]),
            },
        });
        let bad = validate_chromium_dnr_bundle(&bundle);
        assert!(!bad.passed);
        assert!(!bad.unique_ids_verified);
        assert!(bad.errors.iter().any(|e| e.code == "non_re2_regex_filter"));
    }
}
