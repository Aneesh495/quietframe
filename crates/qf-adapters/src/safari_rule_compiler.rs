use crate::safari_cb::{SafariCbBundle, SafariRule};
use qf_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Limit on Safari Content Blocker compiled JSON rules per extension container.
pub const SAFARI_DEFAULT_RULE_LIMIT: usize = 50_000;

/// Audit and compaction report produced before bundling Apple Safari Content Blocker JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafariCompilationMetrics {
    pub input_rules: usize,
    pub deduplicated_rules: usize,
    pub rejected_non_ascii_regex: usize,
    pub rejected_empty_selectors: usize,
    pub evicted_over_limit: usize,
    pub emitted_rules: usize,
    pub json_bytes: usize,
    pub json_sha256: String,
    pub xcode_runtime_verified: bool,
}

/// Optimized, WebKit-constrained Safari Content Blocker ruleset output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizedSafariBundle {
    pub rules: Vec<SafariRule>,
    pub json_payload: String,
    pub metrics: SafariCompilationMetrics,
}

/// Validates and compacts a translated `SafariCbBundle` cleanly:
/// 1. Enforces strictly ASCII WebKit URL regex constraints (`url-filter.is_ascii()`),
/// 2. Rejects empty `css-display-none` selectors,
/// 3. Deduplicates identical `(trigger, action)` serialized pairs preserving declaration order,
/// 4. Truncates deterministically at `max_rules` and computes SHA-256 over canonical JSON.
pub fn optimize_and_verify_safari_cb(
    bundle: &SafariCbBundle,
    max_rules: usize,
) -> OptimizedSafariBundle {
    let limit = max_rules.max(1);
    let mut seen_keys = BTreeSet::new();
    let mut accepted = Vec::new();
    let mut deduplicated_rules = 0usize;
    let mut rejected_non_ascii_regex = 0usize;
    let mut rejected_empty_selectors = 0usize;
    let mut evicted_over_limit = 0usize;

    for rule in &bundle.rules {
        if !rule.trigger.url_filter.is_ascii() || rule.trigger.url_filter.trim().is_empty() {
            rejected_non_ascii_regex += 1;
            continue;
        }
        if rule.action.action_type == "css-display-none"
            && rule
                .action
                .selector
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            rejected_empty_selectors += 1;
            continue;
        }

        let key = serde_json::to_string(rule).unwrap_or_default();
        if !seen_keys.insert(key) {
            deduplicated_rules += 1;
            continue;
        }

        if accepted.len() >= limit {
            evicted_over_limit += 1;
            continue;
        }
        accepted.push(rule.clone());
    }

    let json_payload = serde_json::to_string_pretty(&accepted).unwrap_or_else(|_| "[]".to_string());
    let json_bytes = json_payload.len();
    let json_sha256 = sha256_hex(json_payload.as_bytes());
    let emitted_rules = accepted.len();

    OptimizedSafariBundle {
        rules: accepted,
        json_payload,
        metrics: SafariCompilationMetrics {
            input_rules: bundle.rules.len(),
            deduplicated_rules,
            rejected_non_ascii_regex,
            rejected_empty_selectors,
            evicted_over_limit,
            emitted_rules,
            json_bytes,
            json_sha256,
            // Honest platform boundary: runtime execution requires signed Safari .appex.
            xcode_runtime_verified: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safari_cb::{translate_to_safari_cb, SafariAction, SafariTrigger};
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn compacts_and_validates_safari_cb_and_marks_runtime_unverified() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let mut bundle = translate_to_safari_cb(&policy, &cfg, false);
        // Inject duplicate rule + non-ASCII rule + empty CSS selector rule
        bundle.rules.push(bundle.rules[0].clone());
        bundle.rules.push(SafariRule {
            trigger: SafariTrigger {
                url_filter: "^https://b\u{0430}d.qf.test/".to_string(),
                resource_type: None,
                load_type: None,
                if_domain: None,
                unless_domain: None,
            },
            action: SafariAction {
                action_type: "block".to_string(),
                selector: None,
            },
        });
        bundle.rules.push(SafariRule {
            trigger: SafariTrigger {
                url_filter: ".*".to_string(),
                resource_type: None,
                load_type: None,
                if_domain: None,
                unless_domain: None,
            },
            action: SafariAction {
                action_type: "css-display-none".to_string(),
                selector: Some("   ".to_string()),
            },
        });

        let opt = optimize_and_verify_safari_cb(&bundle, SAFARI_DEFAULT_RULE_LIMIT);
        assert_eq!(opt.metrics.deduplicated_rules, 1);
        assert_eq!(opt.metrics.rejected_non_ascii_regex, 1);
        assert_eq!(opt.metrics.rejected_empty_selectors, 1);
        assert!(!opt.metrics.xcode_runtime_verified);
        assert!(opt.metrics.emitted_rules > 0);
    }
}
