use crate::chromium_dnr::{translate_to_chromium_dnr, ChromiumTranslationDiagnostic, DnrRule};
use qf_compiler::ir::CompiledPolicy;
use qf_core::PolicyConfigV1;
use serde::{Deserialize, Serialize};

pub const CHROMIUM_MAX_REGEX_RULES: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionedChromiumRulesets {
    pub ads_rules: Vec<DnrRule>,
    pub tracker_rules: Vec<DnrRule>,
    pub video_rules: Vec<DnrRule>,
    pub compat_rules: Vec<DnrRule>,
    pub regex_rules_used: usize,
    pub regex_evicted: Vec<ChromiumTranslationDiagnostic>,
    pub total_static_used: usize,
}

/// Partitions compiled Chromium DNR rules by category and enforces MV3 regexFilter limits (<= 1000).
pub fn partition_chromium_rulesets(
    policy: &CompiledPolicy,
    config: &PolicyConfigV1,
) -> PartitionedChromiumRulesets {
    let base = translate_to_chromium_dnr(policy, config);
    let mut ads_rules = Vec::new();
    let mut tracker_rules = Vec::new();
    let mut video_rules = Vec::new();
    let mut compat_rules = Vec::new();
    let mut regex_evicted = Vec::new();
    let mut regex_count = 0usize;

    for (idx, rule) in base.static_rules.into_iter().enumerate() {
        if rule.condition.regex_filter.is_some() {
            if regex_count >= CHROMIUM_MAX_REGEX_RULES {
                regex_evicted.push(ChromiumTranslationDiagnostic {
                    rule_id: format!("dnr:{}", rule.id),
                    raw_rule: rule.condition.url_filter.clone().unwrap_or_default(),
                    reason: format!(
                        "evicted due to Chromium MV3 regexFilter limit ({CHROMIUM_MAX_REGEX_RULES})"
                    ),
                });
                continue;
            }
            regex_count += 1;
        }

        if rule.action.action_type == "allow" || rule.priority >= 200 && rule.action.action_type == "allow" {
            compat_rules.push(rule);
        } else {
            let src_cat = policy
                .network_rules
                .get(idx)
                .map(|r| r.category)
                .unwrap_or(qf_core::PolicyCategory::Ads);
            match src_cat {
                qf_core::PolicyCategory::Trackers => tracker_rules.push(rule),
                qf_core::PolicyCategory::VideoAds => video_rules.push(rule),
                qf_core::PolicyCategory::Compatibility => compat_rules.push(rule),
                _ => ads_rules.push(rule),
            }
        }
    }

    let total_static_used =
        ads_rules.len() + tracker_rules.len() + video_rules.len() + compat_rules.len();

    PartitionedChromiumRulesets {
        ads_rules,
        tracker_rules,
        video_rules,
        compat_rules,
        regex_rules_used: regex_count,
        regex_evicted,
        total_static_used,
    }
}

/// Validates DNR rules against MV3 condition invariants (ASCII regex, positive IDs, mutually exclusive filters).
pub fn validate_dnr_rules(rules: &[DnrRule]) -> Vec<String> {
    let mut errors = Vec::new();
    for r in rules {
        if r.id == 0 {
            errors.push("DNR rule id must be >= 1".to_string());
        }
        if r.condition.url_filter.is_some() && r.condition.regex_filter.is_some() {
            errors.push(format!("DNR rule {} sets both urlFilter and regexFilter", r.id));
        }
        if let Some(re) = &r.condition.regex_filter {
            if !re.is_ascii() {
                errors.push(format!("DNR rule {} regexFilter is not ASCII", r.id));
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_lists::default_builtin_lists;

    #[test]
    fn partitions_and_validates_chromium_rulesets() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");
        let part = partition_chromium_rulesets(&policy, &cfg);
        assert!(part.total_static_used > 10);
        assert!(!part.ads_rules.is_empty());
        assert!(!part.compat_rules.is_empty());
        assert!(validate_dnr_rules(&part.ads_rules).is_empty());
    }
}
