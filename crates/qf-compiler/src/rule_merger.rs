use crate::ir::{CompiledNetworkRule, CompiledPattern};
use qf_core::{PolicyCategory, ResourceTypeMask};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Summary metrics produced by `merge_compatible_network_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMergeReport {
    pub input_rule_count: usize,
    pub output_rule_count: usize,
    pub merged_groups: usize,
    pub deduplicated_rules: usize,
    pub suppressed_low_priority_dupes: usize,
}

/// Output container returned after rule coalescing & ID renumbering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedRuleSet {
    pub rules: Vec<CompiledNetworkRule>,
    pub report: RuleMergeReport,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MergeKey {
    is_exception: bool,
    important: bool,
    match_case: bool,
    protective_warn: bool,
    category: u8,
    pattern_tag: String,
    third_party: Option<bool>,
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
}

/// Coalesces compatible `CompiledNetworkRule` entries that share identical match patterns,
/// polarity, domain scopes, and priority flags by bitwise-ORing their `ResourceTypeMask` sets.
/// Also preserves highest-precedence copy when exact duplicates span multiple lists.
pub fn merge_compatible_network_rules(rules: &[CompiledNetworkRule]) -> MergedRuleSet {
    let mut grouped: BTreeMap<MergeKey, CompiledNetworkRule> = BTreeMap::new();
    let mut exact_seen = BTreeSet::new();
    let mut deduplicated_rules = 0usize;
    let mut merged_groups = 0usize;
    let mut suppressed_low_priority_dupes = 0usize;

    for rule in rules {
        let mut inc = rule.include_domains.clone();
        inc.sort();
        inc.dedup();
        let mut exc = rule.exclude_domains.clone();
        exc.sort();
        exc.dedup();

        let key = MergeKey {
            is_exception: rule.is_exception,
            important: rule.important,
            match_case: rule.match_case,
            protective_warn: rule.protective_warn,
            category: category_rank(rule.category),
            pattern_tag: canonical_pattern_key(&rule.pattern),
            third_party: rule.third_party,
            include_domains: inc.clone(),
            exclude_domains: exc.clone(),
        };

        let exact_sig = (key.clone(), rule.resource_types.0);
        if !exact_seen.insert(exact_sig) {
            if let Some(existing) = grouped.get_mut(&key) {
                if rule.list_priority < existing.list_priority {
                    existing.list_id = rule.list_id.clone();
                    existing.list_version = rule.list_version.clone();
                    existing.list_priority = rule.list_priority;
                    existing.rule_id = rule.rule_id.clone();
                } else {
                    suppressed_low_priority_dupes += 1;
                }
            }
            deduplicated_rules += 1;
            continue;
        }

        if let Some(existing) = grouped.get_mut(&key) {
            let combined_bits = existing.resource_types.0 | rule.resource_types.0;
            existing.resource_types = ResourceTypeMask(combined_bits);
            if rule.list_priority < existing.list_priority {
                existing.list_id = rule.list_id.clone();
                existing.list_version = rule.list_version.clone();
                existing.list_priority = rule.list_priority;
            }
            merged_groups += 1;
        } else {
            let mut copy = rule.clone();
            copy.include_domains = inc;
            copy.exclude_domains = exc;
            grouped.insert(key, copy);
        }
    }

    let mut out: Vec<CompiledNetworkRule> = grouped.into_values().collect();
    out.sort_by(|a, b| {
        a.list_priority
            .cmp(&b.list_priority)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    for (idx, r) in out.iter_mut().enumerate() {
        r.id = idx;
    }

    let report = RuleMergeReport {
        input_rule_count: rules.len(),
        output_rule_count: out.len(),
        merged_groups,
        deduplicated_rules,
        suppressed_low_priority_dupes,
    };

    MergedRuleSet { rules: out, report }
}

fn category_rank(cat: PolicyCategory) -> u8 {
    match cat {
        PolicyCategory::Ads => 0,
        PolicyCategory::Trackers => 1,
        PolicyCategory::Popups => 2,
        PolicyCategory::VideoAds => 3,
        PolicyCategory::Cosmetic => 4,
        PolicyCategory::ProtectiveWarn => 5,
        PolicyCategory::Compatibility => 6,
    }
}

fn canonical_pattern_key(pattern: &CompiledPattern) -> String {
    match pattern {
        CompiledPattern::DomainAnchored {
            domain,
            remainder,
            exact_host_only,
        } => format!(
            "dom:{}:{}:{}",
            domain.to_ascii_lowercase(),
            remainder.as_deref().unwrap_or(""),
            exact_host_only
        ),
        CompiledPattern::PrefixAnchored { prefix } => format!("pre:{prefix}"),
        CompiledPattern::SuffixAnchored { suffix } => format!("suf:{suffix}"),
        CompiledPattern::ExactUrl { url } => format!("eq:{url}"),
        CompiledPattern::WildcardGlob { glob } => format!("glob:{glob}"),
        CompiledPattern::Regex { regex_index, pattern } => format!("re:{regex_index}:{pattern}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use qf_core::ResourceType;

    fn mk_rule(
        id: usize,
        mask: ResourceTypeMask,
        priority: u32,
        list_id: &str,
    ) -> CompiledNetworkRule {
        CompiledNetworkRule {
            id,
            rule_id: format!("r{id}"),
            list_id: list_id.to_string(),
            list_version: "1.0.0".to_string(),
            list_priority: priority,
            raw: "||ads.qf.test^".to_string(),
            is_exception: false,
            important: false,
            match_case: false,
            protective_warn: false,
            category: PolicyCategory::Ads,
            pattern: CompiledPattern::DomainAnchored {
                domain: "ads.qf.test".to_string(),
                remainder: None,
                exact_host_only: false,
            },
            resource_types: mask,
            third_party: Some(true),
            include_domains: vec!["news.qf.test".to_string()],
            exclude_domains: vec![],
        }
    }

    #[test]
    fn merges_compatible_resource_masks_and_deduplicates() {
        let r0 = mk_rule(0, ResourceTypeMask(ResourceType::Image.bit()), 20, "list-b");
        let r1 = mk_rule(1, ResourceTypeMask(ResourceType::Script.bit()), 10, "list-a");
        let r2 = mk_rule(2, ResourceTypeMask(ResourceType::Image.bit()), 30, "list-c");

        let merged = merge_compatible_network_rules(&[r0, r1, r2]);
        assert_eq!(merged.report.input_rule_count, 3);
        assert_eq!(merged.report.output_rule_count, 1);
        assert_eq!(merged.report.merged_groups, 1);
        assert_eq!(merged.report.deduplicated_rules, 1);
        let only = &merged.rules[0];
        assert_eq!(only.list_id, "list-a");
        assert!(only.resource_types.contains(ResourceType::Image));
        assert!(only.resource_types.contains(ResourceType::Script));
    }
}
