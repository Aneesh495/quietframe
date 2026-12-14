use crate::ir::{CompiledNetworkRule, CompiledPattern, CompiledPolicy};
use qf_core::{PolicyCategory, PolicyConfigV1, TargetPlatform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetBudgetAllocation {
    pub platform: TargetPlatform,
    pub budget: usize,
    pub eligible_rules: usize,
    pub kept_rules: usize,
    pub evicted_rules: usize,
    pub by_category: BTreeMap<PolicyCategory, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundantMergeCandidate {
    pub primary_rule_id: String,
    pub merged_rule_id: String,
    pub shared_domain: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilationPlanReport {
    pub policy_sha256: String,
    pub total_network_rules: usize,
    pub total_cosmetic_rules: usize,
    pub merge_candidates: Vec<RedundantMergeCandidate>,
    pub target_allocations: Vec<TargetBudgetAllocation>,
}

/// Analyzes `CompiledPolicy` to plan multi-target budget allocations and identify mergeable rules.
pub fn build_compilation_plan(
    policy: &CompiledPolicy,
    config: &PolicyConfigV1,
) -> CompilationPlanReport {
    let merge_candidates = find_mergeable_domain_rules(&policy.network_rules);

    let targets = [
        (TargetPlatform::ChromiumMv3, config.chromium_static_rule_quota),
        (TargetPlatform::FirefoxWebExt, config.firefox_rule_quota),
        (TargetPlatform::SafariContentBlocker, config.safari_rule_quota),
    ];

    let mut target_allocations = Vec::new();
    for (platform, budget) in targets {
        let mut by_category: BTreeMap<PolicyCategory, usize> = BTreeMap::new();
        let eligible_rules = policy.network_rules.len();
        let kept_rules = eligible_rules.min(budget);
        let evicted_rules = eligible_rules.saturating_sub(kept_rules);
        for r in policy.network_rules.iter().take(kept_rules) {
            *by_category.entry(r.category).or_insert(0) += 1;
        }
        target_allocations.push(TargetBudgetAllocation {
            platform,
            budget,
            eligible_rules,
            kept_rules,
            evicted_rules,
            by_category,
        });
    }

    CompilationPlanReport {
        policy_sha256: policy.policy_sha256.clone(),
        total_network_rules: policy.network_rules.len(),
        total_cosmetic_rules: policy.cosmetic_rules.len(),
        merge_candidates,
        target_allocations,
    }
}

fn find_mergeable_domain_rules(rules: &[CompiledNetworkRule]) -> Vec<RedundantMergeCandidate> {
    let mut whole_domain_blocks: BTreeMap<(String, bool, Option<bool>), &CompiledNetworkRule> =
        BTreeMap::new();
    for r in rules {
        if !r.include_domains.is_empty() || !r.exclude_domains.is_empty() {
            continue;
        }
        if let CompiledPattern::DomainAnchored {
            domain,
            remainder: None,
            ..
        } = &r.pattern
        {
            whole_domain_blocks.insert((domain.clone(), r.is_exception, r.third_party), r);
        }
    }

    let mut candidates = Vec::new();
    for r in rules {
        if let CompiledPattern::DomainAnchored {
            domain,
            remainder: Some(_),
            ..
        } = &r.pattern
        {
            if let Some(parent) = whole_domain_blocks.get(&(domain.clone(), r.is_exception, r.third_party)) {
                if (parent.resource_types.0 & r.resource_types.0) == r.resource_types.0
                    && parent.important == r.important
                {
                    candidates.push(RedundantMergeCandidate {
                        primary_rule_id: parent.rule_id.clone(),
                        merged_rule_id: r.rule_id.clone(),
                        shared_domain: domain.clone(),
                        reason: format!(
                            "Rule '{}' is subsumed by whole-domain rule '{}'",
                            r.rule_id, parent.rule_id
                        ),
                    });
                }
            }
        }
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{compile_parsed_rules, CompileInputList};

    #[test]
    fn plans_target_quotas_and_detects_subsumed_rules() {
        let cfg = PolicyConfigV1::default();
        let input = CompileInputList {
            list_id: "plan-test".to_string(),
            version: "1".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 1,
            raw_text: "||ads.qf.test^$image\n||ads.qf.test/banner.png$image\n".to_string(),
        };
        let (policy, _) = compile_parsed_rules(&[input], vec![], &cfg, 100).expect("compile");
        let report = build_compilation_plan(&policy, &cfg);
        assert_eq!(report.merge_candidates.len(), 1);
        assert_eq!(report.target_allocations.len(), 3);
    }
}
