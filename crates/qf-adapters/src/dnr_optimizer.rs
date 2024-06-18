use crate::chromium_dnr::{ChromiumDnrBundle, DnrCondition, DnrRule};
use qf_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Detailed metrics summarizing a Chromium DNR optimization pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnrOptimizationMetrics {
    pub static_rules_before: usize,
    pub static_rules_after: usize,
    pub dynamic_rules_before: usize,
    pub dynamic_rules_after: usize,
    pub resource_type_merges: usize,
    pub initiator_domain_merges: usize,
    pub shadowed_dropped: usize,
    pub bundle_digest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DnrMergeKey {
    priority: u32,
    action_type: String,
    url_filter: Option<String>,
    regex_filter: Option<String>,
    case_sensitive: Option<bool>,
    domain_type: Option<String>,
    initiator_domains: Vec<String>,
    excluded_initiator_domains: Vec<String>,
}

/// Optimizes a compiled `ChromiumDnrBundle` by:
/// 1. Deduplicating and coalescing `resource_types` across rules sharing condition/action signatures,
/// 2. Merging compatible `initiator_domains` when resource types and filters align cleanly,
/// 3. Removing exact lower-priority shadowed duplicate conditions,
/// 4. Renumbering deterministic 1-based rule IDs required by Chromium MV3 `declarativeNetRequest`.
pub fn optimize_chromium_dnr_bundle(
    bundle: &ChromiumDnrBundle,
) -> (ChromiumDnrBundle, DnrOptimizationMetrics) {
    let static_before = bundle.static_rules.len();
    let dynamic_before = bundle.dynamic_rules.len();

    let (opt_static, static_rt_merges, static_dom_merges, static_shadowed) =
        optimize_rule_slice(&bundle.static_rules, 1);
    let dyn_start_id = opt_static.len() + 1;
    let (opt_dynamic, dyn_rt_merges, dyn_dom_merges, dyn_shadowed) =
        optimize_rule_slice(&bundle.dynamic_rules, dyn_start_id);

    let mut out = bundle.clone();
    out.static_rules = opt_static;
    out.dynamic_rules = opt_dynamic;

    let serialized = serde_json::to_vec(&(&out.static_rules, &out.dynamic_rules)).unwrap_or_default();
    let metrics = DnrOptimizationMetrics {
        static_rules_before: static_before,
        static_rules_after: out.static_rules.len(),
        dynamic_rules_before: dynamic_before,
        dynamic_rules_after: out.dynamic_rules.len(),
        resource_type_merges: static_rt_merges + dyn_rt_merges,
        initiator_domain_merges: static_dom_merges + dyn_dom_merges,
        shadowed_dropped: static_shadowed + dyn_shadowed,
        bundle_digest_sha256: sha256_hex(&serialized),
    };

    (out, metrics)
}

fn optimize_rule_slice(
    rules: &[DnrRule],
    first_id: usize,
) -> (Vec<DnrRule>, usize, usize, usize) {
    let mut rt_merges = 0usize;
    let mut dom_merges = 0usize;
    let mut shadowed_dropped = 0usize;

    // Pass 1: Merge resource_types across identical filter+domain signatures.
    let mut by_key: BTreeMap<DnrMergeKey, Option<BTreeSet<String>>> = BTreeMap::new();
    for rule in rules {
        let mut init = rule.condition.initiator_domains.clone().unwrap_or_default();
        init.sort();
        init.dedup();
        let mut excl = rule
            .condition
            .excluded_initiator_domains
            .clone()
            .unwrap_or_default();
        excl.sort();
        excl.dedup();

        let key = DnrMergeKey {
            priority: rule.priority,
            action_type: rule.action.action_type.clone(),
            url_filter: rule.condition.url_filter.clone(),
            regex_filter: rule.condition.regex_filter.clone(),
            case_sensitive: rule.condition.is_url_filter_case_sensitive,
            domain_type: rule.condition.domain_type.clone(),
            initiator_domains: init,
            excluded_initiator_domains: excl,
        };

        let incoming_rt: Option<BTreeSet<String>> = rule
            .condition
            .resource_types
            .as_ref()
            .map(|v| v.iter().cloned().collect());

        match by_key.get_mut(&key) {
            None => {
                by_key.insert(key, incoming_rt);
            }
            Some(existing_rt) => {
                rt_merges += 1;
                match (existing_rt.as_mut(), incoming_rt) {
                    (None, _) => {}
                    (Some(_), None) => *existing_rt = None,
                    (Some(set), Some(add)) => {
                        for item in add {
                            set.insert(item);
                        }
                    }
                }
            }
        }
    }

    // Pass 2: Merge rules sharing identical filter + priority + action + resource_types + no exclusions across initiator_domains.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct DomainMergeKey {
        priority: u32,
        action_type: String,
        url_filter: Option<String>,
        regex_filter: Option<String>,
        case_sensitive: Option<bool>,
        domain_type: Option<String>,
        resource_types: Option<Vec<String>>,
    }

    let mut dom_buckets: BTreeMap<DomainMergeKey, (bool, BTreeSet<String>)> = BTreeMap::new();
    let mut unmergeable: Vec<DnrRule> = Vec::new();

    for (key, rts) in by_key {
        let sorted_rts = rts.map(|s| s.into_iter().collect::<Vec<String>>());
        if !key.excluded_initiator_domains.is_empty() {
            unmergeable.push(build_rule(0, &key, sorted_rts));
            continue;
        }
        let dkey = DomainMergeKey {
            priority: key.priority,
            action_type: key.action_type.clone(),
            url_filter: key.url_filter.clone(),
            regex_filter: key.regex_filter.clone(),
            case_sensitive: key.case_sensitive,
            domain_type: key.domain_type.clone(),
            resource_types: sorted_rts.clone(),
        };

        match dom_buckets.get_mut(&dkey) {
            None => {
                let unbounded = key.initiator_domains.is_empty();
                let set = key.initiator_domains.into_iter().collect();
                dom_buckets.insert(dkey, (unbounded, set));
            }
            Some((unbounded, set)) => {
                dom_merges += 1;
                if *unbounded || key.initiator_domains.is_empty() {
                    *unbounded = true;
                    set.clear();
                } else {
                    for dom in key.initiator_domains {
                        set.insert(dom);
                    }
                }
            }
        }
    }

    let mut rebuilt = unmergeable;
    for (dkey, (unbounded, set)) in dom_buckets {
        let init_opt = if unbounded || set.is_empty() {
            None
        } else {
            Some(set.into_iter().collect())
        };
        rebuilt.push(DnrRule {
            id: 0,
            priority: dkey.priority,
            action: crate::chromium_dnr::DnrAction {
                action_type: dkey.action_type,
            },
            condition: DnrCondition {
                url_filter: dkey.url_filter,
                regex_filter: dkey.regex_filter,
                is_url_filter_case_sensitive: dkey.case_sensitive,
                domain_type: dkey.domain_type,
                initiator_domains: init_opt,
                excluded_initiator_domains: None,
                resource_types: dkey.resource_types,
            },
        });
    }

    // Pass 3: Drop rules strictly shadowed by a higher-priority identical filter with same action and empty initiator_domains.
    rebuilt.sort_by(|a, b| b.priority.cmp(&a.priority));
    let mut final_rules = Vec::with_capacity(rebuilt.len());
    let mut seen_unscoped_filters: BTreeSet<(String, Option<String>, Option<String>, Option<String>)> =
        BTreeSet::new();

    for rule in rebuilt {
        let sig = (
            rule.action.action_type.clone(),
            rule.condition.url_filter.clone(),
            rule.condition.regex_filter.clone(),
            rule.condition.domain_type.clone(),
        );
        if rule.condition.initiator_domains.is_none()
            && rule.condition.excluded_initiator_domains.is_none()
            && rule.condition.resource_types.is_none()
        {
            if !seen_unscoped_filters.insert(sig) {
                shadowed_dropped += 1;
                continue;
            }
        }
        final_rules.push(rule);
    }

    for (offset, rule) in final_rules.iter_mut().enumerate() {
        rule.id = first_id + offset;
    }

    (final_rules, rt_merges, dom_merges, shadowed_dropped)
}

fn build_rule(id: usize, key: &DnrMergeKey, resource_types: Option<Vec<String>>) -> DnrRule {
    DnrRule {
        id,
        priority: key.priority,
        action: crate::chromium_dnr::DnrAction {
            action_type: key.action_type.clone(),
        },
        condition: DnrCondition {
            url_filter: key.url_filter.clone(),
            regex_filter: key.regex_filter.clone(),
            is_url_filter_case_sensitive: key.case_sensitive,
            domain_type: key.domain_type.clone(),
            initiator_domains: if key.initiator_domains.is_empty() {
                None
            } else {
                Some(key.initiator_domains.clone())
            },
            excluded_initiator_domains: if key.excluded_initiator_domains.is_empty() {
                None
            } else {
                Some(key.excluded_initiator_domains.clone())
            },
            resource_types,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chromium_dnr::{DnrAction, DnrCondition};

    fn mk_dnr(
        id: usize,
        priority: u32,
        uf: &str,
        init: Option<Vec<&str>>,
        rt: Option<Vec<&str>>,
    ) -> DnrRule {
        DnrRule {
            id,
            priority,
            action: DnrAction {
                action_type: "block".to_string(),
            },
            condition: DnrCondition {
                url_filter: Some(uf.to_string()),
                regex_filter: None,
                is_url_filter_case_sensitive: Some(false),
                domain_type: Some("thirdParty".to_string()),
                initiator_domains: init.map(|v| v.into_iter().map(str::to_string).collect()),
                excluded_initiator_domains: None,
                resource_types: rt.map(|v| v.into_iter().map(str::to_string).collect()),
            },
        }
    }

    #[test]
    fn coalesces_resource_types_and_initiator_domains_with_deterministic_ids() {
        let bundle = ChromiumDnrBundle {
            static_rules: vec![
                mk_dnr(1, 100, "||ads.qf.test^", Some(vec!["a.qf.test"]), Some(vec!["script"])),
                mk_dnr(2, 100, "||ads.qf.test^", Some(vec!["a.qf.test"]), Some(vec!["image"])),
                mk_dnr(
                    3,
                    100,
                    "||ads.qf.test^",
                    Some(vec!["b.qf.test"]),
                    Some(vec!["image", "script"]),
                ),
            ],
            dynamic_rules: vec![],
            cosmetic_selectors_by_domain: vec![],
            global_cosmetic_selectors: vec![],
            evicted_quota_rules: vec![],
            unsupported_rules: vec![],
            static_quota: 30_000,
            dynamic_quota: 5_000,
        };

        let (opt, metrics) = optimize_chromium_dnr_bundle(&bundle);
        assert_eq!(metrics.static_rules_before, 3);
        assert_eq!(metrics.static_rules_after, 1);
        assert_eq!(metrics.resource_type_merges, 1);
        assert_eq!(metrics.initiator_domain_merges, 1);
        assert_eq!(opt.static_rules[0].id, 1);
        assert_eq!(
            opt.static_rules[0].condition.initiator_domains.as_ref().unwrap(),
            &vec!["a.qf.test".to_string(), "b.qf.test".to_string()]
        );
    }
}
