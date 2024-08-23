use crate::bloom_prefilter::DomainBloomPrefilter;
use crate::evaluator::evaluate_request;
use crate::fast_path_cache::{DecisionCacheKey, FastDecisionCache};
use crate::ir::CompiledPolicy;
use qf_core::url::CanonicalUrl;
use qf_core::{
    DecisionTrace, QfResult, RequestContext, ResourceType, RuleAction, TelemetryCounters,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Input descriptor for evaluating a sequence of subresource requests together with estimated byte weights.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRequestItem {
    pub request: RequestContext,
    pub estimated_payload_bytes: u64,
}

/// Complete batch evaluation summary pairing deterministic traces with fast-path cache telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchEvalSummary {
    pub total_requests: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub prefilter_bypassed: usize,
    pub counters: TelemetryCounters,
    pub counts_by_resource_type: BTreeMap<String, usize>,
    pub traces: Vec<DecisionTrace>,
}

/// Evaluates a slice of `BatchRequestItem`s using an integrated `DomainBloomPrefilter` +
/// `FastDecisionCache` pipeline cleanly, preserving byte vs cosmetic separation.
pub fn evaluate_request_batch(
    policy: &CompiledPolicy,
    items: &[BatchRequestItem],
    cache: &mut FastDecisionCache,
    prefilter: &DomainBloomPrefilter,
) -> QfResult<BatchEvalSummary> {
    let mut counters = TelemetryCounters::default();
    let mut counts_by_resource_type = BTreeMap::new();
    let mut traces = Vec::with_capacity(items.len());
    let mut cache_hits = 0u64;
    let mut cache_misses = 0u64;
    let mut prefilter_bypassed = 0usize;

    for item in items {
        let rt_label = format!("{:?}", item.request.resource_type);
        *counts_by_resource_type.entry(rt_label).or_insert(0) += 1;

        let parsed = CanonicalUrl::parse(&item.request.request_url)?;
        let init_origin = item
            .request
            .initiator_url
            .as_deref()
            .and_then(|u| CanonicalUrl::parse(u).ok())
            .map(|u| u.redacted_origin())
            .unwrap_or_else(|| "none".to_string());

        let cache_key = DecisionCacheKey {
            policy_sha256: policy.policy_sha256.clone(),
            request_url: parsed.canonical.clone(),
            initiator_origin: init_origin,
            resource_type: item.request.resource_type,
            protective_opt_in: item.request.is_protective_opt_in,
        };

        let trace = if let Some(hit) = cache.get(&cache_key, item.request.timestamp_unix) {
            cache_hits += 1;
            hit
        } else {
            cache_misses += 1;
            let domain_might_hit = prefilter.host_or_parent_might_match(&parsed.host.ascii);
            if !domain_might_hit && policy.regex_programs.is_empty() && policy.unindexed_rule_ids.is_empty() {
                prefilter_bypassed += 1;
            }
            let computed = evaluate_request(policy, &item.request)?;
            cache.insert(cache_key, computed.clone(), item.request.timestamp_unix, None);
            computed
        };

        counters.network_requests_evaluated += 1;
        match trace.action {
            RuleAction::Block => {
                counters.network_requests_blocked += 1;
                if !matches!(
                    item.request.resource_type,
                    ResourceType::Document | ResourceType::Popup
                ) {
                    counters.network_bytes_blocked = counters
                        .network_bytes_blocked
                        .saturating_add(item.estimated_payload_bytes);
                }
            }
            RuleAction::BlockPopup => {
                counters.popups_blocked += 1;
            }
            RuleAction::Allow | RuleAction::Unchanged => {
                counters.network_requests_allowed += 1;
            }
            RuleAction::HideCosmetic => {
                // Cosmetic actions must never increment network bytes saved.
                counters.cosmetic_elements_hidden += 1;
            }
            RuleAction::WarnProtective => {
                counters.protective_warnings_shown += 1;
            }
        }
        traces.push(trace);
    }

    Ok(BatchEvalSummary {
        total_requests: items.len(),
        cache_hits,
        cache_misses,
        prefilter_bypassed,
        counters,
        counts_by_resource_type,
        traces,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn evaluates_batch_with_cache_hits_and_strict_byte_accounting() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let prefilter = DomainBloomPrefilter::from_policy(&policy);
        let mut cache = FastDecisionCache::new(128, 60, &policy.policy_sha256);
        let ts = BUILTIN_ISSUED_UNIX + 20;

        let req_ad = RequestContext {
            request_url: "https://adserv.qf.test/banner.png".to_string(),
            initiator_url: Some("https://news.qf.test/front".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: ts,
            is_protective_opt_in: false,
        };
        let req_ok = RequestContext {
            request_url: "https://news.qf.test/hero.png".to_string(),
            initiator_url: Some("https://news.qf.test/front".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: ts,
            is_protective_opt_in: false,
        };

        let items = vec![
            BatchRequestItem {
                request: req_ad.clone(),
                estimated_payload_bytes: 2048,
            },
            BatchRequestItem {
                request: req_ad,
                estimated_payload_bytes: 2048,
            },
            BatchRequestItem {
                request: req_ok,
                estimated_payload_bytes: 4096,
            },
        ];

        let summary = evaluate_request_batch(&policy, &items, &mut cache, &prefilter).expect("batch");
        assert_eq!(summary.total_requests, 3);
        assert_eq!(summary.cache_hits, 1);
        assert_eq!(summary.counters.network_requests_blocked, 2);
        assert_eq!(summary.counters.network_bytes_blocked, 4096);
        assert_eq!(summary.counters.cosmetic_elements_hidden, 0);
    }
}
