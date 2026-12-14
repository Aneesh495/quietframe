use qf_core::psl::host_matches_domain_or_sub;
use qf_core::url::CanonicalUrl;
use qf_core::{RequestContext, ResourceTypeMask, RuleAction};
use qf_dialect::{parse_filter_list, NetworkPattern};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Metrics comparing Quietframe against the simple supported-rules baseline on equal lists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineMetrics {
    pub total_requests: usize,
    pub quietframe_supported_rules: usize,
    pub baseline_supported_rules: usize,
    pub quietframe_false_block_rate: f64,
    pub quietframe_miss_rate: f64,
    pub baseline_false_block_rate: f64,
    pub baseline_miss_rate: f64,
}

/// Simple supported-rules baseline engine (Gate G05 comparator).
/// Translates only simple host/domain block rules and basic hosts entries, ignoring exceptions,
/// regexes, contextual domain constraints, and path-level video/ad separation.
#[derive(Debug, Clone)]
pub struct BaselineEngine {
    blocked_domains: HashSet<String>,
    pub supported_rule_count: usize,
}

impl BaselineEngine {
    pub fn from_filter_texts(texts: &[&str]) -> Self {
        let mut blocked_domains = HashSet::new();
        let mut supported_rule_count = 0usize;
        for text in texts {
            let parsed = parse_filter_list(text);
            for nr in parsed.network_rules {
                // Baseline supports only pure domain-anchored block rules without exceptions or domain scoping.
                if !nr.is_exception
                    && nr.modifiers.include_domains.is_empty()
                    && nr.modifiers.exclude_domains.is_empty()
                {
                    if let NetworkPattern::DomainAnchored {
                        domain,
                        remainder: None,
                        ..
                    } = nr.pattern
                    {
                        if nr.modifiers.resource_types.unwrap_or(ResourceTypeMask::ALL)
                            != ResourceTypeMask::EMPTY
                        {
                            blocked_domains.insert(domain);
                            supported_rule_count += 1;
                        }
                    }
                }
            }
            for hr in parsed.hosts_rules {
                blocked_domains.insert(hr.host);
                supported_rule_count += 1;
            }
        }
        Self {
            blocked_domains,
            supported_rule_count,
        }
    }

    pub fn evaluate(&self, req: &RequestContext) -> RuleAction {
        let Ok(url) = CanonicalUrl::parse(&req.request_url) else {
            return RuleAction::Unchanged;
        };
        if self
            .blocked_domains
            .iter()
            .any(|d| host_matches_domain_or_sub(&url.host.ascii, d))
        {
            RuleAction::Block
        } else {
            RuleAction::Unchanged
        }
    }
}
