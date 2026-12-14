use crate::cache::DnsPolicyCache;
use qf_compiler::ir::{CompiledNetworkRule, CompiledPattern, CompiledPolicy};
use qf_compiler::overrides::OverrideDecision;
use qf_core::idna::normalize_host;
use qf_core::psl::host_matches_domain_or_sub;
use qf_core::{PolicyConfigV1, PrecedenceTier, ResourceType};
use serde::{Deserialize, Serialize};

/// Action taken by the local DNS policy service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsAction {
    BlockHost,
    AllowHost,
}

/// Wire response mode for blocked DNS queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsBlockMode {
    NxDomain,
    ZeroIp,
}

/// Explicit representation of the DNS same-host ad/content visibility limitation (Gate G03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedHostLimitation {
    pub has_path_level_rules_for_host: bool,
    pub path_level_ad_rules: Vec<String>,
    pub path_level_allow_rules: Vec<String>,
    pub dns_can_differentiate_paths: bool,
    pub explanation: String,
}

/// Structured explanation emitted for every DNS policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsDecision {
    pub query_host: String,
    pub action: DnsAction,
    pub block_mode: Option<DnsBlockMode>,
    pub matched_rule_id: Option<String>,
    pub list_id: Option<String>,
    pub ttl_secs: u32,
    pub from_cache: bool,
    pub policy_sha256: String,
    pub shared_host_limitation: SharedHostLimitation,
    pub explanation: String,
}

/// Host-level DNS policy evaluator wrapping `CompiledPolicy` and `DnsPolicyCache`.
pub struct DnsPolicyEngine {
    policy: CompiledPolicy,
    cache: DnsPolicyCache,
    block_mode: DnsBlockMode,
    default_ttl: u32,
}

impl DnsPolicyEngine {
    pub fn new(
        policy: CompiledPolicy,
        config: &PolicyConfigV1,
        block_mode: DnsBlockMode,
        default_ttl: u32,
    ) -> Self {
        Self {
            policy,
            cache: DnsPolicyCache::new(config),
            block_mode,
            default_ttl,
        }
    }

    /// Atomically swaps in a new `CompiledPolicy` and invalidates stale policy entries.
    pub fn reload_policy(&mut self, new_policy: CompiledPolicy) {
        self.policy = new_policy;
        self.cache.invalidate_all_on_reload();
    }

    pub fn policy_sha256(&self) -> &str {
        &self.policy.policy_sha256
    }

    pub fn cache(&self) -> &DnsPolicyCache {
        &self.cache
    }

    /// Evaluates a queried hostname against host-level policy and inspects shared-host path blind spots.
    pub fn evaluate_host(&mut self, raw_host: &str, now_unix: u64) -> DnsDecision {
        let host = normalize_host(raw_host)
            .map(|n| n.ascii)
            .unwrap_or_else(|_| raw_host.trim().trim_end_matches('.').to_ascii_lowercase());

        let shared_limitation = self.analyze_shared_host_limitation(&host);

        if let Some(cached) = self
            .cache
            .get(&host, now_unix, &self.policy.policy_sha256)
        {
            return DnsDecision {
                query_host: host,
                action: if cached.blocked {
                    DnsAction::BlockHost
                } else {
                    DnsAction::AllowHost
                },
                block_mode: if cached.blocked {
                    Some(self.block_mode)
                } else {
                    None
                },
                matched_rule_id: None,
                list_id: None,
                ttl_secs: cached.ttl_secs,
                from_cache: true,
                policy_sha256: self.policy.policy_sha256.clone(),
                shared_host_limitation: shared_limitation,
                explanation: format!("cache hit: {}", cached.reason),
            };
        }

        // Check site overrides first (temporary > persistent)
        if let Some(ov) =
            self.policy
                .overrides
                .resolve_site_override(&[host.as_str()], None, now_unix)
        {
            match ov {
                OverrideDecision::ForceAllow { description, .. } => {
                    self.cache.insert(
                        &host,
                        false,
                        &self.policy.policy_sha256,
                        now_unix,
                        self.default_ttl,
                        true,
                        description.clone(),
                    );
                    return DnsDecision {
                        query_host: host.clone(),
                        action: DnsAction::AllowHost,
                        block_mode: None,
                        matched_rule_id: None,
                        list_id: None,
                        ttl_secs: self.default_ttl,
                        from_cache: false,
                        policy_sha256: self.policy.policy_sha256.clone(),
                        shared_host_limitation: shared_limitation,
                        explanation: format!("DNS allowed {host}: {description}"),
                    };
                }
                OverrideDecision::ForceBlock { description, .. } => {
                    self.cache.insert(
                        &host,
                        true,
                        &self.policy.policy_sha256,
                        now_unix,
                        self.default_ttl,
                        false,
                        description.clone(),
                    );
                    return DnsDecision {
                        query_host: host.clone(),
                        action: DnsAction::BlockHost,
                        block_mode: Some(self.block_mode),
                        matched_rule_id: None,
                        list_id: None,
                        ttl_secs: self.default_ttl,
                        from_cache: false,
                        policy_sha256: self.policy.policy_sha256.clone(),
                        shared_host_limitation: shared_limitation,
                        explanation: format!("DNS blocked {host} host-wide: {description}"),
                    };
                }
                OverrideDecision::CategoryDisabled { .. } => {}
            }
        }

        // Evaluate only host-wide rules (rules with no path/URL remainder and no third-party/initiator restriction)
        let candidate_ids = self.policy.domain_trie.lookup_candidates(&host);
        let mut best: Option<(&CompiledNetworkRule, PrecedenceTier)> = None;

        for rid in candidate_ids {
            let rule = &self.policy.network_rules[rid];
            if self
                .policy
                .overrides
                .is_category_disabled(rule.category)
                .is_some()
            {
                continue;
            }
            if !rule.include_domains.is_empty() || !rule.exclude_domains.is_empty() {
                continue;
            }
            if rule.third_party.is_some() {
                continue;
            }
            // DNS cannot evaluate Document-excluded rules if they only target narrow subresource paths,
            // so host-level DNS policy applies to host-wide `||host^` rules (remainder == None).
            let matches_whole_host = match &rule.pattern {
                CompiledPattern::DomainAnchored {
                    domain,
                    remainder: None,
                    ..
                } => host_matches_domain_or_sub(&host, domain),
                _ => false,
            };
            if !matches_whole_host {
                continue;
            }
            if !rule.resource_types.contains(ResourceType::Document)
                && !rule.resource_types.contains(ResourceType::Image)
                && !rule.resource_types.contains(ResourceType::Script)
                && !rule.resource_types.contains(ResourceType::Media)
            {
                continue;
            }

            let tier = match (rule.is_exception, rule.important) {
                (true, true) => PrecedenceTier::ImportantException,
                (false, true) => PrecedenceTier::ImportantBlock,
                (true, false) => PrecedenceTier::StandardException,
                (false, false) => PrecedenceTier::StandardBlock,
            };
            match best {
                None => best = Some((rule, tier)),
                Some((cr, ct)) => {
                    if (tier, std::cmp::Reverse(cr.list_priority), std::cmp::Reverse(cr.id))
                        > (ct, std::cmp::Reverse(rule.list_priority), std::cmp::Reverse(rule.id))
                    {
                        best = Some((rule, tier));
                    }
                }
            }
        }

        if let Some((rule, _)) = best {
            let blocked = !rule.is_exception;
            let explanation = if blocked {
                if shared_limitation.has_path_level_rules_for_host {
                    format!(
                        "DNS blocked entire host {host} via {} ({} v{}). Note: DNS cannot distinguish ad paths from content paths on the same host.",
                        rule.raw, rule.list_id, rule.list_version
                    )
                } else {
                    format!(
                        "DNS blocked host {host} via {} ({} v{})",
                        rule.raw, rule.list_id, rule.list_version
                    )
                }
            } else {
                format!(
                    "DNS allowed host {host} via exception {} ({} v{})",
                    rule.raw, rule.list_id, rule.list_version
                )
            };

            self.cache.insert(
                &host,
                blocked,
                &self.policy.policy_sha256,
                now_unix,
                self.default_ttl,
                !blocked,
                explanation.clone(),
            );

            return DnsDecision {
                query_host: host,
                action: if blocked {
                    DnsAction::BlockHost
                } else {
                    DnsAction::AllowHost
                },
                block_mode: if blocked { Some(self.block_mode) } else { None },
                matched_rule_id: Some(rule.rule_id.clone()),
                list_id: Some(rule.list_id.clone()),
                ttl_secs: self.default_ttl,
                from_cache: false,
                policy_sha256: self.policy.policy_sha256.clone(),
                shared_host_limitation: shared_limitation,
                explanation,
            };
        }

        let explanation = if shared_limitation.has_path_level_rules_for_host {
            format!(
                "DNS allowed {host} because only path-scoped rules exist ({}); DNS sees only the hostname and leaves path differentiation to browser adapters.",
                shared_limitation.path_level_ad_rules.join(", ")
            )
        } else {
            format!("DNS allowed {host} (no host-level block rule matched)")
        };

        self.cache.insert(
            &host,
            false,
            &self.policy.policy_sha256,
            now_unix,
            self.default_ttl,
            false,
            explanation.clone(),
        );

        DnsDecision {
            query_host: host,
            action: DnsAction::AllowHost,
            block_mode: None,
            matched_rule_id: None,
            list_id: None,
            ttl_secs: self.default_ttl,
            from_cache: false,
            policy_sha256: self.policy.policy_sha256.clone(),
            shared_host_limitation: shared_limitation,
            explanation,
        }
    }

    fn analyze_shared_host_limitation(&self, host: &str) -> SharedHostLimitation {
        let mut path_ad_rules = Vec::new();
        let mut path_allow_rules = Vec::new();

        for rid in self.policy.domain_trie.lookup_candidates(host) {
            let rule = &self.policy.network_rules[rid];
            if let CompiledPattern::DomainAnchored {
                domain,
                remainder: Some(_),
                ..
            } = &rule.pattern
            {
                if host_matches_domain_or_sub(host, domain) {
                    if rule.is_exception {
                        path_allow_rules.push(rule.raw.clone());
                    } else {
                        path_ad_rules.push(rule.raw.clone());
                    }
                }
            }
        }

        let has_paths = !path_ad_rules.is_empty() || !path_allow_rules.is_empty();
        let explanation = if has_paths {
            format!(
                "Host {host} has path-level rules (ad: {}, allow: {}). DNS protocol RFC 1035 exposes only the hostname without HTTP URL paths, so DNS cannot block ads without also blocking co-hosted content.",
                path_ad_rules.len(),
                path_allow_rules.len()
            )
        } else {
            format!("No shared-host path rules detected for {host}.")
        };

        SharedHostLimitation {
            has_path_level_rules_for_host: has_paths,
            path_level_ad_rules: path_ad_rules,
            path_level_allow_rules: path_allow_rules,
            dns_can_differentiate_paths: false,
            explanation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_lists::default_builtin_lists;

    #[test]
    fn explains_host_block_and_shared_host_path_limitation() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1000).expect("compile");
        let mut engine = DnsPolicyEngine::new(policy, &cfg, DnsBlockMode::NxDomain, 60);

        // Hosts-level tracker is blocked at DNS layer
        let blocked = engine.evaluate_host("beacon.qf.test", 1000);
        assert_eq!(blocked.action, DnsAction::BlockHost);
        assert_eq!(blocked.block_mode, Some(DnsBlockMode::NxDomain));

        // Shared media host has path-level ad + media rules -> DNS explicitly reports path blindness!
        let shared = engine.evaluate_host("shared-media.qf.test", 1000);
        assert_eq!(shared.action, DnsAction::AllowHost);
        assert!(shared.shared_host_limitation.has_path_level_rules_for_host);
        assert!(!shared.shared_host_limitation.dns_can_differentiate_paths);
        assert!(!shared.shared_host_limitation.path_level_ad_rules.is_empty());
        assert!(!shared.shared_host_limitation.path_level_allow_rules.is_empty());
    }
}
