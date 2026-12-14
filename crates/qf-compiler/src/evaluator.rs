use crate::ir::{CompiledNetworkRule, CompiledPattern, CompiledPolicy};
use crate::overrides::OverrideDecision;
use qf_core::psl::{host_matches_domain_or_sub, is_third_party_request};
use qf_core::url::CanonicalUrl;
use qf_core::{
    DecisionTrace, ExpectedSideEffect, PolicyCategory, PrecedenceTier, QfResult, RequestContext,
    ResourceType, RuleAction, SafeUndoRecipe,
};
use serde::{Deserialize, Serialize};

/// Cosmetic hiding plan computed for a document host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticEvaluation {
    pub host: String,
    pub selectors_to_hide: Vec<String>,
    pub excepted_selectors: Vec<String>,
    pub allowlisted_by_override: Option<String>,
    pub layout_recovery_recommended: bool,
}

/// Evaluates `RequestContext` against `CompiledPolicy` and returns a complete `DecisionTrace`.
pub fn evaluate_request(policy: &CompiledPolicy, req: &RequestContext) -> QfResult<DecisionTrace> {
    let parsed_url = CanonicalUrl::parse(&req.request_url)?;
    let init_url = req
        .initiator_url
        .as_deref()
        .and_then(|u| CanonicalUrl::parse(u).ok());
    let init_host = init_url.as_ref().map(|u| u.host.ascii.as_str());

    let mut ancestor_hosts = Vec::with_capacity(req.frame_ancestors.len());
    for anc in &req.frame_ancestors {
        if let Ok(u) = CanonicalUrl::parse(anc) {
            ancestor_hosts.push(u.host.ascii);
        } else if let Ok(h) = qf_core::idna::normalize_host(anc) {
            ancestor_hosts.push(h.ascii);
        }
    }

    let is_third_party = is_third_party_request(&parsed_url.host.ascii, init_host, &ancestor_hosts);

    // Build context domain list for $domain= constraints and site overrides.
    // For top-level documents or requests without an initiator, context includes request host.
    let mut context_hosts: Vec<String> = Vec::new();
    if let Some(ih) = init_host {
        context_hosts.push(ih.to_string());
    }
    for ah in &ancestor_hosts {
        context_hosts.push(ah.clone());
    }
    if context_hosts.is_empty() || matches!(req.resource_type, ResourceType::Document | ResourceType::Popup) {
        context_hosts.push(parsed_url.host.ascii.clone());
    }
    let context_refs: Vec<&str> = context_hosts.iter().map(|s| s.as_str()).collect();

    // Candidate rule gathering: domain trie + Aho-Corasick + unindexed rules
    let mut candidate_ids = policy.domain_trie.lookup_candidates(&parsed_url.host.ascii);
    candidate_ids.extend(policy.ac_matcher.find_candidate_rules(&parsed_url.canonical));
    candidate_ids.extend_from_slice(&policy.unindexed_rule_ids);
    candidate_ids.sort_unstable();
    candidate_ids.dedup();

    let mut best_rule: Option<(&CompiledNetworkRule, PrecedenceTier)> = None;

    for rid in candidate_ids {
        let rule = &policy.network_rules[rid];

        // Category toggle check: if category is disabled and no site override forces block, skip rule
        if policy.overrides.is_category_disabled(rule.category).is_some() {
            continue;
        }

        if !rule.resource_types.contains(req.resource_type) {
            continue;
        }

        if let Some(tp_req) = rule.third_party {
            if tp_req != is_third_party {
                continue;
            }
        }

        if !matches_domain_constraints(&rule.include_domains, &rule.exclude_domains, &context_refs) {
            continue;
        }

        if !matches_compiled_pattern(policy, rule, &parsed_url) {
            continue;
        }

        let tier = match (rule.is_exception, rule.important) {
            (true, true) => PrecedenceTier::ImportantException,
            (false, true) => PrecedenceTier::ImportantBlock,
            (true, false) => PrecedenceTier::StandardException,
            (false, false) => PrecedenceTier::StandardBlock,
        };

        match best_rule {
            None => best_rule = Some((rule, tier)),
            Some((cur_rule, cur_tier)) => {
                if (tier, std::cmp::Reverse(cur_rule.list_priority), std::cmp::Reverse(cur_rule.id))
                    > (cur_tier, std::cmp::Reverse(rule.list_priority), std::cmp::Reverse(rule.id))
                {
                    best_rule = Some((rule, tier));
                }
            }
        }
    }

    let matched_category = best_rule.map(|(r, _)| r.category);

    // Resolve explicit Temporary / Persistent site overrides (higher than rule tiers)
    if let Some(override_decision) =
        policy
            .overrides
            .resolve_site_override(&context_refs, matched_category, req.timestamp_unix)
    {
        match override_decision {
            OverrideDecision::ForceAllow { tier, description } => {
                return Ok(DecisionTrace {
                    action: RuleAction::Allow,
                    precedence: tier,
                    resource_type: req.resource_type,
                    category: matched_category,
                    rule_id: best_rule.map(|(r, _)| r.rule_id.clone()),
                    list_id: best_rule.map(|(r, _)| r.list_id.clone()),
                    list_version: best_rule.map(|(r, _)| r.list_version.clone()),
                    matched_pattern: best_rule.map(|(r, _)| r.raw.clone()),
                    expected_side_effect: ExpectedSideEffect::PreservesLegitimatePlayback,
                    safe_undo: None,
                    override_applied: Some(description.clone()),
                    explanation: format!(
                        "allowed {:?} request to {} because {}",
                        req.resource_type, parsed_url.host.ascii, description
                    ),
                });
            }
            OverrideDecision::ForceBlock { tier, description } => {
                let host_label = context_refs.first().copied().unwrap_or(&parsed_url.host.ascii);
                return Ok(DecisionTrace {
                    action: RuleAction::Block,
                    precedence: tier,
                    resource_type: req.resource_type,
                    category: matched_category,
                    rule_id: best_rule.map(|(r, _)| r.rule_id.clone()),
                    list_id: best_rule.map(|(r, _)| r.list_id.clone()),
                    list_version: best_rule.map(|(r, _)| r.list_version.clone()),
                    matched_pattern: best_rule.map(|(r, _)| r.raw.clone()),
                    expected_side_effect: side_effect_for_block(req.resource_type, matched_category),
                    safe_undo: Some(build_safe_undo(host_label, matched_category, req.timestamp_unix)),
                    override_applied: Some(description.clone()),
                    explanation: format!(
                        "blocked {:?} request to {} because {}",
                        req.resource_type, parsed_url.host.ascii, description
                    ),
                });
            }
            OverrideDecision::CategoryDisabled { .. } => {}
        }
    }

    if let Some((rule, tier)) = best_rule {
        let action = if rule.is_exception {
            RuleAction::Allow
        } else if rule.protective_warn && req.is_protective_opt_in {
            RuleAction::WarnProtective
        } else if req.resource_type == ResourceType::Popup {
            RuleAction::BlockPopup
        } else {
            RuleAction::Block
        };

        let side_effect = if rule.is_exception {
            ExpectedSideEffect::PreservesLegitimatePlayback
        } else if action == RuleAction::WarnProtective {
            ExpectedSideEffect::ShowsProtectiveInterstitial
        } else {
            side_effect_for_block(req.resource_type, Some(rule.category))
        };

        let host_label = context_refs.first().copied().unwrap_or(&parsed_url.host.ascii);
        let safe_undo = if rule.is_exception {
            None
        } else {
            Some(build_safe_undo(host_label, Some(rule.category), req.timestamp_unix))
        };

        return Ok(DecisionTrace {
            action,
            precedence: tier,
            resource_type: req.resource_type,
            category: Some(rule.category),
            rule_id: Some(rule.rule_id.clone()),
            list_id: Some(rule.list_id.clone()),
            list_version: Some(rule.list_version.clone()),
            matched_pattern: Some(rule.raw.clone()),
            expected_side_effect: side_effect,
            safe_undo,
            override_applied: None,
            explanation: format!(
                "{:?} {:?} request to {} matched {} ({} v{})",
                action,
                req.resource_type,
                parsed_url.redacted_path_only(),
                rule.raw,
                rule.list_id,
                rule.list_version
            ),
        });
    }

    Ok(DecisionTrace {
        action: RuleAction::Unchanged,
        precedence: PrecedenceTier::DefaultAllow,
        resource_type: req.resource_type,
        category: None,
        rule_id: None,
        list_id: None,
        list_version: None,
        matched_pattern: None,
        expected_side_effect: ExpectedSideEffect::NoOperation,
        safe_undo: None,
        override_applied: None,
        explanation: format!(
            "no matching rule for {:?} request to {}",
            req.resource_type,
            parsed_url.redacted_origin()
        ),
    })
}

/// Evaluates cosmetic hiding rules for a page host, respecting `#@#` exceptions and overrides.
pub fn evaluate_cosmetic(
    policy: &CompiledPolicy,
    page_host: &str,
    now_unix: u64,
) -> CosmeticEvaluation {
    let norm = qf_core::idna::normalize_host(page_host)
        .map(|n| n.ascii)
        .unwrap_or_else(|_| page_host.to_ascii_lowercase());

    if policy.overrides.is_category_disabled(PolicyCategory::Cosmetic).is_some() {
        return CosmeticEvaluation {
            host: norm,
            selectors_to_hide: Vec::new(),
            excepted_selectors: Vec::new(),
            allowlisted_by_override: Some("cosmetic category disabled".to_string()),
            layout_recovery_recommended: true,
        };
    }

    if let Some(OverrideDecision::ForceAllow { description, .. }) =
        policy
            .overrides
            .resolve_site_override(&[norm.as_str()], Some(PolicyCategory::Cosmetic), now_unix)
    {
        return CosmeticEvaluation {
            host: norm,
            selectors_to_hide: Vec::new(),
            excepted_selectors: Vec::new(),
            allowlisted_by_override: Some(description),
            layout_recovery_recommended: true,
        };
    }

    let mut hides = Vec::new();
    let mut exceptions = Vec::new();
    for rule in &policy.cosmetic_rules {
        if !matches_domain_constraints(&rule.include_domains, &rule.exclude_domains, &[norm.as_str()]) {
            continue;
        }
        if rule.is_exception {
            exceptions.push(rule.selector.clone());
        } else {
            hides.push(rule.selector.clone());
        }
    }

    hides.retain(|sel| !exceptions.contains(sel));
    hides.sort();
    hides.dedup();
    exceptions.sort();
    exceptions.dedup();

    CosmeticEvaluation {
        host: norm,
        selectors_to_hide: hides,
        excepted_selectors: exceptions,
        allowlisted_by_override: None,
        layout_recovery_recommended: false,
    }
}

pub fn matches_domain_constraints(
    include_domains: &[String],
    exclude_domains: &[String],
    context_hosts: &[&str],
) -> bool {
    if exclude_domains
        .iter()
        .any(|ex| context_hosts.iter().any(|ch| host_matches_domain_or_sub(ch, ex)))
    {
        return false;
    }
    if include_domains.is_empty() {
        return true;
    }
    include_domains
        .iter()
        .any(|inc| context_hosts.iter().any(|ch| host_matches_domain_or_sub(ch, inc)))
}

fn matches_compiled_pattern(
    policy: &CompiledPolicy,
    rule: &CompiledNetworkRule,
    url: &CanonicalUrl,
) -> bool {
    let haystack = &url.canonical;
    let case_insensitive = !rule.match_case;
    match &rule.pattern {
        CompiledPattern::DomainAnchored {
            domain,
            remainder,
            exact_host_only: _,
        } => {
            if !host_matches_domain_or_sub(&url.host.ascii, domain) {
                return false;
            }
            match remainder.as_deref() {
                None => true,
                Some(rem) => {
                    // Match `rem` starting right after the host (or after `:port` if present and rem starts with `/` or `^`)
                    let port_str = url.port.map(|p| format!(":{p}")).unwrap_or_default();
                    let query_str = url
                        .query
                        .as_deref()
                        .map(|q| format!("?{q}"))
                        .unwrap_or_default();
                    let tail_with_port = format!("{port_str}{}{}", url.path, query_str);
                    let tail_no_port = format!("{}{}", url.path, query_str);
                    glob_match_at_start(&tail_with_port, rem, case_insensitive)
                        || glob_match_at_start(&tail_no_port, rem, case_insensitive)
                }
            }
        }
        CompiledPattern::PrefixAnchored { prefix } => {
            glob_match_at_start(haystack, prefix, case_insensitive)
        }
        CompiledPattern::SuffixAnchored { suffix } => {
            glob_match_at_end(haystack, suffix, case_insensitive)
        }
        CompiledPattern::ExactUrl { url: exact } => {
            glob_match_exact(haystack, exact, case_insensitive)
        }
        CompiledPattern::WildcardGlob { glob } => {
            glob_match_anywhere(haystack, glob, case_insensitive)
        }
        CompiledPattern::Regex { regex_index, .. } => policy
            .regex_programs
            .get(*regex_index)
            .and_then(|prog| prog.is_match(haystack).ok())
            .unwrap_or(false),
    }
}

/// Public glob matcher supporting `*` and separator `^` used identically by compiler and reference spec.
pub fn glob_match_anywhere(text: &str, pat: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    for start in 0..=t.len() {
        if glob_match_slice(&t[start..], &p, case_insensitive, false) {
            return true;
        }
    }
    false
}

pub fn glob_match_at_start(text: &str, pat: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    glob_match_slice(&t, &p, case_insensitive, false)
}

pub fn glob_match_at_end(text: &str, pat: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    for start in 0..=t.len() {
        if glob_match_slice(&t[start..], &p, case_insensitive, true) {
            return true;
        }
    }
    false
}

pub fn glob_match_exact(text: &str, pat: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    glob_match_slice(&t, &p, case_insensitive, true)
}

fn is_separator_char(ch: char) -> bool {
    !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '%'))
}

fn glob_match_slice(
    text: &[char],
    pat: &[char],
    case_insensitive: bool,
    require_full_end: bool,
) -> bool {
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() || pi < pat.len() {
        if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
            continue;
        }

        if pi < pat.len() && pat[pi] == '^' {
            if ti < text.len() && is_separator_char(text[ti]) {
                ti += 1;
                pi += 1;
                continue;
            }
            // `^` also matches at the very end of the URL string when it is the trailing token
            if ti == text.len() && pi + 1 == pat.len() {
                pi += 1;
                continue;
            }
        } else if pi < pat.len() && ti < text.len() {
            let tc = if case_insensitive {
                text[ti].to_ascii_lowercase()
            } else {
                text[ti]
            };
            let pc = if case_insensitive {
                pat[pi].to_ascii_lowercase()
            } else {
                pat[pi]
            };
            if tc == pc {
                ti += 1;
                pi += 1;
                continue;
            }
        }

        if let Some(sp) = star_pi {
            if star_ti < text.len() {
                star_ti += 1;
                ti = star_ti;
                pi = sp + 1;
                continue;
            }
        }

        if pi == pat.len() && !require_full_end {
            return true;
        }
        return false;
    }

    true
}

fn side_effect_for_block(
    rt: ResourceType,
    category: Option<PolicyCategory>,
) -> ExpectedSideEffect {
    match (rt, category) {
        (ResourceType::Popup, _) => ExpectedSideEffect::PreventsUnwantedPopup,
        (_, Some(PolicyCategory::Trackers)) => ExpectedSideEffect::BlocksAnalyticsOrBeacon,
        _ => ExpectedSideEffect::BlocksSubresourceRequest,
    }
}

fn build_safe_undo(
    host: &str,
    category: Option<PolicyCategory>,
    now_unix: u64,
) -> SafeUndoRecipe {
    SafeUndoRecipe {
        action_label: format!("Temporarily allow {host} for 15 minutes"),
        override_to_apply: Some(qf_core::OverrideScope::TemporarySite {
            host: host.to_string(),
            allow: true,
            expires_at_unix: now_unix + 900,
            category,
            reason: "user safe undo".to_string(),
        }),
        cli_command: format!("quietframe allow-temp --host {host} --ttl 900"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn evaluates_shared_video_host_and_temporary_allowlist() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (mut policy, _) = compile_lists(&refs, vec![], &cfg, 1000).expect("compile");

        // Shared host video ad is blocked
        let ad_req = RequestContext {
            request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".to_string(),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: 1000,
            is_protective_opt_in: false,
        };
        let ad_trace = evaluate_request(&policy, &ad_req).expect("eval ad");
        assert_eq!(ad_trace.action, RuleAction::Block);
        assert_eq!(ad_trace.category, Some(PolicyCategory::VideoAds));

        // Shared host primary media is allowed by compatibility exception
        let media_req = RequestContext {
            request_url: "https://shared-media.qf.test/media/feature.mp4".to_string(),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: 1000,
            is_protective_opt_in: false,
        };
        let media_trace = evaluate_request(&policy, &media_req).expect("eval media");
        assert_eq!(media_trace.action, RuleAction::Allow);

        // Installing safe undo temporary allowlist allows the ad temporarily
        let undo = ad_trace.safe_undo.unwrap().override_to_apply.unwrap();
        policy.overrides.add(undo);
        let after_undo = evaluate_request(&policy, &ad_req).expect("eval after undo");
        assert_eq!(after_undo.action, RuleAction::Allow);
    }
}
