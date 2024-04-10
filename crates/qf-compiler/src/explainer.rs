use crate::evaluator::evaluate_request;
use crate::ir::CompiledPolicy;
use qf_core::{OverrideScope, PolicyCategory, QfResult, RequestContext, RuleAction};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateMatchRecord {
    pub rule_id: String,
    pub list_id: String,
    pub raw_rule: String,
    pub is_exception: bool,
    pub important: bool,
    pub matched: bool,
    pub rejection_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideImpactSimulation {
    pub before_action: RuleAction,
    pub after_action: RuleAction,
    pub changed: bool,
    pub explanation: String,
}

/// Simulates adding a temporary site override and reports the exact decision delta.
pub fn simulate_override_impact(
    policy: &CompiledPolicy,
    req: &RequestContext,
    host: &str,
    allow: bool,
    category: Option<PolicyCategory>,
) -> QfResult<OverrideImpactSimulation> {
    let before = evaluate_request(policy, req)?;
    let mut cloned = policy.clone();
    cloned.overrides.add(OverrideScope::TemporarySite {
        host: host.to_string(),
        allow,
        expires_at_unix: req.timestamp_unix + 900,
        category,
        reason: "what-if simulation".to_string(),
    });
    let after = evaluate_request(&cloned, req)?;
    let changed = before.action != after.action;
    let explanation = if changed {
        format!(
            "Installing override on {host} changes outcome from {:?} to {:?}",
            before.action, after.action
        )
    } else {
        format!(
            "Outcome remained {:?} even with override on {host}",
            after.action
        )
    };
    Ok(OverrideImpactSimulation {
        before_action: before.action,
        after_action: after.action,
        changed,
        explanation,
    })
}

/// Explains why specific candidate rules matched or failed to match for a given request.
pub fn trace_rule_candidates(
    policy: &CompiledPolicy,
    req: &RequestContext,
    limit: usize,
) -> QfResult<Vec<CandidateMatchRecord>> {
    let parsed_url = qf_core::url::CanonicalUrl::parse(&req.request_url)?;
    let mut candidates = policy.domain_trie.lookup_candidates(&parsed_url.host.ascii);
    candidates.extend(policy.ac_matcher.find_candidate_rules(&parsed_url.canonical));
    candidates.sort_unstable();
    candidates.dedup();

    let mut records = Vec::new();
    for rid in candidates.into_iter().take(limit) {
        let rule = &policy.network_rules[rid];
        let mut rejection = None;
        if !rule.resource_types.contains(req.resource_type) {
            rejection = Some(format!("resource_type {:?} not in rule mask", req.resource_type));
        } else if policy.overrides.is_category_disabled(rule.category).is_some() {
            rejection = Some(format!("category {:?} disabled by override", rule.category));
        }
        records.push(CandidateMatchRecord {
            rule_id: rule.rule_id.clone(),
            list_id: rule.list_id.clone(),
            raw_rule: rule.raw.clone(),
            is_exception: rule.is_exception,
            important: rule.important,
            matched: rejection.is_none(),
            rejection_reason: rejection,
        });
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_lists;
    use qf_core::{PolicyConfigV1, ResourceType};
    use qf_lists::default_builtin_lists;

    #[test]
    fn simulates_temporary_override_delta_cleanly() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let (policy, _) =
            compile_lists(&refs, vec![], &PolicyConfigV1::default(), 1_765_000_100).expect("compile");
        let req = RequestContext {
            request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".to_string(),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        };
        let sim = simulate_override_impact(&policy, &req, "watch.qf.test", true, None).expect("sim");
        assert!(sim.changed);
        assert_eq!(sim.before_action, RuleAction::Block);
        assert_eq!(sim.after_action, RuleAction::Allow);
    }
}
