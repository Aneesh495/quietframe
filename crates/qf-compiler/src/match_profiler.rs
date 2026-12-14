use crate::evaluator::evaluate_request;
use crate::ir::CompiledPolicy;
use qf_core::{QfResult, RequestContext, RuleAction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHitSummary {
    pub rule_id: String,
    pub list_id: String,
    pub hits: u64,
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchWorkloadProfile {
    pub total_requests: usize,
    pub total_matched_requests: usize,
    pub distinct_rules_hit: usize,
    pub unhit_rules_count: usize,
    pub top_rules: Vec<RuleHitSummary>,
}

/// Evaluates a workload slice against `policy` and reports rule hit counts and dead/unhit rule counts.
pub fn profile_match_workload(
    policy: &CompiledPolicy,
    requests: &[RequestContext],
    top_n: usize,
) -> QfResult<MatchWorkloadProfile> {
    let mut hits_by_rule: BTreeMap<String, (String, RuleAction, u64)> = BTreeMap::new();
    let mut total_matched_requests = 0usize;

    for req in requests {
        let trace = evaluate_request(policy, req)?;
        if let Some(rid) = trace.rule_id {
            total_matched_requests += 1;
            let list_id = trace.list_id.unwrap_or_else(|| "unknown".to_string());
            let entry = hits_by_rule
                .entry(rid)
                .or_insert((list_id, trace.action, 0));
            entry.2 += 1;
        }
    }

    let mut ranked: Vec<RuleHitSummary> = hits_by_rule
        .into_iter()
        .map(|(rule_id, (list_id, action, hits))| RuleHitSummary {
            rule_id,
            list_id,
            hits,
            action,
        })
        .collect();
    ranked.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.rule_id.cmp(&b.rule_id)));

    let distinct_rules_hit = ranked.len();
    let unhit_rules_count = policy.network_rules.len().saturating_sub(distinct_rules_hit);
    ranked.truncate(top_n);

    Ok(MatchWorkloadProfile {
        total_requests: requests.len(),
        total_matched_requests,
        distinct_rules_hit,
        unhit_rules_count,
        top_rules: ranked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_lists;
    use qf_core::{PolicyConfigV1, ResourceType};
    use qf_lists::default_builtin_lists;

    #[test]
    fn profiles_hot_rules_and_unhit_rules() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let (policy, _) =
            compile_lists(&refs, vec![], &PolicyConfigV1::default(), 1_765_000_100).expect("compile");
        let reqs = vec![
            RequestContext {
                request_url: "https://adserv.qf.test/banner.png".into(),
                initiator_url: Some("https://news.qf.test/".into()),
                frame_ancestors: vec![],
                resource_type: ResourceType::Image,
                timestamp_unix: 1_765_000_100,
                is_protective_opt_in: false,
            };
            5
        ];
        let prof = profile_match_workload(&policy, &reqs, 5).expect("prof");
        assert_eq!(prof.total_matched_requests, 5);
        assert_eq!(prof.top_rules[0].hits, 5);
    }
}
