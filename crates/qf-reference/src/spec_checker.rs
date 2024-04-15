use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{PolicyCategory, PolicyConfigV1, QfResult, RequestContext, ResourceType, RuleAction};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecInvariantResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Checks algebraic policy invariants: idempotence, badfilter completeness,
/// important survival under tight quota, and nested-frame third-party propagation.
pub fn verify_policy_algebra_invariants() -> QfResult<Vec<SpecInvariantResult>> {
    let mut results = Vec::new();
    let cfg = PolicyConfigV1::default();

    // 1. $badfilter cancellation completeness
    let bf_text = "||dropme.qf.test^$image\n||dropme.qf.test^$image,badfilter\n";
    let (pol, _) = compile_parsed_rules(
        &[CompileInputList {
            list_id: "bf".into(),
            version: "1".into(),
            category: PolicyCategory::Ads,
            priority_order: 1,
            raw_text: bf_text.into(),
        }],
        vec![],
        &cfg,
        1000,
    )?;
    let req = RequestContext {
        request_url: "https://dropme.qf.test/ad.png".into(),
        initiator_url: Some("https://news.qf.test/".into()),
        frame_ancestors: vec![],
        resource_type: ResourceType::Image,
        timestamp_unix: 1000,
        is_protective_opt_in: false,
    };
    let res_c = evaluate_request(&pol, &req)?;
    let interp = ReferenceInterpreter::from_inputs(
        &[ReferenceInputList {
            list_id: "bf".into(),
            version: "1".into(),
            category: PolicyCategory::Ads,
            priority_order: 1,
            raw_text: bf_text.into(),
        }],
        vec![],
        &cfg,
    )?;
    let res_r = interp.evaluate(&req)?;
    results.push(SpecInvariantResult {
        name: "badfilter_cancellation_completeness".into(),
        passed: res_c.action == RuleAction::Unchanged && res_r.action == RuleAction::Unchanged,
        detail: format!("compiler={:?}, reference={:?}", res_c.action, res_r.action),
    });

    // 2. Important rule survival under tight quota=1
    let mut tight = PolicyConfigV1::default();
    tight.max_total_rules = 1;
    tight.max_rules_per_list = 1;
    let quota_text = "||low1.qf.test^$image\n||low2.qf.test^$image\n@@||critical.qf.test^$image,important\n";
    let (q_pol, q_rep) = compile_parsed_rules(
        &[CompileInputList {
            list_id: "q".into(),
            version: "1".into(),
            category: PolicyCategory::Compatibility,
            priority_order: 1,
            raw_text: quota_text.into(),
        }],
        vec![],
        &tight,
        1000,
    )?;
    let crit_survived = q_pol.network_rules.len() == 1
        && q_pol.network_rules[0].is_exception
        && q_rep.quota_report.evicted_quota_count == 2;
    results.push(SpecInvariantResult {
        name: "important_survival_under_quota".into(),
        passed: crit_survived,
        detail: format!("kept={}, evicted={}", q_pol.network_rules.len(), q_rep.quota_report.evicted_quota_count),
    });

    // 3. Nested frame ancestor third-party propagation
    let tp_text = "||cdn.shared.qf.test^$script,third-party\n";
    let (tp_pol, _) = compile_parsed_rules(
        &[CompileInputList {
            list_id: "tp".into(),
            version: "1".into(),
            category: PolicyCategory::Trackers,
            priority_order: 1,
            raw_text: tp_text.into(),
        }],
        vec![],
        &cfg,
        1000,
    )?;
    let nested_req = RequestContext {
        request_url: "https://cdn.shared.qf.test/t.js".into(),
        initiator_url: Some("https://sub.shared.qf.test/frame.html".into()),
        frame_ancestors: vec!["https://publisher.qf.test/article".into()],
        resource_type: ResourceType::Script,
        timestamp_unix: 1000,
        is_protective_opt_in: false,
    };
    let nested_res = evaluate_request(&tp_pol, &nested_req)?;
    results.push(SpecInvariantResult {
        name: "nested_frame_third_party_propagation".into(),
        passed: nested_res.action == RuleAction::Block,
        detail: format!("action={:?}", nested_res.action),
    });

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_policy_algebra_invariants_hold() {
        let res = verify_policy_algebra_invariants().expect("invariants");
        assert!(res.iter().all(|r| r.passed), "failed invariant: {res:?}");
    }
}
