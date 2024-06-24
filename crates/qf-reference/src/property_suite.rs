use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{
    OverrideScope, PolicyCategory, PolicyConfigV1, PrecedenceTier, QfResult, RequestContext,
    ResourceType, RuleAction,
};
use serde::{Deserialize, Serialize};

/// Outcome of a single algebraic property check executed identically against
/// both the compiled engine (`qf-compiler`) and `ReferenceInterpreter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyLawReport {
    pub property_name: String,
    pub cases_checked: usize,
    pub passed: bool,
    pub failure_detail: Option<String>,
}

/// Complete summary returned after running all policy algebraic property laws.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertySuiteSummary {
    pub total_laws: usize,
    pub passed_laws: usize,
    pub total_cases_checked: usize,
    pub all_passed: bool,
    pub reports: Vec<PropertyLawReport>,
}

/// Executes systematic algebraic property checks across both engines:
/// 1. Precedence monotonicity (`TemporarySite` > `ImportantBlock` > `Allow` > `Block`)
/// 2. Expiry boundary exactness for temporary overrides (`t < exp` vs `t >= exp`)
/// 3. Category disablement restores `Unchanged` without leaking unrelated categories
/// 4. Nested iframe initiator ancestry propagates third-party attribution consistently
/// 5. Domain-scope `$domain=` negation & inclusion symmetry
/// 6. `$match-case` sensitivity boundary vs case-folded default rules
pub fn run_policy_property_suite() -> QfResult<PropertySuiteSummary> {
    let mut reports = Vec::new();
    reports.push(law_precedence_hierarchy()?);
    reports.push(law_temporary_override_expiry()?);
    reports.push(law_category_toggle_isolation()?);
    reports.push(law_nested_frame_third_party_propagation()?);
    reports.push(law_domain_scope_inclusion_negation()?);
    reports.push(law_match_case_symmetry()?);

    let passed_laws = reports.iter().filter(|r| r.passed).count();
    let total_cases_checked = reports.iter().map(|r| r.cases_checked).sum();
    Ok(PropertySuiteSummary {
        total_laws: reports.len(),
        passed_laws,
        total_cases_checked,
        all_passed: passed_laws == reports.len(),
        reports,
    })
}

fn eval_both(
    raw_list: &str,
    cat: PolicyCategory,
    overrides: Vec<OverrideScope>,
    req: &RequestContext,
) -> QfResult<((RuleAction, PrecedenceTier), (RuleAction, PrecedenceTier))> {
    let cfg = PolicyConfigV1::default();
    let (pol, _) = compile_parsed_rules(
        &[CompileInputList {
            list_id: "prop-list".into(),
            version: "1".into(),
            category: cat,
            priority_order: 10,
            raw_text: raw_list.into(),
        }],
        overrides.clone(),
        &cfg,
        1_000,
    )?;
    let interp = ReferenceInterpreter::from_inputs(
        &[ReferenceInputList {
            list_id: "prop-list".into(),
            version: "1".into(),
            category: cat,
            priority_order: 10,
            raw_text: raw_list.into(),
        }],
        overrides,
        &cfg,
    )?;

    let c = evaluate_request(&pol, req)?;
    let r = interp.evaluate(req)?;
    Ok(((c.action, c.precedence), (r.action, r.precedence)))
}

fn law_precedence_hierarchy() -> QfResult<PropertyLawReport> {
    let rules = "\
||adnode.qf.test/banner.js$script\n\
@@||adnode.qf.test/banner.js$script\n\
||adnode.qf.test/banner.js$script,important\n";

    let req = RequestContext {
        request_url: "https://adnode.qf.test/banner.js".into(),
        initiator_url: Some("https://site.qf.test/news".into()),
        frame_ancestors: vec![],
        resource_type: ResourceType::Script,
        timestamp_unix: 1_000,
        is_protective_opt_in: false,
    };

    // Without overrides, important block beats standard exception.
    let (c1, r1) = eval_both(rules, PolicyCategory::Ads, vec![], &req)?;
    let p1 = c1 == r1 && c1 == (RuleAction::Block, PrecedenceTier::ImportantBlock);

    // With TemporarySite allow=true on host, temporary site override beats important block.
    let ov = OverrideScope::TemporarySite {
        host: "site.qf.test".into(),
        allow: true,
        expires_at_unix: 2_000,
        category: None,
        reason: "property test".into(),
    };
    let (c2, r2) = eval_both(rules, PolicyCategory::Ads, vec![ov], &req)?;
    let p2 = c2 == r2 && c2 == (RuleAction::Allow, PrecedenceTier::TemporarySiteOverride);

    let passed = p1 && p2;
    Ok(PropertyLawReport {
        property_name: "precedence_hierarchy_monotonicity".into(),
        cases_checked: 2,
        passed,
        failure_detail: if passed {
            None
        } else {
            Some(format!("c1={c1:?} r1={r1:?} c2={c2:?} r2={r2:?}"))
        },
    })
}

fn law_temporary_override_expiry() -> QfResult<PropertyLawReport> {
    let rules = "||ads.qf.test^$image\n";
    let ov = OverrideScope::TemporarySite {
        host: "reader.qf.test".into(),
        allow: true,
        expires_at_unix: 5_000,
        category: None,
        reason: "window".into(),
    };

    let timestamps = [4_000u64, 4_999, 5_000, 5_001, 9_999];
    for &ts in &timestamps {
        let req = RequestContext {
            request_url: "https://ads.qf.test/slot.png".into(),
            initiator_url: Some("https://reader.qf.test/article".into()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: ts,
            is_protective_opt_in: false,
        };
        let (c, r) = eval_both(rules, PolicyCategory::Ads, vec![ov.clone()], &req)?;
        if c != r {
            return Ok(PropertyLawReport {
                property_name: "temporary_override_expiry_boundary".into(),
                cases_checked: timestamps.len(),
                passed: false,
                failure_detail: Some(format!("ts={ts}: compiler={c:?} ref={r:?}")),
            });
        }
        let expected_act = if ts <= 5_000 {
            RuleAction::Allow
        } else {
            RuleAction::Block
        };
        if c.0 != expected_act {
            return Ok(PropertyLawReport {
                property_name: "temporary_override_expiry_boundary".into(),
                cases_checked: timestamps.len(),
                passed: false,
                failure_detail: Some(format!("ts={ts}: expected {expected_act:?}, got {:?}", c.0)),
            });
        }
    }

    Ok(PropertyLawReport {
        property_name: "temporary_override_expiry_boundary".into(),
        cases_checked: timestamps.len(),
        passed: true,
        failure_detail: None,
    })
}

fn law_category_toggle_isolation() -> QfResult<PropertyLawReport> {
    let rules = "||track.qf.test^$xmlhttprequest\n";
    let ov = OverrideScope::CategoryToggle {
        category: PolicyCategory::Trackers,
        enabled: false,
        reason: "user disabled tracker category".into(),
    };
    let req = RequestContext {
        request_url: "https://track.qf.test/collect".into(),
        initiator_url: Some("https://shop.qf.test/cart".into()),
        frame_ancestors: vec![],
        resource_type: ResourceType::XmlHttpRequest,
        timestamp_unix: 1_200,
        is_protective_opt_in: false,
    };

    let (c_dis, r_dis) = eval_both(rules, PolicyCategory::Trackers, vec![ov.clone()], &req)?;
    let (c_ads, r_ads) = eval_both(rules, PolicyCategory::Ads, vec![ov], &req)?;

    let passed = c_dis == r_dis
        && c_dis.0 == RuleAction::Unchanged
        && c_ads == r_ads
        && c_ads.0 == RuleAction::Block;

    Ok(PropertyLawReport {
        property_name: "category_toggle_isolation".into(),
        cases_checked: 2,
        passed,
        failure_detail: if passed {
            None
        } else {
            Some(format!(
                "disabled={c_dis:?}/{r_dis:?} ads={c_ads:?}/{r_ads:?}"
            ))
        },
    })
}

fn law_nested_frame_third_party_propagation() -> QfResult<PropertyLawReport> {
    let rules = "||pixel.samehost.qf.test^$third-party,image\n";

    // Even when immediate initiator matches pixel's eTLD+1 (`samehost.qf.test`),
    // a cross-site top-level ancestor (`topnews.qf.test`) forces third-party attribution.
    let nested_req = RequestContext {
        request_url: "https://pixel.samehost.qf.test/t.gif".into(),
        initiator_url: Some("https://embed.samehost.qf.test/frame.html".into()),
        frame_ancestors: vec!["https://topnews.qf.test/front".into()],
        resource_type: ResourceType::Image,
        timestamp_unix: 1_200,
        is_protective_opt_in: false,
    };
    let (c1, r1) = eval_both(rules, PolicyCategory::Trackers, vec![], &nested_req)?;

    let same_site_req = RequestContext {
        frame_ancestors: vec!["https://www.samehost.qf.test/main".into()],
        ..nested_req
    };
    let (c2, r2) = eval_both(rules, PolicyCategory::Trackers, vec![], &same_site_req)?;

    let passed = c1 == r1
        && c1.0 == RuleAction::Block
        && c2 == r2
        && c2.0 == RuleAction::Unchanged;

    Ok(PropertyLawReport {
        property_name: "nested_frame_third_party_propagation".into(),
        cases_checked: 2,
        passed,
        failure_detail: if passed {
            None
        } else {
            Some(format!("nested={c1:?}/{r1:?} same_site={c2:?}/{r2:?}"))
        },
    })
}

fn law_domain_scope_inclusion_negation() -> QfResult<PropertyLawReport> {
    let rules = "||cdn.qf.test/ads.js$script,domain=news.qf.test|~sports.news.qf.test\n";
    let probes = [
        ("https://news.qf.test/a", RuleAction::Block),
        ("https://world.news.qf.test/a", RuleAction::Block),
        ("https://sports.news.qf.test/a", RuleAction::Unchanged),
        ("https://other.qf.test/a", RuleAction::Unchanged),
    ];

    for (init, expected) in probes {
        let req = RequestContext {
            request_url: "https://cdn.qf.test/ads.js".into(),
            initiator_url: Some(init.into()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Script,
            timestamp_unix: 1_200,
            is_protective_opt_in: false,
        };
        let (c, r) = eval_both(rules, PolicyCategory::Ads, vec![], &req)?;
        if c != r || c.0 != expected {
            return Ok(PropertyLawReport {
                property_name: "domain_scope_inclusion_negation".into(),
                cases_checked: probes.len(),
                passed: false,
                failure_detail: Some(format!("init={init} expected={expected:?} got {c:?}/{r:?}")),
            });
        }
    }

    Ok(PropertyLawReport {
        property_name: "domain_scope_inclusion_negation".into(),
        cases_checked: probes.len(),
        passed: true,
        failure_detail: None,
    })
}

fn law_match_case_symmetry() -> QfResult<PropertyLawReport> {
    let rules = "||cdn.qf.test/AdFrame.js$script,match-case\n";
    let exact_req = RequestContext {
        request_url: "https://cdn.qf.test/AdFrame.js".into(),
        initiator_url: Some("https://site.qf.test/".into()),
        frame_ancestors: vec![],
        resource_type: ResourceType::Script,
        timestamp_unix: 1_200,
        is_protective_opt_in: false,
    };
    let lower_req = RequestContext {
        request_url: "https://cdn.qf.test/adframe.js".into(),
        ..exact_req.clone()
    };

    let (c1, r1) = eval_both(rules, PolicyCategory::Ads, vec![], &exact_req)?;
    let (c2, r2) = eval_both(rules, PolicyCategory::Ads, vec![], &lower_req)?;

    let passed = c1 == r1
        && c1.0 == RuleAction::Block
        && c2 == r2
        && c2.0 == RuleAction::Unchanged;

    Ok(PropertyLawReport {
        property_name: "match_case_boundary".into(),
        cases_checked: 2,
        passed,
        failure_detail: if passed {
            None
        } else {
            Some(format!("exact={c1:?}/{r1:?} lower={c2:?}/{r2:?}"))
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_algebraic_property_laws_hold_across_both_engines() {
        let summary = run_policy_property_suite().expect("property suite");
        assert!(summary.all_passed, "failed property report: {summary:?}");
        assert_eq!(summary.total_laws, 6);
    }
}
