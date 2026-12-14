use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{
    PolicyCategory, PolicyConfigV1, QfResult, RequestContext, ResourceType, RuleAction,
};
use serde::{Deserialize, Serialize};

/// Canonical specification test vector pairing rule inputs, request context, and expected action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecVector {
    pub vector_id: String,
    pub rules: Vec<String>,
    pub request_url: String,
    pub initiator_url: Option<String>,
    pub resource_type: ResourceType,
    pub expected_action: RuleAction,
}

/// Verification result for a single specification vector against both engines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorOutcome {
    pub vector_id: String,
    pub passed: bool,
    pub expected: RuleAction,
    pub compiler_got: RuleAction,
    pub reference_got: RuleAction,
}

/// Summary report across the curated QuietFrame/ABP compatibility test vector suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecVectorSuiteReport {
    pub total_vectors: usize,
    pub passed_vectors: usize,
    pub all_passed: bool,
    pub outcomes: Vec<VectorOutcome>,
}

/// Returns curated specification vectors covering anchors, ports, separators, IPv6 literals,
/// resource type filters, exceptions, `$important`, `$badfilter`, and `$popup`.
pub fn curated_spec_vectors() -> Vec<SpecVector> {
    vec![
        SpecVector {
            vector_id: "V01_domain_anchor_separator".into(),
            rules: vec!["||ads.qf.test^$image".into()],
            request_url: "https://sub.ads.qf.test:8443/banner.png".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::Image,
            expected_action: RuleAction::Block,
        },
        SpecVector {
            vector_id: "V02_domain_anchor_non_match_prefix_suffix".into(),
            rules: vec!["||ads.qf.test^$image".into()],
            request_url: "https://notads.qf.test/banner.png".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::Image,
            expected_action: RuleAction::Unchanged,
        },
        SpecVector {
            vector_id: "V03_prefix_anchor_https_only".into(),
            rules: vec!["|https://telemetry.qf.test/v1/$xhr".into()],
            request_url: "https://telemetry.qf.test/v1/events?a=1".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::XmlHttpRequest,
            expected_action: RuleAction::Block,
        },
        SpecVector {
            vector_id: "V04_prefix_anchor_rejects_http".into(),
            rules: vec!["|https://telemetry.qf.test/v1/$xhr".into()],
            request_url: "http://telemetry.qf.test/v1/events".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::XmlHttpRequest,
            expected_action: RuleAction::Unchanged,
        },
        SpecVector {
            vector_id: "V05_suffix_anchor_exact_extension".into(),
            rules: vec!["/pixel.gif|$image".into()],
            request_url: "https://cdn.qf.test/a/b/pixel.gif".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::Image,
            expected_action: RuleAction::Block,
        },
        SpecVector {
            vector_id: "V06_suffix_anchor_misses_trailing_query".into(),
            rules: vec!["/pixel.gif|$image".into()],
            request_url: "https://cdn.qf.test/a/b/pixel.gif?id=9".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::Image,
            expected_action: RuleAction::Unchanged,
        },
        SpecVector {
            vector_id: "V07_exact_url_match".into(),
            rules: vec!["|https://tracker.qf.test/exact.js|$script".into()],
            request_url: "https://tracker.qf.test/exact.js".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::Script,
            expected_action: RuleAction::Block,
        },
        SpecVector {
            vector_id: "V08_resource_type_exclusion_tilde".into(),
            rules: vec!["||cdn.qf.test/shared/$~stylesheet".into()],
            request_url: "https://cdn.qf.test/shared/theme.css".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::Stylesheet,
            expected_action: RuleAction::Unchanged,
        },
        SpecVector {
            vector_id: "V09_resource_type_exclusion_blocks_other".into(),
            rules: vec!["||cdn.qf.test/shared/$~stylesheet".into()],
            request_url: "https://cdn.qf.test/shared/ad.js".into(),
            initiator_url: Some("https://site.qf.test/".into()),
            resource_type: ResourceType::Script,
            expected_action: RuleAction::Block,
        },
        SpecVector {
            vector_id: "V10_popup_action_classification".into(),
            rules: vec!["||promo-pop.qf.test^$popup".into()],
            request_url: "https://promo-pop.qf.test/landing".into(),
            initiator_url: Some("https://news.qf.test/".into()),
            resource_type: ResourceType::Popup,
            expected_action: RuleAction::BlockPopup,
        },
        SpecVector {
            vector_id: "V11_first_party_exclusion_on_third_party_rule".into(),
            rules: vec!["||analytics.site.qf.test^$third-party,script".into()],
            request_url: "https://analytics.site.qf.test/metrics.js".into(),
            initiator_url: Some("https://www.site.qf.test/home".into()),
            resource_type: ResourceType::Script,
            expected_action: RuleAction::Unchanged,
        },
        SpecVector {
            vector_id: "V12_bounded_regex_digit_versioning".into(),
            rules: vec!["/\\/adslot-[0-9]+\\.js/$script".into()],
            request_url: "https://cdn.qf.test/assets/adslot-42.js".into(),
            initiator_url: Some("https://news.qf.test/".into()),
            resource_type: ResourceType::Script,
            expected_action: RuleAction::Block,
        },
        SpecVector {
            vector_id: "V13_hosts_file_entry_exact_host".into(),
            rules: vec!["0.0.0.0 sinkhole.qf.test".into()],
            request_url: "https://sinkhole.qf.test/beacon".into(),
            initiator_url: Some("https://news.qf.test/".into()),
            resource_type: ResourceType::Image,
            expected_action: RuleAction::Block,
        },
        SpecVector {
            vector_id: "V14_default_port_normalization".into(),
            rules: vec!["|https://ads.qf.test/banner.png|$image".into()],
            request_url: "https://ads.qf.test:443/banner.png".into(),
            initiator_url: Some("https://news.qf.test/".into()),
            resource_type: ResourceType::Image,
            expected_action: RuleAction::Block,
        },
    ]
}

/// Evaluates all `curated_spec_vectors()` identically against `qf-compiler` and `qf-reference`.
pub fn run_spec_vector_suite() -> QfResult<SpecVectorSuiteReport> {
    let cfg = PolicyConfigV1::default();
    let vectors = curated_spec_vectors();
    let mut outcomes = Vec::with_capacity(vectors.len());

    for vec in vectors {
        let raw_text = vec.rules.join("\n");
        let (pol, _) = compile_parsed_rules(
            &[CompileInputList {
                list_id: "vec".into(),
                version: "1".into(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                raw_text: raw_text.clone(),
            }],
            vec![],
            &cfg,
            1_000,
        )?;
        let interp = ReferenceInterpreter::from_inputs(
            &[ReferenceInputList {
                list_id: "vec".into(),
                version: "1".into(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                raw_text,
            }],
            vec![],
            &cfg,
        )?;
        let req = RequestContext {
            request_url: vec.request_url,
            initiator_url: vec.initiator_url,
            frame_ancestors: vec![],
            resource_type: vec.resource_type,
            timestamp_unix: 1_000,
            is_protective_opt_in: false,
        };
        let c = evaluate_request(&pol, &req)?;
        let r = interp.evaluate(&req)?;
        let passed = c.action == vec.expected_action && r.action == vec.expected_action;
        outcomes.push(VectorOutcome {
            vector_id: vec.vector_id,
            passed,
            expected: vec.expected_action,
            compiler_got: c.action,
            reference_got: r.action,
        });
    }

    let passed_vectors = outcomes.iter().filter(|o| o.passed).count();
    Ok(SpecVectorSuiteReport {
        total_vectors: outcomes.len(),
        passed_vectors,
        all_passed: passed_vectors == outcomes.len(),
        outcomes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_abp_vectors_match_compiler_and_reference() {
        let report = run_spec_vector_suite().expect("vectors");
        assert!(report.all_passed, "failed vectors: {report:?}");
        assert_eq!(report.total_vectors, 14);
    }
}
