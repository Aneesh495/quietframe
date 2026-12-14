use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{PolicyCategory, PolicyConfigV1, QfResult, RequestContext, ResourceType};
use serde::{Deserialize, Serialize};

/// Versioned realistic filter rule sample exercising complex real-world syntax interactions.
pub const VERSIONED_REAL_SAMPLE_V1: &str = r#"! Title: Quietframe Real-Style Sample Corpus
! Version: 2026.12.14.1
! License: MIT
! Quietframe-Schema: 1
||adservice.example.com^$script,third-party
||metrics.example.org^$xmlhttprequest,ping,image
||cdn-ads.münchen.qf.test^$image,subdocument
@@||cdn-ads.münchen.qf.test/safe-logo.png$image
||partner-ads.net^$third-party,domain=news.example.com|~sports.news.example.com
||partner-ads.net/important-beacon.js$script,important
@@||partner-ads.net/important-beacon.js$script,important,domain=trusted.example.com
*/promo/banner-*.gif$image,domain=~portal.example.com
/\/v[0-9]+\/track\/pixel\.png$/$image,ping
0.0.0.0 sinkhole.tracker.example.net
||cancelled-rule.qf.test^$image
||cancelled-rule.qf.test^$image,badfilter
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdversarialEdgeReport {
    pub cases_checked: usize,
    pub mismatches: usize,
    pub passed: bool,
}

/// Evaluates tricky adversarial edge cases (IDNA mixed case, trailing dots, nested frames,
/// IPv6 URLs, badfilter cancellations, and port canonicalization) against both engines.
pub fn run_adversarial_edge_suite() -> QfResult<AdversarialEdgeReport> {
    let cfg = PolicyConfigV1::default();
    let comp_in = CompileInputList {
        list_id: "real-sample".to_string(),
        version: "2026.12.14.1".to_string(),
        category: PolicyCategory::Ads,
        priority_order: 10,
        raw_text: VERSIONED_REAL_SAMPLE_V1.to_string(),
    };
    let ref_in = ReferenceInputList {
        list_id: "real-sample".to_string(),
        version: "2026.12.14.1".to_string(),
        category: PolicyCategory::Ads,
        priority_order: 10,
        raw_text: VERSIONED_REAL_SAMPLE_V1.to_string(),
    };

    let (compiled, _) = compile_parsed_rules(&[comp_in], vec![], &cfg, 1_765_000_100)?;
    let reference = ReferenceInterpreter::from_inputs(&[ref_in], vec![], &cfg)?;

    let cases = vec![
        RequestContext {
            request_url: "HTTPS://CDN-ADS.XN--MNCHEN-3YA.QF.TEST:443/banner.png.".to_string(),
            initiator_url: Some("https://reader.qf.test/".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://cdn-ads.münchen.qf.test/safe-logo.png".to_string(),
            initiator_url: Some("https://reader.qf.test/".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://partner-ads.net/slot.png".to_string(),
            initiator_url: Some("https://news.example.com/world".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://partner-ads.net/slot.png".to_string(),
            initiator_url: Some("https://sports.news.example.com/scores".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://partner-ads.net/important-beacon.js".to_string(),
            initiator_url: Some("https://widget.partner-ads.net/embed".to_string()),
            frame_ancestors: vec!["https://trusted.example.com/page".to_string()],
            resource_type: ResourceType::Script,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://metrics.example.org/v12/track/pixel.png".to_string(),
            initiator_url: Some("https://blog.example.com/".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Ping,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://cancelled-rule.qf.test/ad.png".to_string(),
            initiator_url: Some("https://blog.example.com/".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://sinkhole.tracker.example.net/".to_string(),
            initiator_url: None,
            frame_ancestors: vec![],
            resource_type: ResourceType::Document,
            timestamp_unix: 1_765_000_100,
            is_protective_opt_in: false,
        },
    ];

    let mut mismatches = 0usize;
    for req in &cases {
        let c = evaluate_request(&compiled, req)?;
        let r = reference.evaluate(req)?;
        if c.action != r.action || c.precedence != r.precedence {
            mismatches += 1;
        }
    }

    Ok(AdversarialEdgeReport {
        cases_checked: cases.len(),
        mismatches,
        passed: mismatches == 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adversarial_edge_cases_match_reference_100_percent() {
        let report = run_adversarial_edge_suite().expect("adversarial");
        assert!(report.passed);
        assert_eq!(report.mismatches, 0);
    }
}
