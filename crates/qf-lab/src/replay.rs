use crate::fixtures::{
    animated_promo_gif, banner_static_svg, frame_creative_html, hero_photo_svg,
    minimal_playable_webm, pixel_1x1_gif, tracker_beacon_js,
};
use qf_compiler::ir::CompiledPolicy;
use qf_compiler::{evaluate_cosmetic, evaluate_request};
use qf_core::{
    BreakageClass, OverrideScope, PolicyCategory, QfResult, RequestContext, ResourceType,
    RuleAction, TelemetryCounters,
};
use qf_dns::{DnsAction, DnsBlockMode, DnsPolicyEngine};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureCheckResult {
    pub fixture_name: String,
    pub class: BreakageClass,
    pub request_url: String,
    pub resource_type: ResourceType,
    pub expected_action: RuleAction,
    pub observed_action: RuleAction,
    pub matched_rule_id: Option<String>,
    pub list_id: Option<String>,
    pub network_bytes_saved: u64,
    pub cosmetic_hidden_count: u64,
    pub dns_action: DnsAction,
    pub dns_shared_host_note: String,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistRecoveryCheck {
    pub host: String,
    pub selectors_before_allowlist: usize,
    pub selectors_after_allowlist: usize,
    pub layout_recovery_recommended: bool,
    pub preroll_ad_after_temp_allow: RuleAction,
    pub feature_video_status: RuleAction,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakageReplayReport {
    pub schema_version: u32,
    pub policy_sha256: String,
    pub checks: Vec<FixtureCheckResult>,
    pub counters: TelemetryCounters,
    pub allowlist_recovery: AllowlistRecoveryCheck,
    pub cosmetic_never_counted_as_bytes: bool,
    pub passed: bool,
}

/// Runs reproducible site-owner breakage replay across all media/interruption classes,
/// strictly separating network byte savings from cosmetic element hiding.
pub fn run_site_owner_breakage_replay(
    policy: &CompiledPolicy,
    base_origin: &str,
    now_unix: u64,
) -> QfResult<BreakageReplayReport> {
    let config = qf_core::PolicyConfigV1::default();
    let mut dns_engine = DnsPolicyEngine::new(policy.clone(), &config, DnsBlockMode::NxDomain, 60);
    let mut counters = TelemetryCounters::default();

    let page_url = format!("{base_origin}/fixtures/page/lab-suite.html");
    let shared_page_url = format!("{base_origin}/shared-video");

    let cases: Vec<(
        &str,
        BreakageClass,
        String,
        String,
        ResourceType,
        RuleAction,
        u64,
    )> = vec![
        (
            "static_banner_svg",
            BreakageClass::StaticBanner,
            format!("{base_origin}/fixtures/ads/banner-static.svg"),
            page_url.clone(),
            ResourceType::Image,
            RuleAction::Block,
            banner_static_svg().len() as u64,
        ),
        (
            "animated_promo_gif",
            BreakageClass::AnimatedGif,
            format!("{base_origin}/fixtures/ads/animated-promo.gif"),
            page_url.clone(),
            ResourceType::Image,
            RuleAction::Block,
            animated_promo_gif().len() as u64,
        ),
        (
            "nested_iframe_creative",
            BreakageClass::NestedFrameCreative,
            format!("{base_origin}/fixtures/ads/frame-creative.html"),
            page_url.clone(),
            ResourceType::Subdocument,
            RuleAction::Block,
            frame_creative_html().len() as u64,
        ),
        (
            "tracker_beacon_script",
            BreakageClass::ThirdPartyTracker,
            format!("{base_origin}/fixtures/trackers/beacon.js"),
            page_url.clone(),
            ResourceType::Script,
            RuleAction::Block,
            tracker_beacon_js().len() as u64,
        ),
        (
            "tracker_pixel_gif",
            BreakageClass::ThirdPartyTracker,
            format!("{base_origin}/fixtures/trackers/pixel.gif"),
            page_url.clone(),
            ResourceType::Image,
            RuleAction::Block,
            pixel_1x1_gif().len() as u64,
        ),
        (
            "popup_window_ad",
            BreakageClass::PopupWindow,
            format!("{base_origin}/fixtures/popups/promo-landing.html"),
            page_url.clone(),
            ResourceType::Popup,
            RuleAction::BlockPopup,
            128,
        ),
        (
            "shared_host_video_ad_preroll",
            BreakageClass::SeparatelyAddressedVideoAd,
            "https://shared-media.qf.test/ads/preroll-ad.mp4".to_string(),
            shared_page_url.clone(),
            ResourceType::Media,
            RuleAction::Block,
            minimal_playable_webm().len() as u64,
        ),
        (
            "shared_host_primary_feature_video",
            BreakageClass::MixedFirstPartyVideo,
            "https://shared-media.qf.test/media/feature.mp4".to_string(),
            shared_page_url.clone(),
            ResourceType::Media,
            RuleAction::Allow,
            minimal_playable_webm().len() as u64,
        ),
        (
            "legitimate_editorial_hero",
            BreakageClass::LoginAndNavigation,
            format!("{base_origin}/fixtures/content/hero-photo.svg"),
            page_url.clone(),
            ResourceType::Image,
            RuleAction::Unchanged,
            hero_photo_svg().len() as u64,
        ),
        (
            "legitimate_login_endpoint",
            BreakageClass::LoginAndNavigation,
            format!("{base_origin}/fixtures/auth/login"),
            page_url.clone(),
            ResourceType::XmlHttpRequest,
            RuleAction::Allow,
            64,
        ),
    ];

    let mut checks = Vec::new();
    let mut all_passed = true;

    for (name, class, req_url, init_url, rt, expected_action, asset_bytes) in cases {
        let req = RequestContext {
            request_url: req_url.clone(),
            initiator_url: Some(init_url),
            frame_ancestors: Vec::new(),
            resource_type: rt,
            timestamp_unix: now_unix,
            is_protective_opt_in: false,
        };
        let trace = evaluate_request(policy, &req)?;
        counters.network_requests_evaluated += 1;

        let mut net_saved = 0u64;
        if matches!(trace.action, RuleAction::Block | RuleAction::BlockPopup) {
            counters.network_requests_blocked += 1;
            counters.network_bytes_blocked += asset_bytes;
            net_saved = asset_bytes;
            if trace.action == RuleAction::BlockPopup {
                counters.popups_blocked += 1;
            }
        } else {
            counters.network_requests_allowed += 1;
        }

        let host = qf_core::url::CanonicalUrl::parse(&req_url)
            .map(|u| u.host.ascii)
            .unwrap_or_else(|_| "localhost".to_string());
        let dns_dec = dns_engine.evaluate_host(&host, now_unix);
        if dns_dec.action == DnsAction::BlockHost {
            counters.dns_queries_blocked += 1;
        } else {
            counters.dns_queries_allowed += 1;
        }

        let passed = trace.action == expected_action;
        if !passed {
            all_passed = false;
        }

        checks.push(FixtureCheckResult {
            fixture_name: name.to_string(),
            class,
            request_url: req_url,
            resource_type: rt,
            expected_action,
            observed_action: trace.action,
            matched_rule_id: trace.rule_id,
            list_id: trace.list_id,
            network_bytes_saved: net_saved,
            cosmetic_hidden_count: 0,
            dns_action: dns_dec.action,
            dns_shared_host_note: dns_dec.shared_host_limitation.explanation,
            passed,
        });
    }

    // Cosmetic overlay check: strictly 0 network bytes counted!
    let cos_eval = evaluate_cosmetic(policy, "lab.qf.test", now_unix);
    let hidden_count = cos_eval.selectors_to_hide.len() as u64;
    counters.cosmetic_elements_hidden += hidden_count;

    checks.push(FixtureCheckResult {
        fixture_name: "cosmetic_intrusive_overlay_and_slots".to_string(),
        class: BreakageClass::OverlayModal,
        request_url: page_url,
        resource_type: ResourceType::Document,
        expected_action: RuleAction::HideCosmetic,
        observed_action: if hidden_count > 0 {
            RuleAction::HideCosmetic
        } else {
            RuleAction::Unchanged
        },
        matched_rule_id: Some("cosmetic-bundle".to_string()),
        list_id: Some("qf-ads-baseline".to_string()),
        network_bytes_saved: 0, // Cosmetic hides NEVER count as network bytes blocked!
        cosmetic_hidden_count: hidden_count,
        dns_action: DnsAction::AllowHost,
        dns_shared_host_note: "DNS has zero DOM visibility for cosmetic overlays.".to_string(),
        passed: hidden_count >= 4,
    });
    if hidden_count < 4 {
        all_passed = false;
    }

    // Verify allowlist recovery (layout & a11y + temporary video allowlist)
    let mut temp_policy = policy.clone();
    temp_policy.overrides.add(OverrideScope::TemporarySite {
        host: "lab.qf.test".to_string(),
        allow: true,
        expires_at_unix: now_unix + 900,
        category: None,
        reason: "layout recovery verification".to_string(),
    });
    temp_policy.overrides.add(OverrideScope::TemporarySite {
        host: "watch.qf.test".to_string(),
        allow: true,
        expires_at_unix: now_unix + 900,
        category: Some(PolicyCategory::VideoAds),
        reason: "shared video temp allowlist check".to_string(),
    });

    let cos_after = evaluate_cosmetic(&temp_policy, "lab.qf.test", now_unix);
    let preroll_after = evaluate_request(
        &temp_policy,
        &RequestContext {
            request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".to_string(),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: Vec::new(),
            resource_type: ResourceType::Media,
            timestamp_unix: now_unix,
            is_protective_opt_in: false,
        },
    )?;
    let feature_after = evaluate_request(
        &temp_policy,
        &RequestContext {
            request_url: "https://shared-media.qf.test/media/feature.mp4".to_string(),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: Vec::new(),
            resource_type: ResourceType::Media,
            timestamp_unix: now_unix,
            is_protective_opt_in: false,
        },
    )?;

    let recovery_passed = cos_eval.selectors_to_hide.len() >= 4
        && cos_after.selectors_to_hide.is_empty()
        && cos_after.layout_recovery_recommended
        && preroll_after.action == RuleAction::Allow
        && feature_after.action == RuleAction::Allow;

    if !recovery_passed {
        all_passed = false;
    }

    let cosmetic_never_counted_as_bytes = checks
        .iter()
        .filter(|c| c.cosmetic_hidden_count > 0)
        .all(|c| c.network_bytes_saved == 0);
    if !cosmetic_never_counted_as_bytes {
        all_passed = false;
    }

    Ok(BreakageReplayReport {
        schema_version: 1,
        policy_sha256: policy.policy_sha256.clone(),
        checks,
        counters,
        allowlist_recovery: AllowlistRecoveryCheck {
            host: "lab.qf.test".to_string(),
            selectors_before_allowlist: cos_eval.selectors_to_hide.len(),
            selectors_after_allowlist: cos_after.selectors_to_hide.len(),
            layout_recovery_recommended: cos_after.layout_recovery_recommended,
            preroll_ad_after_temp_allow: preroll_after.action,
            feature_video_status: feature_after.action,
            passed: recovery_passed,
        },
        cosmetic_never_counted_as_bytes,
        passed: all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn breakage_replay_separates_network_and_cosmetic_and_recovers_on_allowlist() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");
        let report =
            run_site_owner_breakage_replay(&policy, "http://127.0.0.1:8790", 1_765_000_100)
                .expect("replay");
        assert!(report.passed, "replay report failed: {report:?}");
        assert!(report.cosmetic_never_counted_as_bytes);
        assert!(report.counters.network_bytes_blocked > 0);
        assert!(report.counters.cosmetic_elements_hidden >= 4);
    }
}
