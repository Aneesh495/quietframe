use qf_core::{BreakageClass, RequestContext, ResourceType, RuleAction};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticSiteScenario {
    pub scenario_id: String,
    pub site_name: String,
    pub initiator_url: String,
    pub requests: Vec<SyntheticScenarioRequest>,
    pub cosmetic_slots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticScenarioRequest {
    pub label: String,
    pub class: BreakageClass,
    pub request: RequestContext,
    pub expected_action: RuleAction,
}

/// Builds deterministic multi-site synthetic test scenarios (news publisher, shared video portal,
/// and authenticated storefront) to exercise every rule class and critical path.
pub fn build_synthetic_site_catalog(now_unix: u64) -> Vec<SyntheticSiteScenario> {
    vec![
        SyntheticSiteScenario {
            scenario_id: "publisher-news".to_string(),
            site_name: "Daily Synthetic News".to_string(),
            initiator_url: "https://news.qf.test/world/story-1".to_string(),
            cosmetic_slots: vec![
                ".qf-ad-banner".to_string(),
                ".qf-intrusive-overlay".to_string(),
                "iframe.qf-ad-frame".to_string(),
            ],
            requests: vec![
                SyntheticScenarioRequest {
                    label: "header_banner_ad".into(),
                    class: BreakageClass::StaticBanner,
                    request: RequestContext {
                        request_url: "https://adserv.qf.test/top-banner.png".into(),
                        initiator_url: Some("https://news.qf.test/world/story-1".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::Image,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Block,
                },
                SyntheticScenarioRequest {
                    label: "third_party_analytics_xhr".into(),
                    class: BreakageClass::ThirdPartyTracker,
                    request: RequestContext {
                        request_url: "https://tracker.qf.test/collect".into(),
                        initiator_url: Some("https://news.qf.test/world/story-1".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::XmlHttpRequest,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Block,
                },
                SyntheticScenarioRequest {
                    label: "nested_frame_ad".into(),
                    class: BreakageClass::NestedFrameCreative,
                    request: RequestContext {
                        request_url: "https://adframe.qf.test/slot.html".into(),
                        initiator_url: Some("https://news.qf.test/world/story-1".into()),
                        frame_ancestors: vec!["https://news.qf.test/".into()],
                        resource_type: ResourceType::Subdocument,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Block,
                },
                SyntheticScenarioRequest {
                    label: "editorial_article_image".into(),
                    class: BreakageClass::LoginAndNavigation,
                    request: RequestContext {
                        request_url: "https://news.qf.test/media/editorial-1.png".into(),
                        initiator_url: Some("https://news.qf.test/world/story-1".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::Image,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Unchanged,
                },
            ],
        },
        SyntheticSiteScenario {
            scenario_id: "video-portal-shared".to_string(),
            site_name: "Shared Host Video Portal".to_string(),
            initiator_url: "https://watch.qf.test/player".to_string(),
            cosmetic_slots: vec!["div[data-qf-ad-slot=\"true\"]".to_string()],
            requests: vec![
                SyntheticScenarioRequest {
                    label: "shared_host_preroll_ad".into(),
                    class: BreakageClass::SeparatelyAddressedVideoAd,
                    request: RequestContext {
                        request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".into(),
                        initiator_url: Some("https://watch.qf.test/player".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::Media,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Block,
                },
                SyntheticScenarioRequest {
                    label: "shared_host_vast_manifest".into(),
                    class: BreakageClass::SeparatelyAddressedVideoAd,
                    request: RequestContext {
                        request_url: "https://shared-media.qf.test/ads/vast.xml".into(),
                        initiator_url: Some("https://watch.qf.test/player".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::XmlHttpRequest,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Block,
                },
                SyntheticScenarioRequest {
                    label: "shared_host_primary_feature".into(),
                    class: BreakageClass::MixedFirstPartyVideo,
                    request: RequestContext {
                        request_url: "https://shared-media.qf.test/media/feature.mp4".into(),
                        initiator_url: Some("https://watch.qf.test/player".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::Media,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Allow,
                },
            ],
        },
        SyntheticSiteScenario {
            scenario_id: "auth-portal".to_string(),
            site_name: "Authenticated Account Portal".to_string(),
            initiator_url: "https://portal.qf.test/account".to_string(),
            cosmetic_slots: vec![],
            requests: vec![
                SyntheticScenarioRequest {
                    label: "oauth_callback".into(),
                    class: BreakageClass::LoginAndNavigation,
                    request: RequestContext {
                        request_url: "https://auth.qf.test/oauth/callback".into(),
                        initiator_url: Some("https://portal.qf.test/account".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::XmlHttpRequest,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::Allow,
                },
                SyntheticScenarioRequest {
                    label: "unwanted_popup".into(),
                    class: BreakageClass::PopupWindow,
                    request: RequestContext {
                        request_url: "https://popup-offer.qf.test/promo".into(),
                        initiator_url: Some("https://portal.qf.test/account".into()),
                        frame_ancestors: vec![],
                        resource_type: ResourceType::Popup,
                        timestamp_unix: now_unix,
                        is_protective_opt_in: false,
                    },
                    expected_action: RuleAction::BlockPopup,
                },
            ],
        },
    ]
}
