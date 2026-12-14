use qf_compiler::evaluate_request;
use qf_compiler::ir::CompiledPolicy;
use qf_core::{QfError, QfResult, RequestContext, ResourceType, RuleAction};
use serde::{Deserialize, Serialize};

/// Break-point schedule kind inside a synthetic VMAP/VAST manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdBreakType {
    PreRoll,
    MidRoll,
    PostRoll,
    InStreamStitched,
}

/// Parsed creative media descriptor extracted from a synthetic VAST `<MediaFile>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VastMediaItem {
    pub ad_id: String,
    pub break_type: AdBreakType,
    pub delivery_url: String,
    pub mime_type: String,
    pub bitrate_kbps: u32,
    pub filterable_at_network_layer: bool,
}

/// Synthetic VMAP/VAST manifest plus feature video asset for shared-host playback verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticVastPod {
    pub pod_title: String,
    pub page_origin: String,
    pub feature_video_url: String,
    pub items: Vec<VastMediaItem>,
    pub raw_vmap_xml: String,
}

/// Evaluation verdict for every media item inside a synthetic VAST pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VastPodEvalReport {
    pub pod_title: String,
    pub total_items: usize,
    pub separate_ads_blocked: usize,
    pub separate_ads_allowed: usize,
    pub stitched_ads_marked_unfilterable: usize,
    pub feature_video_action: RuleAction,
    pub items_evaluated: Vec<VastItemVerdict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VastItemVerdict {
    pub ad_id: String,
    pub break_type: AdBreakType,
    pub delivery_url: String,
    pub action: RuleAction,
    pub matched_rule_id: Option<String>,
    pub stitched_boundary_reason: Option<String>,
}

/// Builds a synthetic local VAST 3.0 / VMAP 1.0 XML manifest combining:
/// 1. Separately addressed shared-host pre-roll ad (`/media/ads/preroll.webm`),
/// 2. Dedicated ad-server mid-roll creative (`https://ads.qf.test/vast/midroll.mp4`),
/// 3. Mixed same-stream stitched HLS/MPEG-DASH variant explicitly flagged unfilterable without stream rewriting.
pub fn build_synthetic_vast_pod(base_origin: &str) -> SyntheticVastPod {
    let origin = base_origin.trim_end_matches('/');
    let feature_video_url = format!("{origin}/media/feature.mp4");
    let items = vec![
        VastMediaItem {
            ad_id: "qf-preroll-shared-host".to_string(),
            break_type: AdBreakType::PreRoll,
            delivery_url: format!("{origin}/ads/preroll-ad.mp4"),
            mime_type: "video/mp4".to_string(),
            bitrate_kbps: 450,
            filterable_at_network_layer: true,
        },
        VastMediaItem {
            ad_id: "qf-midroll-ad-host".to_string(),
            break_type: AdBreakType::MidRoll,
            delivery_url: "https://shared-media.qf.test/ads/midroll-spot.mp4".to_string(),
            mime_type: "video/mp4".to_string(),
            bitrate_kbps: 750,
            filterable_at_network_layer: true,
        },
        VastMediaItem {
            ad_id: "qf-stitched-ssai-segment".to_string(),
            break_type: AdBreakType::InStreamStitched,
            delivery_url: feature_video_url.clone(),
            mime_type: "video/mp4".to_string(),
            bitrate_kbps: 1200,
            filterable_at_network_layer: false,
        },
    ];

    let mut xml = String::new();
    xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    xml.push('\n');
    xml.push_str(r#"<vmap:VMAP xmlns:vmap="http://www.iab.net/videosuite/vmap" version="1.0">"#);
    xml.push('\n');

    for item in &items {
        let offset = match item.break_type {
            AdBreakType::PreRoll => "start",
            AdBreakType::MidRoll => "00:00:15.000",
            AdBreakType::PostRoll => "end",
            AdBreakType::InStreamStitched => "inline-ssai",
        };
        xml.push_str(&format!(
            r#"  <vmap:AdBreak timeOffset="{offset}" breakType="linear" breakId="{}">"#,
            escape_xml(&item.ad_id)
        ));
        xml.push('\n');
        xml.push_str("    <vmap:AdSource allowMultipleAds=\"false\">\n");
        xml.push_str("      <vmap:VASTAdData><VAST version=\"3.0\"><Ad id=\"");
        xml.push_str(&escape_xml(&item.ad_id));
        xml.push_str("\"><InLine><Creatives><Creative><Linear><MediaFiles>\n");
        xml.push_str(&format!(
            "        <MediaFile delivery=\"progressive\" type=\"{}\" bitrate=\"{}\" qfFilterable=\"{}\">{}</MediaFile>\n",
            escape_xml(&item.mime_type),
            item.bitrate_kbps,
            item.filterable_at_network_layer,
            escape_xml(&item.delivery_url)
        ));
        xml.push_str("      </MediaFiles></Linear></Creative></Creatives></InLine></Ad></VAST></vmap:VASTAdData>\n");
        xml.push_str("    </vmap:AdSource>\n");
        xml.push_str("  </vmap:AdBreak>\n");
    }
    xml.push_str("</vmap:VMAP>\n");

    SyntheticVastPod {
        pod_title: "QuietFrame Synthetic VAST/VMAP Pod".to_string(),
        page_origin: origin.to_string(),
        feature_video_url,
        items,
        raw_vmap_xml: xml,
    }
}

/// Extracts `<MediaFile ...>URL</MediaFile>` entries from a synthetic VMAP/VAST XML payload.
pub fn parse_vast_media_files(xml: &str) -> QfResult<Vec<(String, bool)>> {
    let mut results = Vec::new();
    let mut cursor = xml;
    while let Some(open_idx) = cursor.find("<MediaFile ") {
        let after_open = &cursor[open_idx..];
        let Some(tag_end) = after_open.find('>') else {
            return Err(QfError::config_invalid("unterminated <MediaFile> opening tag"));
        };
        let attrs = &after_open[..tag_end];
        let filterable = !attrs.contains("qfFilterable=\"false\"");
        let after_tag = &after_open[tag_end + 1..];
        let Some(close_idx) = after_tag.find("</MediaFile>") else {
            return Err(QfError::config_invalid("missing </MediaFile> closing tag"));
        };
        let url = after_tag[..close_idx].trim().to_string();
        if !url.is_empty() {
            results.push((url, filterable));
        }
        cursor = &after_tag[close_idx + "</MediaFile>".len()..];
    }
    Ok(results)
}

/// Evaluates all items in `pod` against `policy` and reports exact separability metrics.
pub fn evaluate_vast_pod(
    pod: &SyntheticVastPod,
    policy: &CompiledPolicy,
    now_unix: u64,
) -> QfResult<VastPodEvalReport> {
    let page_url = format!("{}/shared-video", pod.page_origin);
    let feature_req = RequestContext {
        request_url: pod.feature_video_url.clone(),
        initiator_url: Some(page_url.clone()),
        frame_ancestors: vec![],
        resource_type: ResourceType::Media,
        timestamp_unix: now_unix,
        is_protective_opt_in: false,
    };
    let feature_trace = evaluate_request(policy, &feature_req)?;

    let mut separate_ads_blocked = 0usize;
    let mut separate_ads_allowed = 0usize;
    let mut stitched_ads_marked_unfilterable = 0usize;
    let mut items_evaluated = Vec::with_capacity(pod.items.len());

    for item in &pod.items {
        if !item.filterable_at_network_layer {
            stitched_ads_marked_unfilterable += 1;
            items_evaluated.push(VastItemVerdict {
                ad_id: item.ad_id.clone(),
                break_type: item.break_type,
                delivery_url: item.delivery_url.clone(),
                action: RuleAction::Allow,
                matched_rule_id: None,
                stitched_boundary_reason: Some(
                    "In-stream stitched SSAI segment shares exact media URL with feature video; QuietFrame preserves playback without stream/MSE rewriting."
                        .to_string(),
                ),
            });
            continue;
        }

        let req = RequestContext {
            request_url: item.delivery_url.clone(),
            initiator_url: Some(page_url.clone()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: now_unix,
            is_protective_opt_in: false,
        };
        let trace = evaluate_request(policy, &req)?;
        if matches!(trace.action, RuleAction::Block | RuleAction::BlockPopup) {
            separate_ads_blocked += 1;
        } else {
            separate_ads_allowed += 1;
        }
        items_evaluated.push(VastItemVerdict {
            ad_id: item.ad_id.clone(),
            break_type: item.break_type,
            delivery_url: item.delivery_url.clone(),
            action: trace.action,
            matched_rule_id: trace.rule_id,
            stitched_boundary_reason: None,
        });
    }

    Ok(VastPodEvalReport {
        pod_title: pod.pod_title.clone(),
        total_items: pod.items.len(),
        separate_ads_blocked,
        separate_ads_allowed,
        stitched_ads_marked_unfilterable,
        feature_video_action: feature_trace.action,
        items_evaluated,
    })
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn parses_vmap_and_separates_filterable_preroll_from_stitched_stream() {
        let pod = build_synthetic_vast_pod("https://shared-media.qf.test");
        let parsed = parse_vast_media_files(&pod.raw_vmap_xml).expect("parse vmap");
        assert_eq!(parsed.len(), 3);
        assert!(parsed[0].1);
        assert!(!parsed[2].1);

        let bundle = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");
        let eval = evaluate_vast_pod(&pod, &policy, BUILTIN_ISSUED_UNIX + 10).expect("eval");
        assert_eq!(eval.separate_ads_blocked, 2);
        assert_eq!(eval.stitched_ads_marked_unfilterable, 1);
        assert_eq!(eval.feature_video_action, RuleAction::Allow);
    }
}
