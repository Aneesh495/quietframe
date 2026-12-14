use qf_core::TargetPlatform;
use serde::{Deserialize, Serialize};

/// Explicit support classification in the Quietframe platform and media matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    Supported,
    PartialHostOnly,
    CosmeticOnly,
    UnverifiedHostEnvironment,
    UnfilterableByBoundary,
}

/// Media and interruption category tested across platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaSurface {
    StaticBannerImage,
    AnimatedGifCreative,
    IntrusivePageOverlay,
    ThirdPartyTracker,
    NestedFrameCreative,
    PopupInterruption,
    SeparatelyAddressedVideoAd,
    MixedFirstPartyVideoStream,
    OpaqueNativeAppTraffic,
    ProtectiveMaliciousRedirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSupportEntry {
    pub platform: TargetPlatform,
    pub surface: MediaSurface,
    pub support: SupportLevel,
    pub mechanism: String,
    pub boundary_reason: String,
    pub verified_in_ci_or_local: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformMediaMatrix {
    pub schema_version: u32,
    pub entries: Vec<MediaSupportEntry>,
}

/// Builds the explicit capability and limitation matrix across Chromium, Firefox, Safari, and Local DNS.
pub fn build_platform_media_matrix(safari_xcode_available: bool) -> PlatformMediaMatrix {
    let mut entries = Vec::new();
    let safari_status = if safari_xcode_available {
        SupportLevel::Supported
    } else {
        SupportLevel::UnverifiedHostEnvironment
    };

    let browser_surfaces = [
        (
            MediaSurface::StaticBannerImage,
            "DNR / webRequest image block + CSS slot collapse",
            "Requires host permissions; collapses container via isolated content script",
        ),
        (
            MediaSurface::AnimatedGifCreative,
            "DNR / webRequest image block + CSS slot collapse",
            "Blocked by URL/resourceType=image before GIF decode",
        ),
        (
            MediaSurface::IntrusivePageOverlay,
            "Rewrite-free standard CSS display:none in isolated content script",
            "Pure CSS selectors only; procedural :has-text or scriptlets are excluded",
        ),
        (
            MediaSurface::ThirdPartyTracker,
            "DNR / webRequest domainType=thirdParty script/xhr/ping/image block",
            "Evaluates initiator and nested frame ancestry against eTLD+1",
        ),
        (
            MediaSurface::NestedFrameCreative,
            "DNR / webRequest sub_frame block + frame CSS isolation",
            "Subdocument URL + ancestor host constraints determine match",
        ),
        (
            MediaSurface::PopupInterruption,
            "Popup listener + main_frame window.open interruption",
            "Requires tabs/webNavigation permission in extension manifest",
        ),
        (
            MediaSurface::SeparatelyAddressedVideoAd,
            "DNR / webRequest media/xhr block by URL path or ad host",
            "Works when ad stream/manifest uses distinct URL or path from primary content",
        ),
        (
            MediaSurface::ProtectiveMaliciousRedirect,
            "Opt-in local decision tree warning page redirect",
            "Uses signed inert reputation feeds; query strings stay private locally",
        ),
    ];

    for (surface, mech, reason) in browser_surfaces {
        entries.push(MediaSupportEntry {
            platform: TargetPlatform::ChromiumMv3,
            surface,
            support: SupportLevel::Supported,
            mechanism: mech.to_string(),
            boundary_reason: reason.to_string(),
            verified_in_ci_or_local: true,
        });
        entries.push(MediaSupportEntry {
            platform: TargetPlatform::FirefoxWebExt,
            surface,
            support: SupportLevel::Supported,
            mechanism: mech.to_string(),
            boundary_reason: reason.to_string(),
            verified_in_ci_or_local: true,
        });
        let s_support = if matches!(surface, MediaSurface::PopupInterruption | MediaSurface::ProtectiveMaliciousRedirect) {
            SupportLevel::UnverifiedHostEnvironment
        } else {
            safari_status
        };
        entries.push(MediaSupportEntry {
            platform: TargetPlatform::SafariContentBlocker,
            surface,
            support: s_support,
            mechanism: "Safari Content Blocker JSON trigger/action".to_string(),
            boundary_reason: if safari_xcode_available {
                reason.to_string()
            } else {
                "JSON payload compiled and validated; native .appex build requires full Xcode.app (absent on CommandLineTools host)".to_string()
            },
            verified_in_ci_or_local: safari_xcode_available,
        });
    }

    // Explicit unfilterable / boundary cases across all browsers
    for platform in [
        TargetPlatform::ChromiumMv3,
        TargetPlatform::FirefoxWebExt,
        TargetPlatform::SafariContentBlocker,
    ] {
        entries.push(MediaSupportEntry {
            platform,
            surface: MediaSurface::MixedFirstPartyVideoStream,
            support: SupportLevel::UnfilterableByBoundary,
            mechanism: "None (rewrite-free policy boundary)".to_string(),
            boundary_reason: "Server-stitched or same-URL first-party video segments cannot be distinguished without stream manifest rewriting".to_string(),
            verified_in_ci_or_local: true,
        });
        entries.push(MediaSupportEntry {
            platform,
            surface: MediaSurface::OpaqueNativeAppTraffic,
            support: SupportLevel::UnfilterableByBoundary,
            mechanism: "Outside browser extension visibility".to_string(),
            boundary_reason: "Browser extensions only observe requests inside browser contexts".to_string(),
            verified_in_ci_or_local: true,
        });
    }

    // Local DNS surface entries
    let dns_entries = [
        (
            MediaSurface::StaticBannerImage,
            SupportLevel::PartialHostOnly,
            "Blocks only when ad image uses a dedicated ad hostname",
        ),
        (
            MediaSurface::ThirdPartyTracker,
            SupportLevel::PartialHostOnly,
            "Blocks tracker domains system-wide for participating resolvers",
        ),
        (
            MediaSurface::SeparatelyAddressedVideoAd,
            SupportLevel::PartialHostOnly,
            "Cannot separate /ads/ from /media/ on a shared host; blocks whole host or allows whole host",
        ),
        (
            MediaSurface::IntrusivePageOverlay,
            SupportLevel::UnfilterableByBoundary,
            "DNS has no DOM or CSS visibility",
        ),
        (
            MediaSurface::OpaqueNativeAppTraffic,
            SupportLevel::PartialHostOnly,
            "Handles resolvable hostnames across participating apps; cannot inspect TLS payloads or hardcoded IPs",
        ),
    ];

    for (surface, support, reason) in dns_entries {
        entries.push(MediaSupportEntry {
            platform: TargetPlatform::LocalDns,
            surface,
            support,
            mechanism: "RFC 1035 NXDOMAIN / 0.0.0.0 policy response".to_string(),
            boundary_reason: reason.to_string(),
            verified_in_ci_or_local: true,
        });
    }

    PlatformMediaMatrix {
        schema_version: 1,
        entries,
    }
}
