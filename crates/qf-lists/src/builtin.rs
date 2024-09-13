use crate::manifest::{ListManifestV1, SignedListPackage, TrustAnchor};
use qf_core::crypto::SigningKeyMaterial;
use qf_core::{PolicyCategory, QfResult};
use serde::{Deserialize, Serialize};

const BUILTIN_KEY_SEED: [u8; 32] = [
    0x71, 0x75, 0x69, 0x65, 0x74, 0x66, 0x72, 0x61, 0x6d, 0x65, 0x2d, 0x62, 0x75, 0x69, 0x6c,
    0x74, 0x69, 0x6e, 0x2d, 0x76, 0x31, 0x2d, 0x73, 0x65, 0x65, 0x64, 0x2d, 0x30, 0x30, 0x30,
    0x31, 0x21,
];

pub const BUILTIN_KEY_ID: &str = "quietframe-builtin-v1";
pub const BUILTIN_ISSUED_UNIX: u64 = 1_765_000_000;
pub const BUILTIN_EXPIRES_UNIX: u64 = 2_000_000_000;

/// Metadata bundle returned for offline bootstrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinListBundle {
    pub trust_anchor: TrustAnchor,
    pub packages: Vec<SignedListPackage>,
}

/// Returns the deterministic Ed25519 trust anchor for bundled offline starter lists.
pub fn builtin_trust_anchor() -> QfResult<TrustAnchor> {
    let key = SigningKeyMaterial::from_seed_bytes(&BUILTIN_KEY_SEED)?;
    Ok(TrustAnchor {
        key_id: BUILTIN_KEY_ID.to_string(),
        public_key_hex: key.public_key_hex().to_string(),
        owner: "Quietframe Builtin Policy Authority".to_string(),
    })
}

/// Returns signed offline starter lists covering ads, trackers, popups, video ads, compatibility, and lab fixtures.
pub fn default_builtin_lists() -> QfResult<BuiltinListBundle> {
    let key = SigningKeyMaterial::from_seed_bytes(&BUILTIN_KEY_SEED)?;
    let anchor = builtin_trust_anchor()?;

    let specs = vec![
        (
            "qf-ads-baseline",
            "Quietframe Synthetic and Permissive Ads Baseline",
            "2026.12.14.1",
            "MIT",
            PolicyCategory::Ads,
            10,
            true,
            ADS_BASELINE_TEXT,
        ),
        (
            "qf-trackers-baseline",
            "Quietframe Trackers and Telemetry Baseline",
            "2026.12.14.1",
            "MIT",
            PolicyCategory::Trackers,
            20,
            true,
            TRACKERS_BASELINE_TEXT,
        ),
        (
            "qf-popups-baseline",
            "Quietframe Popup Interruption Baseline",
            "2026.12.14.1",
            "MIT",
            PolicyCategory::Popups,
            30,
            true,
            POPUPS_BASELINE_TEXT,
        ),
        (
            "qf-video-ads-baseline",
            "Quietframe Separately Addressed Video Ads Baseline",
            "2026.12.14.1",
            "MIT",
            PolicyCategory::VideoAds,
            40,
            true,
            VIDEO_ADS_BASELINE_TEXT,
        ),
        (
            "qf-compat-exceptions",
            "Quietframe Compatibility and Auth Recovery Exceptions",
            "2026.12.14.1",
            "MIT",
            PolicyCategory::Compatibility,
            50,
            true,
            COMPAT_EXCEPTIONS_TEXT,
        ),
    ];

    let mut packages = Vec::with_capacity(specs.len());
    for (id, title, ver, license, cat, prio, pinned, text) in specs {
        let manifest = ListManifestV1 {
            schema_version: 1,
            list_id: id.to_string(),
            title: title.to_string(),
            version: ver.to_string(),
            license: license.to_string(),
            category: cat,
            priority_order: prio,
            issued_at_unix: BUILTIN_ISSUED_UNIX,
            expires_at_unix: BUILTIN_EXPIRES_UNIX,
            content_sha256: String::new(),
            signer_key_id: BUILTIN_KEY_ID.to_string(),
            signature_ed25519: String::new(),
            pinned_baseline: pinned,
            rule_count: text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('!')).count(),
        };
        packages.push(SignedListPackage::create_signed(manifest, text.to_string(), &key)?);
    }

    Ok(BuiltinListBundle {
        trust_anchor: anchor,
        packages,
    })
}

pub fn signing_key_for_builtin_tests() -> QfResult<SigningKeyMaterial> {
    SigningKeyMaterial::from_seed_bytes(&BUILTIN_KEY_SEED)
}

const ADS_BASELINE_TEXT: &str = r#"! Title: Quietframe Ads Baseline
! Version: 2026.12.14.1
! License: MIT
! Quietframe-Schema: 1
||adserv.qf.test^$image,subdocument,script,category=ads
||doubleclick-sim.qf.test^$third-party,category=ads
||banner-cdn.qf.test^$image,category=ads
||gif-creative.qf.test^$image,category=ads
||adframe.qf.test^$subdocument,category=ads
||ads.münchen.qf.test^$image,category=ads
/\/ads\/(banner|gif|creative|frame)-[0-9]+\.(png|gif|html)$/$category=ads
*/fixtures/ads/banner-static.svg$image,category=ads
*/fixtures/ads/animated-promo.gif$image,category=ads
*/fixtures/ads/frame-creative.html$subdocument,category=ads
##.qf-ad-banner
##.qf-ad-gif-slot
##.qf-intrusive-overlay
##div[data-qf-ad-slot="true"]
##iframe.qf-ad-frame
"#;

const TRACKERS_BASELINE_TEXT: &str = r#"! Title: Quietframe Trackers Baseline
! Version: 2026.12.14.1
! License: MIT
! Quietframe-Schema: 1
||tracker.qf.test^$script,xmlhttprequest,ping,image,third-party,category=trackers
||telemetry-sink.qf.test^$third-party,category=trackers
||pixel.analytics.qf.test^$image,ping,category=trackers
0.0.0.0 beacon.qf.test
0.0.0.0 metrics-drop.qf.test
*/fixtures/trackers/beacon.js$script,category=trackers
*/fixtures/trackers/collect$xmlhttprequest,ping,category=trackers
*/fixtures/trackers/pixel.gif$image,category=trackers
"#;

const POPUPS_BASELINE_TEXT: &str = r#"! Title: Quietframe Popups Baseline
! Version: 2026.12.14.1
! License: MIT
! Quietframe-Schema: 1
||popup-offer.qf.test^$popup,category=popups
*/fixtures/popups/promo-landing.html$popup,category=popups
"#;

const VIDEO_ADS_BASELINE_TEXT: &str = r#"! Title: Quietframe Video Ads Baseline
! Version: 2026.12.14.1
! License: MIT
! Quietframe-Schema: 1
||vast-ad.qf.test^$media,xmlhttprequest,category=video_ads
||shared-media.qf.test/ads/$media,xmlhttprequest,category=video_ads
*/shared-video/ads/preroll-ad.mp4$media,xmlhttprequest,category=video_ads
*/shared-video/ads/vast.xml$xmlhttprequest,category=video_ads
"#;

const COMPAT_EXCEPTIONS_TEXT: &str = r#"! Title: Quietframe Compatibility Exceptions
! Version: 2026.12.14.1
! License: MIT
! Quietframe-Schema: 1
@@||auth.qf.test^$document,xmlhttprequest,important,category=compat
@@*/fixtures/auth/login$xmlhttprequest,document,important,category=compat
@@*/fixtures/nav/article$document,important,category=compat
@@||shared-media.qf.test/media/$media,xmlhttprequest,important,category=compat
@@*/shared-video/media/feature.mp4$media,xmlhttprequest,important,category=compat
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_bundle_verifies_cryptographically() {
        let bundle = default_builtin_lists().expect("builtin bundle");
        assert_eq!(bundle.packages.len(), 5);
        for pkg in &bundle.packages {
            pkg.verify(&[bundle.trust_anchor.clone()], BUILTIN_ISSUED_UNIX + 100)
                .expect("verify builtin package");
        }
    }
}
