use qf_core::BreakageClass;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureAsset {
    pub path: &'static str,
    pub content_type: &'static str,
    pub class: BreakageClass,
    pub is_ad_or_tracker: bool,
    pub bytes_len: usize,
}

/// Valid 1x1 transparent GIF89a tracking pixel.
pub fn pixel_1x1_gif() -> Vec<u8> {
    vec![
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff,
        0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
    ]
}

/// Valid 2-frame animated GIF89a creative (4x4 alternating frames) for animated ad E2E verification.
pub fn animated_promo_gif() -> Vec<u8> {
    vec![
        // Header + Logical Screen Descriptor (4x4, global color table 2 colors)
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x04, 0x00, 0x04, 0x00, 0x80, 0x00, 0x00,
        // Global Color Table: color 0 (orange), color 1 (navy)
        0xff, 0x6b, 0x00, 0x10, 0x20, 0x40,
        // Netscape 2.0 looping application extension
        0x21, 0xff, 0x0b, b'N', b'E', b'T', b'S', b'C', b'A', b'P', b'E', b'2', b'.', b'0', 0x03,
        0x01, 0x00, 0x00, 0x00,
        // Frame 1 GCE + Image Descriptor
        0x21, 0xf9, 0x04, 0x04, 0x14, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
        0x04, 0x00, 0x00, 0x02, 0x04, 0x84, 0x8f, 0xa9, 0x05, 0x00,
        // Frame 2 GCE + Image Descriptor
        0x21, 0xf9, 0x04, 0x04, 0x14, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
        0x04, 0x00, 0x00, 0x02, 0x04, 0x8c, 0x8f, 0xa9, 0x05, 0x00, 0x3b,
    ]
}

pub fn banner_static_svg() -> Vec<u8> {
    br##"<svg xmlns="http://www.w3.org/2000/svg" width="320" height="80" viewBox="0 0 320 80">
  <rect width="320" height="80" fill="#ff5722"/>
  <text x="16" y="46" font-family="sans-serif" font-size="18" fill="#ffffff">SYNTHETIC BANNER AD</text>
</svg>"##.to_vec()
}

pub fn hero_photo_svg() -> Vec<u8> {
    br##"<svg xmlns="http://www.w3.org/2000/svg" width="360" height="120" viewBox="0 0 360 120">
  <rect width="360" height="120" fill="#1e3a5f"/>
  <text x="18" y="66" font-family="sans-serif" font-size="18" fill="#e6f1ff">LEGITIMATE EDITORIAL MEDIA</text>
</svg>"##.to_vec()
}

pub fn tracker_beacon_js() -> Vec<u8> {
    br#"window.__qfTrackerLoaded = true; console.log('synthetic tracker executed');"#.to_vec()
}

pub fn frame_creative_html() -> String {
    r#"<!doctype html>
<html>
  <head><title>Synthetic Frame Ad</title></head>
  <body style="margin:0;background:#b91c1c;color:#fff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;">
    <div id="frame-ad-payload">SYNTHETIC IFRAME CREATIVE</div>
  </body>
</html>"#
        .to_string()
}

pub fn popup_landing_html() -> String {
    r#"<!doctype html>
<html>
  <head><title>Synthetic Popup Ad</title></head>
  <body><h1 id="popup-ad">SYNTHETIC POPUP OFFER</h1></body>
</html>"#
        .to_string()
}

pub fn lab_suite_html() -> String {
    r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Quietframe Local Breakage Laboratory</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; color: #111827; background: #f8fafc; }
    main { max-width: 900px; margin: 0 auto; }
    .qf-ad-banner, .qf-ad-gif-slot { border: 2px dashed #dc2626; padding: 8px; margin: 12px 0; }
    .qf-intrusive-overlay {
      position: fixed; top: 16px; right: 16px; width: 280px; padding: 14px;
      background: #fef2f2; border: 2px solid #b91c1c; z-index: 9999;
    }
    .nav-bar { display: flex; gap: 16px; margin-bottom: 18px; }
    .panel { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
  </style>
</head>
<body>
  <main id="qf-main-content" role="main">
    <nav class="nav-bar" aria-label="Primary">
      <a id="nav-article" href="/fixtures/nav/article">Read Article</a>
      <a id="nav-shared-video" href="/shared-video">Shared Video Demo</a>
      <a id="nav-unsupported" href="/fixtures/unsupported/stitched-stream.html">Unsupported Stitched Case</a>
    </nav>

    <h1>Quietframe Synthetic Test Fixture Suite</h1>

    <section class="panel" aria-label="Editorial Content">
      <img id="legit-hero" src="/fixtures/content/hero-photo.svg" alt="Editorial Hero" width="360" height="120" />
      <p id="editorial-copy">Primary article content must remain visible and accessible when ads are blocked or hidden.</p>
    </section>

    <section class="panel" aria-label="Authentication Check">
      <form id="login-form">
        <input id="login-user" type="text" value="tester" aria-label="Username" />
        <button id="login-submit" type="button">Sign In</button>
        <span id="login-status">signed_out</span>
      </form>
    </section>

    <div id="slot-static-banner" class="qf-ad-banner" data-qf-ad-slot="true">
      <img id="ad-static-img" src="/fixtures/ads/banner-static.svg" alt="Static Banner Ad" width="320" height="80" />
    </div>

    <div id="slot-gif-creative" class="qf-ad-gif-slot" data-qf-ad-slot="true">
      <img id="ad-gif-img" src="/fixtures/ads/animated-promo.gif" alt="Animated GIF Ad" width="64" height="64" />
    </div>

    <div id="slot-overlay-modal" class="qf-intrusive-overlay" role="dialog" aria-label="Intrusive Newsletter Overlay">
      <strong>SUBSCRIBE NOW OVERLAY</strong>
      <p>Cosmetic-only intrusive overlay target (no network bytes blocked).</p>
    </div>

    <iframe id="ad-nested-frame" class="qf-ad-frame" src="/fixtures/ads/frame-creative.html" width="320" height="60" title="Ad Frame"></iframe>

    <div class="panel">
      <button id="trigger-popup" type="button">Open Ad Popup</button>
      <span id="tracker-status">pending</span>
    </div>
  </main>

  <script>
    window.__qfLabResults = { trackerOk: false, loginOk: false, popupOpened: false };
    fetch('/fixtures/trackers/collect?ev=pageview')
      .then(r => { window.__qfLabResults.trackerOk = r.ok; document.getElementById('tracker-status').textContent = 'allowed'; })
      .catch(() => { window.__qfLabResults.trackerOk = false; document.getElementById('tracker-status').textContent = 'blocked'; });

    const beaconScript = document.createElement('script');
    beaconScript.src = '/fixtures/trackers/beacon.js';
    document.head.appendChild(beaconScript);

    const pixelImg = new Image();
    pixelImg.src = '/fixtures/trackers/pixel.gif';
    document.body.appendChild(pixelImg);

    document.getElementById('login-submit').addEventListener('click', async () => {
      const res = await fetch('/fixtures/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ user: document.getElementById('login-user').value })
      });
      const data = await res.json();
      window.__qfLabResults.loginOk = Boolean(data && data.authenticated);
      document.getElementById('login-status').textContent = data.authenticated ? 'authenticated' : 'failed';
    });

    document.getElementById('trigger-popup').addEventListener('click', () => {
      const w = window.open('/fixtures/popups/promo-landing.html', '_blank', 'width=400,height=300');
      window.__qfLabResults.popupOpened = Boolean(w);
    });
  </script>
</body>
</html>"#
        .to_string()
}

/// Owned test page where the exact same host serves both `/shared-video/media/feature.mp4`
/// and separately identifiable `/shared-video/ads/preroll-ad.mp4` + `/shared-video/ads/vast.xml`.
pub fn shared_video_page_html() -> String {
    r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Quietframe Shared-Host Video and Ad Comparison</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; background: #0f172a; color: #f8fafc; }
    .card { max-width: 780px; margin: 0 auto; background: #1e293b; padding: 20px; border-radius: 10px; }
    .status-row { display: flex; gap: 16px; margin-top: 12px; font-family: monospace; }
    .badge { padding: 6px 10px; border-radius: 6px; background: #334155; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Shared Video Host Fixture</h1>
    <p>Same origin serves primary feature media and separately addressed preroll video ad.</p>
    <video id="feature-video" width="480" height="270" controls muted playsinline src="/shared-video/media/feature.mp4"></video>
    <div class="status-row">
      <div class="badge">Feature Media: <span id="feature-status">loading</span></div>
      <div class="badge">Ad Preroll Request: <span id="preroll-status">loading</span></div>
      <div class="badge">VAST Tag Request: <span id="vast-status">loading</span></div>
    </div>
  </main>
  <script>
    window.__qfVideoState = { featureStatus: 'loading', prerollStatus: 'loading', vastStatus: 'loading', canPlay: false };
    const vid = document.getElementById('feature-video');
    vid.addEventListener('loadeddata', () => {
      window.__qfVideoState.canPlay = true;
      window.__qfVideoState.featureStatus = 'playable';
      document.getElementById('feature-status').textContent = 'playable';
    });
    vid.addEventListener('error', () => {
      window.__qfVideoState.featureStatus = 'blocked_or_error';
      document.getElementById('feature-status').textContent = 'blocked_or_error';
    });

    fetch('/shared-video/media/feature.mp4', { method: 'GET' })
      .then(r => {
        if (r.ok && window.__qfVideoState.featureStatus === 'loading') {
          window.__qfVideoState.featureStatus = 'fetched_ok';
          document.getElementById('feature-status').textContent = 'fetched_ok';
        }
      })
      .catch(() => {
        window.__qfVideoState.featureStatus = 'blocked';
        document.getElementById('feature-status').textContent = 'blocked';
      });

    fetch('/shared-video/ads/preroll-ad.mp4')
      .then(r => {
        window.__qfVideoState.prerollStatus = r.ok ? 'allowed' : 'http_' + r.status;
        document.getElementById('preroll-status').textContent = window.__qfVideoState.prerollStatus;
      })
      .catch(() => {
        window.__qfVideoState.prerollStatus = 'blocked';
        document.getElementById('preroll-status').textContent = 'blocked';
      });

    fetch('/shared-video/ads/vast.xml')
      .then(r => {
        window.__qfVideoState.vastStatus = r.ok ? 'allowed' : 'http_' + r.status;
        document.getElementById('vast-status').textContent = window.__qfVideoState.vastStatus;
      })
      .catch(() => {
        window.__qfVideoState.vastStatus = 'blocked';
        document.getElementById('vast-status').textContent = 'blocked';
      });
  </script>
</body>
</html>"#
        .to_string()
}

pub fn unsupported_stitched_html() -> String {
    r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>Unsupported Mixed Stream Insertion Case</title></head>
<body>
  <main>
    <h1>Explicitly Unsupported Mixed First-Party Stream Case</h1>
    <p id="stitched-note">Server-stitched segment shares identical host and indistinguishable media path with primary video.</p>
    <div id="procedural-target">Sponsored text inside dynamic span (requires unsupported :has-text procedural selector)</div>
    <script>
      window.__stitchedFetch = fetch('/shared-video/media/stitched-segment-01.mp4')
        .then(r => r.ok ? 'unfilterable_allowed' : 'blocked')
        .catch(() => 'blocked');
    </script>
  </main>
</body>
</html>"#
        .to_string()
}

/// Minimal valid playable ISO BMFF / WebM? We embed a real minimal valid WebM video (1 frame VP8 16x16)
/// generated deterministically so HTML5 <video> decodes cleanly in Chrome and Firefox!
pub fn minimal_playable_webm() -> &'static [u8] {
    // Valid EBML + WebM 16x16 black keyframe (tiny, deterministic, zero external files needed)
    &[
        0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0xf7, 0x81, 0x01, 0x42, 0xf2,
        0x81, 0x04, 0x42, 0xf3, 0x81, 0x08, 0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d, 0x42, 0x87,
        0x81, 0x02, 0x42, 0x85, 0x81, 0x02, 0x18, 0x53, 0x80, 0x67, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x94, 0x15, 0x49, 0xa9, 0x66, 0x99, 0x2a, 0xd7, 0xb1, 0x83, 0x0f, 0x42, 0x40,
        0x4d, 0x80, 0x86, 0x51, 0x46, 0x4c, 0x61, 0x62, 0x00, 0x57, 0x41, 0x86, 0x51, 0x46, 0x4c,
        0x61, 0x62, 0x00, 0x16, 0x54, 0xae, 0x6b, 0xae, 0xae, 0xac, 0xd7, 0x81, 0x01, 0x73, 0xc5,
        0x81, 0x01, 0x83, 0x81, 0x01, 0x86, 0x85, 0x56, 0x5f, 0x56, 0x50, 0x38, 0xe0, 0x86, 0xb0,
        0x81, 0x10, 0xba, 0x81, 0x10, 0x1f, 0x43, 0xb6, 0x75, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x43, 0xe7, 0x81, 0x00, 0xa3, 0xbc, 0x81, 0x00, 0x00, 0x80, 0x90, 0x01, 0x00, 0x9d,
        0x01, 0x2a, 0x10, 0x00, 0x10, 0x00, 0x00, 0x47, 0x08, 0x85, 0x85, 0x88, 0x99, 0x84, 0x88,
        0x21, 0x02, 0x00, 0x0c, 0x0d, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e,
        0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e,
        0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x00,
    ]
}

pub fn catalog_fixtures() -> Vec<FixtureAsset> {
    vec![
        FixtureAsset {
            path: "/fixtures/ads/banner-static.svg",
            content_type: "image/svg+xml",
            class: BreakageClass::StaticBanner,
            is_ad_or_tracker: true,
            bytes_len: banner_static_svg().len(),
        },
        FixtureAsset {
            path: "/fixtures/ads/animated-promo.gif",
            content_type: "image/gif",
            class: BreakageClass::AnimatedGif,
            is_ad_or_tracker: true,
            bytes_len: animated_promo_gif().len(),
        },
        FixtureAsset {
            path: "/fixtures/ads/frame-creative.html",
            content_type: "text/html",
            class: BreakageClass::NestedFrameCreative,
            is_ad_or_tracker: true,
            bytes_len: frame_creative_html().len(),
        },
        FixtureAsset {
            path: "/fixtures/trackers/beacon.js",
            content_type: "application/javascript",
            class: BreakageClass::ThirdPartyTracker,
            is_ad_or_tracker: true,
            bytes_len: tracker_beacon_js().len(),
        },
        FixtureAsset {
            path: "/fixtures/trackers/pixel.gif",
            content_type: "image/gif",
            class: BreakageClass::ThirdPartyTracker,
            is_ad_or_tracker: true,
            bytes_len: pixel_1x1_gif().len(),
        },
        FixtureAsset {
            path: "/shared-video/ads/preroll-ad.mp4",
            content_type: "video/webm",
            class: BreakageClass::SeparatelyAddressedVideoAd,
            is_ad_or_tracker: true,
            bytes_len: minimal_playable_webm().len(),
        },
        FixtureAsset {
            path: "/shared-video/media/feature.mp4",
            content_type: "video/webm",
            class: BreakageClass::MixedFirstPartyVideo,
            is_ad_or_tracker: false,
            bytes_len: minimal_playable_webm().len(),
        },
        FixtureAsset {
            path: "/fixtures/content/hero-photo.svg",
            content_type: "image/svg+xml",
            class: BreakageClass::LoginAndNavigation,
            is_ad_or_tracker: false,
            bytes_len: hero_photo_svg().len(),
        },
    ]
}
