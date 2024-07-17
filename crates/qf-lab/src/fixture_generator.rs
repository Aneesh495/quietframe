use qf_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};

/// Accessibility and layout metadata verified across every generated HTML5 lab fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedFixtureSpec {
    pub page_id: String,
    pub title: String,
    pub html_body: String,
    pub sha256: String,
    pub includes_aria_landmarks: bool,
    pub includes_csp_header_meta: bool,
    pub embedded_asset_urls: Vec<String>,
}

/// Parameters controlling synthetic publisher page synthesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherPageParams {
    pub page_id: String,
    pub title: String,
    pub base_origin: String,
    pub include_static_banner: bool,
    pub include_animated_gif: bool,
    pub include_overlay_modal: bool,
    pub include_tracker_script: bool,
    pub include_nested_iframe: bool,
    pub include_shared_video: bool,
    pub csp_nonce: String,
}

impl Default for PublisherPageParams {
    fn default() -> Self {
        Self {
            page_id: "synth-publisher-01".to_string(),
            title: "QuietFrame Synthetic Publisher Lab".to_string(),
            base_origin: "http://127.0.0.1:8790".to_string(),
            include_static_banner: true,
            include_animated_gif: true,
            include_overlay_modal: true,
            include_tracker_script: true,
            include_nested_iframe: true,
            include_shared_video: true,
            csp_nonce: "qf-nonce-synthetic-01".to_string(),
        }
    }
}

/// Deterministically synthesizes an HTML5 + ARIA-landmark synthetic page fixture
/// pairing protected primary landmarks (`header`, `nav`, `main`, login form)
/// with toggled ad/tracker slots so breakage & recovery tests run reproducibly.
pub fn synthesize_publisher_fixture(params: &PublisherPageParams) -> GeneratedFixtureSpec {
    let origin = params.base_origin.trim_end_matches('/');
    let mut embedded_asset_urls = Vec::new();
    let mut blocks = Vec::new();

    let hero_url = format!("{origin}/fixtures/content/hero-photo.svg");
    embedded_asset_urls.push(hero_url.clone());

    if params.include_static_banner {
        let u = format!("{origin}/fixtures/ads/banner-static.svg");
        blocks.push(format!(
            r#"  <aside class="qf-ad-banner" aria-label="Synthetic Display Ad"><img src="{}" alt="Ad Banner" /></aside>"#,
            escape_attr(&u)
        ));
        embedded_asset_urls.push(u);
    }

    if params.include_animated_gif {
        let u = format!("{origin}/fixtures/ads/animated-promo.gif");
        blocks.push(format!(
            r#"  <div class="qf-ad-banner qf-gif-slot"><img src="{}" alt="Promo Animation" /></div>"#,
            escape_attr(&u)
        ));
        embedded_asset_urls.push(u);
    }

    if params.include_overlay_modal {
        blocks.push(
            r#"  <div class="qf-intrusive-overlay" role="dialog" aria-modal="false"><h2>Sponsored Offer Overlay</h2></div>"#
                .to_string(),
        );
    }

    if params.include_nested_iframe {
        let u = format!("{origin}/fixtures/ads/frame-creative.html");
        blocks.push(format!(
            r#"  <iframe class="qf-ad-frame" title="Sponsored Frame" src="{}"></iframe>"#,
            escape_attr(&u)
        ));
        embedded_asset_urls.push(u);
    }

    if params.include_shared_video {
        let preroll = format!("{origin}/ads/preroll-ad.mp4");
        let feature = format!("{origin}/media/feature.mp4");
        blocks.push(format!(
            r#"  <section aria-label="Shared Host Video">
    <video id="qf-preroll-player" src="{}" muted></video>
    <video id="qf-feature-player" src="{}" controls></video>
  </section>"#,
            escape_attr(&preroll),
            escape_attr(&feature)
        ));
        embedded_asset_urls.push(preroll);
        embedded_asset_urls.push(feature);
    }

    let tracker_tag = if params.include_tracker_script {
        let u = format!("{origin}/fixtures/trackers/beacon.js");
        let tag = format!(
            r#"  <script nonce="{}" src="{}" defer></script>"#,
            escape_attr(&params.csp_nonce),
            escape_attr(&u)
        );
        embedded_asset_urls.push(u);
        tag
    } else {
        String::new()
    };

    let body = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'nonce-{}';" />
  <title>{}</title>
</head>
<body>
  <header>
    <h1>{}</h1>
    <nav aria-label="Primary Navigation">
      <a href="/fixtures/page/lab-suite.html">Lab Suite</a>
      <a href="/shared-video">Shared Video Demo</a>
    </nav>
  </header>
  <main>
    <article aria-label="Primary Editorial Content">
      <img src="{}" alt="Editorial Hero" />
      <p>Synthetic primary editorial content preserved under QuietFrame default rules.</p>
    </article>
    <form id="qf-login-form" action="/fixtures/auth/login" method="post" aria-label="Account Sign In">
      <label for="qf-user">Username</label>
      <input id="qf-user" name="user" type="text" />
      <button type="submit">Sign In</button>
    </form>
{}
  </main>
  <footer>
    <span>QuietFrame Deterministic Lab Harness</span>
  </footer>
{}
</body>
</html>
"#,
        escape_attr(&params.csp_nonce),
        escape_attr(&params.title),
        escape_attr(&params.title),
        escape_attr(&hero_url),
        blocks.join("\n"),
        tracker_tag
    );

    let sha256 = sha256_hex(body.as_bytes());
    GeneratedFixtureSpec {
        page_id: params.page_id.clone(),
        title: params.title.clone(),
        html_body: body,
        sha256,
        includes_aria_landmarks: true,
        includes_csp_header_meta: true,
        embedded_asset_urls,
    }
}

fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_deterministic_accessible_fixture_with_all_slots() {
        let params = PublisherPageParams::default();
        let f1 = synthesize_publisher_fixture(&params);
        let f2 = synthesize_publisher_fixture(&params);
        assert_eq!(f1.sha256, f2.sha256);
        assert!(f1.includes_aria_landmarks);
        assert!(f1.includes_csp_header_meta);
        assert!(f1.html_body.contains("nav aria-label=\"Primary Navigation\""));
        assert!(f1.embedded_asset_urls.len() >= 6);
    }
}
