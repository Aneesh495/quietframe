use qf_core::{OverrideScope, PolicyCategory, RequestContext, ResourceType};

/// Deterministic SplitMix64 PRNG so differential test corpora are 100% reproducible across runs.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn next_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// A deterministic synthetic corpus containing rules, overrides, and generated request pairs.
#[derive(Debug, Clone)]
pub struct GeneratedCorpus {
    pub rule_text_primary: String,
    pub rule_text_secondary: String,
    pub overrides: Vec<OverrideScope>,
    pub requests: Vec<RequestContext>,
    pub total_rule_request_pairs: usize,
}

const DOMAINS: &[&str] = &[
    "ads.example.com",
    "tracker.example.org",
    "cdn.media.qf.test",
    "shared-media.qf.test",
    "münchen.qf.test",
    "xn--mnchen-3ya.qf.test",
    "analytics.sub.co.uk",
    "news.example.com",
    "video.partner.net",
    "popup.promo.test",
    "auth.qf.test",
    "widget.thirdparty.io",
];

const PATHS: &[&str] = &[
    "/ads/banner-01.png",
    "/ads/preroll-ad.mp4",
    "/media/feature.mp4",
    "/collect?v=1&tid=99",
    "/pixel.gif",
    "/frame/creative.html",
    "/login/callback",
    "/assets/app.js",
    "/style/main.css",
    "/slot-12.png",
];

/// Generates `rule_count` diverse filter rules and `request_count` diverse requests such that
/// `rule_count * request_count >= min_pairs` (default 500,000+).
pub fn generate_corpus_pairs(
    seed: u64,
    rule_count: usize,
    request_count: usize,
) -> GeneratedCorpus {
    let mut rng = SplitMix64::new(seed);
    let mut primary = String::from("! Title: Generated Differential Primary\n! Version: 1.0\n");
    let mut secondary =
        String::from("! Title: Generated Differential Secondary\n! Version: 1.0\n");

    let all_rts = ResourceType::ALL;

    for i in 0..rule_count {
        let dom = DOMAINS[rng.next_usize(DOMAINS.len())];
        let path = PATHS[rng.next_usize(PATHS.len())];
        let is_exc = (rng.next_u64() % 5) == 0;
        let is_imp = (rng.next_u64() % 7) == 0;
        let is_tp = rng.next_u64() % 3;
        let rt = all_rts[rng.next_usize(all_rts.len())];
        let rt_kw = format!("{rt:?}").to_ascii_lowercase();

        let prefix = if is_exc { "@@" } else { "" };
        let pat_kind = rng.next_u64() % 5;
        let pat = match pat_kind {
            0 => format!("||{dom}^"),
            1 => format!("||{dom}{path}"),
            2 => format!("*{path}*"),
            3 => format!("|https://{dom}{path}"),
            _ => format!("/slot-{}\\.png$/", i % 25),
        };

        let mut mods = vec![rt_kw];
        if is_tp == 1 {
            mods.push("third-party".to_string());
        } else if is_tp == 2 {
            mods.push("1p".to_string());
        }
        if is_imp {
            mods.push("important".to_string());
        }
        if (rng.next_u64() % 4) == 0 {
            let inc = DOMAINS[rng.next_usize(DOMAINS.len())];
            let exc = DOMAINS[rng.next_usize(DOMAINS.len())];
            if inc != exc {
                mods.push(format!("domain={inc}|~{exc}"));
            }
        }

        let line = format!("{prefix}{pat}${}\n", mods.join(","));
        if i % 3 == 0 {
            secondary.push_str(&line);
            // Inject occasional $badfilter or duplicate rule across inconsistent updates
            if i % 15 == 0 && !is_exc {
                let mut bf = line.trim().to_string();
                bf.push_str(",badfilter\n");
                secondary.push_str(&bf);
            }
        } else {
            primary.push_str(&line);
        }
    }

    let overrides = vec![
        OverrideScope::CategoryToggle {
            category: PolicyCategory::Popups,
            enabled: true,
            reason: "default enabled".to_string(),
        },
        OverrideScope::PersistentSite {
            host: "auth.qf.test".to_string(),
            allow: true,
            category: None,
            reason: "login stability".to_string(),
        },
        OverrideScope::TemporarySite {
            host: "video.partner.net".to_string(),
            allow: true,
            expires_at_unix: 1500,
            category: Some(PolicyCategory::Ads),
            reason: "temp test window".to_string(),
        },
    ];

    let mut requests = Vec::with_capacity(request_count);
    for r in 0..request_count {
        let dom = DOMAINS[rng.next_usize(DOMAINS.len())];
        let path = PATHS[rng.next_usize(PATHS.len())];
        let init = DOMAINS[rng.next_usize(DOMAINS.len())];
        let anc = DOMAINS[rng.next_usize(DOMAINS.len())];
        let rt = all_rts[rng.next_usize(all_rts.len())];
        let scheme = if r % 6 == 0 { "http" } else { "https" };
        let port = if r % 11 == 0 { ":8443" } else { "" };
        let trailing_dot = if r % 9 == 0 { "." } else { "" };

        let ancestors = if r % 3 == 0 {
            vec![format!("https://{anc}/outer.html")]
        } else {
            Vec::new()
        };

        requests.push(RequestContext {
            request_url: format!("{scheme}://{dom}{trailing_dot}{port}{path}"),
            initiator_url: Some(format!("https://{init}/page.html")),
            frame_ancestors: ancestors,
            resource_type: rt,
            timestamp_unix: if r % 2 == 0 { 1200 } else { 1800 },
            is_protective_opt_in: r % 10 == 0,
        });
    }

    GeneratedCorpus {
        rule_text_primary: primary,
        rule_text_secondary: secondary,
        overrides,
        requests,
        total_rule_request_pairs: rule_count * request_count,
    }
}
