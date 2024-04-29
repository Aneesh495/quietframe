use qf_core::confusables::{confusable_distance, has_confusable_substitution, script_bucket_counts};
use qf_core::url::CanonicalUrl;
use qf_core::QfResult;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalRiskFeatures {
    pub host: String,
    pub label_count: usize,
    pub max_label_len: usize,
    pub shannon_entropy: f64,
    pub digit_ratio: f64,
    pub hyphen_count: usize,
    pub has_punycode: bool,
    pub has_confusable_chars: bool,
    pub min_brand_skeleton_distance: usize,
    pub redirect_hops: usize,
    pub composite_score: f64,
    pub signals: Vec<String>,
}

const PROTECTED_FIXTURE_BRANDS: &[&str] = &[
    "auth.qf.test",
    "shared-media.qf.test",
    "news.qf.test",
    "bank-login.qf.test",
    "apple-id.qf.test",
];

/// Extracts transparent, strictly local risk signals from an inert URL and redirect chain.
/// Performs zero external network lookups and ignores URL query parameters.
pub fn extract_local_risk_features(
    raw_url: &str,
    redirect_chain: &[String],
) -> QfResult<LocalRiskFeatures> {
    let parsed = CanonicalUrl::parse(raw_url)?;
    let host = parsed.host.ascii.clone();
    let labels = &parsed.host.labels;
    let max_label_len = labels.iter().map(|l| l.len()).max().unwrap_or(0);

    let entropy = label_shannon_entropy(&host);
    let total_chars = host.chars().filter(|c| *c != '.').count().max(1);
    let digits = host.chars().filter(|c| c.is_ascii_digit()).count();
    let digit_ratio = digits as f64 / total_chars as f64;
    let hyphen_count = host.chars().filter(|c| *c == '-').count();
    let has_punycode = parsed.host.used_punycode;
    let has_confusable_chars = parsed.host.mixed_script_risk || has_confusable_substitution(raw_url);

    let min_brand_skeleton_distance = PROTECTED_FIXTURE_BRANDS
        .iter()
        .map(|brand| confusable_distance(&host, brand))
        .min()
        .unwrap_or(99);

    let mut signals = Vec::new();
    let mut score = 0.0f64;

    if has_punycode {
        score += 0.25;
        signals.push("punycode_idna_label".to_string());
    }
    if has_confusable_chars {
        score += 0.35;
        signals.push("mixed_script_or_confusable".to_string());
    }
    if min_brand_skeleton_distance > 0 && min_brand_skeleton_distance <= 2 {
        score += 0.30;
        signals.push(format!(
            "near_brand_skeleton_distance_{min_brand_skeleton_distance}"
        ));
    }
    if entropy > 3.6 {
        score += 0.15;
        signals.push(format!("elevated_host_entropy_{entropy:.2}"));
    }
    if digit_ratio > 0.30 {
        score += 0.10;
        signals.push(format!("high_digit_ratio_{digit_ratio:.2}"));
    }
    if redirect_chain.len() >= 2 {
        score += 0.20;
        signals.push(format!("multi_hop_redirect_{}", redirect_chain.len()));
    }
    if labels.len() >= 5 {
        score += 0.10;
        signals.push(format!("deep_subdomain_nesting_{}", labels.len()));
    }

    let script_buckets = script_bucket_counts(raw_url);
    if script_buckets.len() >= 2 {
        signals.push(format!("multiple_scripts_{}", script_buckets.len()));
    }

    Ok(LocalRiskFeatures {
        host,
        label_count: labels.len(),
        max_label_len,
        shannon_entropy: entropy,
        digit_ratio,
        hyphen_count,
        has_punycode,
        has_confusable_chars,
        min_brand_skeleton_distance,
        redirect_hops: redirect_chain.len(),
        composite_score: score.min(1.0),
        signals,
    })
}

pub fn label_shannon_entropy(s: &str) -> f64 {
    let mut freq: BTreeMap<char, usize> = BTreeMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        if ch == '.' {
            continue;
        }
        *freq.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let mut entropy = 0.0f64;
    for &c in freq.values() {
        let p = c as f64 / n;
        entropy -= p * p.log2();
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_calibrated_risk_features_locally() {
        let feat = extract_local_risk_features(
            "https://xn--mnchen-3ya.malvert.qf.test/click?secret=1",
            &[
                "https://news.qf.test/out".to_string(),
                "https://ad.qf.test/hop".to_string(),
            ],
        )
        .expect("features");
        assert!(feat.has_punycode);
        assert_eq!(feat.redirect_hops, 2);
        assert!(feat.composite_score >= 0.45);
    }
}
