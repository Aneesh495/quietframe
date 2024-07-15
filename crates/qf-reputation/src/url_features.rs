use qf_core::url::CanonicalUrl;
use qf_core::QfResult;
use serde::{Deserialize, Serialize};

/// Purely local structural URL feature vector extracted without storing raw query values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalUrlFeatures {
    pub redacted_origin: String,
    pub redacted_path_only: String,
    pub scheme: String,
    pub host_len: usize,
    pub path_len: usize,
    pub subdomain_depth: usize,
    pub hyphen_count: usize,
    pub digit_ratio: f64,
    pub shannon_host_entropy: f64,
    pub used_punycode: bool,
    pub mixed_script_risk: bool,
    pub is_ip_literal: bool,
    pub has_non_default_port: bool,
    pub query_param_count: usize,
    pub suspicious_path_tokens: Vec<String>,
}

const PATH_SIGNAL_TOKENS: &[&str] = &[
    "click",
    "redirect",
    "download",
    "verify",
    "signin",
    "wallet",
    "urgent",
    "update-required",
    "bonus",
    "offer",
];

/// Computes deterministic lexical & entropy features from a URL locally on device.
/// Strips all query parameter values so user tokens never appear in emitted telemetry or diagnostics.
pub fn extract_local_url_features(raw_url: &str) -> QfResult<LocalUrlFeatures> {
    let parsed = CanonicalUrl::parse(raw_url)?;
    let ascii_host = &parsed.host.ascii;
    let labels = &parsed.host.labels;

    let subdomain_depth = labels.len().saturating_sub(2);
    let hyphen_count = ascii_host.bytes().filter(|&b| b == b'-').count();
    let digit_count = ascii_host.bytes().filter(|b| b.is_ascii_digit()).count();
    let digit_ratio = if ascii_host.is_empty() {
        0.0
    } else {
        (digit_count as f64) / (ascii_host.len() as f64)
    };

    let shannon_host_entropy = compute_shannon_entropy(ascii_host.as_bytes());
    let query_param_count = parsed
        .query
        .as_deref()
        .map(|q| {
            if q.is_empty() {
                0
            } else {
                q.split('&').filter(|kv| !kv.is_empty()).count()
            }
        })
        .unwrap_or(0);

    let lower_path = parsed.path.to_ascii_lowercase();
    let mut suspicious_path_tokens = Vec::new();
    for &tok in PATH_SIGNAL_TOKENS {
        if lower_path.contains(tok) {
            suspicious_path_tokens.push(tok.to_string());
        }
    }

    Ok(LocalUrlFeatures {
        redacted_origin: parsed.redacted_origin(),
        redacted_path_only: parsed.redacted_path_only(),
        scheme: parsed.scheme,
        host_len: ascii_host.len(),
        path_len: parsed.path.len(),
        subdomain_depth,
        hyphen_count,
        digit_ratio,
        shannon_host_entropy,
        used_punycode: parsed.host.used_punycode,
        mixed_script_risk: parsed.host.mixed_script_risk,
        is_ip_literal: parsed.host.is_ip_literal,
        has_non_default_port: parsed.port.is_some(),
        query_param_count,
        suspicious_path_tokens,
    })
}

fn compute_shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &freq {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_structural_features_without_leaking_query_values() {
        let feat = extract_local_url_features(
            "https://sub1.sub2.malvertising-sim.qf.test:8443/redirect/download?secret=abc123&next=x",
        )
        .expect("extract");
        assert_eq!(
            feat.redacted_origin,
            "https://sub1.sub2.malvertising-sim.qf.test:8443"
        );
        assert!(!feat.redacted_path_only.contains("secret"));
        assert!(feat.has_non_default_port);
        assert_eq!(feat.query_param_count, 2);
        assert!(feat.subdomain_depth >= 2);
        assert!(feat.suspicious_path_tokens.contains(&"redirect".to_string()));
        assert!(feat.shannon_host_entropy > 2.5);
    }
}
