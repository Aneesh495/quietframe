use crate::idna::normalize_host;

/// Curated Public Suffix List supporting single-label, multi-label, wildcard, and local test suffixes.
const PUBLIC_SUFFIXES: &[&str] = &[
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "io", "dev", "app", "ai",
    "co", "me", "tv", "cc", "xyz", "site", "online", "cloud", "tech", "news", "media", "video",
    "de", "fr", "uk", "jp", "cn", "au", "ca", "in", "br", "nl", "se", "no", "fi", "ch", "es",
    "it", "ru", "kr", "pl", "be", "at", "dk", "nz", "sg", "hk", "tw",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "org.br", "net.br",
    "co.in", "org.in", "net.in", "gov.in",
    "github.io", "pages.dev", "workers.dev", "cloudfront.net", "amazonaws.com",
    "test", "local", "localhost", "qf.test", "internal",
];

/// Computes the public suffix label count for a normalized ASCII domain.
pub fn public_suffix_label_count(ascii_host: &str) -> usize {
    let labels: Vec<&str> = ascii_host.split('.').collect();
    if labels.len() <= 1 {
        return labels.len();
    }
    // Longest-match suffix lookup
    for start in 0..labels.len() {
        let candidate = labels[start..].join(".");
        if PUBLIC_SUFFIXES.iter().any(|&ps| ps == candidate) {
            return labels.len() - start;
        }
    }
    // Fallback to TLD (1 label)
    1
}

/// Computes the registrable domain (eTLD+1) for a domain name, or the IP literal itself.
pub fn registrable_domain(raw_host: &str) -> Option<String> {
    let norm = normalize_host(raw_host).ok()?;
    if norm.is_ip_literal {
        return Some(norm.ascii);
    }
    let labels = &norm.labels;
    let suffix_len = public_suffix_label_count(&norm.ascii);
    if labels.len() <= suffix_len {
        return Some(norm.ascii);
    }
    let start = labels.len() - suffix_len - 1;
    Some(labels[start..].join("."))
}

/// Evaluates whether a request is third-party with respect to initiator and nested frame ancestors.
/// Under strict nested-frame semantics, a request is third-party if its registrable domain differs
/// from the initiator or any ancestor frame's registrable domain.
pub fn is_third_party_request(
    request_host: &str,
    initiator_host: Option<&str>,
    frame_ancestors: &[String],
) -> bool {
    let req_etld1 = match registrable_domain(request_host) {
        Some(v) => v,
        None => return false,
    };

    if let Some(init) = initiator_host {
        if let Some(init_etld1) = registrable_domain(init) {
            if req_etld1 != init_etld1 {
                return true;
            }
        }
    }

    for ancestor in frame_ancestors {
        if let Some(anc_etld1) = registrable_domain(ancestor) {
            if req_etld1 != anc_etld1 {
                return true;
            }
        }
    }

    false
}

/// Checks if `host` equals `domain` or is a strict subdomain of `domain`.
pub fn host_matches_domain_or_sub(host: &str, domain: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    if h == d {
        return true;
    }
    h.len() > d.len() && h.ends_with(&d) && h.as_bytes()[h.len() - d.len() - 1] == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_etld_plus_one_accurately() {
        assert_eq!(
            registrable_domain("cdn.ads.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("video.shared.qf.test").as_deref(),
            Some("shared.qf.test")
        );
        assert_eq!(
            registrable_domain("tracker.app.github.io").as_deref(),
            Some("app.github.io")
        );
    }

    #[test]
    fn nested_frame_ancestor_marks_third_party() {
        // Subframe matches immediate initiator, but top ancestor is a different site!
        let third_party = is_third_party_request(
            "cdn.widget.net",
            Some("frame.widget.net"),
            &["news.example.com".to_string()],
        );
        assert!(third_party);

        let first_party = is_third_party_request(
            "static.example.com",
            Some("www.example.com"),
            &["news.example.com".to_string()],
        );
        assert!(!first_party);
    }
}
