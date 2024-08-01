use crate::whitelist_guard::ReputationWhitelistGuard;
use qf_core::idna::normalize_host;
use serde::{Deserialize, Serialize};

/// Structural risk signals derived offline without third-party DNS or WHOIS lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSyntaxRiskReport {
    pub normalized_host: String,
    pub label_count: usize,
    pub max_label_len: usize,
    pub numeric_cluster_present: bool,
    pub punycode_present: bool,
    pub hyphen_burst_present: bool,
    pub risk_points: u16,
    pub protected_by_safelist: bool,
    pub explanation: String,
}

/// Evaluates syntactic anomalies across a domain label under strict opt-in protective posture:
/// long pseudo-random labels, repeated hyphens, excessive numeric clustering, or mixed-script punycode.
pub fn analyze_domain_syntax_risk(
    raw_host: &str,
    whitelist: &ReputationWhitelistGuard,
) -> DomainSyntaxRiskReport {
    let wl = whitelist.evaluate_host(raw_host);
    let norm = normalize_host(raw_host).ok();
    let clean_host = norm
        .as_ref()
        .map(|n| n.ascii.clone())
        .unwrap_or_else(|| wl.normalized_host.clone());

    let labels: Vec<&str> = clean_host.split('.').filter(|s| !s.is_empty()).collect();
    let max_label_len = labels.iter().map(|l| l.len()).max().unwrap_or(0);
    let punycode_present = norm.as_ref().is_some_and(|n| n.used_punycode)
        || labels.iter().any(|l| l.starts_with("xn--"));

    let hyphen_burst_present = labels.iter().any(|l| {
        let count = l.bytes().filter(|&b| b == b'-').count();
        count >= 3 && !l.starts_with("xn--")
    });

    let numeric_cluster_present = labels.iter().any(|l| {
        let digits = l.bytes().filter(|b| b.is_ascii_digit()).count();
        digits >= 5
    });

    let mut risk_points = 0u16;
    if max_label_len >= 24 {
        risk_points += 25;
    }
    if labels.len() >= 5 {
        risk_points += 20;
    }
    if punycode_present {
        risk_points += 30;
    }
    if hyphen_burst_present {
        risk_points += 20;
    }
    if numeric_cluster_present {
        risk_points += 15;
    }

    if wl.suppress_heuristic_warnings {
        risk_points = 0;
    }

    let label_count = labels.len();

    let explanation = if wl.suppress_heuristic_warnings {
        wl.reason
    } else if risk_points >= 40 {
        format!(
            "Elevated local lexical risk ({risk_points} pts) on `{clean_host}` (labels={label_count}, max_len={max_label_len})."
        )
    } else {
        format!("Low syntactic anomaly score ({risk_points} pts) for `{clean_host}`.")
    };

    DomainSyntaxRiskReport {
        normalized_host: clean_host,
        label_count,
        max_label_len,
        numeric_cluster_present,
        punycode_present,
        hyphen_burst_present,
        risk_points,
        protected_by_safelist: wl.suppress_heuristic_warnings,
        explanation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_safelisted_hosts_and_scores_punycode_hyphen_clusters() {
        let guard = ReputationWhitelistGuard::default();
        let safe = analyze_domain_syntax_risk("shared-media.qf.test", &guard);
        assert!(safe.protected_by_safelist);
        assert_eq!(safe.risk_points, 0);

        let susp = analyze_domain_syntax_risk(
            "xn--b1aew.login-check-88291-alert-verify-now.malvert.qf.test",
            &guard,
        );
        assert!(!susp.protected_by_safelist);
        assert!(susp.punycode_present);
        assert!(susp.numeric_cluster_present);
        assert!(susp.hyphen_burst_present);
        assert!(susp.risk_points >= 60);
    }
}
