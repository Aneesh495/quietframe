use crate::feed::ReputationFeedV1;
use qf_core::psl::{host_matches_domain_or_sub, registrable_domain};
use qf_core::url::CanonicalUrl;
use qf_core::QfResult;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectClassification {
    CleanSingleOrigin,
    LegitimateSsoOrCdnHop,
    SuspiciousAdBounceChain,
    KnownReputationHop,
    RedirectCycleDetected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHopNode {
    pub hop_index: usize,
    pub redacted_origin: String,
    pub registrable_domain: String,
    pub matches_reputation_feed: bool,
    pub is_cycle_repeat: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectChainAnalysis {
    pub classification: RedirectClassification,
    pub total_hops: usize,
    pub distinct_sites: usize,
    pub nodes: Vec<RedirectHopNode>,
    pub explanation: String,
}

/// Analyzes a redirect chain locally for bounce-tracking loops and reputation-feed hops,
/// stripping query parameters from every hop origin.
pub fn analyze_redirect_chain(
    chain_urls: &[String],
    feed: &ReputationFeedV1,
) -> QfResult<RedirectChainAnalysis> {
    let mut nodes = Vec::with_capacity(chain_urls.len());
    let mut seen_origins = BTreeSet::new();
    let mut distinct_sites = BTreeSet::new();
    let mut cycle_detected = false;
    let mut rep_hit = false;

    for (idx, raw) in chain_urls.iter().enumerate() {
        let parsed = CanonicalUrl::parse(raw)?;
        let origin = parsed.redacted_origin();
        let etld1 = registrable_domain(&parsed.host.ascii).unwrap_or_else(|| parsed.host.ascii.clone());
        let is_repeat = !seen_origins.insert(origin.clone());
        if is_repeat {
            cycle_detected = true;
        }
        distinct_sites.insert(etld1.clone());

        let feed_hit = feed
            .entries
            .iter()
            .any(|e| host_matches_domain_or_sub(&parsed.host.ascii, &e.host));
        if feed_hit {
            rep_hit = true;
        }

        nodes.push(RedirectHopNode {
            hop_index: idx,
            redacted_origin: origin,
            registrable_domain: etld1,
            matches_reputation_feed: feed_hit,
            is_cycle_repeat: is_repeat,
        });
    }

    let classification = if cycle_detected {
        RedirectClassification::RedirectCycleDetected
    } else if rep_hit {
        RedirectClassification::KnownReputationHop
    } else if distinct_sites.len() >= 3 {
        RedirectClassification::SuspiciousAdBounceChain
    } else if distinct_sites.len() == 2 {
        RedirectClassification::LegitimateSsoOrCdnHop
    } else {
        RedirectClassification::CleanSingleOrigin
    };

    let explanation = match classification {
        RedirectClassification::CleanSingleOrigin => {
            "Single-site navigation with no cross-site redirect bounce.".to_string()
        }
        RedirectClassification::LegitimateSsoOrCdnHop => {
            "Two-site transition consistent with standard SSO or CDN handoff.".to_string()
        }
        RedirectClassification::SuspiciousAdBounceChain => format!(
            "Observed {} distinct registrable domains in redirect chain, indicating potential bounce tracking.",
            distinct_sites.len()
        ),
        RedirectClassification::KnownReputationHop => {
            "Redirect chain passes through a host flagged in the signed inert reputation feed."
                .to_string()
        }
        RedirectClassification::RedirectCycleDetected => {
            "Redirect loop detected across repeated hop origins.".to_string()
        }
    };

    Ok(RedirectChainAnalysis {
        classification,
        total_hops: nodes.len(),
        distinct_sites: distinct_sites.len(),
        nodes,
        explanation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::default_inert_reputation_feed;

    #[test]
    fn classifies_reputation_hop_and_bounce_chains_with_query_redaction() {
        let feed = default_inert_reputation_feed().expect("feed");
        let chain = vec![
            "https://news.qf.test/article?id=1".to_string(),
            "https://malvertising-sim.qf.test/click?secret=abc".to_string(),
            "https://landing.qf.test/offer".to_string(),
        ];
        let analysis = analyze_redirect_chain(&chain, &feed).expect("analyze");
        assert_eq!(analysis.classification, RedirectClassification::KnownReputationHop);
        assert_eq!(analysis.distinct_sites, 3);
        assert!(!analysis.nodes[1].redacted_origin.contains("secret"));
    }
}
