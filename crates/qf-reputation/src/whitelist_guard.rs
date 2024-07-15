use qf_core::idna::normalize_host;
use qf_core::psl::host_matches_domain_or_sub;
use serde::{Deserialize, Serialize};

/// Protection tier assigned by the deterministic baseline safety guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeBaselineTier {
    LoopbackControlPlane,
    CleanLandmarkFixture,
    ExplicitAllowlistedSite,
    UncoveredExternal,
}

/// Explanation returned before protective heuristics can trigger on a URL or host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistGuardDecision {
    pub normalized_host: String,
    pub tier: SafeBaselineTier,
    pub suppress_heuristic_warnings: bool,
    pub reason: String,
}

const CLEAN_BASELINE_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "[::1]",
    "shared-media.qf.test",
    "news.qf.test",
    "shop.qf.test",
    "auth.qf.test",
    "example.qf.test",
    "docs.qf.test",
];

/// Safeguard component preventing protective heuristics from misfiring on local lab landmarks,
/// loopback admin consoles, or user-explicitly allowlisted hosts.
#[derive(Debug, Clone, Default)]
pub struct ReputationWhitelistGuard {
    explicit_allow_hosts: Vec<String>,
}

impl ReputationWhitelistGuard {
    pub fn new(explicit_allow_hosts: Vec<String>) -> Self {
        Self {
            explicit_allow_hosts: explicit_allow_hosts
                .into_iter()
                .filter_map(|h| normalize_host(&h).ok().map(|n| n.ascii))
                .collect(),
        }
    }

    pub fn add_allowed_host(&mut self, host: &str) {
        if let Ok(norm) = normalize_host(host) {
            if !self.explicit_allow_hosts.contains(&norm.ascii) {
                self.explicit_allow_hosts.push(norm.ascii);
            }
        }
    }

    /// Evaluates whether heuristic warnings should be suppressed for `raw_host`.
    /// Note: Cryptographically verified signed feed fixtures can still override heuristic suppression
    /// if configured cleanly, while clean loopback/fixture landmarks are protected against FP noise.
    pub fn evaluate_host(&self, raw_host: &str) -> WhitelistGuardDecision {
        let norm_str = normalize_host(raw_host)
            .map(|n| n.ascii)
            .unwrap_or_else(|_| raw_host.trim().to_ascii_lowercase());

        if matches!(norm_str.as_str(), "127.0.0.1" | "localhost" | "[::1]")
            || norm_str.ends_with(".localhost")
        {
            return WhitelistGuardDecision {
                normalized_host: norm_str,
                tier: SafeBaselineTier::LoopbackControlPlane,
                suppress_heuristic_warnings: true,
                reason: "Localhost loopback control plane protected against false-positive warning.".to_string(),
            };
        }

        if let Some(explicit) = self
            .explicit_allow_hosts
            .iter()
            .find(|h| host_matches_domain_or_sub(&norm_str, h))
        {
            return WhitelistGuardDecision {
                normalized_host: norm_str,
                tier: SafeBaselineTier::ExplicitAllowlistedSite,
                suppress_heuristic_warnings: true,
                reason: format!("Host explicitly safeguarded by allowlist entry `{explicit}`."),
            };
        }

        if let Some(base) = CLEAN_BASELINE_DOMAINS
            .iter()
            .find(|&&dom| host_matches_domain_or_sub(&norm_str, dom))
        {
            return WhitelistGuardDecision {
                normalized_host: norm_str,
                tier: SafeBaselineTier::CleanLandmarkFixture,
                suppress_heuristic_warnings: true,
                reason: format!("Clean synthetic landmark domain `{base}` protected against heuristic FP."),
            };
        }

        WhitelistGuardDecision {
            normalized_host: norm_str,
            tier: SafeBaselineTier::UncoveredExternal,
            suppress_heuristic_warnings: false,
            reason: "Host outside protected baseline; opt-in local heuristic evaluation applies.".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_loopback_clean_fixtures_and_explicit_allowlist() {
        let mut guard = ReputationWhitelistGuard::default();
        assert!(guard.evaluate_host("127.0.0.1").suppress_heuristic_warnings);
        assert_eq!(
            guard.evaluate_host("shared-media.qf.test").tier,
            SafeBaselineTier::CleanLandmarkFixture
        );
        assert!(
            !guard
                .evaluate_host("malvertising-sim.qf.test")
                .suppress_heuristic_warnings
        );

        guard.add_allowed_host("partner.qf.test");
        assert_eq!(
            guard.evaluate_host("cdn.partner.qf.test").tier,
            SafeBaselineTier::ExplicitAllowlistedSite
        );
    }
}
