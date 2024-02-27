use qf_core::psl::host_matches_domain_or_sub;
use qf_core::{OverrideScope, PolicyCategory, PrecedenceTier};
use serde::{Deserialize, Serialize};

/// Evaluates explicit temporary, persistent, and per-category overrides deterministically.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideManager {
    pub scopes: Vec<OverrideScope>,
}

/// Resolution result for a specific request or cosmetic domain check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideDecision {
    ForceAllow {
        tier: PrecedenceTier,
        description: String,
    },
    ForceBlock {
        tier: PrecedenceTier,
        description: String,
    },
    CategoryDisabled {
        category: PolicyCategory,
        description: String,
    },
}

impl OverrideManager {
    pub fn new(scopes: Vec<OverrideScope>) -> Self {
        Self { scopes }
    }

    pub fn add(&mut self, scope: OverrideScope) {
        self.scopes.push(scope);
    }

    /// Removes expired temporary overrides relative to `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.scopes.len();
        self.scopes.retain(|s| match s {
            OverrideScope::TemporarySite {
                expires_at_unix, ..
            } => *expires_at_unix >= now_unix,
            _ => true,
        });
        before - self.scopes.len()
    }

    /// Returns whether a policy category is globally disabled by an active `CategoryToggle`.
    pub fn is_category_disabled(&self, category: PolicyCategory) -> Option<&str> {
        let mut disabled: Option<&str> = None;
        for scope in &self.scopes {
            if let OverrideScope::CategoryToggle {
                category: cat,
                enabled,
                reason,
            } = scope
            {
                if *cat == category {
                    if *enabled {
                        disabled = None;
                    } else {
                        disabled = Some(reason.as_str());
                    }
                }
            }
        }
        disabled
    }

    /// Resolves site-level overrides across `site_hosts` (initiator, ancestors, or document host).
    /// Temporary site overrides take precedence over persistent site overrides.
    pub fn resolve_site_override(
        &self,
        site_hosts: &[&str],
        category: Option<PolicyCategory>,
        now_unix: u64,
    ) -> Option<OverrideDecision> {
        // 1. Highest precedence: non-expired TemporarySite overrides (last matching wins)
        let mut temp_match: Option<OverrideDecision> = None;
        for scope in &self.scopes {
            if let OverrideScope::TemporarySite {
                host,
                allow,
                expires_at_unix,
                category: scope_cat,
                reason,
            } = scope
            {
                if now_unix > *expires_at_unix {
                    continue;
                }
                if let Some(sc) = scope_cat {
                    if Some(*sc) != category && category.is_some() {
                        continue;
                    }
                }
                if site_hosts.iter().any(|sh| host_matches_domain_or_sub(sh, host)) {
                    let desc = format!("temporary site override on {host} ({reason})");
                    temp_match = Some(if *allow {
                        OverrideDecision::ForceAllow {
                            tier: PrecedenceTier::TemporarySiteOverride,
                            description: desc,
                        }
                    } else {
                        OverrideDecision::ForceBlock {
                            tier: PrecedenceTier::TemporarySiteOverride,
                            description: desc,
                        }
                    });
                }
            }
        }
        if temp_match.is_some() {
            return temp_match;
        }

        // 2. PersistentSite overrides
        let mut persist_match: Option<OverrideDecision> = None;
        for scope in &self.scopes {
            if let OverrideScope::PersistentSite {
                host,
                allow,
                category: scope_cat,
                reason,
            } = scope
            {
                if let Some(sc) = scope_cat {
                    if Some(*sc) != category && category.is_some() {
                        continue;
                    }
                }
                if site_hosts.iter().any(|sh| host_matches_domain_or_sub(sh, host)) {
                    let desc = format!("persistent site override on {host} ({reason})");
                    persist_match = Some(if *allow {
                        OverrideDecision::ForceAllow {
                            tier: PrecedenceTier::PersistentSiteOverride,
                            description: desc,
                        }
                    } else {
                        OverrideDecision::ForceBlock {
                            tier: PrecedenceTier::PersistentSiteOverride,
                            description: desc,
                        }
                    });
                }
            }
        }
        persist_match
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_override_beats_persistent_and_expires_cleanly() {
        let mgr = OverrideManager::new(vec![
            OverrideScope::PersistentSite {
                host: "example.test".to_string(),
                allow: false,
                category: None,
                reason: "strict".to_string(),
            },
            OverrideScope::TemporarySite {
                host: "example.test".to_string(),
                allow: true,
                expires_at_unix: 2000,
                category: None,
                reason: "verify playback".to_string(),
            },
        ]);

        let active = mgr.resolve_site_override(&["video.example.test"], None, 1500);
        assert!(matches!(
            active,
            Some(OverrideDecision::ForceAllow {
                tier: PrecedenceTier::TemporarySiteOverride,
                ..
            })
        ));

        let expired = mgr.resolve_site_override(&["video.example.test"], None, 2500);
        assert!(matches!(
            expired,
            Some(OverrideDecision::ForceBlock {
                tier: PrecedenceTier::PersistentSiteOverride,
                ..
            })
        ));
    }
}
