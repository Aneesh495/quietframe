use qf_core::url::CanonicalUrl;
use qf_core::{PolicyCategory, QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Origin & verification requirements for an upstream or builtin filter list subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionEntry {
    pub list_id: String,
    pub display_name: String,
    pub category: PolicyCategory,
    pub source_url: String,
    pub required_license: String,
    pub refresh_interval_secs: u64,
    pub enabled: bool,
    pub trusted_signer_key_id: String,
}

/// Validation outcome across all registered subscriptions inside a `SubscriptionCatalog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogValidationSummary {
    pub total_subscriptions: usize,
    pub enabled_subscriptions: usize,
    pub https_or_local_only: bool,
    pub warnings: Vec<String>,
}

const PERMITTED_SUBSCRIPTION_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "GPL-3.0",
    "GPL-3.0-or-later",
    "MPL-2.0",
    "Synthetic-Fixture",
];

/// Local registry of filter list subscriptions validating HTTPS/local transport security,
/// minimum polling intervals, and SPDX license compliance before fetching updates.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionCatalog {
    pub entries: BTreeMap<String, SubscriptionEntry>,
}

impl SubscriptionCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Populates QuietFrame's built-in offline-capable baseline subscription descriptors.
    pub fn default_quietframe_catalog() -> Self {
        let mut cat = Self::new();
        let defaults = [
            SubscriptionEntry {
                list_id: "qf-ads-baseline".to_string(),
                display_name: "QuietFrame Synthetic & Core Ads Baseline".to_string(),
                category: PolicyCategory::Ads,
                source_url: "https://lists.qf.test/v1/ads-baseline.txt".to_string(),
                required_license: "MIT".to_string(),
                refresh_interval_secs: 6 * 3600,
                enabled: true,
                trusted_signer_key_id: "qf-builtin-v1".to_string(),
            },
            SubscriptionEntry {
                list_id: "qf-trackers-baseline".to_string(),
                display_name: "QuietFrame Trackers & Analytics Baseline".to_string(),
                category: PolicyCategory::Trackers,
                source_url: "https://lists.qf.test/v1/trackers-baseline.txt".to_string(),
                required_license: "MIT".to_string(),
                refresh_interval_secs: 6 * 3600,
                enabled: true,
                trusted_signer_key_id: "qf-builtin-v1".to_string(),
            },
            SubscriptionEntry {
                list_id: "qf-video-shared-host".to_string(),
                display_name: "QuietFrame Shared-Host Video & Ad Rules".to_string(),
                category: PolicyCategory::VideoAds,
                source_url: "https://lists.qf.test/v1/video-shared-host.txt".to_string(),
                required_license: "MIT".to_string(),
                refresh_interval_secs: 6 * 3600,
                enabled: true,
                trusted_signer_key_id: "qf-builtin-v1".to_string(),
            },
        ];
        for e in defaults {
            let _ = cat.register(e);
        }
        cat
    }

    /// Validates transport scheme (HTTPS, or `http://127.0.0.1` for isolated local lab tests),
    /// permitted license, and minimum polling interval (>= 300s) before inserting a subscription.
    pub fn register(&mut self, entry: SubscriptionEntry) -> QfResult<()> {
        if entry.list_id.trim().is_empty() {
            return Err(QfError::config_invalid("subscription list_id cannot be empty"));
        }
        let url = CanonicalUrl::parse(&entry.source_url)?;
        let scheme_ok = url.scheme == "https"
            || (url.scheme == "http" && matches!(url.host.ascii.as_str(), "127.0.0.1" | "localhost"));
        if !scheme_ok {
            return Err(QfError::config_invalid(format!(
                "subscription `{}` must use https:// (got `{}`)",
                entry.list_id, entry.source_url
            )));
        }
        if !PERMITTED_SUBSCRIPTION_LICENSES
            .iter()
            .any(|l| l.eq_ignore_ascii_case(&entry.required_license))
        {
            return Err(QfError::config_invalid(format!(
                "subscription `{}` specifies unpermitted license `{}`",
                entry.list_id, entry.required_license
            )));
        }
        if entry.refresh_interval_secs < 300 {
            return Err(QfError::config_invalid(format!(
                "subscription `{}` refresh interval {}s below minimum 300s",
                entry.list_id, entry.refresh_interval_secs
            )));
        }
        self.entries.insert(entry.list_id.clone(), entry);
        Ok(())
    }

    pub fn set_enabled(&mut self, list_id: &str, enabled: bool) -> QfResult<()> {
        let entry = self
            .entries
            .get_mut(list_id)
            .ok_or_else(|| QfError::config_invalid(format!("unknown list_id `{list_id}`")))?;
        entry.enabled = enabled;
        Ok(())
    }

    pub fn summarize(&self) -> CatalogValidationSummary {
        let mut enabled_subscriptions = 0usize;
        let mut https_or_local_only = true;
        let mut warnings = Vec::new();
        for e in self.entries.values() {
            if e.enabled {
                enabled_subscriptions += 1;
            }
            if !e.source_url.starts_with("https://") {
                if !e.source_url.starts_with("http://127.0.0.1")
                    && !e.source_url.starts_with("http://localhost")
                {
                    https_or_local_only = false;
                }
                warnings.push(format!("Subscription `{}` uses plaintext local lab HTTP", e.list_id));
            }
        }
        CatalogValidationSummary {
            total_subscriptions: self.entries.len(),
            enabled_subscriptions,
            https_or_local_only,
            warnings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_https_license_and_cadence_guards() {
        let mut cat = SubscriptionCatalog::default_quietframe_catalog();
        assert_eq!(cat.summarize().enabled_subscriptions, 3);

        // Plaintext external HTTP rejected
        let bad_http = SubscriptionEntry {
            list_id: "bad-http".to_string(),
            display_name: "Bad".to_string(),
            category: PolicyCategory::Ads,
            source_url: "http://external.example.com/list.txt".to_string(),
            required_license: "MIT".to_string(),
            refresh_interval_secs: 3600,
            enabled: true,
            trusted_signer_key_id: "k1".to_string(),
        };
        assert!(cat.register(bad_http).is_err());

        // Fast polling < 300s rejected
        let bad_poll = SubscriptionEntry {
            list_id: "fast-poll".to_string(),
            display_name: "Fast".to_string(),
            category: PolicyCategory::Ads,
            source_url: "http://127.0.0.1:8790/list.txt".to_string(),
            required_license: "MIT".to_string(),
            refresh_interval_secs: 30,
            enabled: true,
            trusted_signer_key_id: "k1".to_string(),
        };
        assert!(cat.register(bad_poll).is_err());
    }
}
