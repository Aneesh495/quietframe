use qf_core::url::CanonicalUrl;
use qf_core::{PolicyConfigV1, QfResult};
use serde::{Deserialize, Serialize};

/// Explicit privacy controls for protective warnings and local telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacySettings {
    pub protective_warning_opt_in: bool,
    pub telemetry_enabled: bool,
    pub keep_query_details_private: bool,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self {
            protective_warning_opt_in: false,
            telemetry_enabled: false,
            keep_query_details_private: true,
        }
    }
}

impl PrivacySettings {
    pub fn from_config(cfg: &PolicyConfigV1) -> Self {
        Self {
            protective_warning_opt_in: cfg.protective_warning_opt_in,
            telemetry_enabled: cfg.telemetry_enabled,
            keep_query_details_private: cfg.keep_query_details_private,
        }
    }
}

/// Redacts query parameters and credentials from URLs before storing or displaying local traces.
pub fn redact_url_for_audit(raw_url: &str, settings: &PrivacySettings) -> QfResult<String> {
    let parsed = CanonicalUrl::parse(raw_url)?;
    if settings.keep_query_details_private {
        Ok(parsed.redacted_origin())
    } else {
        Ok(parsed.redacted_path_only())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_keep_query_details_private_and_telemetry_off() {
        let settings = PrivacySettings::default();
        assert!(!settings.telemetry_enabled);
        assert!(!settings.protective_warning_opt_in);
        assert!(settings.keep_query_details_private);
        let redacted =
            redact_url_for_audit("https://malvertising-sim.qf.test/click?token=abc&user=42", &settings)
                .expect("redact");
        assert_eq!(redacted, "https://malvertising-sim.qf.test");
        assert!(!redacted.contains("token"));
    }
}
