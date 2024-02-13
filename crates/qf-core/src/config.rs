use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Current supported configuration schema version.
pub const POLICY_CONFIG_VERSION: u32 = 1;

/// Hard operational ceiling to keep memory and storage bounded well below system limits.
pub const MAX_ALLOWED_TOTAL_RULES: usize = 500_000;
pub const MAX_ALLOWED_LIST_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ALLOWED_REGEX_STATES: usize = 2048;
pub const MAX_ALLOWED_REGEX_STEPS: usize = 16_384;

/// Versioned runtime configuration validated before any policy or state mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfigV1 {
    pub schema_version: u32,
    pub max_rules_per_list: usize,
    pub max_total_rules: usize,
    pub max_list_bytes: usize,
    pub max_regex_states: usize,
    pub max_regex_steps: usize,
    pub chromium_static_rule_quota: usize,
    pub chromium_dynamic_rule_quota: usize,
    pub firefox_rule_quota: usize,
    pub safari_rule_quota: usize,
    pub dns_cache_max_entries: usize,
    pub dns_max_ttl_secs: u32,
    pub dns_min_ttl_secs: u32,
    pub dns_clock_skew_tolerance_secs: u64,
    pub temp_allowlist_default_ttl_secs: u64,
    pub protective_warning_opt_in: bool,
    pub telemetry_enabled: bool,
    pub keep_query_details_private: bool,
}

impl Default for PolicyConfigV1 {
    fn default() -> Self {
        Self {
            schema_version: POLICY_CONFIG_VERSION,
            max_rules_per_list: 150_000,
            max_total_rules: 300_000,
            max_list_bytes: 16 * 1024 * 1024,
            max_regex_states: 512,
            max_regex_steps: 4096,
            chromium_static_rule_quota: 30_000,
            chromium_dynamic_rule_quota: 5_000,
            firefox_rule_quota: 150_000,
            safari_rule_quota: 50_000,
            dns_cache_max_entries: 16_384,
            dns_max_ttl_secs: 3600,
            dns_min_ttl_secs: 15,
            dns_clock_skew_tolerance_secs: 120,
            temp_allowlist_default_ttl_secs: 900,
            protective_warning_opt_in: false,
            telemetry_enabled: false,
            keep_query_details_private: true,
        }
    }
}

impl PolicyConfigV1 {
    /// Parses JSON bytes and rejects invalid schema versions or unsafe resource bounds.
    pub fn from_json_str(raw: &str) -> QfResult<Self> {
        let cfg: Self = serde_json::from_str(raw)
            .map_err(|e| QfError::config_invalid(format!("invalid JSON configuration: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all fields before mutating any state.
    pub fn validate(&self) -> QfResult<()> {
        if self.schema_version != POLICY_CONFIG_VERSION {
            return Err(QfError::config_version(
                POLICY_CONFIG_VERSION,
                self.schema_version,
            ));
        }
        if self.max_rules_per_list == 0 || self.max_total_rules == 0 {
            return Err(QfError::config_invalid(
                "rule limits must be strictly positive",
            ));
        }
        if self.max_total_rules > MAX_ALLOWED_TOTAL_RULES {
            return Err(QfError::config_invalid(format!(
                "max_total_rules {} exceeds hard ceiling {}",
                self.max_total_rules, MAX_ALLOWED_TOTAL_RULES
            )));
        }
        if self.max_rules_per_list > self.max_total_rules {
            return Err(QfError::config_invalid(
                "max_rules_per_list cannot exceed max_total_rules",
            ));
        }
        if self.max_list_bytes == 0 || self.max_list_bytes > MAX_ALLOWED_LIST_BYTES {
            return Err(QfError::config_invalid(format!(
                "max_list_bytes {} outside allowed range 1..={}",
                self.max_list_bytes, MAX_ALLOWED_LIST_BYTES
            )));
        }
        if self.max_regex_states == 0 || self.max_regex_states > MAX_ALLOWED_REGEX_STATES {
            return Err(QfError::config_invalid(format!(
                "max_regex_states {} outside allowed range 1..={}",
                self.max_regex_states, MAX_ALLOWED_REGEX_STATES
            )));
        }
        if self.max_regex_steps == 0 || self.max_regex_steps > MAX_ALLOWED_REGEX_STEPS {
            return Err(QfError::config_invalid(format!(
                "max_regex_steps {} outside allowed range 1..={}",
                self.max_regex_steps, MAX_ALLOWED_REGEX_STEPS
            )));
        }
        if self.dns_min_ttl_secs > self.dns_max_ttl_secs {
            return Err(QfError::config_invalid(
                "dns_min_ttl_secs cannot exceed dns_max_ttl_secs",
            ));
        }
        if self.dns_cache_max_entries == 0 {
            return Err(QfError::config_invalid(
                "dns_cache_max_entries must be at least 1",
            ));
        }
        if self.temp_allowlist_default_ttl_secs == 0 {
            return Err(QfError::config_invalid(
                "temp_allowlist_default_ttl_secs must be positive",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_and_private_by_default() {
        let cfg = PolicyConfigV1::default();
        assert!(cfg.validate().is_ok());
        assert!(!cfg.telemetry_enabled);
        assert!(cfg.keep_query_details_private);
        assert!(!cfg.protective_warning_opt_in);
    }

    #[test]
    fn rejects_wrong_schema_version_and_excessive_bounds() {
        let mut bad_ver = PolicyConfigV1::default();
        bad_ver.schema_version = 2;
        assert!(bad_ver.validate().is_err());

        let mut bad_regex = PolicyConfigV1::default();
        bad_regex.max_regex_steps = MAX_ALLOWED_REGEX_STEPS + 1;
        assert!(bad_regex.validate().is_err());
    }
}
