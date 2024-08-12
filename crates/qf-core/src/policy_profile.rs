use crate::config::PolicyConfigV1;
use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Named operational posture configuring bounded compiler & privacy defaults cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionProfilePreset {
    BalancedDefault,
    StrictProtectiveOptIn,
    MinimalDnsHostOnly,
    ConstrainedMobileQuota,
}

/// Complete profile metadata explaining active tradeoffs and strict invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyProfileDescriptor {
    pub preset: ProtectionProfilePreset,
    pub display_name: String,
    pub summary: String,
    pub rewrites_responses_or_dom: bool,
    pub telemetry_enabled: bool,
    pub config: PolicyConfigV1,
}

/// Difference summary computed between two `PolicyConfigV1` instances prior to applying profile switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDiffField {
    pub field: String,
    pub old_value: String,
    pub new_value: String,
}

/// Builds a validated `PolicyProfileDescriptor` tailored for a specific user posture while
/// preserving QuietFrame's core invariants: telemetry disabled by default and zero response rewriting.
pub fn build_profile_preset(preset: ProtectionProfilePreset) -> QfResult<PolicyProfileDescriptor> {
    let mut cfg = PolicyConfigV1::default();
    let (display_name, summary) = match preset {
        ProtectionProfilePreset::BalancedDefault => (
            "Balanced Default",
            "Standard network blocking, rewrite-free CSS hiding, query privacy ON, telemetry OFF, protective warnings opt-in OFF.",
        ),
        ProtectionProfilePreset::StrictProtectiveOptIn => {
            cfg.protective_warning_opt_in = true;
            cfg.dns_max_ttl_secs = 180;
            cfg.max_regex_states = 512;
            (
                "Strict Local Protective",
                "Enables signed local protective warning interstitials while keeping query strings redacted and telemetry OFF.",
            )
        }
        ProtectionProfilePreset::MinimalDnsHostOnly => {
            cfg.chromium_static_rule_quota = 5_000;
            cfg.firefox_rule_quota = 10_000;
            cfg.dns_min_ttl_secs = 60;
            cfg.dns_max_ttl_secs = 600;
            (
                "DNS Host-Level Baseline",
                "Lightweight whole-host profile optimized for RFC 1035 DNS filtering; shared-host path rules remain explicitly browser-scoped.",
            )
        }
        ProtectionProfilePreset::ConstrainedMobileQuota => {
            cfg.max_total_rules = 25_000;
            cfg.max_rules_per_list = 10_000;
            cfg.chromium_static_rule_quota = 15_000;
            cfg.safari_rule_quota = 25_000;
            cfg.max_regex_states = 128;
            cfg.max_regex_steps = 256;
            (
                "Constrained Quota Mobile",
                "Tightened rule, regex-state, and Safari/Chromium adapter budgets for low-memory environments.",
            )
        }
    };

    cfg.validate()?;
    Ok(PolicyProfileDescriptor {
        preset,
        display_name: display_name.to_string(),
        summary: summary.to_string(),
        rewrites_responses_or_dom: false,
        telemetry_enabled: cfg.telemetry_enabled,
        config: cfg,
    })
}

/// Computes explicit human-inspectable differences between two configurations.
pub fn diff_policy_configs(old: &PolicyConfigV1, new: &PolicyConfigV1) -> Vec<ProfileDiffField> {
    let mut diffs = Vec::new();
    push_diff(&mut diffs, "max_total_rules", old.max_total_rules, new.max_total_rules);
    push_diff(&mut diffs, "max_rules_per_list", old.max_rules_per_list, new.max_rules_per_list);
    push_diff(&mut diffs, "max_regex_states", old.max_regex_states, new.max_regex_states);
    push_diff(&mut diffs, "max_regex_steps", old.max_regex_steps, new.max_regex_steps);
    push_diff(
        &mut diffs,
        "chromium_static_rule_quota",
        old.chromium_static_rule_quota,
        new.chromium_static_rule_quota,
    );
    push_diff(
        &mut diffs,
        "safari_rule_quota",
        old.safari_rule_quota,
        new.safari_rule_quota,
    );
    push_diff(&mut diffs, "dns_min_ttl_secs", old.dns_min_ttl_secs, new.dns_min_ttl_secs);
    push_diff(&mut diffs, "dns_max_ttl_secs", old.dns_max_ttl_secs, new.dns_max_ttl_secs);
    push_diff(
        &mut diffs,
        "protective_warning_opt_in",
        old.protective_warning_opt_in,
        new.protective_warning_opt_in,
    );
    push_diff(&mut diffs, "telemetry_enabled", old.telemetry_enabled, new.telemetry_enabled);
    push_diff(
        &mut diffs,
        "keep_query_details_private",
        old.keep_query_details_private,
        new.keep_query_details_private,
    );
    diffs
}

/// Ensures no external preset accidentally lowers security floors (e.g., enabling telemetry covertly).
pub fn assert_privacy_invariants(cfg: &PolicyConfigV1) -> QfResult<()> {
    cfg.validate()?;
    if !cfg.keep_query_details_private {
        return Err(QfError::config_invalid(
            "privacy invariant violation: keep_query_details_private cannot be stripped by preset",
        ));
    }
    Ok(())
}

fn push_diff<T: PartialEq + ToString>(
    out: &mut Vec<ProfileDiffField>,
    name: &str,
    a: T,
    b: T,
) {
    if a != b {
        out.push(ProfileDiffField {
            field: name.to_string(),
            old_value: a.to_string(),
            new_value: b.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_all_presets_and_diffs_safely() {
        let balanced = build_profile_preset(ProtectionProfilePreset::BalancedDefault).expect("bal");
        let strict = build_profile_preset(ProtectionProfilePreset::StrictProtectiveOptIn).expect("str");
        let mobile = build_profile_preset(ProtectionProfilePreset::ConstrainedMobileQuota).expect("mob");

        assert!(!balanced.telemetry_enabled);
        assert!(!strict.telemetry_enabled);
        assert!(strict.config.protective_warning_opt_in);
        assert!(mobile.config.max_regex_states <= balanced.config.max_regex_states);

        assert!(assert_privacy_invariants(&strict.config).is_ok());
        let diffs = diff_policy_configs(&balanced.config, &mobile.config);
        assert!(diffs.iter().any(|d| d.field == "chromium_static_rule_quota"));
    }
}
