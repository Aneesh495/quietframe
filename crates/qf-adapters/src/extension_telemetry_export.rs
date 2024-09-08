use crate::chromium_dnr::ChromiumDnrBundle;
use crate::firefox_ext::FirefoxRuleBundle;
use crate::safari_cb::SafariCbBundle;
use qf_core::crypto::sha256_hex;
use qf_core::{PolicyConfigV1, QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Privacy-checked cross-browser bundle diagnostic export (query-free, zero user PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionBundleSummaryExport {
    pub schema_version: u32,
    pub telemetry_enabled_in_config: bool,
    pub query_details_kept_private: bool,
    pub chromium_static_rules: usize,
    pub chromium_dynamic_rules: usize,
    pub chromium_evicted_rules: usize,
    pub firefox_network_rules: usize,
    pub firefox_cosmetic_rules: usize,
    pub safari_compiled_rules: usize,
    pub safari_runtime_verified: bool,
    pub bundle_fingerprint_sha256: String,
}

/// Builds a sanitized cross-browser build summary export verifying that privacy config invariants
/// hold (`keep_query_details_private = true`) before writing diagnostics for operators.
pub fn build_extension_summary_export(
    config: &PolicyConfigV1,
    chromium: &ChromiumDnrBundle,
    firefox: &FirefoxRuleBundle,
    safari: &SafariCbBundle,
) -> QfResult<ExtensionBundleSummaryExport> {
    if !config.keep_query_details_private {
        return Err(QfError::config_invalid(
            "cannot export extension diagnostics with keep_query_details_private disabled",
        ));
    }

    let payload = format!(
        "QF-EXT-SUMMARY|{}|{}|{}|{}",
        firefox.policy_sha256,
        chromium.static_rules.len(),
        firefox.network_rules.len(),
        safari.rules.len()
    );

    Ok(ExtensionBundleSummaryExport {
        schema_version: 1,
        telemetry_enabled_in_config: config.telemetry_enabled,
        query_details_kept_private: config.keep_query_details_private,
        chromium_static_rules: chromium.static_rules.len(),
        chromium_dynamic_rules: chromium.dynamic_rules.len(),
        chromium_evicted_rules: chromium.evicted_quota_rules.len(),
        firefox_network_rules: firefox.network_rules.len(),
        firefox_cosmetic_rules: firefox.cosmetic_rules.len(),
        safari_compiled_rules: safari.rules.len(),
        safari_runtime_verified: false,
        bundle_fingerprint_sha256: sha256_hex(payload.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{translate_to_chromium_dnr, translate_to_firefox_bundle, translate_to_safari_cb};
    use qf_compiler::compile_lists;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn builds_privacy_safe_cross_browser_summary_export() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let dnr = translate_to_chromium_dnr(&policy, &cfg);
        let ff = translate_to_firefox_bundle(&policy, &cfg);
        let saf = translate_to_safari_cb(&policy, &cfg, false);

        let exp = build_extension_summary_export(&cfg, &dnr, &ff, &saf).expect("export");
        assert!(!exp.telemetry_enabled_in_config);
        assert!(exp.query_details_kept_private);
        assert!(!exp.safari_runtime_verified);
        assert_eq!(exp.bundle_fingerprint_sha256.len(), 64);
    }
}
