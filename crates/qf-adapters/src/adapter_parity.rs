use crate::chromium_dnr::translate_to_chromium_dnr;
use crate::firefox_ext::translate_to_firefox_bundle;
use crate::safari_cb::translate_to_safari_cb;
use qf_compiler::ir::CompiledPolicy;
use qf_core::{PolicyConfigV1, TargetPlatform};
use serde::{Deserialize, Serialize};

/// Translation fidelity breakdown for a single browser engine target against `CompiledPolicy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlatformTranslationMetrics {
    pub platform: TargetPlatform,
    pub source_network_rules: usize,
    pub translated_network_rules: usize,
    pub source_cosmetic_rules: usize,
    pub translated_cosmetic_rules: usize,
    pub evicted_by_quota: usize,
    pub unsupported_by_platform: usize,
    pub translation_coverage_ratio: f64,
    pub runtime_verified_on_host: bool,
    pub limitation_note: String,
}

/// Complete cross-platform parity report comparing Chromium MV3, Firefox WebExt, and Safari Content Blocker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterParityReport {
    pub policy_sha256: String,
    pub source_network_rules: usize,
    pub source_cosmetic_rules: usize,
    pub platforms: Vec<PlatformTranslationMetrics>,
    pub all_targets_within_quotas: bool,
}

/// Computes normalized translation coverage, quota evictions, and platform limitation metrics
/// across Chromium MV3, Firefox WebExtension, and Safari Content Blocker adapters.
pub fn analyze_adapter_parity(
    policy: &CompiledPolicy,
    config: &PolicyConfigV1,
    xcode_available: bool,
    chromium_verified: bool,
    firefox_verified: bool,
) -> AdapterParityReport {
    let dnr = translate_to_chromium_dnr(policy, config);
    let ff = translate_to_firefox_bundle(policy, config);
    let safari = translate_to_safari_cb(policy, config, xcode_available);

    let src_net = policy.network_rules.len();
    let src_cos = policy.cosmetic_rules.len();

    let dnr_cosmetic_count: usize = dnr
        .cosmetic_selectors_by_domain
        .iter()
        .map(|(_, v)| v.len())
        .sum::<usize>()
        + dnr.global_cosmetic_selectors.len();

    let safari_cosmetic_count = safari
        .rules
        .iter()
        .filter(|r| r.action.action_type == "css-display-none")
        .count();
    let safari_network_count = safari.rules.len().saturating_sub(safari_cosmetic_count);

    let cov = |num: usize, den: usize| -> f64 {
        if den == 0 {
            1.0
        } else {
            ((num as f64) / (den as f64)).min(1.0)
        }
    };

    let platforms = vec![
        PlatformTranslationMetrics {
            platform: TargetPlatform::ChromiumMv3,
            source_network_rules: src_net,
            translated_network_rules: dnr.static_rules.len() + dnr.dynamic_rules.len(),
            source_cosmetic_rules: src_cos,
            translated_cosmetic_rules: dnr_cosmetic_count,
            evicted_by_quota: dnr.evicted_quota_rules.len(),
            unsupported_by_platform: dnr.unsupported_rules.len(),
            translation_coverage_ratio: cov(
                dnr.static_rules.len() + dnr.dynamic_rules.len(),
                src_net,
            ),
            runtime_verified_on_host: chromium_verified,
            limitation_note: "MV3 declarativeNetRequest static quota and regexFilter limits enforced; cosmetic rules delivered via content_scripts.".to_string(),
        },
        PlatformTranslationMetrics {
            platform: TargetPlatform::FirefoxWebExt,
            source_network_rules: src_net,
            translated_network_rules: ff.network_rules.len(),
            source_cosmetic_rules: src_cos,
            translated_cosmetic_rules: ff.cosmetic_rules.len(),
            evicted_by_quota: ff.evicted_count,
            unsupported_by_platform: 0,
            translation_coverage_ratio: cov(ff.network_rules.len(), src_net),
            runtime_verified_on_host: firefox_verified,
            limitation_note: "Firefox webRequestBlocking supports synchronous full-pattern evaluation and response cancellation.".to_string(),
        },
        PlatformTranslationMetrics {
            platform: TargetPlatform::SafariContentBlocker,
            source_network_rules: src_net,
            translated_network_rules: safari_network_count,
            source_cosmetic_rules: src_cos,
            translated_cosmetic_rules: safari_cosmetic_count,
            evicted_by_quota: safari.evicted_quota_count,
            unsupported_by_platform: safari.unsupported_count,
            translation_coverage_ratio: cov(safari_network_count, src_net),
            runtime_verified_on_host: false,
            limitation_note: if xcode_available {
                "Safari Content Blocker ruleset generated; runtime requires signed Safari .appex execution.".to_string()
            } else {
                "Safari Content Blocker JSON validated cleanly; live runtime marked unverified because Xcode.app / safari-web-extension-converter is absent on this host.".to_string()
            },
        },
    ];

    let all_targets_within_quotas = dnr.static_rules.len() <= config.chromium_static_rule_quota
        && dnr.dynamic_rules.len() <= config.chromium_dynamic_rule_quota
        && ff.network_rules.len() <= config.firefox_rule_quota
        && safari.rules.len() <= config.safari_rule_quota;

    AdapterParityReport {
        policy_sha256: policy.policy_sha256.clone(),
        source_network_rules: src_net,
        source_cosmetic_rules: src_cos,
        platforms,
        all_targets_within_quotas,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn computes_cross_platform_parity_with_honest_safari_flag() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let rep = analyze_adapter_parity(&policy, &cfg, false, true, true);
        assert!(rep.all_targets_within_quotas);
        assert_eq!(rep.platforms.len(), 3);
        let safari_row = rep
            .platforms
            .iter()
            .find(|p| p.platform == TargetPlatform::SafariContentBlocker)
            .unwrap();
        assert!(!safari_row.runtime_verified_on_host);
        assert!(safari_row.limitation_note.contains("Xcode.app"));
    }
}
