use qf_compiler::ir::{CompiledCosmeticRule, CompiledNetworkRule, CompiledPolicy};
use qf_core::PolicyConfigV1;
use serde::{Deserialize, Serialize};

/// Firefox WebExtension bundle (supports MV2 webRequestBlocking and MV3 declarativeNetRequest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirefoxRuleBundle {
    pub schema_version: u32,
    pub policy_sha256: String,
    pub network_rules: Vec<CompiledNetworkRule>,
    pub cosmetic_rules: Vec<CompiledCosmeticRule>,
    pub evicted_count: usize,
    pub quota: usize,
}

/// Translates `CompiledPolicy` into Firefox WebExtension runtime payload enforcing `firefox_rule_quota`.
pub fn translate_to_firefox_bundle(
    policy: &CompiledPolicy,
    config: &PolicyConfigV1,
) -> FirefoxRuleBundle {
    let take = policy.network_rules.len().min(config.firefox_rule_quota);
    let evicted_count = policy.network_rules.len().saturating_sub(take);

    FirefoxRuleBundle {
        schema_version: 1,
        policy_sha256: policy.policy_sha256.clone(),
        network_rules: policy.network_rules[..take].to_vec(),
        cosmetic_rules: policy.cosmetic_rules.clone(),
        evicted_count,
        quota: config.firefox_rule_quota,
    }
}
