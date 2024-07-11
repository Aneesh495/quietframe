use crate::firefox_ext::FirefoxRuleBundle;
use qf_compiler::ir::{CompiledPattern, CompiledPolicy};
use qf_core::{PolicyConfigV1, ResourceType};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Serialized compact lookup index shipped directly to Firefox `background.js` so `webRequestBlocking`
/// avoids linear scanning on hot page loads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirefoxFastLookupBundle {
    pub schema_version: u32,
    pub policy_sha256: String,
    pub block_by_domain: BTreeMap<String, Vec<FirefoxCompactRule>>,
    pub allow_by_domain: BTreeMap<String, Vec<FirefoxCompactRule>>,
    pub generic_rules: Vec<FirefoxCompactRule>,
    pub cosmetic_by_domain: BTreeMap<String, Vec<String>>,
    pub global_cosmetic: Vec<String>,
    pub total_indexed_network_rules: usize,
    pub evicted_quota_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirefoxCompactRule {
    pub rule_id: String,
    pub list_id: String,
    pub important: bool,
    pub protective_warn: bool,
    pub third_party: Option<bool>,
    pub pattern_kind: String,
    pub needle: String,
    pub remainder: Option<String>,
    pub resource_types: Vec<String>,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
}

/// Compiles `CompiledPolicy` into an indexed domain-bucketed payload tailored for Firefox
/// `webRequest.onBeforeRequest` synchronous evaluation.
pub fn compile_firefox_fast_lookup(
    policy: &CompiledPolicy,
    config: &PolicyConfigV1,
    base_bundle: &FirefoxRuleBundle,
) -> FirefoxFastLookupBundle {
    let mut block_by_domain: BTreeMap<String, Vec<FirefoxCompactRule>> = BTreeMap::new();
    let mut allow_by_domain: BTreeMap<String, Vec<FirefoxCompactRule>> = BTreeMap::new();
    let mut generic_rules = Vec::new();
    let mut total_indexed_network_rules = 0usize;

    for nr in &base_bundle.network_rules {
        let rt_strs: Vec<String> = nr
            .resource_types
            .to_vec()
            .into_iter()
            .map(map_rt_to_firefox_str)
            .collect();

        let (pattern_kind, needle, remainder, domain_key) = match &nr.pattern {
            CompiledPattern::DomainAnchored {
                domain, remainder, ..
            } => (
                "domain_anchored".to_string(),
                domain.to_ascii_lowercase(),
                remainder.clone(),
                Some(domain.to_ascii_lowercase()),
            ),
            CompiledPattern::PrefixAnchored { prefix } => (
                "prefix_anchored".to_string(),
                prefix.clone(),
                None,
                None,
            ),
            CompiledPattern::SuffixAnchored { suffix } => (
                "suffix_anchored".to_string(),
                suffix.clone(),
                None,
                None,
            ),
            CompiledPattern::ExactUrl { url } => {
                ("exact_url".to_string(), url.clone(), None, None)
            }
            CompiledPattern::WildcardGlob { glob } => (
                "wildcard_glob".to_string(),
                glob.clone(),
                None,
                None,
            ),
            CompiledPattern::Regex { pattern, .. } => (
                "regex".to_string(),
                pattern.clone(),
                None,
                None,
            ),
        };

        let compact = FirefoxCompactRule {
            rule_id: nr.rule_id.clone(),
            list_id: nr.list_id.clone(),
            important: nr.important,
            protective_warn: nr.protective_warn,
            third_party: nr.third_party,
            pattern_kind,
            needle,
            remainder,
            resource_types: rt_strs,
            include_domains: nr.include_domains.clone(),
            exclude_domains: nr.exclude_domains.clone(),
        };

        total_indexed_network_rules += 1;
        if let Some(dom) = domain_key {
            if nr.is_exception {
                allow_by_domain.entry(dom).or_default().push(compact);
            } else {
                block_by_domain.entry(dom).or_default().push(compact);
            }
        } else {
            generic_rules.push(compact);
        }
    }

    let mut cosmetic_by_domain: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut global_cosmetic = Vec::new();
    for cr in &policy.cosmetic_rules {
        if cr.is_exception {
            continue;
        }
        if cr.include_domains.is_empty() {
            global_cosmetic.push(cr.selector.clone());
        } else {
            for dom in &cr.include_domains {
                cosmetic_by_domain
                    .entry(dom.to_ascii_lowercase())
                    .or_default()
                    .push(cr.selector.clone());
            }
        }
    }

    let _ = config.firefox_rule_quota;
    FirefoxFastLookupBundle {
        schema_version: 1,
        policy_sha256: policy.policy_sha256.clone(),
        block_by_domain,
        allow_by_domain,
        generic_rules,
        cosmetic_by_domain,
        global_cosmetic,
        total_indexed_network_rules,
        evicted_quota_count: base_bundle.evicted_count,
    }
}

fn map_rt_to_firefox_str(rt: ResourceType) -> String {
    match rt {
        ResourceType::Document => "main_frame",
        ResourceType::Subdocument => "sub_frame",
        ResourceType::Script => "script",
        ResourceType::Stylesheet => "stylesheet",
        ResourceType::Image => "image",
        ResourceType::Font => "font",
        ResourceType::XmlHttpRequest => "xmlhttprequest",
        ResourceType::Media => "media",
        ResourceType::WebSocket => "websocket",
        ResourceType::Ping => "ping",
        ResourceType::Object => "object",
        ResourceType::Popup => "main_frame",
        ResourceType::Other => "other",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firefox_ext::translate_to_firefox_bundle;
    use qf_compiler::compile_lists;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn builds_domain_bucketed_firefox_lookup_table() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");
        let base = translate_to_firefox_bundle(&policy, &cfg);
        let fast = compile_firefox_fast_lookup(&policy, &cfg, &base);
        assert_eq!(fast.total_indexed_network_rules, base.network_rules.len());
        assert!(!fast.block_by_domain.is_empty());
        assert!(!fast.global_cosmetic.is_empty() || !fast.cosmetic_by_domain.is_empty());
    }
}
