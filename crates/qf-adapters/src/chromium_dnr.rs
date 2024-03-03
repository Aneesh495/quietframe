use qf_compiler::ir::{CompiledPattern, CompiledPolicy};
use qf_core::{PolicyConfigV1, ResourceType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnrAction {
    #[serde(rename = "type")]
    pub action_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnrCondition {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regex_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_url_filter_case_sensitive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_initiator_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_types: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnrRule {
    pub id: usize,
    pub priority: u32,
    pub action: DnrAction,
    pub condition: DnrCondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromiumTranslationDiagnostic {
    pub rule_id: String,
    pub raw_rule: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromiumDnrBundle {
    pub static_rules: Vec<DnrRule>,
    pub dynamic_rules: Vec<DnrRule>,
    pub cosmetic_selectors_by_domain: Vec<(String, Vec<String>)>,
    pub global_cosmetic_selectors: Vec<String>,
    pub evicted_quota_rules: Vec<ChromiumTranslationDiagnostic>,
    pub unsupported_rules: Vec<ChromiumTranslationDiagnostic>,
    pub static_quota: usize,
    pub dynamic_quota: usize,
}

/// Translates `CompiledPolicy` into Chromium MV3 `declarativeNetRequest` static/dynamic rulesets.
pub fn translate_to_chromium_dnr(
    policy: &CompiledPolicy,
    config: &PolicyConfigV1,
) -> ChromiumDnrBundle {
    let mut static_rules = Vec::new();
    let mut evicted_quota_rules = Vec::new();
    let mut unsupported_rules = Vec::new();

    for rule in &policy.network_rules {
        // DNR rule priority mapping: important exceptions > important blocks > exceptions > blocks
        let priority: u32 = match (rule.is_exception, rule.important) {
            (true, true) => 400,
            (false, true) => 300,
            (true, false) => 200,
            (false, false) => 100,
        };

        let action_type = if rule.is_exception { "allow" } else { "block" }.to_string();

        let (url_filter, regex_filter) = match &rule.pattern {
            CompiledPattern::DomainAnchored {
                domain,
                remainder,
                exact_host_only,
            } => {
                let uf = if *exact_host_only {
                    format!("||{domain}^")
                } else if let Some(rem) = remainder {
                    format!("||{domain}{rem}")
                } else {
                    format!("||{domain}")
                };
                (Some(uf), None)
            }
            CompiledPattern::PrefixAnchored { prefix } => (Some(format!("|{prefix}")), None),
            CompiledPattern::SuffixAnchored { suffix } => (Some(format!("{suffix}|")), None),
            CompiledPattern::ExactUrl { url } => (Some(format!("|{url}|")), None),
            CompiledPattern::WildcardGlob { glob } => (Some(glob.clone()), None),
            CompiledPattern::Regex { pattern, .. } => {
                if !pattern.is_ascii() {
                    unsupported_rules.push(ChromiumTranslationDiagnostic {
                        rule_id: rule.rule_id.clone(),
                        raw_rule: rule.raw.clone(),
                        reason: "Chromium DNR regexFilter requires ASCII-only RE2 pattern".to_string(),
                    });
                    continue;
                }
                (None, Some(pattern.clone()))
            }
        };

        let mut rt_strings: Vec<String> = rule
            .resource_types
            .to_vec()
            .into_iter()
            .filter(|rt| *rt != ResourceType::Popup)
            .map(|rt| rt.as_chromium_dnr_str().to_string())
            .collect();
        rt_strings.sort();
        rt_strings.dedup();

        if rt_strings.is_empty() && !rule.resource_types.contains(ResourceType::Popup) {
            unsupported_rules.push(ChromiumTranslationDiagnostic {
                rule_id: rule.rule_id.clone(),
                raw_rule: rule.raw.clone(),
                reason: "no Chromium DNR-compatible resource types remaining".to_string(),
            });
            continue;
        }
        if rt_strings.is_empty() {
            rt_strings.push("main_frame".to_string());
        }

        if static_rules.len() >= config.chromium_static_rule_quota {
            evicted_quota_rules.push(ChromiumTranslationDiagnostic {
                rule_id: rule.rule_id.clone(),
                raw_rule: rule.raw.clone(),
                reason: format!(
                    "evicted due to Chromium static DNR quota ({})",
                    config.chromium_static_rule_quota
                ),
            });
            continue;
        }

        let dnr_id = static_rules.len() + 1;
        static_rules.push(DnrRule {
            id: dnr_id,
            priority,
            action: DnrAction { action_type },
            condition: DnrCondition {
                url_filter,
                regex_filter,
                is_url_filter_case_sensitive: Some(rule.match_case),
                domain_type: rule.third_party.map(|tp| {
                    if tp {
                        "thirdParty".to_string()
                    } else {
                        "firstParty".to_string()
                    }
                }),
                initiator_domains: if rule.include_domains.is_empty() {
                    None
                } else {
                    Some(rule.include_domains.clone())
                },
                excluded_initiator_domains: if rule.exclude_domains.is_empty() {
                    None
                } else {
                    Some(rule.exclude_domains.clone())
                },
                resource_types: Some(rt_strings),
            },
        });
    }

    let mut global_cosmetic_selectors = Vec::new();
    let mut by_dom: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for cr in &policy.cosmetic_rules {
        if cr.is_exception {
            continue;
        }
        if cr.include_domains.is_empty() {
            global_cosmetic_selectors.push(cr.selector.clone());
        } else {
            for d in &cr.include_domains {
                by_dom.entry(d.clone()).or_default().push(cr.selector.clone());
            }
        }
    }

    ChromiumDnrBundle {
        static_rules,
        dynamic_rules: Vec::new(),
        cosmetic_selectors_by_domain: by_dom.into_iter().collect(),
        global_cosmetic_selectors,
        evicted_quota_rules,
        unsupported_rules,
        static_quota: config.chromium_static_rule_quota,
        dynamic_quota: config.chromium_dynamic_rule_quota,
    }
}
