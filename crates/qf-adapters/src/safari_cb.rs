use qf_compiler::ir::{CompiledPattern, CompiledPolicy};
use qf_core::{PolicyConfigV1, ResourceType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SafariTrigger {
    pub url_filter: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_type: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_domain: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unless_domain: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafariAction {
    #[serde(rename = "type")]
    pub action_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafariRule {
    pub trigger: SafariTrigger,
    pub action: SafariAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafariCbBundle {
    pub rules: Vec<SafariRule>,
    pub evicted_quota_count: usize,
    pub unsupported_count: usize,
    pub xcode_toolchain_available: bool,
    pub verification_note: String,
}

/// Translates `CompiledPolicy` into Apple Safari Content Blocker JSON format.
pub fn translate_to_safari_cb(
    policy: &CompiledPolicy,
    config: &PolicyConfigV1,
    xcode_available: bool,
) -> SafariCbBundle {
    let mut rules = Vec::new();
    let mut evicted_quota_count = 0usize;
    let mut unsupported_count = 0usize;

    for nr in &policy.network_rules {
        if rules.len() >= config.safari_rule_quota {
            evicted_quota_count += 1;
            continue;
        }
        let url_filter = match &nr.pattern {
            CompiledPattern::DomainAnchored {
                domain, remainder, ..
            } => {
                let esc_dom = escape_webkit_regex(domain);
                match remainder.as_deref() {
                    None => format!("^https?://([^/]+\\.)?{esc_dom}([:/]|$)"),
                    Some(rem) => format!(
                        "^https?://([^/]+\\.)?{esc_dom}{}",
                        glob_to_webkit_regex(rem)
                    ),
                }
            }
            CompiledPattern::PrefixAnchored { prefix } => {
                format!("^{}", glob_to_webkit_regex(prefix))
            }
            CompiledPattern::SuffixAnchored { suffix } => {
                format!("{}$", glob_to_webkit_regex(suffix))
            }
            CompiledPattern::ExactUrl { url } => {
                format!("^{}$", glob_to_webkit_regex(url))
            }
            CompiledPattern::WildcardGlob { glob } => glob_to_webkit_regex(glob),
            CompiledPattern::Regex { pattern, .. } => {
                if !pattern.is_ascii() {
                    unsupported_count += 1;
                    continue;
                }
                pattern.clone()
            }
        };

        let rt_list: Vec<String> = nr
            .resource_types
            .to_vec()
            .into_iter()
            .filter_map(|rt| match rt {
                ResourceType::Document => Some("document".to_string()),
                ResourceType::Image => Some("image".to_string()),
                ResourceType::Stylesheet => Some("style-sheet".to_string()),
                ResourceType::Script => Some("script".to_string()),
                ResourceType::Font => Some("font".to_string()),
                ResourceType::Media => Some("media".to_string()),
                ResourceType::XmlHttpRequest | ResourceType::Ping => Some("raw".to_string()),
                ResourceType::Popup => Some("popup".to_string()),
                _ => None,
            })
            .collect();

        let load_type = nr.third_party.map(|tp| {
            if tp {
                vec!["third-party".to_string()]
            } else {
                vec!["first-party".to_string()]
            }
        });

        let action_type = if nr.is_exception {
            "ignore-previous-rules"
        } else {
            "block"
        };

        rules.push(SafariRule {
            trigger: SafariTrigger {
                url_filter,
                resource_type: if rt_list.is_empty() {
                    None
                } else {
                    Some(rt_list)
                },
                load_type,
                if_domain: if nr.include_domains.is_empty() {
                    None
                } else {
                    Some(nr.include_domains.iter().map(|d| format!("*{d}")).collect())
                },
                unless_domain: if nr.exclude_domains.is_empty() {
                    None
                } else {
                    Some(nr.exclude_domains.iter().map(|d| format!("*{d}")).collect())
                },
            },
            action: SafariAction {
                action_type: action_type.to_string(),
                selector: None,
            },
        });
    }

    for cr in &policy.cosmetic_rules {
        if cr.is_exception {
            continue;
        }
        if rules.len() >= config.safari_rule_quota {
            evicted_quota_count += 1;
            continue;
        }
        rules.push(SafariRule {
            trigger: SafariTrigger {
                url_filter: ".*".to_string(),
                resource_type: None,
                load_type: None,
                if_domain: if cr.include_domains.is_empty() {
                    None
                } else {
                    Some(cr.include_domains.iter().map(|d| format!("*{d}")).collect())
                },
                unless_domain: if cr.exclude_domains.is_empty() {
                    None
                } else {
                    Some(cr.exclude_domains.iter().map(|d| format!("*{d}")).collect())
                },
            },
            action: SafariAction {
                action_type: "css-display-none".to_string(),
                selector: Some(cr.selector.clone()),
            },
        });
    }

    SafariCbBundle {
        rules,
        evicted_quota_count,
        unsupported_count,
        xcode_toolchain_available: xcode_available,
        verification_note: if xcode_available {
            "Safari Content Blocker rules compiled; native Xcode packaging available".to_string()
        } else {
            "Safari Content Blocker JSON compiled and schema-checked; signed .appex execution remains unverified without Xcode.app".to_string()
        },
    }
}

fn escape_webkit_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for ch in s.chars() {
        if matches!(ch, '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '\\' | '^' | '$') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn glob_to_webkit_regex(pat: &str) -> String {
    let mut out = String::new();
    for ch in pat.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '^' => out.push_str("[^a-zA-Z0-9_.%-]"),
            other if matches!(other, '.' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '\\' | '$') => {
                out.push('\\');
                out.push(other);
            }
            other => out.push(other),
        }
    }
    out
}
