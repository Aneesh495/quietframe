use crate::safari_cb::SafariCbBundle;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafariValidationReport {
    pub valid: bool,
    pub total_rules: usize,
    pub css_rules: usize,
    pub network_rules: usize,
    pub errors: Vec<String>,
}

/// Validates compiled Safari Content Blocker rules against Apple WebKit structural rules:
/// - `if-domain` and `unless-domain` cannot both appear in one trigger.
/// - `url-filter` must be pure ASCII and non-empty.
/// - `css-display-none` actions must include a non-empty selector.
pub fn validate_safari_bundle(bundle: &SafariCbBundle, max_rules: usize) -> SafariValidationReport {
    let mut errors = Vec::new();
    let mut css_rules = 0usize;
    let mut network_rules = 0usize;

    if bundle.rules.len() > max_rules {
        errors.push(format!(
            "rule count {} exceeds Safari Content Blocker quota {}",
            bundle.rules.len(),
            max_rules
        ));
    }

    for (idx, rule) in bundle.rules.iter().enumerate() {
        if rule.trigger.url_filter.is_empty() || !rule.trigger.url_filter.is_ascii() {
            errors.push(format!("rule #{idx} url-filter must be non-empty ASCII"));
        }
        if rule.trigger.if_domain.is_some() && rule.trigger.unless_domain.is_some() {
            errors.push(format!(
                "rule #{idx} sets both if-domain and unless-domain (forbidden by WebKit spec)"
            ));
        }
        match rule.action.action_type.as_str() {
            "css-display-none" => {
                css_rules += 1;
                if rule
                    .action
                    .selector
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errors.push(format!("rule #{idx} css-display-none missing selector"));
                }
            }
            "block" | "ignore-previous-rules" | "block-cookies" | "make-https" => {
                network_rules += 1;
            }
            other => {
                errors.push(format!("rule #{idx} unknown Safari action type '{other}'"));
            }
        }
    }

    SafariValidationReport {
        valid: errors.is_empty(),
        total_rules: bundle.rules.len(),
        css_rules,
        network_rules,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safari_cb::translate_to_safari_cb;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn validates_compiled_safari_bundle() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");
        let saf = translate_to_safari_cb(&policy, &cfg, false);
        let rep = validate_safari_bundle(&saf, cfg.safari_rule_quota);
        assert!(rep.valid, "safari errors: {:?}", rep.errors);
        assert!(rep.css_rules > 0);
        assert!(rep.network_rules > 0);
    }
}
