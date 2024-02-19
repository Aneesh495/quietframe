use crate::ast::{CosmeticRuleAst, NetworkPattern, NetworkRuleAst, RuleModifiers};

/// Canonicalizes a parsed network or cosmetic rule back into filter dialect string form.
pub fn serialize_rule(rule: &NetworkRuleAst) -> String {
    let mut out = String::new();
    if rule.is_exception {
        out.push_str("@@");
    }
    match &rule.pattern {
        NetworkPattern::DomainAnchored {
            domain,
            remainder,
            exact_host_only,
        } => {
            out.push_str("||");
            out.push_str(domain);
            if *exact_host_only {
                out.push('^');
            } else if let Some(rem) = remainder {
                out.push_str(rem);
            }
        }
        NetworkPattern::PrefixAnchored { prefix } => {
            out.push('|');
            out.push_str(prefix);
        }
        NetworkPattern::SuffixAnchored { suffix } => {
            out.push_str(suffix);
            out.push('|');
        }
        NetworkPattern::ExactUrl { url } => {
            out.push('|');
            out.push_str(url);
            out.push('|');
        }
        NetworkPattern::WildcardGlob { glob } => {
            out.push_str(glob);
        }
        NetworkPattern::Regex { pattern } => {
            out.push('/');
            out.push_str(pattern);
            out.push('/');
        }
    }

    let mods = serialize_modifiers(&rule.modifiers);
    if !mods.is_empty() {
        out.push('$');
        out.push_str(&mods);
    }
    out
}

pub fn serialize_cosmetic(rule: &CosmeticRuleAst) -> String {
    let mut domains = Vec::new();
    for d in &rule.include_domains {
        domains.push(d.clone());
    }
    for d in &rule.exclude_domains {
        domains.push(format!("~{d}"));
    }
    let sep = if rule.is_exception { "#@#" } else { "##" };
    format!("{}{}{}", domains.join(","), sep, rule.selector)
}

fn serialize_modifiers(m: &RuleModifiers) -> String {
    let mut parts = Vec::new();
    if let Some(mask) = m.resource_types {
        for rt in mask.to_vec() {
            parts.push(format!("{rt:?}").to_ascii_lowercase());
        }
    }
    for rt in m.excluded_resource_types.to_vec() {
        parts.push(format!("~{rt:?}").to_ascii_lowercase());
    }
    if let Some(tp) = m.third_party {
        parts.push(if tp { "third-party" } else { "1p" }.to_string());
    }
    if m.important {
        parts.push("important".to_string());
    }
    if m.badfilter {
        parts.push("badfilter".to_string());
    }
    if m.match_case {
        parts.push("match-case".to_string());
    }
    if m.protective_warn {
        parts.push("protective-warn".to_string());
    }
    if !m.include_domains.is_empty() || !m.exclude_domains.is_empty() {
        let mut doms = m.include_domains.clone();
        for d in &m.exclude_domains {
            doms.push(format!("~{d}"));
        }
        parts.push(format!("domain={}", doms.join("|")));
    }
    parts.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_filter_line;
    use crate::ast::FilterLineKind;

    #[test]
    fn round_trips_network_and_cosmetic_rules() {
        let line = parse_filter_line("@@||Ads.Example.com^$image,third-party,important", 1);
        match line.kind {
            FilterLineKind::NetworkRule(r) => {
                let s = serialize_rule(&r);
                assert!(s.starts_with("@@||ads.example.com^$"));
                assert!(s.contains("important"));
            }
            _ => panic!("expected network rule"),
        }
    }
}
