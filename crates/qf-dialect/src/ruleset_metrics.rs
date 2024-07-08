use crate::ast::{NetworkPattern, ParseReport};
use crate::css_parser::parse_css_selector_list;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Structural breakdown of rule complexity, modifier usage, and CSS specificity across a parsed filter list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulesetMetricsProfile {
    pub total_network_rules: usize,
    pub total_cosmetic_rules: usize,
    pub total_hosts_rules: usize,
    pub unsupported_lines: usize,
    pub exception_rules: usize,
    pub important_rules: usize,
    pub badfilter_rules: usize,
    pub regex_rules: usize,
    pub domain_anchored_rules: usize,
    pub unanchored_glob_rules: usize,
    pub third_party_scoped_rules: usize,
    pub domain_modifier_rules: usize,
    pub pattern_kind_counts: BTreeMap<String, usize>,
    pub cosmetic_max_specificity_a: u16,
    pub cosmetic_max_specificity_b: u16,
    pub avg_modifiers_per_network_rule: f64,
    pub health_grade: RulesetHealthGrade,
    pub advisories: Vec<String>,
}

/// Overall maintainability & engine-efficiency classification for an author's filter list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulesetHealthGrade {
    Optimal,
    ModerateOverhead,
    NeedsRefactoring,
}

/// Profiles a parsed filter list cleanly to expose slow pattern concentrations,
/// unscoped cosmetic rules, or regex bloat before committing rules to production.
pub fn profile_parsed_ruleset(parsed: &ParseReport) -> RulesetMetricsProfile {
    let mut pattern_kind_counts = BTreeMap::new();
    let mut exception_rules = 0usize;
    let mut important_rules = 0usize;
    let mut badfilter_rules = 0usize;
    let mut regex_rules = 0usize;
    let mut domain_anchored_rules = 0usize;
    let mut unanchored_glob_rules = 0usize;
    let mut third_party_scoped_rules = 0usize;
    let mut domain_modifier_rules = 0usize;
    let mut total_modifier_weight = 0usize;

    for nr in &parsed.network_rules {
        if nr.is_exception {
            exception_rules += 1;
        }
        if nr.modifiers.important {
            important_rules += 1;
            total_modifier_weight += 1;
        }
        if nr.modifiers.badfilter {
            badfilter_rules += 1;
            total_modifier_weight += 1;
        }
        if nr.modifiers.third_party.is_some() {
            third_party_scoped_rules += 1;
            total_modifier_weight += 1;
        }
        if !nr.modifiers.include_domains.is_empty() || !nr.modifiers.exclude_domains.is_empty() {
            domain_modifier_rules += 1;
            total_modifier_weight += 1;
        }
        if nr.modifiers.resource_types.is_some() {
            total_modifier_weight += 1;
        }

        let kind_label = match &nr.pattern {
            NetworkPattern::DomainAnchored { .. } => {
                domain_anchored_rules += 1;
                "domain_anchored"
            }
            NetworkPattern::PrefixAnchored { .. } => "prefix_anchored",
            NetworkPattern::SuffixAnchored { .. } => "suffix_anchored",
            NetworkPattern::ExactUrl { .. } => "exact_url",
            NetworkPattern::WildcardGlob { .. } => {
                unanchored_glob_rules += 1;
                "wildcard_glob"
            }
            NetworkPattern::Regex { .. } => {
                regex_rules += 1;
                "regex"
            }
        };
        *pattern_kind_counts
            .entry(kind_label.to_string())
            .or_insert(0) += 1;
    }

    let mut cosmetic_max_specificity_a = 0u16;
    let mut cosmetic_max_specificity_b = 0u16;
    let mut global_cosmetic_count = 0usize;

    for cr in &parsed.cosmetic_rules {
        if cr.include_domains.is_empty() && !cr.is_exception {
            global_cosmetic_count += 1;
        }
        if let Ok(selectors) = parse_css_selector_list(&cr.selector) {
            for sel in selectors {
                cosmetic_max_specificity_a = cosmetic_max_specificity_a.max(sel.specificity.ids);
                cosmetic_max_specificity_b =
                    cosmetic_max_specificity_b.max(sel.specificity.classes_attrs_pseudos);
            }
        }
    }

    let n_net = parsed.network_rules.len();
    let avg_modifiers_per_network_rule = if n_net == 0 {
        0.0
    } else {
        (total_modifier_weight as f64) / (n_net as f64)
    };

    let mut advisories = Vec::new();
    let slow_ratio = if n_net == 0 {
        0.0
    } else {
        ((regex_rules + unanchored_glob_rules) as f64) / (n_net as f64)
    };
    if slow_ratio > 0.25 && (regex_rules + unanchored_glob_rules) >= 2 {
        advisories.push(format!(
            "High slow-pattern share ({:.0}%): replace regex/unanchored globs with ||domain^ anchors.",
            slow_ratio * 100.0
        ));
    }
    if global_cosmetic_count > 10 {
        advisories.push(format!(
            "{global_cosmetic_count} global unscoped cosmetic rules found; add initiator domain prefixes where possible."
        ));
    }
    if !parsed.unsupported.is_empty() {
        advisories.push(format!(
            "{} lines contain unsupported modifiers or procedural selectors and will be evicted.",
            parsed.unsupported.len()
        ));
    }

    let health_grade = if !parsed.unsupported.is_empty() || slow_ratio > 0.4 {
        RulesetHealthGrade::NeedsRefactoring
    } else if !advisories.is_empty() {
        RulesetHealthGrade::ModerateOverhead
    } else {
        RulesetHealthGrade::Optimal
    };

    RulesetMetricsProfile {
        total_network_rules: n_net,
        total_cosmetic_rules: parsed.cosmetic_rules.len(),
        total_hosts_rules: parsed.hosts_rules.len(),
        unsupported_lines: parsed.unsupported.len(),
        exception_rules,
        important_rules,
        badfilter_rules,
        regex_rules,
        domain_anchored_rules,
        unanchored_glob_rules,
        third_party_scoped_rules,
        domain_modifier_rules,
        pattern_kind_counts,
        cosmetic_max_specificity_a,
        cosmetic_max_specificity_b,
        avg_modifiers_per_network_rule,
        health_grade,
        advisories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_filter_list;

    #[test]
    fn profiles_optimal_vs_needs_refactoring_lists() {
        let clean = "\
||ads.qf.test^$image,third-party
||tracker.qf.test^$script,domain=news.qf.test
news.qf.test###banner-id.promo-box
";
        let prof_clean = profile_parsed_ruleset(&parse_filter_list(clean));
        assert_eq!(prof_clean.health_grade, RulesetHealthGrade::Optimal);
        assert_eq!(prof_clean.domain_anchored_rules, 2);
        assert_eq!(prof_clean.cosmetic_max_specificity_a, 1);

        let noisy = "\
/re1[0-9]+/
*glob-slow*
news.qf.test##div:has(span)
";
        let prof_noisy = profile_parsed_ruleset(&parse_filter_list(noisy));
        assert_eq!(prof_noisy.health_grade, RulesetHealthGrade::NeedsRefactoring);
        assert!(!prof_noisy.advisories.is_empty());
    }
}
