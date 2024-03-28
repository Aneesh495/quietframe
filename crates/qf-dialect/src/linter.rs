use crate::ast::{CosmeticRuleAst, NetworkPattern, NetworkRuleAst, ParseReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Note,
    Warning,
    HighRisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintRuleCode {
    OverlyBroadWildcard,
    ImportantOveruse,
    RedundantSubdomainRule,
    SlowUniversalCssSelector,
    UnscopedGenericCosmetic,
    ShadowedBySameListException,
    DocumentLevelBlockWithoutException,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    pub code: LintRuleCode,
    pub severity: LintSeverity,
    pub line_number: usize,
    pub raw_rule: String,
    pub message: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub total_rules_analyzed: usize,
    pub finding_count: usize,
    pub high_risk_count: usize,
    pub warning_count: usize,
    pub findings: Vec<LintFinding>,
}

/// Performs static quality, safety, and redundancy analysis on a parsed filter list.
pub fn lint_parsed_list(report: &ParseReport) -> LintReport {
    let mut findings = Vec::new();
    let mut whole_domains_blocked: HashSet<String> = HashSet::new();
    let mut exception_domains: HashSet<String> = HashSet::new();
    let mut important_count = 0usize;

    for nr in &report.network_rules {
        if nr.modifiers.important {
            important_count += 1;
        }
        if !nr.is_exception && nr.modifiers.include_domains.is_empty() {
            if let NetworkPattern::DomainAnchored {
                domain,
                remainder: None,
                ..
            } = &nr.pattern
            {
                whole_domains_blocked.insert(domain.clone());
            }
        }
        if nr.is_exception {
            if let NetworkPattern::DomainAnchored { domain, .. } = &nr.pattern {
                exception_domains.insert(domain.clone());
            }
        }
    }

    for nr in &report.network_rules {
        check_network_rule(
            nr,
            &whole_domains_blocked,
            &exception_domains,
            &mut findings,
        );
    }

    for cr in &report.cosmetic_rules {
        check_cosmetic_rule(cr, &mut findings);
    }

    if important_count > 10 && important_count * 2 >= report.network_rules.len().max(1) {
        findings.push(LintFinding {
            code: LintRuleCode::ImportantOveruse,
            severity: LintSeverity::Warning,
            line_number: 1,
            raw_rule: format!("{important_count} rules marked $important"),
            message: "Over 50% of rules in this list carry $important, weakening exception hierarchy."
                .to_string(),
            suggestion: "Reserve $important strictly for compatibility recovery and critical blocks."
                .to_string(),
        });
    }

    let high_risk_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::HighRisk)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();

    LintReport {
        total_rules_analyzed: report.network_rules.len() + report.cosmetic_rules.len(),
        finding_count: findings.len(),
        high_risk_count,
        warning_count,
        findings,
    }
}

fn check_network_rule(
    nr: &NetworkRuleAst,
    whole_domains_blocked: &HashSet<String>,
    exception_domains: &HashSet<String>,
    findings: &mut Vec<LintFinding>,
) {
    match &nr.pattern {
        NetworkPattern::WildcardGlob { glob } => {
            let clean = glob.trim_matches(|c| c == '*' || c == '^');
            if clean.len() < 6 {
                findings.push(LintFinding {
                    code: LintRuleCode::OverlyBroadWildcard,
                    severity: LintSeverity::HighRisk,
                    line_number: nr.line_number,
                    raw_rule: nr.raw.clone(),
                    message: format!("Wildcard pattern '{glob}' has short literal core (< 6 chars), risking false positives."),
                    suggestion: "Anchor the rule with ||domain^ or lengthen the path token.".to_string(),
                });
            }
        }
        NetworkPattern::DomainAnchored {
            domain,
            remainder,
            ..
        } => {
            if !nr.is_exception && remainder.is_some() && whole_domains_blocked.contains(domain) {
                findings.push(LintFinding {
                    code: LintRuleCode::RedundantSubdomainRule,
                    severity: LintSeverity::Note,
                    line_number: nr.line_number,
                    raw_rule: nr.raw.clone(),
                    message: format!("Path-scoped rule on '{domain}' is subsumed by an existing whole-domain rule."),
                    suggestion: "Remove the redundant path rule or remove the broad host block.".to_string(),
                });
            }
            if !nr.is_exception && nr.modifiers.document && !exception_domains.contains(domain) {
                findings.push(LintFinding {
                    code: LintRuleCode::DocumentLevelBlockWithoutException,
                    severity: LintSeverity::Warning,
                    line_number: nr.line_number,
                    raw_rule: nr.raw.clone(),
                    message: format!("Top-level $document block on '{domain}' blocks full page navigation."),
                    suggestion: "Verify whether subresource blocking or opt-in protective warning is preferred.".to_string(),
                });
            }
            if !nr.is_exception && exception_domains.contains(domain) && !nr.modifiers.important {
                findings.push(LintFinding {
                    code: LintRuleCode::ShadowedBySameListException,
                    severity: LintSeverity::Note,
                    line_number: nr.line_number,
                    raw_rule: nr.raw.clone(),
                    message: format!("Rule on '{domain}' coexists with an exception rule in the same list."),
                    suggestion: "Verify path specificity so the exception does not mask unintended subresources.".to_string(),
                });
            }
        }
        _ => {}
    }
}

fn check_cosmetic_rule(cr: &CosmeticRuleAst, findings: &mut Vec<LintFinding>) {
    let trimmed = cr.selector.trim();
    if trimmed == "*" || trimmed.starts_with("* ") || trimmed.contains(" * ") {
        findings.push(LintFinding {
            code: LintRuleCode::SlowUniversalCssSelector,
            severity: LintSeverity::Warning,
            line_number: cr.line_number,
            raw_rule: cr.raw.clone(),
            message: "Universal CSS selector '*' degrades layout engine matching speed."
                .to_string(),
            suggestion: "Scope the selector to specific tag, class, or data attribute names."
                .to_string(),
        });
    }
    if !cr.is_exception && cr.include_domains.is_empty() && trimmed.len() <= 5 {
        findings.push(LintFinding {
            code: LintRuleCode::UnscopedGenericCosmetic,
            severity: LintSeverity::HighRisk,
            line_number: cr.line_number,
            raw_rule: cr.raw.clone(),
            message: format!("Short global cosmetic selector '{trimmed}' applies to every site."),
            suggestion: "Add domain scoping (example.com##selector) or use a more specific selector."
                .to_string(),
        });
    }
}

/// Summarizes lint findings grouped by `LintRuleCode` name.
pub fn summarize_lint_counts(report: &LintReport) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for f in &report.findings {
        let key = format!("{:?}", f.code);
        *map.entry(key).or_insert(0) += 1;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_filter_list;

    #[test]
    fn detects_broad_wildcards_redundant_paths_and_universal_cosmetic() {
        let text = "*ad*\n||ads.qf.test^\n||ads.qf.test/banner.png\n##*\n##.ad\n";
        let parsed = parse_filter_list(text);
        let lint = lint_parsed_list(&parsed);
        assert!(lint.high_risk_count >= 2);
        assert!(lint.warning_count >= 1);
        assert!(lint.finding_count >= 4);
    }
}
