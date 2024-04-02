use crate::ast::{NetworkRuleAst, ParseReport};
use crate::serializer::serialize_rule;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticChangeKind {
    Added,
    Removed,
    ScopeWidened,
    ScopeNarrowed,
    PrecedenceChanged,
    Unchanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSemanticDelta {
    pub pattern_key: String,
    pub change: SemanticChangeKind,
    pub old_rule: Option<String>,
    pub new_rule: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDiffReport {
    pub added_count: usize,
    pub removed_count: usize,
    pub widened_count: usize,
    pub narrowed_count: usize,
    pub precedence_changed_count: usize,
    pub deltas: Vec<RuleSemanticDelta>,
}

/// Compares two parsed filter lists semantically by grouping rules by pattern and polarity.
pub fn compute_semantic_ast_diff(old: &ParseReport, new: &ParseReport) -> SemanticDiffReport {
    let old_map = index_by_pattern_polarity(&old.network_rules);
    let new_map = index_by_pattern_polarity(&new.network_rules);

    let mut deltas = Vec::new();
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut widened_count = 0usize;
    let mut narrowed_count = 0usize;
    let mut precedence_changed_count = 0usize;

    for (key, old_rule) in &old_map {
        match new_map.get(key) {
            None => {
                removed_count += 1;
                deltas.push(RuleSemanticDelta {
                    pattern_key: key.clone(),
                    change: SemanticChangeKind::Removed,
                    old_rule: Some(serialize_rule(old_rule)),
                    new_rule: None,
                    summary: "Rule removed in target revision".to_string(),
                });
            }
            Some(new_rule) => {
                let old_s = serialize_rule(old_rule);
                let new_s = serialize_rule(new_rule);
                if old_s == new_s {
                    continue;
                }
                if old_rule.modifiers.important != new_rule.modifiers.important {
                    precedence_changed_count += 1;
                    deltas.push(RuleSemanticDelta {
                        pattern_key: key.clone(),
                        change: SemanticChangeKind::PrecedenceChanged,
                        old_rule: Some(old_s),
                        new_rule: Some(new_s),
                        summary: format!(
                            "$important changed from {} to {}",
                            old_rule.modifiers.important, new_rule.modifiers.important
                        ),
                    });
                } else if scope_widened(old_rule, new_rule) {
                    widened_count += 1;
                    deltas.push(RuleSemanticDelta {
                        pattern_key: key.clone(),
                        change: SemanticChangeKind::ScopeWidened,
                        old_rule: Some(old_s),
                        new_rule: Some(new_s),
                        summary: "Rule scope widened across resource types or domains".to_string(),
                    });
                } else {
                    narrowed_count += 1;
                    deltas.push(RuleSemanticDelta {
                        pattern_key: key.clone(),
                        change: SemanticChangeKind::ScopeNarrowed,
                        old_rule: Some(old_s),
                        new_rule: Some(new_s),
                        summary: "Rule scope narrowed or modified".to_string(),
                    });
                }
            }
        }
    }

    for (key, new_rule) in &new_map {
        if !old_map.contains_key(key) {
            added_count += 1;
            deltas.push(RuleSemanticDelta {
                pattern_key: key.clone(),
                change: SemanticChangeKind::Added,
                old_rule: None,
                new_rule: Some(serialize_rule(new_rule)),
                summary: "Rule added in target revision".to_string(),
            });
        }
    }

    SemanticDiffReport {
        added_count,
        removed_count,
        widened_count,
        narrowed_count,
        precedence_changed_count,
        deltas,
    }
}

fn index_by_pattern_polarity(rules: &[NetworkRuleAst]) -> BTreeMap<String, &NetworkRuleAst> {
    let mut map = BTreeMap::new();
    for r in rules {
        let pol = if r.is_exception { "allow" } else { "block" };
        let key = format!("{pol}:{:?}", r.pattern);
        map.insert(key, r);
    }
    map
}

fn scope_widened(old: &NetworkRuleAst, new: &NetworkRuleAst) -> bool {
    let old_rt_bits = old
        .modifiers
        .resource_types
        .map(|m| m.0.count_ones())
        .unwrap_or(11);
    let new_rt_bits = new
        .modifiers
        .resource_types
        .map(|m| m.0.count_ones())
        .unwrap_or(11);
    if new_rt_bits > old_rt_bits {
        return true;
    }
    !old.modifiers.include_domains.is_empty() && new.modifiers.include_domains.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_filter_list;

    #[test]
    fn classifies_widening_narrowing_and_precedence_changes() {
        let old = parse_filter_list("||a.qf.test^$image,domain=news.test\n||b.qf.test^$script\n");
        let new = parse_filter_list("||a.qf.test^$image,script\n||b.qf.test^$script,important\n");
        let diff = compute_semantic_ast_diff(&old, &new);
        assert_eq!(diff.widened_count, 1);
        assert_eq!(diff.precedence_changed_count, 1);
    }
}
