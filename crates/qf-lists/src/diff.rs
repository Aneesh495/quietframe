use qf_dialect::{parse_filter_list, serialize_rule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Deterministic structural diff between two versions of a filter list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDiff {
    pub list_id: String,
    pub old_version: String,
    pub new_version: String,
    pub added_rules: Vec<String>,
    pub removed_rules: Vec<String>,
    pub unchanged_count: usize,
    pub added_unsupported_count: usize,
    pub removed_unsupported_count: usize,
}

/// Computes canonical rule-level additions and removals between two raw filter texts.
pub fn compute_list_diff(
    list_id: &str,
    old_version: &str,
    old_text: &str,
    new_version: &str,
    new_text: &str,
) -> ListDiff {
    let old_parsed = parse_filter_list(old_text);
    let new_parsed = parse_filter_list(new_text);

    let old_set = collect_canonical_rules(&old_parsed);
    let new_set = collect_canonical_rules(&new_parsed);

    let added_rules: Vec<String> = new_set.difference(&old_set).cloned().collect();
    let removed_rules: Vec<String> = old_set.difference(&new_set).cloned().collect();
    let unchanged_count = old_set.intersection(&new_set).count();

    let old_unsup: BTreeSet<String> = old_parsed
        .unsupported
        .iter()
        .map(|u| u.raw.clone())
        .collect();
    let new_unsup: BTreeSet<String> = new_parsed
        .unsupported
        .iter()
        .map(|u| u.raw.clone())
        .collect();

    ListDiff {
        list_id: list_id.to_string(),
        old_version: old_version.to_string(),
        new_version: new_version.to_string(),
        added_rules,
        removed_rules,
        unchanged_count,
        added_unsupported_count: new_unsup.difference(&old_unsup).count(),
        removed_unsupported_count: old_unsup.difference(&new_unsup).count(),
    }
}

fn collect_canonical_rules(report: &qf_dialect::ParseReport) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for nr in &report.network_rules {
        set.insert(serialize_rule(nr));
    }
    for cr in &report.cosmetic_rules {
        set.insert(qf_dialect::serializer::serialize_cosmetic(cr));
    }
    for hr in &report.hosts_rules {
        set.insert(format!("0.0.0.0 {}", hr.host));
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_deterministic_added_and_removed_rules() {
        let old = "||a.test^\n||b.test^\n";
        let new = "||b.test^\n||c.test^\nexample.test##.ad\n";
        let diff = compute_list_diff("ads", "v1", old, "v2", new);
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.removed_rules, vec!["||a.test^"]);
        assert_eq!(diff.added_rules, vec!["example.test##.ad", "||c.test^"]);
    }
}
