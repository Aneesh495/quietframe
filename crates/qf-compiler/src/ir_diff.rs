use crate::ir::CompiledPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Categorized IR difference report between two `CompiledPolicy` builds (old vs new).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledIrDiff {
    pub old_policy_sha256: String,
    pub new_policy_sha256: String,
    pub identical_binary: bool,
    pub list_version_changes: Vec<ListVersionShift>,
    pub added_network_rules: Vec<String>,
    pub removed_network_rules: Vec<String>,
    pub added_cosmetic_selectors: Vec<String>,
    pub removed_cosmetic_selectors: Vec<String>,
    pub regex_count_delta: i64,
    pub diagnostic_count_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListVersionShift {
    pub list_id: String,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
}

/// Computes an exact deterministic diff across network rules, cosmetic selectors,
/// list provenance versions, regex counts, and diagnostics between two `CompiledPolicy` revisions.
pub fn diff_compiled_policies(old: &CompiledPolicy, new: &CompiledPolicy) -> CompiledIrDiff {
    let identical_binary = old.policy_sha256 == new.policy_sha256;

    let mut all_list_ids = BTreeSet::new();
    for k in old.list_versions.keys() {
        all_list_ids.insert(k.clone());
    }
    for k in new.list_versions.keys() {
        all_list_ids.insert(k.clone());
    }

    let mut list_version_changes = Vec::new();
    for lid in all_list_ids {
        let ov = old.list_versions.get(&lid).cloned();
        let nv = new.list_versions.get(&lid).cloned();
        if ov != nv {
            list_version_changes.push(ListVersionShift {
                list_id: lid,
                old_version: ov,
                new_version: nv,
            });
        }
    }

    let old_net: BTreeMap<&str, &str> = old
        .network_rules
        .iter()
        .map(|r| (r.raw.as_str(), r.list_id.as_str()))
        .collect();
    let new_net: BTreeMap<&str, &str> = new
        .network_rules
        .iter()
        .map(|r| (r.raw.as_str(), r.list_id.as_str()))
        .collect();

    let mut added_network_rules = Vec::new();
    let mut removed_network_rules = Vec::new();
    for (raw, lid) in &new_net {
        if !old_net.contains_key(raw) {
            added_network_rules.push(format!("[{lid}] {raw}"));
        }
    }
    for (raw, lid) in &old_net {
        if !new_net.contains_key(raw) {
            removed_network_rules.push(format!("[{lid}] {raw}"));
        }
    }

    let old_cos: BTreeSet<String> = old
        .cosmetic_rules
        .iter()
        .map(|c| format!("{}:{}", if c.is_exception { "allow" } else { "hide" }, c.selector))
        .collect();
    let new_cos: BTreeSet<String> = new
        .cosmetic_rules
        .iter()
        .map(|c| format!("{}:{}", if c.is_exception { "allow" } else { "hide" }, c.selector))
        .collect();

    let added_cosmetic_selectors: Vec<String> = new_cos.difference(&old_cos).cloned().collect();
    let removed_cosmetic_selectors: Vec<String> = old_cos.difference(&new_cos).cloned().collect();

    let regex_count_delta =
        (new.regex_programs.len() as i64) - (old.regex_programs.len() as i64);
    let diagnostic_count_delta =
        (new.diagnostics.len() as i64) - (old.diagnostics.len() as i64);

    CompiledIrDiff {
        old_policy_sha256: old.policy_sha256.clone(),
        new_policy_sha256: new.policy_sha256.clone(),
        identical_binary,
        list_version_changes,
        added_network_rules,
        removed_network_rules,
        added_cosmetic_selectors,
        removed_cosmetic_selectors,
        regex_count_delta,
        diagnostic_count_delta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{compile_parsed_rules, CompileInputList};
    use qf_core::{PolicyCategory, PolicyConfigV1};

    #[test]
    fn computes_exact_rule_and_version_diff_across_revisions() {
        let cfg = PolicyConfigV1::default();
        let (p1, _) = compile_parsed_rules(
            &[CompileInputList {
                list_id: "ads".into(),
                version: "1.0".into(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                raw_text: "||old-ad.qf.test^$image\nexample.qf.test##.old-slot\n".into(),
            }],
            vec![],
            &cfg,
            100,
        )
        .expect("p1");

        let (p2, _) = compile_parsed_rules(
            &[CompileInputList {
                list_id: "ads".into(),
                version: "1.1".into(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                raw_text: "||new-ad.qf.test^$image\nexample.qf.test##.new-slot\n".into(),
            }],
            vec![],
            &cfg,
            200,
        )
        .expect("p2");

        let diff = diff_compiled_policies(&p1, &p2);
        assert!(!diff.identical_binary);
        assert_eq!(diff.list_version_changes.len(), 1);
        assert_eq!(diff.added_network_rules, vec!["[ads] ||new-ad.qf.test^$image"]);
        assert_eq!(diff.removed_network_rules, vec!["[ads] ||old-ad.qf.test^$image"]);
        assert_eq!(diff.added_cosmetic_selectors, vec!["hide:.new-slot"]);
        assert_eq!(diff.removed_cosmetic_selectors, vec!["hide:.old-slot"]);
    }
}
