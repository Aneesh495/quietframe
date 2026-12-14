use crate::ir::CompiledCosmeticRule;
use qf_core::idna::normalize_host;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Domain-indexed cosmetic hiding index separating global selectors from host-scoped rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticIndex {
    pub global_hide: Vec<String>,
    pub global_except: BTreeSet<String>,
    pub domain_hide: BTreeMap<String, Vec<String>>,
    pub domain_except: BTreeMap<String, BTreeSet<String>>,
}

impl CosmeticIndex {
    pub fn build(rules: &[CompiledCosmeticRule]) -> Self {
        let mut idx = Self::default();
        for r in rules {
            if r.include_domains.is_empty() && r.exclude_domains.is_empty() {
                if r.is_exception {
                    idx.global_except.insert(r.selector.clone());
                } else {
                    idx.global_hide.push(r.selector.clone());
                }
            } else {
                for dom in &r.include_domains {
                    if r.is_exception {
                        idx.domain_except
                            .entry(dom.clone())
                            .or_default()
                            .insert(r.selector.clone());
                    } else {
                        idx.domain_hide
                            .entry(dom.clone())
                            .or_default()
                            .push(r.selector.clone());
                    }
                }
            }
        }
        idx.global_hide.sort();
        idx.global_hide.dedup();
        for list in idx.domain_hide.values_mut() {
            list.sort();
            list.dedup();
        }
        idx
    }

    /// Resolves active rewrite-free CSS selectors for `host` by walking parent domain suffixes.
    pub fn selectors_for_host(&self, raw_host: &str) -> Vec<String> {
        let ascii = normalize_host(raw_host)
            .map(|n| n.ascii)
            .unwrap_or_else(|_| raw_host.to_ascii_lowercase());

        let mut exceptions = self.global_except.clone();
        let mut out = self.global_hide.clone();

        let labels: Vec<&str> = ascii.split('.').collect();
        for start in 0..labels.len() {
            let suffix = labels[start..].join(".");
            if let Some(ex) = self.domain_except.get(&suffix) {
                exceptions.extend(ex.iter().cloned());
            }
            if let Some(hides) = self.domain_hide.get(&suffix) {
                out.extend(hides.iter().cloned());
            }
        }

        out.retain(|s| !exceptions.contains(s));
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexes_global_and_subdomain_cosmetic_exceptions() {
        let rules = vec![
            CompiledCosmeticRule {
                id: 0,
                rule_id: "r0".into(),
                list_id: "ads".into(),
                list_version: "1".into(),
                is_exception: false,
                include_domains: vec![],
                exclude_domains: vec![],
                selector: ".global-ad".into(),
            },
            CompiledCosmeticRule {
                id: 1,
                rule_id: "r1".into(),
                list_id: "ads".into(),
                list_version: "1".into(),
                is_exception: true,
                include_domains: vec!["safe.qf.test".into()],
                exclude_domains: vec![],
                selector: ".global-ad".into(),
            },
        ];
        let index = CosmeticIndex::build(&rules);
        assert_eq!(index.selectors_for_host("news.qf.test"), vec![".global-ad"]);
        assert!(index.selectors_for_host("sub.safe.qf.test").is_empty());
    }
}
