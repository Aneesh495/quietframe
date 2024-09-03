use crate::ast::CosmeticRuleAst;
use qf_core::idna::normalize_host;
use qf_core::psl::host_matches_domain_or_sub;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Resolved cosmetic selector disposition for a candidate host origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCosmeticResolution {
    pub host: String,
    pub apply_selectors: Vec<String>,
    pub excepted_selectors: Vec<String>,
    pub negated_out_selectors: Vec<String>,
}

/// Canonical indexed store grouping CSS selectors cleanly by explicit inclusion domains,
/// subdomain exclusions (`~sub.example.com##.ad`), global rules, and `#@#` exceptions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CosmeticDomainIndex {
    pub global_hide: BTreeSet<String>,
    pub global_allow: BTreeSet<String>,
    pub scoped_rules: Vec<CosmeticRuleAst>,
    pub by_include_domain: BTreeMap<String, Vec<usize>>,
}

impl CosmeticDomainIndex {
    /// Builds a normalized lookup index from parsed `CosmeticRuleAst` slices.
    pub fn build(rules: &[CosmeticRuleAst]) -> Self {
        let mut index = Self::default();
        for rule in rules {
            if rule.include_domains.is_empty() && rule.exclude_domains.is_empty() {
                if rule.is_exception {
                    index.global_allow.insert(rule.selector.clone());
                } else {
                    index.global_hide.insert(rule.selector.clone());
                }
                continue;
            }
            let pos = index.scoped_rules.len();
            index.scoped_rules.push(rule.clone());
            if rule.include_domains.is_empty() {
                index
                    .by_include_domain
                    .entry("*".to_string())
                    .or_default()
                    .push(pos);
            } else {
                for dom in &rule.include_domains {
                    let norm = normalize_host(dom)
                        .map(|n| n.ascii)
                        .unwrap_or_else(|_| dom.trim().to_ascii_lowercase());
                    index.by_include_domain.entry(norm).or_default().push(pos);
                }
            }
        }
        index
    }

    /// Evaluates active CSS hiding selectors for `raw_host`, honoring `#@#` exceptions
    /// and negated `~domain##selector` exclusions deterministically.
    pub fn resolve_for_host(&self, raw_host: &str) -> HostCosmeticResolution {
        let host = normalize_host(raw_host)
            .map(|n| n.ascii)
            .unwrap_or_else(|_| raw_host.trim().to_ascii_lowercase());

        let mut candidate_hide: BTreeSet<String> = self.global_hide.clone();
        let mut excepted: BTreeSet<String> = self.global_allow.clone();
        let mut negated_out: BTreeSet<String> = BTreeSet::new();

        // Collect all rule indices matching `host` across `*` and domain suffix hierarchy.
        let mut matching_indices = BTreeSet::new();
        if let Some(wild) = self.by_include_domain.get("*") {
            matching_indices.extend(wild.iter().copied());
        }
        let mut cur = host.as_str();
        loop {
            if let Some(list) = self.by_include_domain.get(cur) {
                matching_indices.extend(list.iter().copied());
            }
            match cur.find('.') {
                Some(dot) => cur = &cur[dot + 1..],
                None => break,
            }
        }

        for idx in matching_indices {
            let rule = &self.scoped_rules[idx];
            if rule_excludes_host(&host, &rule.exclude_domains) {
                negated_out.insert(rule.selector.clone());
                continue;
            }
            if rule.is_exception {
                excepted.insert(rule.selector.clone());
            } else {
                candidate_hide.insert(rule.selector.clone());
            }
        }

        let apply_selectors: Vec<String> = candidate_hide
            .difference(&excepted)
            .cloned()
            .collect();

        HostCosmeticResolution {
            host,
            apply_selectors,
            excepted_selectors: excepted.into_iter().collect(),
            negated_out_selectors: negated_out.into_iter().collect(),
        }
    }

    pub fn total_rule_count(&self) -> usize {
        self.global_hide.len() + self.global_allow.len() + self.scoped_rules.len()
    }
}

fn rule_excludes_host(host: &str, exclude_domains: &[String]) -> bool {
    exclude_domains
        .iter()
        .any(|excl| host_matches_domain_or_sub(host, excl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_filter_list;

    #[test]
    fn resolves_scoped_negated_and_exception_cosmetic_selectors() {
        let raw = "\
##.global-ad
news.qf.test,~sports.news.qf.test##.inline-promo
news.qf.test#@#.global-ad
";
        let parsed = parse_filter_list(raw);
        let idx = CosmeticDomainIndex::build(&parsed.cosmetic_rules);

        let world = idx.resolve_for_host("world.news.qf.test");
        assert_eq!(world.apply_selectors, vec![".inline-promo".to_string()]);
        assert!(world.excepted_selectors.contains(&".global-ad".to_string()));

        let sports = idx.resolve_for_host("sports.news.qf.test");
        assert!(sports.apply_selectors.is_empty());
        assert!(sports
            .negated_out_selectors
            .contains(&".inline-promo".to_string()));
    }
}
