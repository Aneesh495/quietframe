use crate::domain_trie::DomainTrie;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Flat CSR-like compact domain trie storing sorted `(label, child_node_id)` slices
/// and contiguous `rule_ids` arrays for cache-friendly lookups and compact serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactDomainTrie {
    pub node_edge_starts: Vec<usize>,
    pub edge_labels: Vec<String>,
    pub edge_targets: Vec<usize>,
    pub node_rule_starts: Vec<usize>,
    pub rule_ids_flat: Vec<usize>,
}

impl CompactDomainTrie {
    /// Packs a dynamic `DomainTrie` into contiguous flat CSR arrays.
    pub fn from_trie(trie: &DomainTrie) -> Self {
        let json = serde_json::to_value(trie).unwrap_or_default();
        let nodes = json
            .get("nodes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut node_edge_starts = Vec::with_capacity(nodes.len() + 1);
        let mut edge_labels = Vec::new();
        let mut edge_targets = Vec::new();
        let mut node_rule_starts = Vec::with_capacity(nodes.len() + 1);
        let mut rule_ids_flat = Vec::new();

        for node in &nodes {
            node_edge_starts.push(edge_labels.len());
            node_rule_starts.push(rule_ids_flat.len());

            if let Some(children) = node.get("children").and_then(|v| v.as_object()) {
                let sorted: BTreeMap<&String, usize> = children
                    .iter()
                    .filter_map(|(k, v)| v.as_u64().map(|id| (k, id as usize)))
                    .collect();
                for (label, target) in sorted {
                    edge_labels.push(label.clone());
                    edge_targets.push(target);
                }
            }

            if let Some(rids) = node.get("rule_ids").and_then(|v| v.as_array()) {
                for r in rids {
                    if let Some(id) = r.as_u64() {
                        rule_ids_flat.push(id as usize);
                    }
                }
            }
        }
        node_edge_starts.push(edge_labels.len());
        node_rule_starts.push(rule_ids_flat.len());

        Self {
            node_edge_starts,
            edge_labels,
            edge_targets,
            node_rule_starts,
            rule_ids_flat,
        }
    }

    pub fn lookup(&self, host: &str) -> Vec<usize> {
        if self.node_rule_starts.len() <= 1 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cursor = 0usize;
        self.push_rules_at(cursor, &mut out);

        for label in host.trim_end_matches('.').to_ascii_lowercase().rsplit('.') {
            let start = self.node_edge_starts[cursor];
            let end = self.node_edge_starts[cursor + 1];
            let slice = &self.edge_labels[start..end];
            if let Ok(rel_idx) = slice.binary_search_by(|probe| probe.as_str().cmp(label)) {
                cursor = self.edge_targets[start + rel_idx];
                self.push_rules_at(cursor, &mut out);
            } else {
                break;
            }
        }
        out
    }

    fn push_rules_at(&self, node: usize, out: &mut Vec<usize>) {
        let s = self.node_rule_starts[node];
        let e = self.node_rule_starts[node + 1];
        out.extend_from_slice(&self.rule_ids_flat[s..e]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_csr_trie_matches_dynamic_trie_exactly() {
        let mut dyn_trie = DomainTrie::new();
        dyn_trie.insert("qf.test", 10);
        dyn_trie.insert("ads.qf.test", 20);
        dyn_trie.insert("sub.ads.qf.test", 30);

        let compact = CompactDomainTrie::from_trie(&dyn_trie);
        assert_eq!(compact.lookup("sub.ads.qf.test"), vec![10, 20, 30]);
        assert_eq!(compact.lookup("other.qf.test"), vec![10]);
        assert!(compact.lookup("clean.example.com").is_empty());
    }
}
