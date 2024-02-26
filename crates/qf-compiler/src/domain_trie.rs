use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Node in a reversed-DNS-label trie indexing rule IDs by domain suffix.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainTrieNode {
    pub children: BTreeMap<String, usize>,
    pub rule_ids: Vec<usize>,
}

/// Reversed-label domain trie supporting exact and subdomain lookups in O(labels).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainTrie {
    nodes: Vec<DomainTrieNode>,
}

impl DomainTrie {
    pub fn new() -> Self {
        Self {
            nodes: vec![DomainTrieNode::default()],
        }
    }

    /// Inserts `rule_id` under `domain` (e.g., `ads.example.com` -> `com` -> `example` -> `ads`).
    pub fn insert(&mut self, domain: &str, rule_id: usize) {
        let trimmed = domain.trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() {
            return;
        }
        let mut cursor = 0usize;
        for label in trimmed.rsplit('.') {
            if let Some(&next) = self.nodes[cursor].children.get(label) {
                cursor = next;
            } else {
                let next = self.nodes.len();
                self.nodes.push(DomainTrieNode::default());
                self.nodes[cursor]
                    .children
                    .insert(label.to_string(), next);
                cursor = next;
            }
        }
        self.nodes[cursor].rule_ids.push(rule_id);
    }

    /// Collects all candidate rule IDs whose anchored domain matches `host` or any parent domain.
    pub fn lookup_candidates(&self, host: &str) -> Vec<usize> {
        let trimmed = host.trim_end_matches('.').to_ascii_lowercase();
        let mut out = Vec::new();
        let mut cursor = 0usize;
        out.extend_from_slice(&self.nodes[0].rule_ids);
        for label in trimmed.rsplit('.') {
            if let Some(&next) = self.nodes[cursor].children.get(label) {
                cursor = next;
                out.extend_from_slice(&self.nodes[cursor].rule_ids);
            } else {
                break;
            }
        }
        out
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_exact_and_parent_domain_rules() {
        let mut trie = DomainTrie::new();
        trie.insert("example.com", 1);
        trie.insert("ads.example.com", 2);
        trie.insert("other.net", 3);

        let hits = trie.lookup_candidates("sub.ads.example.com");
        assert_eq!(hits, vec![1, 2]);
        assert!(trie.lookup_candidates("clean.org").is_empty());
    }
}
