use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AcNode {
    next: BTreeMap<u8, usize>,
    fail: usize,
    outputs: Vec<usize>,
}

/// Pure-Rust Aho-Corasick multi-pattern prefilter over ASCII-lowercased URL anchor tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcAutomaton {
    nodes: Vec<AcNode>,
    patterns: Vec<String>,
    rule_ids_per_pattern: Vec<Vec<usize>>,
}

impl AcAutomaton {
    pub fn build(entries: Vec<(String, usize)>) -> Self {
        let mut nodes = vec![AcNode::default()];
        let mut pat_index: BTreeMap<String, usize> = BTreeMap::new();
        let mut patterns = Vec::new();
        let mut rule_ids_per_pattern: Vec<Vec<usize>> = Vec::new();

        for (raw_pat, rule_id) in entries {
            let pat = raw_pat.to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            let pid = if let Some(&existing) = pat_index.get(&pat) {
                existing
            } else {
                let id = patterns.len();
                pat_index.insert(pat.clone(), id);
                patterns.push(pat.clone());
                rule_ids_per_pattern.push(Vec::new());
                let mut cur = 0usize;
                for &b in pat.as_bytes() {
                    if let Some(&nxt) = nodes[cur].next.get(&b) {
                        cur = nxt;
                    } else {
                        let nxt = nodes.len();
                        nodes.push(AcNode::default());
                        nodes[cur].next.insert(b, nxt);
                        cur = nxt;
                    }
                }
                nodes[cur].outputs.push(id);
                id
            };
            rule_ids_per_pattern[pid].push(rule_id);
        }

        // BFS failure links
        let mut q = VecDeque::new();
        let root_edges: Vec<usize> = nodes[0].next.values().copied().collect();
        for child in root_edges {
            nodes[child].fail = 0;
            q.push_back(child);
        }

        while let Some(state) = q.pop_front() {
            let edges: Vec<(u8, usize)> = nodes[state]
                .next
                .iter()
                .map(|(&b, &t)| (b, t))
                .collect();
            for (ch, target) in edges {
                let mut f = nodes[state].fail;
                while f != 0 && !nodes[f].next.contains_key(&ch) {
                    f = nodes[f].fail;
                }
                let fail_target = *nodes[f].next.get(&ch).unwrap_or(&0);
                nodes[target].fail = fail_target;
                let inherited = nodes[fail_target].outputs.clone();
                nodes[target].outputs.extend(inherited);
                q.push_back(target);
            }
        }

        Self {
            nodes,
            patterns,
            rule_ids_per_pattern,
        }
    }

    /// Scans `haystack` (lowercased internally) and returns deduplicated candidate rule IDs.
    pub fn find_candidate_rules(&self, haystack: &str) -> Vec<usize> {
        let mut state = 0usize;
        let mut seen_pats = vec![false; self.patterns.len()];
        let mut candidates = Vec::new();

        for b in haystack.bytes().map(|c| c.to_ascii_lowercase()) {
            while state != 0 && !self.nodes[state].next.contains_key(&b) {
                state = self.nodes[state].fail;
            }
            if let Some(&nxt) = self.nodes[state].next.get(&b) {
                state = nxt;
            }
            for &pid in &self.nodes[state].outputs {
                if !seen_pats[pid] {
                    seen_pats[pid] = true;
                    candidates.extend_from_slice(&self.rule_ids_per_pattern[pid]);
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        candidates
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_multiple_overlapping_tokens_in_single_pass() {
        let ac = AcAutomaton::build(vec![
            ("banner".to_string(), 10),
            ("ads/preroll".to_string(), 20),
            ("tracker".to_string(), 30),
        ]);
        let hits = ac.find_candidate_rules("https://cdn.example.com/ADS/PREROLL/banner.png");
        assert_eq!(hits, vec![10, 20]);
    }
}
