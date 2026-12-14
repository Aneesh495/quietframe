use crate::dfa_cache::BoundedDfa;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Compression telemetry emitted after minimizing a `BoundedDfa`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DfaMinimizationStats {
    pub original_states: usize,
    pub reachable_states: usize,
    pub minimized_states: usize,
    pub transitions_before: usize,
    pub transitions_after: usize,
}

/// Result of running unreachable-state pruning plus Hopcroft-style partition refinement on a `BoundedDfa`.
#[derive(Debug, Clone)]
pub struct MinimizedDfaResult {
    pub dfa: BoundedDfa,
    pub stats: DfaMinimizationStats,
}

/// Minimizes a `BoundedDfa` cleanly by:
/// 1. Pruning unreachable states via BFS from `start_state`,
/// 2. Iteratively splitting equivalence classes over distinct transition signatures,
/// 3. Rebuilding a compact transition table and verifying state invariants.
pub fn minimize_bounded_dfa(dfa: &BoundedDfa) -> QfResult<MinimizedDfaResult> {
    if dfa.transitions.is_empty() || dfa.transitions.len() != dfa.accepting.len() {
        return Err(QfError::regex_bound(
            "cannot minimize malformed BoundedDfa with mismatched state arrays",
        ));
    }
    if dfa.start_state >= dfa.transitions.len() {
        return Err(QfError::regex_bound("BoundedDfa start_state out of range"));
    }

    let original_states = dfa.transitions.len();
    let transitions_before: usize = dfa.transitions.iter().map(BTreeMap::len).sum();

    // Step 1: Discover states reachable from `start_state`.
    let reachable_vec = collect_reachable_states(dfa);
    let reachable_states = reachable_vec.len();
    let mut old_to_compact = BTreeMap::new();
    for (compact_idx, &old_idx) in reachable_vec.iter().enumerate() {
        old_to_compact.insert(old_idx, compact_idx);
    }

    // Collect the active ASCII alphabet across reachable states.
    let mut alphabet = BTreeSet::new();
    for &old_idx in &reachable_vec {
        for &byte in dfa.transitions[old_idx].keys() {
            alphabet.insert(byte);
        }
    }

    // Step 2: Initial partition splits non-accepting (0) vs accepting (1).
    let mut class_of = vec![0usize; reachable_states];
    let mut has_non_accepting = false;
    let mut has_accepting = false;
    for (compact_idx, &old_idx) in reachable_vec.iter().enumerate() {
        if dfa.accepting[old_idx] {
            class_of[compact_idx] = 1;
            has_accepting = true;
        } else {
            class_of[compact_idx] = 0;
            has_non_accepting = true;
        }
    }
    // Collapse empty 0 class if all reachable states are accepting.
    if !has_non_accepting && has_accepting {
        class_of.fill(0);
    }

    // Step 3: Iteratively refine equivalence classes until fixed point.
    loop {
        let mut signature_to_new_class: BTreeMap<(usize, Vec<(u8, usize)>), usize> = BTreeMap::new();
        let mut next_class_of = vec![0usize; reachable_states];

        for (compact_idx, &old_idx) in reachable_vec.iter().enumerate() {
            let mut trans_sig = Vec::new();
            for (&byte, &old_target) in &dfa.transitions[old_idx] {
                if let Some(&compact_target) = old_to_compact.get(&old_target) {
                    trans_sig.push((byte, class_of[compact_target]));
                }
            }
            let sig = (class_of[compact_idx], trans_sig);
            let next_id = if let Some(&existing) = signature_to_new_class.get(&sig) {
                existing
            } else {
                let id = signature_to_new_class.len();
                signature_to_new_class.insert(sig, id);
                id
            };
            next_class_of[compact_idx] = next_id;
        }

        if next_class_of == class_of {
            break;
        }
        class_of = next_class_of;
    }

    // Step 4: Reconstruct minimal DFA picking canonical representative per class in BFS order from start.
    let compact_start = old_to_compact[&dfa.start_state];
    let start_class = class_of[compact_start];

    let mut class_to_new_state = BTreeMap::new();
    let mut new_state_rep_old = Vec::new();
    let mut queue = VecDeque::new();

    class_to_new_state.insert(start_class, 0usize);
    new_state_rep_old.push(reachable_vec[compact_start]);
    queue.push_back(start_class);

    // Pick first representative for every class encountered during BFS.
    let mut class_rep_compact = BTreeMap::new();
    for (compact_idx, &cls) in class_of.iter().enumerate() {
        class_rep_compact.entry(cls).or_insert(compact_idx);
    }

    let mut min_transitions = Vec::new();
    let mut min_accepting = Vec::new();

    while let Some(cur_class) = queue.pop_front() {
        let rep_compact = if cur_class == start_class {
            compact_start
        } else {
            class_rep_compact[&cur_class]
        };
        let rep_old = reachable_vec[rep_compact];
        min_accepting.push(dfa.accepting[rep_old]);

        let mut row = BTreeMap::new();
        for (&byte, &old_target) in &dfa.transitions[rep_old] {
            if !alphabet.contains(&byte) {
                continue;
            }
            if let Some(&compact_target) = old_to_compact.get(&old_target) {
                let target_class = class_of[compact_target];
                let target_state = if let Some(&id) = class_to_new_state.get(&target_class) {
                    id
                } else {
                    let id = class_to_new_state.len();
                    class_to_new_state.insert(target_class, id);
                    new_state_rep_old.push(reachable_vec[compact_target]);
                    queue.push_back(target_class);
                    id
                };
                row.insert(byte, target_state);
            }
        }
        min_transitions.push(row);
    }

    let transitions_after: usize = min_transitions.iter().map(BTreeMap::len).sum();
    let minimized_states = min_transitions.len();

    let min_dfa = BoundedDfa {
        pattern: dfa.pattern.clone(),
        case_insensitive: dfa.case_insensitive,
        max_dfa_states: dfa.max_dfa_states,
        transitions: min_transitions,
        accepting: min_accepting,
        start_state: 0,
    };

    Ok(MinimizedDfaResult {
        dfa: min_dfa,
        stats: DfaMinimizationStats {
            original_states,
            reachable_states,
            minimized_states,
            transitions_before,
            transitions_after,
        },
    })
}

fn collect_reachable_states(dfa: &BoundedDfa) -> Vec<usize> {
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    let mut queue = VecDeque::new();
    seen.insert(dfa.start_state);
    queue.push_back(dfa.start_state);

    while let Some(sid) = queue.pop_front() {
        order.push(sid);
        for &target in dfa.transitions[sid].values() {
            if seen.insert(target) {
                queue.push_back(target);
            }
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regex_vm::BoundedRegex;

    #[test]
    fn minimizes_redundant_dfa_states_and_preserves_language() {
        let mut t0 = BTreeMap::new();
        t0.insert(b'a', 1);
        t0.insert(b'b', 2);
        let mut t1 = BTreeMap::new();
        t1.insert(b'z', 3);
        let mut t2 = BTreeMap::new();
        t2.insert(b'z', 4);
        let t3 = BTreeMap::new();
        let t4 = BTreeMap::new();
        let t5_unreachable = BTreeMap::new();

        let dfa = BoundedDfa {
            pattern: "(az|bz)".to_string(),
            case_insensitive: true,
            max_dfa_states: 64,
            transitions: vec![t0, t1, t2, t3, t4, t5_unreachable],
            accepting: vec![false, false, false, true, true, false],
            start_state: 0,
        };

        let res = minimize_bounded_dfa(&dfa).expect("minimize");
        assert_eq!(res.stats.original_states, 6);
        assert_eq!(res.stats.reachable_states, 5);
        assert_eq!(res.stats.minimized_states, 3);
        for probe in ["az", "bz", "zz", "a", "abz", "xyz/az/1"] {
            assert_eq!(
                dfa.matches_ascii(probe),
                res.dfa.matches_ascii(probe),
                "mismatch on probe {probe}"
            );
        }
    }

    #[test]
    fn minimizes_compiled_nfa_dfa_equivalently() {
        let nfa = BoundedRegex::compile(r"(ad|ads)/[0-9]+\.js", true, 128, 1024).expect("nfa");
        let raw_dfa = BoundedDfa::compile_from_nfa(&nfa, 256).expect("dfa");
        let min = minimize_bounded_dfa(&raw_dfa).expect("minimize");
        assert!(min.stats.minimized_states <= raw_dfa.transitions.len());

        let probes = [
            "https://cdn.qf.test/ad/123.js",
            "https://cdn.qf.test/ads/99.js",
            "https://cdn.qf.test/app/99.js",
            "https://cdn.qf.test/ad/abc.js",
        ];
        for probe in probes {
            assert_eq!(nfa.is_match(probe).expect("nfa match"), min.dfa.matches_ascii(probe), "probe={probe}");
        }
    }
}
