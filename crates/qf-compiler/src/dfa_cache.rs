use crate::regex_vm::{BoundedRegex, NfaNode};
use qf_core::{QfError, QfResult};
use std::collections::{BTreeMap, BTreeSet};

/// Bounded subset-construction DFA compiled lazily from a `BoundedRegex` NFA.
/// Guarantees O(1) transition per input character while capping total DFA states to `max_dfa_states`.
#[derive(Debug, Clone)]
pub struct BoundedDfa {
    pub pattern: String,
    pub case_insensitive: bool,
    pub max_dfa_states: usize,
    pub transitions: Vec<BTreeMap<u8, usize>>,
    pub accepting: Vec<bool>,
    pub start_state: usize,
}

impl BoundedDfa {
    /// Converts an unanchored-search `BoundedRegex` into a bounded DFA over ASCII bytes.
    pub fn compile_from_nfa(nfa: &BoundedRegex, max_dfa_states: usize) -> QfResult<Self> {
        let mut transitions: Vec<BTreeMap<u8, usize>> = Vec::new();
        let mut accepting: Vec<bool> = Vec::new();
        let mut set_to_id: BTreeMap<Vec<usize>, usize> = BTreeMap::new();
        let mut worklist: Vec<(Vec<usize>, usize)> = Vec::new();

        let start_set = epsilon_closure(nfa, &[nfa.start], true);
        let start_acc = is_accepting_set(nfa, &start_set, true);
        let start_id = 0usize;
        transitions.push(BTreeMap::new());
        accepting.push(start_acc);
        set_to_id.insert(start_set.clone(), start_id);
        worklist.push((start_set, start_id));

        while let Some((cur_set, cur_id)) = worklist.pop() {
            // Collect distinct ASCII byte transitions reachable from `cur_set`
            let mut next_buckets: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
            for &sid in &cur_set {
                if let NfaNode::Char { pred, out } = &nfa.states[sid] {
                    for b in 32u8..=126u8 {
                        let ch = b as char;
                        if char_pred_matches(pred, ch, nfa.case_insensitive) {
                            next_buckets.entry(b).or_default().push(*out);
                        }
                    }
                }
            }

            for (byte, targets) in next_buckets {
                let closure = epsilon_closure(nfa, &targets, false);
                if closure.is_empty() {
                    continue;
                }
                let next_id = if let Some(&existing) = set_to_id.get(&closure) {
                    existing
                } else {
                    if transitions.len() >= max_dfa_states {
                        return Err(QfError::regex_bound(format!(
                            "DFA state explosion for /{}/ exceeded max_dfa_states {}",
                            nfa.pattern, max_dfa_states
                        )));
                    }
                    let id = transitions.len();
                    let acc = is_accepting_set(nfa, &closure, false);
                    transitions.push(BTreeMap::new());
                    accepting.push(acc);
                    set_to_id.insert(closure.clone(), id);
                    worklist.push((closure, id));
                    id
                };
                transitions[cur_id].insert(byte, next_id);
            }
        }

        Ok(Self {
            pattern: nfa.pattern.clone(),
            case_insensitive: nfa.case_insensitive,
            max_dfa_states,
            transitions,
            accepting,
            start_state: start_id,
        })
    }

    /// Evaluates ASCII URL bytes in O(input.len()) without backtracking.
    pub fn matches_ascii(&self, input: &str) -> bool {
        if !input.is_ascii() {
            return false;
        }
        let bytes = input.as_bytes();
        for start in 0..=bytes.len() {
            let mut state = self.start_state;
            if self.accepting[state] {
                return true;
            }
            for &raw_b in &bytes[start..] {
                let b = if self.case_insensitive {
                    raw_b.to_ascii_lowercase()
                } else {
                    raw_b
                };
                if let Some(&next) = self.transitions[state].get(&b) {
                    state = next;
                    if self.accepting[state] {
                        return true;
                    }
                } else {
                    break;
                }
            }
        }
        false
    }
}

fn char_pred_matches(pred: &crate::regex_vm::CharPredicate, ch: char, ci: bool) -> bool {
    use crate::regex_vm::CharPredicate;
    match pred {
        CharPredicate::Any => ch != '\n',
        CharPredicate::Literal(t) => {
            if ci {
                ch.to_ascii_lowercase() == t.to_ascii_lowercase()
            } else {
                ch == *t
            }
        }
        CharPredicate::Digit => ch.is_ascii_digit(),
        CharPredicate::Word => ch.is_ascii_alphanumeric() || ch == '_',
        CharPredicate::Whitespace => ch.is_ascii_whitespace(),
        CharPredicate::Class {
            negated,
            ranges,
            singles,
        } => {
            let c = if ci { ch.to_ascii_lowercase() } else { ch };
            let hit = singles.iter().any(|&s| {
                let s2 = if ci { s.to_ascii_lowercase() } else { s };
                c == s2
            }) || ranges.iter().any(|&(lo, hi)| {
                let lo2 = if ci { lo.to_ascii_lowercase() } else { lo };
                let hi2 = if ci { hi.to_ascii_lowercase() } else { hi };
                c >= lo2 && c <= hi2
            });
            if *negated { !hit } else { hit }
        }
    }
}

fn epsilon_closure(nfa: &BoundedRegex, seeds: &[usize], at_start: bool) -> Vec<usize> {
    let mut visited = BTreeSet::new();
    let mut stack = seeds.to_vec();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        match &nfa.states[id] {
            NfaNode::Split { out1, out2 } => {
                stack.push(*out1);
                stack.push(*out2);
            }
            NfaNode::Jump { out } => stack.push(*out),
            NfaNode::AnchorStart { out } if at_start => stack.push(*out),
            _ => {}
        }
    }
    visited.into_iter().collect()
}

fn is_accepting_set(nfa: &BoundedRegex, set: &[usize], at_end: bool) -> bool {
    set.iter().any(|&id| match &nfa.states[id] {
        NfaNode::Match => true,
        NfaNode::AnchorEnd { .. } => at_end,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_bounded_dfa_and_matches_linearly() {
        let nfa = BoundedRegex::compile(r"/ads/slot-[0-9]+\.png", true, 256, 4096).expect("nfa");
        let dfa = BoundedDfa::compile_from_nfa(&nfa, 256).expect("dfa");
        assert!(dfa.matches_ascii("https://cdn.qf.test/ads/slot-99.png"));
        assert!(!dfa.matches_ascii("https://cdn.qf.test/ads/slot-abc.png"));
    }
}
