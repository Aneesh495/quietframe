use crate::regex_vm::{BoundedRegex, CharPredicate, NfaNode};
use serde::{Deserialize, Serialize};

/// Optimization classification for a compiled regular expression pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegexPromotionHint {
    KeepBoundedRegex,
    PromoteToExactSubstring,
    SimplifyRedundantBranches,
    HighBranchingReview,
}

/// Static complexity & cost estimate computed over a compiled `BoundedRegex` NFA graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexCostEstimate {
    pub pattern: String,
    pub state_count: usize,
    pub char_state_count: usize,
    pub split_state_count: usize,
    pub has_back_edge_loop: bool,
    pub extracted_literal_anchor: Option<String>,
    pub estimated_cost_score: u32,
    pub hint: RegexPromotionHint,
}

/// Analyzes a `BoundedRegex` NFA graph without executing against untrusted input:
/// 1. Counts branching (`Split`) vs matching (`Char`) states,
/// 2. Detects cyclic Kleene/plus back-edges,
/// 3. Extracts contiguous pure-literal strings suitable for Aho-Corasick prefiltering,
/// 4. Classifies whether the rule should stay a bounded regex or promote to fast literal matching.
pub fn analyze_regex_cost(regex: &BoundedRegex) -> RegexCostEstimate {
    let mut char_state_count = 0usize;
    let mut split_state_count = 0usize;
    let mut has_back_edge_loop = false;

    for (idx, node) in regex.states.iter().enumerate() {
        match node {
            NfaNode::Char { out, .. } => {
                char_state_count += 1;
                if *out <= idx {
                    has_back_edge_loop = true;
                }
            }
            NfaNode::Split { out1, out2 } => {
                split_state_count += 1;
                if *out1 <= idx || *out2 <= idx {
                    has_back_edge_loop = true;
                }
            }
            NfaNode::Jump { out } => {
                if *out <= idx {
                    has_back_edge_loop = true;
                }
            }
            NfaNode::Match | NfaNode::AnchorStart { .. } | NfaNode::AnchorEnd { .. } => {}
        }
    }

    let extracted_literal_anchor = extract_longest_literal_run(regex);
    let pure_linear_literals = split_state_count == 0
        && !has_back_edge_loop
        && extracted_literal_anchor
            .as_ref()
            .is_some_and(|lit| lit.len() == char_state_count && lit.len() >= 4);

    let estimated_cost_score = (char_state_count as u32)
        + (split_state_count as u32) * 3
        + if has_back_edge_loop { 12 } else { 0 };

    let hint = if pure_linear_literals {
        RegexPromotionHint::PromoteToExactSubstring
    } else if split_state_count >= 12 || estimated_cost_score >= 60 {
        RegexPromotionHint::HighBranchingReview
    } else if split_state_count > 4 && !has_back_edge_loop {
        RegexPromotionHint::SimplifyRedundantBranches
    } else {
        RegexPromotionHint::KeepBoundedRegex
    };

    RegexCostEstimate {
        pattern: regex.pattern.clone(),
        state_count: regex.states.len(),
        char_state_count,
        split_state_count,
        has_back_edge_loop,
        extracted_literal_anchor,
        estimated_cost_score,
        hint,
    }
}

/// Walks the linear start chain or sequential `CharPredicate::Literal` runs inside `regex`
/// to discover a contiguous multi-byte literal anchor for prefiltering.
pub fn extract_longest_literal_run(regex: &BoundedRegex) -> Option<String> {
    let mut best = String::new();
    let mut current = String::new();
    let mut prev_out: Option<usize> = None;

    for (idx, node) in regex.states.iter().enumerate() {
        if let NfaNode::Char {
            pred: CharPredicate::Literal(ch),
            out,
        } = node
        {
            if prev_out.is_none() || prev_out == Some(idx) {
                current.push(*ch);
            } else {
                if current.len() > best.len() {
                    best = std::mem::take(&mut current);
                } else {
                    current.clear();
                }
                current.push(*ch);
            }
            prev_out = Some(*out);
        } else {
            if current.len() > best.len() {
                best = std::mem::take(&mut current);
            } else {
                current.clear();
            }
            prev_out = None;
        }
    }
    if current.len() > best.len() {
        best = current;
    }

    if best.len() >= 3 {
        Some(best)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_linear_regex_promotion_and_branching_loops() {
        let simple = BoundedRegex::compile(r"trackbanner", true, 128, 1024).expect("simple");
        let c1 = analyze_regex_cost(&simple);
        assert_eq!(c1.hint, RegexPromotionHint::PromoteToExactSubstring);
        assert_eq!(c1.extracted_literal_anchor.as_deref(), Some("trackbanner"));

        let looped =
            BoundedRegex::compile(r"ads/[0-9]+/(slot|frame)\.js", true, 128, 1024).expect("looped");
        let c2 = analyze_regex_cost(&looped);
        assert!(c2.has_back_edge_loop);
        assert!(c2.split_state_count >= 2);
        assert_ne!(c2.hint, RegexPromotionHint::PromoteToExactSubstring);
    }
}
