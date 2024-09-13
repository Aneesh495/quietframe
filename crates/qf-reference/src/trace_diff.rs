use crate::generator::generate_corpus_pairs;
use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{PolicyCategory, PolicyConfigV1, QfResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepTraceDiffReport {
    pub requests_compared: usize,
    pub action_mismatches: usize,
    pub rule_id_mismatches: usize,
    pub list_id_mismatches: usize,
    pub passed: bool,
}

/// Compares `qf-compiler` and `qf-reference` across full `DecisionTrace` attribution fields
/// (`action`, `precedence`, `rule_id`, and `list_id`) on overlapping multi-list conflicts.
pub fn run_deep_trace_differential(
    seed: u64,
    rule_count: usize,
    request_count: usize,
) -> QfResult<DeepTraceDiffReport> {
    let corpus = generate_corpus_pairs(seed, rule_count, request_count);
    let cfg = PolicyConfigV1::default();

    let comp_in = vec![
        CompileInputList {
            list_id: "deep-a".into(),
            version: "1.0".into(),
            category: PolicyCategory::Ads,
            priority_order: 10,
            raw_text: corpus.rule_text_primary.clone(),
        },
        CompileInputList {
            list_id: "deep-b".into(),
            version: "1.0".into(),
            category: PolicyCategory::Trackers,
            priority_order: 20,
            raw_text: corpus.rule_text_secondary.clone(),
        },
    ];
    let ref_in = vec![
        ReferenceInputList {
            list_id: "deep-a".into(),
            version: "1.0".into(),
            category: PolicyCategory::Ads,
            priority_order: 10,
            raw_text: corpus.rule_text_primary,
        },
        ReferenceInputList {
            list_id: "deep-b".into(),
            version: "1.0".into(),
            category: PolicyCategory::Trackers,
            priority_order: 20,
            raw_text: corpus.rule_text_secondary,
        },
    ];

    let (compiled, _) = compile_parsed_rules(&comp_in, corpus.overrides.clone(), &cfg, 1200)?;
    let reference = ReferenceInterpreter::from_inputs(&ref_in, corpus.overrides, &cfg)?;

    let mut action_mismatches = 0usize;
    let mut rule_id_mismatches = 0usize;
    let mut list_id_mismatches = 0usize;

    for req in &corpus.requests {
        let c = evaluate_request(&compiled, req)?;
        let r = reference.evaluate(req)?;
        if c.action != r.action || c.precedence != r.precedence {
            action_mismatches += 1;
        }
        if c.rule_id != r.matched_rule_id {
            rule_id_mismatches += 1;
        }
        if c.list_id != r.matched_list_id {
            list_id_mismatches += 1;
        }
    }

    let passed = action_mismatches == 0 && rule_id_mismatches == 0 && list_id_mismatches == 0;
    Ok(DeepTraceDiffReport {
        requests_compared: corpus.requests.len(),
        action_mismatches,
        rule_id_mismatches,
        list_id_mismatches,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_trace_attribution_matches_between_compiler_and_reference() {
        let rep = run_deep_trace_differential(777, 150, 500).expect("deep trace");
        assert!(rep.passed, "mismatches: {rep:?}");
    }
}
