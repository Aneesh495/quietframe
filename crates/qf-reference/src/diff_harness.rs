use crate::generator::generate_corpus_pairs;
use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{PolicyCategory, PolicyConfigV1, QfResult, RuleAction};
use qf_lists::default_builtin_lists;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Recorded mismatch if compiler and independent reference interpreter ever disagree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MismatchSample {
    pub request_index: usize,
    pub request_url: String,
    pub compiler_action: RuleAction,
    pub reference_action: RuleAction,
    pub compiler_rule_id: Option<String>,
    pub reference_rule_id: Option<String>,
}

/// Evidence report for Gate G01 differential verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialReport {
    pub seed: u64,
    pub generated_rule_count: usize,
    pub generated_request_count: usize,
    pub generated_pair_count: usize,
    pub real_sample_rule_count: usize,
    pub real_sample_request_count: usize,
    pub quota_limit_tested: usize,
    pub quota_evicted_rules: usize,
    pub total_requests_checked: usize,
    pub mismatches: usize,
    pub mismatch_samples: Vec<MismatchSample>,
    pub elapsed_ms: u64,
    pub passed: bool,
}

/// Runs Gate G01: compares `qf-compiler` vs `qf-reference` across >= 500,000 generated rule/request
/// pairs plus the versioned builtin rule sample, including quota eviction and inconsistent updates.
pub fn run_g01_differential_suite(
    seed: u64,
    rule_count: usize,
    request_count: usize,
    quota_limit: usize,
) -> QfResult<DifferentialReport> {
    let started = Instant::now();
    let corpus = generate_corpus_pairs(seed, rule_count, request_count);

    let mut cfg = PolicyConfigV1::default();
    cfg.max_total_rules = quota_limit;
    cfg.max_rules_per_list = quota_limit;

    let comp_inputs = vec![
        CompileInputList {
            list_id: "gen-primary".to_string(),
            version: "1.0.0".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 10,
            raw_text: corpus.rule_text_primary.clone(),
        },
        CompileInputList {
            list_id: "gen-secondary".to_string(),
            version: "1.0.1".to_string(),
            category: PolicyCategory::Trackers,
            priority_order: 20,
            raw_text: corpus.rule_text_secondary.clone(),
        },
    ];

    let ref_inputs = vec![
        ReferenceInputList {
            list_id: "gen-primary".to_string(),
            version: "1.0.0".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 10,
            raw_text: corpus.rule_text_primary,
        },
        ReferenceInputList {
            list_id: "gen-secondary".to_string(),
            version: "1.0.1".to_string(),
            category: PolicyCategory::Trackers,
            priority_order: 20,
            raw_text: corpus.rule_text_secondary,
        },
    ];

    let (compiled, compile_report) =
        compile_parsed_rules(&comp_inputs, corpus.overrides.clone(), &cfg, 1500)?;
    let reference = ReferenceInterpreter::from_inputs(&ref_inputs, corpus.overrides, &cfg)?;

    let mut mismatches = 0usize;
    let mut mismatch_samples = Vec::new();

    for (idx, req) in corpus.requests.iter().enumerate() {
        let c_res = evaluate_request(&compiled, req)?;
        let r_res = reference.evaluate(req)?;
        if c_res.action != r_res.action || c_res.precedence != r_res.precedence {
            mismatches += 1;
            if mismatch_samples.len() < 10 {
                mismatch_samples.push(MismatchSample {
                    request_index: idx,
                    request_url: req.request_url.clone(),
                    compiler_action: c_res.action,
                    reference_action: r_res.action,
                    compiler_rule_id: c_res.rule_id,
                    reference_rule_id: r_res.matched_rule_id,
                });
            }
        }
    }

    // Also run versioned real/builtin rule sample check
    let bundle = default_builtin_lists()?;
    let mut real_comp_inputs = Vec::new();
    let mut real_ref_inputs = Vec::new();
    for pkg in &bundle.packages {
        real_comp_inputs.push(CompileInputList {
            list_id: pkg.manifest.list_id.clone(),
            version: pkg.manifest.version.clone(),
            category: pkg.manifest.category,
            priority_order: pkg.manifest.priority_order,
            raw_text: pkg.raw_text.clone(),
        });
        real_ref_inputs.push(ReferenceInputList {
            list_id: pkg.manifest.list_id.clone(),
            version: pkg.manifest.version.clone(),
            category: pkg.manifest.category,
            priority_order: pkg.manifest.priority_order,
            raw_text: pkg.raw_text.clone(),
        });
    }

    let full_cfg = PolicyConfigV1::default();
    let (real_compiled, _) = compile_parsed_rules(&real_comp_inputs, vec![], &full_cfg, 1_765_000_100)?;
    let real_ref = ReferenceInterpreter::from_inputs(&real_ref_inputs, vec![], &full_cfg)?;

    let real_requests = corpus.requests.iter().take(500).collect::<Vec<_>>();
    for (idx, req) in real_requests.iter().enumerate() {
        let c_res = evaluate_request(&real_compiled, req)?;
        let r_res = real_ref.evaluate(req)?;
        if c_res.action != r_res.action || c_res.precedence != r_res.precedence {
            mismatches += 1;
            if mismatch_samples.len() < 10 {
                mismatch_samples.push(MismatchSample {
                    request_index: corpus.requests.len() + idx,
                    request_url: req.request_url.clone(),
                    compiler_action: c_res.action,
                    reference_action: r_res.action,
                    compiler_rule_id: c_res.rule_id,
                    reference_rule_id: r_res.matched_rule_id,
                });
            }
        }
    }

    let total_checked = corpus.requests.len() + real_requests.len();
    let passed = mismatches == 0 && corpus.total_rule_request_pairs >= 500_000;

    Ok(DifferentialReport {
        seed,
        generated_rule_count: rule_count,
        generated_request_count: request_count,
        generated_pair_count: corpus.total_rule_request_pairs,
        real_sample_rule_count: real_compiled.network_rules.len(),
        real_sample_request_count: real_requests.len(),
        quota_limit_tested: quota_limit,
        quota_evicted_rules: compile_report.quota_report.evicted_quota_count,
        total_requests_checked: total_checked,
        mismatches,
        mismatch_samples,
        elapsed_ms: started.elapsed().as_millis() as u64,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g01_differential_matches_500k_pairs_with_zero_mismatches() {
        // 250 rules * 2000 requests = 500,000 rule/request pairs, quota=180 exercises eviction too!
        let report = run_g01_differential_suite(20261214, 250, 2000, 180).expect("g01");
        assert_eq!(report.mismatches, 0, "mismatches: {:?}", report.mismatch_samples);
        assert!(report.quota_evicted_rules > 0);
        assert!(report.passed);
    }
}
