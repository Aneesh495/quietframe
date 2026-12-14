use crate::synthetic_catalog::build_synthetic_site_catalog;
use qf_compiler::ir::CompiledPolicy;
use qf_compiler::{evaluate_cosmetic, evaluate_request};
use qf_core::metrics::LatencyHistogram;
use qf_core::QfResult;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioProfileSummary {
    pub scenario_id: String,
    pub requests_checked: usize,
    pub matched_expected: usize,
    pub cosmetic_selectors_active: usize,
    pub p50_eval_us: u64,
    pub p95_eval_us: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabProfileReport {
    pub total_scenarios: usize,
    pub total_requests_profiled: usize,
    pub overall_p50_us: u64,
    pub overall_p95_us: u64,
    pub mean_eval_us: f64,
    pub scenarios: Vec<ScenarioProfileSummary>,
    pub all_scenarios_passed: bool,
}

/// Profiles all synthetic multi-site scenarios over `iterations` passes using Welford + Histogram metrics.
pub fn run_lab_traffic_profiler(
    policy: &CompiledPolicy,
    iterations: usize,
    now_unix: u64,
) -> QfResult<LabProfileReport> {
    let catalog = build_synthetic_site_catalog(now_unix);
    let mut overall_hist = LatencyHistogram::new();
    let mut summaries = Vec::with_capacity(catalog.len());
    let mut all_passed = true;

    for scenario in &catalog {
        let mut sc_hist = LatencyHistogram::new();
        let mut matched_expected = 0usize;

        for iter in 0..iterations.max(1) {
            for item in &scenario.requests {
                let t0 = Instant::now();
                let trace = evaluate_request(policy, &item.request)?;
                let elapsed_us = t0.elapsed().as_micros() as u64;
                sc_hist.observe_us(elapsed_us);
                overall_hist.observe_us(elapsed_us);
                if iter == 0 {
                    if trace.action == item.expected_action {
                        matched_expected += 1;
                    } else {
                        all_passed = false;
                    }
                }
            }
        }

        let init_host = qf_core::url::CanonicalUrl::parse(&scenario.initiator_url)
            .map(|u| u.host.ascii)
            .unwrap_or_else(|_| "qf.test".to_string());
        let cos = evaluate_cosmetic(policy, &init_host, now_unix);

        summaries.push(ScenarioProfileSummary {
            scenario_id: scenario.scenario_id.clone(),
            requests_checked: scenario.requests.len(),
            matched_expected,
            cosmetic_selectors_active: cos.selectors_to_hide.len(),
            p50_eval_us: sc_hist.quantile_us(0.50),
            p95_eval_us: sc_hist.quantile_us(0.95),
        });
    }

    Ok(LabProfileReport {
        total_scenarios: summaries.len(),
        total_requests_profiled: overall_hist.total_count as usize,
        overall_p50_us: overall_hist.quantile_us(0.50),
        overall_p95_us: overall_hist.quantile_us(0.95),
        mean_eval_us: overall_hist.tracker.mean,
        scenarios: summaries,
        all_scenarios_passed: all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn profiles_all_multi_site_scenarios_cleanly() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let (policy, _) =
            compile_lists(&refs, vec![], &PolicyConfigV1::default(), 1_765_000_100).expect("compile");
        let report = run_lab_traffic_profiler(&policy, 10, 1_765_000_100).expect("profile");
        assert!(report.all_scenarios_passed);
        assert_eq!(report.total_scenarios, 3);
    }
}
