use crate::bench::BenchmarkReport;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Latency percentile summary computed over a sorted sample slice (microseconds).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyQuantiles {
    pub sample_count: usize,
    pub min_us: f64,
    pub p50_us: f64,
    pub p90_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
    pub stddev_us: f64,
}

/// Two-proportion statistical comparison comparing QuietFrame vs the simple baseline engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatisticalComparisonReport {
    pub total_samples: usize,
    pub qf_miss_rate: f64,
    pub baseline_miss_rate: f64,
    pub absolute_miss_reduction: f64,
    pub relative_miss_reduction_pct: f64,
    pub two_proportion_z_stat: f64,
    pub qf_false_block_rate: f64,
    pub baseline_false_block_rate: f64,
    pub compiler_p95_within_budget: bool,
    pub statistically_superior: bool,
}

/// Computes order-statistic percentiles (`p50`, `p90`, `p95`, `p99`), mean, and sample standard deviation.
pub fn compute_latency_quantiles(samples_us: &[f64]) -> QfResult<LatencyQuantiles> {
    if samples_us.is_empty() {
        return Err(QfError::config_invalid(
            "cannot compute quantiles over empty sample slice",
        ));
    }
    let mut sorted = samples_us.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();

    let mean_us = sorted.iter().sum::<f64>() / (n as f64);
    let variance = if n < 2 {
        0.0
    } else {
        sorted
            .iter()
            .map(|x| {
                let d = *x - mean_us;
                d * d
            })
            .sum::<f64>()
            / ((n - 1) as f64)
    };

    Ok(LatencyQuantiles {
        sample_count: n,
        min_us: sorted[0],
        p50_us: percentile_at(&sorted, 0.50),
        p90_us: percentile_at(&sorted, 0.90),
        p95_us: percentile_at(&sorted, 0.95),
        p99_us: percentile_at(&sorted, 0.99),
        max_us: sorted[n - 1],
        mean_us,
        stddev_us: variance.sqrt(),
    })
}

/// Evaluates Gate G05 `BenchmarkReport` with a two-proportion z-test comparing
/// QuietFrame overall miss rate against simple baseline miss rate across sampled evaluations.
pub fn analyze_g05_significance(
    bench: &BenchmarkReport,
    max_p95_budget_us: u64,
) -> StatisticalComparisonReport {
    let total_samples: usize = bench
        .by_resource_type
        .iter()
        .map(|r| r.total_samples)
        .sum::<usize>()
        .max(1);

    let p1 = bench.quietframe_overall_miss_rate.clamp(0.0, 1.0);
    let p2 = bench.baseline_overall_miss_rate.clamp(0.0, 1.0);
    let diff = p2 - p1;
    let rel_pct = if p2 > 1e-9 { (diff / p2) * 100.0 } else { 0.0 };

    let pooled = ((p1 + p2) * 0.5).clamp(1e-9, 1.0 - 1e-9);
    let se = (pooled * (1.0 - pooled) * (2.0 / (total_samples as f64))).sqrt();
    let z = if se > 1e-12 { diff / se } else { 0.0 };

    let compiler_p95_within_budget = bench.compiler_p95_micros <= max_p95_budget_us;
    let statistically_superior = p1 < p2
        && bench.quietframe_overall_false_block_rate <= bench.baseline_overall_false_block_rate
        && z >= 1.96;

    StatisticalComparisonReport {
        total_samples,
        qf_miss_rate: p1,
        baseline_miss_rate: p2,
        absolute_miss_reduction: diff,
        relative_miss_reduction_pct: rel_pct,
        two_proportion_z_stat: z,
        qf_false_block_rate: bench.quietframe_overall_false_block_rate,
        baseline_false_block_rate: bench.baseline_overall_false_block_rate,
        compiler_p95_within_budget,
        statistically_superior,
    }
}

fn percentile_at(sorted: &[f64], q: f64) -> f64 {
    let idx = ((sorted.len() - 1) as f64 * q.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::run_benchmark_and_baseline;

    #[test]
    fn computes_percentiles_and_verifies_g05_significance() {
        let q = compute_latency_quantiles(&[5.0, 8.0, 10.0, 12.0, 15.0, 20.0, 50.0]).expect("q");
        assert_eq!(q.min_us, 5.0);
        assert_eq!(q.p50_us, 12.0);
        assert!(q.p95_us >= q.p90_us);

        let bench = run_benchmark_and_baseline().expect("bench");
        let cmp = analyze_g05_significance(&bench, 15_000_000);
        assert!(cmp.compiler_p95_within_budget);
        assert!(cmp.qf_miss_rate < cmp.baseline_miss_rate);
    }
}
