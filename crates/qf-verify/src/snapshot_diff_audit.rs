use crate::bench::BenchmarkReport;
use crate::gates::G03DnsReport;
use qf_core::{QfError, QfResult};
use qf_lab::BreakageReplayReport;
use qf_reference::DifferentialReport;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Regression comparison summary across two persisted acceptance bundle directories (`baseline` vs `candidate`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcceptanceRegressionReport {
    pub baseline_dir: String,
    pub candidate_dir: String,
    pub g01_pairs_delta: i64,
    pub compiler_p95_delta_micros: i64,
    pub qf_miss_rate_delta: f64,
    pub qf_false_block_rate_delta: f64,
    pub eval_throughput_delta_pct: f64,
    pub regression_reasons: Vec<String>,
    pub regression_free: bool,
}

/// Compares a candidate acceptance bundle against an earlier verified baseline acceptance bundle,
/// rejecting cleanly if differential equivalence breaks, DNS drops appear, false blocks increase,
/// or throughput regresses beyond `max_throughput_drop_pct`.
pub fn audit_acceptance_regression(
    baseline_dir: &Path,
    candidate_dir: &Path,
    max_throughput_drop_pct: f64,
) -> QfResult<AcceptanceRegressionReport> {
    let base_g01: DifferentialReport = read_j(baseline_dir, "g01_differential.json")?;
    let cand_g01: DifferentialReport = read_j(candidate_dir, "g01_differential.json")?;

    let base_g03: G03DnsReport = read_j(baseline_dir, "g03_dns_report.json")?;
    let cand_g03: G03DnsReport = read_j(candidate_dir, "g03_dns_report.json")?;

    let base_g05: BenchmarkReport = read_j(baseline_dir, "g05_metrics_baseline.json")?;
    let cand_g05: BenchmarkReport = read_j(candidate_dir, "g05_metrics_baseline.json")?;

    let base_lab: BreakageReplayReport = read_j(baseline_dir, "lab_breakage_replay.json")?;
    let cand_lab: BreakageReplayReport = read_j(candidate_dir, "lab_breakage_replay.json")?;

    let mut regression_reasons = Vec::new();

    if !cand_g01.passed || cand_g01.mismatches > 0 {
        regression_reasons.push(format!(
            "Candidate G01 failed or reported {} mismatches",
            cand_g01.mismatches
        ));
    }
    if cand_g01.generated_pair_count < base_g01.generated_pair_count {
        regression_reasons.push(format!(
            "G01 pair coverage dropped from {} to {}",
            base_g01.generated_pair_count, cand_g01.generated_pair_count
        ));
    }

    if !cand_g03.passed || cand_g03.dropped_during_reload > base_g03.dropped_during_reload {
        regression_reasons.push(format!(
            "Candidate G03 dropped {} queries during reload (baseline {})",
            cand_g03.dropped_during_reload, base_g03.dropped_during_reload
        ));
    }

    let miss_delta = cand_g05.quietframe_overall_miss_rate - base_g05.quietframe_overall_miss_rate;
    let fb_delta =
        cand_g05.quietframe_overall_false_block_rate - base_g05.quietframe_overall_false_block_rate;
    if miss_delta > 0.005 {
        regression_reasons.push(format!("QuietFrame miss rate regressed by +{miss_delta:.4}"));
    }
    if fb_delta > 0.005 {
        regression_reasons.push(format!(
            "QuietFrame false-block rate regressed by +{fb_delta:.4}"
        ));
    }

    let tp_delta_pct = if base_g05.eval_requests_per_sec > 1.0 {
        ((cand_g05.eval_requests_per_sec - base_g05.eval_requests_per_sec)
            / base_g05.eval_requests_per_sec)
            * 100.0
    } else {
        0.0
    };
    if tp_delta_pct < -max_throughput_drop_pct.abs() {
        regression_reasons.push(format!(
            "Throughput dropped by {:.1}% (exceeds allowed {:.1}%)",
            -tp_delta_pct, max_throughput_drop_pct
        ));
    }

    if !cand_lab.passed
        || !cand_lab.cosmetic_never_counted_as_bytes
        || cand_lab.checks.len() < base_lab.checks.len()
    {
        regression_reasons.push("Breakage lab coverage or telemetry separation regressed".into());
    }

    Ok(AcceptanceRegressionReport {
        baseline_dir: baseline_dir.display().to_string(),
        candidate_dir: candidate_dir.display().to_string(),
        g01_pairs_delta: (cand_g01.generated_pair_count as i64)
            - (base_g01.generated_pair_count as i64),
        compiler_p95_delta_micros: (cand_g05.compiler_p95_micros as i64)
            - (base_g05.compiler_p95_micros as i64),
        qf_miss_rate_delta: miss_delta,
        qf_false_block_rate_delta: fb_delta,
        eval_throughput_delta_pct: tp_delta_pct,
        regression_free: regression_reasons.is_empty(),
        regression_reasons,
    })
}

fn read_j<T: for<'de> Deserialize<'de>>(dir: &Path, filename: &str) -> QfResult<T> {
    let raw = fs::read_to_string(dir.join(filename))
        .map_err(|e| QfError::verification_failed(format!("read {filename}: {e}")))?;
    serde_json::from_str(&raw)
        .map_err(|e| QfError::verification_failed(format!("parse {filename}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::run_acceptance_campaign;

    #[tokio::test]
    async fn passes_identical_bundle_and_detects_false_block_regression() {
        let dir = std::env::temp_dir().join(format!("qf_snap_diff_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let base_dir = dir.join("base");
        let cand_dir = dir.join("cand");
        let _ = run_acceptance_campaign(&base_dir, "v1").await.expect("base");
        let _ = run_acceptance_campaign(&cand_dir, "v2").await.expect("cand");

        let ok = audit_acceptance_regression(&base_dir, &cand_dir, 95.0).expect("ok");
        assert!(ok.regression_free, "reasons: {:?}", ok.regression_reasons);

        // Mutate candidate false-block rate to simulate accuracy regression
        let mut g05: BenchmarkReport = read_j(&cand_dir, "g05_metrics_baseline.json").expect("read");
        g05.quietframe_overall_false_block_rate += 0.15;
        fs::write(
            cand_dir.join("g05_metrics_baseline.json"),
            serde_json::to_vec_pretty(&g05).unwrap(),
        )
        .unwrap();

        let reg = audit_acceptance_regression(&base_dir, &cand_dir, 95.0).expect("reg");
        assert!(!reg.regression_free);
        assert!(reg
            .regression_reasons
            .iter()
            .any(|r| r.contains("false-block rate")));
        let _ = fs::remove_dir_all(&dir);
    }
}
