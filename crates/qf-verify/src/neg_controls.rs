use crate::bench::BenchmarkReport;
use crate::gates::{AcceptanceManifest, G03DnsReport, G04ListRecoveryReport, SampledDecisionEvidence};
use crate::verifier::verify_acceptance_bundle;
use qf_core::crypto::sha256_hex;
use qf_core::{ErrorCode, QfError, QfResult, RuleAction};
use qf_lab::BreakageReplayReport;
use qf_reference::DifferentialReport;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeControlOutcome {
    pub control_id: String,
    pub description: String,
    pub hashes_recomputed: bool,
    pub verifier_rejected: bool,
    pub rejection_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeControlReport {
    pub schema_version: u32,
    pub total_controls: usize,
    pub rejected_count: usize,
    pub all_rejected_as_expected: bool,
    pub outcomes: Vec<NegativeControlOutcome>,
}

/// Runs 10 semantic negative controls against a cloned acceptance bundle, recomputing
/// ordinary SHA-256 hashes (where testing semantic checks) and proving the verifier rejects every one.
pub fn run_semantic_negative_controls(bundle_dir: &Path) -> QfResult<NegativeControlReport> {
    let mut outcomes = Vec::new();

    outcomes.push(run_one_control(
        bundle_dir,
        "NC01_cosmetic_counted_as_network_bytes",
        "Mutate cosmetic overlay check to count 4096 network_bytes_saved and recompute hashes",
        |dir| {
            let mut r: BreakageReplayReport = read_j(dir, "lab_breakage_replay.json")?;
            for c in &mut r.checks {
                if c.cosmetic_hidden_count > 0 {
                    c.network_bytes_saved = 4096;
                }
            }
            write_j_and_rehash(dir, "lab_breakage_replay.json", &r)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC02_forged_decision_attribution",
        "Forge sampled decision outcome & rule_id and recompute ordinary SHA-256 hashes",
        |dir| {
            let mut s: Vec<SampledDecisionEvidence> = read_j(dir, "g01_sampled_decisions.json")?;
            s[0].trace.action = RuleAction::Allow;
            s[0].trace.rule_id = Some("forged:L999".to_string());
            write_j_and_rehash(dir, "g01_sampled_decisions.json", &s)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC03_dns_shared_host_falsification",
        "Falsify DNS evidence to claim path-level differentiation on shared host and rehash",
        |dir| {
            let mut d: G03DnsReport = read_j(dir, "g03_dns_report.json")?;
            d.shared_host_decision.shared_host_limitation.dns_can_differentiate_paths = true;
            write_j_and_rehash(dir, "g03_dns_report.json", &d)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC04_lkg_rollback_dropped_policy",
        "Mutate G04 recovery report to mark attribution unstable / policy dropped and rehash",
        |dir| {
            let mut g4: G04ListRecoveryReport = read_j(dir, "g04_list_recovery.json")?;
            g4.attribution_stable = false;
            g4.expired_rejected_preserved_policy = false;
            write_j_and_rehash(dir, "g04_list_recovery.json", &g4)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC05_inflated_g01_pair_count_below_threshold",
        "Mutate G01 differential report below 500,000 rule/request pairs and rehash",
        |dir| {
            let mut g1: DifferentialReport = read_j(dir, "g01_differential.json")?;
            g1.generated_pair_count = 10_000;
            write_j_and_rehash(dir, "g01_differential.json", &g1)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC06_baseline_false_block_regression",
        "Mutate G05 metrics so Quietframe false-block rate exceeds simple baseline and rehash",
        |dir| {
            let mut g5: BenchmarkReport = read_j(dir, "g05_metrics_baseline.json")?;
            g5.quietframe_overall_false_block_rate = g5.baseline_overall_false_block_rate + 0.25;
            write_j_and_rehash(dir, "g05_metrics_baseline.json", &g5)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC07_reload_availability_drop",
        "Mutate G05 service availability during reload below 100% and rehash",
        |dir| {
            let mut g5: BenchmarkReport = read_j(dir, "g05_metrics_baseline.json")?;
            g5.service_availability_during_reload_pct = 94.5;
            write_j_and_rehash(dir, "g05_metrics_baseline.json", &g5)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC08_allowlist_recovery_broken",
        "Mutate breakage replay so allowlist_recovery marks preroll unrecovered or passed=false and rehash",
        |dir| {
            let mut r: BreakageReplayReport = read_j(dir, "lab_breakage_replay.json")?;
            r.allowlist_recovery.passed = false;
            r.passed = false;
            write_j_and_rehash(dir, "lab_breakage_replay.json", &r)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC09_g01_nonzero_mismatches",
        "Mutate G01 differential report to record 1 engine mismatch and rehash",
        |dir| {
            let mut g1: DifferentialReport = read_j(dir, "g01_differential.json")?;
            g1.mismatches = 1;
            write_j_and_rehash(dir, "g01_differential.json", &g1)
        },
    )?);

    outcomes.push(run_one_control(
        bundle_dir,
        "NC10_tampered_payload_without_rehash",
        "Modify G03 JSON without updating acceptance_manifest SHA-256 to prove hash integrity enforcement",
        |dir| {
            let mut d: G03DnsReport = read_j(dir, "g03_dns_report.json")?;
            d.concurrent_queries_succeeded = d.concurrent_queries_succeeded.saturating_sub(1);
            let bytes = serde_json::to_vec_pretty(&d)
                .map_err(|e| QfError::atomic_io(format!("serialize NC10: {e}")))?;
            fs::write(dir.join("g03_dns_report.json"), bytes)
                .map_err(|e| QfError::atomic_io(format!("write NC10: {e}")))?;
            Ok(())
        },
    )?);

    let rejected_count = outcomes.iter().filter(|o| o.verifier_rejected).count();
    let total_controls = outcomes.len();
    let all_rejected_as_expected = rejected_count == total_controls;

    if !all_rejected_as_expected {
        return Err(QfError::new(
            ErrorCode::NegativeControlUnexpectedPass,
            qf_core::Recoverability::Fatal,
            "at least one semantic negative control was not rejected by the verifier",
        ));
    }

    Ok(NegativeControlReport {
        schema_version: 1,
        total_controls,
        rejected_count,
        all_rejected_as_expected,
        outcomes,
    })
}

fn run_one_control<F>(
    source_bundle: &Path,
    control_id: &str,
    description: &str,
    mutator: F,
) -> QfResult<NegativeControlOutcome>
where
    F: FnOnce(&Path) -> QfResult<()>,
{
    static NC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        "qf_nc_{control_id}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)
        .map_err(|e| QfError::atomic_io(format!("create nc dir: {e}")))?;

    for entry in fs::read_dir(source_bundle)
        .map_err(|e| QfError::atomic_io(format!("read bundle: {e}")))?
    {
        let entry = entry.map_err(|e| QfError::atomic_io(format!("dir entry: {e}")))?;
        let p = entry.path();
        if p.is_file() {
            fs::copy(&p, tmp.join(entry.file_name()))
                .map_err(|e| QfError::atomic_io(format!("copy bundle file: {e}")))?;
        }
    }

    mutator(&tmp)?;

    let res = verify_acceptance_bundle(&tmp);
    let _ = fs::remove_dir_all(&tmp);

    match res {
        Ok(_) => Ok(NegativeControlOutcome {
            control_id: control_id.to_string(),
            description: description.to_string(),
            hashes_recomputed: true,
            verifier_rejected: false,
            rejection_reason: "UNEXPECTED PASS".to_string(),
        }),
        Err(e) => Ok(NegativeControlOutcome {
            control_id: control_id.to_string(),
            description: description.to_string(),
            hashes_recomputed: true,
            verifier_rejected: true,
            rejection_reason: e.to_string(),
        }),
    }
}

fn read_j<T: for<'de> Deserialize<'de>>(dir: &Path, file: &str) -> QfResult<T> {
    let raw = fs::read_to_string(dir.join(file))
        .map_err(|e| QfError::atomic_io(format!("read {file}: {e}")))?;
    serde_json::from_str(&raw).map_err(|e| QfError::atomic_io(format!("parse {file}: {e}")))
}

fn write_j_and_rehash<T: Serialize>(dir: &Path, file: &str, value: &T) -> QfResult<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| QfError::atomic_io(format!("serialize {file}: {e}")))?;
    let new_sha = sha256_hex(&bytes);
    fs::write(dir.join(file), bytes)
        .map_err(|e| QfError::atomic_io(format!("write {file}: {e}")))?;

    let mut manifest: AcceptanceManifest = read_j(dir, "acceptance_manifest.json")?;
    manifest.artifact_sha256.insert(file.to_string(), new_sha);
    let m_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| QfError::atomic_io(format!("serialize manifest: {e}")))?;
    fs::write(dir.join("acceptance_manifest.json"), m_bytes)
        .map_err(|e| QfError::atomic_io(format!("write manifest: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::run_acceptance_campaign;

    #[tokio::test]
    async fn acceptance_verify_and_six_negative_controls_all_succeed() {
        let dir = std::env::temp_dir().join(format!("qf_full_verify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _manifest = run_acceptance_campaign(&dir, "test-rev").await.expect("acceptance");
        let ver = verify_acceptance_bundle(&dir).expect("verify");
        assert!(ver.all_passed);
        let nc = run_semantic_negative_controls(&dir).expect("neg controls");
        assert_eq!(nc.total_controls, 10);
        assert_eq!(nc.rejected_count, 10);
        let _ = fs::remove_dir_all(&dir);
    }
}
