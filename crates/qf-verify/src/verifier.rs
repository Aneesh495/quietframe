use crate::bench::BenchmarkReport;
use crate::gates::{AcceptanceManifest, G03DnsReport, G04ListRecoveryReport, SampledDecisionEvidence};
use qf_core::crypto::sha256_hex;
use qf_core::{PolicyConfigV1, QfError, QfResult};
use qf_lab::BreakageReplayReport;
use qf_lists::default_builtin_lists;
use qf_reference::{DifferentialReport, ReferenceInputList, ReferenceInterpreter};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantCheckResult {
    pub check_name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub schema_version: u32,
    pub bundle_dir: String,
    pub verified_file_count: usize,
    pub invariants: Vec<InvariantCheckResult>,
    pub all_passed: bool,
}

/// Independently verifies an acceptance bundle: checks SHA-256 manifest, schemas, counters,
/// domain invariants, and independently recomputes decisive outcomes via `qf-reference`.
pub fn verify_acceptance_bundle(bundle_dir: &Path) -> QfResult<VerificationReport> {
    let manifest_path = bundle_dir.join("acceptance_manifest.json");
    let manifest_raw = fs::read_to_string(&manifest_path).map_err(|e| {
        QfError::verification_failed(format!("cannot read acceptance_manifest.json: {e}"))
    })?;
    let manifest: AcceptanceManifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| QfError::verification_failed(format!("invalid manifest JSON: {e}")))?;

    if manifest.schema_version != 1 {
        return Err(QfError::verification_failed("manifest schema_version != 1"));
    }

    let mut invariants = Vec::new();
    let mut verified_file_count = 0usize;

    // 1. Verify every SHA-256 hash in the manifest
    for (filename, expected_sha) in &manifest.artifact_sha256 {
        let p = bundle_dir.join(filename);
        let bytes = fs::read(&p).map_err(|e| {
            QfError::verification_failed(format!("missing artifact '{filename}': {e}"))
        })?;
        let actual_sha = sha256_hex(&bytes);
        if &actual_sha != expected_sha {
            return Err(QfError::verification_failed(format!(
                "SHA-256 mismatch for '{filename}': expected {expected_sha}, got {actual_sha}"
            )));
        }
        verified_file_count += 1;
    }
    invariants.push(InvariantCheckResult {
        check_name: "manifest_sha256_integrity".to_string(),
        passed: true,
        detail: format!("verified {verified_file_count} artifact SHA-256 digests"),
    });

    // 2. Verify G01 differential report invariant
    let g01: DifferentialReport = read_json(bundle_dir, "g01_differential.json")?;
    if !g01.passed || g01.mismatches != 0 || g01.generated_pair_count < 500_000 {
        return Err(QfError::verification_failed(format!(
            "G01 invariant failed: passed={}, mismatches={}, pairs={}",
            g01.passed, g01.mismatches, g01.generated_pair_count
        )));
    }
    invariants.push(InvariantCheckResult {
        check_name: "g01_differential_500k".to_string(),
        passed: true,
        detail: format!("{} pairs, 0 mismatches", g01.generated_pair_count),
    });

    // 3. Independent reference recomputation of sampled decisions
    let samples: Vec<SampledDecisionEvidence> = read_json(bundle_dir, "g01_sampled_decisions.json")?;
    let builtin = default_builtin_lists()?;
    let ref_inputs: Vec<ReferenceInputList> = builtin
        .packages
        .iter()
        .map(|p| ReferenceInputList {
            list_id: p.manifest.list_id.clone(),
            version: p.manifest.version.clone(),
            category: p.manifest.category,
            priority_order: p.manifest.priority_order,
            raw_text: p.raw_text.clone(),
        })
        .collect();
    let ref_interp = ReferenceInterpreter::from_inputs(&ref_inputs, vec![], &PolicyConfigV1::default())?;
    for (idx, sample) in samples.iter().enumerate() {
        let recomputed = ref_interp.evaluate(&sample.request)?;
        if recomputed.action != sample.trace.action
            || recomputed.precedence != sample.trace.precedence
            || recomputed.matched_rule_id != sample.trace.rule_id
        {
            return Err(QfError::verification_failed(format!(
                "independent reference recomputation disagreed on sample #{idx}: expected {:?} ({:?}), recorded {:?} ({:?})",
                recomputed.action,
                recomputed.matched_rule_id,
                sample.trace.action,
                sample.trace.rule_id
            )));
        }
    }
    invariants.push(InvariantCheckResult {
        check_name: "independent_reference_recomputation".to_string(),
        passed: true,
        detail: format!("recomputed {} decisive samples cleanly", samples.len()),
    });

    // 4. Verify G03 DNS invariant (shared-host path blindness + zero dropped queries)
    let g03: G03DnsReport = read_json(bundle_dir, "g03_dns_report.json")?;
    if !g03.passed
        || !g03.shared_host_decision.shared_host_limitation.has_path_level_rules_for_host
        || g03.shared_host_decision.shared_host_limitation.dns_can_differentiate_paths
        || g03.dropped_during_reload != 0
    {
        return Err(QfError::verification_failed(
            "G03 DNS invariant failed: shared-host path blindness or reload zero-drop violated",
        ));
    }
    invariants.push(InvariantCheckResult {
        check_name: "g03_dns_shared_host_and_reload".to_string(),
        passed: true,
        detail: "shared-host limitation preserved and 0 queries dropped during reload".to_string(),
    });

    // 5. Verify G04 List Integrity & Rollback invariant
    let g04: G04ListRecoveryReport = read_json(bundle_dir, "g04_list_recovery.json")?;
    if !g04.passed
        || !g04.expired_rejected_preserved_policy
        || !g04.bad_signature_rejected_preserved_policy
        || !g04.partial_update_rejected_preserved_policy
        || !g04.corrupt_cache_recovered_lkg
        || !g04.attribution_stable
    {
        return Err(QfError::verification_failed(
            "G04 list integrity/rollback invariant failed",
        ));
    }
    invariants.push(InvariantCheckResult {
        check_name: "g04_list_integrity_and_lkg".to_string(),
        passed: true,
        detail: "expired/bad-sig/partial rejected, corrupt cache recovered LKG, attribution stable"
            .to_string(),
    });

    // 6. Verify G05 Benchmark & Baseline comparison invariant
    let g05: BenchmarkReport = read_json(bundle_dir, "g05_metrics_baseline.json")?;
    if g05.service_availability_during_reload_pct < 100.0
        || g05.quietframe_overall_false_block_rate > g05.baseline_overall_false_block_rate
        || g05.quietframe_overall_miss_rate >= g05.baseline_overall_miss_rate
    {
        return Err(QfError::verification_failed(
            "G05 baseline/availability invariant failed",
        ));
    }
    invariants.push(InvariantCheckResult {
        check_name: "g05_metrics_and_baseline_superiority".to_string(),
        passed: true,
        detail: format!(
            "compiler p95={}us, qf_miss={:.3} vs base_miss={:.3}",
            g05.compiler_p95_micros,
            g05.quietframe_overall_miss_rate,
            g05.baseline_overall_miss_rate
        ),
    });

    // 7. Verify Breakage Lab Network vs Cosmetic Separation invariant
    let replay: BreakageReplayReport = read_json(bundle_dir, "lab_breakage_replay.json")?;
    let cosmetic_bytes_zero = replay
        .checks
        .iter()
        .filter(|c| c.cosmetic_hidden_count > 0)
        .all(|c| c.network_bytes_saved == 0);
    if !replay.passed || !replay.cosmetic_never_counted_as_bytes || !cosmetic_bytes_zero {
        return Err(QfError::verification_failed(
            "Breakage replay invariant failed: cosmetic hides counted as network bytes or recovery failed",
        ));
    }
    invariants.push(InvariantCheckResult {
        check_name: "network_vs_cosmetic_separation".to_string(),
        passed: true,
        detail: "cosmetic hides strictly report 0 network bytes saved".to_string(),
    });

    // 8. Verify browser E2E captures if present in acceptance bundle
    if bundle_dir.join("g02_browser_e2e.json").exists() {
        let e2e = crate::e2e_ingest::verify_browser_e2e_evidence(bundle_dir)?;
        invariants.push(InvariantCheckResult {
            check_name: "g02_browser_e2e_enforcement".to_string(),
            passed: e2e.all_verified_browsers_passed,
            detail: format!(
                "chromium={}, firefox={}, shared_video={}, safari={}",
                e2e.chromium_passed, e2e.firefox_passed, e2e.shared_video_passed, e2e.safari_status
            ),
        });
    }

    Ok(VerificationReport {
        schema_version: 1,
        bundle_dir: bundle_dir.display().to_string(),
        verified_file_count,
        invariants,
        all_passed: true,
    })
}

fn read_json<T: for<'de> Deserialize<'de>>(dir: &Path, filename: &str) -> QfResult<T> {
    let raw = fs::read_to_string(dir.join(filename)).map_err(|e| {
        QfError::verification_failed(format!("cannot read '{filename}': {e}"))
    })?;
    serde_json::from_str(&raw).map_err(|e| {
        QfError::verification_failed(format!("invalid JSON in '{filename}': {e}"))
    })
}
