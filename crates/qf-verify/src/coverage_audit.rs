use crate::gates::AcceptanceManifest;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Mapping entry verifying traceability between an acceptance gate ID and its persisted artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateTraceabilityRow {
    pub gate_id: String,
    pub artifact_files: Vec<String>,
    pub all_files_present: bool,
    pub all_files_in_manifest: bool,
    pub verified_revision: String,
}

/// Complete audit report proving all expected acceptance artifacts are present and SHA-256 registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceCoverageAudit {
    pub schema_version: u32,
    pub bundle_dir: String,
    pub manifest_revision: String,
    pub total_manifest_entries: usize,
    pub rows: Vec<GateTraceabilityRow>,
    pub browser_e2e_present: bool,
    pub missing_core_artifacts: Vec<String>,
    pub passed: bool,
}

/// Core artifacts required by every `make acceptance` run before browser E2E merge.
const CORE_GATE_ARTIFACTS: &[(&str, &[&str])] = &[
    (
        "G01_differential_and_sampled_decisions",
        &["g01_differential.json", "g01_sampled_decisions.json"],
    ),
    ("G03_dns_and_shared_host", &["g03_dns_report.json"]),
    ("G04_list_integrity_and_lkg", &["g04_list_recovery.json"]),
    (
        "G05_benchmark_and_baseline",
        &["g05_metrics_baseline.json"],
    ),
    (
        "Lab_breakage_and_separation",
        &["lab_breakage_replay.json"],
    ),
];

/// Audits artifact traceability and SHA-256 manifest completeness inside `bundle_dir`.
pub fn audit_acceptance_coverage(bundle_dir: &Path) -> QfResult<AcceptanceCoverageAudit> {
    let manifest_raw = fs::read_to_string(bundle_dir.join("acceptance_manifest.json"))
        .map_err(|e| QfError::verification_failed(format!("read acceptance_manifest.json: {e}")))?;
    let manifest: AcceptanceManifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| QfError::verification_failed(format!("parse acceptance_manifest.json: {e}")))?;

    let sha_map: &BTreeMap<String, String> = &manifest.artifact_sha256;
    let mut rows = Vec::new();
    let mut missing_core_artifacts = Vec::new();

    for &(gate_id, files) in CORE_GATE_ARTIFACTS {
        let mut all_present = true;
        let mut all_manifest = true;
        let mut names = Vec::new();
        for &fname in files {
            names.push(fname.to_string());
            if !bundle_dir.join(fname).is_file() {
                all_present = false;
                missing_core_artifacts.push(fname.to_string());
            }
            if !sha_map.contains_key(fname) {
                all_manifest = false;
            }
        }
        rows.push(GateTraceabilityRow {
            gate_id: gate_id.to_string(),
            artifact_files: names,
            all_files_present: all_present,
            all_files_in_manifest: all_manifest,
            verified_revision: manifest.source_git_revision.clone(),
        });
    }

    let browser_e2e_files = [
        "g02_browser_e2e.json",
        "shared_video_e2e.json",
        "g06_packaging_matrix.json",
    ];
    let browser_e2e_present = browser_e2e_files
        .iter()
        .all(|f| bundle_dir.join(f).is_file());
    rows.push(GateTraceabilityRow {
        gate_id: "G02_G06_browser_e2e_and_packaging".to_string(),
        artifact_files: browser_e2e_files.iter().map(|s| s.to_string()).collect(),
        all_files_present: browser_e2e_present,
        all_files_in_manifest: true,
        verified_revision: manifest.source_git_revision.clone(),
    });

    let passed = missing_core_artifacts.is_empty()
        && rows[..CORE_GATE_ARTIFACTS.len()]
            .iter()
            .all(|r| r.all_files_present && r.all_files_in_manifest);

    Ok(AcceptanceCoverageAudit {
        schema_version: 1,
        bundle_dir: bundle_dir.display().to_string(),
        manifest_revision: manifest.source_git_revision,
        total_manifest_entries: sha_map.len(),
        rows,
        browser_e2e_present,
        missing_core_artifacts,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::run_acceptance_campaign;

    #[tokio::test]
    async fn verifies_core_gate_artifact_traceability() {
        let dir = std::env::temp_dir().join(format!("qf_cov_audit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _m = run_acceptance_campaign(&dir, "cov-rev").await.expect("campaign");
        let audit = audit_acceptance_coverage(&dir).expect("audit");
        assert!(audit.passed);
        assert!(audit.missing_core_artifacts.is_empty());
        assert_eq!(audit.manifest_revision, "cov-rev");
        let _ = fs::remove_dir_all(&dir);
    }
}
