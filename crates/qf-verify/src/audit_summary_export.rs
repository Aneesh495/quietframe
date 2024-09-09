use crate::coverage_audit::audit_acceptance_coverage;
use crate::e2e_ingest::{verify_browser_e2e_evidence, BrowserE2eSummary};
use crate::neg_controls::{run_semantic_negative_controls, NegativeControlReport};
use crate::verifier::{verify_acceptance_bundle, VerificationReport};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Consolidated machine-readable readiness summary spanning G01-G06, browser E2E verification,
/// semantic negative controls, and explicit open platform gates (e.g., Safari runtime).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseReadinessSummary {
    pub schema_version: u32,
    pub bundle_dir: String,
    pub manifest_revision: String,
    pub core_invariants_passed: usize,
    pub core_verification_passed: bool,
    pub negative_controls_rejected: usize,
    pub negative_controls_total: usize,
    pub browser_e2e_present: bool,
    pub chromium_verified: bool,
    pub firefox_verified: bool,
    pub shared_video_verified: bool,
    pub open_platform_gates: Vec<String>,
    pub ready_for_prerelease: bool,
    pub ready_for_unconditional_ga: bool,
}

/// Evaluates an acceptance bundle end-to-end (traceability coverage, full SHA-256 + `qf-reference`
/// verification, 10 semantic negative controls, and optional browser E2E capture evidence)
/// while clearly distinguishing prerelease readiness (Chromium + Firefox verified, Safari Content
/// Blocker JSON built) from unconditional GA (which requires signed Xcode Safari runtime verification).
pub fn evaluate_release_readiness(bundle_dir: &Path) -> QfResult<ReleaseReadinessSummary> {
    let coverage = audit_acceptance_coverage(bundle_dir)?;
    if !coverage.passed {
        return Err(QfError::verification_failed(format!(
            "missing required core acceptance artifacts: {:?}",
            coverage.missing_core_artifacts
        )));
    }

    let verification: VerificationReport = verify_acceptance_bundle(bundle_dir)?;
    let neg_controls: NegativeControlReport = run_semantic_negative_controls(bundle_dir)?;

    let e2e: Option<BrowserE2eSummary> = if coverage.browser_e2e_present {
        Some(verify_browser_e2e_evidence(bundle_dir)?)
    } else {
        None
    };

    let (chromium_verified, firefox_verified, shared_video_verified, safari_status) = match &e2e {
        Some(sum) => (
            sum.chromium_passed,
            sum.firefox_passed,
            sum.shared_video_passed,
            sum.safari_status.clone(),
        ),
        None => (false, false, false, "browser_e2e_not_captured".to_string()),
    };

    let mut open_platform_gates = Vec::new();
    if safari_status != "verified" {
        open_platform_gates.push(format!(
            "Safari live runtime verification open (`{safari_status}`; requires Xcode + macOS Safari app extension host execution)."
        ));
    }
    if !chromium_verified {
        open_platform_gates.push("Chromium MV3 live E2E verification pending capture.".to_string());
    }
    if !firefox_verified {
        open_platform_gates.push("Firefox WebExtension live E2E verification pending capture.".to_string());
    }

    let ready_for_prerelease = verification.all_passed
        && neg_controls.all_rejected_as_expected
        && neg_controls.rejected_count >= 10
        && chromium_verified
        && firefox_verified
        && shared_video_verified;

    let ready_for_unconditional_ga = ready_for_prerelease && open_platform_gates.is_empty();

    Ok(ReleaseReadinessSummary {
        schema_version: 1,
        bundle_dir: bundle_dir.display().to_string(),
        manifest_revision: coverage.manifest_revision,
        core_invariants_passed: verification.invariants.len(),
        core_verification_passed: verification.all_passed,
        negative_controls_rejected: neg_controls.rejected_count,
        negative_controls_total: neg_controls.total_controls,
        browser_e2e_present: coverage.browser_e2e_present,
        chromium_verified,
        firefox_verified,
        shared_video_verified,
        open_platform_gates,
        ready_for_prerelease,
        ready_for_unconditional_ga,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::run_acceptance_campaign;
    use std::fs;

    #[tokio::test]
    async fn reports_open_gates_honestly_until_browser_and_safari_evidence_exist() {
        let dir = std::env::temp_dir().join(format!("qf_readiness_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _m = run_acceptance_campaign(&dir, "readiness-rev").await.expect("campaign");

        let readiness = evaluate_release_readiness(&dir).expect("readiness");
        assert!(readiness.core_verification_passed);
        assert_eq!(readiness.negative_controls_rejected, 10);
        assert!(!readiness.open_platform_gates.is_empty());
        assert!(!readiness.ready_for_unconditional_ga);
        let _ = fs::remove_dir_all(&dir);
    }
}
