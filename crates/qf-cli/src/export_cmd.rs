use qf_adapters::adapter_parity::analyze_adapter_parity;
use qf_compiler::compile_lists;
use qf_compiler::shadow_analyzer::analyze_policy_shadowing;
use qf_core::{PolicyConfigV1, QfError, QfResult};
use qf_lab::scenario_matrix::run_scenario_mode_matrix;
use qf_lists::default_builtin_lists;
use qf_verify::audit_summary_export::evaluate_release_readiness;
use qf_verify::coverage_audit::audit_acceptance_coverage;
use qf_verify::replay_verifier::verify_deterministic_replay_equivalence;
use std::path::Path;
use std::process::Command;

/// Prints cross-platform translation coverage, quotas, and host verification posture across
/// Chromium MV3, Firefox WebExtension, and Safari Content Blocker adapters.
pub fn cmd_adapter_parity(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let builtin = default_builtin_lists()?;
    let refs: Vec<&_> = builtin.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let xcode_ok = Command::new("xcrun")
        .args(["--find", "safari-web-extension-converter"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let report = analyze_adapter_parity(&policy, cfg, xcode_ok, true, true);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

/// Scans compiled rules statically for shadowed domain rules or eclipsed exceptions.
pub fn cmd_shadow_report(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let builtin = default_builtin_lists()?;
    let refs: Vec<&_> = builtin.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let report = analyze_policy_shadowing(&policy);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

/// Executes deterministic replay equivalence checks and multi-mode breakage scenario comparisons.
pub fn cmd_scenario_matrix(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let builtin = default_builtin_lists()?;
    let refs: Vec<&_> = builtin.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;

    let replay_det = verify_deterministic_replay_equivalence(&policy, "http://127.0.0.1:8790", now)?;
    let matrix = run_scenario_mode_matrix(&refs, cfg, now)?;
    if !replay_det.passed || !matrix.all_passed {
        return Err(QfError::verification_failed(
            "scenario matrix or replay determinism check failed",
        ));
    }

    let out = serde_json::json!({
        "replay_determinism": replay_det,
        "scenario_matrix": matrix,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

/// Audits gate traceability and release readiness inside an acceptance bundle directory.
pub fn cmd_coverage_audit(bundle_dir: &Path) -> QfResult<()> {
    let audit = audit_acceptance_coverage(bundle_dir)?;
    let readiness = evaluate_release_readiness(bundle_dir)?;
    let out = serde_json::json!({
        "coverage_audit": audit,
        "release_readiness": readiness,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    if !audit.passed {
        return Err(QfError::verification_failed(format!(
            "coverage audit failed: missing {:?}",
            audit.missing_core_artifacts
        )));
    }
    Ok(())
}
