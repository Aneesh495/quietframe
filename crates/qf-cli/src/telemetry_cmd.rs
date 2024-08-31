use qf_adapters::dnr_rule_validator::validate_chromium_dnr_bundle;
use qf_adapters::translate_to_chromium_dnr;
use qf_compiler::compile_lists;
use qf_core::{PolicyConfigV1, QfError, QfResult};
use qf_dns::zone_transfer::ZoneSerialJournal;
use qf_lab::csp_isolation_check::audit_default_generated_fixture_csp;
use qf_lists::default_builtin_lists;
use qf_reference::precedence_proof::prove_precedence_truth_table;
use qf_verify::snapshot_diff_audit::audit_acceptance_regression;
use std::path::Path;

/// Runs exhaustive 32-state precedence truth-table proof + CSP lab isolation check.
pub fn cmd_precedence_and_csp_proof() -> QfResult<()> {
    let truth = prove_precedence_truth_table()?;
    let csp = audit_default_generated_fixture_csp();
    if !truth.all_passed || !csp.isolated_and_safe {
        return Err(QfError::verification_failed(
            "precedence truth-table or CSP isolation verification failed",
        ));
    }
    let out = serde_json::json!({
        "precedence_truth_table": {
            "passed_combinations": truth.passed_combinations,
            "total_combinations": truth.total_combinations,
            "all_passed": truth.all_passed,
        },
        "lab_csp_isolation": csp,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

/// Validates compiled Chromium MV3 DNR rules against schema and RE2 constraints.
pub fn cmd_dnr_validate(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let builtin = default_builtin_lists()?;
    let refs: Vec<&_> = builtin.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let bundle = translate_to_chromium_dnr(&policy, cfg);
    let summary = validate_chromium_dnr_bundle(&bundle);
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
    if !summary.passed {
        return Err(QfError::verification_failed("DNR schema validation failed"));
    }
    Ok(())
}

/// Emits an IXFR/AXFR DNS zone snapshot journal from builtin whole-host rules.
pub fn cmd_zone_journal() -> QfResult<()> {
    let initial = vec!["ads.qf.test".to_string(), "tracker.qf.test".to_string()];
    let mut journal = ZoneSerialJournal::initialize("rpz.qf.test", &initial)?;
    let _ = journal.commit_revision(
        &[
            "ads.qf.test".to_string(),
            "tracker.qf.test".to_string(),
            "beacon.qf.test".to_string(),
        ],
        2,
    )?;
    let ixfr = journal.ixfr_since(1)?;
    let out = serde_json::json!({
        "zone_name": journal.zone_name,
        "current_serial": journal.current_serial,
        "ixfr_deltas_since_1": ixfr,
        "axfr_preview": journal.render_axfr_rpz(),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

/// Audits two acceptance bundles (`baseline` vs `candidate`) for any accuracy or throughput regression.
pub fn cmd_regression_audit(baseline: &Path, candidate: &Path) -> QfResult<()> {
    let report = audit_acceptance_regression(baseline, candidate, 50.0)?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if !report.regression_free {
        return Err(QfError::verification_failed(format!(
            "acceptance regression detected: {:?}",
            report.regression_reasons
        )));
    }
    Ok(())
}
