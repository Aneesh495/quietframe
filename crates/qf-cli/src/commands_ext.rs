use crate::output_fmt::{
    format_a11y_summary, format_lint_summary, format_plan_summary, format_soak_summary,
};
use qf_adapters::safari_project::write_safari_project_scaffold;
use qf_adapters::{build_platform_media_matrix, translate_to_safari_cb};
use qf_compiler::compile_lists;
use qf_compiler::explainer::simulate_override_impact;
use qf_compiler::planner::build_compilation_plan;
use qf_compiler::serializer_ir::profile_compiled_memory;
use qf_core::{PolicyConfigV1, QfError, QfResult, RequestContext, ResourceType};
use qf_dialect::linter::lint_parsed_list;
use qf_dialect::parse_filter_list;
use qf_dns::rpz_export::export_rpz_and_hosts;
use qf_dns::wire_fuzz::run_dns_wire_fuzz_suite;
use qf_lab::a11y_audit::audit_all_builtin_fixtures;
use qf_lab::html_report::{export_html_lab_report, HtmlReportMetadata};
use qf_lab::profile_runner::run_lab_traffic_profiler;
use qf_lab::run_site_owner_breakage_replay;
use qf_lists::default_builtin_lists;
use qf_verify::e2e_ingest::verify_browser_e2e_evidence;
use qf_verify::matrix_audit::audit_platform_media_matrix;
use qf_verify::replay_fuzz::run_ir_and_store_corruption_fuzz;
use qf_verify::report_render::render_verified_results_markdown;
use qf_verify::soak::run_reload_soak;
use qf_verify::{run_semantic_negative_controls, verify_acceptance_bundle};
use std::fs;
use std::path::Path;

pub fn cmd_lint_file(path: &Path) -> QfResult<()> {
    let text = fs::read_to_string(path)
        .map_err(|e| QfError::atomic_io(format!("read lint target {}: {e}", path.display())))?;
    let parsed = parse_filter_list(&text);
    let lint = lint_parsed_list(&parsed);
    print!("{}", format_lint_summary(&lint));
    Ok(())
}

pub fn cmd_plan(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let plan = build_compilation_plan(&policy, cfg);
    let mem = profile_compiled_memory(&policy);
    print!("{}", format_plan_summary(&plan, &mem));
    Ok(())
}

pub fn cmd_rpz_export(out_dir: &Path, cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    fs::create_dir_all(out_dir)
        .map_err(|e| QfError::atomic_io(format!("create rpz out_dir: {e}")))?;
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let rpz = export_rpz_and_hosts(&policy);
    fs::write(out_dir.join("quietframe.rpz"), &rpz.rpz_zone_text)
        .map_err(|e| QfError::atomic_io(format!("write rpz: {e}")))?;
    fs::write(out_dir.join("quietframe.hosts"), &rpz.hosts_file_text)
        .map_err(|e| QfError::atomic_io(format!("write hosts: {e}")))?;
    println!(
        "Exported {} safe hosts (skipped {} shared-host domains, {} exceptions)",
        rpz.exported_hosts,
        rpz.skipped_shared_hosts.len(),
        rpz.skipped_exception_hosts.len()
    );
    Ok(())
}

pub fn cmd_a11y_check(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let selectors: Vec<String> = policy
        .cosmetic_rules
        .iter()
        .filter(|r| !r.is_exception)
        .map(|r| r.selector.clone())
        .collect();
    let reports = audit_all_builtin_fixtures(&selectors);
    print!("{}", format_a11y_summary(&reports));
    if !reports.iter().all(|r| r.all_passed) {
        return Err(QfError::verification_failed("accessibility audit failed"));
    }
    Ok(())
}

pub fn cmd_profile_lab(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let prof = run_lab_traffic_profiler(&policy, 25, now)?;
    println!("{}", serde_json::to_string_pretty(&prof).unwrap());
    Ok(())
}

pub async fn cmd_soak() -> QfResult<()> {
    let rep = run_reload_soak(100, 40, 25).await?;
    print!("{}", format_soak_summary(&rep));
    if !rep.passed {
        return Err(QfError::verification_failed("soak test reported dropped queries"));
    }
    Ok(())
}

pub fn cmd_fuzz_checks() -> QfResult<()> {
    let dns_fuzz = run_dns_wire_fuzz_suite(20261214, 250);
    let ir_fuzz = run_ir_and_store_corruption_fuzz(20261214, 64)?;
    if !dns_fuzz.passed || !ir_fuzz.passed {
        return Err(QfError::verification_failed("fuzz check failed"));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "dns_wire_fuzz": dns_fuzz,
            "ir_store_fuzz": ir_fuzz
        }))
        .unwrap()
    );
    Ok(())
}

pub fn cmd_what_if(
    url: &str,
    initiator: Option<&str>,
    allow_host: &str,
    cfg: &PolicyConfigV1,
    now: u64,
) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let req = RequestContext {
        request_url: url.to_string(),
        initiator_url: initiator.map(str::to_string),
        frame_ancestors: vec![],
        resource_type: ResourceType::Media,
        timestamp_unix: now,
        is_protective_opt_in: false,
    };
    let sim = simulate_override_impact(&policy, &req, allow_host, true, None)?;
    println!("{}", serde_json::to_string_pretty(&sim).unwrap());
    Ok(())
}

pub fn cmd_render_results(bundle_dir: &Path, out_md: &Path) -> QfResult<()> {
    let ver = verify_acceptance_bundle(bundle_dir)?;
    let nc = run_semantic_negative_controls(bundle_dir)?;
    let e2e_summary = verify_browser_e2e_evidence(bundle_dir).ok();
    let matrix = build_platform_media_matrix(false);
    let _audit = audit_platform_media_matrix(
        &matrix,
        e2e_summary.as_ref().map(|e| e.chromium_passed).unwrap_or(false),
        e2e_summary.as_ref().map(|e| e.firefox_passed).unwrap_or(false),
        false,
        true,
    )?;

    let mut md = render_verified_results_markdown(bundle_dir, &ver, &nc)?;
    if let Some(e2e) = e2e_summary {
        md.push_str("\n## Verified Browser E2E Coverage (G02 and G06)\n\n");
        md.push_str(&format!(
            "- Chromium MV3 live E2E: `{}`\n- Firefox WebExtension live E2E: `{}`\n- Shared Video Host E2E: `{}`\n- Unsupported Mixed Stream Boundary Checked: `{}`\n- Safari Content Blocker Status: `{}`\n",
            e2e.chromium_passed,
            e2e.firefox_passed,
            e2e.shared_video_passed,
            e2e.unsupported_case_verified,
            e2e.safari_status
        ));
    }

    if let Some(p) = out_md.parent() {
        fs::create_dir_all(p)
            .map_err(|e| QfError::atomic_io(format!("create results parent: {e}")))?;
    }
    fs::write(out_md, md)
        .map_err(|e| QfError::atomic_io(format!("write {}: {e}", out_md.display())))?;
    println!("Wrote verified results report to {}", out_md.display());
    Ok(())
}

pub fn cmd_export_html_report(out_html: &Path, cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let replay = run_site_owner_breakage_replay(&policy, "http://127.0.0.1:8790", now)?;
    let selectors: Vec<String> = policy
        .cosmetic_rules
        .iter()
        .filter(|r| !r.is_exception)
        .map(|r| r.selector.clone())
        .collect();
    let a11y = audit_all_builtin_fixtures(&selectors);
    let html = export_html_lab_report(
        &HtmlReportMetadata {
            title: "Quietframe Breakage and Accessibility Report".into(),
            policy_sha256: policy.policy_sha256,
            generated_at_unix: now,
        },
        &replay,
        &a11y,
    );
    if let Some(p) = out_html.parent() {
        fs::create_dir_all(p)
            .map_err(|e| QfError::atomic_io(format!("create html report parent: {e}")))?;
    }
    fs::write(out_html, html)
        .map_err(|e| QfError::atomic_io(format!("write html report: {e}")))?;
    Ok(())
}

pub fn cmd_safari_scaffold(out_dir: &Path, cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let saf = translate_to_safari_cb(&policy, cfg, false);
    let manifest = write_safari_project_scaffold(out_dir, &saf, "org.quietframe.contentblocker")?;
    println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
    Ok(())
}
