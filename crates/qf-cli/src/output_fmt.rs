use qf_compiler::planner::CompilationPlanReport;
use qf_compiler::serializer_ir::MemoryFootprintReport;
use qf_dialect::linter::LintReport;
use qf_lab::a11y_audit::A11yAuditReport;
use qf_verify::soak::SoakReport;

pub fn format_lint_summary(lint: &LintReport) -> String {
    let mut out = format!(
        "Lint analyzed {} rules: {} findings ({} high-risk, {} warnings)\n",
        lint.total_rules_analyzed, lint.finding_count, lint.high_risk_count, lint.warning_count
    );
    for f in &lint.findings {
        out.push_str(&format!(
            "  - L{}: [{:?}] {} -> {}\n",
            f.line_number, f.severity, f.message, f.suggestion
        ));
    }
    out
}

pub fn format_plan_summary(plan: &CompilationPlanReport, mem: &MemoryFootprintReport) -> String {
    let mut out = format!(
        "Policy {} | Network={} | Cosmetic={} | Heap~={}B | QFIR={}B\n",
        &plan.policy_sha256[..16.min(plan.policy_sha256.len())],
        plan.total_network_rules,
        plan.total_cosmetic_rules,
        mem.estimated_heap_bytes,
        mem.qfir_serialized_bytes
    );
    for alloc in &plan.target_allocations {
        out.push_str(&format!(
            "  - {:?}: kept {}/{} (evicted {})\n",
            alloc.platform, alloc.kept_rules, alloc.budget, alloc.evicted_rules
        ));
    }
    out
}

pub fn format_soak_summary(soak: &SoakReport) -> String {
    format!(
        "Soak: cycles={}, dns_queries={}, reloads={}, dropped={}, eval_p95={}us, dns_p95={}us, avail={:.2}%\n",
        soak.total_eval_cycles,
        soak.total_dns_queries,
        soak.policy_reloads_performed,
        soak.dropped_dns_queries,
        soak.eval_p95_us,
        soak.dns_p95_us,
        soak.availability_pct
    )
}

pub fn format_a11y_summary(reports: &[A11yAuditReport]) -> String {
    let mut out = String::new();
    for r in reports {
        out.push_str(&format!(
            "  - {}: passed={} (main={}, headings={}, labels={}, isolated={})\n",
            r.page_name,
            r.all_passed,
            r.has_main_landmark,
            r.heading_levels_monotonic,
            r.form_inputs_labeled,
            r.overlay_isolated_under_cosmetic_hide
        ));
    }
    out
}
