use crate::a11y_audit::A11yAuditReport;
use crate::replay::BreakageReplayReport;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlReportMetadata {
    pub title: String,
    pub policy_sha256: String,
    pub generated_at_unix: u64,
}

/// Renders a standalone, dependency-free HTML breakage and accessibility report for operators.
pub fn export_html_lab_report(
    meta: &HtmlReportMetadata,
    replay: &BreakageReplayReport,
    a11y_reports: &[A11yAuditReport],
) -> String {
    let mut rows = String::new();
    for chk in &replay.checks {
        let badge = if chk.passed { "PASS" } else { "FAIL" };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{:?}</td><td>{:?}</td><td>{:?}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&chk.fixture_name),
            chk.class,
            chk.resource_type,
            chk.observed_action,
            chk.network_bytes_saved,
            chk.cosmetic_hidden_count,
            badge
        ));
    }

    let mut a11y_rows = String::new();
    for rep in a11y_reports {
        a11y_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&rep.page_name),
            rep.has_main_landmark,
            rep.heading_levels_monotonic,
            rep.form_inputs_labeled,
            rep.overlay_isolated_under_cosmetic_hide,
            if rep.all_passed { "PASS" } else { "FAIL" }
        ));
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 24px; background: #0b1120; color: #e2e8f0; }}
    h1, h2 {{ color: #38bdf8; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 24px; background: #131c31; }}
    th, td {{ border: 1px solid #2a3958; padding: 8px 10px; text-align: left; font-size: 13px; }}
    th {{ background: #1b2742; }}
  </style>
</head>
<body>
  <h1>{}</h1>
  <p>Policy SHA-256: <code>{}</code> | Generated: {}</p>
  <p>Network Requests Blocked: <strong>{}</strong> | Network Bytes Saved: <strong>{}</strong> | Cosmetic Elements Hidden (0 bytes): <strong>{}</strong></p>
  <h2>Breakage Replay Checks</h2>
  <table>
    <thead><tr><th>Fixture</th><th>Class</th><th>Type</th><th>Action</th><th>Net Bytes Saved</th><th>Cosmetic Hides</th><th>Status</th></tr></thead>
    <tbody>{}</tbody>
  </table>
  <h2>Accessibility and Landmark Isolation Checks</h2>
  <table>
    <thead><tr><th>Page</th><th>Main</th><th>Headings</th><th>Form Labels</th><th>Cosmetic Isolated</th><th>Status</th></tr></thead>
    <tbody>{}</tbody>
  </table>
</body>
</html>"#,
        esc(&meta.title),
        esc(&meta.title),
        esc(&meta.policy_sha256),
        meta.generated_at_unix,
        replay.counters.network_requests_blocked,
        replay.counters.network_bytes_blocked,
        replay.counters.cosmetic_elements_hidden,
        rows,
        a11y_rows
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a11y_audit::audit_all_builtin_fixtures;
    use crate::replay::run_site_owner_breakage_replay;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn exports_standalone_html_lab_report() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let (policy, _) =
            compile_lists(&refs, vec![], &PolicyConfigV1::default(), 1_765_000_100).expect("compile");
        let replay =
            run_site_owner_breakage_replay(&policy, "http://127.0.0.1:8790", 1_765_000_100)
                .expect("replay");
        let a11y = audit_all_builtin_fixtures(&[".qf-ad-banner".into()]);
        let html = export_html_lab_report(
            &HtmlReportMetadata {
                title: "Quietframe Lab Report".into(),
                policy_sha256: policy.policy_sha256,
                generated_at_unix: 1_765_000_100,
            },
            &replay,
            &a11y,
        );
        assert!(html.contains("Breakage Replay Checks"));
        assert!(html.contains("static_banner_svg"));
    }
}
