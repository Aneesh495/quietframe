use crate::decision_tree::{DecisionOutcome, ProtectiveDecision};
use serde::{Deserialize, Serialize};

/// Accessible self-contained HTML5 warning interstitial generated locally whenever
/// `ProtectiveDecision.outcome == DecisionOutcome::WarnInterstitial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedInterstitial {
    pub should_display: bool,
    pub redacted_origin: String,
    pub html_document: String,
    pub safe_undo_command: String,
}

/// Renders an accessible standalone HTML5 protective interstitial page displaying:
/// 1. Redacted target origin (query string hidden by default),
/// 2. Matched signed local entry identifier (if any),
/// 3. Step-by-step local decision tree audit trail,
/// 4. Safe explicit override command (`safe_undo`), without loading any external scripts or fonts.
pub fn render_protective_interstitial_html(decision: &ProtectiveDecision) -> RenderedInterstitial {
    let should_display = decision.outcome == DecisionOutcome::WarnInterstitial;
    let safe_undo_command = decision
        .safe_undo
        .as_ref()
        .map(|s| s.cli_command.clone())
        .unwrap_or_else(|| "No override required.".to_string());

    let mut steps_html = String::new();
    for step in &decision.decision_tree {
        steps_html.push_str(&format!(
            "        <li><strong>{}</strong>: {} (<em>{}</em>): {}</li>\n",
            escape_html(&step.node_id),
            escape_html(&step.question),
            escape_html(&step.branch_taken),
            escape_html(&step.detail)
        ));
    }

    let rule_line = decision
        .matched_list_entry
        .as_deref()
        .unwrap_or("Local opt-in heuristic model");

    let html_document = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>QuietFrame Protective Warning</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #141923; color: #f1f5f9; margin: 0; padding: 24px; }}
    main {{ max-width: 720px; margin: 32px auto; background: #1e293b; border: 2px solid #f59e0b; border-radius: 10px; padding: 24px; }}
    h1 {{ color: #fbbf24; margin-top: 0; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }}
    .actions {{ margin-top: 20px; display: flex; gap: 12px; flex-wrap: wrap; }}
    button {{ padding: 10px 16px; border-radius: 6px; border: none; font-weight: 700; cursor: pointer; }}
    .btn-back {{ background: #38bdf8; color: #082f49; }}
    .btn-allow {{ background: #334155; color: #e2e8f0; border: 1px solid #64748b; }}
  </style>
</head>
<body>
  <main role="alert" aria-labelledby="qf-warn-heading">
    <h1 id="qf-warn-heading">Protective Navigation Warning</h1>
    <p>Destination held locally prior to loading: <code>{}</code></p>
    <p>Matched signed fixture or model rule: <code>{}</code></p>
    <p>{}</p>
    <section aria-label="Local Decision Tree">
      <h2>Why This Held</h2>
      <ol>
{}      </ol>
    </section>
    <section aria-label="Explicit Override Recipe">
      <h2>Continue Explicitly</h2>
      <p>Telemetry remained <code>{}</code>. Safe temporary bypass recipe:</p>
      <pre><code>{}</code></pre>
    </section>
    <div class="actions">
      <button type="button" class="btn-back" onclick="history.back()">Return to Previous Page</button>
      <button type="button" class="btn-allow">Allow Temporarily for This Session</button>
    </div>
  </main>
</body>
</html>
"#,
        escape_html(&decision.redacted_url),
        escape_html(rule_line),
        escape_html(&decision.explanation),
        steps_html,
        decision.telemetry_recorded,
        escape_html(&safe_undo_command)
    );

    RenderedInterstitial {
        should_display,
        redacted_origin: decision.redacted_url.clone(),
        html_document,
        safe_undo_command,
    }
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision_tree::{evaluate_protective_warning, ProtectiveEvalInput};
    use crate::feed::default_inert_reputation_feed;
    use crate::privacy::PrivacySettings;
    use qf_core::ResourceType;

    #[test]
    fn renders_accessible_csp_isolated_interstitial_with_redacted_query() {
        let feed = default_inert_reputation_feed().expect("feed");
        let decision = evaluate_protective_warning(
            &feed,
            &PrivacySettings {
                protective_warning_opt_in: true,
                telemetry_enabled: false,
                keep_query_details_private: true,
            },
            &ProtectiveEvalInput {
                target_url: "https://malvertising-sim.qf.test/click?secret=leak99".into(),
                redirect_chain: vec![],
                resource_type: ResourceType::Document,
                timestamp_unix: feed.issued_at_unix + 10,
            },
        )
        .expect("eval");

        let rendered = render_protective_interstitial_html(&decision);
        assert!(rendered.should_display);
        assert!(!rendered.html_document.contains("leak99"));
        assert!(rendered.html_document.contains("Protective Navigation Warning"));
        assert!(rendered.html_document.contains("Return to Previous Page"));
    }
}
