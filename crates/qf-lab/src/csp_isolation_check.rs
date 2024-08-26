use crate::fixture_generator::{synthesize_publisher_fixture, PublisherPageParams};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Audited Content-Security-Policy findings for a rendered HTML5 lab page fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CspIsolationAudit {
    pub page_id: String,
    pub csp_meta_found: bool,
    pub directives: BTreeMap<String, Vec<String>>,
    pub allows_unsafe_eval: bool,
    pub allows_external_cdn_hosts: bool,
    pub nonces_present: usize,
    pub isolated_and_safe: bool,
    pub notes: Vec<String>,
}

/// Parses any `<meta http-equiv="Content-Security-Policy" content="...">` directive block
/// inside `html` and verifies local isolation guarantees (no `unsafe-eval`, no external CDNs).
pub fn audit_fixture_csp_isolation(page_id: &str, html: &str) -> CspIsolationAudit {
    let raw_csp = extract_meta_csp_content(html);
    let mut directives = BTreeMap::new();
    let mut notes = Vec::new();
    let mut allows_unsafe_eval = false;
    let mut allows_external_cdn_hosts = false;
    let mut nonces_present = 0usize;

    let csp_meta_found = raw_csp.is_some();
    if let Some(policy_str) = raw_csp {
        for chunk in policy_str.split(';') {
            let trimmed = chunk.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut tokens = trimmed.split_whitespace();
            let Some(name) = tokens.next() else {
                continue;
            };
            let dir_name = name.to_ascii_lowercase();
            let mut vals = Vec::new();
            for val in tokens {
                if val.eq_ignore_ascii_case("'unsafe-eval'") {
                    allows_unsafe_eval = true;
                    notes.push(format!("Directive `{dir_name}` permits unsafe-eval."));
                }
                if val.starts_with("'nonce-") {
                    nonces_present += 1;
                }
                if (val.starts_with("https://") || val.starts_with("http://"))
                    && !val.contains("127.0.0.1")
                    && !val.contains("localhost")
                    && !val.contains(".qf.test")
                {
                    allows_external_cdn_hosts = true;
                    notes.push(format!("Directive `{dir_name}` references external host `{val}`."));
                }
                vals.push(val.to_string());
            }
            directives.insert(dir_name, vals);
        }
    } else {
        notes.push("Missing Content-Security-Policy meta declaration.".to_string());
    }

    let isolated_and_safe =
        csp_meta_found && !allows_unsafe_eval && !allows_external_cdn_hosts;
    if isolated_and_safe {
        notes.push("CSP directives enforce local-only execution with zero unsafe-eval or external CDNs.".to_string());
    }

    CspIsolationAudit {
        page_id: page_id.to_string(),
        csp_meta_found,
        directives,
        allows_unsafe_eval,
        allows_external_cdn_hosts,
        nonces_present,
        isolated_and_safe,
        notes,
    }
}

/// Generates and audits the default synthesized lab publisher fixture cleanly.
pub fn audit_default_generated_fixture_csp() -> CspIsolationAudit {
    let spec = synthesize_publisher_fixture(&PublisherPageParams::default());
    audit_fixture_csp_isolation(&spec.page_id, &spec.html_body)
}

fn extract_meta_csp_content(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let idx = lower.find("http-equiv=\"content-security-policy\"")?;
    let tail = &html[idx..];
    let c_idx = tail.to_ascii_lowercase().find("content=\"")?;
    let after = &tail[c_idx + "content=\"".len()..];
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_synthesized_fixture_csp_and_rejects_unsafe_eval() {
        let ok = audit_default_generated_fixture_csp();
        assert!(ok.isolated_and_safe);
        assert_eq!(ok.nonces_present, 1);

        let unsafe_html = r#"<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-eval' https://evil-cdn.example.net"></head></html>"#;
        let bad = audit_fixture_csp_isolation("bad-test", unsafe_html);
        assert!(!bad.isolated_and_safe);
        assert!(bad.allows_unsafe_eval);
        assert!(bad.allows_external_cdn_hosts);
    }
}
