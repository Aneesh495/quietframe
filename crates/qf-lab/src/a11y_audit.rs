use crate::fixtures::{lab_suite_html, shared_video_page_html, unsupported_stitched_html};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yFinding {
    pub check_id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yAuditReport {
    pub page_name: String,
    pub has_main_landmark: bool,
    pub has_nav_landmark: bool,
    pub heading_levels_monotonic: bool,
    pub form_inputs_labeled: bool,
    pub media_elements_accessible: bool,
    pub overlay_isolated_under_cosmetic_hide: bool,
    pub findings: Vec<A11yFinding>,
    pub all_passed: bool,
}

/// Audits synthetic lab HTML fixtures for semantic landmarks, heading order, form labels,
/// and non-interference of cosmetic selectors with primary accessibility landmarks.
pub fn audit_fixture_accessibility(
    page_name: &str,
    html: &str,
    active_cosmetic_selectors: &[String],
) -> A11yAuditReport {
    let lower = html.to_ascii_lowercase();
    let has_main = lower.contains("<main") || lower.contains("role=\"main\"");
    let has_nav = lower.contains("<nav") || lower.contains("role=\"navigation\"");
    let has_h1 = lower.contains("<h1");
    let h_order_ok = check_heading_hierarchy(&lower);

    let form_inputs_labeled = if lower.contains("<input") {
        lower.contains("aria-label=") || lower.contains("<label")
    } else {
        true
    };

    let media_ok = if lower.contains("<img") {
        lower.contains("alt=")
    } else {
        true
    };

    // Ensure no active cosmetic selector accidentally hides `<main>`, `<nav>`, `<form>`, or `<video>`
    let unsafe_selector = active_cosmetic_selectors.iter().find(|sel| {
        let s = sel.trim().to_ascii_lowercase();
        matches!(s.as_str(), "main" | "nav" | "body" | "html" | "*" | "form" | "video")
    });
    let overlay_isolated = unsafe_selector.is_none();

    let findings = vec![
        A11yFinding {
            check_id: "A11Y_MAIN_LANDMARK".into(),
            passed: has_main,
            detail: if has_main {
                "Primary <main> landmark present.".into()
            } else {
                "Missing <main> landmark.".into()
            },
        },
        A11yFinding {
            check_id: "A11Y_HEADING_HIERARCHY".into(),
            passed: has_h1 && h_order_ok,
            detail: format!("h1_present={has_h1}, monotonic={h_order_ok}"),
        },
        A11yFinding {
            check_id: "A11Y_FORM_LABELS".into(),
            passed: form_inputs_labeled,
            detail: format!("form_inputs_labeled={form_inputs_labeled}"),
        },
        A11yFinding {
            check_id: "A11Y_IMG_ALT_ATTRIBUTES".into(),
            passed: media_ok,
            detail: format!("media_elements_accessible={media_ok}"),
        },
        A11yFinding {
            check_id: "A11Y_COSMETIC_LANDMARK_ISOLATION".into(),
            passed: overlay_isolated,
            detail: match unsafe_selector {
                Some(s) => format!("Unsafe cosmetic selector '{s}' targets structural landmark"),
                None => "All cosmetic selectors are scoped away from structural landmarks".into(),
            },
        },
    ];

    let all_passed = findings.iter().all(|f| f.passed);

    A11yAuditReport {
        page_name: page_name.to_string(),
        has_main_landmark: has_main,
        has_nav_landmark: has_nav,
        heading_levels_monotonic: has_h1 && h_order_ok,
        form_inputs_labeled,
        media_elements_accessible: media_ok,
        overlay_isolated_under_cosmetic_hide: overlay_isolated,
        findings,
        all_passed,
    }
}

pub fn audit_all_builtin_fixtures(cosmetic_selectors: &[String]) -> Vec<A11yAuditReport> {
    vec![
        audit_fixture_accessibility("lab-suite.html", &lab_suite_html(), cosmetic_selectors),
        audit_fixture_accessibility("shared-video.html", &shared_video_page_html(), cosmetic_selectors),
        audit_fixture_accessibility(
            "stitched-stream.html",
            &unsupported_stitched_html(),
            cosmetic_selectors,
        ),
    ]
}

fn check_heading_hierarchy(lower_html: &str) -> bool {
    let mut prev_level = 0u8;
    let mut idx = 0usize;
    let bytes = lower_html.as_bytes();
    while idx + 3 < bytes.len() {
        if bytes[idx] == b'<' && bytes[idx + 1] == b'h' && bytes[idx + 2].is_ascii_digit() {
            let level = bytes[idx + 2] - b'0';
            if (1..=6).contains(&level) {
                if prev_level > 0 && level > prev_level + 1 {
                    return false;
                }
                prev_level = level;
            }
        }
        idx += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_builtin_fixtures_and_flags_unsafe_landmark_selectors() {
        let safe = vec![".qf-ad-banner".to_string(), ".qf-intrusive-overlay".to_string()];
        let reports = audit_all_builtin_fixtures(&safe);
        assert!(reports.iter().all(|r| r.all_passed));

        let unsafe_rep =
            audit_fixture_accessibility("lab-suite.html", &lab_suite_html(), &["main".to_string()]);
        assert!(!unsafe_rep.all_passed);
    }
}
