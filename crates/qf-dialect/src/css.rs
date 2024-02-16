use crate::ast::CosmeticSelectorKind;

/// Result of validating a CSS cosmetic hiding selector for rewrite-free safety.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssValidation {
    pub kind: CosmeticSelectorKind,
    pub normalized_selector: String,
    pub unsupported_reason: Option<String>,
}

const PROCEDURAL_MARKERS: &[&str] = &[
    ":has-text(",
    ":matches-css(",
    ":matches-css-before(",
    ":matches-css-after(",
    ":xpath(",
    ":upward(",
    ":remove(",
    ":style(",
    ":watch-attr(",
    ":-abp-",
    ":nth-ancestor(",
    ":min-text-length(",
];

/// Validates that a cosmetic selector uses pure rewrite-free standard CSS without procedural extensions or injection.
pub fn validate_cosmetic_selector(raw: &str) -> CssValidation {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return CssValidation {
            kind: CosmeticSelectorKind::ProceduralUnsupported,
            normalized_selector: String::new(),
            unsupported_reason: Some("empty cosmetic selector".to_string()),
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    for marker in PROCEDURAL_MARKERS {
        if lower.contains(marker) {
            return CssValidation {
                kind: CosmeticSelectorKind::ProceduralUnsupported,
                normalized_selector: trimmed.to_string(),
                unsupported_reason: Some(format!(
                    "procedural pseudo-selector '{marker}' is not permitted in rewrite-free CSS hiding"
                )),
            };
        }
    }

    if lower.contains("javascript:") || lower.contains("expression(") || trimmed.contains('{') || trimmed.contains('}') {
        return CssValidation {
            kind: CosmeticSelectorKind::StyleInjectionUnsupported,
            normalized_selector: trimmed.to_string(),
            unsupported_reason: Some(
                "braces or scriptable expressions are disallowed in rewrite-free selectors"
                    .to_string(),
            ),
        };
    }

    if let Err(err) = check_balanced_delimiters(trimmed) {
        return CssValidation {
            kind: CosmeticSelectorKind::ProceduralUnsupported,
            normalized_selector: trimmed.to_string(),
            unsupported_reason: Some(err),
        };
    }

    CssValidation {
        kind: CosmeticSelectorKind::StandardCss,
        normalized_selector: trimmed.to_string(),
        unsupported_reason: None,
    }
}

fn check_balanced_delimiters(s: &str) -> Result<(), String> {
    let mut stack: Vec<char> = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '[' => stack.push('['),
            '(' => stack.push('('),
            ']' => {
                if stack.pop() != Some('[') {
                    return Err("unmatched ']' in CSS selector".to_string());
                }
            }
            ')' => {
                if stack.pop() != Some('(') {
                    return Err("unmatched ')' in CSS selector".to_string());
                }
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return Err("unterminated string literal in CSS selector".to_string());
    }
    if !stack.is_empty() {
        return Err("unclosed bracket or parenthesis in CSS selector".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_standard_css_and_rejects_procedural() {
        let ok = validate_cosmetic_selector(r#"div[data-ad-slot="top"] > .banner-wrap"#);
        assert_eq!(ok.kind, CosmeticSelectorKind::StandardCss);
        assert!(ok.unsupported_reason.is_none());

        let proc_bad = validate_cosmetic_selector("div.card:has-text(Sponsored)");
        assert_eq!(proc_bad.kind, CosmeticSelectorKind::ProceduralUnsupported);
        assert!(proc_bad.unsupported_reason.is_some());

        let inj_bad = validate_cosmetic_selector("div.ad { display: none !important; }");
        assert_eq!(inj_bad.kind, CosmeticSelectorKind::StyleInjectionUnsupported);
    }
}
