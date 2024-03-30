use crate::ast::ParseReport;
use crate::parser::parse_filter_list;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityTranslation {
    pub original_line: usize,
    pub original_raw: String,
    pub translated_rules: Vec<String>,
    pub compatibility_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub input_lines: usize,
    pub translated_lines: usize,
    pub unchanged_lines: usize,
    pub dropped_incompatible_lines: usize,
    pub translations: Vec<CompatibilityTranslation>,
    pub normalized_list_text: String,
}

/// Translates common EasyList / uBO / AdGuard dialect shorthands into Quietframe canonical syntax
/// while preserving explicit diagnostics for rewrite-only or scriptlet constructs.
pub fn normalize_external_dialect(raw_list: &str) -> (CompatibilityReport, ParseReport) {
    let mut out_lines = Vec::new();
    let mut translations = Vec::new();
    let mut translated_lines = 0usize;
    let mut unchanged_lines = 0usize;
    let mut dropped_incompatible_lines = 0usize;
    let mut input_lines = 0usize;

    for (idx, line) in raw_list.lines().enumerate() {
        let line_no = idx + 1;
        input_lines += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('#') && !trimmed.starts_with("##") && !trimmed.starts_with("#@#") {
            out_lines.push(line.to_string());
            unchanged_lines += 1;
            continue;
        }

        // Convert uBO `$all` shorthand into explicit subresource + document + popup rules
        if let Some((pat, mods)) = trimmed.rsplit_once('$') {
            let mod_tokens: Vec<&str> = mods.split(',').map(str::trim).collect();
            if mod_tokens.iter().any(|m| m.eq_ignore_ascii_case("all")) {
                let remaining: Vec<&str> = mod_tokens
                    .iter()
                    .copied()
                    .filter(|m| !m.eq_ignore_ascii_case("all"))
                    .collect();
                let suffix = if remaining.is_empty() {
                    String::new()
                } else {
                    format!(",{}", remaining.join(","))
                };
                let expanded = vec![
                    format!("{pat}$document,popup,subdocument,script,image,xmlhttprequest,media{suffix}"),
                ];
                out_lines.extend(expanded.iter().cloned());
                translated_lines += 1;
                translations.push(CompatibilityTranslation {
                    original_line: line_no,
                    original_raw: trimmed.to_string(),
                    translated_rules: expanded,
                    compatibility_note: "Expanded $all shorthand to explicit resource type list".to_string(),
                });
                continue;
            }

            // Convert `$ghide` / `$ehide` / `$elemhide` into explicit unsupported/cosmetic boundary marker
            if mod_tokens
                .iter()
                .any(|m| matches!(m.to_ascii_lowercase().as_str(), "elemhide" | "ehide" | "ghide" | "generichide"))
            {
                dropped_incompatible_lines += 1;
                translations.push(CompatibilityTranslation {
                    original_line: line_no,
                    original_raw: trimmed.to_string(),
                    translated_rules: Vec::new(),
                    compatibility_note: "Cosmetic-disabling document modifiers ($elemhide/$ghide) require explicit per-site cosmetic exceptions (#@#) in Quietframe".to_string(),
                });
                continue;
            }

            // Normalize `$frame` -> `$subdocument`, `$xhr` -> `$xmlhttprequest`, `$css` -> `$stylesheet`
            let mut changed = false;
            let mapped: Vec<String> = mod_tokens
                .iter()
                .map(|tok| match tok.to_ascii_lowercase().as_str() {
                    "frame" => {
                        changed = true;
                        "subdocument".to_string()
                    }
                    "~frame" => {
                        changed = true;
                        "~subdocument".to_string()
                    }
                    "xhr" => {
                        changed = true;
                        "xmlhttprequest".to_string()
                    }
                    "css" => {
                        changed = true;
                        "stylesheet".to_string()
                    }
                    other => other.to_string(),
                })
                .collect();

            if changed {
                let norm = format!("{pat}${}", mapped.join(","));
                out_lines.push(norm.clone());
                translated_lines += 1;
                translations.push(CompatibilityTranslation {
                    original_line: line_no,
                    original_raw: trimmed.to_string(),
                    translated_rules: vec![norm],
                    compatibility_note: "Normalized modifier aliases to canonical Quietframe keywords".to_string(),
                });
                continue;
            }
        }

        out_lines.push(line.to_string());
        unchanged_lines += 1;
    }

    let normalized_list_text = out_lines.join("\n");
    let parsed = parse_filter_list(&normalized_list_text);

    let report = CompatibilityReport {
        input_lines,
        translated_lines,
        unchanged_lines,
        dropped_incompatible_lines,
        translations,
        normalized_list_text,
    };
    (report, parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_all_and_normalizes_aliases() {
        let raw = "||bad.qf.test^$all\n||cdn.qf.test^$frame,xhr,css\n@@||safe.qf.test^$elemhide\n";
        let (compat, parsed) = normalize_external_dialect(raw);
        assert_eq!(compat.translated_lines, 2);
        assert_eq!(compat.dropped_incompatible_lines, 1);
        assert_eq!(parsed.network_rules.len(), 2);
    }
}
