use qf_core::{ResourceType, ResourceTypeMask};
use serde::{Deserialize, Serialize};

/// Compatibility status classifying external filter list modifiers in QuietFrame's rewrite-free compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModifierCompatibility {
    NativeExact,
    AliasNormalized,
    UnsupportedNoRewrite,
}

/// Complete compatibility entry mapping an ABP/uBO modifier token to QuietFrame semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifierSpecEntry {
    pub raw_keyword: String,
    pub canonical_form: String,
    pub compatibility: ModifierCompatibility,
    pub mapped_resource_type: Option<ResourceType>,
    pub diagnostic_note: String,
}

/// Canonical registry classifying all recognized & intentionally rejected filter modifiers.
pub fn dialect_modifier_matrix() -> Vec<ModifierSpecEntry> {
    vec![
        ModifierSpecEntry {
            raw_keyword: "3p".into(),
            canonical_form: "third-party".into(),
            compatibility: ModifierCompatibility::AliasNormalized,
            mapped_resource_type: None,
            diagnostic_note: "Alias normalized cleanly to `$third-party`.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "1p".into(),
            canonical_form: "~third-party".into(),
            compatibility: ModifierCompatibility::AliasNormalized,
            mapped_resource_type: None,
            diagnostic_note: "Alias normalized cleanly to first-party constraint (`~third-party`).".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "xhr".into(),
            canonical_form: "xmlhttprequest".into(),
            compatibility: ModifierCompatibility::AliasNormalized,
            mapped_resource_type: Some(ResourceType::XmlHttpRequest),
            diagnostic_note: "Mapped identically across compiler, reference interpreter, and DNR.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "css".into(),
            canonical_form: "stylesheet".into(),
            compatibility: ModifierCompatibility::AliasNormalized,
            mapped_resource_type: Some(ResourceType::Stylesheet),
            diagnostic_note: "Mapped to stylesheet resource bit.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "frame".into(),
            canonical_form: "subdocument".into(),
            compatibility: ModifierCompatibility::AliasNormalized,
            mapped_resource_type: Some(ResourceType::Subdocument),
            diagnostic_note: "Mapped to subdocument iframe resource bit.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "beacon".into(),
            canonical_form: "ping".into(),
            compatibility: ModifierCompatibility::AliasNormalized,
            mapped_resource_type: Some(ResourceType::Ping),
            diagnostic_note: "Mapped to ping / sendBeacon resource bit.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "important".into(),
            canonical_form: "important".into(),
            compatibility: ModifierCompatibility::NativeExact,
            mapped_resource_type: None,
            diagnostic_note: "Promotes rule precedence over standard exceptions.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "badfilter".into(),
            canonical_form: "badfilter".into(),
            compatibility: ModifierCompatibility::NativeExact,
            mapped_resource_type: None,
            diagnostic_note: "Cancels matching canonical rules cleanly during compilation.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "redirect".into(),
            canonical_form: "unsupported:redirect".into(),
            compatibility: ModifierCompatibility::UnsupportedNoRewrite,
            mapped_resource_type: None,
            diagnostic_note: "Excluded under QuietFrame's rewrite-free content integrity policy; emitted as eviction diagnostic.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "removeparam".into(),
            canonical_form: "unsupported:removeparam".into(),
            compatibility: ModifierCompatibility::UnsupportedNoRewrite,
            mapped_resource_type: None,
            diagnostic_note: "Excluded because QuietFrame avoids mutating URLs or page response bodies in flight.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "csp".into(),
            canonical_form: "unsupported:csp".into(),
            compatibility: ModifierCompatibility::UnsupportedNoRewrite,
            mapped_resource_type: None,
            diagnostic_note: "Header/CSP rewriting omitted cleanly to preserve site security headers.".into(),
        },
        ModifierSpecEntry {
            raw_keyword: "replace".into(),
            canonical_form: "unsupported:replace".into(),
            compatibility: ModifierCompatibility::UnsupportedNoRewrite,
            mapped_resource_type: None,
            diagnostic_note: "Response-body rewriting explicitly disabled across all adapters.".into(),
        },
    ]
}

/// Resolves a comma-separated extended resource modifier token string into a canonical `ResourceTypeMask`
/// while reporting any aliases normalized or rewrite modifiers skipped.
pub fn normalize_modifier_token_list(tokens: &[&str]) -> (ResourceTypeMask, Vec<String>, Vec<String>) {
    let table = dialect_modifier_matrix();
    let mut mask = ResourceTypeMask::empty();
    let mut normalized = Vec::new();
    let mut rejected = Vec::new();

    for raw in tokens {
        let low = raw.trim().to_ascii_lowercase();
        let clean = low.split('=').next().unwrap_or(&low);
        if let Some(entry) = table.iter().find(|e| e.raw_keyword == clean) {
            match entry.compatibility {
                ModifierCompatibility::UnsupportedNoRewrite => {
                    rejected.push(format!("{clean}: {}", entry.diagnostic_note));
                }
                _ => {
                    normalized.push(entry.canonical_form.clone());
                    if let Some(rt) = entry.mapped_resource_type {
                        mask.insert(rt);
                    }
                }
            }
        } else if let Some(rt) = ResourceType::from_keyword(clean) {
            normalized.push(clean.to_string());
            mask.insert(rt);
        } else if !clean.is_empty() {
            normalized.push(clean.to_string());
        }
    }

    (mask, normalized, rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_aliases_and_rejects_response_rewriting_modifiers() {
        let (mask, norm, rejected) =
            normalize_modifier_token_list(&["3p", "xhr", "beacon", "redirect=noopjs", "removeparam"]);
        assert!(mask.contains(ResourceType::XmlHttpRequest));
        assert!(mask.contains(ResourceType::Ping));
        assert!(norm.contains(&"third-party".to_string()));
        assert_eq!(rejected.len(), 2);
    }
}
