use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// RFC 5893 Bidi directionality class for IDNA2008 label validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BidiClass {
    LeftToRight,
    RightToLeft,
    ArabicLetter,
    EuropeanNumber,
    ArabicNumber,
    NeutralOrCommon,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Idna2008Audit {
    pub raw_domain: String,
    pub label_count: usize,
    pub is_bidi_domain: bool,
    pub bidi_valid: bool,
    pub has_disallowed_control_chars: bool,
    pub has_leading_or_trailing_hyphen: bool,
    pub issues: Vec<String>,
}

/// Audits a domain against IDNA2008 / RFC 5893 structural and Bidi safety rules.
pub fn audit_idna2008_domain(raw_domain: &str) -> Idna2008Audit {
    let trimmed = raw_domain.trim().trim_end_matches('.');
    let mut issues = Vec::new();
    let mut has_ctrl = false;
    let mut has_edge_hyphen = false;
    let mut is_bidi_domain = false;

    for ch in trimmed.chars() {
        if ch.is_control() || matches!(ch, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{202E}') {
            has_ctrl = true;
        }
        if matches!(classify_bidi(ch), BidiClass::RightToLeft | BidiClass::ArabicLetter) {
            is_bidi_domain = true;
        }
    }

    if has_ctrl {
        issues.push("domain contains zero-width, control, or bidi override characters".to_string());
    }

    let labels: Vec<&str> = trimmed.split('.').collect();
    let mut bidi_valid = true;

    for label in &labels {
        if label.is_empty() {
            issues.push("empty label in domain".to_string());
            continue;
        }
        if label.starts_with('-') || label.ends_with('-') {
            has_edge_hyphen = true;
            issues.push(format!("label '{label}' has leading or trailing hyphen"));
        }
        if label.len() >= 4 && &label.as_bytes()[2..4] == b"--" && !label.to_ascii_lowercase().starts_with("xn--") {
            issues.push(format!(
                "label '{label}' uses '--' in positions 3-4 without 'xn--' ACE prefix (RFC 5891)"
            ));
        }
        if is_bidi_domain && !validate_rfc5893_bidi_label(label) {
            bidi_valid = false;
            issues.push(format!("label '{label}' violates RFC 5893 Bidi mixing rules"));
        }
    }

    Idna2008Audit {
        raw_domain: raw_domain.to_string(),
        label_count: labels.len(),
        is_bidi_domain,
        bidi_valid,
        has_disallowed_control_chars: has_ctrl,
        has_leading_or_trailing_hyphen: has_edge_hyphen,
        issues,
    }
}

/// Enforces strict IDNA2008 domain safety before accepting a host into policy compilation.
pub fn validate_idna2008_strict(raw_domain: &str) -> QfResult<()> {
    let audit = audit_idna2008_domain(raw_domain);
    if audit.issues.is_empty() {
        Ok(())
    } else {
        Err(QfError::invalid_idna(audit.issues.join("; ")))
    }
}

fn validate_rfc5893_bidi_label(label: &str) -> bool {
    let chars: Vec<char> = label.chars().collect();
    if chars.is_empty() {
        return false;
    }
    let first = classify_bidi(chars[0]);
    let is_rtl = matches!(first, BidiClass::RightToLeft | BidiClass::ArabicLetter);
    if is_rtl {
        // RTL label cannot contain LTR letters or both EN and AN numbers
        let mut has_en = false;
        let mut has_an = false;
        for &c in &chars {
            match classify_bidi(c) {
                BidiClass::LeftToRight => return false,
                BidiClass::EuropeanNumber => has_en = true,
                BidiClass::ArabicNumber => has_an = true,
                _ => {}
            }
        }
        if has_en && has_an {
            return false;
        }
        let last = classify_bidi(*chars.last().unwrap());
        matches!(
            last,
            BidiClass::RightToLeft
                | BidiClass::ArabicLetter
                | BidiClass::EuropeanNumber
                | BidiClass::ArabicNumber
        )
    } else {
        // LTR label in a Bidi domain cannot contain RTL or Arabic numbers
        !chars.iter().any(|&c| {
            matches!(
                classify_bidi(c),
                BidiClass::RightToLeft | BidiClass::ArabicLetter | BidiClass::ArabicNumber
            )
        })
    }
}

pub fn classify_bidi(ch: char) -> BidiClass {
    let cp = ch as u32;
    match cp {
        0x0041..=0x005A | 0x0061..=0x007A | 0x00C0..=0x024F => BidiClass::LeftToRight,
        0x0590..=0x05FF => BidiClass::RightToLeft,
        0x0600..=0x06FF | 0x0750..=0x077F => {
            if (0x0660..=0x0669).contains(&cp) {
                BidiClass::ArabicNumber
            } else {
                BidiClass::ArabicLetter
            }
        }
        0x0030..=0x0039 => BidiClass::EuropeanNumber,
        _ => BidiClass::NeutralOrCommon,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bidi_override_and_edge_hyphens() {
        assert!(validate_idna2008_strict("ads.qf.test").is_ok());
        assert!(validate_idna2008_strict("ab--cd.qf.test").is_err());
        assert!(validate_idna2008_strict("-bad.qf.test").is_err());
        assert!(validate_idna2008_strict("safe\u{202E}txt.qf.test").is_err());
    }
}
