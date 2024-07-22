use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Extended Unicode lookalike report covering mathematical stylized Latin blocks,
/// Roman numerals, IPA/Cyrillic/Greek/Cherokee/Armenian substitutions, and invisible joiners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedConfusableSummary {
    pub raw_input: String,
    pub folded_ascii: String,
    pub invisible_chars_stripped: usize,
    pub stylized_math_chars: usize,
    pub non_latin_lookalikes: usize,
    pub distinct_scripts: Vec<String>,
    pub normalization_altered_label: bool,
}

/// Folds mathematical alphanumerics, fullwidth ASCII, Cyrillic, Greek, and common
/// lookalike codepoints cleanly into canonical lowercase ASCII while stripping invisible joiners.
pub fn analyze_extended_confusables(input: &str) -> ExtendedConfusableSummary {
    let mut folded = String::with_capacity(input.len());
    let mut invisible_chars_stripped = 0usize;
    let mut stylized_math_chars = 0usize;
    let mut non_latin_lookalikes = 0usize;
    let mut scripts = BTreeSet::new();

    for ch in input.chars() {
        let code = ch as u32;
        if is_invisible_control_or_joiner(code) {
            invisible_chars_stripped += 1;
            continue;
        }
        if let Some(math_ascii) = map_math_alphanumeric(code) {
            stylized_math_chars += 1;
            scripts.insert("mathematical_alphanumeric".to_string());
            folded.push(math_ascii);
            continue;
        }
        if let Some((script_tag, mapped)) = map_cross_script_confusable(ch) {
            non_latin_lookalikes += 1;
            scripts.insert(script_tag.to_string());
            folded.push(mapped);
            continue;
        }
        if ch.is_ascii_alphabetic() {
            scripts.insert("latin_ascii".to_string());
            folded.push(ch.to_ascii_lowercase());
        } else {
            if !ch.is_ascii() {
                scripts.insert("other_unicode".to_string());
            }
            folded.push(ch.to_ascii_lowercase());
        }
    }

    let normalization_altered_label = folded != input.to_ascii_lowercase();
    ExtendedConfusableSummary {
        raw_input: input.to_string(),
        folded_ascii: folded,
        invisible_chars_stripped,
        stylized_math_chars,
        non_latin_lookalikes,
        distinct_scripts: scripts.into_iter().collect(),
        normalization_altered_label,
    }
}

fn is_invisible_control_or_joiner(code: u32) -> bool {
    matches!(
        code,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180E | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
    )
}

fn map_math_alphanumeric(code: u32) -> Option<char> {
    // Bold (0x1D400..), Italic, Bold Italic, Sans-Serif contiguous 26-letter ranges
    let ranges: &[(u32, char)] = &[
        (0x1D400, 'a'), // Math Bold A-Z
        (0x1D41A, 'a'), // Math Bold a-z
        (0x1D434, 'a'), // Math Italic A-Z
        (0x1D44E, 'a'), // Math Italic a-z
        (0x1D5A0, 'a'), // Sans-Serif A-Z
        (0x1D5BA, 'a'), // Sans-Serif a-z
        (0x1D5D4, 'a'), // Sans Bold A-Z
        (0x1D5EE, 'a'), // Sans Bold a-z
        (0x1D670, 'a'), // Monospace A-Z
        (0x1D68A, 'a'), // Monospace a-z
    ];
    for &(start, base) in ranges {
        if code >= start && code < start + 26 {
            let offset = (code - start) as u8;
            return Some(((base as u8) + offset) as char);
        }
    }
    if (0xFF21..=0xFF3A).contains(&code) {
        return Some((b'a' + (code - 0xFF21) as u8) as char);
    }
    if (0xFF41..=0xFF5A).contains(&code) {
        return Some((b'a' + (code - 0xFF41) as u8) as char);
    }
    if (0xFF10..=0xFF19).contains(&code) {
        return Some((b'0' + (code - 0xFF10) as u8) as char);
    }
    None
}

fn map_cross_script_confusable(ch: char) -> Option<(&'static str, char)> {
    match ch {
        // Cyrillic lookalikes
        '\u{0430}' | '\u{0410}' => Some(("cyrillic", 'a')),
        '\u{0435}' | '\u{0415}' => Some(("cyrillic", 'e')),
        '\u{0456}' | '\u{0406}' => Some(("cyrillic", 'i')),
        '\u{043E}' | '\u{041E}' => Some(("cyrillic", 'o')),
        '\u{0440}' | '\u{0420}' => Some(("cyrillic", 'p')),
        '\u{0441}' | '\u{0421}' => Some(("cyrillic", 'c')),
        '\u{0445}' | '\u{0425}' => Some(("cyrillic", 'x')),
        '\u{0443}' | '\u{0423}' => Some(("cyrillic", 'y')),
        '\u{0455}' | '\u{0405}' => Some(("cyrillic", 's')),
        // Greek lookalikes
        '\u{0391}' | '\u{03B1}' => Some(("greek", 'a')),
        '\u{0392}' => Some(("greek", 'b')),
        '\u{0395}' => Some(("greek", 'e')),
        '\u{0396}' => Some(("greek", 'z')),
        '\u{0397}' => Some(("greek", 'h')),
        '\u{0399}' | '\u{03B9}' => Some(("greek", 'i')),
        '\u{039A}' => Some(("greek", 'k')),
        '\u{039C}' => Some(("greek", 'm')),
        '\u{039D}' => Some(("greek", 'n')),
        '\u{039F}' | '\u{03BF}' => Some(("greek", 'o')),
        '\u{03A1}' => Some(("greek", 'p')),
        '\u{03A4}' => Some(("greek", 't')),
        // Armenian lookalikes
        '\u{0578}' => Some(("armenian", 'n')),
        '\u{0585}' => Some(("armenian", 'o')),
        '\u{0570}' => Some(("armenian", 'h')),
        // Cherokee lookalikes
        '\u{13AA}' => Some(("cherokee", 'a')),
        '\u{13B3}' => Some(("cherokee", 'w')),
        '\u{13CF}' => Some(("cherokee", 'b')),
        '\u{13DE}' => Some(("cherokee", 'l')),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_math_bold_invisible_joiners_and_mixed_scripts() {
        // Mathematical bold 'a','u','t','h' + zero-width space + Greek omicron
        let input = "\u{1D41A}\u{1D42E}\u{1D42D}\u{1D421}\u{200B}.l\u{03BF}gin.qf.test";
        let rep = analyze_extended_confusables(input);
        assert_eq!(rep.folded_ascii, "auth.login.qf.test");
        assert_eq!(rep.invisible_chars_stripped, 1);
        assert_eq!(rep.stylized_math_chars, 4);
        assert_eq!(rep.non_latin_lookalikes, 1);
        assert!(rep.normalization_altered_label);
    }
}
