use std::collections::BTreeMap;

/// Maps common Unicode homoglyph/confusable characters (Cyrillic, Greek, mathematical, fullwidth)
/// to their ASCII skeleton counterparts for local protective inspection.
pub fn confusable_skeleton(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        out.push(map_confusable_char(ch));
    }
    out.to_ascii_lowercase()
}

/// Computes character-level skeleton similarity between `raw_domain` and a target brand/fixture domain.
pub fn confusable_distance(a: &str, b: &str) -> usize {
    let sa: Vec<char> = confusable_skeleton(a).chars().collect();
    let sb: Vec<char> = confusable_skeleton(b).chars().collect();
    let n = sa.len();
    let m = sb.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in 0..=n {
        dp[i][0] = i;
    }
    for j in 0..=m {
        dp[0][j] = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = if sa[i - 1] == sb[j - 1] { 0 } else { 1 };
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
        }
    }
    dp[n][m]
}

/// Detects whether a domain contains non-ASCII characters whose skeleton collides with pure ASCII labels.
pub fn has_confusable_substitution(raw: &str) -> bool {
    let mut saw_non_ascii = false;
    let mut mapped_differs = false;
    for ch in raw.chars() {
        if !ch.is_ascii() {
            saw_non_ascii = true;
            let mapped = map_confusable_char(ch);
            if mapped.is_ascii_alphanumeric() {
                mapped_differs = true;
            }
        }
    }
    saw_non_ascii && mapped_differs
}

/// Summarizes script diversity across alphabetic characters in a domain label.
pub fn script_bucket_counts(raw: &str) -> BTreeMap<&'static str, usize> {
    let mut counts = BTreeMap::new();
    for ch in raw.chars() {
        if !ch.is_alphabetic() {
            continue;
        }
        let bucket = match ch as u32 {
            0x0041..=0x007A => "latin_ascii",
            0x00C0..=0x024F => "latin_extended",
            0x0370..=0x03FF => "greek",
            0x0400..=0x04FF => "cyrillic",
            0xFF01..=0xFF5E => "fullwidth",
            _ => "other_unicode",
        };
        *counts.entry(bucket).or_insert(0) += 1;
    }
    counts
}

fn map_confusable_char(ch: char) -> char {
    match ch {
        // Cyrillic lookalikes
        '\u{0430}' | '\u{0410}' => 'a',
        '\u{0432}' | '\u{0412}' => 'b',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0435}' | '\u{0415}' => 'e',
        '\u{0456}' | '\u{0406}' => 'i',
        '\u{0458}' | '\u{0408}' => 'j',
        '\u{043A}' | '\u{041A}' => 'k',
        '\u{043C}' | '\u{041C}' => 'm',
        '\u{043D}' | '\u{041D}' => 'h',
        '\u{043E}' | '\u{041E}' => 'o',
        '\u{0440}' | '\u{0420}' => 'p',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{0442}' | '\u{0422}' => 't',
        '\u{0445}' | '\u{0425}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        // Greek lookalikes
        '\u{03B1}' | '\u{0391}' => 'a',
        '\u{03B2}' | '\u{0392}' => 'b',
        '\u{03B5}' | '\u{0395}' => 'e',
        '\u{03B6}' | '\u{0396}' => 'z',
        '\u{03B7}' | '\u{0397}' => 'h',
        '\u{03B9}' | '\u{0399}' => 'i',
        '\u{03BA}' | '\u{039A}' => 'k',
        '\u{03BC}' | '\u{039C}' => 'm',
        '\u{03BD}' | '\u{039D}' => 'v',
        '\u{03BF}' | '\u{039F}' => 'o',
        '\u{03C1}' | '\u{03A1}' => 'p',
        '\u{03C4}' | '\u{03A4}' => 't',
        '\u{03C7}' | '\u{03A7}' => 'x',
        '\u{03C5}' | '\u{03A5}' => 'y',
        // Latin extended common accents
        'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' => 'i',
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' => 'o',
        'ú' | 'ù' | 'û' | 'ü' => 'u',
        'ñ' => 'n',
        'ç' => 'c',
        // Dash/dot variants
        '\u{2010}' | '\u{2011}' | '\u{2212}' => '-',
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_cyrillic_homoglyphs_to_ascii_skeleton() {
        let spoof = "p\u{0430}yp\u{0430}l.com";
        assert_eq!(confusable_skeleton(spoof), "paypal.com");
        assert!(has_confusable_substitution(spoof));
        assert_eq!(confusable_distance(spoof, "paypal.com"), 0);
        assert!(script_bucket_counts(spoof).contains_key("cyrillic"));
    }
}
