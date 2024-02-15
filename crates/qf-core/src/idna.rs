use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

/// Host normalization metadata including IDNA / homoglyph diagnostic flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedHost {
    pub ascii: String,
    pub is_ip_literal: bool,
    pub used_punycode: bool,
    pub labels: Vec<String>,
    pub mixed_script_risk: bool,
}

/// Normalizes a domain or IP host into lowercase ASCII punycode form, stripping trailing dot.
pub fn normalize_host(raw: &str) -> QfResult<NormalizedHost> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(QfError::invalid_idna("host cannot be empty"));
    }

    // Handle bracketed IPv6 literal
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = &trimmed[1..trimmed.len() - 1];
        if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            return Ok(NormalizedHost {
                ascii: trimmed.to_ascii_lowercase(),
                is_ip_literal: true,
                used_punycode: false,
                labels: vec![trimmed.to_ascii_lowercase()],
                mixed_script_risk: false,
            });
        }
        return Err(QfError::invalid_idna(format!(
            "invalid IPv6 host literal: {trimmed}"
        )));
    }

    let stripped = trimmed.trim_end_matches('.');
    if stripped.is_empty() {
        return Err(QfError::invalid_idna("host cannot be just a root dot"));
    }

    if stripped.parse::<std::net::Ipv4Addr>().is_ok()
        || stripped.parse::<std::net::Ipv6Addr>().is_ok()
    {
        let ascii = stripped.to_ascii_lowercase();
        return Ok(NormalizedHost {
            ascii: ascii.clone(),
            is_ip_literal: true,
            used_punycode: false,
            labels: vec![ascii],
            mixed_script_risk: false,
        });
    }

    let mixed_script_risk = detect_mixed_script(stripped);
    let ascii = idna::domain_to_ascii(stripped)
        .map_err(|_| QfError::invalid_idna(format!("IDNA conversion failed for '{stripped}'")))?;

    if ascii.len() > 253 {
        return Err(QfError::invalid_idna(format!(
            "normalized domain exceeds 253 bytes: {}",
            ascii.len()
        )));
    }

    let mut labels = Vec::new();
    let mut used_punycode = false;
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(QfError::invalid_idna(format!(
                "invalid DNS label '{label}' in host '{ascii}'"
            )));
        }
        if label.starts_with("xn--") {
            used_punycode = true;
            // Verify punycode label decodes cleanly under RFC 3492
            let _ = punycode_decode(&label[4..])?;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(QfError::invalid_idna(format!(
                "invalid ASCII character in domain label '{label}'"
            )));
        }
        labels.push(label.to_string());
    }

    Ok(NormalizedHost {
        ascii,
        is_ip_literal: false,
        used_punycode,
        labels,
        mixed_script_risk,
    })
}

/// Pure-Rust RFC 3492 Punycode encoder for individual labels.
pub fn punycode_encode(input: &str) -> QfResult<String> {
    let mut output = String::new();
    let mut basic_count = 0usize;
    for ch in input.chars() {
        if ch.is_ascii() {
            output.push(ch.to_ascii_lowercase());
            basic_count += 1;
        }
    }
    let total_chars = input.chars().count();
    if basic_count == total_chars {
        return Ok(output);
    }
    if basic_count > 0 {
        output.push('-');
    }

    let mut n: u32 = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias: u32 = INITIAL_BIAS;
    let mut handled = basic_count;
    let chars: Vec<u32> = input.chars().map(|c| c as u32).collect();

    while handled < total_chars {
        let m = chars
            .iter()
            .copied()
            .filter(|&c| c >= n)
            .min()
            .ok_or_else(|| QfError::invalid_idna("punycode encode underflow"))?;
        delta = delta
            .checked_add((m - n).saturating_mul((handled + 1) as u32))
            .ok_or_else(|| QfError::invalid_idna("punycode delta overflow"))?;
        n = m;

        for &c in &chars {
            if c < n {
                delta = delta
                    .checked_add(1)
                    .ok_or_else(|| QfError::invalid_idna("punycode delta overflow"))?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + ((q - t) % (BASE - t));
                    output.push(encode_digit(digit)?);
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(encode_digit(q)?);
                bias = adapt(delta, (handled + 1) as u32, handled == basic_count);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }

    Ok(output)
}

/// Pure-Rust RFC 3492 Punycode decoder for label payload (after `xn--`).
pub fn punycode_decode(input: &str) -> QfResult<String> {
    let mut output: Vec<u32> = Vec::new();
    let mut idx = 0usize;
    if let Some(delim) = input.rfind('-') {
        for ch in input[..delim].chars() {
            if !ch.is_ascii() {
                return Err(QfError::invalid_idna("non-ASCII in punycode basic section"));
            }
            output.push(ch as u32);
        }
        idx = delim + 1;
    }

    let bytes = input.as_bytes();
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;

    while idx < bytes.len() {
        let oldi = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            if idx >= bytes.len() {
                return Err(QfError::invalid_idna("truncated punycode sequence"));
            }
            let digit = decode_digit(bytes[idx])?;
            idx += 1;
            i = i
                .checked_add(
                    digit
                        .checked_mul(w)
                        .ok_or_else(|| QfError::invalid_idna("punycode overflow"))?,
                )
                .ok_or_else(|| QfError::invalid_idna("punycode overflow"))?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w
                .checked_mul(BASE - t)
                .ok_or_else(|| QfError::invalid_idna("punycode weight overflow"))?;
            k += BASE;
        }
        let len_plus_one = (output.len() + 1) as u32;
        bias = adapt(i - oldi, len_plus_one, oldi == 0);
        n = n
            .checked_add(i / len_plus_one)
            .ok_or_else(|| QfError::invalid_idna("punycode codepoint overflow"))?;
        i %= len_plus_one;
        if char::from_u32(n).is_none() {
            return Err(QfError::invalid_idna("invalid unicode scalar in punycode"));
        }
        output.insert(i as usize, n);
        i += 1;
    }

    output
        .into_iter()
        .map(|c| {
            char::from_u32(c)
                .ok_or_else(|| QfError::invalid_idna("invalid unicode scalar in punycode"))
        })
        .collect()
}

fn adapt(mut delta: u32, numpoints: u32, firsttime: bool) -> u32 {
    delta = if firsttime { delta / DAMP } else { delta / 2 };
    delta += delta / numpoints;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

fn encode_digit(d: u32) -> QfResult<char> {
    match d {
        0..=25 => Ok((b'a' + d as u8) as char),
        26..=35 => Ok((b'0' + (d - 26) as u8) as char),
        _ => Err(QfError::invalid_idna("punycode digit out of range")),
    }
}

fn decode_digit(b: u8) -> QfResult<u32> {
    match b {
        b'a'..=b'z' => Ok((b - b'a') as u32),
        b'A'..=b'Z' => Ok((b - b'A') as u32),
        b'0'..=b'9' => Ok((b - b'0') as u32 + 26),
        _ => Err(QfError::invalid_idna("invalid punycode digit")),
    }
}

fn detect_mixed_script(raw: &str) -> bool {
    let mut has_ascii_alpha = false;
    let mut has_non_ascii_alpha = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphabetic() {
            has_ascii_alpha = true;
        } else if ch.is_alphabetic() {
            has_non_ascii_alpha = true;
        }
    }
    has_ascii_alpha && has_non_ascii_alpha
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punycode_round_trip_matches_rfc3492() {
        let encoded = punycode_encode("münchen").expect("encode");
        assert_eq!(encoded, "mnchen-3ya");
        let decoded = punycode_decode(&encoded).expect("decode");
        assert_eq!(decoded, "münchen");
    }

    #[test]
    fn normalizes_unicode_and_trailing_dots() {
        let n = normalize_host("Ads.München.EXAMPLE.").expect("normalize");
        assert_eq!(n.ascii, "ads.xn--mnchen-3ya.example");
        assert!(n.used_punycode);
        assert_eq!(n.labels, vec!["ads", "xn--mnchen-3ya", "example"]);
    }

    #[test]
    fn detects_mixed_script_homoglyph_risk() {
        // Latin 'a' mixed with Cyrillic 'а' (U+0430)
        let n = normalize_host("p\u{0430}ypal.com").expect("normalize");
        assert!(n.mixed_script_risk);
        assert!(n.used_punycode);
    }
}
