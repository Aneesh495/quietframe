use crate::error::{QfError, QfResult};

const STD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Pure-Rust RFC 4648 standard Base64 encoder.
pub fn base64_encode(input: &[u8]) -> String {
    encode_with_alphabet(input, STD_ALPHABET, true)
}

/// Pure-Rust RFC 4648 Base64URL encoder without padding (used by RFC 8484 DoH GET `?dns=`).
pub fn base64url_encode_nopad(input: &[u8]) -> String {
    encode_with_alphabet(input, URL_ALPHABET, false)
}

/// Pure-Rust RFC 4648 standard Base64 decoder.
pub fn base64_decode(input: &str) -> QfResult<Vec<u8>> {
    decode_with_alphabet(input, false)
}

/// Pure-Rust RFC 4648 Base64URL decoder (accepts padded or unpadded).
pub fn base64url_decode(input: &str) -> QfResult<Vec<u8>> {
    decode_with_alphabet(input, true)
}

/// Encodes DER bytes into a PEM block with 64-char wrapped lines.
pub fn pem_encode(label: &str, der_bytes: &[u8]) -> String {
    let b64 = base64_encode(der_bytes);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Decodes a PEM block, verifying the expected header/footer label and returning DER bytes.
pub fn pem_decode(expected_label: &str, pem_text: &str) -> QfResult<Vec<u8>> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start_idx = pem_text
        .find(&begin)
        .ok_or_else(|| QfError::signature_invalid(format!("missing PEM header '{begin}'")))?;
    let after_begin = &pem_text[start_idx + begin.len()..];
    let end_idx = after_begin
        .find(&end)
        .ok_or_else(|| QfError::signature_invalid(format!("missing PEM footer '{end}'")))?;
    let body: String = after_begin[..end_idx]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64_decode(&body)
}

fn encode_with_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(alphabet[((triple >> 18) & 0x3f) as usize] as char);
        out.push(alphabet[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn decode_with_alphabet(input: &str, url_mode: bool) -> QfResult<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0usize;
    while i < clean.len() {
        let rem = clean.len() - i;
        if rem == 1 {
            return Err(QfError::signature_invalid("truncated base64 input"));
        }
        let c0 = val(clean[i], url_mode)?;
        let c1 = val(clean[i + 1], url_mode)?;
        let p2 = if i + 2 < clean.len() { clean[i + 2] } else { b'=' };
        let p3 = if i + 3 < clean.len() { clean[i + 3] } else { b'=' };

        let c2 = if p2 == b'=' { 0 } else { val(p2, url_mode)? };
        let c3 = if p3 == b'=' { 0 } else { val(p3, url_mode)? };

        let triple = ((c0 as u32) << 18) | ((c1 as u32) << 12) | ((c2 as u32) << 6) | (c3 as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        if p2 != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if p3 != b'=' {
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    Ok(out)
}

fn val(b: u8, url_mode: bool) -> QfResult<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' if !url_mode => Ok(62),
        b'/' if !url_mode => Ok(63),
        b'-' if url_mode => Ok(62),
        b'_' if url_mode => Ok(63),
        _ => Err(QfError::signature_invalid(format!(
            "invalid base64 byte 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_base64_base64url_and_pem() {
        let payload = b"quietframe-ed25519-key-material-v1";
        let b64 = base64_encode(payload);
        assert_eq!(base64_decode(&b64).expect("dec"), payload);

        let url = base64url_encode_nopad(payload);
        assert!(!url.contains('='));
        assert_eq!(base64url_decode(&url).expect("urldec"), payload);

        let pem = pem_encode("QUIETFRAME KEY", payload);
        assert_eq!(pem_decode("QUIETFRAME KEY", &pem).expect("pem"), payload);
    }
}
