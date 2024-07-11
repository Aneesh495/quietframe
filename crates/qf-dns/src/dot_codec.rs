use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// RFC 8467 standard DNS-over-TLS padding block size for queries (128 octets)
/// and responses (468 octets) to mitigate packet-length side-channel leakage.
pub const DOT_QUERY_PADDING_BLOCK: usize = 128;
pub const DOT_RESPONSE_PADDING_BLOCK: usize = 468;

/// EDNS0 Option Code 12 (RFC 7830 Padding).
pub const EDNS_OPT_PADDING: u16 = 12;

/// Validated DNS-over-TLS session profile configuration (RFC 7858 / RFC 8310).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotSessionPolicy {
    pub listen_addr: String,
    pub strict_tls13_only: bool,
    pub alpn_protocol: String,
    pub server_name_indication: String,
    pub enable_rfc8467_padding: bool,
    pub max_idle_timeout_secs: u64,
    pub spki_pin_sha256_b64: Option<String>,
}

impl Default for DotSessionPolicy {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8853".to_string(),
            strict_tls13_only: true,
            alpn_protocol: "dot".to_string(),
            server_name_indication: "dns.local.qf.test".to_string(),
            enable_rfc8467_padding: true,
            max_idle_timeout_secs: 60,
            spki_pin_sha256_b64: None,
        }
    }
}

impl DotSessionPolicy {
    /// Enforces RFC 7858 ALPN ("dot"), timeout bounds, and SNI formatting invariants.
    pub fn validate(&self) -> QfResult<()> {
        if self.alpn_protocol != "dot" {
            return Err(QfError::config_invalid(format!(
                "RFC 7858 DoT requires ALPN `dot`, got `{}`",
                self.alpn_protocol
            )));
        }
        if self.server_name_indication.trim().is_empty() {
            return Err(QfError::config_invalid("DoT SNI cannot be empty"));
        }
        if self.max_idle_timeout_secs == 0 || self.max_idle_timeout_secs > 3600 {
            return Err(QfError::config_invalid(format!(
                "DoT idle timeout {} out of bounds 1..=3600s",
                self.max_idle_timeout_secs
            )));
        }
        if let Some(pin) = &self.spki_pin_sha256_b64 {
            if pin.trim().len() < 32 {
                return Err(QfError::config_invalid(
                    "DoT SPKI pin string too short to be valid base64 SHA-256",
                ));
            }
        }
        Ok(())
    }
}

/// Computes the number of zero padding octets required inside an EDNS(0) Option 12 (`Padding`)
/// record so the resulting TCP/DoT DNS message length aligns cleanly with `block_size`.
pub fn compute_rfc8467_padding_len(current_wire_len: usize, block_size: usize) -> usize {
    let b = block_size.max(1);
    // Account for 4-octet EDNS0 Option header (code:u16 + len:u16).
    let with_opt_hdr = current_wire_len + 4;
    let rem = with_opt_hdr % b;
    if rem == 0 {
        0
    } else {
        b - rem
    }
}

/// Encodes an EDNS0 Option 12 (`Padding`) TLV block (`opt_code=12, opt_len=N, N * 0x00`).
pub fn encode_edns_padding_option(pad_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + pad_bytes);
    out.extend_from_slice(&EDNS_OPT_PADDING.to_be_bytes());
    out.extend_from_slice(&(pad_bytes as u16).to_be_bytes());
    out.resize(4 + pad_bytes, 0u8);
    out
}

/// Decodes and validates an EDNS0 Option 12 (`Padding`) TLV, ensuring only zero-fill bytes.
pub fn decode_edns_padding_option(bytes: &[u8]) -> QfResult<usize> {
    if bytes.len() < 4 {
        return Err(QfError::dns_malformed("EDNS padding option truncated"));
    }
    let code = u16::from_be_bytes([bytes[0], bytes[1]]);
    if code != EDNS_OPT_PADDING {
        return Err(QfError::dns_malformed(format!(
            "expected EDNS option 12 (Padding), got {code}"
        )));
    }
    let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if bytes.len() != 4 + len {
        return Err(QfError::dns_malformed(
            "EDNS padding payload length mismatch",
        ));
    }
    if bytes[4..].iter().any(|&b| b != 0) {
        return Err(QfError::dns_malformed(
            "RFC 7830 padding bytes must be strictly zeroed",
        ));
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dot_policy_and_aligns_rfc8467_padding_blocks() {
        let mut pol = DotSessionPolicy::default();
        assert!(pol.validate().is_ok());

        pol.alpn_protocol = "h2".to_string();
        assert!(pol.validate().is_err());

        for msg_len in [28usize, 45, 124, 125, 210] {
            let pad = compute_rfc8467_padding_len(msg_len, DOT_QUERY_PADDING_BLOCK);
            let opt = encode_edns_padding_option(pad);
            assert_eq!((msg_len + opt.len()) % DOT_QUERY_PADDING_BLOCK, 0);
            let decoded = decode_edns_padding_option(&opt).expect("decode padding");
            assert_eq!(decoded, pad);
        }
    }
}
