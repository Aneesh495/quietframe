use crate::packet::{DnsRdata, DnsRecord, RecordType};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// RFC 8914 Extended DNS Error (EDE) codes explaining why a query was filtered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum ExtendedDnsErrorCode {
    Other = 0,
    Blocked = 15,
    Censored = 16,
    Filtered = 17,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdnsOptRecord {
    pub udp_payload_size: u16,
    pub extended_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    pub ede_code: Option<ExtendedDnsErrorCode>,
    pub ede_extra_text: Option<String>,
    pub padding_bytes: usize,
}

impl EdnsOptRecord {
    pub fn for_blocked_policy(reason: &str) -> Self {
        Self {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            ede_code: Some(ExtendedDnsErrorCode::Blocked),
            ede_extra_text: Some(reason.chars().take(128).collect()),
            padding_bytes: 0,
        }
    }

    /// Encodes into an RFC 6891 OPT pseudo-resource-record inside `additionals`.
    pub fn to_dns_record(&self) -> DnsRecord {
        let mut rdata = Vec::new();
        if let Some(code) = self.ede_code {
            let text_bytes = self
                .ede_extra_text
                .as_deref()
                .unwrap_or("")
                .as_bytes();
            let opt_len = 2 + text_bytes.len();
            // EDNS Option Code 15 = Extended DNS Error (RFC 8914)
            rdata.extend_from_slice(&15u16.to_be_bytes());
            rdata.extend_from_slice(&(opt_len as u16).to_be_bytes());
            rdata.extend_from_slice(&(code as u16).to_be_bytes());
            rdata.extend_from_slice(text_bytes);
        }
        if self.padding_bytes > 0 {
            // EDNS Option Code 12 = Padding (RFC 7830)
            rdata.extend_from_slice(&12u16.to_be_bytes());
            rdata.extend_from_slice(&(self.padding_bytes as u16).to_be_bytes());
            rdata.resize(rdata.len() + self.padding_bytes, 0);
        }

        let ttl_flags = ((self.extended_rcode as u32) << 24)
            | ((self.version as u32) << 16)
            | if self.dnssec_ok { 0x8000 } else { 0 };

        DnsRecord {
            name: String::new(),
            rtype: RecordType::Unknown(41), // OPT
            rclass: self.udp_payload_size,
            ttl: ttl_flags,
            rdata: DnsRdata::Raw(rdata),
        }
    }

    pub fn from_dns_record(rr: &DnsRecord) -> QfResult<Self> {
        if rr.rtype != RecordType::Unknown(41) {
            return Err(QfError::dns_malformed("record is not EDNS OPT (type 41)"));
        }
        let extended_rcode = ((rr.ttl >> 24) & 0xff) as u8;
        let version = ((rr.ttl >> 16) & 0xff) as u8;
        let dnssec_ok = (rr.ttl & 0x8000) != 0;

        let mut ede_code = None;
        let mut ede_extra_text = None;
        let mut padding_bytes = 0usize;

        if let DnsRdata::Raw(data) = &rr.rdata {
            let mut pos = 0usize;
            while pos + 4 <= data.len() {
                let code = u16::from_be_bytes([data[pos], data[pos + 1]]);
                let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
                pos += 4;
                if pos + len > data.len() {
                    return Err(QfError::dns_malformed("truncated EDNS option payload"));
                }
                let slice = &data[pos..pos + len];
                if code == 15 && len >= 2 {
                    let info = u16::from_be_bytes([slice[0], slice[1]]);
                    ede_code = Some(match info {
                        15 => ExtendedDnsErrorCode::Blocked,
                        16 => ExtendedDnsErrorCode::Censored,
                        17 => ExtendedDnsErrorCode::Filtered,
                        _ => ExtendedDnsErrorCode::Other,
                    });
                    ede_extra_text = Some(String::from_utf8_lossy(&slice[2..]).to_string());
                } else if code == 12 {
                    padding_bytes += len;
                }
                pos += len;
            }
        }

        Ok(Self {
            udp_payload_size: rr.rclass,
            extended_rcode,
            version,
            dnssec_ok,
            ede_code,
            ede_extra_text,
            padding_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_rfc8914_ede_blocked_reason() {
        let opt = EdnsOptRecord::for_blocked_policy("Blocked by qf-trackers-baseline");
        let rr = opt.to_dns_record();
        let decoded = EdnsOptRecord::from_dns_record(&rr).expect("decode edns");
        assert_eq!(decoded.ede_code, Some(ExtendedDnsErrorCode::Blocked));
        assert_eq!(
            decoded.ede_extra_text.as_deref(),
            Some("Blocked by qf-trackers-baseline")
        );
    }
}
