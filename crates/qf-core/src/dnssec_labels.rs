use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Maximum RFC 1035 domain wire length (including root zero octet).
pub const DNS_MAX_WIRE_NAME_LEN: usize = 255;
/// Maximum RFC 1035 single DNS label length.
pub const DNS_MAX_LABEL_LEN: usize = 63;

/// Parsed and validated canonical sequence of RFC 1035 / RFC 4034 domain labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalDnsLabels {
    pub fqdn: String,
    pub labels: Vec<String>,
    pub wire_len: usize,
    pub is_wildcard: bool,
}

impl CanonicalDnsLabels {
    /// Parses a dotted hostname string into validated canonical lowercase labels,
    /// enforcing RFC 1035 label <= 63 bytes and total wire length <= 255 bytes.
    pub fn parse(raw: &str) -> QfResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." {
            return Ok(Self {
                fqdn: ".".to_string(),
                labels: Vec::new(),
                wire_len: 1,
                is_wildcard: false,
            });
        }

        let no_trailing = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if no_trailing.is_empty() {
            return Err(QfError::invalid_idna("empty DNS name"));
        }

        let raw_parts: Vec<&str> = no_trailing.split('.').collect();
        let mut labels = Vec::with_capacity(raw_parts.len());
        let mut wire_len = 1usize; // terminating root 0x00

        for (idx, part) in raw_parts.iter().enumerate() {
            if part.is_empty() {
                return Err(QfError::invalid_idna(format!(
                    "empty label inside DNS name `{raw}`"
                )));
            }
            if part.len() > DNS_MAX_LABEL_LEN {
                return Err(QfError::invalid_idna(format!(
                    "DNS label `{part}` exceeds {DNS_MAX_LABEL_LEN} bytes"
                )));
            }
            let lower = part.to_ascii_lowercase();
            if lower == "*" {
                if idx != 0 {
                    return Err(QfError::invalid_idna(format!(
                        "wildcard `*` only allowed as leftmost label in `{raw}`"
                    )));
                }
            } else {
                validate_host_label_bytes(lower.as_bytes())?;
            }
            wire_len += 1 + lower.len();
            labels.push(lower);
        }

        if wire_len > DNS_MAX_WIRE_NAME_LEN {
            return Err(QfError::invalid_idna(format!(
                "DNS wire length {wire_len} exceeds {DNS_MAX_WIRE_NAME_LEN} octets"
            )));
        }

        let is_wildcard = labels.first().is_some_and(|l| l == "*");
        let fqdn = format!("{}.", labels.join("."));
        Ok(Self {
            fqdn,
            labels,
            wire_len,
            is_wildcard,
        })
    }

    /// Encodes the canonical uncompressed RFC 4034 Section 6.2 DNS wire representation.
    pub fn to_canonical_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len);
        for lbl in &self.labels {
            out.push(lbl.len() as u8);
            out.extend_from_slice(lbl.as_bytes());
        }
        out.push(0);
        out
    }

    /// Returns the number of matching suffix labels from the root (`common ancestor depth`).
    pub fn common_ancestor_labels(&self, other: &Self) -> usize {
        self.labels
            .iter()
            .rev()
            .zip(other.labels.iter().rev())
            .take_while(|(a, b)| a == b)
            .count()
    }

    /// Returns the parent domain name by stripping the leftmost label, or `None` for the root zone.
    pub fn parent(&self) -> Option<Self> {
        if self.labels.is_empty() {
            return None;
        }
        let rest = &self.labels[1..];
        let fqdn = if rest.is_empty() {
            ".".to_string()
        } else {
            format!("{}.", rest.join("."))
        };
        let wire_len = 1 + rest.iter().map(|l| 1 + l.len()).sum::<usize>();
        Some(Self {
            fqdn,
            labels: rest.to_vec(),
            wire_len,
            is_wildcard: rest.first().is_some_and(|l| l == "*"),
        })
    }

    /// Implements canonical RFC 4034 Section 6.1 DNS name ordering (right-to-left label compare).
    pub fn cmp_canonical(&self, other: &Self) -> Ordering {
        let a_rev = self.labels.iter().rev();
        let b_rev = other.labels.iter().rev();
        for (la, lb) in a_rev.zip(b_rev) {
            let ord = la.as_bytes().cmp(lb.as_bytes());
            if ord != Ordering::Equal {
                return ord;
            }
        }
        self.labels.len().cmp(&other.labels.len())
    }

    /// Tests whether `self` matches `candidate`, honoring leftmost `*` wildcard labels cleanly.
    pub fn matches_hostname(&self, candidate: &Self) -> bool {
        if !self.is_wildcard {
            return self.labels == candidate.labels;
        }
        let suffix = &self.labels[1..];
        if candidate.labels.len() <= suffix.len() {
            return false;
        }
        let offset = candidate.labels.len() - suffix.len();
        &candidate.labels[offset..] == suffix
    }
}

fn validate_host_label_bytes(bytes: &[u8]) -> QfResult<()> {
    if bytes.is_empty() {
        return Err(QfError::invalid_idna("empty hostname label"));
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(QfError::invalid_idna(
            "DNS label cannot start or end with hyphen",
        ));
    }
    for &b in bytes {
        let ok = b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
        if !ok {
            return Err(QfError::invalid_idna(format!(
                "invalid byte 0x{b:02x} in canonical DNS label"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_rfc4034_canonical_ordering_and_wildcards() {
        let a = CanonicalDnsLabels::parse("a.z.example.com").expect("a");
        let b = CanonicalDnsLabels::parse("b.a.example.com").expect("b");
        assert_eq!(b.cmp_canonical(&a), Ordering::Less);

        let wc = CanonicalDnsLabels::parse("*.ads.qf.test").expect("wc");
        let sub = CanonicalDnsLabels::parse("banner.ads.qf.test").expect("sub");
        let apex = CanonicalDnsLabels::parse("ads.qf.test").expect("apex");
        assert!(wc.matches_hostname(&sub));
        assert!(!wc.matches_hostname(&apex));
    }

    #[test]
    fn rejects_empty_interior_labels_and_oversize_wire_names() {
        assert!(CanonicalDnsLabels::parse("bad..qf.test").is_err());
        assert!(CanonicalDnsLabels::parse("sub.*.qf.test").is_err());
        let long_lbl = "a".repeat(64);
        assert!(CanonicalDnsLabels::parse(&format!("{long_lbl}.qf.test")).is_err());
    }
}
