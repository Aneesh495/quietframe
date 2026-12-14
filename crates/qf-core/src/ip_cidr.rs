use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpNetworkClass {
    PublicRoutable,
    Loopback,
    PrivateRfc1918OrUla,
    LinkLocal,
    CarrierGradeNat,
    UnspecifiedOrSinkhole,
    Documentation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrBlock {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl CidrBlock {
    pub fn parse(raw: &str) -> QfResult<Self> {
        let (ip_str, mask_str) = raw
            .trim()
            .split_once('/')
            .ok_or_else(|| QfError::config_invalid(format!("invalid CIDR '{raw}'")))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| QfError::config_invalid(format!("invalid IP in CIDR '{raw}'")))?;
        let prefix_len: u8 = mask_str
            .parse()
            .map_err(|_| QfError::config_invalid(format!("invalid prefix in CIDR '{raw}'")))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(QfError::config_invalid(format!(
                "CIDR prefix {prefix_len} exceeds {max_bits}"
            )));
        }
        Ok(Self {
            network: ip,
            prefix_len,
        })
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// Classifies an IPv4 or IPv6 address for DNS rebinding and private-network protection.
pub fn classify_ip(ip: IpAddr) -> IpNetworkClass {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

fn classify_ipv4(ip: Ipv4Addr) -> IpNetworkClass {
    if ip.is_unspecified() {
        return IpNetworkClass::UnspecifiedOrSinkhole;
    }
    if ip.is_loopback() {
        return IpNetworkClass::Loopback;
    }
    if ip.is_link_local() {
        return IpNetworkClass::LinkLocal;
    }
    if ip.is_private() {
        return IpNetworkClass::PrivateRfc1918OrUla;
    }
    let octets = ip.octets();
    // 100.64.0.0/10 CGNAT (RFC 6598)
    if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
        return IpNetworkClass::CarrierGradeNat;
    }
    // TEST-NET 1/2/3
    if (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    {
        return IpNetworkClass::Documentation;
    }
    IpNetworkClass::PublicRoutable
}

fn classify_ipv6(ip: Ipv6Addr) -> IpNetworkClass {
    if ip.is_unspecified() {
        return IpNetworkClass::UnspecifiedOrSinkhole;
    }
    if ip.is_loopback() {
        return IpNetworkClass::Loopback;
    }
    let segs = ip.segments();
    if (segs[0] & 0xfe00) == 0xfc00 {
        return IpNetworkClass::PrivateRfc1918OrUla;
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return IpNetworkClass::LinkLocal;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return IpNetworkClass::Documentation;
    }
    IpNetworkClass::PublicRoutable
}

/// Checks whether a resolved IP for a non-local public hostname triggers DNS rebinding protection.
pub fn is_dns_rebinding_risk(query_host: &str, resolved_ip: IpAddr) -> bool {
    let lower = query_host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".qf.test") || lower.ends_with(".internal") {
        return false;
    }
    matches!(
        classify_ip(resolved_ip),
        IpNetworkClass::Loopback
            | IpNetworkClass::PrivateRfc1918OrUla
            | IpNetworkClass::LinkLocal
            | IpNetworkClass::CarrierGradeNat
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_dns_rebinding_detection_work() {
        let cidr = CidrBlock::parse("192.168.1.0/24").expect("cidr");
        assert!(cidr.contains("192.168.1.42".parse().unwrap()));
        assert!(!cidr.contains("192.168.2.42".parse().unwrap()));

        assert!(is_dns_rebinding_risk("attacker.example.com", "127.0.0.1".parse().unwrap()));
        assert!(is_dns_rebinding_risk("attacker.example.com", "10.0.0.5".parse().unwrap()));
        assert!(!is_dns_rebinding_risk("adserv.qf.test", "127.0.0.1".parse().unwrap()));
        assert!(!is_dns_rebinding_risk("example.com", "93.184.216.34".parse().unwrap()));
    }
}
