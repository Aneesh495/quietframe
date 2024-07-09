use qf_core::ip_cidr::CidrBlock;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Policy disposition returned when matching an IP address against the binary radix trie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpPolicyAction {
    BlockRebind,
    Sinkhole,
    AllowBypass,
    PrivateLabOnly,
}

/// Entry stored at a leaf or prefix node inside `IpRadixTable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpPrefixRule {
    pub rule_id: String,
    pub cidr: CidrBlock,
    pub action: IpPolicyAction,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
struct RadixNode {
    child: [Option<usize>; 2],
    entry: Option<IpPrefixRule>,
}

/// Dual-stack (IPv4 32-bit + IPv6 128-bit) binary radix trie supporting O(prefix_len)
/// longest-prefix lookup for anti-rebinding, SSRF, and sinkhole policy rules.
#[derive(Debug, Clone)]
pub struct IpRadixTable {
    v4_nodes: Vec<RadixNode>,
    v6_nodes: Vec<RadixNode>,
}

impl Default for IpRadixTable {
    fn default() -> Self {
        Self::new()
    }
}

impl IpRadixTable {
    pub fn new() -> Self {
        Self {
            v4_nodes: vec![RadixNode::default()],
            v6_nodes: vec![RadixNode::default()],
        }
    }

    /// Populates standard RFC 1918 / RFC 4193 / CGNAT / Link-Local DNS-rebinding guard prefixes,
    /// while explicitly allowing loopback only for trusted local lab targets if desired.
    pub fn with_default_rebinding_guards() -> QfResult<Self> {
        let mut trie = Self::new();
        let specs = [
            ("rebind-v4-rfc1918-10", "10.0.0.0/8", IpPolicyAction::BlockRebind, "RFC1918 10/8 private range"),
            ("rebind-v4-rfc1918-172", "172.16.0.0/12", IpPolicyAction::BlockRebind, "RFC1918 172.16/12 private range"),
            ("rebind-v4-rfc1918-192", "192.168.0.0/16", IpPolicyAction::BlockRebind, "RFC1918 192.168/16 private range"),
            ("rebind-v4-linklocal", "169.254.0.0/16", IpPolicyAction::BlockRebind, "IPv4 link-local metadata range"),
            ("rebind-v4-cgnat", "100.64.0.0/10", IpPolicyAction::BlockRebind, "RFC6598 shared carrier-grade NAT"),
            ("sinkhole-v4-zero", "0.0.0.0/32", IpPolicyAction::Sinkhole, "Unspecified sinkhole IP"),
            ("lab-v4-loopback", "127.0.0.0/8", IpPolicyAction::PrivateLabOnly, "Loopback range reserved for local fixtures"),
            ("rebind-v6-ula", "fc00::/7", IpPolicyAction::BlockRebind, "RFC4193 unique local IPv6 range"),
            ("rebind-v6-ll", "fe80::/10", IpPolicyAction::BlockRebind, "IPv6 link-local range"),
            ("lab-v6-loopback", "::1/128", IpPolicyAction::PrivateLabOnly, "IPv6 loopback reserved for local fixtures"),
        ];
        for (id, cidr_s, action, reason) in specs {
            trie.insert(IpPrefixRule {
                rule_id: id.to_string(),
                cidr: CidrBlock::parse(cidr_s)?,
                action,
                reason: reason.to_string(),
            })?;
        }
        Ok(trie)
    }

    /// Inserts a CIDR prefix rule into either the IPv4 or IPv6 binary radix trie.
    pub fn insert(&mut self, rule: IpPrefixRule) -> QfResult<()> {
        match rule.cidr.network {
            IpAddr::V4(v4) => {
                if rule.cidr.prefix_len > 32 {
                    return Err(QfError::config_invalid("IPv4 prefix > 32"));
                }
                let bits = u32::from(v4);
                insert_bits(
                    &mut self.v4_nodes,
                    rule.cidr.prefix_len,
                    |i| ((bits >> (31 - i)) & 1) as usize,
                    rule,
                );
            }
            IpAddr::V6(v6) => {
                if rule.cidr.prefix_len > 128 {
                    return Err(QfError::config_invalid("IPv6 prefix > 128"));
                }
                let bits = u128::from(v6);
                insert_bits(
                    &mut self.v6_nodes,
                    rule.cidr.prefix_len,
                    |i| ((bits >> (127 - i)) & 1) as usize,
                    rule,
                );
            }
        }
        Ok(())
    }

    /// Returns the most specific (longest-prefix) rule matching `addr`, if any.
    pub fn longest_prefix_match(&self, addr: IpAddr) -> Option<&IpPrefixRule> {
        match addr {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                lookup_bits(&self.v4_nodes, 32, |i| ((bits >> (31 - i)) & 1) as usize)
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                lookup_bits(&self.v6_nodes, 128, |i| ((bits >> (127 - i)) & 1) as usize)
            }
        }
    }

    /// Evaluates whether an external public DNS resolution returning `addr` represents a rebinding hazard.
    pub fn is_rebinding_hazard(&self, addr: IpAddr) -> bool {
        matches!(
            self.longest_prefix_match(addr).map(|r| r.action),
            Some(IpPolicyAction::BlockRebind | IpPolicyAction::Sinkhole)
        )
    }

    pub fn node_counts(&self) -> (usize, usize) {
        (self.v4_nodes.len(), self.v6_nodes.len())
    }
}

fn insert_bits<F>(nodes: &mut Vec<RadixNode>, prefix_len: u8, bit_at: F, rule: IpPrefixRule)
where
    F: Fn(u8) -> usize,
{
    let mut cur = 0usize;
    for idx in 0..prefix_len {
        let b = bit_at(idx);
        let next = if let Some(existing) = nodes[cur].child[b] {
            existing
        } else {
            let new_idx = nodes.len();
            nodes.push(RadixNode::default());
            nodes[cur].child[b] = Some(new_idx);
            new_idx
        };
        cur = next;
    }
    nodes[cur].entry = Some(rule);
}

fn lookup_bits<F>(nodes: &[RadixNode], max_bits: u8, bit_at: F) -> Option<&IpPrefixRule>
where
    F: Fn(u8) -> usize,
{
    let mut cur = 0usize;
    let mut best = nodes[0].entry.as_ref();
    for idx in 0..max_bits {
        let b = bit_at(idx);
        let Some(next) = nodes[cur].child[b] else {
            break;
        };
        cur = next;
        if let Some(entry) = nodes[cur].entry.as_ref() {
            best = Some(entry);
        }
    }
    best
}

pub fn classify_v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub fn classify_v6_loopback() -> IpAddr {
    IpAddr::V6(Ipv6Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_longest_prefix_more_specifically_than_parent_cidr() {
        let mut trie = IpRadixTable::with_default_rebinding_guards().expect("init");
        //Carve out an explicit lab subnet inside 10.0.0.0/8.
        trie.insert(IpPrefixRule {
            rule_id: "lab-allow-10-42".to_string(),
            cidr: CidrBlock::parse("10.42.0.0/16").expect("cidr"),
            action: IpPolicyAction::AllowBypass,
            reason: "Trusted lab subnet".to_string(),
        })
        .expect("insert");

        let rebind = trie
            .longest_prefix_match(classify_v4(10, 99, 1, 2))
            .expect("match");
        assert_eq!(rebind.action, IpPolicyAction::BlockRebind);
        assert!(trie.is_rebinding_hazard(classify_v4(169, 254, 169, 254)));

        let bypass = trie
            .longest_prefix_match(classify_v4(10, 42, 8, 9))
            .expect("match");
        assert_eq!(bypass.action, IpPolicyAction::AllowBypass);
        assert!(!trie.is_rebinding_hazard(classify_v4(10, 42, 8, 9)));

        let v6_ula: IpAddr = "fd12:3456:789a::1".parse().unwrap();
        assert!(trie.is_rebinding_hazard(v6_ula));
        let v6_pub: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(!trie.is_rebinding_hazard(v6_pub));
    }
}
