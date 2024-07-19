use crate::ir::{CompiledPattern, CompiledPolicy};
use serde::{Deserialize, Serialize};

/// Compact O(1) domain prefilter backed by a power-of-two bitset with SplitMix64 double hashing.
/// Guarantees zero false negatives: any host returning `false` has no domain-anchored rules in `policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainBloomPrefilter {
    pub bit_mask: usize,
    pub words: Vec<u64>,
    pub inserted_domains: usize,
    pub hash_probes: u8,
}

/// Statistics measuring prefilter density and fallback scan bypass efficiency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefilterStats {
    pub total_bits: usize,
    pub set_bits: usize,
    pub fill_fraction: f64,
    pub inserted_domains: usize,
}

impl DomainBloomPrefilter {
    /// Builds a domain prefilter covering every `DomainAnchored` host (both rules and scopes) in `policy`.
    pub fn from_policy(policy: &CompiledPolicy) -> Self {
        let mut domains = Vec::new();
        for nr in &policy.network_rules {
            if let CompiledPattern::DomainAnchored { domain, .. } = &nr.pattern {
                domains.push(domain.to_ascii_lowercase());
            }
            for d in &nr.include_domains {
                domains.push(d.to_ascii_lowercase());
            }
        }
        domains.sort();
        domains.dedup();
        Self::from_domains(&domains)
    }

    /// Builds a calibrated bitset over normalized lowercase ASCII domains.
    pub fn from_domains(domains: &[String]) -> Self {
        let min_bits = (domains.len().max(8) * 16).next_power_of_two().max(256);
        let word_count = min_bits / 64;
        let bit_mask = min_bits - 1;
        let mut words = vec![0u64; word_count];

        for dom in domains {
            let norm = dom.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                continue;
            }
            let (h1, h2) = domain_double_hash(norm.as_bytes());
            for probe in 0..4u64 {
                let idx = (h1.wrapping_add(probe.wrapping_mul(h2)) as usize) & bit_mask;
                words[idx >> 6] |= 1u64 << (idx & 63);
            }
        }

        Self {
            bit_mask,
            words,
            inserted_domains: domains.len(),
            hash_probes: 4,
        }
    }

    /// Checks whether `host` OR any parent suffix domain of `host` might have a rule match.
    /// Safe negative filter: returning `false` guarantees NO domain-anchored rule covers `host`.
    pub fn host_or_parent_might_match(&self, host: &str) -> bool {
        let mut cur = host.trim().trim_end_matches('.').to_ascii_lowercase();
        while !cur.is_empty() {
            if self.contains_exact_normalized(&cur) {
                return true;
            }
            match cur.find('.') {
                Some(dot) => cur = cur[dot + 1..].to_string(),
                None => break,
            }
        }
        false
    }

    /// Tests exact normalized lowercase domain membership against the bitset.
    pub fn contains_exact_normalized(&self, domain_lower: &str) -> bool {
        let (h1, h2) = domain_double_hash(domain_lower.as_bytes());
        for probe in 0..(self.hash_probes as u64) {
            let idx = (h1.wrapping_add(probe.wrapping_mul(h2)) as usize) & self.bit_mask;
            if (self.words[idx >> 6] & (1u64 << (idx & 63))) == 0 {
                return false;
            }
        }
        true
    }

    pub fn stats(&self) -> PrefilterStats {
        let total_bits = self.words.len() * 64;
        let set_bits: usize = self.words.iter().map(|w| w.count_ones() as usize).sum();
        let fill_fraction = if total_bits == 0 {
            0.0
        } else {
            (set_bits as f64) / (total_bits as f64)
        };
        PrefilterStats {
            total_bits,
            set_bits,
            fill_fraction,
            inserted_domains: self.inserted_domains,
        }
    }
}

fn domain_double_hash(bytes: &[u8]) -> (u64, u64) {
    let mut h1 = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let h2 = splitmix(h1 ^ 0x517c_c1b7_2722_0a95) | 1;
    (splitmix(h1), h2)
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn zero_false_negatives_across_all_policy_domains_and_subdomains() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let pre = DomainBloomPrefilter::from_policy(&policy);
        for nr in &policy.network_rules {
            if let CompiledPattern::DomainAnchored { domain, .. } = &nr.pattern {
                assert!(pre.host_or_parent_might_match(domain));
                assert!(pre.host_or_parent_might_match(&format!("cdn.{domain}")));
            }
        }
        assert!(pre.stats().fill_fraction < 0.25);
    }
}
