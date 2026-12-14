use crate::feed::ReputationFeedV1;
use qf_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};

/// Calibrated local Bloom filter for fast O(1) negative-skip pre-screening
/// of signed protective-warning reputation entries without network lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationBloomFilter {
    pub bit_count: usize,
    pub hash_count: u32,
    pub item_count: usize,
    pub seed: u64,
    pub words: Vec<u64>,
    pub words_sha256: String,
}

/// Statistics summarizing filter sizing and empirical false-positive estimation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BloomStats {
    pub bit_count: usize,
    pub hash_count: u32,
    pub item_count: usize,
    pub fill_ratio: f64,
    pub estimated_fp_rate: f64,
}

impl ReputationBloomFilter {
    /// Builds an optimally sized Bloom filter targeting `false_positive_rate` for all hosts in `feed`.
    pub fn from_feed(feed: &ReputationFeedV1, false_positive_rate: f64) -> Self {
        let items: Vec<String> = feed
            .entries
            .iter()
            .map(|e| e.host.trim().to_ascii_lowercase())
            .collect();
        let seed = seed_from_hex(&feed.entries_sha256);
        Self::from_hosts(&items, false_positive_rate, seed)
    }

    /// Constructs a Bloom filter over an arbitrary slice of normalized host strings.
    pub fn from_hosts(hosts: &[String], false_positive_rate: f64, seed: u64) -> Self {
        let n = hosts.len().max(1);
        let p = false_positive_rate.clamp(1e-6, 0.25);
        let ln2 = std::f64::consts::LN_2;
        let ideal_bits = (-(n as f64) * p.ln() / (ln2 * ln2)).ceil() as usize;
        let bit_count = ideal_bits.max(128).next_multiple_of(64);
        let k = (((bit_count as f64) / (n as f64)) * ln2).round().clamp(2.0, 16.0) as u32;

        let mut words = vec![0u64; bit_count / 64];
        for h in hosts {
            let norm = h.trim().to_ascii_lowercase();
            let (h1, h2) = double_hash(norm.as_bytes(), seed);
            for i in 0..k {
                let idx = ((h1.wrapping_add((i as u64).wrapping_mul(h2))) % (bit_count as u64))
                    as usize;
                words[idx / 64] |= 1u64 << (idx % 64);
            }
        }

        let words_sha256 = hash_words(&words);
        Self {
            bit_count,
            hash_count: k,
            item_count: hosts.len(),
            seed,
            words,
            words_sha256,
        }
    }

    /// Returns `false` if `host` is definitively absent from the underlying feed,
    /// or `true` if `host` may be present and requires exact signed-table verification.
    pub fn might_contain(&self, host: &str) -> bool {
        if self.bit_count == 0 || self.words.is_empty() {
            return false;
        }
        let norm = host.trim().to_ascii_lowercase();
        let (h1, h2) = double_hash(norm.as_bytes(), self.seed);
        for i in 0..self.hash_count {
            let idx = ((h1.wrapping_add((i as u64).wrapping_mul(h2))) % (self.bit_count as u64))
                as usize;
            if (self.words[idx / 64] & (1u64 << (idx % 64))) == 0 {
                return false;
            }
        }
        true
    }

    /// Verifies bit-array integrity against `words_sha256`.
    pub fn verify_integrity(&self) -> bool {
        self.words.len() * 64 == self.bit_count && hash_words(&self.words) == self.words_sha256
    }

    /// Computes live saturation and theoretical false-positive estimate for the populated bitset.
    pub fn stats(&self) -> BloomStats {
        let set_bits: u32 = self.words.iter().map(|w| w.count_ones()).sum();
        let fill_ratio = if self.bit_count == 0 {
            0.0
        } else {
            (set_bits as f64) / (self.bit_count as f64)
        };
        let estimated_fp_rate = fill_ratio.powi(self.hash_count as i32);
        BloomStats {
            bit_count: self.bit_count,
            hash_count: self.hash_count,
            item_count: self.item_count,
            fill_ratio,
            estimated_fp_rate,
        }
    }
}

fn seed_from_hex(hex: &str) -> u64 {
    if hex.len() >= 16 {
        u64::from_str_radix(&hex[..16], 16).unwrap_or(0x9e37_79b9_7f4a_7c15)
    } else {
        0x9e37_79b9_7f4a_7c15
    }
}

fn double_hash(data: &[u8], seed: u64) -> (u64, u64) {
    let mut h1 = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for &b in data {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let h2 = splitmix64(h1 ^ seed.rotate_left(17)) | 1;
    (splitmix64(h1), h2)
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hash_words(words: &[u64]) -> String {
    let mut raw = Vec::with_capacity(words.len() * 8);
    for &w in words {
        raw.extend_from_slice(&w.to_le_bytes());
    }
    sha256_hex(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::default_inert_reputation_feed;

    #[test]
    fn bloom_filter_has_zero_false_negatives_and_low_fp_rate() {
        let feed = default_inert_reputation_feed().expect("feed");
        let bloom = ReputationBloomFilter::from_feed(&feed, 0.005);
        assert!(bloom.verify_integrity());

        for entry in &feed.entries {
            assert!(
                bloom.might_contain(&entry.host),
                "missing signed feed entry {}",
                entry.host
            );
        }

        let mut fp = 0usize;
        let probes = 2_000usize;
        for i in 0..probes {
            let probe = format!("benign-host-{i}.qf.test");
            if bloom.might_contain(&probe) {
                fp += 1;
            }
        }
        assert!(fp < 30, "unexpectedly high FP count {fp}/{probes}");
    }
}
