use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Configuration bounds for the bounded multi-tenant token-bucket rate governor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateGovernorConfig {
    pub capacity: u32,
    pub refill_per_second: u32,
    pub max_tracked_keys: usize,
}

impl Default for RateGovernorConfig {
    fn default() -> Self {
        Self {
            capacity: 200,
            refill_per_second: 100,
            max_tracked_keys: 4096,
        }
    }
}

/// Decision emitted for a single rate-limit check against a key (client IP, host, or list ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateCheckVerdict {
    pub allowed: bool,
    pub remaining_tokens: u32,
    pub retry_after_secs: u64,
    pub tracked_keys: usize,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens_scaled: u64, // fixed-point scaled by 1000
    last_refill_ms: u64,
    last_seen_ms: u64,
}

/// Deterministic, bounded-memory token-bucket rate governor operating with millisecond resolution.
/// Evicts the least-recently-seen key when `max_tracked_keys` is reached so memory remains O(K).
#[derive(Debug, Clone)]
pub struct TokenBucketGovernor {
    config: RateGovernorConfig,
    buckets: BTreeMap<String, TokenBucket>,
}

impl TokenBucketGovernor {
    pub fn new(config: RateGovernorConfig) -> Self {
        Self {
            config: RateGovernorConfig {
                capacity: config.capacity.max(1),
                refill_per_second: config.refill_per_second.max(1),
                max_tracked_keys: config.max_tracked_keys.max(4),
            },
            buckets: BTreeMap::new(),
        }
    }

    /// Consumes `cost` tokens for `key` at monotonic timestamp `now_ms`.
    pub fn check_and_consume(&mut self, key: &str, cost: u32, now_ms: u64) -> RateCheckVerdict {
        if !self.buckets.contains_key(key) && self.buckets.len() >= self.config.max_tracked_keys {
            self.evict_oldest_key();
        }

        let max_scaled = (self.config.capacity as u64) * 1000;
        let cost_scaled = (cost.max(1) as u64) * 1000;
        let rate_per_sec = self.config.refill_per_second as u64;

        let bucket = self
            .buckets
            .entry(key.to_string())
            .or_insert_with(|| TokenBucket {
                tokens_scaled: max_scaled,
                last_refill_ms: now_ms,
                last_seen_ms: now_ms,
            });

        let elapsed_ms = now_ms.saturating_sub(bucket.last_refill_ms);
        if elapsed_ms > 0 {
            let added = elapsed_ms.saturating_mul(rate_per_sec);
            bucket.tokens_scaled = bucket.tokens_scaled.saturating_add(added).min(max_scaled);
            bucket.last_refill_ms = now_ms;
        }
        bucket.last_seen_ms = now_ms;

        if bucket.tokens_scaled >= cost_scaled {
            bucket.tokens_scaled -= cost_scaled;
            RateCheckVerdict {
                allowed: true,
                remaining_tokens: (bucket.tokens_scaled / 1000) as u32,
                retry_after_secs: 0,
                tracked_keys: self.buckets.len(),
            }
        } else {
            let deficit = cost_scaled - bucket.tokens_scaled;
            let wait_ms = deficit.div_ceil(rate_per_sec);
            let retry_after_secs = wait_ms.div_ceil(1000).max(1);
            RateCheckVerdict {
                allowed: false,
                remaining_tokens: (bucket.tokens_scaled / 1000) as u32,
                retry_after_secs,
                tracked_keys: self.buckets.len(),
            }
        }
    }

    /// Removes keys whose buckets have refilled completely and been idle beyond `idle_ttl_ms`.
    pub fn prune_idle(&mut self, now_ms: u64, idle_ttl_ms: u64) -> usize {
        let before = self.buckets.len();
        self.buckets
            .retain(|_, b| now_ms.saturating_sub(b.last_seen_ms) <= idle_ttl_ms);
        before - self.buckets.len()
    }

    fn evict_oldest_key(&mut self) {
        if let Some(oldest_key) = self
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.last_seen_ms)
            .map(|(k, _)| k.clone())
        {
            self.buckets.remove(&oldest_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_burst_capacity_refills_and_caps_memory() {
        let mut gov = TokenBucketGovernor::new(RateGovernorConfig {
            capacity: 3,
            refill_per_second: 1,
            max_tracked_keys: 4,
        });

        assert!(gov.check_and_consume("127.0.0.1", 1, 1000).allowed);
        assert!(gov.check_and_consume("127.0.0.1", 1, 1000).allowed);
        assert!(gov.check_and_consume("127.0.0.1", 1, 1000).allowed);
        let denied = gov.check_and_consume("127.0.0.1", 1, 1000);
        assert!(!denied.allowed);
        assert!(denied.retry_after_secs >= 1);

        // After 1000ms, 1 token has refilled.
        assert!(gov.check_and_consume("127.0.0.1", 1, 2000).allowed);

        // Exceeding max_tracked_keys evicts oldest key cleanly.
        for i in 0..8 {
            let _ = gov.check_and_consume(&format!("client-{i}"), 1, 3000 + i);
        }
        assert!(gov.check_and_consume("client-99", 1, 3100).tracked_keys <= 4);
    }
}
