use qf_core::PolicyConfigV1;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Cached DNS policy & allowlist decision with bounded TTL and clock-skew protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCacheEntry {
    pub host: String,
    pub blocked: bool,
    pub policy_sha256: String,
    pub inserted_at_unix: u64,
    pub expires_at_unix: u64,
    pub ttl_secs: u32,
    pub is_allowlist_entry: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub skew_evictions: u64,
    pub reload_invalidations: u64,
}

/// TTL & allowlist cache enforcing bounds and monotonic/clock-skew guards under policy reload.
#[derive(Debug, Clone)]
pub struct DnsPolicyCache {
    max_entries: usize,
    min_ttl_secs: u32,
    max_ttl_secs: u32,
    skew_tolerance_secs: u64,
    entries: BTreeMap<String, DnsCacheEntry>,
    hits: u64,
    misses: u64,
    skew_evictions: u64,
    reload_invalidations: u64,
}

impl DnsPolicyCache {
    pub fn new(config: &PolicyConfigV1) -> Self {
        Self {
            max_entries: config.dns_cache_max_entries,
            min_ttl_secs: config.dns_min_ttl_secs,
            max_ttl_secs: config.dns_max_ttl_secs,
            skew_tolerance_secs: config.dns_clock_skew_tolerance_secs,
            entries: BTreeMap::new(),
            hits: 0,
            misses: 0,
            skew_evictions: 0,
            reload_invalidations: 0,
        }
    }

    pub fn get(&mut self, host: &str, now_unix: u64, active_policy_sha: &str) -> Option<DnsCacheEntry> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let entry = match self.entries.get(&key) {
            Some(e) => e.clone(),
            None => {
                self.misses += 1;
                return None;
            }
        };

        // Invalidate if policy revision changed
        if entry.policy_sha256 != active_policy_sha {
            self.entries.remove(&key);
            self.reload_invalidations += 1;
            self.misses += 1;
            return None;
        }

        // Guard against backward clock jumps exceeding tolerance
        if now_unix + self.skew_tolerance_secs < entry.inserted_at_unix {
            self.entries.remove(&key);
            self.skew_evictions += 1;
            self.misses += 1;
            return None;
        }

        // Guard against forward clock skew or expired TTL
        if now_unix >= entry.expires_at_unix {
            self.entries.remove(&key);
            self.misses += 1;
            return None;
        }

        self.hits += 1;
        Some(entry)
    }

    pub fn insert(
        &mut self,
        host: &str,
        blocked: bool,
        policy_sha256: &str,
        now_unix: u64,
        requested_ttl: u32,
        is_allowlist_entry: bool,
        reason: String,
    ) {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            if let Some(oldest_key) = self.entries.keys().next().cloned() {
                self.entries.remove(&oldest_key);
            }
        }
        let clamped_ttl = requested_ttl.clamp(self.min_ttl_secs, self.max_ttl_secs);
        self.entries.insert(
            key.clone(),
            DnsCacheEntry {
                host: key,
                blocked,
                policy_sha256: policy_sha256.to_string(),
                inserted_at_unix: now_unix,
                expires_at_unix: now_unix.saturating_add(clamped_ttl as u64),
                ttl_secs: clamped_ttl,
                is_allowlist_entry,
                reason,
            },
        );
    }

    pub fn invalidate_all_on_reload(&mut self) -> usize {
        let count = self.entries.len();
        self.entries.clear();
        self.reload_invalidations += count as u64;
        count
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            hits: self.hits,
            misses: self.misses,
            skew_evictions: self.skew_evictions,
            reload_invalidations: self.reload_invalidations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_ttl_bounds_clock_skew_and_policy_reload_invalidation() {
        let cfg = PolicyConfigV1::default();
        let mut cache = DnsPolicyCache::new(&cfg);
        cache.insert("ads.qf.test", true, "sha-1", 10_000, 300, false, "block".into());

        assert!(cache.get("ads.qf.test", 10_100, "sha-1").is_some());
        // Policy changed -> cache invalidated
        assert!(cache.get("ads.qf.test", 10_100, "sha-2").is_none());

        cache.insert("allow.qf.test", false, "sha-2", 10_000, 300, true, "allow".into());
        // Large backward clock skew -> evicted safely
        assert!(cache.get("allow.qf.test", 9_000, "sha-2").is_none());
        assert_eq!(cache.stats().skew_evictions, 1);
    }
}
