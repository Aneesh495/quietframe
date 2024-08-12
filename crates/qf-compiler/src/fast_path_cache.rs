use qf_core::{DecisionTrace, ResourceType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Cache lookup key normalizing request dimensions while retaining strict time-bounded expiry awareness.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecisionCacheKey {
    pub policy_sha256: String,
    pub request_url: String,
    pub initiator_origin: String,
    pub resource_type: ResourceType,
    pub protective_opt_in: bool,
}

#[derive(Debug, Clone)]
struct CachedOutcomeEntry {
    trace: DecisionTrace,
    inserted_at_unix: u64,
    valid_until_unix: u64,
}

/// Telemetry counters describing hit efficiency and epoch invalidations for `FastDecisionCache`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionCacheStats {
    pub capacity: usize,
    pub current_entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub expired_evictions: u64,
    pub capacity_evictions: u64,
    pub epoch_invalidations: u64,
}

/// Bounded-capacity FIFO/epoch decision cache accelerating hot repeat subresource checks cleanly
/// while invalidating immediately whenever policy SHA-256 or temporary override epochs advance.
#[derive(Debug, Clone)]
pub struct FastDecisionCache {
    max_entries: usize,
    default_ttl_secs: u64,
    active_policy_sha256: String,
    entries: BTreeMap<DecisionCacheKey, CachedOutcomeEntry>,
    fifo_order: VecDeque<DecisionCacheKey>,
    stats: DecisionCacheStats,
}

impl FastDecisionCache {
    pub fn new(
        max_entries: usize,
        default_ttl_secs: u64,
        policy_sha256: impl Into<String>,
    ) -> Self {
        let cap = max_entries.max(32);
        Self {
            max_entries: cap,
            default_ttl_secs: default_ttl_secs.clamp(5, 600),
            active_policy_sha256: policy_sha256.into(),
            entries: BTreeMap::new(),
            fifo_order: VecDeque::with_capacity(cap),
            stats: DecisionCacheStats {
                capacity: cap,
                ..Default::default()
            },
        }
    }

    /// Looks up a previously computed `DecisionTrace` valid at `now_unix` and for active policy hash.
    pub fn get(&mut self, key: &DecisionCacheKey, now_unix: u64) -> Option<DecisionTrace> {
        if key.policy_sha256 != self.active_policy_sha256 {
            self.stats.misses += 1;
            return None;
        }
        if let Some(entry) = self.entries.get(key) {
            if now_unix <= entry.valid_until_unix && now_unix >= entry.inserted_at_unix {
                self.stats.hits += 1;
                return Some(entry.trace.clone());
            }
            self.entries.remove(key);
            self.stats.expired_evictions += 1;
            self.stats.current_entries = self.entries.len();
        }
        self.stats.misses += 1;
        None
    }

    /// Inserts a fresh evaluation decision capped at `ttl_secs_override` (e.g. expiring override boundary).
    pub fn insert(
        &mut self,
        key: DecisionCacheKey,
        trace: DecisionTrace,
        now_unix: u64,
        ttl_secs_override: Option<u64>,
    ) {
        if key.policy_sha256 != self.active_policy_sha256 {
            return;
        }
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= self.max_entries {
                if let Some(evicted) = self.fifo_order.pop_front() {
                    if self.entries.remove(&evicted).is_some() {
                        self.stats.capacity_evictions += 1;
                    }
                } else {
                    break;
                }
            }
            self.fifo_order.push_back(key.clone());
        }

        let ttl = ttl_secs_override
            .unwrap_or(self.default_ttl_secs)
            .clamp(1, self.default_ttl_secs);
        self.entries.insert(
            key,
            CachedOutcomeEntry {
                trace,
                inserted_at_unix: now_unix,
                valid_until_unix: now_unix.saturating_add(ttl),
            },
        );
        self.stats.current_entries = self.entries.len();
    }

    /// Invalidates all cached decisions cleanly when policy compiles or temporary overrides change.
    pub fn invalidate_epoch(&mut self, new_policy_sha256: impl Into<String>) {
        self.active_policy_sha256 = new_policy_sha256.into();
        self.entries.clear();
        self.fifo_order.clear();
        self.stats.current_entries = 0;
        self.stats.epoch_invalidations += 1;
    }

    pub fn stats(&self) -> &DecisionCacheStats {
        &self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_lists;
    use crate::evaluator::evaluate_request;
    use qf_core::{PolicyConfigV1, RequestContext};
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn accelerates_repeat_lookups_and_invalidates_cleanly_on_expiry_and_epoch_change() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let req = RequestContext {
            request_url: "https://adserv.qf.test/banner.png".to_string(),
            initiator_url: Some("https://news.qf.test/front".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: BUILTIN_ISSUED_UNIX + 10,
            is_protective_opt_in: false,
        };
        let trace = evaluate_request(&policy, &req).expect("eval");

        let mut cache = FastDecisionCache::new(64, 30, &policy.policy_sha256);
        let key = DecisionCacheKey {
            policy_sha256: policy.policy_sha256.clone(),
            request_url: req.request_url.clone(),
            initiator_origin: "https://news.qf.test".to_string(),
            resource_type: req.resource_type,
            protective_opt_in: false,
        };

        assert!(cache.get(&key, 1_000).is_none());
        cache.insert(key.clone(), trace, 1_000, Some(10));
        assert!(cache.get(&key, 1_005).is_some());
        assert_eq!(cache.stats().hits, 1);

        // Expired after 1_010
        assert!(cache.get(&key, 1_011).is_none());
        assert_eq!(cache.stats().expired_evictions, 1);

        // Epoch invalidation wipes active entries immediately
        cache.invalidate_epoch("new_sha_hash");
        assert_eq!(cache.stats().epoch_invalidations, 1);
    }
}
