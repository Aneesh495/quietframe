use qf_core::crypto::sha256_hex;
use qf_core::{PolicyCategory, QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Scheduling policy bounds applied across signed filter feed updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshPolicy {
    pub base_interval_secs: u64,
    pub max_backoff_secs: u64,
    pub max_jitter_secs: u64,
    pub expiry_grace_secs: u64,
    pub max_clock_skew_secs: u64,
    pub backoff_multiplier: u64,
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            base_interval_secs: 6 * 3600,
            max_backoff_secs: 24 * 3600,
            max_jitter_secs: 900,
            expiry_grace_secs: 2 * 3600,
            max_clock_skew_secs: 300,
            backoff_multiplier: 2,
        }
    }
}

/// Conditional HTTP metadata cached per feed identifier for 304 checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedHttpValidators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub content_sha256: Option<String>,
}

/// Current lifecycle health of a scheduled filter feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedHealth {
    Healthy,
    ExpiringSoon,
    DegradedBackoff,
    ExpiredStale,
}

/// Per-list scheduled refresh state stored durably between runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedScheduleEntry {
    pub list_id: String,
    pub category: PolicyCategory,
    pub last_attempt_unix: u64,
    pub last_success_unix: u64,
    pub expires_at_unix: u64,
    pub next_refresh_unix: u64,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub validators: FeedHttpValidators,
    pub enabled: bool,
}

/// Planned action returned by `FeedRefreshScheduler::plan_due`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledRefreshJob {
    pub list_id: String,
    pub priority: u8,
    pub health: FeedHealth,
    pub overdue_secs: u64,
    pub send_etag: Option<String>,
    pub send_last_modified: Option<String>,
}

/// Outcome recorded after attempting a single feed refresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RefreshAttemptOutcome {
    Updated {
        new_expires_at_unix: u64,
        validators: FeedHttpValidators,
    },
    NotModified {
        extended_expires_at_unix: Option<u64>,
    },
    Failed {
        reason: String,
    },
}

/// Deterministic, clock-skew-safe feed scheduler supporting conditional HTTP validators,
/// exponential backoff on transient failures, and urgency prioritization for expiring feeds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedRefreshScheduler {
    pub policy: RefreshPolicy,
    pub node_salt: String,
    pub entries: BTreeMap<String, FeedScheduleEntry>,
}

impl FeedRefreshScheduler {
    /// Initializes a scheduler with an instance salt used for deterministic per-feed jitter.
    pub fn new(policy: RefreshPolicy, node_salt: impl Into<String>) -> Self {
        Self {
            policy,
            node_salt: node_salt.into(),
            entries: BTreeMap::new(),
        }
    }

    /// Registers or updates baseline metadata for a list feed.
    pub fn register_feed(
        &mut self,
        list_id: &str,
        category: PolicyCategory,
        issued_at_unix: u64,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> QfResult<()> {
        if list_id.trim().is_empty() {
            return Err(QfError::config_invalid("feed list_id cannot be empty"));
        }
        if expires_at_unix <= issued_at_unix {
            return Err(QfError::config_invalid(format!(
                "feed {list_id} expires_at ({expires_at_unix}) must exceed issued_at ({issued_at_unix})"
            )));
        }
        let jitter = self.deterministic_jitter_secs(list_id);
        let entry = self
            .entries
            .entry(list_id.to_string())
            .or_insert_with(|| FeedScheduleEntry {
                list_id: list_id.to_string(),
                category,
                last_attempt_unix: now_unix,
                last_success_unix: now_unix,
                expires_at_unix,
                next_refresh_unix: next_scheduled_time(now_unix, &self.policy, 0, jitter, expires_at_unix),
                consecutive_failures: 0,
                last_error: None,
                validators: FeedHttpValidators::default(),
                enabled: true,
            });
        entry.category = category;
        entry.expires_at_unix = expires_at_unix;
        entry.next_refresh_unix = next_scheduled_time(
            entry.last_success_unix,
            &self.policy,
            entry.consecutive_failures,
            jitter,
            expires_at_unix,
        );
        Ok(())
    }

    /// Computes a deterministic per-feed jitter in `[0, max_jitter_secs]` using SHA-256.
    pub fn deterministic_jitter_secs(&self, list_id: &str) -> u64 {
        if self.policy.max_jitter_secs == 0 {
            return 0;
        }
        let digest = sha256_hex(format!("{}:{list_id}", self.node_salt).as_bytes());
        let word = u64::from_str_radix(&digest[..16], 16).unwrap_or(0);
        word % (self.policy.max_jitter_secs + 1)
    }

    /// Evaluates current health classification for a feed at `now_unix`.
    pub fn health_at(&self, list_id: &str, now_unix: u64) -> Option<FeedHealth> {
        let entry = self.entries.get(list_id)?;
        Some(classify_entry_health(entry, &self.policy, now_unix))
    }

    /// Lists all enabled feeds that are due for refresh at `now_unix`, sorted by urgency.
    pub fn plan_due(&self, now_unix: u64, max_batch: usize) -> Vec<ScheduledRefreshJob> {
        let mut jobs = Vec::new();
        for entry in self.entries.values() {
            if !entry.enabled {
                continue;
            }
            let effective_now = now_unix.saturating_add(self.policy.max_clock_skew_secs);
            let health = classify_entry_health(entry, &self.policy, now_unix);
            let due_by_time = now_unix >= entry.next_refresh_unix;
            let due_by_expiry = effective_now.saturating_add(self.policy.expiry_grace_secs)
                >= entry.expires_at_unix
                && now_unix > entry.last_attempt_unix.saturating_add(60);

            if !due_by_time && !due_by_expiry {
                continue;
            }

            let priority = match health {
                FeedHealth::ExpiredStale => 0,
                FeedHealth::ExpiringSoon => 1,
                FeedHealth::DegradedBackoff => 2,
                FeedHealth::Healthy => 3,
            };
            let overdue_secs = now_unix.saturating_sub(entry.next_refresh_unix);
            jobs.push(ScheduledRefreshJob {
                list_id: entry.list_id.clone(),
                priority,
                health,
                overdue_secs,
                send_etag: entry.validators.etag.clone(),
                send_last_modified: entry.validators.last_modified.clone(),
            });
        }

        jobs.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| b.overdue_secs.cmp(&a.overdue_secs))
                .then_with(|| a.list_id.cmp(&b.list_id))
        });

        if max_batch > 0 && jobs.len() > max_batch {
            jobs.truncate(max_batch);
        }
        jobs
    }

    /// Records the outcome of a completed refresh attempt and updates next schedule / backoff.
    pub fn record_attempt(
        &mut self,
        list_id: &str,
        now_unix: u64,
        outcome: RefreshAttemptOutcome,
    ) -> QfResult<&FeedScheduleEntry> {
        let jitter = self.deterministic_jitter_secs(list_id);
        let policy = self.policy.clone();
        let entry = self
            .entries
            .get_mut(list_id)
            .ok_or_else(|| QfError::config_invalid(format!("unknown scheduled feed `{list_id}`")))?;

        entry.last_attempt_unix = now_unix;
        match outcome {
            RefreshAttemptOutcome::Updated {
                new_expires_at_unix,
                validators,
            } => {
                entry.last_success_unix = now_unix;
                entry.expires_at_unix = new_expires_at_unix;
                entry.validators = validators;
                entry.consecutive_failures = 0;
                entry.last_error = None;
                entry.next_refresh_unix =
                    next_scheduled_time(now_unix, &policy, 0, jitter, entry.expires_at_unix);
            }
            RefreshAttemptOutcome::NotModified {
                extended_expires_at_unix,
            } => {
                entry.last_success_unix = now_unix;
                if let Some(exp) = extended_expires_at_unix {
                    entry.expires_at_unix = exp.max(entry.expires_at_unix);
                }
                entry.consecutive_failures = 0;
                entry.last_error = None;
                entry.next_refresh_unix =
                    next_scheduled_time(now_unix, &policy, 0, jitter, entry.expires_at_unix);
            }
            RefreshAttemptOutcome::Failed { reason } => {
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                entry.last_error = Some(reason);
                entry.next_refresh_unix = next_scheduled_time(
                    now_unix,
                    &policy,
                    entry.consecutive_failures,
                    jitter / 2,
                    entry.expires_at_unix,
                );
            }
        }
        Ok(entry)
    }

    /// Returns counts of feeds grouped by current health status.
    pub fn health_summary(&self, now_unix: u64) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        counts.insert("healthy".to_string(), 0);
        counts.insert("expiring_soon".to_string(), 0);
        counts.insert("degraded_backoff".to_string(), 0);
        counts.insert("expired_stale".to_string(), 0);

        for entry in self.entries.values() {
            let key = match classify_entry_health(entry, &self.policy, now_unix) {
                FeedHealth::Healthy => "healthy",
                FeedHealth::ExpiringSoon => "expiring_soon",
                FeedHealth::DegradedBackoff => "degraded_backoff",
                FeedHealth::ExpiredStale => "expired_stale",
            };
            *counts.entry(key.to_string()).or_insert(0) += 1;
        }
        counts
    }
}

fn classify_entry_health(
    entry: &FeedScheduleEntry,
    policy: &RefreshPolicy,
    now_unix: u64,
) -> FeedHealth {
    if now_unix >= entry.expires_at_unix.saturating_add(policy.max_clock_skew_secs) {
        return FeedHealth::ExpiredStale;
    }
    if now_unix.saturating_add(policy.expiry_grace_secs) >= entry.expires_at_unix {
        return FeedHealth::ExpiringSoon;
    }
    if entry.consecutive_failures > 0 {
        return FeedHealth::DegradedBackoff;
    }
    FeedHealth::Healthy
}

fn next_scheduled_time(
    anchor_unix: u64,
    policy: &RefreshPolicy,
    failures: u32,
    jitter_secs: u64,
    expires_at_unix: u64,
) -> u64 {
    let raw_delay = if failures == 0 {
        policy.base_interval_secs
    } else {
        let shift = (failures - 1).min(12);
        let mult = policy.backoff_multiplier.max(1);
        let mut backoff = 120u64;
        for _ in 0..shift {
            backoff = backoff.saturating_mul(mult).min(policy.max_backoff_secs);
        }
        backoff.min(policy.max_backoff_secs)
    };
    let candidate = anchor_unix.saturating_add(raw_delay).saturating_add(jitter_secs);
    let safe_pre_expiry = expires_at_unix.saturating_sub(policy.expiry_grace_secs);
    if safe_pre_expiry > anchor_unix {
        candidate.min(safe_pre_expiry)
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prioritizes_expiring_feeds_and_tracks_exponential_backoff() {
        let policy = RefreshPolicy {
            base_interval_secs: 3600,
            max_backoff_secs: 14_400,
            max_jitter_secs: 120,
            expiry_grace_secs: 600,
            max_clock_skew_secs: 60,
            backoff_multiplier: 2,
        };
        let mut sched = FeedRefreshScheduler::new(policy, "unit-node");
        sched
            .register_feed("ads", PolicyCategory::Ads, 1_000, 10_000, 1_000)
            .expect("register ads");
        sched
            .register_feed("privacy", PolicyCategory::Trackers, 1_000, 5_000, 1_000)
            .expect("register privacy");

        // At t=4700, `privacy` is within expiry grace (5000 - 600 = 4400) and due ahead of `ads`.
        let jobs = sched.plan_due(4_700, 10);
        assert!(!jobs.is_empty());
        assert_eq!(jobs[0].list_id, "privacy");
        assert_eq!(jobs[0].health, FeedHealth::ExpiringSoon);

        // Failed attempts double delay exponentially while staying bounded.
        sched
            .record_attempt(
                "ads",
                4_700,
                RefreshAttemptOutcome::Failed {
                    reason: "http 503".to_string(),
                },
            )
            .expect("fail 1");
        let after_1 = sched.entries["ads"].next_refresh_unix;
        sched
            .record_attempt(
                "ads",
                4_900,
                RefreshAttemptOutcome::Failed {
                    reason: "http 503".to_string(),
                },
            )
            .expect("fail 2");
        let after_2 = sched.entries["ads"].next_refresh_unix;
        assert!(after_2 - 4_900 > after_1 - 4_700);
        assert_eq!(
            sched.health_at("ads", 4_900),
            Some(FeedHealth::DegradedBackoff)
        );
    }

    #[test]
    fn resets_failure_count_on_304_not_modified() {
        let mut sched = FeedRefreshScheduler::new(RefreshPolicy::default(), "host-a");
        sched
            .register_feed("core", PolicyCategory::ProtectiveWarn, 100, 100_000, 100)
            .expect("reg");
        sched
            .record_attempt(
                "core",
                200,
                RefreshAttemptOutcome::Failed {
                    reason: "timeout".to_string(),
                },
            )
            .expect("fail");
        assert_eq!(sched.entries["core"].consecutive_failures, 1);

        sched
            .record_attempt(
                "core",
                500,
                RefreshAttemptOutcome::NotModified {
                    extended_expires_at_unix: Some(150_000),
                },
            )
            .expect("304");
        assert_eq!(sched.entries["core"].consecutive_failures, 0);
        assert_eq!(sched.entries["core"].expires_at_unix, 150_000);
        assert!(sched.entries["core"].last_error.is_none());
    }
}
