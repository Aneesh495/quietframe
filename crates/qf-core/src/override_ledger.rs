use crate::error::{QfError, QfResult};
use crate::idna::normalize_host;
use crate::types::{OverrideScope, PolicyCategory};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const MIN_TEMP_OVERRIDE_TTL_SECS: u64 = 30;
pub const MAX_TEMP_OVERRIDE_TTL_SECS: u64 = 86_400;

/// Single audited entry inside a durable local override store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideRecord {
    pub override_id: u64,
    pub created_at_unix: u64,
    pub scope: OverrideScope,
}

/// Persistent override ledger tracking temporary site allowlists, persistent site overrides,
/// and per-category user toggles cleanly across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideLedgerV1 {
    pub schema_version: u32,
    pub next_id: u64,
    pub records: Vec<OverrideRecord>,
}

impl OverrideLedgerV1 {
    pub fn new() -> Self {
        Self {
            schema_version: 1,
            next_id: 1,
            records: Vec::new(),
        }
    }

    /// Installs a bounded temporary site override, replacing any existing identical `(host, category)`
    /// temporary override cleanly without leaving stale duplicates behind.
    pub fn upsert_temporary_site(
        &mut self,
        raw_host: &str,
        allow: bool,
        ttl_secs: u64,
        category: Option<PolicyCategory>,
        reason: impl Into<String>,
        now_unix: u64,
    ) -> QfResult<&OverrideRecord> {
        let host = normalize_host(raw_host)?.ascii;
        let bounded_ttl = ttl_secs.clamp(MIN_TEMP_OVERRIDE_TTL_SECS, MAX_TEMP_OVERRIDE_TTL_SECS);
        let expires_at_unix = now_unix.saturating_add(bounded_ttl);

        self.records.retain(|rec| match &rec.scope {
            OverrideScope::TemporarySite {
                host: h,
                category: cat,
                expires_at_unix: exp,
                ..
            } => *exp > now_unix && !(h == &host && cat == &category),
            _ => true,
        });

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.records.push(OverrideRecord {
            override_id: id,
            created_at_unix: now_unix,
            scope: OverrideScope::TemporarySite {
                host,
                allow,
                expires_at_unix,
                category,
                reason: reason.into(),
            },
        });
        Ok(self.records.last().expect("just inserted"))
    }

    /// Sets or updates a category-level policy toggle override.
    pub fn set_category_toggle(
        &mut self,
        category: PolicyCategory,
        enabled: bool,
        reason: impl Into<String>,
        now_unix: u64,
    ) -> &OverrideRecord {
        self.records.retain(|rec| {
            !matches!(
                rec.scope,
                OverrideScope::CategoryToggle { category: c, .. } if c == category
            )
        });
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.records.push(OverrideRecord {
            override_id: id,
            created_at_unix: now_unix,
            scope: OverrideScope::CategoryToggle {
                category,
                enabled,
                reason: reason.into(),
            },
        });
        self.records.last().expect("just inserted")
    }

    /// Prunes expired temporary overrides and returns active `OverrideScope` entries at `now_unix`.
    pub fn active_scopes_at(&mut self, now_unix: u64) -> Vec<OverrideScope> {
        self.records.retain(|rec| match &rec.scope {
            OverrideScope::TemporarySite {
                expires_at_unix, ..
            } => *expires_at_unix >= now_unix,
            _ => true,
        });
        self.records.iter().map(|r| r.scope.clone()).collect()
    }

    /// Atomically persists the override ledger to disk using temp-file + rename.
    pub fn save_atomic(&self, path: &Path) -> QfResult<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| QfError::atomic_io(format!("mkdir ledger parent: {e}")))?;
        }
        let tmp = path.with_extension("tmp_ledger");
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| QfError::atomic_io(format!("serialize ledger: {e}")))?;
        fs::write(&tmp, bytes)
            .map_err(|e| QfError::atomic_io(format!("write temp ledger: {e}")))?;
        fs::rename(&tmp, path)
            .map_err(|e| QfError::atomic_io(format!("rename ledger: {e}")))?;
        Ok(())
    }

    pub fn load_or_new(path: &Path) -> QfResult<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| QfError::atomic_io(format!("read ledger: {e}")))?;
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| QfError::corrupt_cache(format!("parse override ledger: {e}")))?;
        if parsed.schema_version != 1 {
            return Err(QfError::config_version(1, parsed.schema_version));
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_deduplicates_and_prunes_expired_temporary_overrides() {
        let dir = std::env::temp_dir().join(format!("qf_ledger_test_{}", std::process::id()));
        let path = dir.join("overrides.json");
        let _ = fs::remove_dir_all(&dir);

        let mut ledger = OverrideLedgerV1::new();
        ledger
            .upsert_temporary_site("shared-media.qf.test", true, 60, None, "breakage check", 1_000)
            .expect("upsert 1");
        ledger
            .upsert_temporary_site("shared-media.qf.test", true, 120, None, "renew check", 1_010)
            .expect("upsert 2");
        assert_eq!(ledger.records.len(), 1);

        ledger.set_category_toggle(PolicyCategory::Popups, false, "test", 1_020);
        ledger.save_atomic(&path).expect("save");

        let mut loaded = OverrideLedgerV1::load_or_new(&path).expect("load");
        assert_eq!(loaded.active_scopes_at(1_050).len(), 2);
        // Temporary expires after 1010 + 120 = 1130; category toggle stays active
        assert_eq!(loaded.active_scopes_at(1_200).len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
