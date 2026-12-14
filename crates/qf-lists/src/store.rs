use crate::diff::{compute_list_diff, ListDiff};
use crate::manifest::{SignedListPackage, TrustAnchor};
use qf_core::crypto::sha256_hex;
use qf_core::{ErrorCode, PolicyConfigV1, QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Classification of update rejections or fallbacks preserved for diagnostics and Gate G04.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateFailureKind {
    ExpiredMetadata,
    SignatureError,
    DigestMismatch,
    PartialUpdateInterrupted,
    CorruptCacheDetected,
    SizeOrRuleLimitExceeded,
    SchemaMismatch,
}

/// Snapshot metadata recorded on disk for every active or LKG state revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionRecord {
    pub revision_id: u64,
    pub timestamp_unix: u64,
    pub bundle_sha256: String,
    pub list_versions: BTreeMap<String, String>,
    pub is_pinned_baseline: bool,
}

/// Outcome returned by atomic list updates or reloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOutcome {
    pub accepted: bool,
    pub active_revision: u64,
    pub preserved_active_policy: bool,
    pub rolled_back_to_lkg: bool,
    pub failure_kind: Option<UpdateFailureKind>,
    pub message: String,
    pub diffs: Vec<ListDiff>,
}

/// Store health summary exposed to CLI, Web Console, and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreHealth {
    pub active_revision: u64,
    pub lkg_revision: u64,
    pub active_list_count: usize,
    pub pinned_baseline_count: usize,
    pub last_failure: Option<UpdateFailureKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSnapshot {
    schema_version: u32,
    revision: RevisionRecord,
    packages: Vec<SignedListPackage>,
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(parent: &Path, label: &str) -> QfResult<Self> {
        let dir = parent.join(format!("staging_{label}_{}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir)
            .map_err(|e| QfError::atomic_io(format!("failed to create staging dir: {e}")))?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Atomic filesystem store managing trusted lists, pinned baselines, diffs, and LKG rollback.
pub struct ListStore {
    root: PathBuf,
    config: PolicyConfigV1,
    anchors: Vec<TrustAnchor>,
    active_revision: u64,
    lkg_revision: u64,
    active_packages: BTreeMap<String, SignedListPackage>,
    lkg_packages: BTreeMap<String, SignedListPackage>,
    pinned_packages: BTreeMap<String, SignedListPackage>,
    history: Vec<RevisionRecord>,
    last_failure: Option<UpdateFailureKind>,
}

impl ListStore {
    /// Initializes or recovers a `ListStore` at `root` using verified initial packages if empty.
    pub fn open_or_init(
        root: impl AsRef<Path>,
        config: PolicyConfigV1,
        anchors: Vec<TrustAnchor>,
        initial_packages: Vec<SignedListPackage>,
        now_unix: u64,
    ) -> QfResult<Self> {
        config.validate()?;
        let root_path = root.as_ref().to_path_buf();
        fs::create_dir_all(root_path.join("active"))
            .map_err(|e| QfError::atomic_io(format!("create active dir: {e}")))?;
        fs::create_dir_all(root_path.join("lkg"))
            .map_err(|e| QfError::atomic_io(format!("create lkg dir: {e}")))?;
        fs::create_dir_all(root_path.join("pinned"))
            .map_err(|e| QfError::atomic_io(format!("create pinned dir: {e}")))?;

        let mut store = Self {
            root: root_path,
            config,
            anchors,
            active_revision: 0,
            lkg_revision: 0,
            active_packages: BTreeMap::new(),
            lkg_packages: BTreeMap::new(),
            pinned_packages: BTreeMap::new(),
            history: Vec::new(),
            last_failure: None,
        };

        // Attempt recovery from existing active or LKG snapshots first.
        let active_file = store.root.join("active").join("snapshot.json");
        let lkg_file = store.root.join("lkg").join("snapshot.json");

        if active_file.exists() {
            match store.read_and_verify_snapshot(&active_file, now_unix) {
                Ok(snap) => {
                    store.install_in_memory(&snap, true);
                    if lkg_file.exists() {
                        if let Ok(lkg_snap) = store.read_and_verify_snapshot(&lkg_file, now_unix) {
                            store.lkg_revision = lkg_snap.revision.revision_id;
                            store.lkg_packages = lkg_snap
                                .packages
                                .into_iter()
                                .map(|p| (p.manifest.list_id.clone(), p))
                                .collect();
                        }
                    }
                    return Ok(store);
                }
                Err(_) => {
                    // Corrupt active cache -> fall back to LKG snapshot!
                    store.last_failure = Some(UpdateFailureKind::CorruptCacheDetected);
                    if lkg_file.exists() {
                        if let Ok(lkg_snap) = store.read_and_verify_snapshot(&lkg_file, now_unix) {
                            store.install_in_memory(&lkg_snap, true);
                            let _ = store.write_snapshot_atomic(&active_file, &lkg_snap);
                            return Ok(store);
                        }
                    }
                }
            }
        }

        // Clean init from initial verified packages
        let mut verified = Vec::new();
        for pkg in initial_packages {
            store.validate_package_bounds(&pkg)?;
            pkg.verify(&store.anchors, now_unix)?;
            if pkg.manifest.pinned_baseline {
                store
                    .pinned_packages
                    .insert(pkg.manifest.list_id.clone(), pkg.clone());
            }
            verified.push(pkg);
        }

        let snap = store.build_snapshot(1, now_unix, verified, true);
        store.write_snapshot_atomic(&active_file, &snap)?;
        store.write_snapshot_atomic(&lkg_file, &snap)?;
        store.install_in_memory(&snap, true);
        Ok(store)
    }

    /// Returns currently active signed packages in deterministic `list_id` order.
    pub fn active_packages(&self) -> Vec<&SignedListPackage> {
        self.active_packages.values().collect()
    }

    pub fn active_revision(&self) -> u64 {
        self.active_revision
    }

    pub fn lkg_revision(&self) -> u64 {
        self.lkg_revision
    }

    pub fn history(&self) -> &[RevisionRecord] {
        &self.history
    }

    pub fn health(&self) -> StoreHealth {
        StoreHealth {
            active_revision: self.active_revision,
            lkg_revision: self.lkg_revision,
            active_list_count: self.active_packages.len(),
            pinned_baseline_count: self.pinned_packages.len(),
            last_failure: self.last_failure,
        }
    }

    /// Applies an atomic batch update. Any failure preserves the active policy and rule attribution.
    pub fn apply_update(
        &mut self,
        incoming: Vec<SignedListPackage>,
        now_unix: u64,
        simulate_mid_write_failure: bool,
    ) -> UpdateOutcome {
        if incoming.is_empty() {
            return UpdateOutcome {
                accepted: false,
                active_revision: self.active_revision,
                preserved_active_policy: true,
                rolled_back_to_lkg: false,
                failure_kind: Some(UpdateFailureKind::PartialUpdateInterrupted),
                message: "rejected empty update batch; active policy preserved".to_string(),
                diffs: Vec::new(),
            };
        }

        // Step 1: Validate every incoming package before touching active or LKG state.
        let mut next_map = self.active_packages.clone();
        let mut diffs = Vec::new();

        for pkg in &incoming {
            if let Err(err) = self.validate_package_bounds(pkg) {
                let kind = Self::classify_error(&err);
                self.last_failure = Some(kind);
                return UpdateOutcome {
                    accepted: false,
                    active_revision: self.active_revision,
                    preserved_active_policy: true,
                    rolled_back_to_lkg: false,
                    failure_kind: Some(kind),
                    message: format!("update rejected (bounds): {err}; active policy preserved"),
                    diffs: Vec::new(),
                };
            }

            if let Err(err) = pkg.verify(&self.anchors, now_unix) {
                let kind = Self::classify_error(&err);
                self.last_failure = Some(kind);
                return UpdateOutcome {
                    accepted: false,
                    active_revision: self.active_revision,
                    preserved_active_policy: true,
                    rolled_back_to_lkg: false,
                    failure_kind: Some(kind),
                    message: format!(
                        "update rejected for '{}': {}; active policy rev {} preserved",
                        pkg.manifest.list_id, err, self.active_revision
                    ),
                    diffs: Vec::new(),
                };
            }

            if let Some(prev) = self.active_packages.get(&pkg.manifest.list_id) {
                diffs.push(compute_list_diff(
                    &pkg.manifest.list_id,
                    &prev.manifest.version,
                    &prev.raw_text,
                    &pkg.manifest.version,
                    &pkg.raw_text,
                ));
            } else {
                diffs.push(compute_list_diff(
                    &pkg.manifest.list_id,
                    "none",
                    "",
                    &pkg.manifest.version,
                    &pkg.raw_text,
                ));
            }
            next_map.insert(pkg.manifest.list_id.clone(), pkg.clone());
        }

        // Step 2: Stage the new snapshot safely; simulate mid-write crash if requested for Gate G04.
        let new_rev = self.active_revision + 1;
        let next_packages: Vec<SignedListPackage> = next_map.values().cloned().collect();
        let snap = self.build_snapshot(new_rev, now_unix, next_packages, false);

        let stage_guard = match TempDirGuard::new(&self.root, "update") {
            Ok(g) => g,
            Err(e) => {
                self.last_failure = Some(UpdateFailureKind::PartialUpdateInterrupted);
                return UpdateOutcome {
                    accepted: false,
                    active_revision: self.active_revision,
                    preserved_active_policy: true,
                    rolled_back_to_lkg: false,
                    failure_kind: Some(UpdateFailureKind::PartialUpdateInterrupted),
                    message: format!("staging setup failed: {e}"),
                    diffs: Vec::new(),
                };
            }
        };

        let staged_file = stage_guard.path.join("snapshot.json");
        if simulate_mid_write_failure {
            // Write truncated partial file in staging and abort before atomic rename
            if let Ok(mut f) = fs::File::create(&staged_file) {
                let _ = f.write_all(b"{\"schema_version\":1,\"partial_truncated");
            }
            self.last_failure = Some(UpdateFailureKind::PartialUpdateInterrupted);
            return UpdateOutcome {
                accepted: false,
                active_revision: self.active_revision,
                preserved_active_policy: true,
                rolled_back_to_lkg: false,
                failure_kind: Some(UpdateFailureKind::PartialUpdateInterrupted),
                message: format!(
                    "simulated mid-write interruption during staging; active rev {} untouched",
                    self.active_revision
                ),
                diffs: Vec::new(),
            };
        }

        // Promote previous active to LKG before swapping active
        let prev_packages: Vec<SignedListPackage> = self.active_packages.values().cloned().collect();
        let prev_snap = self.build_snapshot(self.active_revision, now_unix, prev_packages, false);
        let lkg_file = self.root.join("lkg").join("snapshot.json");
        let active_file = self.root.join("active").join("snapshot.json");

        if let Err(e) = self.write_snapshot_atomic(&lkg_file, &prev_snap) {
            self.last_failure = Some(UpdateFailureKind::PartialUpdateInterrupted);
            return UpdateOutcome {
                accepted: false,
                active_revision: self.active_revision,
                preserved_active_policy: true,
                rolled_back_to_lkg: false,
                failure_kind: Some(UpdateFailureKind::PartialUpdateInterrupted),
                message: format!("failed persisting LKG backup: {e}"),
                diffs: Vec::new(),
            };
        }

        if let Err(e) = self.write_snapshot_atomic(&active_file, &snap) {
            self.last_failure = Some(UpdateFailureKind::PartialUpdateInterrupted);
            return UpdateOutcome {
                accepted: false,
                active_revision: self.active_revision,
                preserved_active_policy: true,
                rolled_back_to_lkg: false,
                failure_kind: Some(UpdateFailureKind::PartialUpdateInterrupted),
                message: format!("failed atomic swap to active: {e}"),
                diffs: Vec::new(),
            };
        }

        self.lkg_revision = prev_snap.revision.revision_id;
        self.lkg_packages = self.active_packages.clone();
        self.install_in_memory(&snap, false);

        UpdateOutcome {
            accepted: true,
            active_revision: self.active_revision,
            preserved_active_policy: false,
            rolled_back_to_lkg: false,
            failure_kind: None,
            message: format!("updated cleanly to revision {}", self.active_revision),
            diffs,
        }
    }

    /// Reloads active snapshot from disk, automatically rolling back to LKG if active cache is corrupt.
    pub fn reload_from_disk_or_recover(&mut self, now_unix: u64) -> UpdateOutcome {
        let active_file = self.root.join("active").join("snapshot.json");
        match self.read_and_verify_snapshot(&active_file, now_unix) {
            Ok(snap) => {
                self.install_in_memory(&snap, false);
                UpdateOutcome {
                    accepted: true,
                    active_revision: self.active_revision,
                    preserved_active_policy: false,
                    rolled_back_to_lkg: false,
                    failure_kind: None,
                    message: format!("reloaded revision {} cleanly", self.active_revision),
                    diffs: Vec::new(),
                }
            }
            Err(err) => {
                self.last_failure = Some(UpdateFailureKind::CorruptCacheDetected);
                let lkg_file = self.root.join("lkg").join("snapshot.json");
                if let Ok(lkg_snap) = self.read_and_verify_snapshot(&lkg_file, now_unix) {
                    let _ = self.write_snapshot_atomic(&active_file, &lkg_snap);
                    self.install_in_memory(&lkg_snap, false);
                    return UpdateOutcome {
                        accepted: false,
                        active_revision: self.active_revision,
                        preserved_active_policy: true,
                        rolled_back_to_lkg: true,
                        failure_kind: Some(UpdateFailureKind::CorruptCacheDetected),
                        message: format!(
                            "corrupt active cache ({err}); automatically restored LKG revision {}",
                            self.active_revision
                        ),
                        diffs: Vec::new(),
                    };
                }
                UpdateOutcome {
                    accepted: false,
                    active_revision: self.active_revision,
                    preserved_active_policy: true,
                    rolled_back_to_lkg: false,
                    failure_kind: Some(UpdateFailureKind::CorruptCacheDetected),
                    message: format!(
                        "corrupt active cache ({err}); retained in-memory policy rev {}",
                        self.active_revision
                    ),
                    diffs: Vec::new(),
                }
            }
        }
    }

    /// Explicitly rolls back active policy to the Last-Known-Good snapshot.
    pub fn rollback_to_lkg(&mut self, now_unix: u64) -> QfResult<UpdateOutcome> {
        let lkg_file = self.root.join("lkg").join("snapshot.json");
        let lkg_snap = self.read_and_verify_snapshot(&lkg_file, now_unix)?;
        let active_file = self.root.join("active").join("snapshot.json");
        self.write_snapshot_atomic(&active_file, &lkg_snap)?;
        self.install_in_memory(&lkg_snap, false);
        Ok(UpdateOutcome {
            accepted: true,
            active_revision: self.active_revision,
            preserved_active_policy: false,
            rolled_back_to_lkg: true,
            failure_kind: None,
            message: format!("rolled back to LKG revision {}", self.active_revision),
            diffs: Vec::new(),
        })
    }

    /// Restores pinned baseline lists regardless of cache corruption.
    pub fn restore_pinned_baselines(&mut self, now_unix: u64) -> QfResult<UpdateOutcome> {
        if self.pinned_packages.is_empty() {
            return Err(QfError::corrupt_cache("no pinned baseline packages registered"));
        }
        let new_rev = self.active_revision + 1;
        let pkgs: Vec<SignedListPackage> = self.pinned_packages.values().cloned().collect();
        let snap = self.build_snapshot(new_rev, now_unix, pkgs, true);
        let active_file = self.root.join("active").join("snapshot.json");
        self.write_snapshot_atomic(&active_file, &snap)?;
        self.install_in_memory(&snap, false);
        Ok(UpdateOutcome {
            accepted: true,
            active_revision: self.active_revision,
            preserved_active_policy: false,
            rolled_back_to_lkg: true,
            failure_kind: None,
            message: format!("restored pinned baseline as revision {}", self.active_revision),
            diffs: Vec::new(),
        })
    }

    fn validate_package_bounds(&self, pkg: &SignedListPackage) -> QfResult<()> {
        if pkg.raw_text.len() > self.config.max_list_bytes {
            return Err(QfError::new(
                ErrorCode::ResourceLimitExceeded,
                qf_core::Recoverability::FallbackToLastKnownGood,
                format!(
                    "list '{}' byte size {} exceeds limit {}",
                    pkg.manifest.list_id,
                    pkg.raw_text.len(),
                    self.config.max_list_bytes
                ),
            ));
        }
        let line_count = pkg.raw_text.lines().count();
        if line_count > self.config.max_rules_per_list {
            return Err(QfError::new(
                ErrorCode::ResourceLimitExceeded,
                qf_core::Recoverability::FallbackToLastKnownGood,
                format!(
                    "list '{}' line count {} exceeds max_rules_per_list {}",
                    pkg.manifest.list_id, line_count, self.config.max_rules_per_list
                ),
            ));
        }
        Ok(())
    }

    fn build_snapshot(
        &self,
        revision_id: u64,
        timestamp_unix: u64,
        packages: Vec<SignedListPackage>,
        is_pinned_baseline: bool,
    ) -> PersistedSnapshot {
        let mut versions = BTreeMap::new();
        let mut bundle_material = String::new();
        for p in &packages {
            versions.insert(p.manifest.list_id.clone(), p.manifest.version.clone());
            bundle_material.push_str(&p.manifest.list_id);
            bundle_material.push(':');
            bundle_material.push_str(&p.manifest.content_sha256);
            bundle_material.push(';');
        }
        let bundle_sha256 = sha256_hex(bundle_material.as_bytes());
        PersistedSnapshot {
            schema_version: 1,
            revision: RevisionRecord {
                revision_id,
                timestamp_unix,
                bundle_sha256,
                list_versions: versions,
                is_pinned_baseline,
            },
            packages,
        }
    }

    fn install_in_memory(&mut self, snap: &PersistedSnapshot, init_lkg: bool) {
        self.active_revision = snap.revision.revision_id;
        self.active_packages.clear();
        for p in &snap.packages {
            self.active_packages
                .insert(p.manifest.list_id.clone(), p.clone());
            if p.manifest.pinned_baseline {
                self.pinned_packages
                    .insert(p.manifest.list_id.clone(), p.clone());
            }
        }
        if init_lkg && self.lkg_packages.is_empty() {
            self.lkg_revision = snap.revision.revision_id;
            self.lkg_packages = self.active_packages.clone();
        }
        self.history.push(snap.revision.clone());
    }

    fn write_snapshot_atomic(&self, dest: &Path, snap: &PersistedSnapshot) -> QfResult<()> {
        let parent = dest
            .parent()
            .ok_or_else(|| QfError::atomic_io("missing parent directory"))?;
        let tmp_path = parent.join(format!(
            ".tmp_{}_{}.json",
            dest.file_name().and_then(|n| n.to_str()).unwrap_or("snap"),
            std::process::id()
        ));
        let bytes = serde_json::to_vec_pretty(snap)
            .map_err(|e| QfError::atomic_io(format!("serialize snapshot: {e}")))?;
        {
            let mut f = fs::File::create(&tmp_path)
                .map_err(|e| QfError::atomic_io(format!("create temp snapshot: {e}")))?;
            f.write_all(&bytes)
                .map_err(|e| QfError::atomic_io(format!("write temp snapshot: {e}")))?;
            f.sync_all()
                .map_err(|e| QfError::atomic_io(format!("sync temp snapshot: {e}")))?;
        }
        fs::rename(&tmp_path, dest)
            .map_err(|e| QfError::atomic_io(format!("atomic rename failed: {e}")))?;
        Ok(())
    }

    fn read_and_verify_snapshot(
        &self,
        path: &Path,
        now_unix: u64,
    ) -> QfResult<PersistedSnapshot> {
        let raw = fs::read_to_string(path)
            .map_err(|e| QfError::corrupt_cache(format!("cannot read {}: {e}", path.display())))?;
        let snap: PersistedSnapshot = serde_json::from_str(&raw)
            .map_err(|e| QfError::corrupt_cache(format!("corrupt snapshot JSON: {e}")))?;
        if snap.schema_version != 1 {
            return Err(QfError::config_version(1, snap.schema_version));
        }
        let mut bundle_material = String::new();
        for p in &snap.packages {
            p.verify(&self.anchors, now_unix)?;
            bundle_material.push_str(&p.manifest.list_id);
            bundle_material.push(':');
            bundle_material.push_str(&p.manifest.content_sha256);
            bundle_material.push(';');
        }
        let expected = sha256_hex(bundle_material.as_bytes());
        if expected != snap.revision.bundle_sha256 {
            return Err(QfError::corrupt_cache(
                "snapshot bundle SHA-256 verification failed",
            ));
        }
        Ok(snap)
    }

    fn classify_error(err: &QfError) -> UpdateFailureKind {
        match err.code {
            ErrorCode::ListExpired => UpdateFailureKind::ExpiredMetadata,
            ErrorCode::ListSignatureInvalid => UpdateFailureKind::SignatureError,
            ErrorCode::ListDigestMismatch => UpdateFailureKind::DigestMismatch,
            ErrorCode::CorruptCacheDetected => UpdateFailureKind::CorruptCacheDetected,
            ErrorCode::ResourceLimitExceeded => UpdateFailureKind::SizeOrRuleLimitExceeded,
            ErrorCode::ConfigVersionMismatch => UpdateFailureKind::SchemaMismatch,
            _ => UpdateFailureKind::PartialUpdateInterrupted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ListManifestV1;
    use qf_core::crypto::SigningKeyMaterial;
    use qf_core::PolicyCategory;

    fn test_pkg(
        key: &SigningKeyMaterial,
        list_id: &str,
        version: &str,
        expires: u64,
        raw: &str,
    ) -> SignedListPackage {
        let manifest = ListManifestV1 {
            schema_version: 1,
            list_id: list_id.to_string(),
            title: list_id.to_string(),
            version: version.to_string(),
            license: "MIT".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 10,
            issued_at_unix: 1000,
            expires_at_unix: expires,
            content_sha256: String::new(),
            signer_key_id: "key-1".to_string(),
            signature_ed25519: String::new(),
            pinned_baseline: version == "1.0.0",
            rule_count: raw.lines().count(),
        };
        SignedListPackage::create_signed(manifest, raw.to_string(), key).expect("sign")
    }

    #[test]
    fn g04_preserves_active_policy_on_expired_bad_sig_partial_and_corrupt_cache() {
        let dir = std::env::temp_dir().join(format!("qf_store_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key = SigningKeyMaterial::from_seed_bytes(&[0x55u8; 32]).expect("key");
        let bad_key = SigningKeyMaterial::from_seed_bytes(&[0x99u8; 32]).expect("bad key");
        let anchor = TrustAnchor {
            key_id: "key-1".to_string(),
            public_key_hex: key.public_key_hex().to_string(),
            owner: "Test".to_string(),
        };

        let base = test_pkg(&key, "ads", "1.0.0", 5000, "||bad.test^\n");
        let mut store = ListStore::open_or_init(
            &dir,
            PolicyConfigV1::default(),
            vec![anchor],
            vec![base],
            1500,
        )
        .expect("init");
        assert_eq!(store.active_revision(), 1);

        // 1. Expired metadata rejected, active rev 1 preserved
        let expired = test_pkg(&key, "ads", "1.1.0", 1200, "||bad.test^\n||worse.test^\n");
        let out_exp = store.apply_update(vec![expired], 1500, false);
        assert!(!out_exp.accepted);
        assert!(out_exp.preserved_active_policy);
        assert_eq!(out_exp.failure_kind, Some(UpdateFailureKind::ExpiredMetadata));
        assert_eq!(store.active_revision(), 1);

        // 2. Signature mismatch rejected
        let bad_sig = test_pkg(&bad_key, "ads", "1.2.0", 5000, "||bad.test^\n||worse.test^\n");
        let out_sig = store.apply_update(vec![bad_sig], 1500, false);
        assert!(!out_sig.accepted);
        assert_eq!(out_sig.failure_kind, Some(UpdateFailureKind::SignatureError));
        assert_eq!(store.active_revision(), 1);

        // 3. Simulated mid-write interruption rejected
        let v2 = test_pkg(&key, "ads", "2.0.0", 5000, "||bad.test^\n||newad.test^\n");
        let out_mid = store.apply_update(vec![v2.clone()], 1500, true);
        assert!(!out_mid.accepted);
        assert_eq!(
            out_mid.failure_kind,
            Some(UpdateFailureKind::PartialUpdateInterrupted)
        );
        assert_eq!(store.active_revision(), 1);

        // 4. Clean update succeeds -> rev 2, LKG rev 1
        let out_ok = store.apply_update(vec![v2], 1500, false);
        assert!(out_ok.accepted);
        assert_eq!(store.active_revision(), 2);
        assert_eq!(store.lkg_revision(), 1);

        // 5. Corrupt active snapshot on disk -> automatic recovery to LKG rev 1
        fs::write(dir.join("active").join("snapshot.json"), "{corrupt_json").expect("corrupt");
        let rec = store.reload_from_disk_or_recover(1500);
        assert!(rec.rolled_back_to_lkg);
        assert_eq!(store.active_revision(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
