use crate::manifest::{SignedListPackage, TrustAnchor};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Lifecycle state of a tracked Ed25519 list signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyLifecycleStatus {
    Active,
    PendingGrace,
    Retired,
    Revoked,
}

/// Time-bounded trust record extending `TrustAnchor` with key activation and revocation windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustKeyRecord {
    pub anchor: TrustAnchor,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub status: KeyLifecycleStatus,
    pub revocation_reason: Option<String>,
}

/// Result of validating a `SignedListPackage` against key rotation & revocation state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustVerificationVerdict {
    pub list_id: String,
    pub key_id: String,
    pub key_status: KeyLifecycleStatus,
    pub verified: bool,
    pub detail: String,
}

/// Manages multiple trust anchors, grace-window key rollover, and explicit key revocation
/// so compromised or retired keys cannot sign list updates even if an old public key leaks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RotatingTrustStore {
    pub keys: BTreeMap<String, TrustKeyRecord>,
    pub revoked_key_ids: BTreeSet<String>,
}

impl RotatingTrustStore {
    pub fn from_single_anchor(
        anchor: TrustAnchor,
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> Self {
        let mut store = Self::default();
        let _ = store.add_key(TrustKeyRecord {
            anchor,
            not_before_unix,
            not_after_unix,
            status: KeyLifecycleStatus::Active,
            revocation_reason: None,
        });
        store
    }

    /// Registers a signing key record after validating its validity window.
    pub fn add_key(&mut self, record: TrustKeyRecord) -> QfResult<()> {
        if record.not_after_unix <= record.not_before_unix {
            return Err(QfError::config_invalid(format!(
                "key `{}` not_after ({}) must exceed not_before ({})",
                record.anchor.key_id, record.not_after_unix, record.not_before_unix
            )));
        }
        if self.revoked_key_ids.contains(&record.anchor.key_id) {
            return Err(QfError::signature_invalid(format!(
                "cannot register already-revoked key `{}`",
                record.anchor.key_id
            )));
        }
        self.keys.insert(record.anchor.key_id.clone(), record);
        Ok(())
    }

    /// Marks `key_id` revoked immediately with an audit reason; future signatures fail verification.
    pub fn revoke_key(&mut self, key_id: &str, reason: impl Into<String>) -> QfResult<()> {
        self.revoked_key_ids.insert(key_id.to_string());
        if let Some(rec) = self.keys.get_mut(key_id) {
            rec.status = KeyLifecycleStatus::Revoked;
            rec.revocation_reason = Some(reason.into());
        }
        Ok(())
    }

    /// Transitions an `Active` key to `PendingGrace` (or `Retired`) while activating a successor key.
    pub fn rotate_key(
        &mut self,
        retiring_key_id: &str,
        successor: TrustKeyRecord,
        retire_immediately: bool,
    ) -> QfResult<()> {
        if let Some(old) = self.keys.get_mut(retiring_key_id) {
            old.status = if retire_immediately {
                KeyLifecycleStatus::Retired
            } else {
                KeyLifecycleStatus::PendingGrace
            };
        }
        self.add_key(successor)
    }

    /// Verifies `pkg` strictly against non-revoked, time-valid, active/grace anchors.
    pub fn verify_package(
        &self,
        pkg: &SignedListPackage,
        now_unix: u64,
    ) -> QfResult<TrustVerificationVerdict> {
        let key_id = &pkg.manifest.signer_key_id;
        if self.revoked_key_ids.contains(key_id) {
            return Err(QfError::signature_invalid(format!(
                "signing key `{key_id}` for list `{}` is revoked",
                pkg.manifest.list_id
            )));
        }
        let rec = self.keys.get(key_id).ok_or_else(|| {
            QfError::signature_invalid(format!("unknown signer_key_id `{key_id}`"))
        })?;

        match rec.status {
            KeyLifecycleStatus::Revoked => {
                return Err(QfError::signature_invalid(format!(
                    "signing key `{key_id}` has revoked status"
                )));
            }
            KeyLifecycleStatus::Retired => {
                return Err(QfError::signature_invalid(format!(
                    "signing key `{key_id}` is retired and no longer accepted"
                )));
            }
            KeyLifecycleStatus::Active | KeyLifecycleStatus::PendingGrace => {}
        }

        if now_unix < rec.not_before_unix || now_unix > rec.not_after_unix {
            return Err(QfError::signature_invalid(format!(
                "signing key `{key_id}` outside validity window [{}, {}] at {now_unix}",
                rec.not_before_unix, rec.not_after_unix
            )));
        }

        pkg.verify(std::slice::from_ref(&rec.anchor), now_unix)?;
        Ok(TrustVerificationVerdict {
            list_id: pkg.manifest.list_id.clone(),
            key_id: key_id.clone(),
            key_status: rec.status,
            verified: true,
            detail: "signature, SHA-256 content digest, key status, and validity window verified"
                .to_string(),
        })
    }

    /// Lists currently usable anchors (`Active` or `PendingGrace` within timestamp window).
    pub fn usable_anchors_at(&self, now_unix: u64) -> Vec<TrustAnchor> {
        self.keys
            .values()
            .filter(|rec| {
                !self.revoked_key_ids.contains(&rec.anchor.key_id)
                    && matches!(
                        rec.status,
                        KeyLifecycleStatus::Active | KeyLifecycleStatus::PendingGrace
                    )
                    && now_unix >= rec.not_before_unix
                    && now_unix <= rec.not_after_unix
            })
            .map(|rec| rec.anchor.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};
    use crate::manifest::ListManifestV1;
    use qf_core::crypto::SigningKeyMaterial;
    use qf_core::PolicyCategory;

    #[test]
    fn enforces_key_rotation_grace_window_and_revocation() {
        let builtin = default_builtin_lists().expect("builtin");
        let now = BUILTIN_ISSUED_UNIX + 60;
        let mut store = RotatingTrustStore::from_single_anchor(
            builtin.trust_anchor.clone(),
            BUILTIN_ISSUED_UNIX - 100,
            BUILTIN_ISSUED_UNIX + 100_000,
        );

        let verdict = store
            .verify_package(&builtin.packages[0], now)
            .expect("initial anchor ok");
        assert!(verdict.verified);
        assert_eq!(verdict.key_status, KeyLifecycleStatus::Active);

        // Rotate to a new key while placing old key in PendingGrace
        let new_seed = [0x42u8; 32];
        let new_key = SigningKeyMaterial::from_seed_bytes(&new_seed).expect("seed");
        store
            .rotate_key(
                &builtin.trust_anchor.key_id,
                TrustKeyRecord {
                    anchor: TrustAnchor {
                        key_id: "qf-key-v2".to_string(),
                        public_key_hex: new_key.public_key_hex().to_string(),
                        owner: "QuietFrame Test Authority v2".to_string(),
                    },
                    not_before_unix: BUILTIN_ISSUED_UNIX,
                    not_after_unix: BUILTIN_ISSUED_UNIX + 200_000,
                    status: KeyLifecycleStatus::Active,
                    revocation_reason: None,
                },
                false,
            )
            .expect("rotate");

        // Old key still accepted during grace window
        let grace_verdict = store
            .verify_package(&builtin.packages[0], now)
            .expect("grace ok");
        assert_eq!(grace_verdict.key_status, KeyLifecycleStatus::PendingGrace);

        // New key signs new package cleanly
        let pkg_v2 = SignedListPackage::create_signed(
            ListManifestV1 {
                schema_version: 1,
                list_id: "test-v2".to_string(),
                title: "Rotated Key List".to_string(),
                version: "2.0.0".to_string(),
                license: "MIT".to_string(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                issued_at_unix: BUILTIN_ISSUED_UNIX,
                expires_at_unix: BUILTIN_ISSUED_UNIX + 50_000,
                content_sha256: String::new(),
                signer_key_id: "qf-key-v2".to_string(),
                signature_ed25519: String::new(),
                pinned_baseline: false,
                rule_count: 1,
            },
            "||rotated-ad.qf.test^$image\n".to_string(),
            &new_key,
        )
        .expect("sign v2");
        assert!(store.verify_package(&pkg_v2, now).is_ok());

        // Revoking old key rejects any package signed with it immediately
        store
            .revoke_key(&builtin.trust_anchor.key_id, "scheduled decommission")
            .expect("revoke");
        assert!(store.verify_package(&builtin.packages[0], now).is_err());
    }
}
