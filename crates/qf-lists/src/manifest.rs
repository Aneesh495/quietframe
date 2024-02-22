use qf_core::crypto::{sha256_hex, verify_ed25519_hex, SigningKeyMaterial};
use qf_core::{PolicyCategory, QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Trusted public key anchor for verifying signed filter list packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    pub key_id: String,
    pub public_key_hex: String,
    pub owner: String,
}

/// Versioned filter list manifest with license, digest, expiration, and Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListManifestV1 {
    pub schema_version: u32,
    pub list_id: String,
    pub title: String,
    pub version: String,
    pub license: String,
    pub category: PolicyCategory,
    pub priority_order: u32,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub content_sha256: String,
    pub signer_key_id: String,
    pub signature_ed25519: String,
    pub pinned_baseline: bool,
    pub rule_count: usize,
}

impl ListManifestV1 {
    /// Produces the deterministic canonical byte string signed by Ed25519.
    pub fn canonical_signing_payload(&self) -> Vec<u8> {
        format!(
            "QF-LIST-V1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.schema_version,
            self.list_id,
            self.version,
            self.license,
            self.priority_order,
            self.issued_at_unix,
            self.expires_at_unix,
            self.content_sha256,
            self.pinned_baseline
        )
        .into_bytes()
    }

    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix > self.expires_at_unix
    }
}

/// Complete list package pairing manifest metadata with raw filter list text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedListPackage {
    pub manifest: ListManifestV1,
    pub raw_text: String,
}

impl SignedListPackage {
    /// Signs a raw filter list with a trusted signing key, populating SHA-256 and Ed25519 signature.
    pub fn create_signed(
        mut manifest: ListManifestV1,
        raw_text: String,
        key: &SigningKeyMaterial,
    ) -> QfResult<Self> {
        manifest.schema_version = 1;
        manifest.content_sha256 = sha256_hex(raw_text.as_bytes());
        let payload = manifest.canonical_signing_payload();
        manifest.signature_ed25519 = key.sign_hex(&payload)?;
        Ok(Self { manifest, raw_text })
    }

    /// Verifies schema version, SHA-256 digest, Ed25519 signature, and expiration window.
    pub fn verify(&self, anchors: &[TrustAnchor], now_unix: u64) -> QfResult<()> {
        if self.manifest.schema_version != 1 {
            return Err(QfError::config_version(1, self.manifest.schema_version));
        }

        let actual_sha = sha256_hex(self.raw_text.as_bytes());
        if actual_sha != self.manifest.content_sha256 {
            return Err(QfError::new(
                qf_core::ErrorCode::ListDigestMismatch,
                qf_core::Recoverability::FallbackToLastKnownGood,
                format!(
                    "list '{}' digest mismatch: expected {}, got {}",
                    self.manifest.list_id, self.manifest.content_sha256, actual_sha
                ),
            ));
        }

        let anchor = anchors
            .iter()
            .find(|a| a.key_id == self.manifest.signer_key_id)
            .ok_or_else(|| {
                QfError::signature_invalid(format!(
                    "unknown signer key_id '{}' for list '{}'",
                    self.manifest.signer_key_id, self.manifest.list_id
                ))
            })?;

        let payload = self.manifest.canonical_signing_payload();
        verify_ed25519_hex(
            &anchor.public_key_hex,
            &payload,
            &self.manifest.signature_ed25519,
        )?;

        if self.manifest.is_expired(now_unix) {
            return Err(QfError::list_expired(format!(
                "list '{}' version '{}' expired at {} (current time {})",
                self.manifest.list_id,
                self.manifest.version,
                self.manifest.expires_at_unix,
                now_unix
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_signed_package_and_rejects_expired_or_tampered() {
        let key = SigningKeyMaterial::from_seed_bytes(&[0x11u8; 32]).expect("key");
        let anchor = TrustAnchor {
            key_id: "qf-test-key".to_string(),
            public_key_hex: key.public_key_hex().to_string(),
            owner: "Quietframe Test".to_string(),
        };
        let manifest = ListManifestV1 {
            schema_version: 1,
            list_id: "test-ads".to_string(),
            title: "Test Ads".to_string(),
            version: "1.0.0".to_string(),
            license: "MIT".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 10,
            issued_at_unix: 1000,
            expires_at_unix: 2000,
            content_sha256: String::new(),
            signer_key_id: "qf-test-key".to_string(),
            signature_ed25519: String::new(),
            pinned_baseline: false,
            rule_count: 1,
        };
        let pkg = SignedListPackage::create_signed(manifest, "||ads.test^\n".into(), &key)
            .expect("sign");

        assert!(pkg.verify(&[anchor.clone()], 1500).is_ok());
        assert!(pkg.verify(&[anchor.clone()], 2500).is_err());

        let mut tampered = pkg.clone();
        tampered.raw_text.push_str("||extra.test^\n");
        assert!(tampered.verify(&[anchor], 1500).is_err());
    }
}
