use crate::manifest::{ListManifestV1, SignedListPackage, TrustAnchor};
use qf_core::crypto::{sha256_hex, verify_ed25519_hex, SigningKeyMaterial};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Signed incremental delta patch transforming a verified list from `base_sha256` to `target_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDeltaPatchV1 {
    pub schema_version: u32,
    pub list_id: String,
    pub base_version: String,
    pub base_sha256: String,
    pub target_version: String,
    pub target_sha256: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub remove_lines: Vec<String>,
    pub add_lines: Vec<String>,
    pub signer_key_id: String,
    pub signature_ed25519: String,
}

impl ListDeltaPatchV1 {
    pub fn canonical_payload(&self) -> Vec<u8> {
        format!(
            "QF-PATCH-V1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.list_id,
            self.base_version,
            self.base_sha256,
            self.target_version,
            self.target_sha256,
            self.issued_at_unix,
            self.expires_at_unix,
            self.remove_lines.len(),
            self.add_lines.len()
        )
        .into_bytes()
    }

    pub fn create_signed(
        base: &SignedListPackage,
        target_version: &str,
        remove_lines: Vec<String>,
        add_lines: Vec<String>,
        issued_at_unix: u64,
        expires_at_unix: u64,
        key: &SigningKeyMaterial,
        signer_key_id: &str,
    ) -> QfResult<Self> {
        let next_text = apply_line_delta(&base.raw_text, &remove_lines, &add_lines);
        let target_sha256 = sha256_hex(next_text.as_bytes());
        let mut patch = Self {
            schema_version: 1,
            list_id: base.manifest.list_id.clone(),
            base_version: base.manifest.version.clone(),
            base_sha256: base.manifest.content_sha256.clone(),
            target_version: target_version.to_string(),
            target_sha256,
            issued_at_unix,
            expires_at_unix,
            remove_lines,
            add_lines,
            signer_key_id: signer_key_id.to_string(),
            signature_ed25519: String::new(),
        };
        let payload = patch.canonical_payload();
        patch.signature_ed25519 = key.sign_hex(&payload)?;
        Ok(patch)
    }

    /// Verifies signature, expiry, base SHA-256, and resulting target SHA-256, returning a re-signed package.
    pub fn apply_verified(
        &self,
        base: &SignedListPackage,
        anchors: &[TrustAnchor],
        key_for_new_manifest: &SigningKeyMaterial,
        now_unix: u64,
    ) -> QfResult<SignedListPackage> {
        if self.schema_version != 1 {
            return Err(QfError::config_version(1, self.schema_version));
        }
        if now_unix > self.expires_at_unix {
            return Err(QfError::list_expired("delta patch expired"));
        }
        if base.manifest.list_id != self.list_id || base.manifest.content_sha256 != self.base_sha256 {
            return Err(QfError::signature_invalid(
                "delta patch base_sha256 does not match active list",
            ));
        }
        let anchor = anchors
            .iter()
            .find(|a| a.key_id == self.signer_key_id)
            .ok_or_else(|| QfError::signature_invalid("unknown patch signer key_id"))?;
        verify_ed25519_hex(
            &anchor.public_key_hex,
            &self.canonical_payload(),
            &self.signature_ed25519,
        )?;

        let next_text = apply_line_delta(&base.raw_text, &self.remove_lines, &self.add_lines);
        let actual_target_sha = sha256_hex(next_text.as_bytes());
        if actual_target_sha != self.target_sha256 {
            return Err(QfError::signature_invalid(
                "delta patch resulted in unexpected target SHA-256",
            ));
        }

        let new_manifest = ListManifestV1 {
            schema_version: 1,
            list_id: self.list_id.clone(),
            title: base.manifest.title.clone(),
            version: self.target_version.clone(),
            license: base.manifest.license.clone(),
            category: base.manifest.category,
            priority_order: base.manifest.priority_order,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            content_sha256: actual_target_sha,
            signer_key_id: self.signer_key_id.clone(),
            signature_ed25519: String::new(),
            pinned_baseline: base.manifest.pinned_baseline,
            rule_count: next_text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with('!'))
                .count(),
        };
        SignedListPackage::create_signed(new_manifest, next_text, key_for_new_manifest)
    }
}

fn apply_line_delta(base_text: &str, remove_lines: &[String], add_lines: &[String]) -> String {
    let remove_set: BTreeSet<&str> = remove_lines.iter().map(String::as_str).collect();
    let mut kept: Vec<String> = base_text
        .lines()
        .filter(|line| !remove_set.contains(line.trim()))
        .map(str::to_string)
        .collect();
    for add in add_lines {
        kept.push(add.clone());
    }
    let mut out = kept.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::{default_builtin_lists, signing_key_for_builtin_tests, BUILTIN_ISSUED_UNIX, BUILTIN_KEY_ID};

    #[test]
    fn signed_delta_patch_applies_cleanly_and_rejects_base_mismatch() {
        let bundle = default_builtin_lists().expect("bundle");
        let key = signing_key_for_builtin_tests().expect("key");
        let base = &bundle.packages[2]; // popups

        let patch = ListDeltaPatchV1::create_signed(
            base,
            "2026.12.14.2",
            vec![],
            vec!["||new-popup.qf.test^$popup".to_string()],
            BUILTIN_ISSUED_UNIX + 10,
            BUILTIN_ISSUED_UNIX + 100_000,
            &key,
            BUILTIN_KEY_ID,
        )
        .expect("patch");

        let updated = patch
            .apply_verified(base, &[bundle.trust_anchor.clone()], &key, BUILTIN_ISSUED_UNIX + 20)
            .expect("apply");
        assert!(updated.raw_text.contains("||new-popup.qf.test^$popup"));
        assert!(patch
            .apply_verified(&bundle.packages[0], &[bundle.trust_anchor], &key, BUILTIN_ISSUED_UNIX + 20)
            .is_err());
    }
}
