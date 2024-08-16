use crate::manifest::{SignedListPackage, TrustAnchor};
use crate::patch::ListDeltaPatchV1;
use qf_core::crypto::SigningKeyMaterial;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Audit report emitted after validating and applying a `ListDeltaPatchV1` upgrade pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedDeltaResult {
    pub list_id: String,
    pub from_version: String,
    pub to_version: String,
    pub base_sha256: String,
    pub target_sha256: String,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub verified_signature: bool,
}

/// Executes an end-to-end verified incremental upgrade pipeline:
/// 1. Validates base list package signature and expiry at `now_unix`,
/// 2. Enforces monotonic `issued_at_unix` anti-downgrade check,
/// 3. Applies `ListDeltaPatchV1::apply_verified` checking base & target SHA-256 + Ed25519 signature,
/// 4. Re-verifies the upgraded `SignedListPackage` before returning cleanly.
pub fn preview_and_apply_signed_patch(
    base_package: &SignedListPackage,
    patch: &ListDeltaPatchV1,
    anchors: &[TrustAnchor],
    signer_for_repackaging: &SigningKeyMaterial,
    now_unix: u64,
) -> QfResult<(SignedListPackage, VerifiedDeltaResult)> {
    base_package.verify(anchors, now_unix)?;

    if patch.issued_at_unix < base_package.manifest.issued_at_unix {
        return Err(QfError::signature_invalid(format!(
            "patch downgrade detected for `{}`: patch issued_at {} < base {}",
            patch.list_id, patch.issued_at_unix, base_package.manifest.issued_at_unix
        )));
    }

    let upgraded = patch.apply_verified(base_package, anchors, signer_for_repackaging, now_unix)?;
    upgraded.verify(anchors, now_unix)?;

    let delta_summary = VerifiedDeltaResult {
        list_id: upgraded.manifest.list_id.clone(),
        from_version: base_package.manifest.version.clone(),
        to_version: upgraded.manifest.version.clone(),
        base_sha256: base_package.manifest.content_sha256.clone(),
        target_sha256: upgraded.manifest.content_sha256.clone(),
        lines_added: patch.add_lines.len(),
        lines_removed: patch.remove_lines.len(),
        verified_signature: true,
    };

    Ok((upgraded, delta_summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::{
        default_builtin_lists, signing_key_for_builtin_tests, BUILTIN_ISSUED_UNIX, BUILTIN_KEY_ID,
    };

    #[test]
    fn applies_and_revalidates_signed_delta_pipeline_cleanly() {
        let builtin = default_builtin_lists().expect("builtin");
        let base = &builtin.packages[0];
        let key = signing_key_for_builtin_tests().expect("key");
        let anchors = vec![builtin.trust_anchor.clone()];
        let now = BUILTIN_ISSUED_UNIX + 60;

        let patch = ListDeltaPatchV1::create_signed(
            base,
            "2026.12.15.9",
            vec![],
            vec!["||delta-new-ad.qf.test^$image".to_string()],
            now,
            now + 86_400,
            &key,
            BUILTIN_KEY_ID,
        )
        .expect("build patch");

        let (upgraded, res) =
            preview_and_apply_signed_patch(base, &patch, &anchors, &key, now).expect("apply");
        assert!(res.verified_signature);
        assert_eq!(res.lines_added, 1);
        assert!(upgraded.raw_text.contains("delta-new-ad.qf.test"));
    }
}
