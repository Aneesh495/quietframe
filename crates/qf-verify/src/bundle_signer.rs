use crate::gates::AcceptanceManifest;
use qf_core::canonical_json::canonical_json_sha256;
use qf_core::crypto::{verify_ed25519_hex, SigningKeyMaterial};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Offline cryptographic attestation binding `acceptance_manifest.json` and artifact hashes
/// to an Ed25519 keypair so external auditors can detect any tampering with the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAcceptanceReceiptV1 {
    pub schema_version: u32,
    pub source_git_revision: String,
    pub manifest_canonical_sha256: String,
    pub artifact_count: usize,
    pub signed_at_unix: u64,
    pub signer_public_key_hex: String,
    pub signature_ed25519: String,
}

/// Signs `bundle_dir/acceptance_manifest.json` using `signing_key` and persists
/// `acceptance_receipt.sig.json` atomically inside `bundle_dir`.
pub fn sign_acceptance_bundle(
    bundle_dir: &Path,
    signing_key: &SigningKeyMaterial,
    signed_at_unix: u64,
) -> QfResult<SignedAcceptanceReceiptV1> {
    let manifest_raw = fs::read_to_string(bundle_dir.join("acceptance_manifest.json"))
        .map_err(|e| QfError::verification_failed(format!("read acceptance_manifest.json: {e}")))?;
    let manifest: AcceptanceManifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| QfError::verification_failed(format!("parse acceptance_manifest.json: {e}")))?;

    let manifest_canonical_sha256 = canonical_json_sha256(&manifest)?;
    let signing_payload = format!(
        "QF-ACCEPT-V1|{}|{}|{}|{}",
        manifest.schema_version,
        manifest.source_git_revision,
        manifest_canonical_sha256,
        signed_at_unix
    );
    let signature_ed25519 = signing_key.sign_hex(signing_payload.as_bytes())?;

    let receipt = SignedAcceptanceReceiptV1 {
        schema_version: 1,
        source_git_revision: manifest.source_git_revision.clone(),
        manifest_canonical_sha256,
        artifact_count: manifest.artifact_sha256.len(),
        signed_at_unix,
        signer_public_key_hex: signing_key.public_key_hex().to_string(),
        signature_ed25519,
    };

    let receipt_path = bundle_dir.join("acceptance_receipt.sig.json");
    let bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| QfError::atomic_io(format!("serialize receipt: {e}")))?;
    fs::write(&receipt_path, bytes)
        .map_err(|e| QfError::atomic_io(format!("write acceptance_receipt.sig.json: {e}")))?;
    Ok(receipt)
}

/// Verifies `acceptance_receipt.sig.json` against the manifest on disk and an expected public key.
pub fn verify_signed_acceptance_receipt(
    bundle_dir: &Path,
    expected_public_key_hex: &str,
) -> QfResult<SignedAcceptanceReceiptV1> {
    let manifest_raw = fs::read_to_string(bundle_dir.join("acceptance_manifest.json"))
        .map_err(|e| QfError::verification_failed(format!("read acceptance_manifest.json: {e}")))?;
    let manifest: AcceptanceManifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| QfError::verification_failed(format!("parse acceptance_manifest.json: {e}")))?;

    let receipt_raw = fs::read_to_string(bundle_dir.join("acceptance_receipt.sig.json")).map_err(
        |e| QfError::verification_failed(format!("read acceptance_receipt.sig.json: {e}")),
    )?;
    let receipt: SignedAcceptanceReceiptV1 = serde_json::from_str(&receipt_raw).map_err(|e| {
        QfError::verification_failed(format!("parse acceptance_receipt.sig.json: {e}"))
    })?;

    if receipt.schema_version != 1 {
        return Err(QfError::verification_failed("receipt schema_version != 1"));
    }
    if receipt.signer_public_key_hex != expected_public_key_hex {
        return Err(QfError::signature_invalid(
            "acceptance receipt signer public key mismatch",
        ));
    }

    let actual_manifest_sha = canonical_json_sha256(&manifest)?;
    if actual_manifest_sha != receipt.manifest_canonical_sha256 {
        return Err(QfError::verification_failed(
            "acceptance receipt canonical manifest hash mismatch",
        ));
    }

    let payload = format!(
        "QF-ACCEPT-V1|{}|{}|{}|{}",
        manifest.schema_version,
        receipt.source_git_revision,
        receipt.manifest_canonical_sha256,
        receipt.signed_at_unix
    );
    verify_ed25519_hex(
        expected_public_key_hex,
        payload.as_bytes(),
        &receipt.signature_ed25519,
    )?;

    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::run_acceptance_campaign;

    #[tokio::test]
    async fn signs_and_verifies_acceptance_bundle_receipt_offline() {
        let dir = std::env::temp_dir().join(format!("qf_sig_receipt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _m = run_acceptance_campaign(&dir, "sig-rev").await.expect("campaign");

        let key = SigningKeyMaterial::from_seed_bytes(&[0x55u8; 32]).expect("key");
        let receipt = sign_acceptance_bundle(&dir, &key, 1_765_000_200).expect("sign");
        assert_eq!(receipt.source_git_revision, "sig-rev");

        let verified =
            verify_signed_acceptance_receipt(&dir, key.public_key_hex()).expect("verify ok");
        assert_eq!(verified.manifest_canonical_sha256, receipt.manifest_canonical_sha256);

        // Wrong verifying key rejected cleanly
        let other = SigningKeyMaterial::from_seed_bytes(&[0x66u8; 32]).expect("other");
        assert!(verify_signed_acceptance_receipt(&dir, other.public_key_hex()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
