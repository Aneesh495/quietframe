use crate::manifest::{SignedListPackage, TrustAnchor};
use crate::merkle_bundle::ListMerkleTree;
use crate::provenance::ProvenanceRegistry;
use qf_core::canonical_json::canonical_json_sha256;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Portable self-contained signed bundle archive bundling trust anchors, provenance ledger,
/// SHA-256 Merkle root, and signed list packages for offline distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableListArchiveV1 {
    pub schema_version: u32,
    pub archive_id: String,
    pub created_at_unix: u64,
    pub trust_anchors: Vec<TrustAnchor>,
    pub provenance: ProvenanceRegistry,
    pub merkle_root_sha256: String,
    pub packages: Vec<SignedListPackage>,
    pub archive_canonical_sha256: String,
}

/// Summary emitted after verifying a `PortableListArchiveV1` offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveVerificationSummary {
    pub archive_id: String,
    pub verified_packages: usize,
    pub merkle_root_verified: bool,
    pub provenance_verified: bool,
    pub canonical_digest_verified: bool,
}

impl PortableListArchiveV1 {
    /// Packs `packages` and `trust_anchors` into a sorted deterministic archive envelope
    /// with embedded Merkle root, provenance metadata, and canonical SHA-256 checksum.
    pub fn build(
        archive_id: impl Into<String>,
        packages: Vec<SignedListPackage>,
        trust_anchors: Vec<TrustAnchor>,
        created_at_unix: u64,
    ) -> QfResult<Self> {
        if packages.is_empty() {
            return Err(QfError::config_invalid(
                "cannot build PortableListArchiveV1 from empty package list",
            ));
        }

        let mut sorted_pkgs = packages;
        sorted_pkgs.sort_by(|a, b| a.manifest.list_id.cmp(&b.manifest.list_id));

        for pkg in &sorted_pkgs {
            pkg.verify(&trust_anchors, created_at_unix)?;
        }

        let refs: Vec<&SignedListPackage> = sorted_pkgs.iter().collect();
        let provenance = ProvenanceRegistry::from_packages(&refs, &trust_anchors)?;

        let leaf_chunks: Vec<&[u8]> = sorted_pkgs
            .iter()
            .map(|p| p.raw_text.as_bytes())
            .collect();
        let merkle = ListMerkleTree::build(&leaf_chunks);

        let id_str = archive_id.into();
        let digest = canonical_json_sha256(&serde_json::json!({
            "schema_version": 1u32,
            "archive_id": id_str,
            "created_at_unix": created_at_unix,
            "merkle_root_sha256": merkle.root_hash,
            "packages": sorted_pkgs,
        }))?;

        Ok(Self {
            schema_version: 1,
            archive_id: id_str,
            created_at_unix,
            trust_anchors,
            provenance,
            merkle_root_sha256: merkle.root_hash,
            packages: sorted_pkgs,
            archive_canonical_sha256: digest,
        })
    }

    /// Re-verifies every signature, expiration, license provenance record, Merkle tree root,
    /// and top-level canonical SHA-256 digest cleanly offline.
    pub fn verify_all(&self, now_unix: u64) -> QfResult<ArchiveVerificationSummary> {
        if self.schema_version != 1 {
            return Err(QfError::config_version(1, self.schema_version));
        }

        for pkg in &self.packages {
            pkg.verify(&self.trust_anchors, now_unix)?;
        }

        let refs: Vec<&SignedListPackage> = self.packages.iter().collect();
        let recomputed_prov = ProvenanceRegistry::from_packages(&refs, &self.trust_anchors)?;
        let provenance_verified = recomputed_prov == self.provenance;
        if !provenance_verified {
            return Err(QfError::verification_failed(
                "portable list archive provenance ledger mismatch",
            ));
        }

        let leaf_chunks: Vec<&[u8]> = self
            .packages
            .iter()
            .map(|p| p.raw_text.as_bytes())
            .collect();
        let recomputed_merkle = ListMerkleTree::build(&leaf_chunks);
        let merkle_root_verified = recomputed_merkle.root_hash == self.merkle_root_sha256;
        if !merkle_root_verified {
            return Err(QfError::verification_failed(
                "portable list archive Merkle root mismatch",
            ));
        }

        let recomputed_digest = canonical_json_sha256(&serde_json::json!({
            "schema_version": self.schema_version,
            "archive_id": self.archive_id,
            "created_at_unix": self.created_at_unix,
            "merkle_root_sha256": self.merkle_root_sha256,
            "packages": self.packages,
        }))?;
        let canonical_digest_verified = recomputed_digest == self.archive_canonical_sha256;
        if !canonical_digest_verified {
            return Err(QfError::verification_failed(
                "portable list archive canonical SHA-256 mismatch",
            ));
        }

        Ok(ArchiveVerificationSummary {
            archive_id: self.archive_id.clone(),
            verified_packages: self.packages.len(),
            merkle_root_verified,
            provenance_verified,
            canonical_digest_verified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn builds_and_verifies_self_contained_portable_archive() {
        let builtin = default_builtin_lists().expect("builtin");
        let now = BUILTIN_ISSUED_UNIX + 60;
        let archive = PortableListArchiveV1::build(
            "qf-baseline-archive",
            builtin.packages.clone(),
            vec![builtin.trust_anchor],
            now,
        )
        .expect("build archive");

        let sum = archive.verify_all(now).expect("verify archive");
        assert!(sum.merkle_root_verified);
        assert!(sum.provenance_verified);
        assert!(sum.canonical_digest_verified);
        assert_eq!(sum.verified_packages, builtin.packages.len());

        let mut tampered = archive;
        tampered.merkle_root_sha256 = "0".repeat(64);
        assert!(tampered.verify_all(now).is_err());
    }
}
