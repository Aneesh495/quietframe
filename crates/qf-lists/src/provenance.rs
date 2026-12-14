use crate::manifest::{SignedListPackage, TrustAnchor};
use qf_core::{ErrorCode, QfError, QfResult, Recoverability};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Allowed permissive and curated dataset licenses tracked in Quietframe provenance ledgers.
const PERMITTED_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "GPL-3.0",
    "GPL-3.0-or-later",
    "MPL-2.0",
    "Synthetic-Fixture",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListProvenanceRecord {
    pub list_id: String,
    pub version: String,
    pub license: String,
    pub license_verified: bool,
    pub signer_key_id: String,
    pub content_sha256: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub pinned_baseline: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceRegistry {
    pub records: BTreeMap<String, ListProvenanceRecord>,
    pub key_history: Vec<TrustAnchor>,
}

impl ProvenanceRegistry {
    pub fn from_packages(packages: &[&SignedListPackage], anchors: &[TrustAnchor]) -> QfResult<Self> {
        let mut records = BTreeMap::new();
        for pkg in packages {
            let license_ok = PERMITTED_LICENSES
                .iter()
                .any(|l| l.eq_ignore_ascii_case(&pkg.manifest.license));
            if !license_ok {
                return Err(QfError::new(
                    ErrorCode::ConfigValidationFailed,
                    Recoverability::RejectBeforeMutation,
                    format!(
                        "list '{}' carries unpermitted or missing license '{}'",
                        pkg.manifest.list_id, pkg.manifest.license
                    ),
                ));
            }
            records.insert(
                pkg.manifest.list_id.clone(),
                ListProvenanceRecord {
                    list_id: pkg.manifest.list_id.clone(),
                    version: pkg.manifest.version.clone(),
                    license: pkg.manifest.license.clone(),
                    license_verified: true,
                    signer_key_id: pkg.manifest.signer_key_id.clone(),
                    content_sha256: pkg.manifest.content_sha256.clone(),
                    issued_at_unix: pkg.manifest.issued_at_unix,
                    expires_at_unix: pkg.manifest.expires_at_unix,
                    pinned_baseline: pkg.manifest.pinned_baseline,
                },
            );
        }
        Ok(Self {
            records,
            key_history: anchors.to_vec(),
        })
    }

    /// Guards against monotonic version/issued-at downgrade attacks across updates.
    pub fn check_anti_downgrade(&self, incoming: &SignedListPackage) -> QfResult<()> {
        if let Some(prev) = self.records.get(&incoming.manifest.list_id) {
            if incoming.manifest.issued_at_unix < prev.issued_at_unix {
                return Err(QfError::signature_invalid(format!(
                    "rollback/downgrade detected for '{}': incoming issued_at {} < active {}",
                    incoming.manifest.list_id,
                    incoming.manifest.issued_at_unix,
                    prev.issued_at_unix
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::default_builtin_lists;

    #[test]
    fn builds_provenance_and_blocks_downgrade_timestamps() {
        let bundle = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let reg = ProvenanceRegistry::from_packages(&refs, &[bundle.trust_anchor]).expect("prov");
        assert_eq!(reg.records.len(), 5);

        let mut older = bundle.packages[0].clone();
        older.manifest.issued_at_unix -= 100;
        assert!(reg.check_anti_downgrade(&older).is_err());
    }
}
