use crate::manifest::SignedListPackage;
use crate::provenance::ProvenanceRegistry;
use crate::store::{ListStore, UpdateOutcome};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Signed multi-list update bundle loaded from local staging or distribution files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedUpdateBundle {
    pub schema_version: u32,
    pub bundle_version: String,
    pub created_at_unix: u64,
    pub packages: Vec<SignedListPackage>,
}

/// Reads a JSON `SignedUpdateBundle` from disk, checks provenance & anti-downgrade rules,
/// and applies it atomically to `store` without touching active policy on any failure.
pub fn import_signed_bundle_from_file(
    store: &mut ListStore,
    bundle_path: &Path,
    now_unix: u64,
) -> QfResult<UpdateOutcome> {
    let raw = fs::read_to_string(bundle_path)
        .map_err(|e| QfError::atomic_io(format!("read update bundle {}: {e}", bundle_path.display())))?;
    let bundle: SignedUpdateBundle = serde_json::from_str(&raw)
        .map_err(|e| QfError::config_invalid(format!("parse signed update bundle: {e}")))?;

    if bundle.schema_version != 1 {
        return Err(QfError::config_version(1, bundle.schema_version));
    }

    let active_refs = store.active_packages();
    let prov = ProvenanceRegistry::from_packages(&active_refs, &[])?;
    for pkg in &bundle.packages {
        prov.check_anti_downgrade(pkg)?;
    }

    Ok(store.apply_update(bundle.packages, now_unix, false))
}

/// Writes a signed update bundle atomically to `dest_path`.
pub fn export_signed_bundle_to_file(
    dest_path: &Path,
    bundle: &SignedUpdateBundle,
) -> QfResult<()> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| QfError::atomic_io(format!("create bundle parent: {e}")))?;
    }
    let tmp = dest_path.with_extension("tmp_bundle");
    let bytes = serde_json::to_vec_pretty(bundle)
        .map_err(|e| QfError::atomic_io(format!("serialize update bundle: {e}")))?;
    fs::write(&tmp, bytes)
        .map_err(|e| QfError::atomic_io(format!("write temp update bundle: {e}")))?;
    fs::rename(&tmp, dest_path)
        .map_err(|e| QfError::atomic_io(format!("rename update bundle: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::{default_builtin_lists, signing_key_for_builtin_tests, BUILTIN_ISSUED_UNIX, BUILTIN_KEY_ID};
    use crate::manifest::ListManifestV1;
    use qf_core::{PolicyCategory, PolicyConfigV1};

    #[test]
    fn imports_and_exports_signed_update_bundle_atomically() {
        let dir = std::env::temp_dir().join(format!("qf_updater_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let init = default_builtin_lists().expect("builtin");
        let mut store = ListStore::open_or_init(
            dir.join("store"),
            PolicyConfigV1::default(),
            vec![init.trust_anchor],
            init.packages,
            BUILTIN_ISSUED_UNIX + 100,
        )
        .expect("init");

        let key = signing_key_for_builtin_tests().expect("key");
        let new_raw = "||updated-ad.qf.test^$image\n".to_string();
        let pkg = SignedListPackage::create_signed(
            ListManifestV1 {
                schema_version: 1,
                list_id: "qf-ads-baseline".to_string(),
                title: "Updated Ads".to_string(),
                version: "2026.12.14.2".to_string(),
                license: "MIT".to_string(),
                category: PolicyCategory::Ads,
                priority_order: 10,
                issued_at_unix: BUILTIN_ISSUED_UNIX + 200,
                expires_at_unix: BUILTIN_ISSUED_UNIX + 90_000,
                content_sha256: String::new(),
                signer_key_id: BUILTIN_KEY_ID.to_string(),
                signature_ed25519: String::new(),
                pinned_baseline: true,
                rule_count: 1,
            },
            new_raw,
            &key,
        )
        .expect("sign");

        let bundle_file = dir.join("update.json");
        export_signed_bundle_to_file(
            &bundle_file,
            &SignedUpdateBundle {
                schema_version: 1,
                bundle_version: "2026.12.14.2".to_string(),
                created_at_unix: BUILTIN_ISSUED_UNIX + 200,
                packages: vec![pkg],
            },
        )
        .expect("export");

        let outcome =
            import_signed_bundle_from_file(&mut store, &bundle_file, BUILTIN_ISSUED_UNIX + 300)
                .expect("import");
        assert!(outcome.accepted);
        assert_eq!(store.active_revision(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
