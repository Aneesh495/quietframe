use qf_core::crypto::sha256_hex;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::CompressionMethod;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEntryDigest {
    pub file_name: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageManifest {
    pub schema_version: u32,
    pub entries: Vec<PackageEntryDigest>,
}

/// Deterministically archives `source_dir` into `out_zip` (.zip or .xpi) with fixed timestamps.
pub fn package_directory_to_zip(source_dir: &Path, out_zip: &Path) -> QfResult<PackageEntryDigest> {
    if !source_dir.is_dir() {
        return Err(QfError::atomic_io(format!(
            "extension source directory does not exist: {}",
            source_dir.display()
        )));
    }
    if let Some(parent) = out_zip.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| QfError::atomic_io(format!("create output parent dir: {e}")))?;
    }

    let tmp_zip = out_zip.with_extension("tmp_zip");
    let mut files = Vec::new();
    collect_files(source_dir, source_dir, &mut files)?;
    files.sort();

    {
        let file = fs::File::create(&tmp_zip)
            .map_err(|e| QfError::atomic_io(format!("create zip file: {e}")))?;
        let mut writer = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);

        for rel in &files {
            let full = source_dir.join(rel);
            let data = fs::read(&full)
                .map_err(|e| QfError::atomic_io(format!("read {}: {e}", full.display())))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            writer
                .start_file(&rel_str, opts)
                .map_err(|e| QfError::atomic_io(format!("zip start_file: {e}")))?;
            writer
                .write_all(&data)
                .map_err(|e| QfError::atomic_io(format!("zip write: {e}")))?;
        }
        writer
            .finish()
            .map_err(|e| QfError::atomic_io(format!("zip finish: {e}")))?;
    }

    fs::rename(&tmp_zip, out_zip)
        .map_err(|e| QfError::atomic_io(format!("rename packaged zip: {e}")))?;

    let bytes = fs::read(out_zip)
        .map_err(|e| QfError::atomic_io(format!("read packaged zip for digest: {e}")))?;
    Ok(PackageEntryDigest {
        file_name: out_zip
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("package.zip")
            .to_string(),
        sha256: sha256_hex(&bytes),
        bytes: bytes.len(),
    })
}

fn collect_files(root: &Path, cur: &Path, out: &mut Vec<PathBuf>) -> QfResult<()> {
    let entries = fs::read_dir(cur)
        .map_err(|e| QfError::atomic_io(format!("read_dir {}: {e}", cur.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| QfError::atomic_io(format!("dir entry: {e}")))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == "node_modules" {
            continue;
        }
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| QfError::atomic_io(format!("strip_prefix: {e}")))?;
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::chromium_dnr::translate_to_chromium_dnr;
    use crate::firefox_ext::translate_to_firefox_bundle;
    use crate::matrix::build_platform_media_matrix;
    use crate::safari_cb::translate_to_safari_cb;
    use qf_compiler::compile_parsed_rules;
    use qf_compiler::CompileInputList;
    use qf_core::{PolicyCategory, PolicyConfigV1};

    #[test]
    fn translates_policy_across_chromium_firefox_safari_and_matrix() {
        let cfg = PolicyConfigV1::default();
        let input = CompileInputList {
            list_id: "test".to_string(),
            version: "1".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 1,
            raw_text: "||ads.example.com^$image,third-party\nexample.com##.ad-box\n".to_string(),
        };
        let (policy, _) = compile_parsed_rules(&[input], vec![], &cfg, 100).expect("compile");

        let dnr = translate_to_chromium_dnr(&policy, &cfg);
        assert_eq!(dnr.static_rules.len(), 1);
        assert_eq!(dnr.global_cosmetic_selectors.len(), 0);
        assert_eq!(dnr.cosmetic_selectors_by_domain.len(), 1);

        let ff = translate_to_firefox_bundle(&policy, &cfg);
        assert_eq!(ff.network_rules.len(), 1);

        let saf = translate_to_safari_cb(&policy, &cfg, false);
        assert_eq!(saf.rules.len(), 2);
        assert!(!saf.xcode_toolchain_available);

        let matrix = build_platform_media_matrix(false);
        assert!(matrix.entries.len() >= 25);
    }
}
