use qf_core::crypto::sha256_hex;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Browser flavor checked by the WebExtension manifest & permission auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebExtTarget {
    ChromiumMv3,
    FirefoxMv2OrMv3,
}

/// Severity of a manifest/permission compliance finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Pass,
    Warning,
    Error,
}

/// Finding emitted when inspecting an extension directory prior to packaging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAuditFinding {
    pub severity: AuditSeverity,
    pub code: String,
    pub detail: String,
}

/// Comprehensive pre-packaging verification summary for a WebExtension folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionBundleAudit {
    pub target: WebExtTarget,
    pub name: String,
    pub version: String,
    pub manifest_version: u64,
    pub declared_permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub referenced_files_present: bool,
    pub missing_referenced_files: Vec<String>,
    pub manifest_sha256: String,
    pub findings: Vec<ManifestAuditFinding>,
    pub passed: bool,
}

/// Permissions considered overly broad or contradictory to QuietFrame privacy invariants.
const FORBIDDEN_PERMISSIONS: &[&str] = &[
    "cookies",
    "history",
    "bookmarks",
    "clipboardRead",
    "geolocation",
    "nativeMessaging",
    "debugger",
];

/// Inspects an extension directory (`manifest.json` + background/service worker + HTML/JS files)
/// against least-privilege and manifest schema invariants.
pub fn audit_extension_directory(
    dir: &Path,
    target: WebExtTarget,
) -> QfResult<ExtensionBundleAudit> {
    let manifest_path = dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| QfError::atomic_io(format!("read {}: {e}", manifest_path.display())))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| QfError::config_invalid(format!("parse manifest.json: {e}")))?;

    let obj = val
        .as_object()
        .ok_or_else(|| QfError::config_invalid("manifest.json root must be a JSON object"))?;

    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0")
        .to_string();
    let manifest_version = obj
        .get("manifest_version")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut findings = Vec::new();
    match target {
        WebExtTarget::ChromiumMv3 if manifest_version != 3 => {
            findings.push(ManifestAuditFinding {
                severity: AuditSeverity::Error,
                code: "mv_mismatch".to_string(),
                detail: format!("Chromium bundle requires manifest_version 3, got {manifest_version}"),
            });
        }
        WebExtTarget::FirefoxMv2OrMv3 if manifest_version != 2 && manifest_version != 3 => {
            findings.push(ManifestAuditFinding {
                severity: AuditSeverity::Error,
                code: "mv_invalid".to_string(),
                detail: format!("Firefox bundle requires manifest_version 2 or 3, got {manifest_version}"),
            });
        }
        _ => {}
    }

    let declared_permissions: Vec<String> = obj
        .get("permissions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let host_permissions: Vec<String> = obj
        .get("host_permissions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    for perm in &declared_permissions {
        if FORBIDDEN_PERMISSIONS.contains(&perm.as_str()) {
            findings.push(ManifestAuditFinding {
                severity: AuditSeverity::Error,
                code: "forbidden_permission".to_string(),
                detail: format!("over-broad or sensitive permission `{perm}` violates least privilege"),
            });
        }
    }

    // Collect referenced local asset paths from background, action/browser_action, options_ui, content_scripts, rule_resources
    let mut expected_files = BTreeSet::new();
    if let Some(bg) = obj.get("background").and_then(Value::as_object) {
        if let Some(sw) = bg.get("service_worker").and_then(Value::as_str) {
            expected_files.insert(sw.to_string());
        }
        if let Some(scripts) = bg.get("scripts").and_then(Value::as_array) {
            for s in scripts.iter().filter_map(Value::as_str) {
                expected_files.insert(s.to_string());
            }
        }
    }
    for key in ["action", "browser_action"] {
        if let Some(act) = obj.get(key).and_then(Value::as_object) {
            if let Some(popup) = act.get("default_popup").and_then(Value::as_str) {
                expected_files.insert(popup.to_string());
            }
        }
    }
    if let Some(opts) = obj.get("options_ui").and_then(Value::as_object) {
        if let Some(page) = opts.get("page").and_then(Value::as_str) {
            expected_files.insert(page.to_string());
        }
    }
    if let Some(cs_list) = obj.get("content_scripts").and_then(Value::as_array) {
        for cs in cs_list {
            if let Some(js) = cs.get("js").and_then(Value::as_array) {
                for script in js.iter().filter_map(Value::as_str) {
                    expected_files.insert(script.to_string());
                }
            }
        }
    }
    if let Some(dnr) = obj
        .get("declarative_net_request")
        .and_then(Value::as_object)
    {
        if let Some(rr) = dnr.get("rule_resources").and_then(Value::as_array) {
            for item in rr {
                if let Some(path) = item.get("path").and_then(Value::as_str) {
                    expected_files.insert(path.to_string());
                }
            }
        }
    }

    let mut missing_referenced_files = Vec::new();
    for rel in expected_files {
        let clean_rel = rel.trim_start_matches('/');
        if !dir.join(clean_rel).exists() {
            missing_referenced_files.push(clean_rel.to_string());
            findings.push(ManifestAuditFinding {
                severity: AuditSeverity::Error,
                code: "missing_referenced_asset".to_string(),
                detail: format!("manifest references missing file `{clean_rel}`"),
            });
        }
    }

    let passed = !findings.iter().any(|f| f.severity == AuditSeverity::Error);
    if passed && findings.is_empty() {
        findings.push(ManifestAuditFinding {
            severity: AuditSeverity::Pass,
            code: "least_privilege_ok".to_string(),
            detail: "manifest permissions, schema version, and referenced files verified".to_string(),
        });
    }

    Ok(ExtensionBundleAudit {
        target,
        name,
        version,
        manifest_version,
        declared_permissions,
        host_permissions,
        referenced_files_present: missing_referenced_files.is_empty(),
        missing_referenced_files,
        manifest_sha256: sha256_hex(raw.as_bytes()),
        findings,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_mv3_and_rejects_excessive_permissions() {
        let tmp = std::env::temp_dir().join(format!("qf_webext_audit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        fs::write(tmp.join("sw.js"), "console.log('ok');").expect("sw");
        fs::write(tmp.join("popup.html"), "<html></html>").expect("popup");
        fs::write(
            tmp.join("manifest.json"),
            r#"{
              "manifest_version": 3,
              "name": "QuietFrame Test",
              "version": "0.1.0",
              "permissions": ["declarativeNetRequest", "storage"],
              "background": { "service_worker": "sw.js" },
              "action": { "default_popup": "popup.html" }
            }"#,
        )
        .expect("manifest");

        let ok = audit_extension_directory(&tmp, WebExtTarget::ChromiumMv3).expect("audit ok");
        assert!(ok.passed);
        assert!(ok.referenced_files_present);

        fs::write(
            tmp.join("manifest.json"),
            r#"{
              "manifest_version": 3,
              "name": "QuietFrame Overprivileged",
              "version": "0.1.0",
              "permissions": ["declarativeNetRequest", "cookies", "history"],
              "background": { "service_worker": "missing_sw.js" }
            }"#,
        )
        .expect("bad manifest");

        let bad = audit_extension_directory(&tmp, WebExtTarget::ChromiumMv3).expect("audit bad");
        assert!(!bad.passed);
        assert!(bad.missing_referenced_files.contains(&"missing_sw.js".to_string()));
        let _ = fs::remove_dir_all(&tmp);
    }
}
