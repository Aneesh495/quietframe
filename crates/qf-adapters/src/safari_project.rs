use crate::safari_cb::SafariCbBundle;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafariScaffoldManifest {
    pub bundle_identifier: String,
    pub display_name: String,
    pub rule_count: usize,
    pub xcode_available: bool,
    pub generated_files: Vec<String>,
}

/// Emits Apple Safari Content Blocker project templates (`Info.plist`, `Entitlements.plist`,
/// `ContentBlockerRequestHandler.swift`, `blockerList.json`) into `out_dir`.
pub fn write_safari_project_scaffold(
    out_dir: &Path,
    bundle: &SafariCbBundle,
    bundle_identifier: &str,
) -> QfResult<SafariScaffoldManifest> {
    fs::create_dir_all(out_dir)
        .map_err(|e| QfError::atomic_io(format!("create safari scaffold dir: {e}")))?;

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Quietframe Content Blocker</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_identifier}</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>NSExtension</key>
    <dict>
        <key>NSExtensionPointIdentifier</key>
        <string>com.apple.Safari.content-blocker</string>
        <key>NSExtensionPrincipalClass</key>
        <string>$(PRODUCT_MODULE_NAME).ContentBlockerRequestHandler</string>
    </dict>
</dict>
</plist>
"#
    );

    let swift_handler = r#"import Foundation

class ContentBlockerRequestHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let attachment = NSItemProvider(
            contentsOf: Bundle.main.url(forResource: "blockerList", withExtension: "json")
        )!
        let item = NSExtensionItem()
        item.attachments = [attachment]
        context.completeRequest(returningItems: [item], completionHandler: nil)
    }
}
"#;

    let entitlements = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
</dict>
</plist>
"#;

    let blocker_json = serde_json::to_string_pretty(&bundle.rules)
        .map_err(|e| QfError::atomic_io(format!("serialize safari rules: {e}")))?;

    fs::write(out_dir.join("Info.plist"), info_plist)
        .map_err(|e| QfError::atomic_io(format!("write Info.plist: {e}")))?;
    fs::write(
        out_dir.join("ContentBlockerRequestHandler.swift"),
        swift_handler,
    )
    .map_err(|e| QfError::atomic_io(format!("write swift handler: {e}")))?;
    fs::write(out_dir.join("Entitlements.plist"), entitlements)
        .map_err(|e| QfError::atomic_io(format!("write Entitlements.plist: {e}")))?;
    fs::write(out_dir.join("blockerList.json"), blocker_json)
        .map_err(|e| QfError::atomic_io(format!("write blockerList.json: {e}")))?;

    Ok(SafariScaffoldManifest {
        bundle_identifier: bundle_identifier.to_string(),
        display_name: "Quietframe Content Blocker".to_string(),
        rule_count: bundle.rules.len(),
        xcode_available: bundle.xcode_toolchain_available,
        generated_files: vec![
            "Info.plist".to_string(),
            "Entitlements.plist".to_string(),
            "ContentBlockerRequestHandler.swift".to_string(),
            "blockerList.json".to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safari_cb::translate_to_safari_cb;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn emits_safari_content_blocker_project_files() {
        let dir = std::env::temp_dir().join(format!("qf_safari_proj_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");
        let saf = translate_to_safari_cb(&policy, &cfg, false);
        let res = write_safari_project_scaffold(&dir, &saf, "org.quietframe.safari")
            .expect("scaffold");
        assert_eq!(res.generated_files.len(), 4);
        assert!(dir.join("blockerList.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
