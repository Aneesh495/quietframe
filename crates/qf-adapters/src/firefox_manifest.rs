use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirefoxManifestCheck {
    pub valid: bool,
    pub manifest_version: u32,
    pub gecko_id: Option<String>,
    pub has_web_request_blocking: bool,
    pub issues: Vec<String>,
}

/// Validates a Firefox WebExtension `manifest.json` payload for MV2/MV3 policy compatibility.
pub fn validate_firefox_manifest(json_str: &str) -> FirefoxManifestCheck {
    let parsed: serde_json::Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(e) => {
            return FirefoxManifestCheck {
                valid: false,
                manifest_version: 0,
                gecko_id: None,
                has_web_request_blocking: false,
                issues: vec![format!("invalid manifest JSON: {e}")],
            };
        }
    };

    let mv = parsed
        .get("manifest_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let gecko_id = parsed
        .pointer("/browser_specific_settings/gecko/id")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let perms: Vec<String> = parsed
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let has_wr = perms.iter().any(|p| p == "webRequest");
    let has_wrb = perms.iter().any(|p| p == "webRequestBlocking");

    let mut issues = Vec::new();
    if mv != 2 && mv != 3 {
        issues.push(format!("unsupported manifest_version {mv}"));
    }
    if gecko_id.is_none() {
        issues.push("missing browser_specific_settings.gecko.id".to_string());
    }
    if mv == 2 && !(has_wr && has_wrb) {
        issues.push("Firefox MV2 blocker requires webRequest and webRequestBlocking permissions".to_string());
    }

    FirefoxManifestCheck {
        valid: issues.is_empty(),
        manifest_version: mv,
        gecko_id,
        has_web_request_blocking: has_wrb,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_firefox_mv2_gecko_manifest() {
        let sample = r#"{
            "manifest_version": 2,
            "name": "Quietframe",
            "version": "0.1.0",
            "browser_specific_settings": { "gecko": { "id": "quietframe@quietframe.local" } },
            "permissions": ["webRequest", "webRequestBlocking", "<all_urls>"]
        }"#;
        let chk = validate_firefox_manifest(sample);
        assert!(chk.valid);
        assert!(chk.has_web_request_blocking);
    }
}
