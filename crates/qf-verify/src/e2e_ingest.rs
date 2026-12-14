use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserE2eSummary {
    pub chromium_passed: bool,
    pub firefox_passed: bool,
    pub shared_video_passed: bool,
    pub packaging_passed: bool,
    pub safari_status: String,
    pub unsupported_case_verified: bool,
    pub all_verified_browsers_passed: bool,
}

/// Validates captured Playwright Chromium MV3 and Firefox WebExtension E2E evidence files
/// inside `bundle_dir` (`g02_browser_e2e.json`, `shared_video_e2e.json`, `g06_packaging_matrix.json`).
pub fn verify_browser_e2e_evidence(bundle_dir: &Path) -> QfResult<BrowserE2eSummary> {
    let g02_raw = fs::read_to_string(bundle_dir.join("g02_browser_e2e.json"))
        .map_err(|e| QfError::verification_failed(format!("missing g02_browser_e2e.json: {e}")))?;
    let g02: serde_json::Value = serde_json::from_str(&g02_raw)
        .map_err(|e| QfError::verification_failed(format!("invalid g02 JSON: {e}")))?;

    let sv_raw = fs::read_to_string(bundle_dir.join("shared_video_e2e.json"))
        .map_err(|e| QfError::verification_failed(format!("missing shared_video_e2e.json: {e}")))?;
    let sv: serde_json::Value = serde_json::from_str(&sv_raw)
        .map_err(|e| QfError::verification_failed(format!("invalid shared_video_e2e JSON: {e}")))?;

    let g06_raw = fs::read_to_string(bundle_dir.join("g06_packaging_matrix.json")).map_err(|e| {
        QfError::verification_failed(format!("missing g06_packaging_matrix.json: {e}"))
    })?;
    let g06: serde_json::Value = serde_json::from_str(&g06_raw)
        .map_err(|e| QfError::verification_failed(format!("invalid g06 JSON: {e}")))?;

    let chromium_passed = g02
        .pointer("/chromium/passed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let firefox_passed = g02
        .pointer("/firefox/passed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let chr_overlay_hidden = g02
        .pointer("/chromium/labChecks/overlayHidden")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let chr_login_ok = g02
        .pointer("/chromium/loginStatus")
        .and_then(|v| v.as_str())
        == Some("authenticated");

    if !chromium_passed || !chr_overlay_hidden || !chr_login_ok {
        return Err(QfError::verification_failed(
            "Chromium E2E invariant failed: blocking, cosmetic overlay hiding, or login path failed",
        ));
    }
    if !firefox_passed {
        return Err(QfError::verification_failed(
            "Firefox WebExtension E2E invariant failed",
        ));
    }

    let sv_passed = sv.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
    let sv_preroll_blocked = sv
        .pointer("/chromium/before_allowlist/videoState/prerollStatus")
        .and_then(|v| v.as_str())
        == Some("blocked");
    let sv_preroll_allowed = sv
        .pointer("/chromium/during_allowlist/prerollStatus")
        .and_then(|v| v.as_str())
        == Some("allowed");

    if !sv_passed || !sv_preroll_blocked || !sv_preroll_allowed {
        return Err(QfError::verification_failed(
            "Shared video E2E invariant failed: preroll block/allowlist transition not observed",
        ));
    }

    let pkg_passed = g06.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
    let unsupported_stitched = g06
        .pointer("/unsupported_insertion_case/stitched")
        .and_then(|v| v.as_str())
        == Some("unfilterable_allowed");
    let safari_status = g06
        .get("safari_status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    if !pkg_passed || !unsupported_stitched {
        return Err(QfError::verification_failed(
            "G06 packaging or unsupported insertion boundary invariant failed",
        ));
    }

    Ok(BrowserE2eSummary {
        chromium_passed,
        firefox_passed,
        shared_video_passed: sv_passed,
        packaging_passed: pkg_passed,
        safari_status,
        unsupported_case_verified: unsupported_stitched,
        all_verified_browsers_passed: true,
    })
}
