//! Platform policy adapters for Chromium MV3 declarativeNetRequest, Firefox WebExtensions,
//! Apple Safari Content Blockers, explicit platform/media capability matrix, and extension packager.

pub mod adapter_parity;
pub mod chrome_crx;
pub mod chromium_cs_injector;
pub mod chromium_dnr;
pub mod chromium_splitter;
pub mod dnr_optimizer;
pub mod dnr_rule_validator;
pub mod extension_telemetry_export;
pub mod firefox_ext;
pub mod firefox_manifest;
pub mod firefox_rules_compiler;
pub mod matrix;
pub mod packager;
pub mod safari_cb;
pub mod safari_project;
pub mod safari_rule_compiler;
pub mod safari_validator;
pub mod webext_packager;

pub use chromium_dnr::{translate_to_chromium_dnr, ChromiumDnrBundle, DnrRule};
pub use firefox_ext::{translate_to_firefox_bundle, FirefoxRuleBundle};
pub use matrix::{build_platform_media_matrix, MediaSupportEntry, PlatformMediaMatrix, SupportLevel};
pub use packager::{package_directory_to_zip, PackageManifest};
pub use safari_cb::{translate_to_safari_cb, SafariCbBundle, SafariRule};
