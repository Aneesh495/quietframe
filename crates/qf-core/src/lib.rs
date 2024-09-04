//! Core types, canonicalization, trust cryptography, and configuration contracts for Quietframe.

pub mod audit_log;
pub mod base64_pem;
pub mod canonical_json;
pub mod config;
pub mod confusables;
pub mod crypto;
pub mod dnssec_labels;
pub mod error;
pub mod idna;
pub mod intl_punycode_confusables;
pub mod intl_tables;
pub mod ip_cidr;
pub mod metrics;
pub mod override_ledger;
pub mod policy_profile;
pub mod psl;
pub mod psl_extended;
pub mod rate_limiter;
pub mod semver_policy;
pub mod structured_log;
pub mod types;
pub mod url;

pub use config::{PolicyConfigV1, POLICY_CONFIG_VERSION};
pub use error::{ErrorCode, QfError, QfResult, Recoverability};
pub use types::{
    BreakageClass, DecisionTrace, ExpectedSideEffect, OverrideScope, PolicyCategory,
    PrecedenceTier, RequestContext, ResourceType, ResourceTypeMask, RuleAction, SafeUndoRecipe,
    TargetPlatform, TelemetryCounters,
};
