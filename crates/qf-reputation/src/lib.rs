//! Opt-in protective warning classifier with signed inert reputation feeds,
//! query-private redaction, telemetry opt-out controls, and transparent local decision tree.

pub mod decision_tree;
pub mod feed;
pub mod privacy;

pub use decision_tree::{
    evaluate_protective_warning, DecisionOutcome, DecisionTreeStep, ProtectiveDecision,
    ProtectiveEvalInput,
};
pub use feed::{default_inert_reputation_feed, ReputationEntry, ReputationFeedV1, ThreatCategory};
pub use privacy::{redact_url_for_audit, PrivacySettings};
