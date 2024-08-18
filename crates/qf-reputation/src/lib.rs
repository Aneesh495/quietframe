//! Opt-in protective warning classifier with signed inert reputation feeds,
//! query-private redaction, telemetry opt-out controls, and transparent local decision tree.

pub mod audit_trail;
pub mod bloom_filter;
pub mod decision_tree;
pub mod domain_age_heuristics;
pub mod feed;
pub mod heuristic_rules;
pub mod homoglyph_db;
pub mod interstitial_view;
pub mod privacy;
pub mod redirect_graph;
pub mod scorer;
pub mod url_features;
pub mod whitelist_guard;

pub use decision_tree::{
    evaluate_protective_warning, DecisionOutcome, DecisionTreeStep, ProtectiveDecision,
    ProtectiveEvalInput,
};
pub use feed::{default_inert_reputation_feed, ReputationEntry, ReputationFeedV1, ThreatCategory};
pub use privacy::{redact_url_for_audit, PrivacySettings};
