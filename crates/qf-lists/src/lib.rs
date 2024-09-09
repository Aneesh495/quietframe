//! Versioned filter list ingestion, cryptographic verification, diffing, atomic storage, and LKG rollback.

pub mod builtin;
pub mod bundle_archiver;
pub mod compaction;
pub mod delta_applier;
pub mod diff;
pub mod feed_scheduler;
pub mod manifest;
pub mod merkle_bundle;
pub mod mirror_quorum;
pub mod patch;
pub mod provenance;
pub mod store;
pub mod subscription_catalog;
pub mod trust_store;
pub mod updater;

pub use builtin::{builtin_trust_anchor, default_builtin_lists, BuiltinListBundle};
pub use diff::{compute_list_diff, ListDiff};
pub use manifest::{ListManifestV1, SignedListPackage, TrustAnchor};
pub use store::{ListStore, RevisionRecord, StoreHealth, UpdateFailureKind, UpdateOutcome};
