//! Acceptance campaign runner (G01-G06), statistical benchmark & baseline comparison,
//! independent acceptance bundle verifier, and semantic negative controls.

pub mod bench;
pub mod gates;
pub mod neg_controls;
pub mod verifier;

pub use bench::{run_benchmark_and_baseline, BenchmarkReport, TypeErrorRate};
pub use gates::{run_acceptance_campaign, AcceptanceManifest, G03DnsReport, G04ListRecoveryReport};
pub use neg_controls::{run_semantic_negative_controls, NegativeControlReport};
pub use verifier::{verify_acceptance_bundle, VerificationReport};
