//! Acceptance campaign runner (G01-G06), statistical benchmark & baseline comparison,
//! independent acceptance bundle verifier, and semantic negative controls.

pub mod audit_summary_export;
pub mod bench;
pub mod bench_stats;
pub mod bundle_signer;
pub mod coverage_audit;
pub mod e2e_ingest;
pub mod gates;
pub mod har_audit;
pub mod matrix_audit;
pub mod neg_controls;
pub mod replay_fuzz;
pub mod replay_verifier;
pub mod report_render;
pub mod snapshot_diff_audit;
pub mod soak;
pub mod verifier;

pub use bench::{run_benchmark_and_baseline, BenchmarkReport, TypeErrorRate};
pub use e2e_ingest::{verify_browser_e2e_evidence, BrowserE2eSummary};
pub use gates::{run_acceptance_campaign, AcceptanceManifest, G03DnsReport, G04ListRecoveryReport};
pub use matrix_audit::{audit_platform_media_matrix, MatrixAuditReport};
pub use neg_controls::{run_semantic_negative_controls, NegativeControlReport};
pub use report_render::render_verified_results_markdown;
pub use soak::{run_reload_soak, SoakReport};
pub use verifier::{verify_acceptance_bundle, VerificationReport};
