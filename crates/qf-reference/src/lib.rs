//! Independent canonical rule interpreter, 500k+ differential pair generator,
//! simple supported-rules baseline engine, and Gate G01 equivalence harness.

pub mod abp_spec_vectors;
pub mod baseline;
pub mod diff_harness;
pub mod fuzz_oracle;
pub mod generator;
pub mod interpreter;
pub mod precedence_proof;
pub mod property_suite;
pub mod real_corpus;
pub mod spec_checker;
pub mod trace_diff;

pub use baseline::{BaselineEngine, BaselineMetrics};
pub use diff_harness::{run_g01_differential_suite, DifferentialReport, MismatchSample};
pub use generator::{generate_corpus_pairs, GeneratedCorpus};
pub use interpreter::{ReferenceInputList, ReferenceInterpreter, ReferenceOutcome};
