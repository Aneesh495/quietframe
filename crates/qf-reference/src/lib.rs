//! Independent canonical rule interpreter, 500k+ differential pair generator,
//! simple supported-rules baseline engine, and Gate G01 equivalence harness.

pub mod baseline;
pub mod diff_harness;
pub mod generator;
pub mod interpreter;
pub mod real_corpus;
pub mod spec_checker;

pub use baseline::{BaselineEngine, BaselineMetrics};
pub use diff_harness::{run_g01_differential_suite, DifferentialReport, MismatchSample};
pub use generator::{generate_corpus_pairs, GeneratedCorpus};
pub use interpreter::{ReferenceInputList, ReferenceInterpreter, ReferenceOutcome};
