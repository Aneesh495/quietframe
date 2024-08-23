//! Portable Policy Compiler: bounded Thompson-NFA regex VM, domain trie, Aho-Corasick prefilter,
//! override resolution, quota eviction diagnostics, QFIR0001 binary snapshots, and decision evaluator.

pub mod ac_matcher;
pub mod bloom_prefilter;
pub mod compiler;
pub mod cosmetic_index;
pub mod decision_batch;
pub mod dfa_cache;
pub mod dfa_minimizer;
pub mod domain_trie;
pub mod evaluator;
pub mod explainer;
pub mod fast_path_cache;
pub mod glushkov_nfa;
pub mod ir;
pub mod ir_diff;
pub mod match_profiler;
pub mod overrides;
pub mod planner;
pub mod radix_ip_table;
pub mod regex_cost_model;
pub mod regex_vm;
pub mod rule_merger;
pub mod serializer_ir;
pub mod shadow_analyzer;
pub mod trie_compact;

pub use compiler::{compile_lists, compile_parsed_rules, CompileInputList};
pub use evaluator::{evaluate_cosmetic, evaluate_request, CosmeticEvaluation};
pub use ir::{
    CompileDiagnostic, CompileReport, CompiledCosmeticRule, CompiledNetworkRule, CompiledPolicy,
    DiagnosticSeverity, EvictionReason, QuotaReport,
};
pub use overrides::OverrideManager;
pub use regex_vm::BoundedRegex;
