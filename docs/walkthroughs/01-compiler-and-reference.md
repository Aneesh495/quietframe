# Walkthrough 01: Policy Compilation, Bounded Regex VM, and Differential Equivalence

This walkthrough traces how raw filter syntax becomes a verified `CompiledPolicy` and how `qf-reference` independently validates every decision.

1. **Line Classification and Parsing**
   - [crates/qf-dialect/src/lexer.rs](../../crates/qf-dialect/src/lexer.rs) splits metadata headers, hosts entries, cosmetic separators (`##`, `#@#`, `#?#`), exception prefixes (`@@`), and network modifiers (`$`).
   - [crates/qf-dialect/src/css.rs](../../crates/qf-dialect/src/css.rs) enforces rewrite-free CSS hiding by rejecting procedural markers (`:has-text(`, `:xpath(`) and scriptlet injections (`+js(`).
   - [crates/qf-dialect/src/parser.rs](../../crates/qf-dialect/src/parser.rs) turns each line into `NetworkRuleAst`, `CosmeticRuleAst`, `HostsRuleAst`, or an explicit `UnsupportedDiagnostic`.

2. **Multi-Pass Compilation and Indexing**
   - [crates/qf-compiler/src/compiler.rs](../../crates/qf-compiler/src/compiler.rs) resolves `$badfilter` cancellations, deduplicates canonical rules, enforces `max_total_rules` priority ordering, and emits `CompileDiagnostic` records for evicted or unsupported rules.
   - [crates/qf-compiler/src/domain_trie.rs](../../crates/qf-compiler/src/domain_trie.rs) indexes `||domain^` rules in reversed DNS label order for O(labels) lookup.
   - [crates/qf-compiler/src/ac_matcher.rs](../../crates/qf-compiler/src/ac_matcher.rs) builds an Aho-Corasick automaton over extracted literal anchor tokens.
   - [crates/qf-compiler/src/regex_vm.rs](../../crates/qf-compiler/src/regex_vm.rs) compiles regexes into a Thompson NFA bounded by `max_states` and `max_steps`.

3. **Independent Reference Equivalence (Gate G01)**
   - [crates/qf-reference/src/interpreter.rs](../../crates/qf-reference/src/interpreter.rs) evaluates rules linearly directly from parsed ASTs using an independent recursive glob matcher without sharing tries or automata.
   - [crates/qf-reference/src/diff_harness.rs](../../crates/qf-reference/src/diff_harness.rs) runs 500,000+ deterministic rule/request pairs and versioned builtin lists through both engines and requires zero mismatches.
