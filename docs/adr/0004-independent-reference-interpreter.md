# ADR 0004: Independent Reference Rule Interpreter for Differential Verification

## Context

Indexed policy engines (reversed-label domain tries, Aho-Corasick token prefilters, bitmasks, and quota sorters) can introduce subtle matching bugs around trailing dots, IDNA punycode, nested frame ancestry, or `$important` exceptions. Unit tests alone miss interactions across thousands of combinations.

## Decision

Maintain `crates/qf-reference` as a separate canonical rule-by-rule interpreter built directly over `qf-dialect` ASTs without sharing trie, Aho-Corasick, or IR index code from `qf-compiler`. Run Gate G01 across 500,000+ deterministic rule/request pairs plus versioned builtin lists.

## Consequences

- Any optimization bug in the domain trie, Aho-Corasick extractor, or precedence comparator causes an immediate differential mismatch in Gate G01.
- The reference interpreter also serves as the independent recomputation oracle inside `crates/qf-verify`.
