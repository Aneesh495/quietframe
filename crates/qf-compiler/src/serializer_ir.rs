use crate::ir::{CompiledPattern, CompiledPolicy};
use serde::{Deserialize, Serialize};

/// Memory and storage footprint breakdown across every compiled IR index structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryFootprintReport {
    pub policy_sha256: String,
    pub total_network_rules: usize,
    pub total_cosmetic_rules: usize,
    pub domain_trie_nodes: usize,
    pub ac_patterns: usize,
    pub regex_programs: usize,
    pub total_nfa_states: usize,
    pub estimated_heap_bytes: usize,
    pub qfir_serialized_bytes: usize,
    pub bytes_per_rule_avg: usize,
    pub pattern_kind_breakdown: PatternKindBreakdown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternKindBreakdown {
    pub domain_anchored: usize,
    pub prefix_anchored: usize,
    pub suffix_anchored: usize,
    pub exact_url: usize,
    pub wildcard_glob: usize,
    pub regex: usize,
}

/// Computes an exact breakdown of compiled rule types, NFA state counts, and QFIR0001 size.
pub fn profile_compiled_memory(policy: &CompiledPolicy) -> MemoryFootprintReport {
    let mut breakdown = PatternKindBreakdown::default();
    let mut rule_strings_bytes = 0usize;

    for r in &policy.network_rules {
        rule_strings_bytes += r.raw.len() + r.rule_id.len() + r.list_id.len();
        match &r.pattern {
            CompiledPattern::DomainAnchored { domain, remainder, .. } => {
                breakdown.domain_anchored += 1;
                rule_strings_bytes += domain.len() + remainder.as_deref().map(str::len).unwrap_or(0);
            }
            CompiledPattern::PrefixAnchored { prefix } => {
                breakdown.prefix_anchored += 1;
                rule_strings_bytes += prefix.len();
            }
            CompiledPattern::SuffixAnchored { suffix } => {
                breakdown.suffix_anchored += 1;
                rule_strings_bytes += suffix.len();
            }
            CompiledPattern::ExactUrl { url } => {
                breakdown.exact_url += 1;
                rule_strings_bytes += url.len();
            }
            CompiledPattern::WildcardGlob { glob } => {
                breakdown.wildcard_glob += 1;
                rule_strings_bytes += glob.len();
            }
            CompiledPattern::Regex { pattern, .. } => {
                breakdown.regex += 1;
                rule_strings_bytes += pattern.len();
            }
        }
    }

    let mut cosmetic_bytes = 0usize;
    for c in &policy.cosmetic_rules {
        cosmetic_bytes += c.selector.len() + c.rule_id.len() + c.list_id.len() + 64;
    }

    let total_nfa_states: usize = policy.regex_programs.iter().map(|p| p.states.len()).sum();
    let trie_bytes = policy.domain_trie.node_count() * 96;
    let ac_bytes = policy.ac_matcher.pattern_count() * 80;
    let nfa_bytes = total_nfa_states * 48;
    let rule_struct_bytes = policy.network_rules.len() * 128 + rule_strings_bytes;

    let estimated_heap_bytes = trie_bytes + ac_bytes + nfa_bytes + rule_struct_bytes + cosmetic_bytes;
    let qfir_serialized_bytes = policy.to_qfir_bytes().map(|b| b.len()).unwrap_or(0);
    let total_rules = (policy.network_rules.len() + policy.cosmetic_rules.len()).max(1);

    MemoryFootprintReport {
        policy_sha256: policy.policy_sha256.clone(),
        total_network_rules: policy.network_rules.len(),
        total_cosmetic_rules: policy.cosmetic_rules.len(),
        domain_trie_nodes: policy.domain_trie.node_count(),
        ac_patterns: policy.ac_matcher.pattern_count(),
        regex_programs: policy.regex_programs.len(),
        total_nfa_states,
        estimated_heap_bytes,
        qfir_serialized_bytes,
        bytes_per_rule_avg: estimated_heap_bytes / total_rules,
        pattern_kind_breakdown: breakdown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn profiles_compiled_ir_memory_and_pattern_distribution() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let (policy, _) =
            compile_lists(&refs, vec![], &PolicyConfigV1::default(), 1_765_000_100).expect("compile");
        let fp = profile_compiled_memory(&policy);
        assert!(fp.estimated_heap_bytes > 0);
        assert!(fp.qfir_serialized_bytes > 0);
        assert!(fp.pattern_kind_breakdown.domain_anchored > 0);
    }
}
