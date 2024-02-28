use crate::ac_matcher::AcAutomaton;
use crate::domain_trie::DomainTrie;
use crate::ir::{
    CompileDiagnostic, CompileReport, CompiledCosmeticRule, CompiledNetworkRule, CompiledPattern,
    CompiledPolicy, DiagnosticSeverity, EvictionReason, QuotaReport,
};
use crate::overrides::OverrideManager;
use crate::regex_vm::BoundedRegex;
use qf_core::{
    OverrideScope, PolicyCategory, PolicyConfigV1, QfResult, ResourceTypeMask, TargetPlatform,
};
use qf_dialect::{
    parse_filter_list, serialize_rule, CosmeticRuleAst, NetworkPattern, NetworkRuleAst,
};
use qf_lists::SignedListPackage;
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

/// Input descriptor for compiling a filter list together with its provenance metadata.
#[derive(Debug, Clone)]
pub struct CompileInputList {
    pub list_id: String,
    pub version: String,
    pub category: PolicyCategory,
    pub priority_order: u32,
    pub raw_text: String,
}

/// Compiles signed list packages into a portable `CompiledPolicy`.
pub fn compile_lists(
    packages: &[&SignedListPackage],
    overrides: Vec<OverrideScope>,
    config: &PolicyConfigV1,
    compiled_at_unix: u64,
) -> QfResult<(CompiledPolicy, CompileReport)> {
    let inputs: Vec<CompileInputList> = packages
        .iter()
        .map(|p| CompileInputList {
            list_id: p.manifest.list_id.clone(),
            version: p.manifest.version.clone(),
            category: p.manifest.category,
            priority_order: p.manifest.priority_order,
            raw_text: p.raw_text.clone(),
        })
        .collect();
    compile_parsed_rules(&inputs, overrides, config, compiled_at_unix)
}

/// Compiles input filter lists + explicit overrides into indexed tries, AC automata, bounded regexes, and diagnostics.
pub fn compile_parsed_rules(
    inputs: &[CompileInputList],
    overrides: Vec<OverrideScope>,
    config: &PolicyConfigV1,
    compiled_at_unix: u64,
) -> QfResult<(CompiledPolicy, CompileReport)> {
    config.validate()?;
    let started = Instant::now();

    let mut list_versions = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let mut raw_network_items: Vec<(String, String, u32, PolicyCategory, NetworkRuleAst)> =
        Vec::new();
    let mut raw_cosmetic_items: Vec<(String, String, CosmeticRuleAst)> = Vec::new();
    let mut badfilter_targets: HashSet<String> = HashSet::new();
    let mut unsupported_count = 0usize;

    let mut ordered_inputs: Vec<&CompileInputList> = inputs.iter().collect();
    ordered_inputs.sort_by_key(|l| (l.priority_order, l.list_id.clone()));

    for input in ordered_inputs {
        list_versions.insert(input.list_id.clone(), input.version.clone());
        let parsed = parse_filter_list(&input.raw_text);

        for unsup in parsed.unsupported {
            unsupported_count += 1;
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Warning,
                list_id: input.list_id.clone(),
                line_number: unsup.line_number,
                raw_rule: unsup.raw,
                reason_kind: EvictionReason::UnsupportedSyntaxOrModifier,
                explanation: unsup.reason,
            });
        }

        for nr in parsed.network_rules {
            if nr.modifiers.badfilter {
                // Canonicalize without `$badfilter` to match the cancelled target rule.
                let mut stripped = nr.clone();
                stripped.modifiers.badfilter = false;
                badfilter_targets.insert(serialize_rule(&stripped));
                continue;
            }
            let cat = nr.modifiers.category.unwrap_or(input.category);
            raw_network_items.push((
                input.list_id.clone(),
                input.version.clone(),
                input.priority_order,
                cat,
                nr,
            ));
        }

        for hr in parsed.hosts_rules {
            let synth = NetworkRuleAst {
                raw: hr.raw,
                line_number: hr.line_number,
                is_exception: false,
                pattern: NetworkPattern::DomainAnchored {
                    domain: hr.host,
                    remainder: None,
                    exact_host_only: true,
                },
                modifiers: qf_dialect::RuleModifiers {
                    resource_types: Some(ResourceTypeMask::ALL),
                    category: Some(input.category),
                    ..Default::default()
                },
            };
            raw_network_items.push((
                input.list_id.clone(),
                input.version.clone(),
                input.priority_order,
                input.category,
                synth,
            ));
        }

        for cr in parsed.cosmetic_rules {
            raw_cosmetic_items.push((input.list_id.clone(), input.version.clone(), cr));
        }
    }

    let total_input_rules = raw_network_items.len() + raw_cosmetic_items.len() + unsupported_count;

    // Filter out $badfilter cancellations and deduplicate canonical forms
    let mut badfilter_cancelled_count = 0usize;
    let mut deduplicated_count = 0usize;
    let mut seen_canonical: HashSet<String> = HashSet::new();
    let mut candidate_network = Vec::new();

    for item in raw_network_items {
        let canon = serialize_rule(&item.4);
        if badfilter_targets.contains(&canon) {
            badfilter_cancelled_count += 1;
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Info,
                list_id: item.0,
                line_number: item.4.line_number,
                raw_rule: item.4.raw,
                reason_kind: EvictionReason::CancelledByBadfilter,
                explanation: "rule cancelled by matching $badfilter override".to_string(),
            });
            continue;
        }
        if !seen_canonical.insert(canon) {
            deduplicated_count += 1;
            continue;
        }
        candidate_network.push(item);
    }

    // Prioritize important exceptions/blocks first when enforcing `max_total_rules` quota.
    candidate_network.sort_by_key(|item| {
        let nr = &item.4;
        let tier_rank: u8 = match (nr.is_exception, nr.modifiers.important) {
            (true, true) => 0,
            (false, true) => 1,
            (true, false) => 2,
            (false, false) => 3,
        };
        (tier_rank, item.2, item.0.clone(), nr.line_number)
    });

    let mut network_rules = Vec::new();
    let mut regex_programs = Vec::new();
    let mut domain_trie = DomainTrie::new();
    let mut ac_entries: Vec<(String, usize)> = Vec::new();
    let mut unindexed_rule_ids = Vec::new();
    let mut evicted_quota_count = 0usize;

    for (list_id, list_version, list_priority, category, nr) in candidate_network {
        if network_rules.len() >= config.max_total_rules {
            evicted_quota_count += 1;
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Warning,
                list_id,
                line_number: nr.line_number,
                raw_rule: nr.raw,
                reason_kind: EvictionReason::QuotaExceeded,
                explanation: format!(
                    "evicted rule due to max_total_rules quota ({})",
                    config.max_total_rules
                ),
            });
            continue;
        }

        let compiled_pattern = match &nr.pattern {
            NetworkPattern::DomainAnchored {
                domain,
                remainder,
                exact_host_only,
            } => CompiledPattern::DomainAnchored {
                domain: domain.clone(),
                remainder: remainder.clone(),
                exact_host_only: *exact_host_only,
            },
            NetworkPattern::PrefixAnchored { prefix } => CompiledPattern::PrefixAnchored {
                prefix: prefix.clone(),
            },
            NetworkPattern::SuffixAnchored { suffix } => CompiledPattern::SuffixAnchored {
                suffix: suffix.clone(),
            },
            NetworkPattern::ExactUrl { url } => CompiledPattern::ExactUrl { url: url.clone() },
            NetworkPattern::WildcardGlob { glob } => CompiledPattern::WildcardGlob {
                glob: glob.clone(),
            },
            NetworkPattern::Regex { pattern } => {
                match BoundedRegex::compile(
                    pattern,
                    !nr.modifiers.match_case,
                    config.max_regex_states,
                    config.max_regex_steps,
                ) {
                    Ok(prog) => {
                        let regex_index = regex_programs.len();
                        regex_programs.push(prog);
                        CompiledPattern::Regex {
                            regex_index,
                            pattern: pattern.clone(),
                        }
                    }
                    Err(err) => {
                        diagnostics.push(CompileDiagnostic {
                            severity: DiagnosticSeverity::Warning,
                            list_id,
                            line_number: nr.line_number,
                            raw_rule: nr.raw,
                            reason_kind: EvictionReason::RegexBoundExceeded,
                            explanation: err.to_string(),
                        });
                        continue;
                    }
                }
            }
        };

        let mut rt_mask = nr
            .modifiers
            .resource_types
            .unwrap_or(ResourceTypeMask::DEFAULT_SUBRESOURCE);
        rt_mask.0 &= !nr.modifiers.excluded_resource_types.0;

        let rule_id_num = network_rules.len();
        let rule_id = format!("{list_id}:L{}", nr.line_number);

        // Index in domain trie, Aho-Corasick token table, or unindexed fallback
        match &compiled_pattern {
            CompiledPattern::DomainAnchored { domain, .. } => {
                domain_trie.insert(domain, rule_id_num);
            }
            CompiledPattern::PrefixAnchored { prefix } => {
                if let Some(tok) = longest_literal_token(prefix) {
                    ac_entries.push((tok, rule_id_num));
                } else {
                    unindexed_rule_ids.push(rule_id_num);
                }
            }
            CompiledPattern::SuffixAnchored { suffix } => {
                if let Some(tok) = longest_literal_token(suffix) {
                    ac_entries.push((tok, rule_id_num));
                } else {
                    unindexed_rule_ids.push(rule_id_num);
                }
            }
            CompiledPattern::ExactUrl { url } => {
                if let Some(tok) = longest_literal_token(url) {
                    ac_entries.push((tok, rule_id_num));
                } else {
                    unindexed_rule_ids.push(rule_id_num);
                }
            }
            CompiledPattern::WildcardGlob { glob } => {
                if let Some(tok) = longest_literal_token(glob) {
                    ac_entries.push((tok, rule_id_num));
                } else {
                    unindexed_rule_ids.push(rule_id_num);
                }
            }
            CompiledPattern::Regex { regex_index, .. } => {
                if let Some(hint) = &regex_programs[*regex_index].literal_hint {
                    ac_entries.push((hint.clone(), rule_id_num));
                } else {
                    unindexed_rule_ids.push(rule_id_num);
                }
            }
        }

        network_rules.push(CompiledNetworkRule {
            id: rule_id_num,
            rule_id,
            list_id,
            list_version,
            list_priority,
            raw: nr.raw,
            is_exception: nr.is_exception,
            important: nr.modifiers.important,
            match_case: nr.modifiers.match_case,
            protective_warn: nr.modifiers.protective_warn,
            category,
            pattern: compiled_pattern,
            resource_types: rt_mask,
            third_party: nr.modifiers.third_party,
            include_domains: nr.modifiers.include_domains,
            exclude_domains: nr.modifiers.exclude_domains,
        });
    }

    let mut cosmetic_rules = Vec::new();
    for (list_id, list_version, cr) in raw_cosmetic_items {
        let cid = cosmetic_rules.len();
        cosmetic_rules.push(CompiledCosmeticRule {
            id: cid,
            rule_id: format!("{list_id}:L{}", cr.line_number),
            list_id,
            list_version,
            is_exception: cr.is_exception,
            include_domains: cr.include_domains,
            exclude_domains: cr.exclude_domains,
            selector: cr.selector,
        });
    }

    let ac_matcher = AcAutomaton::build(ac_entries);

    let mut platform_budgets = BTreeMap::new();
    platform_budgets.insert(
        "chromium_mv3_static".to_string(),
        config.chromium_static_rule_quota,
    );
    platform_budgets.insert(
        "chromium_mv3_dynamic".to_string(),
        config.chromium_dynamic_rule_quota,
    );
    platform_budgets.insert("firefox_webext".to_string(), config.firefox_rule_quota);
    platform_budgets.insert("safari_content_blocker".to_string(), config.safari_rule_quota);

    let quota_report = QuotaReport {
        total_input_rules,
        compiled_network_rules: network_rules.len(),
        compiled_cosmetic_rules: cosmetic_rules.len(),
        evicted_quota_count,
        unsupported_count,
        badfilter_cancelled_count,
        deduplicated_count,
        platform_budgets,
    };

    let mut policy = CompiledPolicy {
        schema_version: 1,
        compiled_at_unix,
        list_versions,
        network_rules,
        cosmetic_rules,
        domain_trie,
        ac_matcher,
        unindexed_rule_ids,
        regex_programs,
        overrides: OverrideManager::new(overrides),
        quota_report: quota_report.clone(),
        diagnostics,
        policy_sha256: String::new(),
    };
    policy.policy_sha256 = policy.recompute_digest();

    let report = CompileReport {
        compile_micros: started.elapsed().as_micros() as u64,
        policy_sha256: policy.policy_sha256.clone(),
        quota_report,
        diagnostic_count: policy.diagnostics.len(),
        target_platform: TargetPlatform::ReferenceInterpreter,
    };

    Ok((policy, report))
}

fn longest_literal_token(pat: &str) -> Option<String> {
    let mut best = String::new();
    let mut cur = String::new();
    for ch in pat.chars() {
        if ch == '*' || ch == '^' {
            if cur.len() > best.len() {
                best = cur.clone();
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if cur.len() > best.len() {
        best = cur;
    }
    if best.len() >= 3 {
        Some(best.to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_lists::default_builtin_lists;

    #[test]
    fn compiles_builtin_lists_and_reports_quotas() {
        let bundle = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, report) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");
        assert!(policy.network_rules.len() >= 15);
        assert!(policy.cosmetic_rules.len() >= 5);
        assert_eq!(report.quota_report.evicted_quota_count, 0);

        let bytes = policy.to_qfir_bytes().expect("qfir encode");
        let decoded = CompiledPolicy::from_qfir_bytes(&bytes).expect("qfir decode");
        assert_eq!(decoded.policy_sha256, policy.policy_sha256);
    }

    #[test]
    fn enforces_quota_and_emits_eviction_diagnostics() {
        let mut cfg = PolicyConfigV1::default();
        cfg.max_total_rules = 2;
        cfg.max_rules_per_list = 2;
        let input = CompileInputList {
            list_id: "quota-test".to_string(),
            version: "1".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 1,
            raw_text: "||a.test^\n||b.test^\n||c.test^\n@@||important.test^$important\n"
                .to_string(),
        };
        let (policy, report) = compile_parsed_rules(&[input], vec![], &cfg, 100).expect("compile");
        assert_eq!(policy.network_rules.len(), 2);
        assert_eq!(report.quota_report.evicted_quota_count, 2);
        // Important exception survived quota eviction!
        assert!(policy.network_rules[0].is_exception);
    }
}
