use qf_adapters::dnr_optimizer::optimize_chromium_dnr_bundle;
use qf_adapters::translate_to_chromium_dnr;
use qf_compiler::compile_lists;
use qf_compiler::dfa_minimizer::minimize_bounded_dfa;
use qf_compiler::dfa_cache::BoundedDfa;
use qf_compiler::regex_vm::BoundedRegex;
use qf_compiler::rule_merger::merge_compatible_network_rules;
use qf_core::{PolicyConfigV1, QfError, QfResult};
use qf_lab::har_recorder::build_har_from_replay;
use qf_lab::run_site_owner_breakage_replay;
use qf_lab::vmap_vast_sim::{build_synthetic_vast_pod, evaluate_vast_pod};
use qf_lists::default_builtin_lists;
use qf_lists::merkle_bundle::ListMerkleTree;
use qf_reference::abp_spec_vectors::run_spec_vector_suite;
use qf_reference::property_suite::run_policy_property_suite;
use qf_reputation::bloom_filter::ReputationBloomFilter;
use qf_reputation::default_inert_reputation_feed;
use qf_reputation::homoglyph_db::HomoglyphDetector;
use qf_verify::har_audit::audit_har_log;
use std::fs;
use std::path::Path;

/// Builds a Merkle tree across active signed builtin lists and proves inclusion for each list.
pub fn cmd_merkle_prove() -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let chunks: Vec<&[u8]> = bundle
        .packages
        .iter()
        .map(|p| p.raw_text.as_bytes())
        .collect();
    let tree = ListMerkleTree::build(&chunks);

    let mut verified_lists = Vec::new();
    for (idx, pkg) in bundle.packages.iter().enumerate() {
        let proof = tree.prove(idx)?;
        let ok = ListMerkleTree::verify_inclusion(
            &tree.root_hash,
            pkg.raw_text.as_bytes(),
            &proof,
        );
        if !ok {
            return Err(QfError::verification_failed(format!(
                "Merkle proof failed for list {}",
                pkg.manifest.list_id
            )));
        }
        verified_lists.push(serde_json::json!({
            "list_id": pkg.manifest.list_id,
            "version": pkg.manifest.version,
            "leaf_sha256": tree.leaf_hashes[idx],
            "proof_depth": proof.len(),
            "verified": ok,
        }));
    }

    let out = serde_json::json!({
        "merkle_root_sha256": tree.root_hash,
        "leaf_count": tree.leaf_hashes.len(),
        "verified_lists": verified_lists,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

/// Runs rule coalescing + Chromium MV3 DNR optimization and prints size reduction telemetry.
pub fn cmd_dnr_optimize(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;

    let merged = merge_compatible_network_rules(&policy.network_rules);
    let raw_dnr = translate_to_chromium_dnr(&policy, cfg);
    let (opt_dnr, metrics) = optimize_chromium_dnr_bundle(&raw_dnr);

    let out = serde_json::json!({
        "rule_merge_report": merged.report,
        "dnr_optimization": metrics,
        "optimized_static_count": opt_dnr.static_rules.len(),
        "optimized_dynamic_count": opt_dnr.dynamic_rules.len(),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

/// Evaluates the synthetic VAST 3.0 / VMAP 1.0 video ad pod against compiled rules,
/// clearly separating separate-URL pre-rolls from stitched in-stream segments.
pub fn cmd_vast_sim(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;

    let pod = build_synthetic_vast_pod("https://shared-media.qf.test");
    let eval = evaluate_vast_pod(&pod, &policy, now)?;
    println!("{}", serde_json::to_string_pretty(&eval).unwrap());
    Ok(())
}

/// Exports and independently audits a redacted HAR 1.2 capture from the breakage replay lab.
pub fn cmd_har_export(out_path: &Path, cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    if let Some(p) = out_path.parent() {
        fs::create_dir_all(p)
            .map_err(|e| QfError::atomic_io(format!("create HAR parent dir: {e}")))?;
    }
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let replay = run_site_owner_breakage_replay(&policy, "http://127.0.0.1:8790", now)?;
    let har = build_har_from_replay(&replay, true);
    let audit = audit_har_log(&har)?;
    if !audit.passed {
        return Err(QfError::verification_failed(format!(
            "HAR audit failed: {:?}",
            audit.violations
        )));
    }

    let bytes = serde_json::to_vec_pretty(&har)
        .map_err(|e| QfError::atomic_io(format!("serialize HAR: {e}")))?;
    fs::write(out_path, bytes)
        .map_err(|e| QfError::atomic_io(format!("write HAR {}: {e}", out_path.display())))?;

    let summary = serde_json::json!({
        "har_path": out_path.display().to_string(),
        "audit": audit,
    });
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
    Ok(())
}

/// Checks local reputation Bloom filter integrity, DFA minimizer, property laws, spec vectors,
/// and homoglyph detection against a sample domain.
pub fn cmd_diagnostics_suite(sample_host: &str) -> QfResult<()> {
    let feed = default_inert_reputation_feed()?;
    let bloom = ReputationBloomFilter::from_feed(&feed, 0.005);
    let homoglyph = HomoglyphDetector::default().inspect(sample_host);
    let prop_summary = run_policy_property_suite()?;
    let vec_summary = run_spec_vector_suite()?;

    let nfa = BoundedRegex::compile(r"(ad|ads)/[0-9]+\.js", true, 128, 1024)?;
    let dfa = BoundedDfa::compile_from_nfa(&nfa, 256)?;
    let minimized = minimize_bounded_dfa(&dfa)?;

    if !bloom.verify_integrity() || !prop_summary.all_passed || !vec_summary.all_passed {
        return Err(QfError::verification_failed(
            "diagnostic suite invariant check failed",
        ));
    }

    let out = serde_json::json!({
        "bloom_stats": bloom.stats(),
        "bloom_sample_hit": bloom.might_contain(sample_host),
        "homoglyph_report": homoglyph,
        "property_suite": {
            "passed_laws": prop_summary.passed_laws,
            "total_laws": prop_summary.total_laws,
            "cases_checked": prop_summary.total_cases_checked,
        },
        "spec_vectors": {
            "passed": vec_summary.passed_vectors,
            "total": vec_summary.total_vectors,
        },
        "dfa_minimization": minimized.stats,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}
