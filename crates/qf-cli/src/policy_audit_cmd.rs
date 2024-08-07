use qf_compiler::compile_lists;
use qf_core::crypto::SigningKeyMaterial;
use qf_core::{PolicyConfigV1, QfError, QfResult};
use qf_dialect::abp_extended_modifiers::dialect_modifier_matrix;
use qf_dialect::hosts_converter::{convert_to_hosts_format, TargetHostsFormat};
use qf_lab::ws_beacon_trap::run_ws_and_beacon_trap_suite;
use qf_lists::default_builtin_lists;
use qf_reference::fuzz_oracle::run_seeded_fuzz_oracle;
use qf_verify::bench::run_benchmark_and_baseline;
use qf_verify::bench_stats::analyze_g05_significance;
use qf_verify::bundle_signer::sign_acceptance_bundle;
use std::path::Path;

/// Runs seeded property fuzz differential verification comparing compiler vs reference interpreter.
pub fn cmd_fuzz_oracle(seed: u64, trials: usize, requests_per_trial: usize) -> QfResult<()> {
    let report = run_seeded_fuzz_oracle(seed, trials, requests_per_trial)?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if !report.passed {
        return Err(QfError::verification_failed("fuzz oracle reported mismatches"));
    }
    Ok(())
}

/// Prints the canonical filter modifier compatibility table + hosts conversion statistics.
pub fn cmd_dialect_compat() -> QfResult<()> {
    let matrix = dialect_modifier_matrix();
    let sample_hosts = convert_to_hosts_format(
        "||tracker.qf.test^\n||beacon.qf.test^\n",
        TargetHostsFormat::RpzCnameNxDomain,
        "BuiltinSample",
    );
    let out = serde_json::json!({
        "modifier_matrix": matrix,
        "sample_rpz_conversion": sample_hosts.stats,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

/// Runs Gate G05 statistical significance evaluation + beacon/WebSocket lab verification.
pub fn cmd_bench_stats(cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    let bench = run_benchmark_and_baseline()?;
    let significance = analyze_g05_significance(&bench, 1_000_000);

    let builtin = default_builtin_lists()?;
    let refs: Vec<&_> = builtin.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;
    let beacons = run_ws_and_beacon_trap_suite(&policy, now)?;
    if !beacons.all_passed {
        return Err(QfError::verification_failed("beacon/WebSocket suite failed"));
    }

    let out = serde_json::json!({
        "g05_significance": significance,
        "beacon_ws_suite": beacons,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

/// Generates an Ed25519 offline signature receipt over an acceptance bundle manifest.
pub fn cmd_sign_bundle(bundle_dir: &Path, now: u64) -> QfResult<()> {
    // Deterministic local audit key derived cleanly for reproducible verification receipts.
    let key = SigningKeyMaterial::from_seed_bytes(&[0x71u8; 32])?;
    let receipt = sign_acceptance_bundle(bundle_dir, &key, now)?;
    println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
    Ok(())
}
