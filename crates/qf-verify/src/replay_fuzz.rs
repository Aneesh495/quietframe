use qf_compiler::{compile_lists, CompiledPolicy};
use qf_core::{PolicyConfigV1, QfResult};
use qf_lists::{default_builtin_lists, ListStore};
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayFuzzReport {
    pub qfir_mutations_tested: usize,
    pub qfir_mutations_rejected: usize,
    pub store_corruptions_tested: usize,
    pub store_lkg_recoveries: usize,
    pub passed: bool,
}

/// Fuzz-tests `QFIR0001` binary decoding and `ListStore` on-disk cache corruption across
/// deterministic byte mutations, verifying zero panics and 100% safe rejection or LKG recovery.
pub fn run_ir_and_store_corruption_fuzz(seed: u64, mutations: usize) -> QfResult<ReplayFuzzReport> {
    let cfg = PolicyConfigV1::default();
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let now = 1_765_000_100u64;
    let (policy, _) = compile_lists(&refs, vec![], &cfg, now)?;
    let valid_bytes = policy.to_qfir_bytes()?;

    let mut qfir_rejected = 0usize;
    let mut prng = seed;
    for i in 0..mutations {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut mutated = valid_bytes.clone();
        if i % 3 == 0 {
            let cut = (prng as usize) % valid_bytes.len().max(1);
            mutated.truncate(cut);
        } else {
            let pos = (prng as usize) % valid_bytes.len().max(1);
            mutated[pos] ^= 0x5a;
        }
        if CompiledPolicy::from_qfir_bytes(&mutated).is_err() {
            qfir_rejected += 1;
        }
    }

    let dir = std::env::temp_dir().join(format!("qf_replay_fuzz_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut store = ListStore::open_or_init(
        &dir,
        cfg,
        vec![bundle.trust_anchor],
        bundle.packages,
        now,
    )?;

    let store_corruptions = 6usize;
    let mut lkg_recoveries = 0usize;
    for k in 0..store_corruptions {
        let payload = match k % 3 {
            0 => "{truncated",
            1 => "{\"schema_version\":99}",
            _ => "corrupt-non-json-bytes",
        };
        let _ = fs::write(dir.join("active").join("snapshot.json"), payload);
        let outcome = store.reload_from_disk_or_recover(now);
        if outcome.rolled_back_to_lkg && store.active_revision() == 1 {
            lkg_recoveries += 1;
        }
    }
    let _ = fs::remove_dir_all(&dir);

    let passed = qfir_rejected == mutations && lkg_recoveries == store_corruptions;
    Ok(ReplayFuzzReport {
        qfir_mutations_tested: mutations,
        qfir_mutations_rejected: qfir_rejected,
        store_corruptions_tested: store_corruptions,
        store_lkg_recoveries: lkg_recoveries,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_rejects_all_mutated_qfir_and_recovers_lkg_every_time() {
        let rep = run_ir_and_store_corruption_fuzz(20261214, 64).expect("fuzz");
        assert!(rep.passed);
        assert_eq!(rep.qfir_mutations_rejected, 64);
        assert_eq!(rep.store_lkg_recoveries, 6);
    }
}
