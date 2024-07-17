use qf_compiler::ir::CompiledPolicy;
use qf_core::crypto::sha256_hex;
use qf_core::{QfError, QfResult};
use qf_lab::replay::{run_site_owner_breakage_replay, BreakageReplayReport};
use serde::{Deserialize, Serialize};

/// Verification summary proving determinism and telemetry hygiene across repeated breakage replays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayDeterminismReport {
    pub policy_sha256: String,
    pub run_one_digest: String,
    pub run_two_digest: String,
    pub check_count: usize,
    pub deterministic_byte_for_byte: bool,
    pub cosmetic_byte_separation_ok: bool,
    pub allowlist_recovery_ok: bool,
    pub passed: bool,
}

/// Runs `run_site_owner_breakage_replay` twice independently against the same `CompiledPolicy`
/// and timestamp, verifying byte-for-byte identical canonical digests, strict cosmetic vs
/// network byte separation, and successful temporary allowlist recovery.
pub fn verify_deterministic_replay_equivalence(
    policy: &CompiledPolicy,
    base_origin: &str,
    now_unix: u64,
) -> QfResult<ReplayDeterminismReport> {
    let r1: BreakageReplayReport =
        run_site_owner_breakage_replay(policy, base_origin, now_unix)?;
    let r2: BreakageReplayReport =
        run_site_owner_breakage_replay(policy, base_origin, now_unix)?;

    let b1 = serde_json::to_vec(&r1)
        .map_err(|e| QfError::verification_failed(format!("serialize replay 1: {e}")))?;
    let b2 = serde_json::to_vec(&r2)
        .map_err(|e| QfError::verification_failed(format!("serialize replay 2: {e}")))?;

    let d1 = sha256_hex(&b1);
    let d2 = sha256_hex(&b2);
    let deterministic_byte_for_byte = d1 == d2 && r1 == r2;

    let cosmetic_byte_separation_ok = r1.cosmetic_never_counted_as_bytes
        && r1
            .checks
            .iter()
            .filter(|c| c.cosmetic_hidden_count > 0)
            .all(|c| c.network_bytes_saved == 0);

    let allowlist_recovery_ok = r1.allowlist_recovery.passed && r2.allowlist_recovery.passed;
    let passed = deterministic_byte_for_byte
        && cosmetic_byte_separation_ok
        && allowlist_recovery_ok
        && r1.passed;

    if !deterministic_byte_for_byte {
        return Err(QfError::verification_failed(format!(
            "breakage replay nondeterministic across identical runs: {d1} != {d2}"
        )));
    }
    if !cosmetic_byte_separation_ok {
        return Err(QfError::verification_failed(
            "cosmetic element hides reported nonzero network bytes",
        ));
    }

    Ok(ReplayDeterminismReport {
        policy_sha256: policy.policy_sha256.clone(),
        run_one_digest: d1,
        run_two_digest: d2,
        check_count: r1.checks.len(),
        deterministic_byte_for_byte,
        cosmetic_byte_separation_ok,
        allowlist_recovery_ok,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn proves_byte_for_byte_determinism_on_breakage_replay() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let report = verify_deterministic_replay_equivalence(
            &policy,
            "http://127.0.0.1:8790",
            BUILTIN_ISSUED_UNIX + 10,
        )
        .expect("replay determinism");
        assert!(report.passed);
        assert_eq!(report.run_one_digest, report.run_two_digest);
    }
}
