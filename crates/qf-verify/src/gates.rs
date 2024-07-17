use crate::bench::{run_benchmark_and_baseline, BenchmarkReport};
use qf_adapters::{build_platform_media_matrix, PlatformMediaMatrix};
use qf_compiler::{compile_lists, evaluate_request};
use qf_core::crypto::{sha256_hex, SigningKeyMaterial};
use qf_core::{
    DecisionTrace, PolicyCategory, PolicyConfigV1, QfError, QfResult, RequestContext, ResourceType,
};
use qf_dns::packet::{build_query, DnsMessage, RecordType, ResponseCode};
use qf_dns::{
    DnsAction, DnsBlockMode, DnsDecision, DnsPolicyEngine, DnsServerConfig, DnsServerHandle,
};
use qf_lab::{run_site_owner_breakage_replay, BreakageReplayReport};
use qf_lists::{
    default_builtin_lists, ListManifestV1, ListStore, SignedListPackage, TrustAnchor,
    UpdateFailureKind,
};
use qf_reference::{run_g01_differential_suite, DifferentialReport};
use qf_reputation::{
    default_inert_reputation_feed, evaluate_protective_warning, DecisionOutcome, PrivacySettings,
    ProtectiveEvalInput,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct G03DnsReport {
    pub schema_version: u32,
    pub blocked_host_decision: DnsDecision,
    pub shared_host_decision: DnsDecision,
    pub ttl_clamped_ok: bool,
    pub clock_skew_eviction_ok: bool,
    pub concurrent_queries_sent: usize,
    pub concurrent_queries_succeeded: usize,
    pub dropped_during_reload: usize,
    pub policy_reloads_observed: u64,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct G04ListRecoveryReport {
    pub schema_version: u32,
    pub initial_revision: u64,
    pub expired_rejected_preserved_policy: bool,
    pub bad_signature_rejected_preserved_policy: bool,
    pub partial_update_rejected_preserved_policy: bool,
    pub corrupt_cache_recovered_lkg: bool,
    pub attribution_rule_before: Option<String>,
    pub attribution_rule_after_failures: Option<String>,
    pub attribution_stable: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampledDecisionEvidence {
    pub request: RequestContext,
    pub trace: DecisionTrace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceManifest {
    pub schema_version: u32,
    pub source_git_revision: String,
    pub generated_at_unix: u64,
    pub config_sha256: String,
    pub list_digests: BTreeMap<String, String>,
    pub artifact_sha256: BTreeMap<String, String>,
}

/// Runs the full local Rust acceptance campaign (G01, G03, G04, G05, Lab Replay, Reputation, Matrix)
/// and writes a SHA-256 manifest to `out_dir`.
pub async fn run_acceptance_campaign(
    out_dir: &Path,
    source_git_revision: &str,
) -> QfResult<AcceptanceManifest> {
    fs::create_dir_all(out_dir)
        .map_err(|e| QfError::atomic_io(format!("create acceptance out_dir: {e}")))?;

    let cfg = PolicyConfigV1::default();
    let now = 1_765_000_100u64;
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], &cfg, now)?;

    // G01 Differential Compiler vs Independent Reference Interpreter (500,000+ pairs)
    let g01: DifferentialReport = run_g01_differential_suite(20261214, 250, 2000, 180)?;

    // Sampled decisions for independent recomputation by `qf-verify`
    let sample_requests = vec![
        RequestContext {
            request_url: "https://adserv.qf.test/banner.png".to_string(),
            initiator_url: Some("https://news.qf.test/".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".to_string(),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://shared-media.qf.test/media/feature.mp4".to_string(),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://auth.qf.test/oauth/callback".to_string(),
            initiator_url: Some("https://news.qf.test/".to_string()),
            frame_ancestors: vec![],
            resource_type: ResourceType::XmlHttpRequest,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
    ];
    let mut sampled_decisions = Vec::new();
    for req in sample_requests {
        let trace = evaluate_request(&policy, &req)?;
        sampled_decisions.push(SampledDecisionEvidence { request: req, trace });
    }

    // G03 DNS Policy Service checks (shared-host, TTL/skew, concurrent resolver reload)
    let g03 = run_g03_dns_check(&policy, &cfg, now).await?;

    // G04 List integrity, corruption, partial update, expiration, and LKG rollback
    let g04 = run_g04_recovery_check(&cfg, now)?;

    // G05 Metrics & simple baseline comparison
    let g05: BenchmarkReport = run_benchmark_and_baseline()?;

    // Breakage Lab replay (strict network vs cosmetic separation + allowlist recovery)
    let replay: BreakageReplayReport =
        run_site_owner_breakage_replay(&policy, "http://127.0.0.1:8790", now)?;

    // Protective warning inert fixture check
    let rep_feed = default_inert_reputation_feed()?;
    let rep_dec = evaluate_protective_warning(
        &rep_feed,
        &PrivacySettings {
            protective_warning_opt_in: true,
            telemetry_enabled: false,
            keep_query_details_private: true,
        },
        &ProtectiveEvalInput {
            target_url: "https://malvertising-sim.qf.test/redirect?secret=42".to_string(),
            redirect_chain: vec!["https://news.qf.test".into(), "https://ad.qf.test".into()],
            resource_type: ResourceType::Document,
            timestamp_unix: now,
        },
    )?;
    if rep_dec.outcome != DecisionOutcome::WarnInterstitial {
        return Err(QfError::verification_failed(
            "protective warning check failed on inert fixture",
        ));
    }

    let matrix: PlatformMediaMatrix = build_platform_media_matrix(false);

    let mut artifact_sha256 = BTreeMap::new();
    write_json_and_hash(out_dir, "g01_differential.json", &g01, &mut artifact_sha256)?;
    write_json_and_hash(
        out_dir,
        "g01_sampled_decisions.json",
        &sampled_decisions,
        &mut artifact_sha256,
    )?;
    write_json_and_hash(out_dir, "g03_dns_report.json", &g03, &mut artifact_sha256)?;
    write_json_and_hash(
        out_dir,
        "g04_list_recovery.json",
        &g04,
        &mut artifact_sha256,
    )?;
    write_json_and_hash(
        out_dir,
        "g05_metrics_baseline.json",
        &g05,
        &mut artifact_sha256,
    )?;
    write_json_and_hash(
        out_dir,
        "lab_breakage_replay.json",
        &replay,
        &mut artifact_sha256,
    )?;
    write_json_and_hash(
        out_dir,
        "protective_warning_check.json",
        &rep_dec,
        &mut artifact_sha256,
    )?;
    write_json_and_hash(
        out_dir,
        "platform_media_matrix.json",
        &matrix,
        &mut artifact_sha256,
    )?;

    let mut list_digests = BTreeMap::new();
    for pkg in &bundle.packages {
        list_digests.insert(
            pkg.manifest.list_id.clone(),
            pkg.manifest.content_sha256.clone(),
        );
    }

    let cfg_bytes = serde_json::to_vec(&cfg).unwrap_or_default();
    let manifest = AcceptanceManifest {
        schema_version: 1,
        source_git_revision: source_git_revision.to_string(),
        generated_at_unix: now,
        config_sha256: sha256_hex(&cfg_bytes),
        list_digests,
        artifact_sha256,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| QfError::atomic_io(format!("serialize acceptance manifest: {e}")))?;
    fs::write(out_dir.join("acceptance_manifest.json"), manifest_bytes)
        .map_err(|e| QfError::atomic_io(format!("write acceptance manifest: {e}")))?;

    Ok(manifest)
}

async fn run_g03_dns_check(
    policy: &qf_compiler::CompiledPolicy,
    cfg: &PolicyConfigV1,
    now: u64,
) -> QfResult<G03DnsReport> {
    let mut engine = DnsPolicyEngine::new(policy.clone(), cfg, DnsBlockMode::NxDomain, 60);
    let blocked_host_decision = engine.evaluate_host("beacon.qf.test", now);
    let shared_host_decision = engine.evaluate_host("shared-media.qf.test", now);

    // Check TTL clamping and skew eviction
    let mut cache = engine.cache().clone();
    cache.insert("skew.qf.test", false, policy.policy_sha256.as_str(), now, 99999, true, "allow".into());
    let entry = cache.get("skew.qf.test", now + 10, &policy.policy_sha256);
    let ttl_clamped_ok = entry
        .as_ref()
        .map(|e| e.ttl_secs == cfg.dns_max_ttl_secs)
        .unwrap_or(false);
    let skew_evicted = cache.get("skew.qf.test", now - 500, &policy.policy_sha256).is_none();

    let server = DnsServerHandle::start(policy.clone(), cfg, DnsServerConfig::default()).await?;
    let total_queries = 40usize;
    let mut tasks = Vec::with_capacity(total_queries);
    for i in 0..total_queries {
        let addr = server.udp_addr;
        tasks.push(tokio::spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.ok()?;
            let host = if i % 2 == 0 {
                "beacon.qf.test"
            } else {
                "shared-media.qf.test"
            };
            let wire = build_query(500 + i as u16, host, RecordType::A)
                .to_wire()
                .ok()?;
            sock.send_to(&wire, addr).await.ok()?;
            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                sock.recv_from(&mut buf),
            )
            .await
            .ok()?
            .ok()?;
            let msg = DnsMessage::from_wire(&buf[..n]).ok()?;
            Some((i, msg.header.rcode))
        }));
    }

    server.reload_policy(policy.clone());

    let mut succeeded = 0usize;
    for t in tasks {
        if let Ok(Some((i, rcode))) = t.await {
            let expected = if i % 2 == 0 {
                ResponseCode::NameError
            } else {
                ResponseCode::NoError
            };
            if rcode == expected {
                succeeded += 1;
            }
        }
    }

    let stats = server.stats();
    server.shutdown();

    let dropped_during_reload = total_queries.saturating_sub(succeeded);
    let passed = blocked_host_decision.action == DnsAction::BlockHost
        && shared_host_decision.action == DnsAction::AllowHost
        && shared_host_decision
            .shared_host_limitation
            .has_path_level_rules_for_host
        && !shared_host_decision
            .shared_host_limitation
            .dns_can_differentiate_paths
        && ttl_clamped_ok
        && skew_evicted
        && dropped_during_reload == 0
        && stats.policy_reloads >= 1;

    Ok(G03DnsReport {
        schema_version: 1,
        blocked_host_decision,
        shared_host_decision,
        ttl_clamped_ok,
        clock_skew_eviction_ok: skew_evicted,
        concurrent_queries_sent: total_queries,
        concurrent_queries_succeeded: succeeded,
        dropped_during_reload,
        policy_reloads_observed: stats.policy_reloads,
        passed,
    })
}

fn run_g04_recovery_check(cfg: &PolicyConfigV1, now: u64) -> QfResult<G04ListRecoveryReport> {
    static G04_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = G04_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("qf_g04_verify_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&dir);

    let good_key = SigningKeyMaterial::from_seed_bytes(&[0x33u8; 32])?;
    let bad_key = SigningKeyMaterial::from_seed_bytes(&[0x77u8; 32])?;
    let anchor = TrustAnchor {
        key_id: "g04-key".to_string(),
        public_key_hex: good_key.public_key_hex().to_string(),
        owner: "Quietframe G04".to_string(),
    };

    let mk_pkg = |k: &SigningKeyMaterial, ver: &str, exp: u64, raw: &str| {
        let m = ListManifestV1 {
            schema_version: 1,
            list_id: "g04-ads".to_string(),
            title: "G04 Ads".to_string(),
            version: ver.to_string(),
            license: "MIT".to_string(),
            category: PolicyCategory::Ads,
            priority_order: 10,
            issued_at_unix: now - 100,
            expires_at_unix: exp,
            content_sha256: String::new(),
            signer_key_id: "g04-key".to_string(),
            signature_ed25519: String::new(),
            pinned_baseline: ver == "1.0.0",
            rule_count: raw.lines().count(),
        };
        SignedListPackage::create_signed(m, raw.to_string(), k)
    };

    let base = mk_pkg(&good_key, "1.0.0", now + 3600, "||adserv.qf.test^\n")?;
    let mut store = ListStore::open_or_init(&dir, cfg.clone(), vec![anchor], vec![base], now)?;
    let init_rev = store.active_revision();

    let eval_attribution = |s: &ListStore| -> Option<String> {
        let refs = s.active_packages();
        let (pol, _) = compile_lists(&refs, vec![], cfg, now).ok()?;
        let tr = evaluate_request(
            &pol,
            &RequestContext {
                request_url: "https://adserv.qf.test/banner.png".to_string(),
                initiator_url: Some("https://news.qf.test/".to_string()),
                frame_ancestors: vec![],
                resource_type: ResourceType::Image,
                timestamp_unix: now,
                is_protective_opt_in: false,
            },
        )
        .ok()?;
        tr.rule_id
    };

    let attr_before = eval_attribution(&store);

    // 1. Expired metadata
    let exp_pkg = mk_pkg(&good_key, "1.1.0", now - 10, "||changed.qf.test^\n")?;
    let exp_out = store.apply_update(vec![exp_pkg], now, false);

    // 2. Signature error
    let sig_pkg = mk_pkg(&bad_key, "1.2.0", now + 3600, "||changed.qf.test^\n")?;
    let sig_out = store.apply_update(vec![sig_pkg], now, false);

    // 3. Partial mid-write interruption
    let part_pkg = mk_pkg(&good_key, "1.3.0", now + 3600, "||changed.qf.test^\n")?;
    let part_out = store.apply_update(vec![part_pkg], now, true);

    // 4. Corrupt active cache recovery -> LKG
    fs::write(dir.join("active").join("snapshot.json"), "{corrupt_bytes")
        .map_err(|e| QfError::atomic_io(format!("corrupt test cache: {e}")))?;
    let rec_out = store.reload_from_disk_or_recover(now);

    let attr_after = eval_attribution(&store);
    let _ = fs::remove_dir_all(&dir);

    let expired_ok = !exp_out.accepted
        && exp_out.preserved_active_policy
        && exp_out.failure_kind == Some(UpdateFailureKind::ExpiredMetadata);
    let sig_ok = !sig_out.accepted
        && sig_out.preserved_active_policy
        && sig_out.failure_kind == Some(UpdateFailureKind::SignatureError);
    let part_ok = !part_out.accepted
        && part_out.preserved_active_policy
        && part_out.failure_kind == Some(UpdateFailureKind::PartialUpdateInterrupted);
    let corrupt_ok = rec_out.rolled_back_to_lkg && store.active_revision() == init_rev;
    let attr_stable = attr_before.is_some() && attr_before == attr_after;

    let passed = expired_ok && sig_ok && part_ok && corrupt_ok && attr_stable;

    Ok(G04ListRecoveryReport {
        schema_version: 1,
        initial_revision: init_rev,
        expired_rejected_preserved_policy: expired_ok,
        bad_signature_rejected_preserved_policy: sig_ok,
        partial_update_rejected_preserved_policy: part_ok,
        corrupt_cache_recovered_lkg: corrupt_ok,
        attribution_rule_before: attr_before,
        attribution_rule_after_failures: attr_after,
        attribution_stable: attr_stable,
        passed,
    })
}

fn write_json_and_hash<T: Serialize>(
    dir: &Path,
    filename: &str,
    value: &T,
    hashes: &mut BTreeMap<String, String>,
) -> QfResult<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| QfError::atomic_io(format!("serialize {filename}: {e}")))?;
    let sha = sha256_hex(&bytes);
    fs::write(dir.join(filename), bytes)
        .map_err(|e| QfError::atomic_io(format!("write {filename}: {e}")))?;
    hashes.insert(filename.to_string(), sha);
    Ok(())
}
