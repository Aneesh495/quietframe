use clap::{Parser, Subcommand};
mod commands_ext;
mod diagnostics_cmd;
mod export_cmd;
mod output_fmt;
mod policy_audit_cmd;
mod telemetry_cmd;
use qf_adapters::{
    build_platform_media_matrix, package_directory_to_zip, translate_to_chromium_dnr,
    translate_to_firefox_bundle, translate_to_safari_cb, PackageManifest,
};
use qf_compiler::{compile_lists, evaluate_request};
use qf_core::{
    OverrideScope, PolicyCategory, PolicyConfigV1, QfError, QfResult, RequestContext, ResourceType,
};
use qf_dns::packet::{build_query, DnsMessage, RecordType};
use qf_dns::{DnsBlockMode, DnsPolicyEngine, DnsServerConfig, DnsServerHandle};
use qf_lab::start_lab_server;
use qf_lists::{default_builtin_lists, ListStore};
use qf_reputation::{
    default_inert_reputation_feed, evaluate_protective_warning, PrivacySettings,
    ProtectiveEvalInput,
};
use qf_verify::{
    run_acceptance_campaign, run_benchmark_and_baseline, run_semantic_negative_controls,
    verify_acceptance_bundle,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

#[derive(Parser)]
#[command(
    name = "quietframe",
    version,
    about = "Quietframe cross-platform ad/tracker policy compiler, DNS service, and breakage lab"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify environment prerequisites, builtin list signatures, and platform status.
    Doctor,
    /// Compile active or custom filter lists into QFIR0001 and browser adapter payloads.
    Compile {
        #[arg(long, default_value = "evidence/compile_out")]
        out_dir: PathBuf,
    },
    /// Evaluate a single request URL against the compiled policy and print DecisionTrace.
    Eval {
        #[arg(long)]
        url: String,
        #[arg(long)]
        initiator: Option<String>,
        #[arg(long, default_value = "image")]
        resource_type: String,
        #[arg(long)]
        protective: bool,
    },
    /// Inspect signed builtin list manifests or explain DNS host policy.
    DnsExplain {
        #[arg(long, default_value = "shared-media.qf.test")]
        host: String,
    },
    /// Run local RFC 1035 DNS policy daemon until Ctrl+C.
    DnsServe {
        #[arg(long, default_value = "127.0.0.1:5353")]
        listen: String,
    },
    /// Start the local breakage laboratory HTTP server and Web Console.
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8790)]
        port: u16,
        #[arg(long, default_value = "web")]
        web_dir: PathBuf,
        #[arg(long, default_value = ".tmp/qf_store")]
        store_dir: PathBuf,
    },
    /// Run the shared-host video+ad demonstration comparing DNS vs Browser and temporary allowlist.
    DemoSharedVideo {
        #[arg(long, default_value = "evidence/shared_video_demo")]
        out_dir: PathBuf,
    },
    /// Run Gate G05 performance benchmark and simple baseline comparison.
    Bench {
        #[arg(long, default_value = "evidence/bench_report.json")]
        out: PathBuf,
    },
    /// Run acceptance campaign (G01, G03, G04, G05, Lab Replay) and write SHA-256 manifest.
    Acceptance {
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        out_dir: PathBuf,
    },
    /// Independently verify an acceptance bundle against SHA-256 manifest and domain invariants.
    Verify {
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        bundle: PathBuf,
        #[arg(long, default_value = "evidence/verification_report.json")]
        out: PathBuf,
    },
    /// Run semantic negative controls against an acceptance bundle and prove every one is rejected.
    NegControls {
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        bundle: PathBuf,
        #[arg(long, default_value = "evidence/neg_controls_report.json")]
        out: PathBuf,
    },
    /// Compile rulesets into extension directories and build distributable archives.
    Package {
        #[arg(long, default_value = "dist_pkg")]
        out_dir: PathBuf,
    },
    /// Lint a filter list file for broad wildcards, redundancy, and safety issues.
    Lint {
        #[arg(long)]
        file: PathBuf,
    },
    /// Display compilation target budget plan and memory footprint breakdown.
    Plan,
    /// Export safe RPZ zone and hosts files (skipping shared-host and excepted domains).
    RpzExport {
        #[arg(long, default_value = "evidence/rpz")]
        out_dir: PathBuf,
    },
    /// Audit synthetic lab fixtures for accessibility landmarks and cosmetic isolation.
    A11yCheck,
    /// Profile multi-site synthetic workloads with Welford and histogram telemetry.
    ProfileLab,
    /// Run concurrent policy reload and DNS availability soak check.
    Soak,
    /// Run DNS wire and QFIR/ListStore corruption fuzz checks.
    Fuzz,
    /// Simulate installing a temporary site override on a specific request.
    WhatIf {
        #[arg(long)]
        url: String,
        #[arg(long)]
        initiator: Option<String>,
        #[arg(long)]
        allow_host: String,
    },
    /// Render verified Markdown results summary from an acceptance bundle.
    RenderResults {
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        bundle: PathBuf,
        #[arg(long, default_value = "docs/results.md")]
        out: PathBuf,
    },
    /// Export standalone HTML breakage and accessibility lab report.
    HtmlReport {
        #[arg(long, default_value = "evidence/lab_report.html")]
        out: PathBuf,
    },
    /// Generate Safari Content Blocker Info.plist, Entitlements, and Swift template.
    SafariScaffold {
        #[arg(long, default_value = "extensions/safari/xcode_template")]
        out_dir: PathBuf,
    },
    /// Generate and verify SHA-256 Merkle inclusion proofs across signed lists.
    MerkleProve,
    /// Run rule coalescing and Chromium MV3 DNR optimization report.
    DnrOpt,
    /// Evaluate synthetic VAST/VMAP video ad pod vs stitched stream boundary.
    VastSim,
    /// Export and audit a HAR 1.2 replay archive with query redaction.
    HarExport {
        #[arg(long, default_value = "evidence/lab_replay.har")]
        out: PathBuf,
    },
    /// Run diagnostics suite (Bloom pre-screener, homoglyph DB, property laws, spec vectors, DFA minimizer).
    DiagnosticsSuite {
        #[arg(long, default_value = "malvertising-sim.qf.test")]
        host: String,
    },
    /// Report cross-platform translation parity across Chromium, Firefox, and Safari.
    AdapterParity,
    /// Analyze static rule shadowing across compiled filter lists.
    ShadowReport,
    /// Compare default, strict protective, and temporary allowlist outcomes on lab scenarios.
    ScenarioMatrix,
    /// Audit acceptance bundle artifact completeness and gate traceability.
    CoverageAudit {
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        bundle: PathBuf,
    },
    /// Run seeded fuzz oracle verifying compiler vs reference equivalence.
    FuzzOracle {
        #[arg(long, default_value_t = 1365000100)]
        seed: u64,
        #[arg(long, default_value_t = 40)]
        trials: usize,
        #[arg(long, default_value_t = 100)]
        requests_per_trial: usize,
    },
    /// Display filter modifier compatibility matrix and RPZ conversion metrics.
    DialectCompat,
    /// Evaluate G05 statistical significance and WebSocket/beacon trap suites.
    BenchStats,
    /// Sign an existing acceptance bundle manifest with Ed25519 receipt.
    SignBundle {
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        bundle: PathBuf,
    },
    /// Run 32-state precedence proof and synthetic lab CSP isolation check.
    PrecedenceProof,
    /// Validate compiled Chromium MV3 DNR rules against schema and RE2 constraints.
    DnrValidate,
    /// Display IXFR/AXFR DNS zone snapshot journal from builtin whole-host rules.
    ZoneJournal,
    /// Compare two acceptance bundles to detect accuracy or throughput regressions.
    RegressionAudit {
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        baseline: PathBuf,
        #[arg(long, default_value = "evidence/acceptance_bundle")]
        candidate: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = dispatch(cli).await {
        eprintln!("quietframe error: {err}");
        std::process::exit(1);
    }
}

async fn dispatch(cli: Cli) -> QfResult<()> {
    let now = current_unix();
    let cfg = PolicyConfigV1::default();

    match cli.command {
        Commands::Doctor => {
            let bundle = default_builtin_lists()?;
            for pkg in &bundle.packages {
                pkg.verify(&[bundle.trust_anchor.clone()], now)?;
            }
            let xcode_ok = Command::new("xcrun")
                .args(["--find", "safari-web-extension-converter"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            let matrix = build_platform_media_matrix(xcode_ok);
            let out = serde_json::json!({
                "status": "ok",
                "config_schema_version": cfg.schema_version,
                "builtin_lists_verified": bundle.packages.len(),
                "safari_xcode_converter_available": xcode_ok,
                "matrix_entries": matrix.entries.len(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            Ok(())
        }
        Commands::Compile { out_dir } => {
            fs::create_dir_all(&out_dir)
                .map_err(|e| QfError::atomic_io(format!("create compile out_dir: {e}")))?;
            let bundle = default_builtin_lists()?;
            let refs: Vec<&_> = bundle.packages.iter().collect();
            let (policy, report) = compile_lists(&refs, vec![], &cfg, now)?;
            let qfir = policy.to_qfir_bytes()?;
            fs::write(out_dir.join("policy.qfir"), qfir)
                .map_err(|e| QfError::atomic_io(format!("write policy.qfir: {e}")))?;
            let dnr = translate_to_chromium_dnr(&policy, &cfg);
            let ff = translate_to_firefox_bundle(&policy, &cfg);
            let safari = translate_to_safari_cb(&policy, &cfg, false);
            write_pretty(&out_dir.join("compile_report.json"), &report)?;
            write_pretty(&out_dir.join("chromium_dnr_rules.json"), &dnr.static_rules)?;
            write_pretty(&out_dir.join("firefox_bundle.json"), &ff)?;
            write_pretty(&out_dir.join("safari_content_blocker.json"), &safari.rules)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        Commands::Eval {
            url,
            initiator,
            resource_type,
            protective,
        } => {
            let rt = ResourceType::from_keyword(&resource_type)
                .ok_or_else(|| QfError::config_invalid(format!("unknown resource type '{resource_type}'")))?;
            let bundle = default_builtin_lists()?;
            let refs: Vec<&_> = bundle.packages.iter().collect();
            let (policy, _) = compile_lists(&refs, vec![], &cfg, now)?;
            let req = RequestContext {
                request_url: url.clone(),
                initiator_url: initiator,
                frame_ancestors: vec![],
                resource_type: rt,
                timestamp_unix: now,
                is_protective_opt_in: protective,
            };
            let trace = evaluate_request(&policy, &req)?;
            if protective {
                let feed = default_inert_reputation_feed()?;
                let rep = evaluate_protective_warning(
                    &feed,
                    &PrivacySettings {
                        protective_warning_opt_in: true,
                        telemetry_enabled: false,
                        keep_query_details_private: true,
                    },
                    &ProtectiveEvalInput {
                        target_url: url,
                        redirect_chain: vec![],
                        resource_type: rt,
                        timestamp_unix: now,
                    },
                )?;
                let combined = serde_json::json!({ "policy_trace": trace, "protective_decision": rep });
                println!("{}", serde_json::to_string_pretty(&combined).unwrap());
            } else {
                println!("{}", serde_json::to_string_pretty(&trace).unwrap());
            }
            Ok(())
        }
        Commands::DnsExplain { host } => {
            let bundle = default_builtin_lists()?;
            let refs: Vec<&_> = bundle.packages.iter().collect();
            let (policy, _) = compile_lists(&refs, vec![], &cfg, now)?;
            let mut engine = DnsPolicyEngine::new(policy, &cfg, DnsBlockMode::NxDomain, 60);
            let dec = engine.evaluate_host(&host, now);
            println!("{}", serde_json::to_string_pretty(&dec).unwrap());
            Ok(())
        }
        Commands::DnsServe { listen } => {
            let bundle = default_builtin_lists()?;
            let refs: Vec<&_> = bundle.packages.iter().collect();
            let (policy, _) = compile_lists(&refs, vec![], &cfg, now)?;
            let mut dcfg = DnsServerConfig::default();
            dcfg.listen_addr = listen;
            let handle = DnsServerHandle::start(policy, &cfg, dcfg).await?;
            println!("Quietframe DNS policy service listening on UDP {} / TCP {}", handle.udp_addr, handle.tcp_addr);
            tokio::signal::ctrl_c()
                .await
                .map_err(|e| QfError::atomic_io(format!("ctrl_c error: {e}")))?;
            handle.shutdown();
            Ok(())
        }
        Commands::Serve {
            host,
            port,
            web_dir,
            store_dir,
        } => {
            let addr = format!("{host}:{port}");
            let handle = start_lab_server(&addr, store_dir, Some(web_dir)).await?;
            println!("Quietframe Lab and Policy Console running on http://{}", handle.addr);
            tokio::signal::ctrl_c()
                .await
                .map_err(|e| QfError::atomic_io(format!("ctrl_c error: {e}")))?;
            handle.shutdown();
            Ok(())
        }
        Commands::DemoSharedVideo { out_dir } => {
            run_shared_video_demo(&out_dir, &cfg, now).await
        }
        Commands::Bench { out } => {
            if let Some(p) = out.parent() {
                fs::create_dir_all(p)
                    .map_err(|e| QfError::atomic_io(format!("create bench parent dir: {e}")))?;
            }
            let report = run_benchmark_and_baseline()?;
            write_pretty(&out, &report)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        Commands::Acceptance { out_dir } => {
            let rev = current_git_sha();
            let manifest = run_acceptance_campaign(&out_dir, &rev).await?;
            println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
            Ok(())
        }
        Commands::Verify { bundle, out } => {
            if let Some(p) = out.parent() {
                fs::create_dir_all(p)
                    .map_err(|e| QfError::atomic_io(format!("create verify parent dir: {e}")))?;
            }
            let report = verify_acceptance_bundle(&bundle)?;
            write_pretty(&out, &report)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        Commands::NegControls { bundle, out } => {
            if let Some(p) = out.parent() {
                fs::create_dir_all(p)
                    .map_err(|e| QfError::atomic_io(format!("create neg-controls parent dir: {e}")))?;
            }
            let report = run_semantic_negative_controls(&bundle)?;
            write_pretty(&out, &report)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        Commands::Package { out_dir } => package_extensions(&out_dir, &cfg, now),
        Commands::Lint { file } => commands_ext::cmd_lint_file(&file),
        Commands::Plan => commands_ext::cmd_plan(&cfg, now),
        Commands::RpzExport { out_dir } => commands_ext::cmd_rpz_export(&out_dir, &cfg, now),
        Commands::A11yCheck => commands_ext::cmd_a11y_check(&cfg, now),
        Commands::ProfileLab => commands_ext::cmd_profile_lab(&cfg, now),
        Commands::Soak => commands_ext::cmd_soak().await,
        Commands::Fuzz => commands_ext::cmd_fuzz_checks(),
        Commands::WhatIf {
            url,
            initiator,
            allow_host,
        } => commands_ext::cmd_what_if(&url, initiator.as_deref(), &allow_host, &cfg, now),
        Commands::RenderResults { bundle, out } => commands_ext::cmd_render_results(&bundle, &out),
        Commands::HtmlReport { out } => commands_ext::cmd_export_html_report(&out, &cfg, now),
        Commands::SafariScaffold { out_dir } => {
            commands_ext::cmd_safari_scaffold(&out_dir, &cfg, now)
        }
        Commands::MerkleProve => diagnostics_cmd::cmd_merkle_prove(),
        Commands::DnrOpt => diagnostics_cmd::cmd_dnr_optimize(&cfg, now),
        Commands::VastSim => diagnostics_cmd::cmd_vast_sim(&cfg, now),
        Commands::HarExport { out } => diagnostics_cmd::cmd_har_export(&out, &cfg, now),
        Commands::DiagnosticsSuite { host } => diagnostics_cmd::cmd_diagnostics_suite(&host),
        Commands::AdapterParity => export_cmd::cmd_adapter_parity(&cfg, now),
        Commands::ShadowReport => export_cmd::cmd_shadow_report(&cfg, now),
        Commands::ScenarioMatrix => export_cmd::cmd_scenario_matrix(&cfg, now),
        Commands::CoverageAudit { bundle } => export_cmd::cmd_coverage_audit(&bundle),
        Commands::FuzzOracle {
            seed,
            trials,
            requests_per_trial,
        } => policy_audit_cmd::cmd_fuzz_oracle(seed, trials, requests_per_trial),
        Commands::DialectCompat => policy_audit_cmd::cmd_dialect_compat(),
        Commands::BenchStats => policy_audit_cmd::cmd_bench_stats(&cfg, now),
        Commands::SignBundle { bundle } => policy_audit_cmd::cmd_sign_bundle(&bundle, now),
        Commands::PrecedenceProof => telemetry_cmd::cmd_precedence_and_csp_proof(),
        Commands::DnrValidate => telemetry_cmd::cmd_dnr_validate(&cfg, now),
        Commands::ZoneJournal => telemetry_cmd::cmd_zone_journal(),
        Commands::RegressionAudit {
            baseline,
            candidate,
        } => telemetry_cmd::cmd_regression_audit(&baseline, &candidate),
    }
}

async fn run_shared_video_demo(out_dir: &Path, cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    fs::create_dir_all(out_dir)
        .map_err(|e| QfError::atomic_io(format!("create shared video demo dir: {e}")))?;
    let store_dir = out_dir.join("tmp_store");
    let _ = fs::remove_dir_all(&store_dir);

    let bundle = default_builtin_lists()?;
    let store = ListStore::open_or_init(
        &store_dir,
        cfg.clone(),
        vec![bundle.trust_anchor],
        bundle.packages,
        now,
    )?;
    let refs = store.active_packages();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;

    // Start live DNS server + live Lab HTTP server
    let dns_server = DnsServerHandle::start(policy.clone(), cfg, DnsServerConfig::default()).await?;
    let lab_server = start_lab_server("127.0.0.1:0", out_dir.join("lab_store"), None).await?;

    // Query live DNS socket for shared-media.qf.test
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| QfError::atomic_io(format!("bind UDP client: {e}")))?;
    let q_wire = build_query(777, "shared-media.qf.test", RecordType::A).to_wire()?;
    sock.send_to(&q_wire, dns_server.udp_addr)
        .await
        .map_err(|e| QfError::atomic_io(format!("send UDP DNS query: {e}")))?;
    let mut buf = [0u8; 512];
    let (n, _) = sock
        .recv_from(&mut buf)
        .await
        .map_err(|e| QfError::atomic_io(format!("recv UDP DNS response: {e}")))?;
    let dns_wire_resp = DnsMessage::from_wire(&buf[..n])?;
    let dns_stats = dns_server.stats();
    let dns_decision = dns_stats.recent_decisions.into_iter().last();

    // Browser-level evaluation before temporary allowlist
    let ad_req = RequestContext {
        request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".to_string(),
        initiator_url: Some("https://watch.qf.test/player".to_string()),
        frame_ancestors: vec![],
        resource_type: ResourceType::Media,
        timestamp_unix: now,
        is_protective_opt_in: false,
    };
    let media_req = RequestContext {
        request_url: "https://shared-media.qf.test/media/feature.mp4".to_string(),
        initiator_url: Some("https://watch.qf.test/player".to_string()),
        frame_ancestors: vec![],
        resource_type: ResourceType::Media,
        timestamp_unix: now,
        is_protective_opt_in: false,
    };

    let ad_before = evaluate_request(&policy, &ad_req)?;
    let media_before = evaluate_request(&policy, &media_req)?;

    // Install temporary allowlist via live lab state (equivalent to UI/CLI allow-temp)
    let (ad_after_temp, media_after_temp) = {
        let mut g = lab_server.state.write().unwrap();
        g.overrides.push(OverrideScope::TemporarySite {
            host: "watch.qf.test".to_string(),
            allow: true,
            expires_at_unix: now + 900,
            category: Some(PolicyCategory::VideoAds),
            reason: "shared-host temporary allowlist demo".to_string(),
        });
        g.recompile()?;
        (
            evaluate_request(&g.policy, &ad_req)?,
            evaluate_request(&g.policy, &media_req)?,
        )
    };

    // Re-check store health cleanly
    let _ = store.health();
    dns_server.shutdown();
    lab_server.shutdown();
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(out_dir.join("lab_store"));

    let report = serde_json::json!({
        "demo": "shared_video_host_dns_vs_browser",
        "shared_host": "shared-media.qf.test",
        "dns_rcode": format!("{:?}", dns_wire_resp.header.rcode),
        "dns_decision": dns_decision,
        "browser_before_allowlist": {
            "preroll_ad": ad_before,
            "feature_media": media_before,
        },
        "browser_with_temporary_allowlist": {
            "preroll_ad": ad_after_temp,
            "feature_media": media_after_temp,
        }
    });

    write_pretty(&out_dir.join("shared_video_demo_report.json"), &report)?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

fn package_extensions(out_dir: &Path, cfg: &PolicyConfigV1, now: u64) -> QfResult<()> {
    fs::create_dir_all(out_dir)
        .map_err(|e| QfError::atomic_io(format!("create dist_pkg dir: {e}")))?;

    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let (policy, _) = compile_lists(&refs, vec![], cfg, now)?;

    let dnr = translate_to_chromium_dnr(&policy, cfg);
    let ff = translate_to_firefox_bundle(&policy, cfg);
    let safari = translate_to_safari_cb(&policy, cfg, false);

    // Write generated rulesets into extension directories if present
    let chrom_dir = PathBuf::from("extensions/chromium");
    if chrom_dir.exists() {
        let rs_dir = chrom_dir.join("rulesets");
        fs::create_dir_all(&rs_dir)
            .map_err(|e| QfError::atomic_io(format!("create chromium rulesets dir: {e}")))?;
        write_pretty(&rs_dir.join("ruleset_main.json"), &dnr.static_rules)?;
        write_pretty(
            &rs_dir.join("cosmetic_rules.json"),
            &serde_json::json!({
                "global": dnr.global_cosmetic_selectors,
                "by_domain": dnr.cosmetic_selectors_by_domain,
            }),
        )?;
    }

    let ff_dir = PathBuf::from("extensions/firefox");
    if ff_dir.exists() {
        let rs_dir = ff_dir.join("rulesets");
        fs::create_dir_all(&rs_dir)
            .map_err(|e| QfError::atomic_io(format!("create firefox rulesets dir: {e}")))?;
        write_pretty(&rs_dir.join("firefox_rules.json"), &ff)?;
    }

    let saf_dir = PathBuf::from("extensions/safari");
    if saf_dir.exists() {
        write_pretty(&saf_dir.join("content_blocker.json"), &safari.rules)?;
    }

    let mut entries = Vec::new();
    if chrom_dir.exists() {
        entries.push(package_directory_to_zip(
            &chrom_dir,
            &out_dir.join("quietframe-chromium-mv3.zip"),
        )?);
    }
    if ff_dir.exists() {
        entries.push(package_directory_to_zip(
            &ff_dir,
            &out_dir.join("quietframe-firefox-webext.xpi"),
        )?);
    }

    let saf_out = out_dir.join("quietframe-safari-cb.json");
    write_pretty(&saf_out, &safari)?;
    let saf_bytes = fs::read(&saf_out)
        .map_err(|e| QfError::atomic_io(format!("read safari json: {e}")))?;
    entries.push(qf_adapters::packager::PackageEntryDigest {
        file_name: "quietframe-safari-cb.json".to_string(),
        sha256: qf_core::crypto::sha256_hex(&saf_bytes),
        bytes: saf_bytes.len(),
    });

    let manifest = PackageManifest {
        schema_version: 1,
        entries,
    };
    write_pretty(&out_dir.join("package_manifest.json"), &manifest)?;
    println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
    Ok(())
}

fn write_pretty<T: serde::Serialize>(path: &Path, value: &T) -> QfResult<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| QfError::atomic_io(format!("serialize {}: {e}", path.display())))?;
    fs::write(path, bytes)
        .map_err(|e| QfError::atomic_io(format!("write {}: {e}", path.display())))?;
    Ok(())
}

fn current_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_765_000_100)
}

fn current_git_sha() -> String {
    Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unknown".to_string())
}
