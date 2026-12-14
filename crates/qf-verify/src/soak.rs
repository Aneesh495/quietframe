use qf_compiler::{compile_lists, evaluate_request};
use qf_core::metrics::LatencyHistogram;
use qf_core::{PolicyConfigV1, QfResult, RequestContext, ResourceType, RuleAction};
use qf_dns::packet::{build_query, DnsMessage, RecordType, ResponseCode};
use qf_dns::{DnsServerConfig, DnsServerHandle};
use qf_lists::default_builtin_lists;
use serde::{Deserialize, Serialize};
use std::time::Instant;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoakReport {
    pub schema_version: u32,
    pub total_eval_cycles: usize,
    pub total_dns_queries: usize,
    pub policy_reloads_performed: usize,
    pub dropped_dns_queries: usize,
    pub eval_p50_us: u64,
    pub eval_p95_us: u64,
    pub eval_stddev_us: f64,
    pub dns_p50_us: u64,
    pub dns_p95_us: u64,
    pub availability_pct: f64,
    pub passed: bool,
}

/// Runs a concurrent evaluation + live UDP DNS soak across repeated atomic policy reloads.
pub async fn run_reload_soak(
    eval_cycles: usize,
    dns_batches: usize,
    reload_every: usize,
) -> QfResult<SoakReport> {
    let cfg = PolicyConfigV1::default();
    let bundle = default_builtin_lists()?;
    let refs: Vec<&_> = bundle.packages.iter().collect();
    let now = 1_765_000_100u64;
    let (policy, _) = compile_lists(&refs, vec![], &cfg, now)?;

    let dns = DnsServerHandle::start(policy.clone(), &cfg, DnsServerConfig::default()).await?;

    let mut eval_hist = LatencyHistogram::new();
    let mut dns_hist = LatencyHistogram::new();
    let mut dropped_dns = 0usize;
    let mut total_dns = 0usize;
    let mut reloads = 0usize;

    let sample_reqs = [
        RequestContext {
            request_url: "https://adserv.qf.test/banner.png".into(),
            initiator_url: Some("https://news.qf.test/".into()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Image,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".into(),
            initiator_url: Some("https://watch.qf.test/player".into()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
        RequestContext {
            request_url: "https://shared-media.qf.test/media/feature.mp4".into(),
            initiator_url: Some("https://watch.qf.test/player".into()),
            frame_ancestors: vec![],
            resource_type: ResourceType::Media,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
    ];

    for cycle in 0..eval_cycles {
        for (idx, req) in sample_reqs.iter().enumerate() {
            let t0 = Instant::now();
            let tr = evaluate_request(&policy, req)?;
            eval_hist.observe_us(t0.elapsed().as_micros() as u64);
            let expected = if idx < 2 {
                RuleAction::Block
            } else {
                RuleAction::Allow
            };
            if tr.action != expected {
                dns.shutdown();
                return Err(qf_core::QfError::verification_failed(
                    "soak evaluation action drifted unexpectedly",
                ));
            }
        }
        if reload_every > 0 && cycle > 0 && cycle % reload_every == 0 {
            dns.reload_policy(policy.clone());
            reloads += 1;
        }
    }

    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| qf_core::QfError::atomic_io(format!("bind soak udp socket: {e}")))?;

    for b in 0..dns_batches {
        if b % 4 == 0 {
            dns.reload_policy(policy.clone());
            reloads += 1;
        }
        let host = if b % 2 == 0 {
            "beacon.qf.test"
        } else {
            "shared-media.qf.test"
        };
        let wire = build_query(1000 + b as u16, host, RecordType::A).to_wire()?;
        let t0 = Instant::now();
        if sock.send_to(&wire, dns.udp_addr).await.is_err() {
            dropped_dns += 1;
            total_dns += 1;
            continue;
        }
        let mut buf = [0u8; 512];
        match tokio::time::timeout(
            std::time::Duration::from_millis(1500),
            sock.recv_from(&mut buf),
        )
        .await
        {
            Ok(Ok((n, _))) => {
                dns_hist.observe_us(t0.elapsed().as_micros() as u64);
                let resp = DnsMessage::from_wire(&buf[..n])?;
                let expected_rc = if b % 2 == 0 {
                    ResponseCode::NameError
                } else {
                    ResponseCode::NoError
                };
                if resp.header.rcode != expected_rc {
                    dropped_dns += 1;
                }
            }
            _ => dropped_dns += 1,
        }
        total_dns += 1;
    }

    dns.shutdown();
    let availability = if total_dns == 0 {
        100.0
    } else {
        ((total_dns - dropped_dns) as f64 / total_dns as f64) * 100.0
    };

    Ok(SoakReport {
        schema_version: 1,
        total_eval_cycles: eval_cycles,
        total_dns_queries: total_dns,
        policy_reloads_performed: reloads,
        dropped_dns_queries: dropped_dns,
        eval_p50_us: eval_hist.quantile_us(0.50),
        eval_p95_us: eval_hist.quantile_us(0.95),
        eval_stddev_us: eval_hist.tracker.stddev(),
        dns_p50_us: dns_hist.quantile_us(0.50),
        dns_p95_us: dns_hist.quantile_us(0.95),
        availability_pct: availability,
        passed: dropped_dns == 0 && reloads > 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn soak_maintains_100_pct_availability_across_reloads() {
        let rep = run_reload_soak(60, 24, 20).await.expect("soak");
        assert!(rep.passed);
        assert_eq!(rep.dropped_dns_queries, 0);
        assert_eq!(rep.availability_pct, 100.0);
    }
}
