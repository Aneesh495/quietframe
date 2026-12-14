use crate::packet::{
    build_a_response, build_aaaa_response, build_nxdomain_response, build_zero_ip_response,
    DnsMessage, RecordType,
};
use crate::policy::{DnsAction, DnsBlockMode, DnsDecision, DnsPolicyEngine};
use qf_compiler::ir::CompiledPolicy;
use qf_core::{PolicyConfigV1, QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalZoneRecord {
    pub host: String,
    pub ipv4: Option<[u8; 4]>,
    pub ipv6: Option<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServerConfig {
    pub listen_addr: String,
    pub block_mode: DnsBlockMode,
    pub default_ttl_secs: u32,
    pub local_zone: Vec<LocalZoneRecord>,
    pub upstream_udp: Option<String>,
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:0".to_string(),
            block_mode: DnsBlockMode::NxDomain,
            default_ttl_secs: 60,
            local_zone: vec![
                LocalZoneRecord {
                    host: "qf.test".to_string(),
                    ipv4: Some([127, 0, 0, 1]),
                    ipv6: Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                },
            ],
            upstream_udp: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServerStats {
    pub queries_total: u64,
    pub queries_blocked: u64,
    pub queries_allowed: u64,
    pub malformed_packets: u64,
    pub policy_reloads: u64,
    pub recent_decisions: Vec<DnsDecision>,
}

struct SharedRuntime {
    engine: DnsPolicyEngine,
    zone: BTreeMap<String, LocalZoneRecord>,
    stats: DnsServerStats,
    recent_ring: VecDeque<DnsDecision>,
}

/// Handle to a running concurrent UDP + TCP local DNS policy service.
pub struct DnsServerHandle {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    runtime: Arc<RwLock<SharedRuntime>>,
    shutdown_tx: watch::Sender<bool>,
}

impl DnsServerHandle {
    /// Starts concurrent UDP and TCP RFC 1035 DNS listeners sharing atomic hot-reloadable policy state.
    pub async fn start(
        policy: CompiledPolicy,
        policy_cfg: &PolicyConfigV1,
        server_cfg: DnsServerConfig,
    ) -> QfResult<Self> {
        let udp_socket = UdpSocket::bind(&server_cfg.listen_addr)
            .await
            .map_err(|e| QfError::atomic_io(format!("bind UDP DNS socket: {e}")))?;
        let udp_addr = udp_socket
            .local_addr()
            .map_err(|e| QfError::atomic_io(format!("UDP local_addr: {e}")))?;

        let tcp_bind_addr = format!("{}:{}", udp_addr.ip(), udp_addr.port());
        let tcp_listener = match TcpListener::bind(&tcp_bind_addr).await {
            Ok(l) => l,
            Err(_) => TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| QfError::atomic_io(format!("bind TCP DNS socket: {e}")))?,
        };
        let tcp_addr = tcp_listener
            .local_addr()
            .map_err(|e| QfError::atomic_io(format!("TCP local_addr: {e}")))?;

        let mut zone = BTreeMap::new();
        for rec in server_cfg.local_zone {
            zone.insert(rec.host.to_ascii_lowercase(), rec);
        }

        let engine = DnsPolicyEngine::new(
            policy,
            policy_cfg,
            server_cfg.block_mode,
            server_cfg.default_ttl_secs,
        );

        let runtime = Arc::new(RwLock::new(SharedRuntime {
            engine,
            zone,
            stats: DnsServerStats::default(),
            recent_ring: VecDeque::with_capacity(64),
        }));

        let (shutdown_tx, mut shutdown_rx_udp) = watch::channel(false);
        let mut shutdown_rx_tcp = shutdown_tx.subscribe();

        // UDP task
        let rt_udp = Arc::clone(&runtime);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = shutdown_rx_udp.changed() => {
                        if *shutdown_rx_udp.borrow() { break; }
                    }
                    recv = udp_socket.recv_from(&mut buf) => {
                        if let Ok((len, peer)) = recv {
                            if let Some(resp_bytes) = handle_wire_query(&rt_udp, &buf[..len]) {
                                let _ = udp_socket.send_to(&resp_bytes, peer).await;
                            }
                        }
                    }
                }
            }
        });

        // TCP task
        let rt_tcp = Arc::clone(&runtime);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx_tcp.changed() => {
                        if *shutdown_rx_tcp.borrow() { break; }
                    }
                    accepted = tcp_listener.accept() => {
                        if let Ok((mut stream, _)) = accepted {
                            let rt_conn = Arc::clone(&rt_tcp);
                            tokio::spawn(async move {
                                let mut len_buf = [0u8; 2];
                                if stream.read_exact(&mut len_buf).await.is_ok() {
                                    let msg_len = u16::from_be_bytes(len_buf) as usize;
                                    if msg_len <= 4096 {
                                        let mut body = vec![0u8; msg_len];
                                        if stream.read_exact(&mut body).await.is_ok() {
                                            if let Some(resp) = handle_wire_query(&rt_conn, &body) {
                                                let rlen = (resp.len() as u16).to_be_bytes();
                                                let _ = stream.write_all(&rlen).await;
                                                let _ = stream.write_all(&resp).await;
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
        });

        Ok(Self {
            udp_addr,
            tcp_addr,
            runtime,
            shutdown_tx,
        })
    }

    /// Hot-reloads the DNS policy atomically without interrupting active resolvers.
    pub fn reload_policy(&self, new_policy: CompiledPolicy) {
        if let Ok(mut guard) = self.runtime.write() {
            guard.engine.reload_policy(new_policy);
            guard.stats.policy_reloads += 1;
        }
    }

    pub fn stats(&self) -> DnsServerStats {
        if let Ok(guard) = self.runtime.read() {
            let mut st = guard.stats.clone();
            st.recent_decisions = guard.recent_ring.iter().cloned().collect();
            return st;
        }
        DnsServerStats::default()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn handle_wire_query(runtime: &Arc<RwLock<SharedRuntime>>, wire: &[u8]) -> Option<Vec<u8>> {
    let req = match DnsMessage::from_wire(wire) {
        Ok(m) => m,
        Err(_) => {
            if let Ok(mut g) = runtime.write() {
                g.stats.malformed_packets += 1;
            }
            return None;
        }
    };

    let q = req.questions.first()?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_765_000_000);

    let mut guard = runtime.write().ok()?;
    guard.stats.queries_total += 1;
    let decision = guard.engine.evaluate_host(&q.qname, now_unix);

    let response = match decision.action {
        DnsAction::BlockHost => {
            guard.stats.queries_blocked += 1;
            match decision.block_mode {
                Some(DnsBlockMode::ZeroIp) => build_zero_ip_response(&req, decision.ttl_secs),
                _ => build_nxdomain_response(&req),
            }
        }
        DnsAction::AllowHost => {
            guard.stats.queries_allowed += 1;
            let zone_match = find_zone_match(&guard.zone, &decision.query_host).cloned();
            match (q.qtype, zone_match) {
                (RecordType::A, Some(z)) if z.ipv4.is_some() => {
                    build_a_response(&req, z.ipv4.unwrap(), decision.ttl_secs)
                }
                (RecordType::Aaaa, Some(z)) if z.ipv6.is_some() => {
                    build_aaaa_response(&req, z.ipv6.unwrap(), decision.ttl_secs)
                }
                (RecordType::A, _) => build_a_response(&req, [127, 0, 0, 1], decision.ttl_secs),
                (RecordType::Aaaa, _) => build_aaaa_response(
                    &req,
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    decision.ttl_secs,
                ),
                _ => build_nxdomain_response(&req),
            }
        }
    };

    if guard.recent_ring.len() >= 64 {
        guard.recent_ring.pop_front();
    }
    guard.recent_ring.push_back(decision);

    response.to_wire().ok()
}

fn find_zone_match<'a>(
    zone: &'a BTreeMap<String, LocalZoneRecord>,
    host: &str,
) -> Option<&'a LocalZoneRecord> {
    if let Some(exact) = zone.get(host) {
        return Some(exact);
    }
    for (k, v) in zone {
        if host.ends_with(&format!(".{k}")) {
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build_query;
    use crate::packet::ResponseCode;
    use qf_compiler::compile_lists;
    use qf_lists::default_builtin_lists;

    #[tokio::test]
    async fn handles_concurrent_udp_queries_across_policy_reload() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");

        let handle = DnsServerHandle::start(policy.clone(), &cfg, DnsServerConfig::default())
            .await
            .expect("start server");

        let mut tasks = Vec::new();
        for i in 0..24 {
            let addr = handle.udp_addr;
            tasks.push(tokio::spawn(async move {
                let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client sock");
                let host = if i % 2 == 0 {
                    "beacon.qf.test"
                } else {
                    "shared-media.qf.test"
                };
                let query = build_query(100 + i as u16, host, RecordType::A)
                    .to_wire()
                    .expect("wire");
                sock.send_to(&query, addr).await.expect("send");
                let mut buf = [0u8; 512];
                let (n, _) = sock.recv_from(&mut buf).await.expect("recv");
                let resp = DnsMessage::from_wire(&buf[..n]).expect("parse resp");
                (i, resp.header.rcode)
            }));
        }

        // Trigger atomic reload mid-flight
        handle.reload_policy(policy);

        for t in tasks {
            let (i, rcode) = t.await.expect("join");
            if i % 2 == 0 {
                assert_eq!(rcode, ResponseCode::NameError);
            } else {
                assert_eq!(rcode, ResponseCode::NoError);
            }
        }

        let stats = handle.stats();
        assert_eq!(stats.queries_total, 24);
        assert_eq!(stats.policy_reloads, 1);
        handle.shutdown();
    }
}
