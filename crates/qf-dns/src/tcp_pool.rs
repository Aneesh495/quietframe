use crate::packet::{
    build_nxdomain_response, build_zero_ip_response, DnsMessage, ResponseCode,
};
use crate::policy::{DnsAction, DnsBlockMode, DnsPolicyEngine};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Maximum RFC 1035 DNS-over-TCP single message payload size (64 KiB minus length field bounds).
pub const DNS_TCP_MAX_MESSAGE_BYTES: usize = 65_535;

/// Runtime counters captured by the DNS-over-TCP framing listener.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsTcpStats {
    pub connections_accepted: u64,
    pub pipelined_queries_handled: u64,
    pub malformed_frames: u64,
    pub policy_blocked: u64,
    pub policy_allowed: u64,
}

/// Encodes a DNS wire message using RFC 1035 Section 4.2.2 2-octet big-endian length prefix.
pub fn encode_tcp_dns_frame(payload: &[u8]) -> QfResult<Vec<u8>> {
    if payload.is_empty() || payload.len() > DNS_TCP_MAX_MESSAGE_BYTES {
        return Err(QfError::dns_malformed(format!(
            "DNS TCP frame size {} out of range 1..={}",
            payload.len(),
            DNS_TCP_MAX_MESSAGE_BYTES
        )));
    }
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads a single RFC 1035 2-octet length-prefixed DNS message from a blocking `Read` stream.
/// Returns `Ok(None)` cleanly on graceful EOF before a frame starts.
pub fn read_tcp_dns_frame<R: Read>(reader: &mut R) -> QfResult<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    match reader.read(&mut len_buf) {
        Ok(0) => return Ok(None),
        Ok(1) => {
            reader
                .read_exact(&mut len_buf[1..2])
                .map_err(|e| QfError::dns_malformed(format!("truncated TCP length prefix: {e}")))?;
        }
        Ok(_) => {}
        Err(e) => {
            return Err(QfError::dns_malformed(format!(
                "read DNS TCP length prefix: {e}"
            )));
        }
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < 12 {
        return Err(QfError::dns_malformed(format!(
            "DNS TCP frame shorter than 12-byte header ({msg_len} bytes)"
        )));
    }
    let mut payload = vec![0u8; msg_len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| QfError::dns_malformed(format!("truncated DNS TCP payload: {e}")))?;
    Ok(Some(payload))
}

/// Processes all pipelined DNS-over-TCP queries on a single stream against `engine`
/// until EOF, timeout, or malformed framing.
pub fn serve_pipelined_tcp_stream<S: Read + Write>(
    stream: &mut S,
    engine: &Arc<Mutex<DnsPolicyEngine>>,
    stats: &Arc<Mutex<DnsTcpStats>>,
    now_unix: u64,
) -> QfResult<usize> {
    let mut handled = 0usize;
    while let Some(raw_query) = read_tcp_dns_frame(stream)? {
        let query_msg = match DnsMessage::from_wire(&raw_query) {
            Ok(msg) => msg,
            Err(err) => {
                if let Ok(mut s) = stats.lock() {
                    s.malformed_frames += 1;
                }
                return Err(err);
            }
        };

        let response = evaluate_tcp_query(&query_msg, engine, stats, now_unix)?;
        let resp_wire = response.to_wire()?;
        let frame = encode_tcp_dns_frame(&resp_wire)?;
        stream
            .write_all(&frame)
            .map_err(|e| QfError::atomic_io(format!("write DNS TCP response: {e}")))?;
        handled += 1;
        if let Ok(mut s) = stats.lock() {
            s.pipelined_queries_handled += 1;
        }
    }
    Ok(handled)
}

fn evaluate_tcp_query(
    query: &DnsMessage,
    engine: &Arc<Mutex<DnsPolicyEngine>>,
    stats: &Arc<Mutex<DnsTcpStats>>,
    now_unix: u64,
) -> QfResult<DnsMessage> {
    let Some(q) = query.questions.first() else {
        return Ok(DnsMessage {
            header: crate::packet::DnsHeader {
                id: query.header.id,
                is_response: true,
                opcode: query.header.opcode,
                authoritative: false,
                truncated: false,
                recursion_desired: query.header.recursion_desired,
                recursion_available: true,
                rcode: ResponseCode::FormatError,
                qdcount: 0,
                ancount: 0,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![],
            answers: vec![],
            authorities: vec![],
            additionals: vec![],
        });
    };

    let decision = engine
        .lock()
        .map_err(|_| QfError::atomic_io("DNS policy engine lock poisoned"))?
        .evaluate_host(&q.qname, now_unix);

    match decision.action {
        DnsAction::BlockHost => {
            if let Ok(mut s) = stats.lock() {
                s.policy_blocked += 1;
            }
            match decision.block_mode {
                Some(DnsBlockMode::ZeroIp) => {
                    Ok(build_zero_ip_response(query, decision.ttl_secs))
                }
                _ => Ok(build_nxdomain_response(query)),
            }
        }
        DnsAction::AllowHost => {
            if let Ok(mut s) = stats.lock() {
                s.policy_allowed += 1;
            }
            Ok(crate::packet::build_a_response(
                query,
                [127, 0, 0, 2],
                decision.ttl_secs,
            ))
        }
    }
}

/// Handle for an ephemeral local DNS-over-TCP server accepting pipelined streams.
pub struct DnsTcpServerHandle {
    pub local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    stats: Arc<Mutex<DnsTcpStats>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl DnsTcpServerHandle {
    /// Starts an isolated non-blocking DNS-over-TCP accept loop bound to `bind_addr`.
    pub fn start(
        bind_addr: SocketAddr,
        engine: Arc<Mutex<DnsPolicyEngine>>,
        now_unix: u64,
    ) -> QfResult<Self> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| QfError::atomic_io(format!("bind DNS TCP listener: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| QfError::atomic_io(format!("set DNS TCP nonblocking: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| QfError::atomic_io(format!("DNS TCP local_addr: {e}")))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Mutex::new(DnsTcpStats::default()));
        let stop_bg = Arc::clone(&stop);
        let stats_bg = Arc::clone(&stats);

        let join = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                        if let Ok(mut s) = stats_bg.lock() {
                            s.connections_accepted += 1;
                        }
                        let _ = serve_pipelined_tcp_stream(&mut stream, &engine, &stats_bg, now_unix);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            local_addr,
            stop,
            stats,
            join: Some(join),
        })
    }

    pub fn stats(&self) -> DnsTcpStats {
        self.stats.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Sends one or more RFC 1035 TCP-framed wire queries over a single persistent TCP connection.
    pub fn send_pipelined_raw(addr: SocketAddr, frames: &[Vec<u8>]) -> QfResult<Vec<DnsMessage>> {
        let mut stream = TcpStream::connect(addr)
            .map_err(|e| QfError::atomic_io(format!("connect DNS TCP {addr}: {e}")))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| QfError::atomic_io(format!("set DNS TCP timeout: {e}")))?;

        for msg in frames {
            let encoded = encode_tcp_dns_frame(msg)?;
            stream
                .write_all(&encoded)
                .map_err(|e| QfError::atomic_io(format!("write DNS TCP client query: {e}")))?;
        }
        let _ = stream.flush();

        let mut responses = Vec::with_capacity(frames.len());
        for _ in 0..frames.len() {
            let Some(resp_bytes) = read_tcp_dns_frame(&mut stream)? else {
                return Err(QfError::dns_malformed("unexpected EOF reading DNS TCP response"));
            };
            responses.push(DnsMessage::from_wire(&resp_bytes)?);
        }
        Ok(responses)
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for DnsTcpServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{DnsHeader, DnsQuestion, RecordType};
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    fn mk_query(id: u16, host: &str) -> Vec<u8> {
        DnsMessage {
            header: DnsHeader {
                id,
                is_response: false,
                opcode: 0,
                authoritative: false,
                truncated: false,
                recursion_desired: true,
                recursion_available: false,
                rcode: ResponseCode::NoError,
                qdcount: 1,
                ancount: 0,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![DnsQuestion {
                qname: host.to_string(),
                qtype: RecordType::A,
                qclass: 1,
            }],
            answers: vec![],
            authorities: vec![],
            additionals: vec![],
        }
        .to_wire()
        .expect("query wire")
    }

    #[test]
    fn handles_pipelined_dns_over_tcp_queries() {
        let bundle = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");
        let engine = Arc::new(Mutex::new(DnsPolicyEngine::new(
            policy,
            &cfg,
            DnsBlockMode::NxDomain,
            60,
        )));

        let srv = DnsTcpServerHandle::start(
            "127.0.0.1:0".parse().unwrap(),
            engine,
            BUILTIN_ISSUED_UNIX + 10,
        )
        .expect("start tcp");

        let q1 = mk_query(0x1111, "beacon.qf.test");
        let q2 = mk_query(0x2222, "example.qf.test");
        let resps = DnsTcpServerHandle::send_pipelined_raw(srv.local_addr, &[q1, q2]).expect("send");
        assert_eq!(resps.len(), 2);
        assert_eq!(resps[0].header.id, 0x1111);
        assert_eq!(resps[0].header.rcode, ResponseCode::NameError);
        assert_eq!(resps[1].header.id, 0x2222);
        assert_eq!(resps[1].header.rcode, ResponseCode::NoError);

        let stats = srv.stats();
        assert_eq!(stats.pipelined_queries_handled, 2);
        assert_eq!(stats.policy_blocked, 1);
        assert_eq!(stats.policy_allowed, 1);
        srv.shutdown();
    }
}
