use crate::packet::DnsMessage;
use qf_core::{QfError, QfResult};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
pub struct ForwarderConfig {
    pub upstreams: Vec<SocketAddr>,
    pub timeout_ms: u64,
    pub max_retries: usize,
}

impl Default for ForwarderConfig {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            timeout_ms: 1500,
            max_retries: 1,
        }
    }
}

/// Forwards an RFC 1035 wire query to configured upstream UDP resolvers with failover and ID verification.
pub async fn forward_dns_query(
    query_wire: &[u8],
    cfg: &ForwarderConfig,
) -> QfResult<Vec<u8>> {
    if cfg.upstreams.is_empty() {
        return Err(QfError::new(
            qf_core::ErrorCode::DnsUpstreamUnavailable,
            qf_core::Recoverability::FallbackToLastKnownGood,
            "no upstream DNS resolvers configured",
        ));
    }

    let parsed_req = DnsMessage::from_wire(query_wire)?;
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| QfError::atomic_io(format!("bind upstream forwarder socket: {e}")))?;

    let mut last_err = String::new();
    for upstream in &cfg.upstreams {
        for _attempt in 0..=cfg.max_retries {
            if let Err(e) = sock.send_to(query_wire, *upstream).await {
                last_err = e.to_string();
                continue;
            }
            let mut buf = [0u8; 4096];
            let res = tokio::time::timeout(
                Duration::from_millis(cfg.timeout_ms),
                sock.recv_from(&mut buf),
            )
            .await;

            match res {
                Ok(Ok((n, _))) => {
                    let wire = buf[..n].to_vec();
                    let resp = DnsMessage::from_wire(&wire)?;
                    if resp.header.id != parsed_req.header.id {
                        last_err = "upstream response transaction ID mismatch".to_string();
                        continue;
                    }
                    return Ok(wire);
                }
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => last_err = format!("timeout waiting for upstream {upstream}"),
            }
        }
    }

    Err(QfError::new(
        qf_core::ErrorCode::DnsUpstreamUnavailable,
        qf_core::Recoverability::FallbackToLastKnownGood,
        format!("all upstream DNS forwarders failed: {last_err}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{build_a_response, build_query, RecordType};

    #[tokio::test]
    async fn forwards_and_validates_upstream_dns_response() {
        let mock_up = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = mock_up.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = mock_up.recv_from(&mut buf).await {
                let req = DnsMessage::from_wire(&buf[..n]).expect("req");
                let resp = build_a_response(&req, [93, 184, 216, 34], 120)
                    .to_wire()
                    .expect("wire");
                let _ = mock_up.send_to(&resp, peer).await;
            }
        });

        let q = build_query(999, "example.com", RecordType::A)
            .to_wire()
            .expect("wire");
        let cfg = ForwarderConfig {
            upstreams: vec![addr],
            timeout_ms: 1000,
            max_retries: 0,
        };
        let r_wire = forward_dns_query(&q, &cfg).await.expect("forward");
        let parsed = DnsMessage::from_wire(&r_wire).expect("parse");
        assert_eq!(parsed.header.id, 999);
        assert_eq!(parsed.answers.len(), 1);
    }
}
