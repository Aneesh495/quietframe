use crate::packet::{build_a_response, build_query, DnsMessage, RecordType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFuzzReport {
    pub cases_tested: usize,
    pub malformed_safely_rejected: usize,
    pub valid_round_trips: usize,
    pub passed: bool,
}

/// Exercises deterministic malformed RFC 1035 packet mutations and valid round-trips,
/// proving zero panics and strict rejection of truncated/looping wire inputs.
pub fn run_dns_wire_fuzz_suite(seed: u64, mutations: usize) -> WireFuzzReport {
    let valid_hosts = [
        "ads.qf.test",
        "shared-media.qf.test",
        "sub.tracker.example.org",
        "a.b.c.d.e.qf.test",
    ];
    let mut valid_round_trips = 0usize;
    let mut malformed_safely_rejected = 0usize;

    for (idx, host) in valid_hosts.iter().enumerate() {
        let q = build_query(idx as u16 + 1, host, RecordType::A);
        if let Ok(wire) = q.to_wire() {
            if let Ok(parsed) = DnsMessage::from_wire(&wire) {
                let resp = build_a_response(&parsed, [127, 0, 0, 1], 60);
                if let Ok(rwire) = resp.to_wire() {
                    if DnsMessage::from_wire(&rwire).is_ok() {
                        valid_round_trips += 1;
                    }
                }
            }
        }
    }

    let base_wire = build_query(42, "ads.qf.test", RecordType::A)
        .to_wire()
        .unwrap_or_default();

    let mut state = seed;
    for i in 0..mutations {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut pkt = if i % 4 == 0 {
            // Short truncated packet (< 12 bytes)
            base_wire[..(i % 11)].to_vec()
        } else if i % 4 == 1 {
            // Compression pointer self-loop
            let mut p = base_wire.clone();
            if p.len() > 14 {
                p[12] = 0xc0;
                p[13] = 0x0c;
            }
            p
        } else if i % 4 == 2 {
            // Out-of-bounds label length
            let mut p = base_wire.clone();
            if p.len() > 13 {
                p[12] = 60;
            }
            p
        } else {
            // Invalid reserved label header bits (0b10xxxxxx / 0b01xxxxxx)
            let mut p = base_wire.clone();
            if p.len() > 13 {
                p[12] = 0x80;
            }
            p
        };

        if pkt.len() > 12 && (state & 0xff) == 0 {
            pkt.truncate(13);
        }
        if DnsMessage::from_wire(&pkt).is_err() {
            malformed_safely_rejected += 1;
        }
    }

    let passed = valid_round_trips == valid_hosts.len() && malformed_safely_rejected == mutations;
    WireFuzzReport {
        cases_tested: valid_hosts.len() + mutations,
        malformed_safely_rejected,
        valid_round_trips,
        passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_fuzz_suite_rejects_all_malformed_packets() {
        let rep = run_dns_wire_fuzz_suite(20261214, 200);
        assert!(rep.passed);
        assert_eq!(rep.malformed_safely_rejected, 200);
    }
}
