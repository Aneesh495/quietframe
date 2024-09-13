use crate::packet::{DnsHeader, DnsMessage, DnsRdata, DnsRecord, RecordType, ResponseCode};
use qf_core::ip_cidr::is_dns_rebinding_risk;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneEntry {
    pub fqdn: String,
    pub ttl: u32,
    pub a_records: Vec<[u8; 4]>,
    pub aaaa_records: Vec<[u8; 16]>,
    pub cname_target: Option<String>,
    pub txt_records: Vec<String>,
}

/// Synthetic authoritative DNS zone resolver supporting CNAME chain traversal and DNS rebinding guards.
#[derive(Debug, Clone, Default)]
pub struct AuthoritativeZoneEngine {
    zones: BTreeMap<String, ZoneEntry>,
    pub rebinding_blocks: u64,
}

impl AuthoritativeZoneEngine {
    pub fn with_lab_defaults() -> Self {
        let mut engine = Self::default();
        engine.insert(ZoneEntry {
            fqdn: "shared-media.qf.test".into(),
            ttl: 60,
            a_records: vec![[127, 0, 0, 1]],
            aaaa_records: vec![[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
            cname_target: None,
            txt_records: vec!["v=qf-lab shared-host=true".into()],
        });
        engine.insert(ZoneEntry {
            fqdn: "alias.shared-media.qf.test".into(),
            ttl: 60,
            a_records: vec![],
            aaaa_records: vec![],
            cname_target: Some("shared-media.qf.test".into()),
            txt_records: vec![],
        });
        engine.insert(ZoneEntry {
            fqdn: "public-rebind.example.com".into(),
            ttl: 30,
            a_records: vec![[127, 0, 0, 1]],
            aaaa_records: vec![],
            cname_target: None,
            txt_records: vec![],
        });
        engine
    }

    pub fn insert(&mut self, mut entry: ZoneEntry) {
        entry.fqdn = entry.fqdn.trim_end_matches('.').to_ascii_lowercase();
        self.zones.insert(entry.fqdn.clone(), entry);
    }

    /// Resolves `req` across local zone entries, following CNAME chains up to 8 hops and blocking DNS rebinding.
    pub fn resolve(&mut self, req: &DnsMessage) -> DnsMessage {
        let Some(q) = req.questions.first() else {
            return empty_resp(req, ResponseCode::FormatError);
        };
        let mut cur = q.qname.trim_end_matches('.').to_ascii_lowercase();
        let mut visited = HashSet::new();
        let mut answers = Vec::new();

        for _ in 0..8 {
            if !visited.insert(cur.clone()) {
                return empty_resp(req, ResponseCode::ServerFailure);
            }
            let Some(entry) = self.zones.get(&cur) else {
                return empty_resp(req, ResponseCode::NameError);
            };
            if let Some(cname) = &entry.cname_target {
                if q.qtype == RecordType::Cname {
                    answers.push(DnsRecord {
                        name: cur.clone(),
                        rtype: RecordType::Cname,
                        rclass: 1,
                        ttl: entry.ttl,
                        rdata: DnsRdata::Cname(cname.clone()),
                    });
                    break;
                }
                answers.push(DnsRecord {
                    name: cur.clone(),
                    rtype: RecordType::Cname,
                    rclass: 1,
                    ttl: entry.ttl,
                    rdata: DnsRdata::Cname(cname.clone()),
                });
                cur = cname.trim_end_matches('.').to_ascii_lowercase();
                continue;
            }

            match q.qtype {
                RecordType::A => {
                    for &ip in &entry.a_records {
                        if is_dns_rebinding_risk(&q.qname, IpAddr::from(ip)) {
                            self.rebinding_blocks += 1;
                            return empty_resp(req, ResponseCode::Refused);
                        }
                        answers.push(DnsRecord {
                            name: cur.clone(),
                            rtype: RecordType::A,
                            rclass: 1,
                            ttl: entry.ttl,
                            rdata: DnsRdata::A(ip),
                        });
                    }
                }
                RecordType::Aaaa => {
                    for &ip in &entry.aaaa_records {
                        if is_dns_rebinding_risk(&q.qname, IpAddr::from(ip)) {
                            self.rebinding_blocks += 1;
                            return empty_resp(req, ResponseCode::Refused);
                        }
                        answers.push(DnsRecord {
                            name: cur.clone(),
                            rtype: RecordType::Aaaa,
                            rclass: 1,
                            ttl: entry.ttl,
                            rdata: DnsRdata::Aaaa(ip),
                        });
                    }
                }
                RecordType::Txt => {
                    if !entry.txt_records.is_empty() {
                        answers.push(DnsRecord {
                            name: cur.clone(),
                            rtype: RecordType::Txt,
                            rclass: 1,
                            ttl: entry.ttl,
                            rdata: DnsRdata::Txt(entry.txt_records.clone()),
                        });
                    }
                }
                _ => {}
            }
            break;
        }

        DnsMessage {
            header: DnsHeader {
                id: req.header.id,
                is_response: true,
                opcode: req.header.opcode,
                authoritative: true,
                truncated: false,
                recursion_desired: req.header.recursion_desired,
                recursion_available: true,
                rcode: ResponseCode::NoError,
                qdcount: req.questions.len() as u16,
                ancount: answers.len() as u16,
                nscount: 0,
                arcount: 0,
            },
            questions: req.questions.clone(),
            answers,
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }
}

fn empty_resp(req: &DnsMessage, rcode: ResponseCode) -> DnsMessage {
    DnsMessage {
        header: DnsHeader {
            id: req.header.id,
            is_response: true,
            opcode: req.header.opcode,
            authoritative: true,
            truncated: false,
            recursion_desired: req.header.recursion_desired,
            recursion_available: true,
            rcode,
            qdcount: req.questions.len() as u16,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        },
        questions: req.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build_query;

    #[test]
    fn resolves_cname_chains_and_blocks_dns_rebinding() {
        let mut zone = AuthoritativeZoneEngine::with_lab_defaults();
        let cname_q = build_query(1, "alias.shared-media.qf.test", RecordType::A);
        let resp = zone.resolve(&cname_q);
        assert_eq!(resp.header.rcode, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 2); // CNAME + A

        let rebind_q = build_query(2, "public-rebind.example.com", RecordType::A);
        let rresp = zone.resolve(&rebind_q);
        assert_eq!(rresp.header.rcode, ResponseCode::Refused);
        assert_eq!(zone.rebinding_blocks, 1);
    }
}
