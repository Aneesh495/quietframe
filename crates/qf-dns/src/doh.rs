use crate::packet::{
    build_a_response, build_aaaa_response, build_nxdomain_response, build_query,
    build_zero_ip_response, DnsMessage, DnsRdata, RecordType,
};
use crate::policy::{DnsAction, DnsBlockMode, DnsDecision, DnsPolicyEngine};
use qf_core::QfResult;
use serde::{Deserialize, Serialize};

/// RFC 8484 JSON DNS answer representation (`application/dns-json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohJsonAnswer {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: u16,
    #[serde(rename = "TTL")]
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohJsonResponse {
    #[serde(rename = "Status")]
    pub status: u8,
    #[serde(rename = "Question")]
    pub question: Vec<DohJsonQuestion>,
    #[serde(rename = "Answer")]
    pub answer: Vec<DohJsonAnswer>,
    pub quietframe_decision: DnsDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohJsonQuestion {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: u16,
}

/// Evaluates an RFC 8484 binary DNS-over-HTTPS wire query against `DnsPolicyEngine`.
pub fn evaluate_doh_wire(
    engine: &mut DnsPolicyEngine,
    wire_query: &[u8],
    now_unix: u64,
) -> QfResult<(Vec<u8>, DnsDecision)> {
    let req = DnsMessage::from_wire(wire_query)?;
    let qname = req
        .questions
        .first()
        .map(|q| q.qname.as_str())
        .unwrap_or("invalid.qf.test");
    let qtype = req
        .questions
        .first()
        .map(|q| q.qtype)
        .unwrap_or(RecordType::A);

    let decision = engine.evaluate_host(qname, now_unix);
    let resp = match decision.action {
        DnsAction::BlockHost => match decision.block_mode {
            Some(DnsBlockMode::ZeroIp) => build_zero_ip_response(&req, decision.ttl_secs),
            _ => build_nxdomain_response(&req),
        },
        DnsAction::AllowHost => match qtype {
            RecordType::Aaaa => build_aaaa_response(
                &req,
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                decision.ttl_secs,
            ),
            _ => build_a_response(&req, [127, 0, 0, 1], decision.ttl_secs),
        },
    };
    Ok((resp.to_wire()?, decision))
}

/// Evaluates an RFC 8484 `application/dns-json` query with full Quietframe explanation.
pub fn evaluate_doh_json(
    engine: &mut DnsPolicyEngine,
    name: &str,
    qtype_u16: u16,
    now_unix: u64,
) -> QfResult<DohJsonResponse> {
    let qtype = RecordType::from_u16(qtype_u16);
    let query_wire = build_query(1, name, qtype).to_wire()?;
    let (resp_wire, decision) = evaluate_doh_wire(engine, &query_wire, now_unix)?;
    let msg = DnsMessage::from_wire(&resp_wire)?;

    let answer = msg
        .answers
        .iter()
        .map(|rr| {
            let data = match &rr.rdata {
                DnsRdata::A(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                DnsRdata::Aaaa(ip) => std::net::Ipv6Addr::from(*ip).to_string(),
                DnsRdata::Cname(c) => c.clone(),
                DnsRdata::Txt(t) => t.join(" "),
                DnsRdata::Raw(raw) => format!("{} bytes", raw.len()),
            };
            DohJsonAnswer {
                name: rr.name.clone(),
                rtype: rr.rtype.to_u16(),
                ttl: rr.ttl,
                data,
            }
        })
        .collect();

    Ok(DohJsonResponse {
        status: msg.header.rcode as u8,
        question: vec![DohJsonQuestion {
            name: name.to_string(),
            rtype: qtype_u16,
        }],
        answer,
        quietframe_decision: decision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn doh_json_explains_blocked_and_shared_hosts() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");
        let mut engine = DnsPolicyEngine::new(policy, &cfg, DnsBlockMode::NxDomain, 60);

        let blocked = evaluate_doh_json(&mut engine, "beacon.qf.test", 1, 1_765_000_100).expect("doh");
        assert_eq!(blocked.status, 3); // NXDOMAIN
        assert_eq!(blocked.quietframe_decision.action, DnsAction::BlockHost);

        let shared =
            evaluate_doh_json(&mut engine, "shared-media.qf.test", 1, 1_765_000_100).expect("doh");
        assert_eq!(shared.status, 0);
        assert!(shared
            .quietframe_decision
            .shared_host_limitation
            .has_path_level_rules_for_host);
    }
}
