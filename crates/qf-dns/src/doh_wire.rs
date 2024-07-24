use crate::packet::{
    build_a_response, build_nxdomain_response, build_zero_ip_response, DnsMessage, ResponseCode,
};
use crate::policy::{DnsAction, DnsBlockMode, DnsDecision, DnsPolicyEngine};
use qf_core::base64_pem::{base64url_decode, base64url_encode_nopad};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

pub const DOH_MEDIA_TYPE: &str = "application/dns-message";
pub const DOH_MAX_GET_WIRE_BYTES: usize = 512;
pub const DOH_MAX_POST_WIRE_BYTES: usize = 4096;

/// Encoded RFC 8484 binary DoH HTTP response metadata and payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohWireHttpResponse {
    pub status_code: u16,
    pub content_type: String,
    pub cache_control: String,
    pub min_ttl_secs: u32,
    pub wire_body: Vec<u8>,
    pub decision: Option<DnsDecision>,
}

/// Decodes a URL-safe base64 `?dns=...` RFC 8484 GET query parameter into a validated `DnsMessage`.
pub fn decode_doh_get_param(dns_b64url: &str) -> QfResult<DnsMessage> {
    let raw = base64url_decode(dns_b64url.trim())?;
    if raw.len() > DOH_MAX_GET_WIRE_BYTES {
        return Err(QfError::dns_malformed(format!(
            "DoH GET ?dns= payload {} bytes exceeds limit {}",
            raw.len(),
            DOH_MAX_GET_WIRE_BYTES
        )));
    }
    DnsMessage::from_wire(&raw)
}

/// Decodes an HTTP POST `application/dns-message` body into a validated `DnsMessage`.
pub fn decode_doh_post_body(content_type: &str, body: &[u8]) -> QfResult<DnsMessage> {
    let mime = content_type.split(';').next().unwrap_or("").trim();
    if !mime.eq_ignore_ascii_case(DOH_MEDIA_TYPE) {
        return Err(QfError::dns_malformed(format!(
            "expected Content-Type `{DOH_MEDIA_TYPE}`, got `{content_type}`"
        )));
    }
    if body.is_empty() || body.len() > DOH_MAX_POST_WIRE_BYTES {
        return Err(QfError::dns_malformed(format!(
            "DoH POST body length {} outside 1..={}",
            body.len(),
            DOH_MAX_POST_WIRE_BYTES
        )));
    }
    DnsMessage::from_wire(body)
}

/// Encodes an outbound `DnsMessage` as a URL query value (`dns=<b64url>`) for RFC 8484 GET requests.
pub fn encode_doh_get_param(msg: &DnsMessage) -> QfResult<String> {
    let wire = msg.to_wire()?;
    Ok(base64url_encode_nopad(&wire))
}

/// Evaluates an RFC 8484 binary wire query against `engine`, returning an HTTP 200 wire response
/// with RFC-compliant `Cache-Control: max-age=<ttl>` computed strictly from answer/SOA TTL bounds.
pub fn handle_doh_wire_query(
    engine: &mut DnsPolicyEngine,
    query: &DnsMessage,
    now_unix: u64,
) -> QfResult<DohWireHttpResponse> {
    let Some(q) = query.questions.first() else {
        let formerr = DnsMessage {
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
        };
        let wire_body = formerr.to_wire()?;
        return Ok(DohWireHttpResponse {
            status_code: 400,
            content_type: DOH_MEDIA_TYPE.to_string(),
            cache_control: "no-store".to_string(),
            min_ttl_secs: 0,
            wire_body,
            decision: None,
        });
    };

    let decision = engine.evaluate_host(&q.qname, now_unix);
    let mut resp_msg = match decision.action {
        DnsAction::BlockHost => match decision.block_mode {
            Some(DnsBlockMode::ZeroIp) => build_zero_ip_response(query, decision.ttl_secs),
            _ => build_nxdomain_response(query),
        },
        DnsAction::AllowHost => build_a_response(query, [127, 0, 0, 2], decision.ttl_secs),
    };
    // RFC 8484 Section 4.2.1 recommends ID = 0 in cached DoH responses.
    resp_msg.header.id = 0;

    let min_ttl = compute_min_answer_ttl(&resp_msg, decision.ttl_secs);
    let wire_body = resp_msg.to_wire()?;
    Ok(DohWireHttpResponse {
        status_code: 200,
        content_type: DOH_MEDIA_TYPE.to_string(),
        cache_control: format!("max-age={min_ttl}"),
        min_ttl_secs: min_ttl,
        wire_body,
        decision: Some(decision),
    })
}

fn compute_min_answer_ttl(msg: &DnsMessage, fallback_ttl: u32) -> u32 {
    msg.answers
        .iter()
        .chain(msg.authorities.iter())
        .map(|rr| rr.ttl)
        .min()
        .unwrap_or(fallback_ttl)
        .clamp(1, 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{build_query, RecordType};
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn round_trips_rfc8484_get_and_post_wire_evaluation() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");
        let mut engine = DnsPolicyEngine::new(policy, &cfg, DnsBlockMode::ZeroIp, 120);

        let q = build_query(0x1234, "beacon.qf.test", RecordType::A);
        let b64 = encode_doh_get_param(&q).expect("encode get");
        let decoded_get = decode_doh_get_param(&b64).expect("decode get");
        let wire_post = q.to_wire().expect("wire");
        let decoded_post = decode_doh_post_body("application/dns-message", &wire_post)
            .expect("decode post");
        assert_eq!(decoded_get.questions, decoded_post.questions);

        let http_resp = handle_doh_wire_query(&mut engine, &decoded_post, BUILTIN_ISSUED_UNIX + 10)
            .expect("handle doh");
        assert_eq!(http_resp.status_code, 200);
        assert_eq!(http_resp.content_type, DOH_MEDIA_TYPE);
        assert!(http_resp.cache_control.starts_with("max-age="));

        let parsed_resp = DnsMessage::from_wire(&http_resp.wire_body).expect("parse resp");
        assert_eq!(parsed_resp.header.id, 0);
        assert_eq!(
            http_resp.decision.unwrap().action,
            DnsAction::BlockHost
        );
    }
}
