use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Ns = 2,
    Cname = 5,
    Soa = 6,
    Ptr = 12,
    Mx = 15,
    Txt = 16,
    Aaaa = 28,
    Https = 65,
    Any = 255,
    Unknown(u16),
}

impl RecordType {
    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            65 => Self::Https,
            255 => Self::Any,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Https => 65,
            Self::Any => 255,
            Self::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ResponseCode {
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3, // NXDOMAIN
    NotImplemented = 4,
    Refused = 5,
}

impl ResponseCode {
    pub fn from_u8(v: u8) -> Self {
        match v & 0x0f {
            0 => Self::NoError,
            1 => Self::FormatError,
            2 => Self::ServerFailure,
            3 => Self::NameError,
            4 => Self::NotImplemented,
            _ => Self::Refused,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsHeader {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: ResponseCode,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: RecordType,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRdata {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Cname(String),
    Txt(Vec<String>),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: RecordType,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: DnsRdata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsMessage {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

impl DnsMessage {
    /// Parses a raw RFC 1035 wire packet with strict bounds and compression loop detection.
    pub fn from_wire(bytes: &[u8]) -> QfResult<Self> {
        if bytes.len() < 12 {
            return Err(QfError::dns_malformed("DNS packet shorter than 12-byte header"));
        }
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
        let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
        let ancount = u16::from_be_bytes([bytes[6], bytes[7]]);
        let nscount = u16::from_be_bytes([bytes[8], bytes[9]]);
        let arcount = u16::from_be_bytes([bytes[10], bytes[11]]);

        let header = DnsHeader {
            id,
            is_response: (flags & 0x8000) != 0,
            opcode: ((flags >> 11) & 0x0f) as u8,
            authoritative: (flags & 0x0400) != 0,
            truncated: (flags & 0x0200) != 0,
            recursion_desired: (flags & 0x0100) != 0,
            recursion_available: (flags & 0x0080) != 0,
            rcode: ResponseCode::from_u8((flags & 0x000f) as u8),
            qdcount,
            ancount,
            nscount,
            arcount,
        };

        let mut offset = 12usize;
        let mut questions = Vec::with_capacity(qdcount.min(32) as usize);
        for _ in 0..qdcount {
            let qname = read_name(bytes, &mut offset)?;
            if offset + 4 > bytes.len() {
                return Err(QfError::dns_malformed("truncated DNS question"));
            }
            let qtype = RecordType::from_u16(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
            let qclass = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
            offset += 4;
            questions.push(DnsQuestion {
                qname,
                qtype,
                qclass,
            });
        }

        let mut answers = Vec::with_capacity(ancount.min(32) as usize);
        for _ in 0..ancount {
            answers.push(read_rr(bytes, &mut offset)?);
        }
        let mut authorities = Vec::with_capacity(nscount.min(16) as usize);
        for _ in 0..nscount {
            authorities.push(read_rr(bytes, &mut offset)?);
        }
        let mut additionals = Vec::with_capacity(arcount.min(16) as usize);
        for _ in 0..arcount {
            additionals.push(read_rr(bytes, &mut offset)?);
        }

        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// Serializes this `DnsMessage` into RFC 1035 wire bytes.
    pub fn to_wire(&self) -> QfResult<Vec<u8>> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.header.id.to_be_bytes());
        let mut flags: u16 = 0;
        if self.header.is_response {
            flags |= 0x8000;
        }
        flags |= ((self.header.opcode as u16) & 0x0f) << 11;
        if self.header.authoritative {
            flags |= 0x0400;
        }
        if self.header.truncated {
            flags |= 0x0200;
        }
        if self.header.recursion_desired {
            flags |= 0x0100;
        }
        if self.header.recursion_available {
            flags |= 0x0080;
        }
        flags |= (self.header.rcode as u16) & 0x0f;
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additionals.len() as u16).to_be_bytes());

        for q in &self.questions {
            write_name(&mut out, &q.qname)?;
            out.extend_from_slice(&q.qtype.to_u16().to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rr in self
            .answers
            .iter()
            .chain(self.authorities.iter())
            .chain(self.additionals.iter())
        {
            write_rr(&mut out, rr)?;
        }
        Ok(out)
    }
}

pub fn build_query(id: u16, qname: &str, qtype: RecordType) -> DnsMessage {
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
            qname: qname.to_string(),
            qtype,
            qclass: 1,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

pub fn build_nxdomain_response(req: &DnsMessage) -> DnsMessage {
    DnsMessage {
        header: DnsHeader {
            id: req.header.id,
            is_response: true,
            opcode: req.header.opcode,
            authoritative: true,
            truncated: false,
            recursion_desired: req.header.recursion_desired,
            recursion_available: true,
            rcode: ResponseCode::NameError,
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

pub fn build_zero_ip_response(req: &DnsMessage, ttl: u32) -> DnsMessage {
    let mut answers = Vec::new();
    for q in &req.questions {
        match q.qtype {
            RecordType::A => answers.push(DnsRecord {
                name: q.qname.clone(),
                rtype: RecordType::A,
                rclass: 1,
                ttl,
                rdata: DnsRdata::A([0, 0, 0, 0]),
            }),
            RecordType::Aaaa => answers.push(DnsRecord {
                name: q.qname.clone(),
                rtype: RecordType::Aaaa,
                rclass: 1,
                ttl,
                rdata: DnsRdata::Aaaa([0; 16]),
            }),
            _ => {}
        }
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

pub fn build_a_response(req: &DnsMessage, ip: [u8; 4], ttl: u32) -> DnsMessage {
    let qname = req
        .questions
        .first()
        .map(|q| q.qname.clone())
        .unwrap_or_default();
    let answers = vec![DnsRecord {
        name: qname,
        rtype: RecordType::A,
        rclass: 1,
        ttl,
        rdata: DnsRdata::A(ip),
    }];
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
            ancount: 1,
            nscount: 0,
            arcount: 0,
        },
        questions: req.questions.clone(),
        answers,
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

pub fn build_aaaa_response(req: &DnsMessage, ip: [u8; 16], ttl: u32) -> DnsMessage {
    let qname = req
        .questions
        .first()
        .map(|q| q.qname.clone())
        .unwrap_or_default();
    let answers = vec![DnsRecord {
        name: qname,
        rtype: RecordType::Aaaa,
        rclass: 1,
        ttl,
        rdata: DnsRdata::Aaaa(ip),
    }];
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
            ancount: 1,
            nscount: 0,
            arcount: 0,
        },
        questions: req.questions.clone(),
        answers,
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

fn read_name(bytes: &[u8], offset: &mut usize) -> QfResult<String> {
    let mut labels = Vec::new();
    let mut cur = *offset;
    let mut jumped = false;
    let mut visited = HashSet::new();
    let mut steps = 0usize;

    loop {
        if cur >= bytes.len() {
            return Err(QfError::dns_malformed("DNS name exceeds packet length"));
        }
        steps += 1;
        if steps > 128 {
            return Err(QfError::dns_malformed("DNS name exceeds max label depth"));
        }
        let len = bytes[cur];
        if len == 0 {
            if !jumped {
                *offset = cur + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if cur + 1 >= bytes.len() {
                return Err(QfError::dns_malformed("truncated DNS compression pointer"));
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (bytes[cur + 1] as usize);
            if !visited.insert(ptr) {
                return Err(QfError::dns_malformed("DNS compression pointer loop"));
            }
            if !jumped {
                *offset = cur + 2;
                jumped = true;
            }
            cur = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err(QfError::dns_malformed("invalid DNS label header bits"));
        }
        let label_len = len as usize;
        if cur + 1 + label_len > bytes.len() {
            return Err(QfError::dns_malformed("DNS label exceeds packet boundary"));
        }
        let label = std::str::from_utf8(&bytes[cur + 1..cur + 1 + label_len])
            .map_err(|_| QfError::dns_malformed("non-UTF8 DNS label"))?;
        labels.push(label.to_ascii_lowercase());
        cur += 1 + label_len;
        if !jumped {
            *offset = cur;
        }
    }

    Ok(labels.join("."))
}

fn read_rr(bytes: &[u8], offset: &mut usize) -> QfResult<DnsRecord> {
    let name = read_name(bytes, offset)?;
    if *offset + 10 > bytes.len() {
        return Err(QfError::dns_malformed("truncated DNS RR header"));
    }
    let rtype = RecordType::from_u16(u16::from_be_bytes([bytes[*offset], bytes[*offset + 1]]));
    let rclass = u16::from_be_bytes([bytes[*offset + 2], bytes[*offset + 3]]);
    let ttl = u32::from_be_bytes([
        bytes[*offset + 4],
        bytes[*offset + 5],
        bytes[*offset + 6],
        bytes[*offset + 7],
    ]);
    let rdlen = u16::from_be_bytes([bytes[*offset + 8], bytes[*offset + 9]]) as usize;
    *offset += 10;
    if *offset + rdlen > bytes.len() {
        return Err(QfError::dns_malformed("truncated DNS RDATA"));
    }
    let slice = &bytes[*offset..*offset + rdlen];
    let rdata = match rtype {
        RecordType::A if rdlen == 4 => DnsRdata::A([slice[0], slice[1], slice[2], slice[3]]),
        RecordType::Aaaa if rdlen == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(slice);
            DnsRdata::Aaaa(arr)
        }
        RecordType::Cname => {
            let mut tmp_off = *offset;
            DnsRdata::Cname(read_name(bytes, &mut tmp_off)?)
        }
        _ => DnsRdata::Raw(slice.to_vec()),
    };
    *offset += rdlen;
    Ok(DnsRecord {
        name,
        rtype,
        rclass,
        ttl,
        rdata,
    })
}

fn write_name(out: &mut Vec<u8>, name: &str) -> QfResult<()> {
    let clean = name.trim_end_matches('.');
    if !clean.is_empty() {
        for label in clean.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(QfError::dns_malformed(format!("invalid DNS label '{label}'")));
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    Ok(())
}

fn write_rr(out: &mut Vec<u8>, rr: &DnsRecord) -> QfResult<()> {
    write_name(out, &rr.name)?;
    out.extend_from_slice(&rr.rtype.to_u16().to_be_bytes());
    out.extend_from_slice(&rr.rclass.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    match &rr.rdata {
        DnsRdata::A(ip) => {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(ip);
        }
        DnsRdata::Aaaa(ip) => {
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(ip);
        }
        DnsRdata::Cname(target) => {
            let mut buf = Vec::new();
            write_name(&mut buf, target)?;
            out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
            out.extend_from_slice(&buf);
        }
        DnsRdata::Txt(items) => {
            let mut buf = Vec::new();
            for s in items {
                let bytes = s.as_bytes();
                let len = bytes.len().min(255);
                buf.push(len as u8);
                buf.extend_from_slice(&bytes[..len]);
            }
            out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
            out.extend_from_slice(&buf);
        }
        DnsRdata::Raw(raw) => {
            out.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            out.extend_from_slice(raw);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_dns_query_and_nxdomain_and_rejects_pointer_loops() {
        let q = build_query(0x1234, "ads.qf.test", RecordType::A);
        let wire = q.to_wire().expect("encode");
        let parsed = DnsMessage::from_wire(&wire).expect("decode");
        assert_eq!(parsed.header.id, 0x1234);
        assert_eq!(parsed.questions[0].qname, "ads.qf.test");

        let resp = build_nxdomain_response(&parsed);
        let rwire = resp.to_wire().expect("encode resp");
        let rparsed = DnsMessage::from_wire(&rwire).expect("decode resp");
        assert_eq!(rparsed.header.rcode, ResponseCode::NameError);

        // Pointer loop at offset 12 pointing back to offset 12 (0xC0 0x0C)
        let mut loop_pkt = vec![0u8; 18];
        loop_pkt[5] = 1; // qdcount = 1
        loop_pkt[12] = 0xc0;
        loop_pkt[13] = 0x0c;
        assert!(DnsMessage::from_wire(&loop_pkt).is_err());
    }
}
