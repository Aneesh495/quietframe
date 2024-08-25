//! Local optional RFC 1035 DNS policy service with TTL/skew-guarded cache,
//! atomic hot-reload, and explicit same-host ad/content limitation explanations.

pub mod acl_policy;
pub mod cache;
pub mod doh;
pub mod doh_wire;
pub mod dot_codec;
pub mod edns_codec;
pub mod forwarder;
pub mod metrics_export;
pub mod packet;
pub mod policy;
pub mod rpz_export;
pub mod server;
pub mod split_horizon;
pub mod tcp_pool;
pub mod wildcard_zone;
pub mod wire_fuzz;
pub mod zone_engine;
pub mod zone_transfer;

pub use cache::{CacheStats, DnsCacheEntry, DnsPolicyCache};
pub use packet::{
    build_a_response, build_aaaa_response, build_nxdomain_response, build_zero_ip_response,
    DnsHeader, DnsMessage, DnsQuestion, DnsRdata, DnsRecord, RecordType, ResponseCode,
};
pub use policy::{
    DnsAction, DnsBlockMode, DnsDecision, DnsPolicyEngine, SharedHostLimitation,
};
pub use server::{DnsServerConfig, DnsServerHandle, DnsServerStats, LocalZoneRecord};
