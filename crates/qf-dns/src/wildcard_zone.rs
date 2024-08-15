use qf_core::dnssec_labels::CanonicalDnsLabels;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Disposition produced by evaluating a query hostname against an RFC 4592 wildcard zone table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WildcardLookupResult {
    ExactHostMatch {
        matched_fqdn: String,
        target_ip: Ipv4Addr,
        ttl: u32,
    },
    WildcardSynthesized {
        matched_wildcard: String,
        target_ip: Ipv4Addr,
        ttl: u32,
    },
    ShadowedEmptyNonTerminal {
        blocking_subdomain: String,
        explanation: String,
    },
    NoMatchNxDomain {
        soa_negative_ttl: u32,
    },
}

#[derive(Debug, Clone)]
struct WildcardZoneEntry {
    labels: CanonicalDnsLabels,
    ip: Ipv4Addr,
    ttl: u32,
}

/// Deterministic local authoritative micro-zone supporting exact host answers AND
/// RFC 4592 Section 2.2 closest-encloser wildcard synthesis (plus empty non-terminal shadowing!).
#[derive(Debug, Clone)]
pub struct WildcardMicroZone {
    zone_apex: CanonicalDnsLabels,
    soa_negative_ttl: u32,
    exact_records: BTreeMap<String, WildcardZoneEntry>,
    wildcard_records: BTreeMap<String, WildcardZoneEntry>,
}

impl WildcardMicroZone {
    pub fn new(zone_apex: &str, soa_negative_ttl: u32) -> QfResult<Self> {
        Ok(Self {
            zone_apex: CanonicalDnsLabels::parse(zone_apex)?,
            soa_negative_ttl: soa_negative_ttl.clamp(5, 3600),
            exact_records: BTreeMap::new(),
            wildcard_records: BTreeMap::new(),
        })
    }

    /// Registers an exact or leftmost-wildcard (`*.sub.zone.qf.test`) record inside the zone.
    pub fn insert(&mut self, domain: &str, ip: Ipv4Addr, ttl: u32) -> QfResult<()> {
        let parsed = CanonicalDnsLabels::parse(domain)?;
        let apex_len = self.zone_apex.labels.len();
        if parsed.labels.len() < apex_len
            || parsed.labels[parsed.labels.len() - apex_len..] != self.zone_apex.labels[..]
        {
            return Err(QfError::invalid_idna(format!(
                "record `{domain}` falls outside zone apex `{}`",
                self.zone_apex.fqdn
            )));
        }

        let entry = WildcardZoneEntry {
            labels: parsed.clone(),
            ip,
            ttl: ttl.clamp(5, 86_400),
        };
        if parsed.is_wildcard {
            self.wildcard_records.insert(parsed.fqdn, entry);
        } else {
            self.exact_records.insert(parsed.fqdn, entry);
        }
        Ok(())
    }

    /// Resolves `qname` according to RFC 4592 precedence:
    /// 1. Exact record wins immediately;
    /// 2. Empty non-terminals (e.g. a sibling record exists at `a.b.zone` when querying `b.zone`)
    ///    shadow higher wildcards cleanly (`ShadowedEmptyNonTerminal`);
    /// 3. Walk ancestor parents bottom-up testing `*.<parent>` until zone apex.
    pub fn resolve(&self, qname: &str) -> QfResult<WildcardLookupResult> {
        let query = CanonicalDnsLabels::parse(qname)?;
        if let Some(exact) = self.exact_records.get(&query.fqdn) {
            return Ok(WildcardLookupResult::ExactHostMatch {
                matched_fqdn: exact.labels.fqdn.clone(),
                target_ip: exact.ip,
                ttl: exact.ttl,
            });
        }

        // Check RFC 4592 closest encloser & empty non-terminal shadow guard:
        // if any exact record has `query.fqdn` as a strict suffix ancestor, wildcard synthesis stops!
        for rec in self.exact_records.values() {
            if rec.labels.labels.len() > query.labels.len() {
                let tail_idx = rec.labels.labels.len() - query.labels.len();
                if rec.labels.labels[tail_idx..] == query.labels[..] {
                    return Ok(WildcardLookupResult::ShadowedEmptyNonTerminal {
                        blocking_subdomain: rec.labels.fqdn.clone(),
                        explanation: format!(
                            "RFC 4592: empty non-terminal `{}` shadowed by descendant `{}`",
                            query.fqdn, rec.labels.fqdn
                        ),
                    });
                }
            }
        }

        let mut cursor_opt = query.parent();
        while let Some(parent) = cursor_opt {
            if parent.labels.len() < self.zone_apex.labels.len() {
                break;
            }
            let star_fqdn = if parent.fqdn == "." {
                "*.".to_string()
            } else {
                format!("*.{}", parent.fqdn)
            };
            if let Some(wc) = self.wildcard_records.get(&star_fqdn) {
                return Ok(WildcardLookupResult::WildcardSynthesized {
                    matched_wildcard: wc.labels.fqdn.clone(),
                    target_ip: wc.ip,
                    ttl: wc.ttl,
                });
            }
            // If an exact node exists at `parent`, no higher wildcard may cross it
            if self.exact_records.contains_key(&parent.fqdn) {
                break;
            }
            cursor_opt = parent.parent();
        }

        Ok(WildcardLookupResult::NoMatchNxDomain {
            soa_negative_ttl: self.soa_negative_ttl,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_rfc4592_wildcard_synthesis_and_empty_non_terminal_shadowing() {
        let mut zone = WildcardMicroZone::new("qf.test", 45).expect("zone");
        zone.insert("*.ads.qf.test", Ipv4Addr::UNSPECIFIED, 60)
            .expect("wc");
        zone.insert("safe.ads.qf.test", Ipv4Addr::new(127, 0, 0, 2), 60)
            .expect("exact");
        zone.insert("deep.branch.ads.qf.test", Ipv4Addr::new(127, 0, 0, 3), 60)
            .expect("deep");

        // Arbitrary sibling hits `*.ads.qf.test`
        assert!(matches!(
            zone.resolve("random.ads.qf.test").expect("res"),
            WildcardLookupResult::WildcardSynthesized { .. }
        ));
        // Exact overrides wildcard
        assert!(matches!(
            zone.resolve("safe.ads.qf.test").expect("exact"),
            WildcardLookupResult::ExactHostMatch { .. }
        ));
        // Querying `branch.ads.qf.test` (empty non-terminal above `deep.branch.ads.qf.test`) shadows `*.ads.qf.test`
        assert!(matches!(
            zone.resolve("branch.ads.qf.test").expect("ent"),
            WildcardLookupResult::ShadowedEmptyNonTerminal { .. }
        ));
    }
}
