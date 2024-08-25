use qf_core::crypto::sha256_hex;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Single RFC 1995 IXFR-style incremental zone journal delta between two serial revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneDeltaChunk {
    pub from_serial: u32,
    pub to_serial: u32,
    pub added_blocked_hosts: Vec<String>,
    pub removed_blocked_hosts: Vec<String>,
    pub snapshot_sha256: String,
}

/// Complete monotonic SOA-serial zone snapshot history enabling incremental RPZ/IXFR updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZoneSerialJournal {
    pub zone_name: String,
    pub current_serial: u32,
    pub active_hosts: BTreeSet<String>,
    pub history: Vec<ZoneDeltaChunk>,
}

impl ZoneSerialJournal {
    /// Initializes a zone journal at serial 1 with an initial host set.
    pub fn initialize(zone_name: impl Into<String>, initial_hosts: &[String]) -> QfResult<Self> {
        let name = zone_name.into().trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(QfError::config_invalid("DNS zone name cannot be empty"));
        }
        let mut active = BTreeSet::new();
        for h in initial_hosts {
            let clean = h.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                active.insert(clean);
            }
        }
        let snap_sha = hash_host_set(&active);
        let added: Vec<String> = active.iter().cloned().collect();
        Ok(Self {
            zone_name: name,
            current_serial: 1,
            active_hosts: active,
            history: vec![ZoneDeltaChunk {
                from_serial: 0,
                to_serial: 1,
                added_blocked_hosts: added,
                removed_blocked_hosts: Vec::new(),
                snapshot_sha256: snap_sha,
            }],
        })
    }

    /// Commits a new host snapshot under a strictly advancing serial (`new_serial > current_serial`),
    /// recording only minimal IXFR-style host additions/deletions.
    pub fn commit_revision(
        &mut self,
        next_hosts: &[String],
        new_serial: u32,
    ) -> QfResult<&ZoneDeltaChunk> {
        if new_serial <= self.current_serial {
            return Err(QfError::config_invalid(format!(
                "RFC 1995 serial violation: incoming serial {new_serial} <= current {}",
                self.current_serial
            )));
        }

        let mut next_set = BTreeSet::new();
        for h in next_hosts {
            let clean = h.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                next_set.insert(clean);
            }
        }

        let added: Vec<String> = next_set.difference(&self.active_hosts).cloned().collect();
        let removed: Vec<String> = self.active_hosts.difference(&next_set).cloned().collect();

        let prev_serial = self.current_serial;
        self.active_hosts = next_set;
        self.current_serial = new_serial;
        let snapshot_sha256 = hash_host_set(&self.active_hosts);

        self.history.push(ZoneDeltaChunk {
            from_serial: prev_serial,
            to_serial: new_serial,
            added_blocked_hosts: added,
            removed_blocked_hosts: removed,
            snapshot_sha256,
        });
        Ok(self.history.last().expect("just pushed"))
    }

    /// Extracts ordered IXFR deltas starting cleanly after `client_serial`.
    pub fn ixfr_since(&self, client_serial: u32) -> QfResult<Vec<ZoneDeltaChunk>> {
        if client_serial > self.current_serial {
            return Err(QfError::config_invalid(format!(
                "client serial {client_serial} ahead of authoritative serial {}",
                self.current_serial
            )));
        }
        Ok(self
            .history
            .iter()
            .filter(|d| d.from_serial >= client_serial && d.to_serial > client_serial)
            .cloned()
            .collect())
    }

    /// Renders full AXFR RPZ directives for the active zone state.
    pub fn render_axfr_rpz(&self) -> String {
        let mut out = format!(
            "; AXFR Zone: {} (Serial {})\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. {} 300 60 604800 60\n",
            self.zone_name, self.current_serial, self.current_serial
        );
        for h in &self.active_hosts {
            out.push_str(&format!("{h} IN CNAME .\n"));
        }
        out
    }
}

fn hash_host_set(set: &BTreeSet<String>) -> String {
    let mut joined = String::new();
    for h in set {
        joined.push_str(h);
        joined.push('\n');
    }
    sha256_hex(joined.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_monotonic_ixfr_deltas_and_rejects_serial_downgrade() {
        let mut journal =
            ZoneSerialJournal::initialize("rpz.qf.test", &["ads.qf.test".into(), "pixel.qf.test".into()])
                .expect("init");
        let delta = journal
            .commit_revision(&["ads.qf.test".into(), "beacon.qf.test".into()], 2)
            .expect("commit");
        assert_eq!(delta.added_blocked_hosts, vec!["beacon.qf.test".to_string()]);
        assert_eq!(delta.removed_blocked_hosts, vec!["pixel.qf.test".to_string()]);

        // Non-increasing serial fails cleanly
        assert!(journal.commit_revision(&[], 2).is_err());

        let ixfr = journal.ixfr_since(1).expect("ixfr");
        assert_eq!(ixfr.len(), 1);
        assert_eq!(ixfr[0].to_serial, 2);

        let axfr = journal.render_axfr_rpz();
        assert!(axfr.contains("Serial 2"));
        assert!(axfr.contains("beacon.qf.test IN CNAME ."));
    }
}
