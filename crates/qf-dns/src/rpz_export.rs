use qf_compiler::ir::{CompiledPattern, CompiledPolicy};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpzExportReport {
    pub exported_hosts: usize,
    pub skipped_shared_hosts: Vec<String>,
    pub skipped_exception_hosts: Vec<String>,
    pub rpz_zone_text: String,
    pub hosts_file_text: String,
}

/// Exports host-wide block rules into RPZ and `/etc/hosts` formats while refusing to
/// export whole-host sinkholes for hosts that have path-scoped ad/content rules or active exceptions.
pub fn export_rpz_and_hosts(policy: &CompiledPolicy) -> RpzExportReport {
    let mut host_blocks: BTreeSet<String> = BTreeSet::new();
    let mut host_exceptions: BTreeSet<String> = BTreeSet::new();
    let mut path_scoped_hosts: BTreeSet<String> = BTreeSet::new();

    for rule in &policy.network_rules {
        if let CompiledPattern::DomainAnchored {
            domain,
            remainder,
            ..
        } = &rule.pattern
        {
            if remainder.is_some() {
                path_scoped_hosts.insert(domain.clone());
                continue;
            }
            if rule.is_exception {
                host_exceptions.insert(domain.clone());
            } else if rule.include_domains.is_empty()
                && rule.exclude_domains.is_empty()
                && rule.third_party.is_none()
            {
                host_blocks.insert(domain.clone());
            }
        }
    }

    let mut skipped_shared = Vec::new();
    let mut skipped_exc = Vec::new();
    let mut final_hosts = BTreeMap::new();

    for h in host_blocks {
        if path_scoped_hosts.contains(&h) {
            skipped_shared.push(h);
            continue;
        }
        if host_exceptions.contains(&h) {
            skipped_exc.push(h);
            continue;
        }
        final_hosts.insert(h, ());
    }

    let mut rpz = String::from(
        "$TTL 60\n@ IN SOA localhost. root.localhost. 1 3600 600 86400 60\n@ IN NS localhost.\n",
    );
    let mut hosts_txt = String::from("# Quietframe Safe Hosts Policy Export\n");

    for h in final_hosts.keys() {
        rpz.push_str(&format!("{h} IN CNAME .\n*.{h} IN CNAME .\n"));
        hosts_txt.push_str(&format!("0.0.0.0 {h}\n"));
    }

    RpzExportReport {
        exported_hosts: final_hosts.len(),
        skipped_shared_hosts: skipped_shared,
        skipped_exception_hosts: skipped_exc,
        rpz_zone_text: rpz,
        hosts_file_text: hosts_txt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::default_builtin_lists;

    #[test]
    fn rpz_export_includes_tracker_hosts_and_skips_shared_media_host() {
        let bundle = default_builtin_lists().expect("bundle");
        let refs: Vec<&_> = bundle.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, 1_765_000_100).expect("compile");
        let export = export_rpz_and_hosts(&policy);
        assert!(export.hosts_file_text.contains("0.0.0.0 beacon.qf.test"));
        assert!(!export.hosts_file_text.contains("shared-media.qf.test"));
    }
}
