use crate::acl_policy::{AclDecision, DnsAclTable, SubnetProfileAction};
use crate::policy::{DnsAction, DnsBlockMode, DnsDecision, DnsPolicyEngine, SharedHostLimitation};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

/// Named horizon view assigned to incoming client subnets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HorizonView {
    LoopbackLab,
    PrivateInternal,
    ExternalRestricted,
}

/// Complete split-horizon DNS resolution record combining ACLs, local synthetic overrides,
/// and policy engine explanations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitHorizonVerdict {
    pub view: HorizonView,
    pub acl: AclDecision,
    pub resolved_override_ip: Option<Ipv4Addr>,
    pub decision: Option<DnsDecision>,
    pub served_rcode: u8,
    pub note: String,
}

/// Routes DNS policy lookups cleanly across client-subnet horizons:
/// 1. Enforces ACL & fixed-window QPS limits first,
/// 2. Resolves view-local A records (such as `.qf.test` synthetic lab overrides),
/// 3. Applies `DnsPolicyEngine` according to `SubnetProfileAction` (`Enforce`, `Monitor`, `Bypass`, `Refuse`).
pub struct SplitHorizonRouter {
    acl: DnsAclTable,
    engine: DnsPolicyEngine,
    internal_zone_overrides: BTreeMap<String, Ipv4Addr>,
    lab_zone_overrides: BTreeMap<String, Ipv4Addr>,
}

impl SplitHorizonRouter {
    pub fn new(acl: DnsAclTable, engine: DnsPolicyEngine) -> Self {
        Self {
            acl,
            engine,
            internal_zone_overrides: BTreeMap::new(),
            lab_zone_overrides: BTreeMap::new(),
        }
    }

    pub fn register_view_record(&mut self, view: HorizonView, host: &str, ip: Ipv4Addr) {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        match view {
            HorizonView::LoopbackLab => {
                self.lab_zone_overrides.insert(clean, ip);
            }
            HorizonView::PrivateInternal => {
                self.internal_zone_overrides.insert(clean, ip);
            }
            HorizonView::ExternalRestricted => {}
        }
    }

    /// Evaluates `qname` for `client_ip` under the active horizon view at `now_unix`.
    pub fn resolve_for_client(
        &mut self,
        client_ip: IpAddr,
        qname: &str,
        now_unix: u64,
    ) -> SplitHorizonVerdict {
        let view = classify_horizon_view(client_ip);
        let acl = self.acl.evaluate_client(client_ip, now_unix);

        if acl.action == SubnetProfileAction::RefuseClient {
            return SplitHorizonVerdict {
                view,
                acl,
                resolved_override_ip: None,
                decision: None,
                served_rcode: 5, // REFUSED
                note: "Client subnet denied or rate-limited by DNS ACL policy.".to_string(),
            };
        }

        let clean_host = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        let view_ip = match view {
            HorizonView::LoopbackLab => self.lab_zone_overrides.get(&clean_host).copied(),
            HorizonView::PrivateInternal => self.internal_zone_overrides.get(&clean_host).copied(),
            HorizonView::ExternalRestricted => None,
        };

        if acl.action == SubnetProfileAction::BypassPolicy {
            return SplitHorizonVerdict {
                view,
                acl,
                resolved_override_ip: view_ip.or(Some(Ipv4Addr::new(127, 0, 0, 2))),
                decision: Some(DnsDecision {
                    query_host: clean_host,
                    action: DnsAction::AllowHost,
                    block_mode: None,
                    matched_rule_id: None,
                    list_id: None,
                    ttl_secs: 60,
                    from_cache: false,
                    policy_sha256: self.engine.policy_sha256().to_string(),
                    shared_host_limitation: SharedHostLimitation {
                        has_path_level_rules_for_host: false,
                        path_level_ad_rules: vec![],
                        path_level_allow_rules: vec![],
                        dns_can_differentiate_paths: false,
                        explanation: "Client subnet configured with policy bypass profile.".to_string(),
                    },
                    explanation: "Allowed unconditionally via subnet BypassPolicy ACL.".to_string(),
                }),
                served_rcode: 0,
                note: "Subnet configured for BypassPolicy.".to_string(),
            };
        }

        let decision = self.engine.evaluate_host(&clean_host, now_unix);
        if acl.action == SubnetProfileAction::MonitorOnly {
            return SplitHorizonVerdict {
                view,
                acl,
                resolved_override_ip: view_ip.or(Some(Ipv4Addr::new(127, 0, 0, 2))),
                decision: Some(decision),
                served_rcode: 0,
                note: "MonitorOnly subnet: policy hit recorded without sinkholing response."
                    .to_string(),
            };
        }

        match decision.action {
            DnsAction::BlockHost => {
                let rcode = match decision.block_mode {
                    Some(DnsBlockMode::ZeroIp) => 0,
                    _ => 3, // NXDOMAIN
                };
                SplitHorizonVerdict {
                    view,
                    acl,
                    resolved_override_ip: if rcode == 0 {
                        Some(Ipv4Addr::UNSPECIFIED)
                    } else {
                        None
                    },
                    decision: Some(decision),
                    served_rcode: rcode,
                    note: "Blocked by active host policy under EnforcePolicy profile.".to_string(),
                }
            }
            DnsAction::AllowHost => SplitHorizonVerdict {
                view,
                acl,
                resolved_override_ip: view_ip.or(Some(Ipv4Addr::new(127, 0, 0, 2))),
                decision: Some(decision),
                served_rcode: 0,
                note: "Allowed by policy engine.".to_string(),
            },
        }
    }
}

fn classify_horizon_view(ip: IpAddr) -> HorizonView {
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => HorizonView::LoopbackLab,
        IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => HorizonView::PrivateInternal,
        IpAddr::V6(v6) if v6.is_loopback() => HorizonView::LoopbackLab,
        IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => HorizonView::PrivateInternal,
        _ => HorizonView::ExternalRestricted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_policy::DnsSubnetRule;
    use qf_compiler::compile_lists;
    use qf_core::ip_cidr::CidrBlock;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn enforces_split_horizon_views_monitor_and_enforce() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let mut acl = DnsAclTable::loopback_strict_default().expect("acl");
        acl.add_rule(DnsSubnetRule {
            rule_name: "monitor-internal".to_string(),
            cidr: CidrBlock::parse("10.0.0.0/8").expect("cidr"),
            action: SubnetProfileAction::MonitorOnly,
            max_qps: 100,
            priority: 20,
        });

        let eng = DnsPolicyEngine::new(policy, &cfg, DnsBlockMode::NxDomain, 60);
        let mut router = SplitHorizonRouter::new(acl, eng);
        router.register_view_record(
            HorizonView::LoopbackLab,
            "shared-media.qf.test",
            Ipv4Addr::new(127, 0, 0, 1),
        );

        let local_blocked = router.resolve_for_client(
            "127.0.0.1".parse().unwrap(),
            "beacon.qf.test",
            BUILTIN_ISSUED_UNIX + 10,
        );
        assert_eq!(local_blocked.view, HorizonView::LoopbackLab);
        assert_eq!(local_blocked.served_rcode, 3);

        let local_shared = router.resolve_for_client(
            "127.0.0.1".parse().unwrap(),
            "shared-media.qf.test",
            BUILTIN_ISSUED_UNIX + 10,
        );
        assert_eq!(local_shared.served_rcode, 0);
        assert_eq!(
            local_shared.resolved_override_ip,
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );

        let internal_mon = router.resolve_for_client(
            "10.1.2.3".parse().unwrap(),
            "beacon.qf.test",
            BUILTIN_ISSUED_UNIX + 10,
        );
        assert_eq!(internal_mon.view, HorizonView::PrivateInternal);
        assert_eq!(internal_mon.served_rcode, 0);

        let ext = router.resolve_for_client(
            "198.51.100.42".parse().unwrap(),
            "beacon.qf.test",
            BUILTIN_ISSUED_UNIX + 10,
        );
        assert_eq!(ext.served_rcode, 5);
    }
}
