use qf_core::ip_cidr::CidrBlock;
use qf_core::QfResult;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Policy enforcement profile bound to a source client subnet in `DnsAclTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubnetProfileAction {
    /// Enforce active blocklist + return NXDOMAIN/0.0.0.0.
    EnforcePolicy,
    /// Log/explain hits without blocking DNS resolution (audit/passthrough).
    MonitorOnly,
    /// Bypass policy filtering completely (trusted admin / lab bypass subnet).
    BypassPolicy,
    /// Refuse DNS queries cleanly with RFC 1035 RCODE=5 (REFUSED).
    RefuseClient,
}

/// Ordered ACL rule matching a source client IP CIDR block against a policy profile and QPS cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSubnetRule {
    pub rule_name: String,
    pub cidr: CidrBlock,
    pub action: SubnetProfileAction,
    pub max_qps: u32,
    pub priority: u32,
}

/// Result of resolving client ACL + per-subnet token bucket rate limiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclDecision {
    pub matched_rule: String,
    pub action: SubnetProfileAction,
    pub rate_limited: bool,
    pub remaining_budget: u32,
}

#[derive(Debug, Clone)]
struct BucketState {
    window_sec: u64,
    used: u32,
}

/// Deterministic CIDR access-control and rate-limit router for the local DNS policy server.
/// Evaluated purely in memory; default fallback action applies when no rule matches.
#[derive(Debug, Clone)]
pub struct DnsAclTable {
    rules: Vec<DnsSubnetRule>,
    default_action: SubnetProfileAction,
    default_max_qps: u32,
    windows: BTreeMap<String, BucketState>,
}

impl DnsAclTable {
    pub fn new(default_action: SubnetProfileAction, default_max_qps: u32) -> Self {
        Self {
            rules: Vec::new(),
            default_action,
            default_max_qps,
            windows: BTreeMap::new(),
        }
    }

    /// Creates a loopback-first default ACL allowing localhost with moderate rate bounds
    /// while refusing external unconfigured clients by default.
    pub fn loopback_strict_default() -> QfResult<Self> {
        let mut table = Self::new(SubnetProfileAction::RefuseClient, 200);
        table.add_rule(DnsSubnetRule {
            rule_name: "loopback-v4".to_string(),
            cidr: CidrBlock::parse("127.0.0.0/8")?,
            action: SubnetProfileAction::EnforcePolicy,
            max_qps: 2_000,
            priority: 10,
        });
        table.add_rule(DnsSubnetRule {
            rule_name: "loopback-v6".to_string(),
            cidr: CidrBlock::parse("::1/128")?,
            action: SubnetProfileAction::EnforcePolicy,
            max_qps: 2_000,
            priority: 10,
        });
        Ok(table)
    }

    /// Inserts or replaces an ACL rule sorted deterministically by ascending `priority`,
    /// then descending CIDR prefix specificity.
    pub fn add_rule(&mut self, rule: DnsSubnetRule) {
        self.rules.retain(|r| r.rule_name != rule.rule_name);
        self.rules.push(rule);
        self.rules.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| b.cidr.prefix_len.cmp(&a.cidr.prefix_len))
                .then_with(|| a.rule_name.cmp(&b.rule_name))
        });
    }

    /// Evaluates client IP permissions and enforces per-rule fixed-window QPS quotas.
    pub fn evaluate_client(&mut self, client_ip: IpAddr, now_unix: u64) -> AclDecision {
        let (rule_name, action, max_qps) = self
            .rules
            .iter()
            .find(|r| r.cidr.contains(client_ip))
            .map(|r| (r.rule_name.clone(), r.action, r.max_qps))
            .unwrap_or_else(|| {
                (
                    "default-fallback".to_string(),
                    self.default_action,
                    self.default_max_qps,
                )
            });

        let bucket_key = format!("{rule_name}:{client_ip}");
        let state = self.windows.entry(bucket_key).or_insert(BucketState {
            window_sec: now_unix,
            used: 0,
        });
        if state.window_sec != now_unix {
            state.window_sec = now_unix;
            state.used = 0;
        }

        if action == SubnetProfileAction::RefuseClient {
            return AclDecision {
                matched_rule: rule_name,
                action,
                rate_limited: false,
                remaining_budget: 0,
            };
        }

        if max_qps > 0 && state.used >= max_qps {
            return AclDecision {
                matched_rule: rule_name,
                action: SubnetProfileAction::RefuseClient,
                rate_limited: true,
                remaining_budget: 0,
            };
        }

        state.used = state.used.saturating_add(1);
        let remaining = if max_qps == 0 {
            u32::MAX
        } else {
            max_qps.saturating_sub(state.used)
        };

        AclDecision {
            matched_rule: rule_name,
            action,
            rate_limited: false,
            remaining_budget: remaining,
        }
    }

    pub fn rules(&self) -> &[DnsSubnetRule] {
        &self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_longest_prefix_acl_and_enforces_qps_cap() {
        let mut acl = DnsAclTable::loopback_strict_default().expect("default acl");
        acl.add_rule(DnsSubnetRule {
            rule_name: "lab-monitor".to_string(),
            cidr: CidrBlock::parse("10.42.0.0/16").expect("cidr"),
            action: SubnetProfileAction::MonitorOnly,
            max_qps: 2,
            priority: 20,
        });
        acl.add_rule(DnsSubnetRule {
            rule_name: "lab-bypass".to_string(),
            cidr: CidrBlock::parse("10.42.9.0/24").expect("cidr"),
            action: SubnetProfileAction::BypassPolicy,
            max_qps: 5,
            priority: 20,
        });

        let bypass_ip: IpAddr = "10.42.9.55".parse().unwrap();
        let d0 = acl.evaluate_client(bypass_ip, 100);
        assert_eq!(d0.matched_rule, "lab-bypass");
        assert_eq!(d0.action, SubnetProfileAction::BypassPolicy);

        let monitor_ip: IpAddr = "10.42.1.10".parse().unwrap();
        assert!(!acl.evaluate_client(monitor_ip, 100).rate_limited);
        assert!(!acl.evaluate_client(monitor_ip, 100).rate_limited);
        let throttled = acl.evaluate_client(monitor_ip, 100);
        assert!(throttled.rate_limited);
        assert_eq!(throttled.action, SubnetProfileAction::RefuseClient);

        // New second resets per-window budget.
        assert!(!acl.evaluate_client(monitor_ip, 101).rate_limited);

        // Unknown public IP refused by strict fallback.
        let ext_ip: IpAddr = "198.51.100.7".parse().unwrap();
        let ext = acl.evaluate_client(ext_ip, 101);
        assert_eq!(ext.action, SubnetProfileAction::RefuseClient);
        assert!(!ext.rate_limited);
    }
}
