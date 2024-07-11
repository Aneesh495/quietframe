use crate::policy::{DnsAction, DnsDecision};
use qf_core::metrics::{OpenMetricsRegistry, WelfordTracker};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Privacy-preserving DNS telemetry accumulator keeping rolling latency statistics
/// and host-redacted category/outcome counters cleanly in memory.
#[derive(Debug, Clone, Default)]
pub struct DnsMetricsCollector {
    pub total_queries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub blocked_hosts: u64,
    pub allowed_hosts: u64,
    pub shared_host_caveats_surfaced: u64,
    pub policy_reload_count: u64,
    pub latency_micros: WelfordTracker,
    pub list_hit_counts: BTreeMap<String, u64>,
}

/// Snapshot summary serialized cleanly to JSON endpoints or CLI diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsMetricsSnapshot {
    pub total_queries: u64,
    pub cache_hit_ratio: f64,
    pub blocked_hosts: u64,
    pub allowed_hosts: u64,
    pub shared_host_caveats_surfaced: u64,
    pub policy_reload_count: u64,
    pub mean_eval_micros: f64,
    pub stddev_eval_micros: f64,
    pub list_hit_counts: BTreeMap<String, u64>,
}

impl DnsMetricsCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a single evaluated `DnsDecision` and microsecond latency without storing PII/raw queries.
    pub fn observe_decision(&mut self, decision: &DnsDecision, eval_micros: f64) {
        self.total_queries += 1;
        if decision.from_cache {
            self.cache_hits += 1;
        } else {
            self.cache_misses += 1;
        }
        match decision.action {
            DnsAction::BlockHost => self.blocked_hosts += 1,
            DnsAction::AllowHost => self.allowed_hosts += 1,
        }
        if decision.shared_host_limitation.has_path_level_rules_for_host {
            self.shared_host_caveats_surfaced += 1;
        }
        if let Some(lid) = &decision.list_id {
            *self.list_hit_counts.entry(lid.clone()).or_insert(0) += 1;
        }
        self.latency_micros.record(eval_micros);
    }

    pub fn record_policy_reload(&mut self) {
        self.policy_reload_count += 1;
    }

    pub fn snapshot(&self) -> DnsMetricsSnapshot {
        let hit_ratio = if self.total_queries == 0 {
            0.0
        } else {
            (self.cache_hits as f64) / (self.total_queries as f64)
        };
        DnsMetricsSnapshot {
            total_queries: self.total_queries,
            cache_hit_ratio: hit_ratio,
            blocked_hosts: self.blocked_hosts,
            allowed_hosts: self.allowed_hosts,
            shared_host_caveats_surfaced: self.shared_host_caveats_surfaced,
            policy_reload_count: self.policy_reload_count,
            mean_eval_micros: self.latency_micros.mean,
            stddev_eval_micros: self.latency_micros.stddev(),
            list_hit_counts: self.list_hit_counts.clone(),
        }
    }

    /// Exports DNS telemetry in OpenMetrics / Prometheus text format.
    pub fn render_openmetrics(&self) -> String {
        let mut reg = OpenMetricsRegistry::new();
        reg.set_counter("qf_dns_queries", "Total DNS queries evaluated", self.total_queries);
        reg.set_counter("qf_dns_cache_hits", "DNS policy cache hits", self.cache_hits);
        reg.set_counter("qf_dns_cache_misses", "DNS policy cache misses", self.cache_misses);
        reg.set_counter("qf_dns_blocked_hosts", "DNS queries sinkholed by policy", self.blocked_hosts);
        reg.set_counter("qf_dns_allowed_hosts", "DNS queries allowed by policy", self.allowed_hosts);
        reg.set_counter(
            "qf_dns_shared_host_warnings",
            "Queries touching shared ad/content hosts with path blindness notes",
            self.shared_host_caveats_surfaced,
        );
        reg.set_counter("qf_dns_policy_reloads", "Atomic policy reloads executed", self.policy_reload_count);
        reg.set_gauge("qf_dns_eval_latency_mean_micros", "Mean DNS decision latency (us)", self.latency_micros.mean);
        reg.render_openmetrics()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DnsBlockMode, DnsPolicyEngine};
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn records_cache_hits_shared_host_notes_and_openmetrics() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");
        let mut eng = DnsPolicyEngine::new(policy, &cfg, DnsBlockMode::NxDomain, 60);
        let mut metrics = DnsMetricsCollector::new();

        let d1 = eng.evaluate_host("beacon.qf.test", BUILTIN_ISSUED_UNIX + 10);
        metrics.observe_decision(&d1, 14.0);
        let d2 = eng.evaluate_host("beacon.qf.test", BUILTIN_ISSUED_UNIX + 11);
        metrics.observe_decision(&d2, 3.0);
        let d3 = eng.evaluate_host("shared-media.qf.test", BUILTIN_ISSUED_UNIX + 11);
        metrics.observe_decision(&d3, 18.0);

        let snap = metrics.snapshot();
        assert_eq!(snap.total_queries, 3);
        assert_eq!(snap.blocked_hosts, 2);
        assert_eq!(snap.allowed_hosts, 1);
        assert_eq!(snap.shared_host_caveats_surfaced, 1);
        assert!(snap.cache_hit_ratio > 0.0);

        let prom = metrics.render_openmetrics();
        assert!(prom.contains("qf_dns_queries_total 3"));
    }
}
