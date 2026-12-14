use crate::decision_tree::ProtectiveDecision;
use crate::privacy::PrivacySettings;
use qf_core::audit_log::{AuditEventKind, HashChainedAuditLog};
use qf_core::QfResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectiveAuditTrail {
    pub log: HashChainedAuditLog,
    pub suppressed_events_due_to_telemetry_off: u64,
}

impl ProtectiveAuditTrail {
    pub fn new(settings: &PrivacySettings) -> Self {
        Self {
            log: HashChainedAuditLog::new(settings.keep_query_details_private),
            suppressed_events_due_to_telemetry_off: 0,
        }
    }

    /// Records a local protective warning decision only when local telemetry is enabled,
    /// keeping query strings private at all times.
    pub fn record_decision(
        &mut self,
        settings: &PrivacySettings,
        decision: &ProtectiveDecision,
        timestamp_unix: u64,
    ) -> bool {
        if !settings.telemetry_enabled {
            self.suppressed_events_due_to_telemetry_off += 1;
            return false;
        }
        self.log.keep_query_details_private = settings.keep_query_details_private;
        self.log.append(
            timestamp_unix,
            AuditEventKind::ProtectiveWarningEvaluated,
            "protective-tree",
            &decision.redacted_url,
            &format!(
                "outcome={:?}, entry={}",
                decision.outcome,
                decision.matched_list_entry.as_deref().unwrap_or("none")
            ),
        );
        true
    }

    pub fn verify_integrity(&self) -> QfResult<()> {
        self.log.verify_chain()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision_tree::{evaluate_protective_warning, ProtectiveEvalInput};
    use crate::feed::default_inert_reputation_feed;
    use qf_core::ResourceType;

    #[test]
    fn suppresses_audit_recording_when_telemetry_is_off() {
        let feed = default_inert_reputation_feed().expect("feed");
        let off_settings = PrivacySettings {
            protective_warning_opt_in: true,
            telemetry_enabled: false,
            keep_query_details_private: true,
        };
        let dec = evaluate_protective_warning(
            &feed,
            &off_settings,
            &ProtectiveEvalInput {
                target_url: "https://malvertising-sim.qf.test/r?x=1".to_string(),
                redirect_chain: vec![],
                resource_type: ResourceType::Document,
                timestamp_unix: 1_765_000_100,
            },
        )
        .expect("eval");

        let mut trail = ProtectiveAuditTrail::new(&off_settings);
        assert!(!trail.record_decision(&off_settings, &dec, 1_765_000_100));
        assert_eq!(trail.suppressed_events_due_to_telemetry_off, 1);
        assert!(trail.log.entries.is_empty());

        let on_settings = PrivacySettings {
            protective_warning_opt_in: true,
            telemetry_enabled: true,
            keep_query_details_private: true,
        };
        assert!(trail.record_decision(&on_settings, &dec, 1_765_000_105));
        assert_eq!(trail.log.entries.len(), 1);
        assert!(trail.verify_integrity().is_ok());
    }
}
