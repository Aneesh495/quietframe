use qf_compiler::evaluate_request;
use qf_compiler::ir::CompiledPolicy;
use qf_core::{QfResult, RequestContext, ResourceType, RuleAction};
use serde::{Deserialize, Serialize};

/// Synthetic probe targeting non-display network channels (`WebSocket`, `Ping`/`sendBeacon`)
/// and verifying first-party auth telemetry endpoints survive intact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconTrapProbe {
    pub probe_id: String,
    pub request_url: String,
    pub initiator_url: String,
    pub resource_type: ResourceType,
    pub expected_action: RuleAction,
}

/// Evaluation verdict emitted per beacon/WebSocket probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconTrapVerdict {
    pub probe_id: String,
    pub resource_type: ResourceType,
    pub expected_action: RuleAction,
    pub observed_action: RuleAction,
    pub matched_rule_id: Option<String>,
    pub query_string_redacted: bool,
    pub passed: bool,
}

/// Summary report proving non-image interruption channels (`WebSocket`, `Ping`) block third-party
/// beacons cleanly without breaking first-party auth/session navigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconTrapSuiteReport {
    pub total_probes: usize,
    pub passed_probes: usize,
    pub all_passed: bool,
    pub verdicts: Vec<BeaconTrapVerdict>,
}

/// Runs deterministic WebSocket and `sendBeacon` / `Ping` trap probes against `policy`.
pub fn run_ws_and_beacon_trap_suite(
    policy: &CompiledPolicy,
    now_unix: u64,
) -> QfResult<BeaconTrapSuiteReport> {
    let probes = vec![
        BeaconTrapProbe {
            probe_id: "third_party_sendbeacon_ping".into(),
            request_url: "https://tracker.qf.test/collect?uid=secret-token".into(),
            initiator_url: "https://news.qf.test/article-1".into(),
            resource_type: ResourceType::Ping,
            expected_action: RuleAction::Block,
        },
        BeaconTrapProbe {
            probe_id: "third_party_telemetry_beacon_host".into(),
            request_url: "https://beacon.qf.test/ping?t=1".into(),
            initiator_url: "https://shop.qf.test/checkout".into(),
            resource_type: ResourceType::Ping,
            expected_action: RuleAction::Block,
        },
        BeaconTrapProbe {
            probe_id: "third_party_tracker_websocket".into(),
            request_url: "wss://beacon.qf.test/stream".into(),
            initiator_url: "https://news.qf.test/live".into(),
            resource_type: ResourceType::WebSocket,
            expected_action: RuleAction::Block,
        },
        BeaconTrapProbe {
            probe_id: "first_party_login_session_keep".into(),
            request_url: "https://shared-media.qf.test/fixtures/auth/login".into(),
            initiator_url: "https://shared-media.qf.test/account".into(),
            resource_type: ResourceType::XmlHttpRequest,
            expected_action: RuleAction::Allow,
        },
        BeaconTrapProbe {
            probe_id: "first_party_editorial_xhr".into(),
            request_url: "https://news.qf.test/api/comments".into(),
            initiator_url: "https://news.qf.test/article-1".into(),
            resource_type: ResourceType::XmlHttpRequest,
            expected_action: RuleAction::Unchanged,
        },
    ];

    let mut verdicts = Vec::with_capacity(probes.len());
    for p in probes {
        let req = RequestContext {
            request_url: p.request_url.clone(),
            initiator_url: Some(p.initiator_url.clone()),
            frame_ancestors: vec![],
            resource_type: p.resource_type,
            timestamp_unix: now_unix,
            is_protective_opt_in: false,
        };
        let trace = evaluate_request(policy, &req)?;
        let passed = trace.action == p.expected_action;
        verdicts.push(BeaconTrapVerdict {
            probe_id: p.probe_id,
            resource_type: p.resource_type,
            expected_action: p.expected_action,
            observed_action: trace.action,
            matched_rule_id: trace.rule_id,
            query_string_redacted: !trace.explanation.contains("secret-token"),
            passed,
        });
    }

    let passed_probes = verdicts.iter().filter(|v| v.passed).count();
    Ok(BeaconTrapSuiteReport {
        total_probes: verdicts.len(),
        passed_probes,
        all_passed: passed_probes == verdicts.len(),
        verdicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::compile_lists;
    use qf_core::PolicyConfigV1;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn blocks_third_party_ping_and_ws_while_preserving_first_party_endpoints() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_lists(&refs, vec![], &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("compile");

        let report =
            run_ws_and_beacon_trap_suite(&policy, BUILTIN_ISSUED_UNIX + 10).expect("suite");
        assert!(report.all_passed, "failed beacon traps: {:?}", report.verdicts);
        assert!(report.verdicts.iter().all(|v| v.query_string_redacted));
    }
}
