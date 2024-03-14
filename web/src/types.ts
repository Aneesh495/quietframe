export type ResourceType =
  | "document"
  | "subdocument"
  | "script"
  | "stylesheet"
  | "image"
  | "font"
  | "xml_http_request"
  | "media"
  | "web_socket"
  | "ping"
  | "object"
  | "popup"
  | "other";

export interface SafeUndoRecipe {
  action_label: string;
  cli_command: string;
}

export interface DecisionTrace {
  action: string;
  precedence: string;
  resource_type: ResourceType;
  category: string | null;
  rule_id: string | null;
  list_id: string | null;
  list_version: string | null;
  matched_pattern: string | null;
  expected_side_effect: string;
  safe_undo: SafeUndoRecipe | null;
  override_applied: string | null;
  explanation: string;
}

export interface CompileDiagnostic {
  severity: string;
  list_id: string;
  line_number: number;
  raw_rule: string;
  reason_kind: string;
  explanation: string;
}

export interface PolicySummary {
  policy_sha256: string;
  list_versions: Record<string, string>;
  quota_report: {
    total_input_rules: number;
    compiled_network_rules: number;
    compiled_cosmetic_rules: number;
    evicted_quota_count: number;
    unsupported_count: number;
    badfilter_cancelled_count: number;
    deduplicated_count: number;
    platform_budgets: Record<string, number>;
  };
  diagnostics: CompileDiagnostic[];
  chromium_dnr_count: number;
  chromium_evicted_count: number;
  safari_rule_count: number;
  safari_note: string;
}

export interface ListManifest {
  list_id: string;
  title: string;
  version: string;
  license: string;
  category: string;
  expires_at_unix: number;
  content_sha256: string;
  pinned_baseline: boolean;
  rule_count: number;
}

export interface DnsCompareResponse {
  host: string;
  dns_decision: {
    query_host: string;
    action: string;
    explanation: string;
    shared_host_limitation: {
      has_path_level_rules_for_host: boolean;
      path_level_ad_rules: string[];
      path_level_allow_rules: string[];
      dns_can_differentiate_paths: boolean;
      explanation: string;
    };
  };
  browser_ad_trace: DecisionTrace | null;
  browser_media_trace: DecisionTrace | null;
}

export interface DecisionTreeStep {
  node_id: string;
  question: string;
  branch_taken: string;
  detail: string;
}

export interface ProtectiveDecision {
  outcome: string;
  redacted_url: string;
  resource_type: ResourceType;
  matched_list_entry: string | null;
  expected_side_effect: string;
  safe_undo: SafeUndoRecipe | null;
  telemetry_recorded: boolean;
  decision_tree: DecisionTreeStep[];
  explanation: string;
}

export interface BreakageReplayReport {
  policy_sha256: string;
  cosmetic_never_counted_as_bytes: boolean;
  passed: boolean;
  counters: {
    network_requests_evaluated: number;
    network_requests_blocked: number;
    network_bytes_blocked: number;
    cosmetic_elements_hidden: number;
    popups_blocked: number;
  };
  allowlist_recovery: {
    host: string;
    selectors_before_allowlist: number;
    selectors_after_allowlist: number;
    layout_recovery_recommended: boolean;
    preroll_ad_after_temp_allow: string;
    feature_video_status: string;
    passed: boolean;
  };
  checks: Array<{
    fixture_name: string;
    class: string;
    resource_type: string;
    expected_action: string;
    observed_action: string;
    network_bytes_saved: number;
    cosmetic_hidden_count: number;
    passed: boolean;
  }>;
}

export interface MatrixEntry {
  platform: string;
  surface: string;
  support: string;
  mechanism: string;
  boundary_reason: string;
  verified_in_ci_or_local: boolean;
}
