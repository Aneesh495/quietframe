import {
  AdapterParityReport,
  BreakageReplayReport,
  DecisionTrace,
  DnsCompareResponse,
  HarArchiveDocument,
  ListManifest,
  MatrixEntry,
  PolicySummary,
  ProtectiveDecision,
  ResourceType,
  ShadowAuditReport,
  VastLabResponse,
} from "./types.js";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, init);
  if (!resp.ok) {
    const body = await resp.text();
    throw new Error(`HTTP ${resp.status} from ${url}: ${body}`);
  }
  return (await resp.json()) as T;
}

export const api = {
  health: () =>
    requestJson<{
      status: string;
      policy_sha256: string;
      store: { active_revision: number; lkg_revision: number; active_list_count: number };
    }>("/api/health"),

  policySummary: () => requestJson<PolicySummary>("/api/policy/summary"),

  evalRequest: (payload: {
    request_url: string;
    initiator_url: string | null;
    resource_type: ResourceType;
  }) =>
    requestJson<DecisionTrace>("/api/policy/eval", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }),

  lists: () =>
    requestJson<{
      health: { active_revision: number; lkg_revision: number };
      manifests: ListManifest[];
    }>("/api/lists"),

  rollbackLkg: () =>
    requestJson<{ accepted: boolean; message: string }>("/api/lists/rollback", {
      method: "POST",
    }),

  listOverrides: () => requestJson<{ overrides: unknown[] }>("/api/overrides"),

  addTempOverride: (payload: { host: string; ttl_secs: number; reason: string }) =>
    requestJson<{ policy_sha256: string; override_count: number }>("/api/overrides/temp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }),

  clearOverrides: () =>
    requestJson<{ cleared: boolean }>("/api/overrides/clear", { method: "POST" }),

  dnsCompare: (host: string) =>
    requestJson<DnsCompareResponse>(`/api/dns/compare?host=${encodeURIComponent(host)}`),

  updatePrivacySettings: (payload: {
    protective_warning_opt_in: boolean;
    telemetry_enabled: boolean;
    keep_query_details_private: boolean;
  }) =>
    requestJson<unknown>("/api/reputation/settings", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }),

  evalProtective: (payload: { target_url: string; redirect_chain: string[] }) =>
    requestJson<ProtectiveDecision>("/api/reputation/eval", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }),

  runBreakageReplay: () =>
    requestJson<BreakageReplayReport>("/api/lab/replay", { method: "POST" }),

  matrix: () => requestJson<{ entries: MatrixEntry[] }>("/api/matrix"),

  labHar: () => requestJson<HarArchiveDocument>("/api/lab/har"),

  labVast: () => requestJson<VastLabResponse>("/api/lab/vast"),

  listProvenance: () => requestJson<Record<string, unknown>>("/api/lists/provenance"),

  compilerShadows: () => requestJson<ShadowAuditReport>("/api/compiler/shadows"),

  adapterParity: () => requestJson<AdapterParityReport>("/api/adapters/parity"),

  dnsRpz: () => requestJson<Record<string, unknown>>("/api/dns/rpz"),

  dohJson: (name: string, rtype: number) =>
    requestJson<Record<string, unknown>>(
      `/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(String(rtype))}`
    ),

  labProfile: () => requestJson<Record<string, unknown>>("/api/lab/profile"),

  openMetrics: async (): Promise<string> => {
    const resp = await fetch("/metrics");
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} from /metrics`);
    }
    return resp.text();
  },
};
