interface PresetSpec {
  id: string;
  label: string;
  maxTotalRules: number;
  maxRegexStates: number;
  chromiumQuota: number;
  safariQuota: number;
  protectiveOptIn: boolean;
  telemetryEnabled: boolean;
  keepQueryDetailsPrivate: boolean;
  rewritesResponses: boolean;
  description: string;
}

const PRESETS: PresetSpec[] = [
  {
    id: "balanced",
    label: "Balanced Default",
    maxTotalRules: 100000,
    maxRegexStates: 256,
    chromiumQuota: 30000,
    safariQuota: 50000,
    protectiveOptIn: false,
    telemetryEnabled: false,
    keepQueryDetailsPrivate: true,
    rewritesResponses: false,
    description:
      "Standard network blocking and rewrite-free CSS element hiding with protective warnings opt-in OFF and telemetry OFF.",
  },
  {
    id: "strict_protective",
    label: "Strict Local Protective",
    maxTotalRules: 100000,
    maxRegexStates: 512,
    chromiumQuota: 30000,
    safariQuota: 50000,
    protectiveOptIn: true,
    telemetryEnabled: false,
    keepQueryDetailsPrivate: true,
    rewritesResponses: false,
    description:
      "Enables local signed inert reputation checks and decision-tree warning interstitials while keeping query strings redacted.",
  },
  {
    id: "dns_host_only",
    label: "DNS Host-Level Baseline",
    maxTotalRules: 50000,
    maxRegexStates: 128,
    chromiumQuota: 5000,
    safariQuota: 20000,
    protectiveOptIn: false,
    telemetryEnabled: false,
    keepQueryDetailsPrivate: true,
    rewritesResponses: false,
    description:
      "Lightweight whole-host profile for local RFC 1035 DNS; mixed ad/media hosts require browser-level URL filtering.",
  },
  {
    id: "mobile_quota",
    label: "Constrained Mobile Quota",
    maxTotalRules: 25000,
    maxRegexStates: 128,
    chromiumQuota: 15000,
    safariQuota: 25000,
    protectiveOptIn: false,
    telemetryEnabled: false,
    keepQueryDetailsPrivate: true,
    rewritesResponses: false,
    description:
      "Reduced rule, NFA regex state, and Safari Content Blocker quota limits tuned for constrained mobile targets.",
  },
];

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderPresetRows(selectedId: string): string {
  return PRESETS.map((p) => {
    const activeBadge =
      p.id === selectedId
        ? `<span class="badge ok">selected</span>`
        : `<span class="badge neutral">preset</span>`;
    return `
      <tr>
        <td><strong>${escapeHtml(p.label)}</strong> ${activeBadge}</td>
        <td>${p.maxTotalRules.toLocaleString()}</td>
        <td>${p.maxRegexStates}</td>
        <td>${p.chromiumQuota.toLocaleString()}</td>
        <td>${p.safariQuota.toLocaleString()}</td>
        <td>${p.protectiveOptIn ? "opt-in ON" : "opt-in OFF"}</td>
        <td>${p.telemetryEnabled ? "ON" : "OFF (locked)"}</td>
      </tr>
    `;
  }).join("");
}

export async function renderProfilePresetsPanel(
  container: HTMLElement
): Promise<void> {
  let selectedId = "balanced";

  const draw = () => {
    const current = PRESETS.find((p) => p.id === selectedId) ?? PRESETS[0];
    container.innerHTML = `
      <div class="panel-grid">
        <section class="card">
          <h3>Operational Policy Presets and Quota Comparison</h3>
          <p class="muted">
            QuietFrame presets strictly lock telemetry OFF, redact query parameters by default,
            and never rewrite page responses or inject remote scripts.
          </p>
          <label for="preset-selector">Inspect Operational Profile</label>
          <select id="preset-selector">
            ${PRESETS.map(
              (p) =>
                `<option value="${escapeHtml(p.id)}" ${p.id === selectedId ? "selected" : ""}>${escapeHtml(p.label)}</option>`
            ).join("")}
          </select>
          <div class="card" style="margin-top: 14px;">
            <strong>${escapeHtml(current.label)}</strong>
            <p>${escapeHtml(current.description)}</p>
            <p class="muted">
              Query Privacy: <strong>${current.keepQueryDetailsPrivate ? "REDACTED" : "PATH"}</strong> |
              Response Rewriting: <strong>${current.rewritesResponses ? "YES" : "NEVER"}</strong> |
              Telemetry: <strong>${current.telemetryEnabled ? "ON" : "OFF"}</strong>
            </p>
          </div>
          <table>
            <thead>
              <tr>
                <th>Preset</th>
                <th>Max Rules</th>
                <th>Regex States</th>
                <th>Chromium DNR</th>
                <th>Safari Limit</th>
                <th>Protective Mode</th>
                <th>Telemetry</th>
              </tr>
            </thead>
            <tbody>
              ${renderPresetRows(selectedId)}
            </tbody>
          </table>
        </section>
      </div>
    `;

    const sel = document.getElementById("preset-selector") as HTMLSelectElement | null;
    if (sel) {
      sel.addEventListener("change", () => {
        selectedId = sel.value || "balanced";
        draw();
      });
    }
  };

  draw();
}
