import { api } from "../api.js";
import { ResourceType } from "../types.js";

function esc(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export async function renderPolicyConsole(
  container: HTMLElement,
  onError: (msg: string) => void,
  onRefreshGlobal: () => Promise<void>
): Promise<void> {
  const [summary, overridesRes] = await Promise.all([
    api.policySummary(),
    api.listOverrides(),
  ]);

  const diagRows = summary.diagnostics
    .slice(0, 20)
    .map(
      (d) => `
      <tr>
        <td><span class="badge warn">${esc(d.reason_kind)}</span></td>
        <td>${esc(d.list_id)}:${d.line_number}</td>
        <td><code>${esc(d.raw_rule)}</code></td>
        <td>${esc(d.explanation)}</td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    <div class="grid">
      <div class="card">
        <h2>Compiled Policy Summary</h2>
        <p><strong>Policy SHA-256:</strong> <code>${esc(summary.policy_sha256.slice(0, 24))}...</code></p>
        <table>
          <tbody>
            <tr><td>Input Rules</td><td>${summary.quota_report.total_input_rules}</td></tr>
            <tr><td>Compiled Network Rules</td><td>${summary.quota_report.compiled_network_rules}</td></tr>
            <tr><td>Compiled Cosmetic Rules</td><td>${summary.quota_report.compiled_cosmetic_rules}</td></tr>
            <tr><td>Unsupported Diagnostics</td><td>${summary.quota_report.unsupported_count}</td></tr>
            <tr><td>Evicted by Quota</td><td>${summary.quota_report.evicted_quota_count}</td></tr>
            <tr><td>Chromium MV3 DNR Rules</td><td>${summary.chromium_dnr_count} (evicted: ${summary.chromium_evicted_count})</td></tr>
            <tr><td>Safari CB Rules</td><td>${summary.safari_rule_count}</td></tr>
          </tbody>
        </table>
        <p style="font-size:0.82rem;color:#94a3b8;margin-top:8px;">${esc(summary.safari_note)}</p>
      </div>

      <div class="card">
        <h2>Evaluate Request and Attribution</h2>
        <label for="eval-url">Request URL</label>
        <input id="eval-url" value="https://shared-media.qf.test/ads/preroll-ad.mp4" />
        <label for="eval-init">Initiator URL</label>
        <input id="eval-init" value="https://watch.qf.test/player" />
        <label for="eval-rt">Resource Type</label>
        <select id="eval-rt">
          <option value="media" selected>media</option>
          <option value="image">image</option>
          <option value="script">script</option>
          <option value="subdocument">subdocument</option>
          <option value="xml_http_request">xml_http_request</option>
          <option value="document">document</option>
          <option value="popup">popup</option>
        </select>
        <button id="eval-run-btn" class="primary" type="button">Evaluate Policy</button>
        <pre id="eval-output">Run an evaluation to inspect DecisionTrace and safe undo.</pre>
      </div>
    </div>

    <div class="card">
      <h2>Temporary and Per-Site Overrides</h2>
      <div class="grid">
        <div>
          <label for="ov-host">Site Host</label>
          <input id="ov-host" value="watch.qf.test" />
          <label for="ov-ttl">TTL Seconds</label>
          <input id="ov-ttl" type="number" value="900" />
          <label for="ov-reason">Reason</label>
          <input id="ov-reason" value="verify shared-host playback" />
          <button id="ov-add-btn" class="primary" type="button">Install Temporary Allowlist</button>
          <button id="ov-clear-btn" class="secondary" type="button">Clear Overrides</button>
        </div>
        <div>
          <h3>Active Overrides (${overridesRes.overrides.length})</h3>
          <pre id="ov-json">${esc(JSON.stringify(overridesRes.overrides, null, 2))}</pre>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Compile-Time Diagnostics and Unsupported Explanations (${summary.diagnostics.length})</h2>
      <table>
        <thead>
          <tr><th>Reason</th><th>Source</th><th>Rule</th><th>Explanation</th></tr>
        </thead>
        <tbody>${diagRows || '<tr><td colspan="4">No compile diagnostics emitted.</td></tr>'}</tbody>
      </table>
    </div>
  `;

  document.getElementById("eval-run-btn")?.addEventListener("click", async () => {
    try {
      const request_url = (document.getElementById("eval-url") as HTMLInputElement).value;
      const initVal = (document.getElementById("eval-init") as HTMLInputElement).value.trim();
      const resource_type = (document.getElementById("eval-rt") as HTMLSelectElement)
        .value as ResourceType;
      const trace = await api.evalRequest({
        request_url,
        initiator_url: initVal || null,
        resource_type,
      });
      const out = document.getElementById("eval-output");
      if (out) out.textContent = JSON.stringify(trace, null, 2);
    } catch (e) {
      onError(String(e));
    }
  });

  document.getElementById("ov-add-btn")?.addEventListener("click", async () => {
    try {
      const host = (document.getElementById("ov-host") as HTMLInputElement).value.trim();
      const ttl_secs = Number(
        (document.getElementById("ov-ttl") as HTMLInputElement).value || "900"
      );
      const reason = (document.getElementById("ov-reason") as HTMLInputElement).value.trim();
      await api.addTempOverride({ host, ttl_secs, reason });
      await onRefreshGlobal();
      await renderPolicyConsole(container, onError, onRefreshGlobal);
    } catch (e) {
      onError(String(e));
    }
  });

  document.getElementById("ov-clear-btn")?.addEventListener("click", async () => {
    try {
      await api.clearOverrides();
      await onRefreshGlobal();
      await renderPolicyConsole(container, onError, onRefreshGlobal);
    } catch (e) {
      onError(String(e));
    }
  });
}
