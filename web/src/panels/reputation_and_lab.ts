import { api } from "../api.js";

function esc(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export async function renderLabAndReputation(
  container: HTMLElement,
  onError: (msg: string) => void
): Promise<void> {
  const replay = await api.runBreakageReplay();

  const checkRows = replay.checks
    .map(
      (c) => `
      <tr>
        <td><code>${esc(c.fixture_name)}</code></td>
        <td>${esc(c.class)}</td>
        <td>${esc(c.resource_type)}</td>
        <td><span class="badge ${c.passed ? "ok" : "danger"}">${esc(c.observed_action)}</span></td>
        <td>${c.network_bytes_saved} B</td>
        <td>${c.cosmetic_hidden_count}</td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    <div class="card">
      <h2>Site-Owner Breakage Replay (Network vs Cosmetic Strict Separation)</h2>
      <p>
        Network Requests Blocked: <strong>${replay.counters.network_requests_blocked}</strong> |
        Network Bytes Blocked: <strong>${replay.counters.network_bytes_blocked} B</strong> |
        Cosmetic Elements Hidden: <strong>${replay.counters.cosmetic_elements_hidden}</strong> |
        Cosmetic Bytes Invariant: <span class="badge ${replay.cosmetic_never_counted_as_bytes ? "ok" : "danger"}">${replay.cosmetic_never_counted_as_bytes ? "0 Bytes Counted" : "VIOLATION"}</span>
      </p>
      <table>
        <thead>
          <tr><th>Fixture</th><th>Class</th><th>Type</th><th>Outcome</th><th>Net Bytes Saved</th><th>Cosmetic Hides</th></tr>
        </thead>
        <tbody>${checkRows}</tbody>
      </table>
      <button id="rerun-replay-btn" class="primary" type="button">Replay Synthetic Breakage Suite</button>
      <p style="margin-top:10px;font-size:0.85rem;">
        Allowlist Recovery (${esc(replay.allowlist_recovery.host)}):
        selectors before = ${replay.allowlist_recovery.selectors_before_allowlist},
        selectors after = ${replay.allowlist_recovery.selectors_after_allowlist},
        feature video = <strong>${esc(replay.allowlist_recovery.feature_video_status)}</strong>
      </p>
    </div>

    <div class="card">
      <h2>Opt-In Protective Warning and Local Decision Tree</h2>
      <div class="grid">
        <div>
          <label><input id="rep-opt-in" type="checkbox" style="width:auto;" /> Enable Protective Warning Opt-In</label>
          <label><input id="rep-telemetry" type="checkbox" style="width:auto;" /> Enable Local Telemetry (Off by Default)</label>
          <label for="rep-url">Inert Test URL</label>
          <input id="rep-url" value="https://malvertising-sim.qf.test/redirect?token=private" />
          <button id="rep-eval-btn" class="primary" type="button">Evaluate Decision Tree</button>
        </div>
        <div>
          <h3>Local Decision Tree Trace</h3>
          <pre id="rep-output">Toggle opt-in and evaluate an inert .qf.test fixture URL.</pre>
        </div>
      </div>
    </div>
  `;

  document.getElementById("rerun-replay-btn")?.addEventListener("click", async () => {
    try {
      await renderLabAndReputation(container, onError);
    } catch (e) {
      onError(String(e));
    }
  });

  document.getElementById("rep-eval-btn")?.addEventListener("click", async () => {
    try {
      const protective_warning_opt_in = (
        document.getElementById("rep-opt-in") as HTMLInputElement
      ).checked;
      const telemetry_enabled = (
        document.getElementById("rep-telemetry") as HTMLInputElement
      ).checked;
      await api.updatePrivacySettings({
        protective_warning_opt_in,
        telemetry_enabled,
        keep_query_details_private: true,
      });
      const target_url = (document.getElementById("rep-url") as HTMLInputElement).value.trim();
      const dec = await api.evalProtective({
        target_url,
        redirect_chain: ["https://news.qf.test/promo", target_url],
      });
      const out = document.getElementById("rep-output");
      if (out) out.textContent = JSON.stringify(dec, null, 2);
    } catch (e) {
      onError(String(e));
    }
  });
}
