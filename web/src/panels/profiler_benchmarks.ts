import { api } from "../api.js";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderScenarioRows(profile: Record<string, unknown>): string {
  const scenarios = Array.isArray(profile.scenarios)
    ? (profile.scenarios as Array<Record<string, unknown>>)
    : [];
  if (scenarios.length === 0) {
    return `<tr><td colspan="4" class="muted">No scenario profiler rows returned.</td></tr>`;
  }
  return scenarios
    .map((sc) => {
      const id = String(sc.scenario_id ?? "unknown");
      const passed = Boolean(sc.all_passed);
      const count = String(sc.requests_evaluated ?? 0);
      const meanUs = Number(sc.mean_eval_micros ?? 0).toFixed(2);
      const badge = passed
        ? `<span class="badge ok">pass</span>`
        : `<span class="badge danger">fail</span>`;
      return `
        <tr>
          <td><code>${escapeHtml(id)}</code></td>
          <td>${escapeHtml(count)}</td>
          <td>${escapeHtml(meanUs)} us</td>
          <td>${badge}</td>
        </tr>
      `;
    })
    .join("");
}

export async function renderProfilerBenchmarksPanel(
  container: HTMLElement,
  onError: (msg: string) => void
): Promise<void> {
  const [profile, openmetricsText] = await Promise.all([
    api.labProfile(),
    api.openMetrics(),
  ]);

  container.innerHTML = `
    <div class="panel-grid">
      <section class="card">
        <h3>Synthetic Multi-Site Traffic Latency Profiler</h3>
        <p class="muted">
          Executes deterministic Welford latency profiling across publisher, shared-video,
          and login-preservation fixture scenarios.
        </p>
        <div class="action-bar">
          <button type="button" class="primary" id="btn-rerun-profiler">Re-run Lab Profiler</button>
        </div>
        <table>
          <thead>
            <tr>
              <th>Scenario ID</th>
              <th>Requests Evaluated</th>
              <th>Mean Eval Latency</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            ${renderScenarioRows(profile)}
          </tbody>
        </table>
      </section>

      <section class="card">
        <h3>Live OpenMetrics Prometheus Feed (/metrics)</h3>
        <p class="muted">
          Real-time runtime counters exported cleanly without recording user query strings or PII.
        </p>
        <pre id="openmetrics-raw">${escapeHtml(openmetricsText)}</pre>
      </section>
    </div>
  `;

  const btn = document.getElementById("btn-rerun-profiler");
  if (btn) {
    btn.addEventListener("click", () => {
      renderProfilerBenchmarksPanel(container, onError).catch((err) => onError(String(err)));
    });
  }
}
