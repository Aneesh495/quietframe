// Shared popup, options, and protective warning page controllers for Chromium and Firefox extensions.
(() => {
  const extApi = (globalThis as unknown as { browser?: QfExtApi; chrome?: QfExtApi })
    .browser || (globalThis as unknown as { chrome?: QfExtApi }).chrome;
  if (!extApi || !extApi.runtime) {
    return;
  }
  const api = extApi;

  function sendMsg<T>(payload: unknown): Promise<T> {
    return new Promise((resolve) => {
      api.runtime.sendMessage(payload, (resp: T) => resolve(resp));
    });
  }

  function escHtml(s: string): string {
    return s
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  async function initPopup(): Promise<void> {
    const root = document.getElementById("qf-popup-root");
    if (!root) return;

    const tabs = await new Promise<QfExtTab[]>((resolve) =>
      api.tabs.query({ active: true, currentWindow: true }, resolve)
    );
    const activeTab = tabs[0];
    const tabId = activeTab?.id ?? -1;
    let host = "unknown";
    try {
      if (activeTab?.url) host = new URL(activeTab.url).hostname;
    } catch {
      host = "unknown";
    }

    const state = await sendMsg<{
      host: string;
      allowlisted: boolean;
      networkBlockedCount: number;
      cosmeticHiddenCount: number;
      popupsBlockedCount: number;
      protectiveOptIn: boolean;
      telemetryEnabled: boolean;
      decisions: Array<{
        resourceType: string;
        action: string;
        matchedListEntry: string;
        expectedSideEffect: string;
        safeUndoLabel: string;
      }>;
    }>({ type: "QF_GET_TAB_STATE", tabId, host });

    const rows = (state?.decisions ?? [])
      .slice(-8)
      .reverse()
      .map(
        (d) => `
      <div class="decision-item">
        <div><strong>${escHtml(d.action)}</strong> [${escHtml(d.resourceType)}]</div>
        <div class="meta">Entry: <code>${escHtml(d.matchedListEntry)}</code></div>
        <div class="meta">Effect: ${escHtml(d.expectedSideEffect)}</div>
      </div>`
      )
      .join("");

    root.innerHTML = `
      <div class="header">
        <strong>Quietframe</strong>
        <span>${escHtml(state?.host || host)}</span>
      </div>
      <div class="stats">
        <div>Net Blocked: <strong id="net-count">${state?.networkBlockedCount ?? 0}</strong></div>
        <div>Cosmetic Hidden: <strong id="cos-count">${state?.cosmeticHiddenCount ?? 0}</strong></div>
        <div>Popups Blocked: <strong>${state?.popupsBlockedCount ?? 0}</strong></div>
      </div>
      <div class="controls">
        <button id="btn-temp-allow" type="button">
          ${state?.allowlisted ? "Remove Temporary Allowlist" : "Temporary Allow Site (15m Undo)"}
        </button>
        <label><input id="chk-protective" type="checkbox" ${state?.protectiveOptIn ? "checked" : ""} /> Protective Warning Opt-In</label>
        <label><input id="chk-telemetry" type="checkbox" ${state?.telemetryEnabled ? "checked" : ""} /> Local Telemetry (Off by Default)</label>
      </div>
      <div class="decisions">${rows || '<div class="meta">No blocked or hidden events recorded on this tab yet.</div>'}</div>
    `;

    document.getElementById("btn-temp-allow")?.addEventListener("click", async () => {
      await sendMsg({
        type: state?.allowlisted ? "QF_REMOVE_ALLOWLIST" : "QF_INSTALL_TEMP_ALLOWLIST",
        host: state?.host || host,
        ttlSecs: 900,
      });
      void initPopup();
    });

    document.getElementById("chk-protective")?.addEventListener("change", async (ev) => {
      const checked = (ev.target as HTMLInputElement).checked;
      await sendMsg({ type: "QF_SET_PRIVACY", protectiveOptIn: checked });
    });

    document.getElementById("chk-telemetry")?.addEventListener("change", async (ev) => {
      const checked = (ev.target as HTMLInputElement).checked;
      await sendMsg({ type: "QF_SET_PRIVACY", telemetryEnabled: checked });
    });
  }

  async function initOptions(): Promise<void> {
    const root = document.getElementById("qf-options-root");
    if (!root) return;
    const summary = await sendMsg<{
      allowlistedHosts: Array<{ host: string; expiresUnix: number }>;
      protectiveOptIn: boolean;
      telemetryEnabled: boolean;
      totalNetworkBlocked: number;
      totalCosmeticHidden: number;
      ruleCount: number;
    }>({ type: "QF_GET_GLOBAL_STATE" });

    root.innerHTML = `
      <h1>Quietframe Extension Options and Recovery</h1>
      <p>Compiled Rules: <strong>${summary?.ruleCount ?? 0}</strong> |
         Network Blocked: <strong>${summary?.totalNetworkBlocked ?? 0}</strong> |
         Cosmetic Hidden (0 bytes): <strong>${summary?.totalCosmeticHidden ?? 0}</strong></p>
      <div>
        <label for="opt-allow-host">Add Temporary Site Allowlist (Host)</label>
        <input id="opt-allow-host" placeholder="watch.qf.test" />
        <button id="opt-allow-btn" type="button">Allow for 15 Minutes</button>
      </div>
      <h2>Active Site Exceptions (${summary?.allowlistedHosts?.length ?? 0})</h2>
      <pre>${escHtml(JSON.stringify(summary?.allowlistedHosts ?? [], null, 2))}</pre>
    `;

    document.getElementById("opt-allow-btn")?.addEventListener("click", async () => {
      const h = (document.getElementById("opt-allow-host") as HTMLInputElement).value.trim();
      if (h) {
        await sendMsg({ type: "QF_INSTALL_TEMP_ALLOWLIST", host: h, ttlSecs: 900 });
        void initOptions();
      }
    });
  }

  async function initWarning(): Promise<void> {
    const root = document.getElementById("qf-warning-root");
    if (!root) return;
    const params = new URLSearchParams(location.search);
    const target = params.get("target") ?? "https://malvertising-sim.qf.test/";
    const res = await sendMsg<{
      redactedUrl: string;
      entry: string | null;
      tree: Array<{ nodeId: string; question: string; branchTaken: string; detail: string }>;
    }>({ type: "QF_EVAL_PROTECTIVE", targetUrl: target });

    root.innerHTML = `
      <h1>Protective Warning Interstitial</h1>
      <p><strong>Redacted Target:</strong> <code>${escHtml(res?.redactedUrl ?? target)}</code></p>
      <p><strong>Resource Type:</strong> document | <strong>Matched Entry:</strong> <code>${escHtml(res?.entry ?? "heuristic")}</code></p>
      <p><strong>Expected Side Effect:</strong> Navigation paused before reaching flagged ad redirect.</p>
      <h2>Local Decision Tree</h2>
      <pre>${escHtml(JSON.stringify(res?.tree ?? [], null, 2))}</pre>
      <button id="warn-undo-btn" type="button">Safe Undo (Allow 15m)</button>
    `;

    document.getElementById("warn-undo-btn")?.addEventListener("click", async () => {
      try {
        const u = new URL(target);
        await sendMsg({ type: "QF_INSTALL_TEMP_ALLOWLIST", host: u.hostname, ttlSecs: 900 });
        location.href = target;
      } catch {
        // Ignore invalid target
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    void initPopup();
    void initOptions();
    void initWarning();
  });
})();
