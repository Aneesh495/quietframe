import { api } from "../api.js";

function esc(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export async function renderListsAndDns(
  container: HTMLElement,
  onError: (msg: string) => void,
  onRefreshGlobal: () => Promise<void>
): Promise<void> {
  const [listsData, dnsData] = await Promise.all([
    api.lists(),
    api.dnsCompare("shared-media.qf.test"),
  ]);

  const listRows = listsData.manifests
    .map(
      (m) => `
      <tr>
        <td><code>${esc(m.list_id)}</code></td>
        <td>${esc(m.version)}</td>
        <td>${esc(m.license)}</td>
        <td>${esc(m.category)}</td>
        <td>${m.rule_count}</td>
        <td><code>${esc(m.content_sha256.slice(0, 16))}...</code></td>
        <td>${m.pinned_baseline ? '<span class="badge ok">Pinned</span>' : "Dynamic"}</td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    <div class="card">
      <h2>Signed List Store and Rollback State</h2>
      <p>
        Active Revision: <strong>${listsData.health.active_revision}</strong> |
        Last-Known-Good Revision: <strong>${listsData.health.lkg_revision}</strong>
      </p>
      <table>
        <thead>
          <tr><th>List ID</th><th>Version</th><th>License</th><th>Category</th><th>Rules</th><th>SHA-256</th><th>Baseline</th></tr>
        </thead>
        <tbody>${listRows}</tbody>
      </table>
      <button id="rollback-lkg-btn" class="secondary" type="button">Rollback to Last-Known-Good</button>
      <pre id="rollback-out" class="hidden"></pre>
    </div>

    <div class="card">
      <h2>DNS vs Browser Shared-Host Comparator</h2>
      <label for="dns-host-input">Target Host</label>
      <input id="dns-host-input" value="${esc(dnsData.host)}" />
      <button id="dns-compare-btn" class="primary" type="button">Compare DNS and Browser Outcomes</button>
      <div id="dns-compare-results" style="margin-top:14px;"></div>
    </div>
  `;

  const renderComparison = (cmp: typeof dnsData) => {
    const target = document.getElementById("dns-compare-results");
    if (!target) return;
    target.innerHTML = `
      <div class="grid">
        <div class="card" style="margin:0;">
          <h3>Local DNS Policy Layer</h3>
          <p><span class="badge ${cmp.dns_decision.action === "block_host" ? "danger" : "warn"}">${esc(cmp.dns_decision.action)}</span></p>
          <p>${esc(cmp.dns_decision.explanation)}</p>
          <p><strong>Same-Host Path Differentiation:</strong> ${cmp.dns_decision.shared_host_limitation.dns_can_differentiate_paths ? "Yes" : "No (RFC 1035 sees hostname only)"}</p>
          <pre>${esc(JSON.stringify(cmp.dns_decision.shared_host_limitation, null, 2))}</pre>
        </div>
        <div class="card" style="margin:0;">
          <h3>Browser URL Policy Layer</h3>
          <p><strong>/ads/preroll-ad.mp4:</strong> <span class="badge danger">${esc(cmp.browser_ad_trace?.action ?? "unchanged")}</span></p>
          <p><strong>/media/feature.mp4:</strong> <span class="badge ok">${esc(cmp.browser_media_trace?.action ?? "unchanged")}</span></p>
          <pre>${esc(JSON.stringify({ ad: cmp.browser_ad_trace, media: cmp.browser_media_trace }, null, 2))}</pre>
        </div>
      </div>
    `;
  };

  renderComparison(dnsData);

  document.getElementById("dns-compare-btn")?.addEventListener("click", async () => {
    try {
      const host = (document.getElementById("dns-host-input") as HTMLInputElement).value.trim();
      const updated = await api.dnsCompare(host);
      renderComparison(updated);
    } catch (e) {
      onError(String(e));
    }
  });

  document.getElementById("rollback-lkg-btn")?.addEventListener("click", async () => {
    try {
      const res = await api.rollbackLkg();
      const out = document.getElementById("rollback-out");
      if (out) {
        out.classList.remove("hidden");
        out.textContent = JSON.stringify(res, null, 2);
      }
      await onRefreshGlobal();
    } catch (e) {
      onError(String(e));
    }
  });
}
