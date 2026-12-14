import { api } from "../api.js";
import { HarArchiveDocument, VastLabResponse } from "../types.js";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function summarizeHarSeparation(har: HarArchiveDocument): {
  totalEntries: number;
  blockedEntries: number;
  cosmeticEntries: number;
  totalBytesSaved: number;
  cosmeticInvariantOk: boolean;
} {
  let blockedEntries = 0;
  let cosmeticEntries = 0;
  let totalBytesSaved = 0;
  let cosmeticInvariantOk = true;

  for (const e of har.log.entries) {
    if (e.response._qfTransferBlocked) {
      blockedEntries += 1;
    }
    if (e._qfCosmeticHiddenCount > 0) {
      cosmeticEntries += 1;
      if (e._qfNetworkBytesSaved !== 0) {
        cosmeticInvariantOk = false;
      }
    }
    totalBytesSaved += e._qfNetworkBytesSaved;
  }

  return {
    totalEntries: har.log.entries.length,
    blockedEntries,
    cosmeticEntries,
    totalBytesSaved,
    cosmeticInvariantOk,
  };
}

function renderHarRows(har: HarArchiveDocument): string {
  return har.log.entries
    .map((entry) => {
      const actionBadge = entry.response._qfTransferBlocked
        ? `<span class="badge warn">${escapeHtml(entry._qfPolicyAction)}</span>`
        : entry._qfCosmeticHiddenCount > 0
          ? `<span class="badge neutral">cosmetic_hide</span>`
          : `<span class="badge ok">${escapeHtml(entry._qfPolicyAction)}</span>`;

      return `
        <tr>
          <td><code>${escapeHtml(entry._qfResourceType)}</code></td>
          <td><code>${escapeHtml(entry.request.url)}</code></td>
          <td>${actionBadge}</td>
          <td><code>${escapeHtml(entry._qfMatchedRuleId ?? "none")}</code></td>
          <td>${entry._qfCosmeticHiddenCount}</td>
          <td>${entry._qfNetworkBytesSaved} B</td>
          <td>${entry.request.queryStringRedacted ? "redacted" : "raw"}</td>
        </tr>
      `;
    })
    .join("");
}

function renderVastItems(vast: VastLabResponse): string {
  return vast.eval.items_evaluated
    .map((item) => {
      const note = item.stitched_boundary_reason
        ? `<span class="muted">${escapeHtml(item.stitched_boundary_reason)}</span>`
        : `<code>${escapeHtml(item.matched_rule_id ?? "none")}</code>`;
      return `
        <tr>
          <td><code>${escapeHtml(item.ad_id)}</code></td>
          <td>${escapeHtml(item.break_type)}</td>
          <td><code>${escapeHtml(item.delivery_url)}</code></td>
          <td><strong>${escapeHtml(item.action)}</strong></td>
          <td>${note}</td>
        </tr>
      `;
    })
    .join("");
}

export async function renderHarAndMerklePanel(
  container: HTMLElement,
  onError: (msg: string) => void
): Promise<void> {
  const [har, vast, provenance] = await Promise.all([
    api.labHar(),
    api.labVast(),
    api.listProvenance(),
  ]);

  const harSummary = summarizeHarSeparation(har);
  const jsonPayload = JSON.stringify(har, null, 2);

  container.innerHTML = `
    <div class="panel-grid">
      <section class="card">
        <h3>HAR 1.2 Replay Archive and Separation Invariant</h3>
        <p class="muted">
          Archive version ${escapeHtml(har.log.version)} by ${escapeHtml(har.log.creator.name)}.
          Entries SHA-256: <code>${escapeHtml(har.log._qfArchiveSha256.slice(0, 16))}...</code>
        </p>
        <div class="stat-row">
          <div><strong>${harSummary.totalEntries}</strong> entries</div>
          <div><strong>${harSummary.blockedEntries}</strong> network blocked</div>
          <div><strong>${harSummary.cosmeticEntries}</strong> cosmetic hides</div>
          <div><strong>${harSummary.totalBytesSaved} B</strong> network saved</div>
          <div>Cosmetic zero-byte invariant: <strong>${harSummary.cosmeticInvariantOk ? "PASS" : "FAIL"}</strong></div>
        </div>
        <div class="action-bar">
          <button type="button" id="btn-download-har">Export HAR 1.2 JSON</button>
          <button type="button" id="btn-refresh-har-vast">Re-evaluate Archive</button>
        </div>
        <table class="data-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Redacted Request URL</th>
              <th>Action</th>
              <th>Rule ID</th>
              <th>Cosmetic Hides</th>
              <th>Network Bytes</th>
              <th>Query Privacy</th>
            </tr>
          </thead>
          <tbody>
            ${renderHarRows(har)}
          </tbody>
        </table>
      </section>

      <section class="card">
        <h3>VMAP/VAST 3.0 Video Ad Pod vs Stitched Stream</h3>
        <p class="muted">
          Feature playback: <code>${escapeHtml(vast.feature_video_url)}</code>
          (verdict: <strong>${escapeHtml(vast.eval.feature_video_action)}</strong>).
          Blocked separate ads: <strong>${vast.eval.separate_ads_blocked}</strong>,
          stitched SSAI unfilterable segments: <strong>${vast.eval.stitched_ads_marked_unfilterable}</strong>.
        </p>
        <table class="data-table">
          <thead>
            <tr>
              <th>Ad Break ID</th>
              <th>Break Kind</th>
              <th>Media Delivery URL</th>
              <th>Verdict</th>
              <th>Rule or Limitation Boundary</th>
            </tr>
          </thead>
          <tbody>
            ${renderVastItems(vast)}
          </tbody>
        </table>
        <details>
          <summary>Inspect Generated VMAP 1.0 XML</summary>
          <pre class="code-box">${escapeHtml(vast.vmap_xml_preview)}</pre>
        </details>
      </section>

      <section class="card">
        <h3>Signed List Provenance and Merkle Anchor State</h3>
        <pre class="code-box">${escapeHtml(JSON.stringify(provenance, null, 2))}</pre>
      </section>
    </div>
  `;

  const downloadBtn = document.getElementById("btn-download-har");
  if (downloadBtn) {
    downloadBtn.addEventListener("click", () => {
      const blob = new Blob([jsonPayload], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "quietframe-lab-replay.har";
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  const refreshBtn = document.getElementById("btn-refresh-har-vast");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => {
      renderHarAndMerklePanel(container, onError).catch((err) => onError(String(err)));
    });
  }
}
