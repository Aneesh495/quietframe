import { api } from "../api.js";
import { AdapterParityReport, ShadowAuditReport } from "../types.js";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderShadowRows(shadows: ShadowAuditReport): string {
  if (shadows.findings.length === 0) {
    return `<tr><td colspan="4" class="muted">No shadowed or eclipsed network rules detected across active lists.</td></tr>`;
  }
  return shadows.findings
    .map((f) => {
      return `
        <tr>
          <td><code>${escapeHtml(f.shadowed_list_id)}</code>: <code>${escapeHtml(f.shadowed_raw)}</code></td>
          <td><code>${escapeHtml(f.shadowing_list_id)}</code>: <code>${escapeHtml(f.shadowing_raw)}</code></td>
          <td><span class="badge neutral">${escapeHtml(f.shadow_kind)}</span></td>
          <td>${escapeHtml(f.explanation)}</td>
        </tr>
      `;
    })
    .join("");
}

function renderParityRows(parity: AdapterParityReport): string {
  return parity.platforms
    .map((p) => {
      const pct = (p.translation_coverage_ratio * 100).toFixed(1);
      const verBadge = p.runtime_verified_on_host
        ? `<span class="badge ok">verified</span>`
        : `<span class="badge warn">unverified host env</span>`;
      return `
        <tr>
          <td><strong>${escapeHtml(p.platform)}</strong></td>
          <td>${p.translated_network_rules} / ${p.source_network_rules} (${pct}%)</td>
          <td>${p.translated_cosmetic_rules} / ${p.source_cosmetic_rules}</td>
          <td>${p.evicted_by_quota} evicted, ${p.unsupported_by_platform} unsupported</td>
          <td>${verBadge}</td>
          <td>${escapeHtml(p.limitation_note)}</td>
        </tr>
      `;
    })
    .join("");
}

export async function renderShadowAndParityPanel(
  container: HTMLElement,
  onError: (msg: string) => void
): Promise<void> {
  const [shadows, parity] = await Promise.all([
    api.compilerShadows(),
    api.adapterParity(),
  ]);

  container.innerHTML = `
    <div class="panel-grid">
      <section class="card">
        <h3>Cross-Platform Adapter Translation Parity</h3>
        <p class="muted">
          Policy digest <code>${escapeHtml(parity.policy_sha256.slice(0, 16))}...</code>.
          All compiled targets within browser quota limits:
          <strong>${parity.all_targets_within_quotas ? "PASS" : "EXCEEDED"}</strong>.
        </p>
        <div class="action-bar">
          <button type="button" id="btn-refresh-shadow-parity">Re-run Static Parity Check</button>
        </div>
        <table class="data-table">
          <thead>
            <tr>
              <th>Target Platform</th>
              <th>Network Coverage</th>
              <th>Cosmetic Selectors</th>
              <th>Quota and Evictions</th>
              <th>Runtime Status</th>
              <th>Limitation Disclosure</th>
            </tr>
          </thead>
          <tbody>
            ${renderParityRows(parity)}
          </tbody>
        </table>
      </section>

      <section class="card">
        <h3>Static Rule Shadowing and Precedence Conflicts</h3>
        <p class="muted">
          Scanned <strong>${shadows.total_network_rules_scanned}</strong> compiled network rules;
          detected <strong>${shadows.findings_count}</strong> statically shadowed rules.
        </p>
        <table class="data-table">
          <thead>
            <tr>
              <th>Shadowed Rule</th>
              <th>Dominant Rule</th>
              <th>Conflict Class</th>
              <th>Explanation</th>
            </tr>
          </thead>
          <tbody>
            ${renderShadowRows(shadows)}
          </tbody>
        </table>
      </section>
    </div>
  `;

  const btn = document.getElementById("btn-refresh-shadow-parity");
  if (btn) {
    btn.addEventListener("click", () => {
      renderShadowAndParityPanel(container, onError).catch((err) => onError(String(err)));
    });
  }
}
