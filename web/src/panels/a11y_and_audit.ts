function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export async function renderA11yAndAuditPanel(container: HTMLElement): Promise<void> {
  const [a11yReports, provenance] = await Promise.all([
    fetch("/api/lab/a11y").then((r) => r.json()),
    fetch("/api/lists/provenance").then((r) => r.json()),
  ]);

  const a11yRows = (Array.isArray(a11yReports) ? a11yReports : [])
    .map(
      (r: {
        page_name: string;
        has_main_landmark: boolean;
        heading_levels_monotonic: boolean;
        form_inputs_labeled: boolean;
        overlay_isolated_under_cosmetic_hide: boolean;
        all_passed: boolean;
      }) => `
      <tr>
        <td><code>${esc(r.page_name)}</code></td>
        <td>${r.has_main_landmark ? "Yes" : "No"}</td>
        <td>${r.heading_levels_monotonic ? "Yes" : "No"}</td>
        <td>${r.form_inputs_labeled ? "Yes" : "No"}</td>
        <td>${r.overlay_isolated_under_cosmetic_hide ? "Yes" : "No"}</td>
        <td><span class="badge ${r.all_passed ? "ok" : "danger"}">${r.all_passed ? "PASS" : "FAIL"}</span></td>
      </tr>`
    )
    .join("");

  const records = Object.values(provenance.records ?? {}) as Array<{
    list_id: string;
    version: string;
    license: string;
    signer_key_id: string;
    content_sha256: string;
  }>;

  const provRows = records
    .map(
      (p) => `
      <tr>
        <td><code>${esc(p.list_id)}</code></td>
        <td>${esc(p.version)}</td>
        <td>${esc(p.license)}</td>
        <td><code>${esc(p.signer_key_id)}</code></td>
        <td><code>${esc(p.content_sha256.slice(0, 16))}...</code></td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    <div class="card">
      <h2>Fixture Accessibility and Cosmetic Landmark Isolation Audit</h2>
      <table>
        <thead>
          <tr><th>Fixture Page</th><th>Main Landmark</th><th>Monotonic Headings</th><th>Form Labels</th><th>Cosmetic Isolated</th><th>Status</th></tr>
        </thead>
        <tbody>${a11yRows}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>Verified List Provenance and License Ledger</h2>
      <table>
        <thead>
          <tr><th>List ID</th><th>Version</th><th>License</th><th>Signer Key</th><th>SHA-256</th></tr>
        </thead>
        <tbody>${provRows}</tbody>
      </table>
    </div>
  `;
}
