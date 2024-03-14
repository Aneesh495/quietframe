import { api } from "../api.js";

function esc(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export async function renderPlatformMatrix(container: HTMLElement): Promise<void> {
  const { entries } = await api.matrix();
  const rows = entries
    .map((e) => {
      const badgeClass =
        e.support === "supported"
          ? "ok"
          : e.support === "partial_host_only"
            ? "warn"
            : "danger";
      return `
      <tr>
        <td><code>${esc(e.platform)}</code></td>
        <td>${esc(e.surface)}</td>
        <td><span class="badge ${badgeClass}">${esc(e.support)}</span></td>
        <td>${esc(e.mechanism)}</td>
        <td>${esc(e.boundary_reason)}</td>
        <td>${e.verified_in_ci_or_local ? "Yes" : "No (Unverified)"}</td>
      </tr>`;
    })
    .join("");

  container.innerHTML = `
    <div class="card">
      <h2>Explicit Platform and Media Capability Matrix</h2>
      <table>
        <thead>
          <tr><th>Platform</th><th>Media / Interruption Surface</th><th>Support</th><th>Mechanism</th><th>Boundary</th><th>Verified</th></tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}
