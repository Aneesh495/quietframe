import { api } from "../api.js";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export async function renderDnsWireSandbox(
  container: HTMLElement,
  onError: (msg: string) => void
): Promise<void> {
  const [rpz, initialDoh] = await Promise.all([
    api.dnsRpz(),
    api.dohJson("shared-media.qf.test", 1),
  ]);

  container.innerHTML = `
    <div class="grid">
      <section class="card">
        <h3>DoH JSON &amp; Wire Boundary Sandbox</h3>
        <p class="muted">
          Inspect RFC 8484 JSON answers alongside QuietFrame's explicit shared-host path blindness notes.
        </p>
        <label for="doh-host-input">Query Domain (FQDN)</label>
        <input id="doh-host-input" type="text" value="shared-media.qf.test" />
        <label for="doh-qtype-select">Record Type (QTYPE)</label>
        <select id="doh-qtype-select">
          <option value="1">A (1)</option>
          <option value="28">AAAA (28)</option>
          <option value="16">TXT (16)</option>
          <option value="65">HTTPS (65)</option>
        </select>
        <button type="button" class="primary" id="btn-run-doh-query">Run DoH Query</button>
        <h4>Latest DoH Response</h4>
        <pre id="doh-output-json">${escapeHtml(JSON.stringify(initialDoh, null, 2))}</pre>
      </section>

      <section class="card">
        <h3>Safe RPZ and /etc/hosts Policy Export</h3>
        <p class="muted">
          Whole-host rules export cleanly; mixed ad+media hosts like
          <code>shared-media.qf.test</code> are omitted so editorial video remains reachable.
        </p>
        <pre id="rpz-export-preview">${escapeHtml(JSON.stringify(rpz, null, 2))}</pre>
      </section>
    </div>
  `;

  const btn = document.getElementById("btn-run-doh-query");
  if (btn) {
    btn.addEventListener("click", () => {
      const hostEl = document.getElementById("doh-host-input") as HTMLInputElement | null;
      const typeEl = document.getElementById("doh-qtype-select") as HTMLSelectElement | null;
      const outEl = document.getElementById("doh-output-json");
      const qname = hostEl?.value.trim() || "shared-media.qf.test";
      const qtype = Number(typeEl?.value || "1");
      api
        .dohJson(qname, qtype)
        .then((res) => {
          if (outEl) {
            outEl.textContent = JSON.stringify(res, null, 2);
          }
        })
        .catch((err) => onError(String(err)));
    });
  }
}
