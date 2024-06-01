function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export async function renderRuleDebuggerPanel(
  container: HTMLElement,
  onError: (msg: string) => void
): Promise<void> {
  const rpzData = await fetch("/api/dns/rpz").then((r) => r.json());

  container.innerHTML = `
    <div class="grid">
      <div class="card">
        <h2>Filter Dialect Static Linter</h2>
        <label for="lint-text">Filter Rules</label>
        <textarea id="lint-text" rows="6" style="width:100%;background:#0b1120;color:#e2e8f0;border:1px solid #2a3958;border-radius:6px;padding:8px;font-family:monospace;">*ad*
||ads.qf.test^$image
||ads.qf.test/banner.png$image
##*</textarea>
        <button id="lint-run-btn" class="primary" type="button">Run Static Lint</button>
        <pre id="lint-out">Run linter to inspect overly broad wildcards and redundancy findings.</pre>
      </div>

      <div class="card">
        <h2>What-If Temporary Override Simulator</h2>
        <label for="wif-url">Request URL</label>
        <input id="wif-url" value="https://shared-media.qf.test/ads/preroll-ad.mp4" />
        <label for="wif-init">Initiator URL</label>
        <input id="wif-init" value="https://watch.qf.test/player" />
        <label for="wif-host">Override Host</label>
        <input id="wif-host" value="watch.qf.test" />
        <button id="wif-run-btn" class="primary" type="button">Simulate Override Impact</button>
        <pre id="wif-out">Run simulation to inspect before/after decision delta.</pre>
      </div>
    </div>

    <div class="card">
      <h2>Safe RPZ and Hosts Policy Export</h2>
      <p>
        Exported Hosts: <strong>${rpzData.exported_hosts}</strong> |
        Skipped Shared Hosts (Path-Scoped Safety): <strong>${(rpzData.skipped_shared_hosts ?? []).length}</strong>
      </p>
      <pre>${esc(rpzData.hosts_file_text || "")}</pre>
    </div>
  `;

  document.getElementById("lint-run-btn")?.addEventListener("click", async () => {
    try {
      const raw_list = (document.getElementById("lint-text") as HTMLTextAreaElement).value;
      const resp = await fetch("/api/compiler/lint", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ raw_list }),
      }).then((r) => r.json());
      const out = document.getElementById("lint-out");
      if (out) out.textContent = JSON.stringify(resp, null, 2);
    } catch (e) {
      onError(String(e));
    }
  });

  document.getElementById("wif-run-btn")?.addEventListener("click", async () => {
    try {
      const request_url = (document.getElementById("wif-url") as HTMLInputElement).value.trim();
      const initiator_url = (document.getElementById("wif-init") as HTMLInputElement).value.trim();
      const override_host = (document.getElementById("wif-host") as HTMLInputElement).value.trim();
      const resp = await fetch("/api/compiler/what-if", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          request_url,
          initiator_url,
          resource_type: "media",
          override_host,
          allow: true,
        }),
      }).then((r) => r.json());
      const out = document.getElementById("wif-out");
      if (out) out.textContent = JSON.stringify(resp, null, 2);
    } catch (e) {
      onError(String(e));
    }
  });
}
