export interface BarDatum {
  label: string;
  value: number;
  color: string;
}

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

/// Renders a crisp inline SVG horizontal bar chart for latency, quota, or error-rate comparisons.
export function renderSvgBarChart(title: string, items: BarDatum[], unit: string): string {
  const width = 560;
  const barHeight = 24;
  const gap = 10;
  const topPad = 28;
  const height = topPad + items.length * (barHeight + gap) + 16;
  const maxVal = Math.max(1, ...items.map((i) => i.value));

  const bars = items
    .map((item, idx) => {
      const y = topPad + idx * (barHeight + gap);
      const barW = Math.max(4, Math.round((item.value / maxVal) * 280));
      return `
        <text x="8" y="${y + 16}" fill="#cbd5e1" font-size="12" font-family="monospace">${esc(item.label)}</text>
        <rect x="190" y="${y + 2}" width="${barW}" height="${barHeight - 4}" rx="4" fill="${esc(item.color)}" />
        <text x="${198 + barW}" y="${y + 16}" fill="#f8fafc" font-size="12" font-family="monospace">${item.value.toFixed(1)} ${esc(unit)}</text>
      `;
    })
    .join("");

  return `
    <div class="card">
      <h3>${esc(title)}</h3>
      <svg viewBox="0 0 ${width} ${height}" width="100%" style="max-width:600px;background:#0b1120;border-radius:8px;border:1px solid #2a3958;">
        ${bars}
      </svg>
    </div>
  `;
}

export async function renderTelemetryPanel(container: HTMLElement): Promise<void> {
  const [planResp, profileResp, metricsText] = await Promise.all([
    fetch("/api/compiler/plan").then((r) => r.json()),
    fetch("/api/lab/profile").then((r) => r.json()),
    fetch("/metrics").then((r) => r.text()),
  ]);

  const quotaBars: BarDatum[] = (planResp.target_allocations ?? []).map(
    (t: { platform: string; kept_rules: number; budget: number }) => ({
      label: t.platform,
      value: (t.kept_rules / Math.max(1, t.budget)) * 100,
      color: "#38bdf8",
    })
  );

  const latencyBars: BarDatum[] = (profileResp.scenarios ?? []).map(
    (s: { scenario_id: string; p95_eval_us: number }) => ({
      label: s.scenario_id,
      value: s.p95_eval_us,
      color: "#34d399",
    })
  );

  container.innerHTML = `
    <div class="grid">
      ${renderSvgBarChart("Target Quota Utilization (%)", quotaBars, "%")}
      ${renderSvgBarChart("Scenario Evaluation p95 Latency", latencyBars, "us")}
    </div>
    <div class="card">
      <h3>OpenMetrics Snapshot (/metrics)</h3>
      <pre>${esc(metricsText)}</pre>
    </div>
  `;
}
