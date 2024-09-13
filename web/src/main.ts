import { api } from "./api.js";
import { renderA11yAndAuditPanel } from "./panels/a11y_and_audit.js";
import { renderDnsWireSandbox } from "./panels/dns_wire_sandbox.js";
import { renderHarAndMerklePanel } from "./panels/har_and_merkle.js";
import { renderListsAndDns } from "./panels/lists_and_dns.js";
import { renderPlatformMatrix } from "./panels/matrix_view.js";
import { renderPolicyConsole } from "./panels/policy_console.js";
import { renderProfilePresetsPanel } from "./panels/profile_presets.js";
import { renderProfilerBenchmarksPanel } from "./panels/profiler_benchmarks.js";
import { renderLabAndReputation } from "./panels/reputation_and_lab.js";
import { renderRuleDebuggerPanel } from "./panels/rule_debugger.js";
import { renderShadowAndParityPanel } from "./panels/shadow_and_parity.js";
import { renderTelemetryPanel } from "./panels/telemetry_charts.js";

const errorBanner = document.getElementById("error-banner") as HTMLElement;
const globalStatus = document.getElementById("global-status") as HTMLElement;

function showError(msg: string): void {
  errorBanner.textContent = msg;
  errorBanner.classList.remove("hidden");
}

function clearError(): void {
  errorBanner.classList.add("hidden");
  errorBanner.textContent = "";
}

async function refreshGlobalStatus(): Promise<void> {
  const h = await api.health();
  globalStatus.textContent = `rev ${h.store.active_revision} | lists ${h.store.active_list_count} | policy ${h.policy_sha256.slice(0, 12)}`;
}

async function loadTab(tabId: string): Promise<void> {
  clearError();
  try {
    if (tabId === "policy") {
      const el = document.getElementById("tab-policy")!;
      await renderPolicyConsole(el, showError, refreshGlobalStatus);
    } else if (tabId === "lists-dns") {
      const el = document.getElementById("tab-lists-dns")!;
      await renderListsAndDns(el, showError, refreshGlobalStatus);
    } else if (tabId === "lab-rep") {
      const el = document.getElementById("tab-lab-rep")!;
      await renderLabAndReputation(el, showError);
    } else if (tabId === "telemetry") {
      const el = document.getElementById("tab-telemetry")!;
      await renderTelemetryPanel(el);
    } else if (tabId === "debugger") {
      const el = document.getElementById("tab-debugger")!;
      await renderRuleDebuggerPanel(el, showError);
    } else if (tabId === "a11y") {
      const el = document.getElementById("tab-a11y")!;
      await renderA11yAndAuditPanel(el);
    } else if (tabId === "har-vast") {
      const el = document.getElementById("tab-har-vast")!;
      await renderHarAndMerklePanel(el, showError);
    } else if (tabId === "shadow-parity") {
      const el = document.getElementById("tab-shadow-parity")!;
      await renderShadowAndParityPanel(el, showError);
    } else if (tabId === "dns-sandbox") {
      const el = document.getElementById("tab-dns-sandbox")!;
      await renderDnsWireSandbox(el, showError);
    } else if (tabId === "profiler") {
      const el = document.getElementById("tab-profiler")!;
      await renderProfilerBenchmarksPanel(el, showError);
    } else if (tabId === "presets") {
      const el = document.getElementById("tab-presets")!;
      await renderProfilePresetsPanel(el);
    } else if (tabId === "matrix") {
      const el = document.getElementById("tab-matrix")!;
      await renderPlatformMatrix(el);
    }
  } catch (err) {
    showError(String(err));
  }
}

function setupTabs(): void {
  const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>(".tab-btn"));
  const panels = Array.from(document.querySelectorAll<HTMLElement>(".tab-panel"));
  for (const btn of buttons) {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab ?? "policy";
      for (const b of buttons) b.classList.toggle("active", b === btn);
      for (const p of panels) p.classList.toggle("active", p.id === `tab-${target}`);
      void loadTab(target);
    });
  }
}

async function bootstrap(): Promise<void> {
  setupTabs();
  try {
    await refreshGlobalStatus();
    await loadTab("policy");
  } catch (err) {
    showError(String(err));
  }
}

void bootstrap();
