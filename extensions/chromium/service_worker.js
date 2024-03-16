// Quietframe Chromium MV3 Service Worker
const POPUP_PATTERNS = ["/fixtures/popups/promo-landing.html", "popup-offer.qf.test"];
const PROTECTIVE_HOSTS = ["malvertising-sim.qf.test", "deceptive-redirect.qf.test"];

const state = {
  cosmeticGlobal: [],
  cosmeticByDomain: [],
  allowlistedHosts: new Map(), // host -> expiresUnix
  protectiveOptIn: false,
  telemetryEnabled: false,
  tabDecisions: new Map(), // tabId -> { netBlocked, cosHidden, popupsBlocked, decisions: [] }
  totalNetworkBlocked: 0,
  totalCosmeticHidden: 0,
  a11yRecoveryByHost: new Map(),
};

let initPromise = null;

async function loadCompiledAssets() {
  try {
    const resp = await fetch(chrome.runtime.getURL("rulesets/cosmetic_rules.json"));
    if (resp.ok) {
      const data = await resp.json();
      state.cosmeticGlobal = Array.isArray(data.global) ? data.global : [];
      state.cosmeticByDomain = Array.isArray(data.by_domain) ? data.by_domain : [];
    }
  } catch {
    // Fallback to built-in minimal cosmetic selectors
    state.cosmeticGlobal = [
      ".qf-ad-banner",
      ".qf-ad-gif-slot",
      ".qf-intrusive-overlay",
      'div[data-qf-ad-slot="true"]',
      "iframe.qf-ad-frame",
    ];
  }
  const stored = await chrome.storage.local.get([
    "allowlistedHosts",
    "protectiveOptIn",
    "telemetryEnabled",
  ]);
  if (Array.isArray(stored.allowlistedHosts)) {
    const now = Math.floor(Date.now() / 1000);
    for (const [host, exp] of stored.allowlistedHosts) {
      if (exp > now) state.allowlistedHosts.set(host, exp);
    }
  }
  state.protectiveOptIn = Boolean(stored.protectiveOptIn);
  state.telemetryEnabled = Boolean(stored.telemetryEnabled);
}

function ensureInit() {
  if (!initPromise) initPromise = loadCompiledAssets();
  return initPromise;
}

function getTabEntry(tabId) {
  if (!state.tabDecisions.has(tabId)) {
    state.tabDecisions.set(tabId, {
      netBlocked: 0,
      cosHidden: 0,
      popupsBlocked: 0,
      decisions: [],
    });
  }
  return state.tabDecisions.get(tabId);
}

function isHostAllowlisted(host) {
  if (!host) return false;
  const h = host.toLowerCase();
  const now = Math.floor(Date.now() / 1000);
  for (const [allowed, exp] of state.allowlistedHosts.entries()) {
    if (exp <= now) {
      state.allowlistedHosts.delete(allowed);
      continue;
    }
    if (h === allowed || h.endsWith("." + allowed)) {
      return true;
    }
  }
  return false;
}

function redactUrl(raw) {
  try {
    const u = new URL(raw);
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return "[redacted]";
  }
}

async function syncDynamicAllowlistRules() {
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);
  const addRules = [];
  let nextId = 900001;
  const now = Math.floor(Date.now() / 1000);
  for (const [host, exp] of state.allowlistedHosts.entries()) {
    if (exp <= now) continue;
    addRules.push({
      id: nextId++,
      priority: 1000,
      action: { type: "allow" },
      condition: {
        initiatorDomains: [host],
        resourceTypes: [
          "main_frame",
          "sub_frame",
          "script",
          "stylesheet",
          "image",
          "font",
          "xmlhttprequest",
          "media",
          "websocket",
          "ping",
          "other",
        ],
      },
    });
  }
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
  await chrome.storage.local.set({
    allowlistedHosts: Array.from(state.allowlistedHosts.entries()),
  });
}

if (chrome.declarativeNetRequest && chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const tabId = info.request?.tabId ?? -1;
    if (tabId < 0) return;
    const entry = getTabEntry(tabId);
    const isAllow = info.rule?.ruleId >= 900001;
    if (!isAllow) {
      entry.netBlocked += 1;
      state.totalNetworkBlocked += 1;
    }
    let host = "unknown";
    try {
      host = new URL(info.request.url).hostname;
    } catch {}
    entry.decisions.push({
      timestampUnix: Math.floor(Date.now() / 1000),
      host,
      resourceType: info.request.type || "other",
      action: isAllow ? "allow" : "block",
      matchedListEntry: `dnr-rule:${info.rule?.ruleId ?? "unknown"}`,
      listId: isAllow ? "temporary-allowlist" : "ruleset_main",
      expectedSideEffect: isAllow
        ? "Preserves site resources under temporary allowlist"
        : "Blocks matching ad or tracker network request",
      safeUndoLabel: `Allow ${host} for 15 minutes`,
      redactedUrl: redactUrl(info.request.url),
    });
    if (entry.decisions.length > 64) entry.decisions.shift();
  });
}

chrome.webNavigation.onCreatedNavigationTarget.addListener(async (details) => {
  await ensureInit();
  const url = details.url || "";
  if (POPUP_PATTERNS.some((p) => url.includes(p))) {
    let openerHost = "";
    try {
      const openerTab = await chrome.tabs.get(details.sourceTabId);
      if (openerTab.url) openerHost = new URL(openerTab.url).hostname;
    } catch {}
    if (!isHostAllowlisted(openerHost)) {
      try {
        await chrome.tabs.remove(details.tabId);
      } catch {}
      const entry = getTabEntry(details.sourceTabId);
      entry.popupsBlocked += 1;
      entry.networkBlockedCount = (entry.networkBlockedCount || 0) + 1;
      entry.decisions.push({
        timestampUnix: Math.floor(Date.now() / 1000),
        host: openerHost || "popup",
        resourceType: "popup",
        action: "block_popup",
        matchedListEntry: "qf-popups-baseline",
        listId: "qf-popups-baseline",
        expectedSideEffect: "Closed unwanted popup window before load",
        safeUndoLabel: `Allow popups on ${openerHost}`,
        redactedUrl: redactUrl(url),
      });
    }
  }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === "qf_prune_allowlist") {
    await ensureInit();
    const now = Math.floor(Date.now() / 1000);
    let changed = false;
    for (const [h, exp] of state.allowlistedHosts.entries()) {
      if (exp <= now) {
        state.allowlistedHosts.delete(h);
        changed = true;
      }
    }
    if (changed) await syncDynamicAllowlistRules();
  }
});
chrome.alarms.create("qf_prune_allowlist", { periodInMinutes: 1 });

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    await ensureInit();
    const now = Math.floor(Date.now() / 1000);

    if (msg.type === "QF_GET_COSMETIC_PLAN") {
      const host = (msg.host || "").toLowerCase();
      const allowlisted = isHostAllowlisted(host);
      let selectors = [...state.cosmeticGlobal];
      for (const [dom, list] of state.cosmeticByDomain) {
        if (host === dom || host.endsWith("." + dom)) {
          selectors = selectors.concat(list);
        }
      }
      sendResponse({ allowlisted, selectors });
      return;
    }

    if (msg.type === "QF_COSMETIC_APPLIED") {
      const tabId = sender.tab?.id ?? -1;
      if (tabId >= 0) {
        const entry = getTabEntry(tabId);
        entry.cosHidden += Number(msg.hiddenCount || 0);
        state.totalCosmeticHidden += Number(msg.hiddenCount || 0);
        entry.decisions.push({
          timestampUnix: now,
          host: msg.host || "page",
          resourceType: "cosmetic",
          action: "hide_cosmetic",
          matchedListEntry: (msg.selectors || []).join(", "),
          listId: "qf-ads-baseline",
          expectedSideEffect: "Hides visual ad slot via CSS (0 network bytes counted)",
          safeUndoLabel: `Allow ${msg.host} for 15 minutes`,
          redactedUrl: `https://${msg.host || "page"}/`,
        });
      }
      sendResponse({ ok: true });
      return;
    }

    if (msg.type === "QF_A11Y_RECOVERY_CHECK") {
      state.a11yRecoveryByHost.set(msg.host, Boolean(msg.recoveredOk));
      sendResponse({ ok: true });
      return;
    }

    if (msg.type === "QF_INSTALL_TEMP_ALLOWLIST") {
      const host = (msg.host || "").toLowerCase();
      const ttl = Number(msg.ttlSecs || 900);
      if (host) {
        state.allowlistedHosts.set(host, now + ttl);
        await syncDynamicAllowlistRules();
      }
      sendResponse({ ok: true, allowlisted: true, host });
      return;
    }

    if (msg.type === "QF_REMOVE_ALLOWLIST") {
      const host = (msg.host || "").toLowerCase();
      state.allowlistedHosts.delete(host);
      await syncDynamicAllowlistRules();
      sendResponse({ ok: true, allowlisted: false, host });
      return;
    }

    if (msg.type === "QF_GET_TAB_STATE") {
      const tabId = msg.tabId ?? -1;
      const host = (msg.host || "").toLowerCase();
      const entry = getTabEntry(tabId);
      sendResponse({
        tabId,
        host,
        allowlisted: isHostAllowlisted(host),
        allowlistExpiresUnix: state.allowlistedHosts.get(host) ?? null,
        networkBlockedCount: entry.netBlocked,
        cosmeticHiddenCount: entry.cosHidden,
        popupsBlockedCount: entry.popupsBlocked,
        protectiveOptIn: state.protectiveOptIn,
        telemetryEnabled: state.telemetryEnabled,
        decisions: entry.decisions,
        a11yRecoveryOk: state.a11yRecoveryByHost.get(host) ?? null,
      });
      return;
    }

    if (msg.type === "QF_SET_PRIVACY") {
      if (typeof msg.protectiveOptIn === "boolean") state.protectiveOptIn = msg.protectiveOptIn;
      if (typeof msg.telemetryEnabled === "boolean") state.telemetryEnabled = msg.telemetryEnabled;
      await chrome.storage.local.set({
        protectiveOptIn: state.protectiveOptIn,
        telemetryEnabled: state.telemetryEnabled,
      });
      sendResponse({ ok: true });
      return;
    }

    if (msg.type === "QF_GET_GLOBAL_STATE") {
      const allowlistedHosts = Array.from(state.allowlistedHosts.entries()).map(
        ([host, expiresUnix]) => ({ host, expiresUnix })
      );
      const dyn = await chrome.declarativeNetRequest.getDynamicRules();
      sendResponse({
        allowlistedHosts,
        protectiveOptIn: state.protectiveOptIn,
        telemetryEnabled: state.telemetryEnabled,
        totalNetworkBlocked: state.totalNetworkBlocked,
        totalCosmeticHidden: state.totalCosmeticHidden,
        ruleCount: dyn.length,
      });
      return;
    }

    if (msg.type === "QF_EVAL_PROTECTIVE") {
      const targetUrl = String(msg.targetUrl || "");
      let h = "";
      try {
        h = new URL(targetUrl).hostname.toLowerCase();
      } catch {}
      const hit = PROTECTIVE_HOSTS.some((ph) => h === ph || h.endsWith("." + ph));
      sendResponse({
        redactedUrl: redactUrl(targetUrl),
        entry: hit ? `qf-rep:${h}` : null,
        tree: [
          {
            nodeId: "N1_OPT_IN",
            question: "Is protective warning opt-in enabled?",
            branchTaken: String(state.protectiveOptIn),
            detail: "Local decision tree checks inert test fixtures only.",
          },
          {
            nodeId: "N2_INERT_FEED",
            question: "Matches signed inert reputation fixture?",
            branchTaken: String(hit),
            detail: hit ? `Flagged inert fixture host ${h}` : "No match",
          },
        ],
      });
    }
  })();
  return true;
});

void ensureInit();
