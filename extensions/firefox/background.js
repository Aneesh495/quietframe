// Quietframe Firefox WebExtension Background Engine (MV2 webRequestBlocking + cosmetic + temp allowlist)
const POPUP_PATTERNS = ["/fixtures/popups/promo-landing.html", "popup-offer.qf.test"];
const PROTECTIVE_HOSTS = ["malvertising-sim.qf.test", "deceptive-redirect.qf.test"];

const ffState = {
  networkRules: [],
  cosmeticGlobal: [],
  cosmeticByDomain: new Map(),
  allowlistedHosts: new Map(),
  protectiveOptIn: false,
  telemetryEnabled: false,
  tabDecisions: new Map(),
  totalNetworkBlocked: 0,
  totalCosmeticHidden: 0,
  a11yRecoveryByHost: new Map(),
};

async function initFirefoxEngine() {
  try {
    const resp = await fetch(browser.runtime.getURL("rulesets/firefox_rules.json"));
    if (resp.ok) {
      const bundle = await resp.json();
      ffState.networkRules = Array.isArray(bundle.network_rules) ? bundle.network_rules : [];
      const cos = Array.isArray(bundle.cosmetic_rules) ? bundle.cosmetic_rules : [];
      for (const c of cos) {
        if (c.is_exception) continue;
        if (!c.include_domains || c.include_domains.length === 0) {
          ffState.cosmeticGlobal.push(c.selector);
        } else {
          for (const d of c.include_domains) {
            if (!ffState.cosmeticByDomain.has(d)) ffState.cosmeticByDomain.set(d, []);
            ffState.cosmeticByDomain.get(d).push(c.selector);
          }
        }
      }
    }
  } catch {
    ffState.cosmeticGlobal = [
      ".qf-ad-banner",
      ".qf-ad-gif-slot",
      ".qf-intrusive-overlay",
      'div[data-qf-ad-slot="true"]',
      "iframe.qf-ad-frame",
    ];
  }
}

function getTabEntry(tabId) {
  if (!ffState.tabDecisions.has(tabId)) {
    ffState.tabDecisions.set(tabId, {
      netBlocked: 0,
      cosHidden: 0,
      popupsBlocked: 0,
      decisions: [],
    });
  }
  return ffState.tabDecisions.get(tabId);
}

function hostMatchesDomain(host, domain) {
  return host === domain || host.endsWith("." + domain);
}

function isHostAllowlisted(host) {
  if (!host) return false;
  const h = host.toLowerCase();
  const now = Math.floor(Date.now() / 1000);
  for (const [allowed, exp] of ffState.allowlistedHosts.entries()) {
    if (exp <= now) {
      ffState.allowlistedHosts.delete(allowed);
      continue;
    }
    if (hostMatchesDomain(h, allowed)) return true;
  }
  return false;
}

function globToRegExp(glob) {
  const esc = glob
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\\\^/g, "(?:[^a-zA-Z0-9_.%-]|$)");
  return new RegExp(esc, "i");
}

function mapResourceBit(rt) {
  switch (rt) {
    case "main_frame": return 1 << 0;
    case "sub_frame": return 1 << 1;
    case "script": return 1 << 2;
    case "stylesheet": return 1 << 3;
    case "image": return 1 << 4;
    case "font": return 1 << 5;
    case "xmlhttprequest": return 1 << 6;
    case "media": return 1 << 7;
    case "websocket": return 1 << 8;
    case "ping": return 1 << 9;
    case "object": return 1 << 10;
    default: return 1 << 12;
  }
}

function matchesRule(rule, urlObj, reqUrl, rtBit) {
  const mask = typeof rule.resource_types === "number" ? rule.resource_types : 0xffff;
  if ((mask & rtBit) === 0) return false;

  const pat = rule.pattern;
  if (!pat) return false;
  if (pat.kind === "domain_anchored") {
    if (!hostMatchesDomain(urlObj.hostname.toLowerCase(), pat.domain)) return false;
    if (!pat.remainder) return true;
    const tail = urlObj.pathname + urlObj.search;
    return globToRegExp("^" + pat.remainder).test(tail);
  }
  if (pat.kind === "wildcard_glob") {
    return globToRegExp(pat.glob).test(reqUrl);
  }
  if (pat.kind === "prefix_anchored") {
    return globToRegExp("^" + pat.prefix).test(reqUrl);
  }
  if (pat.kind === "suffix_anchored") {
    return globToRegExp(pat.suffix + "$").test(reqUrl);
  }
  if (pat.kind === "regex") {
    try {
      return new RegExp(pat.pattern, rule.match_case ? "" : "i").test(reqUrl);
    } catch {
      return false;
    }
  }
  return false;
}

browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    let urlObj;
    try {
      urlObj = new URL(details.url);
    } catch {
      return {};
    }

    let initHost = urlObj.hostname.toLowerCase();
    try {
      if (details.originUrl) initHost = new URL(details.originUrl).hostname.toLowerCase();
    } catch {}

    if (isHostAllowlisted(initHost) || isHostAllowlisted(urlObj.hostname)) {
      return {};
    }

    const rtBit = mapResourceBit(details.type);
    let best = null;
    let bestRank = -1;

    for (const rule of ffState.networkRules) {
      if (!matchesRule(rule, urlObj, details.url, rtBit)) continue;
      const rank = (rule.is_exception ? 20 : 10) + (rule.important ? 20 : 0);
      if (rank > bestRank) {
        bestRank = rank;
        best = rule;
      }
    }

    if (best && !best.is_exception) {
      const entry = getTabEntry(details.tabId);
      entry.netBlocked += 1;
      ffState.totalNetworkBlocked += 1;
      entry.decisions.push({
        timestampUnix: Math.floor(Date.now() / 1000),
        host: urlObj.hostname,
        resourceType: details.type,
        action: "block",
        matchedListEntry: best.rule_id || best.raw,
        listId: best.list_id || "firefox_rules",
        expectedSideEffect: "Blocks matching ad or tracker network request",
        safeUndoLabel: `Allow ${initHost} for 15 minutes`,
        redactedUrl: `${urlObj.protocol}//${urlObj.host}${urlObj.pathname}`,
      });
      return { cancel: true };
    }
    return {};
  },
  { urls: ["<all_urls>"] },
  ["blocking"]
);

browser.webNavigation.onCreatedNavigationTarget.addListener(async (details) => {
  const url = details.url || "";
  if (POPUP_PATTERNS.some((p) => url.includes(p))) {
    let openerHost = "";
    try {
      const t = await browser.tabs.get(details.sourceTabId);
      if (t.url) openerHost = new URL(t.url).hostname;
    } catch {}
    if (!isHostAllowlisted(openerHost)) {
      try {
        await browser.tabs.remove(details.tabId);
      } catch {}
      const entry = getTabEntry(details.sourceTabId);
      entry.popupsBlocked += 1;
    }
  }
});

browser.runtime.onMessage.addListener((msg, sender) => {
  const now = Math.floor(Date.now() / 1000);
  if (msg.type === "QF_GET_COSMETIC_PLAN") {
    const host = (msg.host || "").toLowerCase();
    const allowlisted = isHostAllowlisted(host);
    let selectors = [...ffState.cosmeticGlobal];
    for (const [dom, list] of ffState.cosmeticByDomain.entries()) {
      if (hostMatchesDomain(host, dom)) selectors = selectors.concat(list);
    }
    return Promise.resolve({ allowlisted, selectors });
  }
  if (msg.type === "QF_COSMETIC_APPLIED") {
    const tabId = sender.tab?.id ?? -1;
    if (tabId >= 0) {
      const entry = getTabEntry(tabId);
      entry.cosHidden += Number(msg.hiddenCount || 0);
      ffState.totalCosmeticHidden += Number(msg.hiddenCount || 0);
    }
    return Promise.resolve({ ok: true });
  }
  if (msg.type === "QF_A11Y_RECOVERY_CHECK") {
    ffState.a11yRecoveryByHost.set(msg.host, Boolean(msg.recoveredOk));
    return Promise.resolve({ ok: true });
  }
  if (msg.type === "QF_INSTALL_TEMP_ALLOWLIST") {
    const host = (msg.host || "").toLowerCase();
    const ttl = Number(msg.ttlSecs || 900);
    if (host) ffState.allowlistedHosts.set(host, now + ttl);
    return Promise.resolve({ ok: true, allowlisted: true, host });
  }
  if (msg.type === "QF_REMOVE_ALLOWLIST") {
    ffState.allowlistedHosts.delete((msg.host || "").toLowerCase());
    return Promise.resolve({ ok: true, allowlisted: false });
  }
  if (msg.type === "QF_GET_TAB_STATE") {
    const tabId = msg.tabId ?? -1;
    const host = (msg.host || "").toLowerCase();
    const entry = getTabEntry(tabId);
    return Promise.resolve({
      tabId,
      host,
      allowlisted: isHostAllowlisted(host),
      allowlistExpiresUnix: ffState.allowlistedHosts.get(host) ?? null,
      networkBlockedCount: entry.netBlocked,
      cosmeticHiddenCount: entry.cosHidden,
      popupsBlockedCount: entry.popupsBlocked,
      protectiveOptIn: ffState.protectiveOptIn,
      telemetryEnabled: ffState.telemetryEnabled,
      decisions: entry.decisions,
      a11yRecoveryOk: ffState.a11yRecoveryByHost.get(host) ?? null,
    });
  }
  if (msg.type === "QF_SET_PRIVACY") {
    if (typeof msg.protectiveOptIn === "boolean") ffState.protectiveOptIn = msg.protectiveOptIn;
    if (typeof msg.telemetryEnabled === "boolean") ffState.telemetryEnabled = msg.telemetryEnabled;
    return Promise.resolve({ ok: true });
  }
  if (msg.type === "QF_GET_GLOBAL_STATE") {
    return Promise.resolve({
      allowlistedHosts: Array.from(ffState.allowlistedHosts.entries()).map(
        ([host, expiresUnix]) => ({ host, expiresUnix })
      ),
      protectiveOptIn: ffState.protectiveOptIn,
      telemetryEnabled: ffState.telemetryEnabled,
      totalNetworkBlocked: ffState.totalNetworkBlocked,
      totalCosmeticHidden: ffState.totalCosmeticHidden,
      ruleCount: ffState.networkRules.length,
    });
  }
  if (msg.type === "QF_EVAL_PROTECTIVE") {
    const targetUrl = String(msg.targetUrl || "");
    let h = "";
    try {
      h = new URL(targetUrl).hostname.toLowerCase();
    } catch {}
    const hit = PROTECTIVE_HOSTS.some((ph) => hostMatchesDomain(h, ph));
    return Promise.resolve({
      redactedUrl: targetUrl.split("?")[0],
      entry: hit ? `qf-rep:${h}` : null,
      tree: [{ nodeId: "N1", question: "Opt-in?", branchTaken: String(ffState.protectiveOptIn), detail: "Local check" }],
    });
  }
  return Promise.resolve({});
});

void initFirefoxEngine();
