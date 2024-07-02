interface QfParsedFilterRule {
  raw: string;
  isException: boolean;
  isCosmetic: boolean;
  isComment: boolean;
  domainAnchor: string | null;
  selector: string | null;
  modifiers: string[];
  hasImportant: boolean;
  hasBadfilter: boolean;
  complexityScore: number;
  warnings: string[];
}

interface QfRuleMatchCheck {
  matched: boolean;
  reason: string;
  thirdParty: boolean;
}

const QF_KNOWN_MODIFIERS = new Set<string>([
  "script",
  "image",
  "stylesheet",
  "subdocument",
  "xmlhttprequest",
  "xhr",
  "media",
  "font",
  "websocket",
  "ping",
  "object",
  "popup",
  "document",
  "third-party",
  "3p",
  "1p",
  "important",
  "badfilter",
  "match-case",
  "protective-warn",
]);

function qfRegistrableBase(host: string): string {
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  const parts = clean.split(".").filter((p) => p.length > 0);
  if (parts.length <= 2) {
    return clean;
  }
  if (parts[parts.length - 1] === "test" && parts[parts.length - 2] === "qf") {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

function qfClassifyThirdParty(requestUrl: string, initiatorUrl: string | null): boolean {
  if (!initiatorUrl) {
    return false;
  }
  try {
    const reqHost = new URL(requestUrl).hostname;
    const initHost = new URL(initiatorUrl).hostname;
    return qfRegistrableBase(reqHost) !== qfRegistrableBase(initHost);
  } catch {
    return false;
  }
}

function qfInspectRuleSyntax(rawLine: string): QfParsedFilterRule {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith("!") || trimmed.startsWith("[Adblock")) {
    return {
      raw: trimmed,
      isException: false,
      isCosmetic: false,
      isComment: true,
      domainAnchor: null,
      selector: null,
      modifiers: [],
      hasImportant: false,
      hasBadfilter: false,
      complexityScore: 0,
      warnings: [],
    };
  }

  const cosmeticSepIdx = trimmed.indexOf("##");
  const excCosmeticIdx = trimmed.indexOf("#@#");
  if (cosmeticSepIdx !== -1 || excCosmeticIdx !== -1) {
    const isExc = excCosmeticIdx !== -1;
    const sep = isExc ? "#@#" : "##";
    const splitAt = isExc ? excCosmeticIdx : cosmeticSepIdx;
    const domains = trimmed.slice(0, splitAt).trim();
    const selector = trimmed.slice(splitAt + sep.length).trim();
    const warnings: string[] = [];
    if (!domains && !isExc) {
      warnings.push("Unscoped global cosmetic selector applies across all hosts.");
    }
    if (/^(body|html|main|nav|header)$/i.test(selector)) {
      warnings.push("Generic landmark selector risks hiding primary document layout.");
    }
    if (selector.includes(":has(") || selector.includes(":xpath(")) {
      warnings.push("Procedural cosmetic selector rejected under rewrite-free CSS invariants.");
    }
    return {
      raw: trimmed,
      isException: isExc,
      isCosmetic: true,
      isComment: false,
      domainAnchor: domains || null,
      selector,
      modifiers: [],
      hasImportant: false,
      hasBadfilter: false,
      complexityScore: domains ? 2 : 5,
      warnings,
    };
  }

  const isException = trimmed.startsWith("@@");
  const withoutExc = isException ? trimmed.slice(2) : trimmed;
  const dollarIdx = withoutExc.lastIndexOf("$");
  const body = dollarIdx !== -1 ? withoutExc.slice(0, dollarIdx) : withoutExc;
  const modStr = dollarIdx !== -1 ? withoutExc.slice(dollarIdx + 1) : "";
  const modifiers = modStr
    ? modStr.split(",").map((m) => m.trim()).filter((m) => m.length > 0)
    : [];

  const warnings: string[] = [];
  for (const mod of modifiers) {
    const cleanMod = mod.startsWith("~") ? mod.slice(1) : mod;
    const key = cleanMod.split("=")[0];
    if (
      key !== "domain" &&
      key !== "category" &&
      !QF_KNOWN_MODIFIERS.has(key)
    ) {
      warnings.push(`Unsupported or ignored modifier token: ${mod}`);
    }
  }

  let domainAnchor: string | null = null;
  if (body.startsWith("||")) {
    const rest = body.slice(2);
    const stopIdx = rest.search(/[\^/*|]/);
    domainAnchor = (stopIdx === -1 ? rest : rest.slice(0, stopIdx)).toLowerCase();
  } else {
    warnings.push("Pattern lacks || domain anchor and may trigger broad substring fallback.");
  }

  const wildcardCount = (body.match(/\*/g) ?? []).length;
  const complexityScore = 1 + wildcardCount * 2 + modifiers.length;

  return {
    raw: trimmed,
    isException,
    isCosmetic: false,
    isComment: false,
    domainAnchor,
    selector: null,
    modifiers,
    hasImportant: modifiers.includes("important"),
    hasBadfilter: modifiers.includes("badfilter"),
    complexityScore,
    warnings,
  };
}

function qfPreviewRuleOnRequest(
  rule: QfParsedFilterRule,
  requestUrl: string,
  initiatorUrl: string | null
): QfRuleMatchCheck {
  const thirdParty = qfClassifyThirdParty(requestUrl, initiatorUrl);
  if (rule.isComment || rule.isCosmetic) {
    return {
      matched: false,
      reason: "Rule does not target network requests.",
      thirdParty,
    };
  }
  if (rule.modifiers.includes("third-party") && !thirdParty) {
    return {
      matched: false,
      reason: "Rule requires third-party context, but request is first-party.",
      thirdParty,
    };
  }
  if (rule.domainAnchor) {
    try {
      const host = new URL(requestUrl).hostname.toLowerCase();
      const matched =
        host === rule.domainAnchor || host.endsWith(`.${rule.domainAnchor}`);
      return {
        matched,
        reason: matched
          ? `Host ${host} matches domain anchor ${rule.domainAnchor}.`
          : `Host ${host} outside domain anchor ${rule.domainAnchor}.`,
        thirdParty,
      };
    } catch {
      return { matched: false, reason: "Invalid request URL.", thirdParty };
    }
  }
  return {
    matched: true,
    reason: "Non-domain pattern requires compiled automata pass.",
    thirdParty,
  };
}
