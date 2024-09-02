interface QfDnrRuleLike {
  id: number;
  priority: number;
  action: { type: "block" | "allow" | "allowAllRequests" | "upgradeScheme" };
  condition: {
    urlFilter?: string;
    regexFilter?: string;
    domainType?: "firstParty" | "thirdParty";
    initiatorDomains?: string[];
    excludedInitiatorDomains?: string[];
    resourceTypes?: string[];
  };
}

interface QfDryRunVerdict {
  matchedRuleId: number | null;
  action: "block" | "allow" | "unchanged";
  priority: number;
  reason: string;
}

function qfExtractHostFromUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function qfMatchDomainAnchorFilter(urlFilter: string, requestUrl: string): boolean {
  const lowerUrl = requestUrl.toLowerCase();
  if (urlFilter.startsWith("||")) {
    const rest = urlFilter.slice(2).replace(/\^$/g, "").toLowerCase();
    const host = qfExtractHostFromUrl(requestUrl);
    if (!host) return false;
    const slashIdx = rest.indexOf("/");
    if (slashIdx === -1) {
      return host === rest || host.endsWith(`.${rest}`);
    }
    const targetHost = rest.slice(0, slashIdx);
    const targetPath = rest.slice(slashIdx);
    const hostMatch = host === targetHost || host.endsWith(`.${targetHost}`);
    return hostMatch && lowerUrl.includes(targetPath);
  }
  const normalized = urlFilter.replace(/^\|+|\|+$/g, "").toLowerCase();
  return normalized.length > 0 && lowerUrl.includes(normalized);
}

function qfDryRunDnrRules(
  rules: QfDnrRuleLike[],
  requestUrl: string,
  initiatorUrl: string | null,
  resourceType: string
): QfDryRunVerdict {
  const reqHost = qfExtractHostFromUrl(requestUrl);
  const initHost = initiatorUrl ? qfExtractHostFromUrl(initiatorUrl) : "";
  const sorted = [...rules].sort((a, b) => b.priority - a.priority);

  for (const rule of sorted) {
    const cond = rule.condition;
    if (cond.resourceTypes && cond.resourceTypes.length > 0) {
      if (!cond.resourceTypes.includes(resourceType)) {
        continue;
      }
    }
    if (cond.domainType === "thirdParty" && initHost && reqHost === initHost) {
      continue;
    }
    if (cond.domainType === "firstParty" && initHost && reqHost !== initHost) {
      continue;
    }
    if (cond.excludedInitiatorDomains && initHost) {
      if (cond.excludedInitiatorDomains.some((d) => initHost === d || initHost.endsWith(`.${d}`))) {
        continue;
      }
    }
    if (cond.initiatorDomains && cond.initiatorDomains.length > 0) {
      if (
        !initHost ||
        !cond.initiatorDomains.some((d) => initHost === d || initHost.endsWith(`.${d}`))
      ) {
        continue;
      }
    }
    let matched = false;
    if (cond.urlFilter) {
      matched = qfMatchDomainAnchorFilter(cond.urlFilter, requestUrl);
    } else if (cond.regexFilter) {
      try {
        matched = new RegExp(cond.regexFilter, "i").test(requestUrl);
      } catch {
        matched = false;
      }
    }
    if (matched) {
      const act = rule.action.type === "block" ? "block" : "allow";
      return {
        matchedRuleId: rule.id,
        action: act,
        priority: rule.priority,
        reason: `Matched MV3 rule #${rule.id} (priority ${rule.priority})`,
      };
    }
  }

  return {
    matchedRuleId: null,
    action: "unchanged",
    priority: 0,
    reason: "No DNR rule matched candidate request.",
  };
}
