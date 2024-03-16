interface QfExtTab {
  id?: number;
  url?: string;
}

interface QfExtApi {
  runtime: {
    sendMessage: (msg: unknown, cb?: (resp: never) => void) => void;
  };
  tabs: {
    query: (q: { active: boolean; currentWindow: boolean }, cb: (tabs: QfExtTab[]) => void) => void;
  };
}

interface QfExtensionDecision {
  timestampUnix: number;
  host: string;
  resourceType: string;
  action: "block" | "allow" | "block_popup" | "hide_cosmetic" | "warn_protective";
  matchedListEntry: string;
  listId: string;
  expectedSideEffect: string;
  safeUndoLabel: string;
  redactedUrl: string;
}

interface QfTabState {
  tabId: number;
  host: string;
  allowlisted: boolean;
  allowlistExpiresUnix: number | null;
  networkBlockedCount: number;
  cosmeticHiddenCount: number;
  popupsBlockedCount: number;
  protectiveOptIn: boolean;
  telemetryEnabled: boolean;
  decisions: QfExtensionDecision[];
  a11yRecoveryOk: boolean | null;
}

interface QfProtectiveTreeNode {
  nodeId: string;
  question: string;
  branchTaken: string;
  detail: string;
}

function qfRedactQuery(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return "[invalid-url]";
  }
}

function qfEvaluateLocalDecisionTree(
  targetUrl: string,
  optIn: boolean
): { shouldWarn: boolean; entry: string | null; tree: QfProtectiveTreeNode[] } {
  const tree: QfProtectiveTreeNode[] = [];
  tree.push({
    nodeId: "N1_OPT_IN",
    question: "Is protective warning opt-in enabled?",
    branchTaken: String(optIn),
    detail: optIn
      ? "Local protective analysis enabled."
      : "Disabled by default; no action taken.",
  });
  if (!optIn) {
    return { shouldWarn: false, entry: null, tree };
  }
  let host = "";
  try {
    host = new URL(targetUrl).hostname.toLowerCase();
  } catch {
    host = "";
  }
  const inertBad =
    host === "malvertising-sim.qf.test" ||
    host === "deceptive-redirect.qf.test" ||
    host.endsWith(".malvert.qf.test");
  tree.push({
    nodeId: "N2_INERT_FEED",
    question: "Does host match local signed inert reputation fixture?",
    branchTaken: String(inertBad),
    detail: inertBad
      ? `Matched local inert reputation entry for ${host}`
      : "Host not flagged in local inert feed.",
  });
  return {
    shouldWarn: inertBad,
    entry: inertBad ? `qf-rep:${host}` : null,
    tree,
  };
}
