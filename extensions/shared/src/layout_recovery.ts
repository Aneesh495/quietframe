interface QfCosmeticRecoveryState {
  host: string;
  injectedStyleId: string;
  appliedSelectors: string[];
  allowlistedActive: boolean;
  landmarksVerified: boolean;
  hiddenElementCount: number;
}

const QF_STYLE_ELEMENT_ID = "qf-cosmetic-rewrite-free-sheet";
const QF_SAFE_LANDMARKS = new Set<string>(["header", "nav", "main", "footer", "article", "form"]);

function qfFilterUnsafeLandmarkSelectors(selectors: string[]): {
  safeSelectors: string[];
  rejectedSelectors: string[];
} {
  const safeSelectors: string[] = [];
  const rejectedSelectors: string[] = [];

  for (const sel of selectors) {
    const trimmed = sel.trim();
    const low = trimmed.toLowerCase();
    if (!trimmed) {
      continue;
    }
    if (
      low === "*" ||
      low === "body" ||
      low === "html" ||
      QF_SAFE_LANDMARKS.has(low) ||
      trimmed.includes(":has(") ||
      trimmed.includes(":xpath(")
    ) {
      rejectedSelectors.push(trimmed);
      continue;
    }
    safeSelectors.push(trimmed);
  }
  return { safeSelectors, rejectedSelectors };
}

function qfApplyCosmeticRecoverySheet(
  doc: Document,
  host: string,
  selectors: string[],
  allowlistedActive: boolean
): QfCosmeticRecoveryState {
  const existing = doc.getElementById(QF_STYLE_ELEMENT_ID);
  if (allowlistedActive) {
    if (existing) {
      existing.remove();
    }
    return {
      host,
      injectedStyleId: QF_STYLE_ELEMENT_ID,
      appliedSelectors: [],
      allowlistedActive: true,
      landmarksVerified: qfCheckPrimaryLandmarksVisible(doc),
      hiddenElementCount: 0,
    };
  }

  const { safeSelectors } = qfFilterUnsafeLandmarkSelectors(selectors);
  let styleEl = existing as HTMLStyleElement | null;
  if (!styleEl) {
    styleEl = doc.createElement("style");
    styleEl.id = QF_STYLE_ELEMENT_ID;
    styleEl.setAttribute("data-qf-cosmetic", "rewrite-free");
    const target = doc.head ?? doc.documentElement;
    if (target) {
      target.appendChild(styleEl);
    }
  }

  if (safeSelectors.length > 0) {
    styleEl.textContent = `${safeSelectors.join(", ")} { display: none !important; }`;
  } else {
    styleEl.textContent = "";
  }

  let hiddenElementCount = 0;
  for (const sel of safeSelectors) {
    try {
      hiddenElementCount += doc.querySelectorAll(sel).length;
    } catch {
      // Ignore malformed browser-specific selector syntax cleanly
    }
  }

  return {
    host,
    injectedStyleId: QF_STYLE_ELEMENT_ID,
    appliedSelectors: safeSelectors,
    allowlistedActive: false,
    landmarksVerified: qfCheckPrimaryLandmarksVisible(doc),
    hiddenElementCount,
  };
}

function qfCheckPrimaryLandmarksVisible(doc: Document): boolean {
  const nav = doc.querySelector("nav");
  const main = doc.querySelector("main");
  if (!nav && !main) {
    return true;
  }
  const win = doc.defaultView;
  if (!win) {
    return true;
  }
  if (nav && win.getComputedStyle(nav).display === "none") {
    return false;
  }
  if (main && win.getComputedStyle(main).display === "none") {
    return false;
  }
  return true;
}
