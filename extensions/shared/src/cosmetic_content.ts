// Isolated content script applying rewrite-free CSS hiding and verifying a11y/layout recovery when allowlisted.
(() => {
  const extApi = (globalThis as unknown as { browser?: QfExtApi; chrome?: QfExtApi })
    .browser || (globalThis as unknown as { chrome?: QfExtApi }).chrome;
  if (!extApi || !extApi.runtime) {
    return;
  }
  const api = extApi;

  const STYLE_ID = "qf-cosmetic-style";
  let lastReportedSignature = "";

  function applyCosmeticPlan(plan: {
    allowlisted: boolean;
    selectors: string[];
  }): void {
    const existing = document.getElementById(STYLE_ID);
    if (plan.allowlisted) {
      if (existing) {
        existing.remove();
      }
      verifyLayoutAndA11yRecovery();
      return;
    }

    const selectors = Array.isArray(plan.selectors) ? plan.selectors : [];
    if (selectors.length === 0) {
      if (existing) existing.remove();
      return;
    }

    const css = `${selectors.join(", ")} { display: none !important; visibility: hidden !important; }`;
    if (existing) {
      if (existing.textContent !== css) {
        existing.textContent = css;
      }
    } else {
      const style = document.createElement("style");
      style.id = STYLE_ID;
      style.textContent = css;
      (document.head || document.documentElement).appendChild(style);
    }

    let hiddenMatches = 0;
    for (const sel of selectors) {
      try {
        hiddenMatches += document.querySelectorAll(sel).length;
      } catch {
        // Ignore invalid selector defensively
      }
    }

    const sig = `${location.hostname}:${hiddenMatches}`;
    if (hiddenMatches > 0 && sig !== lastReportedSignature) {
      lastReportedSignature = sig;
      try {
        api.runtime.sendMessage({
          type: "QF_COSMETIC_APPLIED",
          host: location.hostname,
          hiddenCount: hiddenMatches,
          selectors: selectors.slice(0, 8),
        });
      } catch {
        // Ignore transient context unload
      }
    }
  }

  function verifyLayoutAndA11yRecovery(): void {
    const mainEl = document.querySelector("main, [role='main']");
    const navEl = document.querySelector("nav, [role='navigation']");
    const mainOk =
      !mainEl ||
      (getComputedStyle(mainEl).display !== "none" &&
        mainEl.getAttribute("aria-hidden") !== "true");
    const navOk =
      !navEl ||
      (getComputedStyle(navEl).display !== "none" &&
        navEl.getAttribute("aria-hidden") !== "true");

    try {
      api.runtime.sendMessage({
        type: "QF_A11Y_RECOVERY_CHECK",
        host: location.hostname,
        recoveredOk: mainOk && navOk,
      });
    } catch {
      // Ignore context errors
    }
  }

  function requestPlan(): void {
    try {
      api.runtime.sendMessage(
        { type: "QF_GET_COSMETIC_PLAN", host: location.hostname },
        (resp: { allowlisted?: boolean; selectors?: string[] } | undefined) => {
          if (resp) {
            applyCosmeticPlan({
              allowlisted: Boolean(resp.allowlisted),
              selectors: resp.selectors ?? [],
            });
          }
        }
      );
    } catch {
      // Ignore if runtime unavailable
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", requestPlan, { once: true });
  } else {
    requestPlan();
  }
  window.addEventListener("load", requestPlan, { once: true });
})();
