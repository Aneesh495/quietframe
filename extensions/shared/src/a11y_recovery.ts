// Extension DOM layout and accessibility recovery verifier for allowlisted pages.

interface QfA11yRecoveryReport {
  host: string;
  mainLandmarkVisible: boolean;
  navLandmarkVisible: boolean;
  interactiveControlsCount: number;
  hiddenByAriaCount: number;
  videoPlayablePresent: boolean;
  passed: boolean;
}

function runQfA11yRecoveryAudit(): QfA11yRecoveryReport {
  const mainEl = document.querySelector("main, [role='main']");
  const navEl = document.querySelector("nav, [role='navigation']");

  const mainVisible =
    !mainEl ||
    (getComputedStyle(mainEl).display !== "none" &&
      getComputedStyle(mainEl).visibility !== "hidden" &&
      mainEl.getAttribute("aria-hidden") !== "true");

  const navVisible =
    !navEl ||
    (getComputedStyle(navEl).display !== "none" &&
      getComputedStyle(navEl).visibility !== "hidden" &&
      navEl.getAttribute("aria-hidden") !== "true");

  const interactive = Array.from(
    document.querySelectorAll("a[href], button, input, select, textarea, video[controls]")
  );
  const hiddenByAriaCount = interactive.filter(
    (el) => el.getAttribute("aria-hidden") === "true"
  ).length;
  const videoEl = document.querySelector("video");
  const videoPlayablePresent = Boolean(videoEl);

  return {
    host: location.hostname,
    mainLandmarkVisible: mainVisible,
    navLandmarkVisible: navVisible,
    interactiveControlsCount: interactive.length,
    hiddenByAriaCount,
    videoPlayablePresent,
    passed: mainVisible && navVisible,
  };
}

(globalThis as unknown as { runQfA11yRecoveryAudit?: typeof runQfA11yRecoveryAudit }).runQfA11yRecoveryAudit =
  runQfA11yRecoveryAudit;
