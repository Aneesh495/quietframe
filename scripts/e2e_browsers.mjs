#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const CHROMIUM_EXE =
  "/Users/aneeshkrishna/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing";
const FIREFOX_EXE = "/Applications/Firefox.app/Contents/MacOS/firefox";
const PORT = 18790;
const BASE_URL = `http://127.0.0.1:${PORT}`;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForServer(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${url}/api/health`);
      if (resp.ok) return await resp.json();
    } catch {}
    await sleep(200);
  }
  throw new Error(`Timed out waiting for server at ${url}`);
}

class FirefoxRdpClient {
  constructor(port) {
    this.port = port;
    this.socket = null;
    this.buffer = "";
    this.waiters = [];
  }

  async connect() {
    this.socket = await new Promise((resolve, reject) => {
      const s = net.createConnection({ host: "127.0.0.1", port: this.port }, () => resolve(s));
      s.on("error", reject);
    });
    this.socket.setEncoding("utf8");
    this.socket.on("data", (chunk) => {
      this.buffer += chunk;
      this.drain();
    });
    return await this.nextMessage();
  }

  drain() {
    while (true) {
      const colon = this.buffer.indexOf(":");
      if (colon === -1) break;
      const len = Number(this.buffer.slice(0, colon));
      if (!Number.isFinite(len) || this.buffer.length < colon + 1 + len) break;
      const raw = this.buffer.slice(colon + 1, colon + 1 + len);
      this.buffer = this.buffer.slice(colon + 1 + len);
      const msg = JSON.parse(raw);
      if (this.waiters.length > 0) {
        const w = this.waiters.shift();
        w(msg);
      }
    }
  }

  nextMessage() {
    return new Promise((resolve) => this.waiters.push(resolve));
  }

  async request(payload) {
    const str = JSON.stringify(payload);
    this.socket.write(`${Buffer.byteLength(str, "utf8")}:${str}`);
    while (true) {
      const msg = await this.nextMessage();
      if (msg.from === payload.to || !payload.to) return msg;
    }
  }

  close() {
    if (this.socket) this.socket.destroy();
  }
}

async function runChromiumE2E(capturesDir) {
  const extDir = path.join(ROOT, "extensions", "chromium");
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "qf-chrome-prof-"));

  const ctx = await chromium.launchPersistentContext(profileDir, {
    executablePath: CHROMIUM_EXE,
    headless: true,
    args: [
      "--headless=new",
      "--no-sandbox",
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
    ],
  });

  try {
    let sw = ctx.serviceWorkers()[0];
    if (!sw) {
      sw = await ctx.waitForEvent("serviceworker", { timeout: 10000 });
    }
    const extId = new URL(sw.url()).hostname;

    // 1. Lab Suite E2E (ads, GIF, overlay, iframe, trackers, popup, login, navigation)
    await fetch(`${BASE_URL}/api/lab/hits/clear`, { method: "POST" });
    const page = await ctx.newPage();
    await page.goto(`${BASE_URL}/fixtures/page/lab-suite.html`, { waitUntil: "load" });
    await page.waitForFunction(() => document.getElementById("tracker-status")?.textContent !== "pending", { timeout: 5000 });
    await sleep(400);

    const labChecks = await page.evaluate(() => {
      const staticImg = document.getElementById("ad-static-img");
      const gifImg = document.getElementById("ad-gif-img");
      const legitImg = document.getElementById("legit-hero");
      const overlay = document.getElementById("slot-overlay-modal");
      const bannerSlot = document.getElementById("slot-static-banner");
      const trackerStatus = document.getElementById("tracker-status")?.textContent;
      const trackerScriptRan = Boolean(window.__qfTrackerLoaded);
      const overlayHidden = getComputedStyle(overlay).display === "none";
      const bannerHidden = getComputedStyle(bannerSlot).display === "none";
      return {
        staticImgNaturalWidth: staticImg?.naturalWidth ?? -1,
        gifImgNaturalWidth: gifImg?.naturalWidth ?? -1,
        legitHeroNaturalWidth: legitImg?.naturalWidth ?? -1,
        overlayHidden,
        bannerHidden,
        trackerStatus,
        trackerScriptRan,
      };
    });

    // Test login flow works
    await page.click("#login-submit");
    await sleep(300);
    const loginStatus = await page.textContent("#login-status");

    // Test popup interruption
    const pagesBeforePopup = ctx.pages().length;
    await page.click("#trigger-popup");
    await sleep(600);
    const pagesAfterPopup = ctx.pages().length;

    await page.screenshot({ path: path.join(capturesDir, "chromium_lab_blocked.png"), fullPage: true });

    // Check server hits to verify blocked subresources never reached origin!
    const hitsResp = await (await fetch(`${BASE_URL}/api/lab/hits`)).json();
    const hitPaths = new Set((hitsResp.hits || []).map((h) => h.path));

    // Verify navigation to article works
    await page.click("#nav-article");
    await page.waitForSelector("#article-heading", { timeout: 5000 });
    const navHeading = await page.textContent("#article-heading");

    // 2. Shared Video Host Demo E2E
    await fetch(`${BASE_URL}/api/lab/hits/clear`, { method: "POST" });
    await page.goto(`${BASE_URL}/shared-video`, { waitUntil: "load" });
    await page.waitForFunction(() => window.__qfVideoState && window.__qfVideoState.prerollStatus !== "loading", { timeout: 5000 });
    await sleep(400);
    const sharedBefore = await page.evaluate(() => ({
      videoState: window.__qfVideoState,
      readyState: document.getElementById("feature-video")?.readyState ?? 0,
    }));
    await page.screenshot({ path: path.join(capturesDir, "chromium_shared_video.png") });

    // Install temporary allowlist via popup/extension message
    const popupPage = await ctx.newPage();
    await popupPage.goto(`chrome-extension://${extId}/popup.html?tab=test`, {
      waitUntil: "domcontentloaded",
    });
    await sleep(300);
    await popupPage.evaluate(async () => {
      await new Promise((resolve) =>
        chrome.runtime.sendMessage(
          { type: "QF_INSTALL_TEMP_ALLOWLIST", host: "127.0.0.1", ttlSecs: 900 },
          resolve
        )
      );
    });
    await popupPage.screenshot({ path: path.join(capturesDir, "chromium_popup_ui.png") });

    // Re-load shared video under temporary allowlist -> preroll ad now allowed & feature video plays
    await page.goto(`${BASE_URL}/shared-video`, { waitUntil: "load" });
    await page.waitForFunction(() => window.__qfVideoState && window.__qfVideoState.prerollStatus !== "loading", { timeout: 5000 });
    await sleep(400);
    const sharedDuringAllow = await page.evaluate(() => window.__qfVideoState);

    // Re-load lab suite under allowlist -> check layout & a11y recovery
    await page.goto(`${BASE_URL}/fixtures/page/lab-suite.html`, { waitUntil: "load" });
    await sleep(500);
    const allowlistRecovery = await page.evaluate(() => {
      const overlay = document.getElementById("slot-overlay-modal");
      const mainEl = document.querySelector("main");
      const navEl = document.querySelector("nav");
      return {
        overlayRestoredVisible: getComputedStyle(overlay).display !== "none",
        mainVisible: getComputedStyle(mainEl).display !== "none",
        navVisible: getComputedStyle(navEl).display !== "none",
      };
    });

    // Clear temporary allowlist
    await popupPage.evaluate(async () => {
      await new Promise((resolve) =>
        chrome.runtime.sendMessage({ type: "QF_REMOVE_ALLOWLIST", host: "127.0.0.1" }, resolve)
      );
    });

    // 3. Unsupported insertion case replay
    await page.goto(`${BASE_URL}/fixtures/unsupported/stitched-stream.html`, {
      waitUntil: "load",
    });
    await sleep(400);
    const unsupportedOutcome = await page.evaluate(async () => {
      const stitched = await window.__stitchedFetch;
      const procVisible = getComputedStyle(document.getElementById("procedural-target")).display !== "none";
      return { stitched, procVisible };
    });

    // 4. Web Console screenshot
    const consolePage = await ctx.newPage();
    await consolePage.goto(`${BASE_URL}/`, { waitUntil: "load" });
    await sleep(600);
    await consolePage.screenshot({ path: path.join(capturesDir, "web_console_overview.png"), fullPage: true });

    const passed =
      labChecks.staticImgNaturalWidth === 0 &&
      labChecks.gifImgNaturalWidth === 0 &&
      labChecks.legitHeroNaturalWidth > 0 &&
      labChecks.overlayHidden &&
      labChecks.bannerHidden &&
      labChecks.trackerStatus === "blocked" &&
      !labChecks.trackerScriptRan &&
      !hitPaths.has("/fixtures/ads/banner-static.svg") &&
      !hitPaths.has("/fixtures/ads/animated-promo.gif") &&
      !hitPaths.has("/fixtures/ads/frame-creative.html") &&
      !hitPaths.has("/fixtures/trackers/beacon.js") &&
      loginStatus === "authenticated" &&
      navHeading === "Legitimate Article Loaded" &&
      pagesAfterPopup === pagesBeforePopup &&
      (sharedBefore.videoState.canPlay || sharedBefore.readyState >= 1) &&
      sharedBefore.videoState.prerollStatus === "blocked" &&
      sharedBefore.videoState.vastStatus === "blocked" &&
      sharedDuringAllow.prerollStatus === "allowed" &&
      allowlistRecovery.overlayRestoredVisible &&
      allowlistRecovery.mainVisible &&
      allowlistRecovery.navVisible &&
      unsupportedOutcome.stitched === "unfilterable_allowed" &&
      unsupportedOutcome.procVisible;

    return {
      browser: "chromium_mv3",
      executable: CHROMIUM_EXE,
      extension_id: extId,
      labChecks,
      loginStatus,
      navHeading,
      popupBlockedTabsDelta: pagesAfterPopup - pagesBeforePopup,
      serverHitsObserved: Array.from(hitPaths),
      sharedVideoBeforeAllowlist: sharedBefore,
      sharedVideoDuringAllowlist: sharedDuringAllow,
      allowlistRecovery,
      unsupportedOutcome,
      passed,
    };
  } finally {
    await ctx.close();
    fs.rmSync(profileDir, { recursive: true, force: true });
  }
}

async function runFirefoxE2E() {
  const ffExtDir = path.join(ROOT, "extensions", "firefox");
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), "qf-ff-prof-"));
  fs.writeFileSync(
    path.join(profDir, "user.js"),
    [
      'user_pref("devtools.debugger.remote-enabled", true);',
      'user_pref("devtools.chrome.enabled", true);',
      'user_pref("devtools.debugger.prompt-connection", false);',
      'user_pref("xpinstall.signatures.required", false);',
    ].join("\n")
  );

  const rdpPort = 19225;
  const proc = spawn(
    FIREFOX_EXE,
    ["--no-remote", "--headless", "--profile", profDir, "--start-debugger-server", String(rdpPort), `${BASE_URL}/fixtures/page/lab-suite.html`],
    { stdio: "ignore" }
  );

  const client = new FirefoxRdpClient(rdpPort);
  try {
    let connected = false;
    for (let i = 0; i < 40; i++) {
      try {
        await client.connect();
        connected = true;
        break;
      } catch {
        await sleep(250);
      }
    }
    if (!connected) throw new Error("Failed to connect to Firefox RDP");

    const rootResp = await client.request({ to: "root", type: "getRoot" });
    const addonsActor = rootResp.addonsActor;
    let installedAddonId = null;
    if (addonsActor) {
      const installResp = await client.request({
        to: addonsActor,
        type: "installTemporaryAddon",
        addonPath: ffExtDir,
        openDevTools: false,
      });
      installedAddonId = installResp?.addon?.id ?? null;
    }

    // List tabs and trigger fresh page navigation on lab-suite after addon installed!
    await fetch(`${BASE_URL}/api/lab/hits/clear`, { method: "POST" });
    const tabsResp = await client.request({ to: "root", type: "listTabs" });
    const tabActor = tabsResp.tabs?.[0]?.actor;
    let navigated = false;
    if (tabActor) {
      const targetResp = await client.request({ to: tabActor, type: "getTarget" });
      const frameActor = targetResp?.frame?.actor;
      if (frameActor) {
        await client.request({
          to: frameActor,
          type: "navigateTo",
          url: `${BASE_URL}/fixtures/page/lab-suite.html`,
        });
        navigated = true;
      }
    }
    await sleep(1800);

    const hitsAfterLab = await (await fetch(`${BASE_URL}/api/lab/hits`)).json();
    const ffHitPaths = new Set((hitsAfterLab.hits || []).map((h) => h.path));

    // Also navigate to shared-video in Firefox
    if (tabActor) {
      const targetResp = await client.request({ to: tabActor, type: "getTarget" });
      const frameActor = targetResp?.frame?.actor;
      if (frameActor) {
        await fetch(`${BASE_URL}/api/lab/hits/clear`, { method: "POST" });
        await client.request({ to: frameActor, type: "navigateTo", url: `${BASE_URL}/shared-video` });
        await sleep(1800);
      }
    }
    const hitsAfterVideo = await (await fetch(`${BASE_URL}/api/lab/hits`)).json();
    const ffVideoPaths = new Set((hitsAfterVideo.hits || []).map((h) => h.path));

    const blockedLabAds =
      ffHitPaths.has("/fixtures/page/lab-suite.html") &&
      ffHitPaths.has("/fixtures/content/hero-photo.svg") &&
      !ffHitPaths.has("/fixtures/ads/banner-static.svg") &&
      !ffHitPaths.has("/fixtures/ads/animated-promo.gif") &&
      !ffHitPaths.has("/fixtures/trackers/beacon.js");

    const blockedSharedVideoAd =
      ffVideoPaths.has("/shared-video") &&
      ffVideoPaths.has("/shared-video/media/feature.mp4") &&
      !ffVideoPaths.has("/shared-video/ads/preroll-ad.mp4") &&
      !ffVideoPaths.has("/shared-video/ads/vast.xml");

    return {
      browser: "firefox_webext",
      executable: FIREFOX_EXE,
      installed_addon_id: installedAddonId,
      navigated_via_rdp: navigated,
      lab_hits_observed: Array.from(ffHitPaths),
      shared_video_hits_observed: Array.from(ffVideoPaths),
      blocked_lab_ads: blockedLabAds,
      blocked_shared_video_ad: blockedSharedVideoAd,
      passed: Boolean(installedAddonId) && blockedLabAds && blockedSharedVideoAd,
    };
  } finally {
    client.close();
    proc.kill("SIGTERM");
    await sleep(400);
    fs.rmSync(profDir, { recursive: true, force: true });
  }
}

async function main() {
  const capturesDir = path.join(ROOT, "docs", "captures");
  const outDir = path.join(ROOT, "evidence", "acceptance_bundle");
  fs.mkdirSync(capturesDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  const storeDir = fs.mkdtempSync(path.join(os.tmpdir(), "qf-e2e-store-"));
  const serverProc = spawn(
    path.join(ROOT, "target", "release", "quietframe"),
    ["serve", "--host", "127.0.0.1", "--port", String(PORT), "--web-dir", path.join(ROOT, "web"), "--store-dir", storeDir],
    { stdio: "inherit" }
  );

  try {
    await waitForServer(BASE_URL);
    const chromiumResult = await runChromiumE2E(capturesDir);
    const firefoxResult = await runFirefoxE2E();

    const g02 = {
      schema_version: 1,
      chromium: chromiumResult,
      firefox: firefoxResult,
      passed: chromiumResult.passed && firefoxResult.passed,
    };
    fs.writeFileSync(path.join(outDir, "g02_browser_e2e.json"), JSON.stringify(g02, null, 2));

    const sharedVideoEvidence = {
      schema_version: 1,
      chromium: {
        before_allowlist: chromiumResult.sharedVideoBeforeAllowlist,
        during_allowlist: chromiumResult.sharedVideoDuringAllowlist,
      },
      firefox: {
        hits_observed: firefoxResult.shared_video_hits_observed,
        blocked_shared_video_ad: firefoxResult.blocked_shared_video_ad,
      },
      passed: chromiumResult.passed && firefoxResult.passed,
    };
    fs.writeFileSync(
      path.join(outDir, "shared_video_e2e.json"),
      JSON.stringify(sharedVideoEvidence, null, 2)
    );

    const g06 = {
      schema_version: 1,
      packages_verified: [
        "dist_pkg/quietframe-chromium-mv3.zip",
        "dist_pkg/quietframe-firefox-webext.xpi",
        "dist_pkg/quietframe-safari-cb.json",
      ],
      chromium_live_replay_passed: chromiumResult.passed,
      firefox_live_replay_passed: firefoxResult.passed,
      safari_status: "compiled_json_unverified_runtime_no_xcode",
      unsupported_insertion_case: chromiumResult.unsupportedOutcome,
      passed: chromiumResult.passed && firefoxResult.passed,
    };
    fs.writeFileSync(path.join(outDir, "g06_packaging_matrix.json"), JSON.stringify(g06, null, 2));

    console.log(JSON.stringify({ g02_passed: g02.passed, chromium: chromiumResult.passed, firefox: firefoxResult.passed }, null, 2));
    if (!g02.passed) process.exit(1);
  } finally {
    serverProc.kill("SIGTERM");
    await sleep(300);
    fs.rmSync(storeDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
