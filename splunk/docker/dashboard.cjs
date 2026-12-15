// Open the entraprint app in Splunk Web (headless Chromium) and check its overview
// dashboard: every panel finishes without an error and shows data. Writes a screenshot.
//
//   BASE=http://localhost:8000 SPLUNK_PASSWORD=... SHOT=overview.png node splunk/docker/dashboard.cjs
const { chromium } = require("playwright");

const BASE = process.env.BASE || "http://localhost:8000";
const SHOT = process.env.SHOT || "entraprint_overview.png";

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 1500 }, deviceScaleFactor: 1 });
  const errors = [];
  page.on("pageerror", (e) => errors.push(`page error: ${e.message}`));
  await page.goto(`${BASE}/en-US/account/login`);
  await page.fill("#username", process.env.SPLUNK_USER || "admin");
  await page.fill("#password", process.env.SPLUNK_PASSWORD || "Entraprint-test-1");
  await Promise.all([page.waitForNavigation(), page.click("input[type=submit]")]);

  // the app's default view is the overview dashboard
  await page.goto(`${BASE}/en-US/app/entraprint/`);
  await page.waitForURL(/entraprint_overview/, { timeout: 60000 });
  await page.waitForSelector(".dashboard-panel", { timeout: 60000 });
  // wait until no panel is still searching
  await page.waitForFunction(() => !document.querySelector(".progress-bar, .dashboard-element .msg .icon-loading, .splunk-message-container .waiting"), null, { timeout: 120000 }).catch(() => {});
  await page.waitForTimeout(8000);

  const panels = await page.$$eval(".dashboard-panel", (ps) => ps.map((p) => ({
    title: (p.querySelector(".panel-title, h2") || {}).textContent?.trim() || "",
    single: (p.querySelector(".single-result") || {}).textContent?.trim() || null,
    rows: p.querySelectorAll("table tbody tr").length,
    chart: !!p.querySelector("svg .highcharts-series, canvas, svg path"),
    message: (p.querySelector(".alert, .splunk-message-container, .msg") || {}).textContent?.trim() || "",
  })));
  const nav = await page.$$eval(".nav-bar a, nav a", (as) => as.map((a) => a.textContent.trim()).filter(Boolean));
  await page.screenshot({ path: SHOT, fullPage: true });
  await browser.close();

  const bad = panels.filter((p) => /error|failed|invalid|no results/i.test(p.message));
  const empty = panels.filter((p) => p.single === null && !p.rows && !p.chart);
  console.log(JSON.stringify({ panels, nav: [...new Set(nav)].slice(0, 15), errors }, null, 1));
  if (bad.length || empty.length || errors.length) {
    console.error(`FAIL: ${bad.length} panels with errors, ${empty.length} empty, ${errors.length} page errors`);
    process.exit(1);
  }
  console.log(`PASS dashboard: ${panels.length} panels render with data -> ${SHOT}`);
})().catch((e) => { console.error(e); process.exit(1); });
