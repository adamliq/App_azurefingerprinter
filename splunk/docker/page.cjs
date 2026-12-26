// Drive the entraprint page (fortiprint's UI on the engine's search commands) in Splunk Web
// with headless Chromium: as on fortiprint's page, Search Splunk then Build baseline (and
// Append), Search Splunk then Analyse (and Re-score, and learn), and open every tab. Writes screenshots
// and page.json to OUT, and exits 1 on any failed check or page error.
//
//   CUT=<epoch> BASE=http://localhost:8000 SPLUNK_PASSWORD=... OUT=dir node splunk/docker/page.cjs
//
// CUT splits the demo data: the baseline is built from [0, CUT), detection runs on [CUT, +10y).
// The page builds its own baseline (ui<time>), so the scheduled searches' "default" is untouched.
// UI_REPORT=<file from `entraprint detect --ui-report`> also opens a CLI-written report (test_app.sh
// writes one from the demo tenant). ES_STUB=1: the ES context checks expect the stand-in ES app.
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const BASE = process.env.BASE || "http://localhost:8000";
const OUT = process.env.OUT || "page-results";
const CUT = process.env.CUT;
const BASE_N = Number(process.env.BASE_N || 936);
const NAME = `ui${Date.now()}`;
const EXPECT = process.env.EXPECT_ANOMALIES ? Number(process.env.EXPECT_ANOMALIES) : null;
if (!CUT) { console.error("set CUT"); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });

const checks = [];
const check = (name, ok, detail = "") => { checks.push({ name, ok: !!ok, detail: String(detail) }); console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` - ${detail}` : ""}`); };

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1, acceptDownloads: true });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`page error: ${e.message}`));
  page.on("console", (m) => { if (m.type() === "error" && /entraprint|fp-|Uncaught/i.test(m.text())) errors.push(`console: ${m.text()}`); });
  const shot = (name) => page.screenshot({ path: path.join(OUT, `${name}.png`), fullPage: false });
  const tab = (name) => page.getByRole("tab", { name: new RegExp(`^${name}`) }).click();
  const idle = async (timeout = 180000) => {
    await page.waitForTimeout(300);
    await page.waitForFunction(() => !document.querySelector(".fp-progress"), null, { timeout });
  };
  // wait like idle(), noting what the progress panel showed: the engine's steps (data-step) and
  // its texts, and a screenshot of the first panel that shows an engine step
  const progress = {};
  const watch = async (op, timeout = 600000) => {
    const seen = { steps: new Set(), texts: [] };
    progress[op] = seen;
    const t0 = Date.now();
    await page.waitForTimeout(150);
    while (Date.now() - t0 < timeout) {
      const p = await page.$(".fp-progress");
      if (!p) break;
      const step = await p.$eval("[data-step]", (e) => e.dataset.step).catch(() => null);
      const text = (await p.textContent().catch(() => "")).replace(/\s+/g, " ").trim();
      if (step && !seen.steps.size) await p.screenshot({ path: path.join(OUT, `progress-${op}.png`) }).catch(() => {});
      if (step) seen.steps.add(step);
      if (text && text !== seen.texts[seen.texts.length - 1]) seen.texts.push(text);
      await page.waitForTimeout(150);
    }
    await idle(timeout);
    return seen;
  };
  const toastText = () => page.$$eval(".fp-toast", (ts) => ts.map((t) => t.textContent).join(" | "));

  await page.goto(`${BASE}/en-US/account/login`);
  await page.fill("#username", process.env.SPLUNK_USER || "admin");
  await page.fill("#password", process.env.SPLUNK_PASSWORD || "Entraprint-test-1");
  await Promise.all([page.waitForNavigation(), page.click("input[type=submit]")]);

  // the app opens on the page
  await page.goto(`${BASE}/en-US/app/entraprint/`);
  await page.waitForURL(/\/app\/entraprint\/entraprint(#.*)?$/, { timeout: 60000 });
  await page.waitForSelector(".fp-header", { timeout: 60000 });
  await idle();
  const pill = await page.textContent(".fp-pills");
  check("page opens as the app's default view", /baseline\s*default/.test(pill), pill.replace(/\s+/g, " ").trim());
  check("reads the scheduled searches' baseline", new RegExp(`${BASE_N}\\s*sessions`).test(pill), `default: ${BASE_N} sessions`);

  // the Patterns tab before any run: the library, uncounted, and how to count it
  await tab("Patterns");
  await page.waitForSelector("[data-testid=pattern-library] tbody tr", { timeout: 60000 });
  const lib0 = await page.locator("[data-testid=pattern-library] tbody tr").count();
  check("Patterns tab with no run: the library, and Analyse to count it", lib0 >= 18 && /Analyse a time range to see how often each one matches/.test(await page.textContent("main")), `${lib0} patterns`);

  // a baseline of its own
  await tab("Settings");
  await page.getByLabel("Baseline name").fill(NAME);
  await page.locator(".fp-card", { has: page.getByLabel("Baseline name") }).getByRole("button", { name: "Save", exact: true }).click();
  await page.waitForSelector("text=Saved (in this browser)", { timeout: 60000 });
  check("settings switch the baseline", new RegExp(`baseline\\s*${NAME}\\s*· not built`).test(await page.textContent(".fp-pills")));
  await tab("Data & baseline");
  const ranges = page.locator(".fp-card").first();
  await ranges.getByLabel("Earliest").fill("0");
  await ranges.getByLabel("Latest").fill(String(CUT));
  await ranges.getByLabel("Latest").press("Tab");
  await ranges.getByRole("button", { name: "Search Splunk" }).click();
  await watch("collect-baseline");
  const loadedB = await ranges.textContent();
  // earliest=0 is all time: the range typed is the range searched
  check("Search Splunk collects the baseline range (entraprintcollect)", new RegExp(`Loaded\\s*${BASE_N}\\s*sessions from`).test(loadedB) && /Source\s*Splunk all time →/.test(loadedB), (loadedB.match(/Loaded[^]*?identities[^)]*\)?/) || [""])[0]);
  await page.getByRole("button", { name: "Build baseline" }).click();
  const pb = await watch("build");
  check("the progress panel follows the engine's steps while it builds (search.log)", pb.steps.size >= 1, [...pb.steps].join(" → ") || pb.texts.join(" | "));
  const tookB = await ranges.textContent();
  check("Search Splunk and Build show how long they took", (tookB.match(/took [\d.]+ s/g) || []).length >= 2, (tookB.match(/took [\d.]+ s/g) || []).join(", "));
  const built = await page.textContent(".fp-pills");
  check("Build baseline from what was collected (entraprintstate action=build)", new RegExp(`${NAME}\\s*·\\s*${BASE_N}\\s*sessions`).test(built), `${built.replace(/\s+/g, " ").trim()} | ${await toastText()}`);
  await page.getByRole("button", { name: "Append to baseline" }).click();
  await idle(600000);
  const appended = await ranges.textContent();
  check("Append to baseline skips sessions it holds (mode=append)", new RegExp(`0 sessions added \\(${BASE_N} → ${BASE_N}\\)`).test(appended), (appended.match(/[\d,]+ sessions added \([^)]*\)/) || [""])[0]);
  await page.getByRole("button", { name: "Auto-tune from baseline" }).click();
  await idle();
  check("auto-tune (entraprintstate action=tune)", /suggested outlier\s*0\.\d+/.test(await page.textContent("main")));
  await shot("data");

  // detect
  const det = page.locator(".fp-card").nth(2);
  // the range to analyse by the date and time pickers (the browser's time zone, to the second)
  await det.getByLabel("Range").selectOption("dates");
  const local = (t) => page.evaluate((s) => { const d = new Date(s * 1000), p = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}${d.getSeconds() ? `:${p(d.getSeconds())}` : ""}`; }, t);   // Chromium keeps "hh:mm" for :00 seconds
  await det.getByLabel("From", { exact: true }).fill(await local(Number(CUT)));
  await det.getByLabel("To", { exact: true }).fill(await local(Number(CUT) + 10 * 365 * 86400));
  const picked = await det.locator("[data-range]").textContent();
  check("date and time pickers set the range to analyse", picked.includes(new Date(Number(CUT) * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z"), picked.trim());
  await det.getByRole("button", { name: "Search Splunk" }).click();
  await watch("collect-live");
  const loadedL = await det.textContent();
  check("Search Splunk collects the range to analyse", /Loaded\s*[\d,]+\s*sessions from/.test(loadedL) && !/Loaded\s*0\s/.test(loadedL), (loadedL.match(/Loaded[^]*?identities/) || [""])[0]);
  await page.getByRole("button", { name: "Analyse" }).click();
  const pa = await watch("detect");
  const all = Object.entries(progress).map(([k, v]) => `${k}: ${[...v.steps].join("→") || "–"}`).join("; ");
  check("the progress panel follows the engine's steps on Search Splunk and Analyse too", progress["collect-baseline"].steps.size + progress["collect-live"].steps.size >= 1 && pa.steps.size >= 1, all);
  await page.waitForSelector(".fp-tiles", { timeout: 30000 });
  const tiles = await page.$$eval(".fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
  const n = Number((tiles["Anomalous sessions"] || "").replace(/,/g, ""));
  check("Analyse what was collected (entraprintstate action=detect)", n > 20 && (EXPECT === null || n === EXPECT), JSON.stringify(tiles));
  await page.waitForTimeout(1200);
  check("overview charts render", (await page.$$("main canvas")).length >= 4, `${(await page.$$("main canvas")).length} canvases`);
  await shot("overview");

  // anomalies + session panel
  await tab("Anomalies");
  // the first session of a signed-in identity: storage credential sessions (stcred:, keys and SAS with no
  // sign-in) have no sign-ins or AuditLogs of their own
  await page.locator(".fp-table tbody tr.clickable").filter({ hasNot: page.locator("span[title^='stcred:']") }).first().click();
  await page.waitForSelector("text=Triage (heuristic)", { timeout: 30000 });
  const panel = await page.textContent(".fp-grid.split > .fp-card:nth-child(2)");
  check("anomaly detail: triage, signals, fingerprint, neighbours, sign-ins",
    /Key signals/.test(panel) && /Fingerprint/.test(panel) && /Same identity/.test(panel) && /Sign-ins \(top/.test(panel), panel.slice(0, 120));
  await shot("anomalies");
  const nb = page.locator(".fp-nb .fp-link").first();
  const nbId = await nb.textContent();
  await nb.click();
  await page.waitForSelector(`text=baseline (search head)`, { timeout: 60000 });
  check("baseline neighbour opens (entraprintstate action=session)", (await page.textContent(".fp-grid.split > .fp-card:nth-child(2)")).includes(nbId), nbId);
  await page.locator(".fp-table tbody tr.clickable").first().click();
  await page.waitForSelector("[data-testid=session-patterns]", { timeout: 30000 });
  check("anomaly panel shows its known patterns (patternrun.py)", (await page.locator("[data-testid=session-patterns] .fp-pattern").count()) >= 1);
  // the best pattern is a second line under the top signal, and the table still fits its card
  const atab = await page.evaluate(() => {
    const w = document.querySelector(".fp-table-wrap");
    return { lines: document.querySelectorAll("[data-testid=anomaly-pattern]").length, fits: w.scrollWidth <= w.clientWidth + 1,
             missing: [...document.querySelectorAll("[data-testid=session-patterns] .fp-evidence li.missing")].map((li) => li.textContent) };
  });
  check("anomalies table names the best pattern and fits", atab.lines >= 10 && atab.fits, `${atab.lines} lines, fits ${atab.fits}`);
  check("missing evidence states the threshold, not a contradiction", atab.missing.every((t) => !/^not: /.test(t)), atab.missing.slice(0, 2).join(" | "));

  // known-pattern library: the run's block "patterns" (run.x.patterns), every session scored
  await tab("Patterns");
  await page.waitForSelector("[data-testid=pattern-library] tbody tr", { timeout: 30000 });
  const lib = await page.$$eval("[data-testid=pattern-library] tbody tr", (rs) => rs.map((r) => [...r.querySelectorAll("td")].map((td) => td.textContent.trim())));
  const prow = (name) => lib.find((r) => r[0].startsWith(name)) || [];
  check("Patterns tab: the library with this run's counts", lib.length >= 18 && Number(prow("Password spray")[2]) > 0 && Number(prow("Spray over residential proxies")[2]) > 0,
    `${lib.length} patterns; spray ${prow("Password spray").slice(2, 6).join("/")}`);
  await page.locator("[data-testid=pattern-library] tbody tr", { hasText: "Device-code phishing" }).click();
  await page.waitForSelector("[data-testid=pattern-definition]");
  const pss = page.locator("[data-testid=pattern-sessions] tbody tr.clickable");
  check("a pattern lists its sessions", (await pss.count()) >= 1 && /Ruby Kelly/.test(await page.textContent("[data-testid=pattern-sessions]")));
  await pss.filter({ hasText: "Ruby Kelly" }).first().click();
  await page.waitForSelector("main [data-testid=session-patterns] [data-pattern=device_code_phishing]", { timeout: 30000 });
  check("a matched session opens with the pattern's evidence and the analyst names it",
    /redeemed from a new IP/.test(await page.textContent("[data-pattern=device_code_phishing]")) && /Known pattern: Device-code phishing/.test(await page.textContent("main")));
  await shot("patterns");
  {
    // archetypes (entraprint/archetypes.py): fitted by the page's Build (entraprintstate action=build),
    // compared by Analyse; the Patterns tab's Emerging, Vanished and Drift sections (as in demo_site.cjs)
    await page.waitForSelector("[data-testid=archetypes-emerging] tbody tr", { timeout: 30000 });
    const em = await page.$$eval("[data-testid=archetypes-emerging] tbody tr", (rs) => rs.map((r) => [...r.querySelectorAll("td")].map((td) => td.textContent.trim())));
    check("Patterns tab: emerging archetypes from Splunk, with label, sessions, share and nearest pattern",
      em.length >= 3 && em.some((r) => /^N1 /.test(r[0]) && /new behaviour/.test(r[1]) && Number(r[2]) >= 3 && /→/.test(r[5]) && /spray/i.test(r[6])), JSON.stringify(em[0]));
    check("Patterns tab: vanished and drift sections", (await page.locator("[data-testid=archetypes-vanished], [data-testid=archetypes-vanished-empty]").count()) === 1
      && (await page.locator("[data-testid=archetypes-drift] tbody tr").count()) >= 1);
    await page.locator("[data-testid=archetypes-emerging] tbody tr", { hasText: "N1 " }).click();
    await page.waitForSelector("[data-testid=archetype-sessions] tbody tr.clickable");
    await page.locator("[data-testid=archetype-sessions] tbody tr.clickable").first().click();
    const sa = "section[data-section=emerging] [data-testid=session-archetype]";
    await page.waitForSelector(sa, { timeout: 30000 });
    check("an emerging archetype lists its sessions; the session panel shows the archetype", /^N1 .*emerging/.test(await page.textContent(sa)), await page.textContent(sa));
    await page.locator("section[data-section=emerging]").scrollIntoViewIfNeeded();
    await shot("archetypes-emerging");
    await page.locator("[data-testid=archetypes-drift] tbody tr").first().click();
    await page.waitForSelector("[data-testid=archetype-moved] tbody tr", { timeout: 30000 });
    await page.locator("section[data-section=drift]").scrollIntoViewIfNeeded();
    await shot("archetypes-drift");
    await page.locator("[data-testid=archetypes-emerging] tbody tr", { hasText: "N1 " }).click();
    await page.locator("section[data-section=emerging] [data-testid=archetype-graph]").click();
    await page.waitForSelector("select[aria-label=Archetype]", { timeout: 30000 });
    check("Show in graph narrows the graph to the archetype's sessions", (await page.inputValue("select[aria-label=Archetype]")) === "N1");
    await tab("Patterns");
  }
  await tab("Anomalies");
  {
    // CISA ARTEX indicators (rule 261455): the synthetic tenant's planted ARTEX sessions
    await page.locator(".fp-seg button", { hasText: /^CISA$/ }).click();
    const nc = await page.locator(".fp-table tbody tr.clickable").count();
    check("CISA filter and badge (the planted ARTEX sessions)", nc === 2 && (await page.locator(".fp-table tbody .fp-badge.cisa-strong").count()) === 2, `${nc} rows`);
    await page.locator(".fp-table tbody tr.clickable").first().click();
    await page.waitForSelector(".fp-cisa", { timeout: 30000 });
    const blk = await page.textContent(".fp-cisa");
    check("CISA session block (strength, categories, ids, rule link)", /CISA strong/.test(blk) && /c261455:280@a/.test(blk)
      && /^https:\/\/github\.com\/cisagov\//.test((await page.getAttribute(".fp-cisa a", "href")) || ""), blk.replace(/\s+/g, " ").slice(0, 120));
    await shot("cisa");
    await page.locator(".fp-seg button", { hasText: /^Any type$/ }).click();
    await tab("Settings");
    const card = page.locator(".fp-card", { has: page.locator("h2", { hasText: "CISA ARTEX indicators" }) });
    const t = await card.textContent();
    check("Settings: CISA table card from entraprintstate action=info (TLP, sha256, digest, matching on)", /TLP:CLEAR/.test(t) && /96969c4f/.test(t)
      && /c261455@[0-9a-f]{12}/.test(t) && (await card.locator("[data-cisa-enabled]").getAttribute("data-cisa-enabled")) === "on", t.replace(/\s+/g, " ").slice(0, 120));
  }

  {
    // two-axis classification: the "classes" block of entraprintstate action=detect (run.x.classes) and the
    // per-session class (classify.py), the Overview matrix filtering Anomalies, kept in the URL
    await tab("Overview");
    const mx = page.locator("[data-testid=class-matrix]");
    await mx.waitFor({ timeout: 30000 });
    const cellN = async (k) => Number((await mx.locator(`[data-cell='${k}']`).textContent().catch(() => "0")).replace(/,/g, ""));
    const acted = await cellN("attack/acted");
    check("Overview: class matrix from the classes block (intent × outcome)", acted >= 1 && (await cellN("attack/attempted")) >= 1, `attack/acted ${acted}`);
    await shot("classes");
    await mx.locator("[data-cell='attack/acted']").click();
    await page.waitForSelector("[data-testid=class-filter]", { timeout: 30000 });
    const ch = await page.$$eval(".fp-table tbody [data-testid=class-chip]", (cs) => cs.map((c) => `${c.dataset.intent}/${c.dataset.outcome}`));
    check("a matrix cell filters Anomalies to that class, in the URL", ch.length === acted && ch.every((c) => c === "attack/acted")
      && /#anomalies\?class=attack\/acted/.test(page.url()), `${ch.length} rows, ${page.url().split("#")[1]}`);
    // the first attack/acted session that acted through AuditLogs (storage-only sessions act through Azure Storage)
    let sc = "";
    const acts = page.locator(".fp-table tbody tr.clickable");
    for (let i = 0; i < Math.min(await acts.count(), 20); i++) {
      await acts.nth(i).click();
      await page.waitForSelector("[data-testid=session-class]", { timeout: 30000 });
      sc = await page.textContent("[data-testid=session-class]");
      if (/o_acted/.test(sc)) break;
    }
    check("session panel: the class and why (rule ids)", /o_acted/.test(sc) && /AuditLogs/.test(sc), sc.replace(/\s+/g, " ").slice(0, 120));
    const cfit = await page.evaluate(() => { const w = document.querySelector(".fp-table-wrap"); return w.scrollWidth <= w.clientWidth + 1; });
    check("the Anomalies table with the class chip still fits", cfit);
    await page.locator("[data-testid=class-filter] button").click();
    // a session opened from the Overview is never hidden by a class filter (focusForSession)
    await tab("Overview");
    await mx.locator("[data-cell='attack/acted']").click();
    await page.waitForSelector("[data-testid=class-filter] button", { timeout: 30000 });
    await tab("Overview");
    const tcard = page.locator(".fp-card", { hasText: "Sessions over time" });
    await tcard.locator(".fp-seg button", { hasText: "Table" }).click();
    await tcard.locator(".fp-table tbody tr.clickable").last().click();
    await page.waitForSelector("[data-testid=session-class]", { timeout: 30000 });
    check("a session opened from the Overview is shown even with a class filter set",
      (await page.locator(".fp-table tbody tr[aria-selected=true]").count()) >= 1 && !(await page.locator("[data-testid=class-filter] button").count()), page.url().split("#")[1]);
    await page.locator("main .fp-seg button", { hasText: "Anomalies" }).first().click();
    await tab("Overview");
    await tcard.locator(".fp-seg button", { hasText: "Chart" }).click();
  }

  // Threat IPs: the "ips" block of entraprintstate action=detect (rows _x:ips, in parts), the
  // drawer with the metrics and time lapse, Scan this IP and Show in graph
  await tab("Threat IPs");
  await page.waitForSelector(".fp-ips-tiles", { timeout: 30000 });
  await page.waitForTimeout(800);
  const itiles = await page.$$eval(".fp-ips-tiles .fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
  check("Threat IPs: tiles (client IPs, likely malicious, new vs the page's baseline)", Number(itiles["Client IPs"]) > 20 && Number(itiles["Likely malicious"]) > 0
    && Number(itiles["New vs baseline"]) > 0 && !/predates its IP history/.test(await page.textContent(".fp-ips")), JSON.stringify(itiles));
  check("Threat IPs: series and attack-type charts", (await page.$$(".fp-ips canvas")).length >= 4);
  check("Threat IPs: success after block is per blocked identity; time to detect says how many on the first sign-in",
    /by an identity after its own block/.test(await page.textContent(".fp-ips-tiles"))
    && (!("Time to detect" in itiles) || /risky IPs: first sign-in to the first carrying a detection signal; \d+ on their first/.test(await page.textContent(".fp-ips-tiles"))));
  const ipFirst = await page.locator(".fp-ips .fp-table tbody tr").first().locator("td").nth(1).locator(".fp-mono").first().textContent();
  check("Threat IPs: the enumeration agent is the riskiest IP", ipFirst === "192.0.2.140", ipFirst);
  await page.locator(".fp-ips-tiles .fp-tile-btn", { hasText: "Likely malicious" }).click();
  check("Threat IPs: the likely-malicious tile filters the table", (await page.textContent(".fp-ips-count")).startsWith(`${itiles["Likely malicious"]} of `), await page.textContent(".fp-ips-count"));
  await page.locator(".fp-ips-tiles .fp-tile-btn", { hasText: "Likely malicious" }).click();
  await shot("threat-ips");
  await page.fill(".fp-ips input[type=search]", "192.0.2.150");
  await page.locator(".fp-ips .fp-table tbody tr").first().click();
  const ipDlg = page.getByRole("dialog", { name: "Threat IP 192.0.2.150" });
  await ipDlg.waitFor({ timeout: 30000 });
  await page.waitForTimeout(800);
  check("Threat IPs drawer: metrics and the time lapse", /Threat:/.test(await ipDlg.textContent()) && (await ipDlg.locator("canvas").count()) >= 1
    && /buckets of .* have activity/.test(await ipDlg.textContent()));
  await ipDlg.getByRole("button", { name: "Step forward" }).click();
  check("time lapse: Step moves the cursor", (await ipDlg.locator(".fp-tl-readout").getAttribute("data-cursor")) === "1");
  await shot("threat-ips-drawer");
  await ipDlg.getByRole("button", { name: "Table" }).click();
  const [tlDl] = await Promise.all([page.waitForEvent("download"), ipDlg.getByRole("button", { name: "Download CSV" }).click()]);
  const tlFile = path.join(OUT, "timelapse.csv");
  await tlDl.saveAs(tlFile);
  const tlCsv = fs.readFileSync(tlFile, "utf8").split("\n");
  check("time lapse: Table view and CSV download", tlCsv[0].startsWith("bucket_start_utc,") && tlCsv.length - 1 === await ipDlg.locator(".fp-timelapse tbody tr").count(), `${tlDl.suggestedFilename()} ${tlCsv.length - 1} buckets`);
  await page.keyboard.press("Escape");
  check("Threat IPs drawer: Esc closes it", (await page.getByRole("dialog").count()) === 0);
  await page.locator(".fp-ips .fp-table tbody tr").first().click();
  await page.getByRole("dialog").getByRole("button", { name: "Scan this IP" }).click();
  await page.waitForSelector("[data-testid=ipscan-input]");
  check("Scan this IP: pre-fills the IP scan tab", (await page.inputValue("[data-testid=ipscan-input]")) === "192.0.2.150");
  await tab("Threat IPs");
  await page.fill(".fp-ips input[type=search]", "192.0.2.150");
  await page.locator(".fp-ips .fp-table tbody tr").first().click();
  await page.getByRole("dialog").getByRole("button", { name: "Show in graph" }).click();
  await idle();
  check("Show in graph: sets the graph's text filter", (await page.inputValue(".fp-graph-filters input[type=search]")) === "192.0.2.150");
  await tab("Overview"); // leaving the graph drops that filter: the graph checks below start unfiltered

  // Campaigns: the "campaigns" block of entraprintstate action=detect (rows _x:campaigns), the
  // kill chain of the AiTM replay with its AuditLogs steps, and the session panel's campaign
  await tab("Campaigns");
  await page.waitForSelector(".fp-camps .fp-table tbody tr", { timeout: 30000 });
  const nCamp = await page.locator(".fp-camps .fp-table").first().locator("tbody tr").count();
  check("Campaigns: the run's campaigns listed with stage chips", nCamp >= 2 && (await page.locator(".fp-camps .fp-table tbody .fp-stagechip.on").count()) >= nCamp, `${nCamp} campaigns`);
  await page.fill(".fp-camps input[type=search]", "jane.citizen");
  await page.locator(".fp-camps .fp-table tbody tr").first().click();
  const kc = page.locator("[data-testid=campaign-detail]");
  await kc.waitFor();
  const kcText = await kc.locator("[data-testid=killchain]").textContent();
  check("Campaigns: the AiTM kill chain has AuditLogs persistence and evasion", (await kc.locator(".fp-kc-step.on").count()) >= 4
    && /Certificates and secrets/.test(kcText) && /AuditLogs/.test(kcText), kcText.slice(0, 160));
  check("Campaigns: collection names the most specific technique (mail first)", /T1114\.002/.test(kcText));
  const kcIps = await kc.locator("[data-testid=campaign-ips]").textContent();
  check("Campaigns: the IPs and identities name compromised identities by display name", !/sp:[0-9a-f]{8}-/.test(kcIps)
    && /Jane Citizen/.test(await kc.locator("[data-testid=campaign-compromised]").textContent()), kcIps.slice(0, 160));
  const campId = await kc.getAttribute("data-campaign");
  await kc.locator(".fp-table tbody tr").first().click();
  await page.waitForSelector("[data-testid=session-campaign]");
  check("Campaigns: a member opens in the session panel, which names its campaign",
    (await page.textContent("[data-testid=session-campaign]")).includes(campId), campId);
  await shot("campaigns-session");
  // back to the campaign, then Show in graph keeps the campaign's members
  await page.locator("[data-testid=session-campaign] button.fp-link").click();
  await page.waitForSelector("[data-testid=campaign-detail]");
  await page.locator("[data-testid=campaign-detail]").getByRole("button", { name: "Show in graph" }).click();
  await idle();
  await page.waitForSelector("[data-testid=graph-campaign-filter]", { timeout: 60000 });
  check("Campaigns: Show in graph filters the graph to the campaign", (await page.textContent("[data-testid=graph-campaign-filter]")).includes(campId), campId);
  await shot("campaign-graph");
  await tab("Overview"); // leaving the graph drops that filter: the graph checks below start unfiltered

  // graph
  await tab("Identity graph");
  await idle();
  await page.waitForSelector(".fp-graph canvas", { timeout: 60000 });
  const gstats = await page.textContent(".fp-card .fp-small.fp-muted:last-child");
  check("identity graph renders (sigma)", /identities · .* sessions · .* IPs · .* apps/.test(gstats), gstats);
  await page.waitForTimeout(1500);
  await shot("graph");
  {
    // export the graph as a high-definition PNG: 2x the graph's pixels in each direction
    await page.getByRole("button", { name: "Export image" }).click();
    const dlg = page.locator(".fp-graph-export");
    await dlg.getByRole("button", { name: "2×" }).click();
    const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 120000 }), dlg.getByRole("button", { name: "Download" }).click()]);
    const file = path.join(OUT, "graph-export.png");
    await dl.saveAs(file);
    const png = fs.readFileSync(file);
    const box = await page.locator(".fp-graph").boundingBox();
    const [w, h] = [png.readUInt32BE(16), png.readUInt32BE(20)];
    check("graph exports as a high-definition PNG (2×, caption and legend)", png.slice(1, 4).toString() === "PNG" && Math.abs(w - 2 * Math.round(box.width - 2)) <= 4 && h > 2 * (box.height - 2),
      `${dl.suggestedFilename()} ${w} × ${h} px, ${(png.length / 1048576).toFixed(1)} MB`);
  }
  const matched = async () => Number(await page.getAttribute("[data-matched]", "data-matched"));
  const allIn = await matched();
  const filtersToggle = page.locator(".fp-gf-bar").getByRole("button", { name: /Filters \(\d+ active\)$/ });
  await filtersToggle.click(); // the filters panel is collapsed at first
  await page.getByLabel("Sessions", { exact: true }).selectOption("OUTLIER");
  await page.waitForTimeout(500); await idle();
  const outl = await matched();
  await page.getByLabel(/^Contains/).fill("192.0.2.140");
  await page.getByLabel(/^Contains/).press("Enter");
  await page.waitForTimeout(500); await idle();
  const byIp = await matched();
  const gtext = await page.textContent(".fp-card .fp-small.fp-muted:last-child");
  check("graph filters: OUTLIER sessions, then those from one IP", allIn > outl && outl > byIp && byIp > 0, `${allIn} → OUTLIER ${outl} → 192.0.2.140 ${byIp} | ${gtext}`);
  await page.getByLabel("apps and resources").uncheck();
  await page.waitForTimeout(500); await idle();
  const noApps = await page.textContent(".fp-card .fp-small.fp-muted:last-child");
  check("graph filters: hide apps and resources", /· 0 apps/.test(noApps), noApps);
  await page.waitForTimeout(1200);
  await shot("graph-filtered");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await page.waitForTimeout(500); await idle();
  check("graph filters clear", (await matched()) === allIn, String(await matched()));
  {
    // presets, Dim mode, the Table view and its CSV (as in splunk/ui/test/demo_site.cjs)
    await filtersToggle.click();
    const status = () => page.textContent(".fp-gf-status");
    const nums = (t) => (t.match(/[\d,]+/g) || []).map((x) => Number(x.replace(/,/g, "")));
    await page.locator("[data-preset=malicious]").click();
    await page.waitForTimeout(600); await idle();
    const hid = await status();
    const [hn, , hm, hs] = nums(hid);
    check("graph preset Likely malicious (Hide)", /^Showing [\d,]+ nodes and [\d,]+ links · [\d,]+ of [\d,]+ sessions match/.test(hid) && hm > 0 && hm <= hs, hid);
    await page.locator(".fp-gf-bar").getByRole("button", { name: "Dim", exact: true }).click();
    await page.waitForTimeout(800); await idle();
    await page.waitForTimeout(1200);
    const dimmed = await status();
    const d = nums(dimmed);
    check("graph Dim: Highlighting N of M nodes and K of L links · X of Y sessions match",
      /^Highlighting [\d,]+ of [\d,]+ nodes and [\d,]+ of [\d,]+ links · [\d,]+ of [\d,]+ sessions match/.test(dimmed) && d[0] === hn && d[1] >= d[0] && d[4] === hm, dimmed);
    await shot("graph-dim");
    check("graph Filters (n active)", /Filters \(1 active\)/.test(await filtersToggle.textContent()), await filtersToggle.textContent());
    await page.getByRole("button", { name: "Table", exact: true }).click();
    await page.waitForSelector("[data-testid=graph-table] .fp-table tbody tr");
    const rowsN = await page.$$eval("[data-testid=graph-table] .fp-table tbody tr", (r) => r.length);
    check("graph Table view lists the highlighted nodes", rowsN === Math.min(d[0], 2000), `${rowsN} rows, ${d[0]} highlighted`);
    await shot("graph-table");
    {
      const tbl = page.locator("[data-testid=graph-table]");
      await tbl.locator("thead th", { hasText: /^Risk/ }).click();
      const first = await tbl.locator(".fp-table tbody tr").first().locator("td").allTextContents();
      const risks = await tbl.locator(".fp-table tbody tr td:nth-child(6)").allTextContents();
      const maxRisk = Math.max(...risks.map((x) => Number(x) || 0));
      const focusable = await tbl.locator(".fp-table tbody tr[tabindex]").count();
      const sessions = await tbl.locator(".fp-table tbody tr", { hasText: /^session/ }).count();
      check("graph Table sorts by risk; only session rows are focusable", first[0] === "session" && Number(first[5]) === maxRisk && focusable === sessions && sessions > 0,
        `first ${first[0]} risk ${first[5]} (max ${maxRisk}), ${focusable} focusable, ${sessions} sessions`);
    }
    await page.locator("[data-testid=graph-table]").getByRole("button", { name: "Links", exact: true }).click();
    const [csvDl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download CSV" }).click()]);
    const csvFile = path.join(OUT, "graph-links.csv");
    await csvDl.saveAs(csvFile);
    const lines = fs.readFileSync(csvFile, "utf8").trim().split(/\r\n/);
    check("graph Table Links CSV download", lines.length === d[2] + 1 && lines[0].startsWith("From,From kind,Link,To,To kind"), `${lines.length} lines, ${d[2]} links`);
    await page.getByRole("button", { name: "Graph", exact: true }).click();
    await page.locator("[data-preset=clear]").click();
    await page.locator(".fp-gf-bar").getByRole("button", { name: "Hide", exact: true }).click();
    await page.waitForTimeout(600); await idle();
    check("graph presets clear", (await matched()) === allIn, String(await matched()));
  }

  // embedding map
  await tab("Embedding map");
  await idle();
  await page.waitForSelector("main canvas", { timeout: 60000 });
  let info = await page.textContent("main");
  check("embedding map PCA (baseline vectors from the search head)", new RegExp(`baseline ${BASE_N} of ${BASE_N} · live \\d+ of \\d+`).test(info), (info.match(/baseline [\d,]+ of [\d,]+ · live [\d,]+ of [\d,]+/) || [""])[0]);
  await page.getByRole("button", { name: "UMAP" }).click();
  await idle();
  await page.waitForTimeout(800);
  check("embedding map UMAP", (await page.textContent(".fp-seg button[aria-pressed=true]")) === "UMAP");
  await shot("map");

  // vector DB
  await tab("Vector DB");
  await page.waitForSelector("text=Non-zeros / vector", { timeout: 60000 });
  const vt = await page.$$eval(".fp-tile", (ts) => ts.map((t) => `${t.querySelector(".label").textContent}=${t.querySelector(".value").textContent}`));
  check("vector store statistics (entraprintstate action=info)", vt.some((x) => x === `Vectors=${BASE_N}`), vt.join(", "));
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await idle();
  await page.waitForSelector("text=hits from", { timeout: 60000 });
  const hits = await page.textContent("text=hits from");
  check("query by example (entraprintstate action=query)", new RegExp(`^10 hits from ${BASE_N} vectors`).test(hits.trim()), hits.trim());
  await page.getByRole("button", { name: "Run tuning" }).click();
  await idle();
  check("tuning charts", /Suggested OUTLIER/.test(await page.textContent("main")));
  await shot("vdb");

  // settings: thresholds need admin_all_objects (admin has it)
  await tab("Settings");
  await page.getByLabel("OUTLIER threshold").fill("0.81");
  await page.getByRole("button", { name: "Save to the baseline" }).click();
  await idle();
  const saved = await toastText();
  check("thresholds saved to the baseline (entraprintstate action=set)", /saved to the baseline/i.test(saved), saved);
  await shot("settings");

  // re-score the last run with the new threshold, then fold the clean sessions into the baseline
  await tab("Data & baseline");
  await page.getByRole("button", { name: "Re-score last run" }).click();
  await idle(600000);
  const rescored = await page.textContent("main");
  check("Re-score last run (same collected data, new thresholds)", /re-scored/.test(rescored), (rescored.match(/last run:[^·]*·[^·]*· re-scored/) || [""])[0]);
  await page.getByLabel("fold clean sessions into the baseline afterwards").check();
  await page.getByRole("button", { name: "Analyse" }).click();
  await idle(600000);
  const learnt = await toastText();
  const pill2 = await page.textContent(".fp-pills");
  const grown = Number((pill2.match(new RegExp(`${NAME}\\s*·\\s*([\\d,]+)\\s*sessions`)) || [0, "0"])[1].replace(/,/g, ""));
  check("Analyse with learn folds clean sessions into the baseline", /clean sessions learned/.test(learnt) && grown > BASE_N, `${learnt} | baseline ${grown}`);
  await tab("Data & baseline");
  await shot("data-after");
  {
    // the learning run saved its campaigns in the baseline (entraprintstate action=campaigns)
    await tab("Campaigns");
    const rc = page.locator(".fp-card", { hasText: "Remembered by the baseline" });
    await rc.getByRole("button", { name: /^(Load|Reload)$/ }).click();
    await rc.locator(".fp-table tbody tr").first().waitFor({ timeout: 120000 }).catch(() => {});
    const remembered = await rc.locator(".fp-table tbody tr").count();
    check("Campaigns: the baseline remembers the learning run's campaigns", remembered >= 1, `${remembered} remembered, ${(await rc.textContent()).replace(/\s+/g, " ").slice(0, 120)}`);
    await rc.scrollIntoViewIfNeeded();
    await shot("campaigns-remembered");
  }

  {
    // Azure Key Vault (kvreport.py, views/keyvault.jsx): the tab reads the run's keyvault block. The Docker
    // data may or may not carry Key Vault records: either the tiles and tables, or the empty state saying what to collect
    await tab("Key Vault");
    await page.waitForSelector("[data-testid=kv-view], [data-testid=kv-empty]", { timeout: 60000 });
    if (await page.locator("[data-testid=kv-view]").count()) {
      const kt = await page.$$eval("[data-testid=kv-tiles] .fp-tile", (ts) => ts.map((t) => t.querySelector(".label").textContent));
      const nv = await page.locator("[data-testid=kv-vaults] tbody tr").count();
      check("Key Vault tab: tiles, vaults, principals and coverage", kt.includes("Vaults seen") && kt.includes("Silent vaults") && nv >= 1
        && (await page.locator("[data-testid=kv-coverage] tbody tr").count()) >= 1, `${kt.length} tiles, ${nv} vaults`);
      await shot("keyvault");
      // without Key Vault history in the baseline no principal may be called new to Key Vault
      if (await page.locator(".fp-kv-view [data-testid=kv-no-history]").count()) {
        const brs = await page.$$eval("[data-testid=kv-breadth]", (xs) => xs.map((x) => x.textContent));
        check("Key Vault tab: no history, no novelty in the principals' breadth", brs.every((t) => !/new to Key Vault/.test(t)), brs.slice(0, 3).join(" | "));
      }
      await page.locator("[data-testid=kv-vaults] tbody tr").first().click();
      await page.waitForSelector("[data-testid=kv-vault-drawer]", { timeout: 10000 });
      check("Key Vault tab: the vault drawer opens", (await page.locator("[data-testid=kv-vault-drawer] [data-testid=kv-vault-callers]").count()) === 1);
      await shot("keyvault-drawer");
      await page.keyboard.press("Escape");
      await tab("Anomalies");
      await page.selectOption("[data-testid=kv-filter]", "activity");
      await page.waitForTimeout(400);
      const rowsKv = await page.locator(".fp-table tbody tr.clickable").count();
      check("Anomalies: the Key Vault filter, each row with its indicator", rowsKv === 0 || (await page.locator(".fp-table [data-testid=kv-indicator]").count()) === rowsKv, `${rowsKv} rows`);
      if (rowsKv) {
        await page.locator(".fp-table tbody tr.clickable").first().click();
        await page.waitForSelector("[data-testid=session-keyvault]", { timeout: 20000 });
        check("session panel: the Key Vault section", /Key Vault/.test(await page.textContent("[data-testid=session-keyvault]")));
      }
      await page.selectOption("[data-testid=kv-filter]", "");
      await tab("Identity graph");
      await page.locator("[data-preset=keyvault]").click();
      await page.waitForTimeout(1500);
      check("graph: the Key Vault activity preset", (await page.getAttribute("[data-preset=keyvault]", "aria-pressed")) === "true");
      await shot("graph-keyvault");
      await page.locator("[data-preset=keyvault]").click();
    } else {
      check("Key Vault tab: the empty state says what to collect", /No Key Vault records in this run/.test(await page.textContent("main")) && /AuditEvent/.test(await page.textContent("main")));
      await shot("keyvault");
    }
  }

  // Azure Storage (streport.py, views/storage.jsx): the tab reads the run's storage block. As for Key Vault, the
  // Docker data may or may not carry Storage records: either the tiles and tables, or the empty state
  {
    await tab("Storage");
    await page.waitForSelector("[data-testid=st-view], [data-testid=st-empty]", { timeout: 60000 });
    if (await page.locator("[data-testid=st-view]").count()) {
      const st = await page.$$eval("[data-testid=st-tiles] .fp-tile", (ts) => ts.map((t) => t.querySelector(".label").textContent));
      const na = await page.locator("[data-testid=st-accounts] tbody tr").count();
      check("Storage tab: tiles, accounts, principals and coverage", ["Accounts", "Principals", "Credentials", "Bytes out", "Silent accounts"].every((k) => st.includes(k)) && na >= 1
        && (await page.locator("[data-testid=st-principals] tbody tr").count()) >= 1 && (await page.locator("[data-testid=st-coverage] tbody tr").count()) >= 1, `${st.length} tiles, ${na} accounts`);
      await shot("storage");
      // without Storage history in the baseline no caller may be called new to Storage
      if (await page.locator("[data-testid=st-view] > [data-testid=st-no-history], [data-testid=st-view] [data-testid=st-no-history]").count()) {
        const vs = await page.$$eval("[data-testid=st-volume]", (xs) => xs.map((x) => x.textContent));
        check("Storage tab: no history, no novelty in the callers' volume", vs.every((t) => !/new to Storage/.test(t)), vs.slice(0, 3).join(" | "));
      }
      await page.locator("[data-testid=st-accounts] tbody tr").first().click();
      await page.waitForSelector("[data-testid=st-account-drawer]", { timeout: 10000 });
      check("Storage tab: the account drawer opens", (await page.locator("[data-testid=st-account-drawer] [data-testid=st-account-callers]").count()) === 1);
      await shot("storage-drawer");
      await page.keyboard.press("Escape");
      // the run's Storage sessions (the tab's "Open in Anomalies" link names them): with any, the filter must list
      // rows (synth writes Storage records by default, so load.py sends them to Splunk with the rest)
      const stSessions = (await page.locator("[data-testid=st-open-anomalies]").count()) > 0;
      await tab("Storage");
      await page.waitForSelector("[data-testid=st-view]", { timeout: 20000 });
      if (stSessions) await page.locator("[data-testid=st-open-anomalies] button").first().click();   // every session, Storage filter on
      else { await tab("Anomalies"); await page.selectOption("[data-testid=st-filter]", "activity"); }
      await page.waitForSelector("[data-testid=st-filter]", { timeout: 20000 });
      await page.waitForTimeout(400);
      const rowsSt = await page.locator(".fp-table tbody tr.clickable").count();
      check("Anomalies: the Storage filter lists the run's Storage sessions, each row with its indicator", (stSessions ? rowsSt >= 1 : rowsSt === 0)
        && (await page.locator(".fp-table [data-testid=st-indicator]").count()) === rowsSt, `${rowsSt} rows, Storage sessions ${stSessions}`);
      if (rowsSt) {
        await page.locator(".fp-table tbody tr.clickable").first().click();
        await page.waitForSelector("[data-testid=session-storage]", { timeout: 20000 });
        check("session panel: the Storage section", /Azure Storage/i.test(await page.textContent("[data-testid=session-storage]")));
      }
      await page.selectOption("[data-testid=st-filter]", "");
      await tab("Identity graph");
      await page.locator("[data-preset=storage]").click();
      await page.waitForTimeout(1500);
      check("graph: the Storage activity preset, accounts drawn", (await page.getAttribute("[data-preset=storage]", "aria-pressed")) === "true"
        && (await page.locator("[data-testid=graph-legend-storage]").count()) === 1);
      await shot("graph-storage");
      await page.locator("[data-preset=storage]").click();
    } else {
      check("Storage tab: the empty state says what to collect", /No Azure Storage records in this run/.test(await page.textContent("main")) && /StorageRead/.test(await page.textContent("main")));
      await shot("storage");
    }
  }

  // IP scan: an attacker's address without and with the baseline, then as a run
  await tab("IP scan");
  await page.getByTestId("ipscan-input").fill("192.0.2.140");
  const ipCard = page.locator(".fp-card").first();
  await ipCard.locator("label.fp-field", { hasText: /^Range/ }).locator("select").selectOption("spl");
  await ipCard.getByLabel("Earliest").fill("0");
  await ipCard.getByLabel("Latest").fill("+10y");
  await page.getByLabel("without a baseline").check();
  await page.getByRole("button", { name: "Scan IP" }).click();
  const pi = await watch("ipscan");
  const v0 = await page.getAttribute("[data-ipverdict]", "data-ipverdict").catch(() => null);
  const rows0 = await page.locator(".fp-table tbody tr.clickable").count();
  const sum0 = (await page.textContent("main")).replace(/\s+/g, " ");
  check("IP scan without a baseline (entraprintipscan compare=f)", v0 === "likely_malicious" && rows0 > 0 && /Without a baseline/.test(sum0) && !/NN sim/.test(sum0), `${v0}, ${rows0} sessions, steps ${[...pi.steps].join("→")}`);
  await page.getByLabel(/with the baseline/).check();
  await page.getByRole("button", { name: "Scan IP" }).click();
  await watch("ipscan-baseline");
  const v1 = await page.getAttribute("[data-ipverdict]", "data-ipverdict").catch(() => null);
  const ipTiles = await page.$$eval(".fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
  const rows1 = await page.locator(".fp-table tbody tr.clickable").count();
  check("IP scan with the baseline (OUTLIER / CLUSTER, nearest baseline)", v1 === "likely_malicious" && Number(ipTiles["Anomalous sessions"]) > 0 && /NN sim/.test(await page.textContent("main")), `${v1}, ${rows1} sessions, ${JSON.stringify(ipTiles)}`);
  await page.locator(".fp-table tbody tr.clickable").first().click();
  check("IP scan session detail", /Sign-ins from this IP/.test(await page.textContent(".fp-ipsession")));
  check("IP scan: the time lapse of the scanned IP", (await page.locator(".fp-ipscan-tl canvas").count()) === 1 && /buckets of .* have activity/.test(await page.textContent(".fp-ipscan-tl")));
  await shot("ipscan");
  {
    // an ARTEX-listed address: the profile's CISA entry, a CISA finding, the sessions' badges
    await page.getByTestId("ipscan-input").fill("45.87.53.3");
    await page.getByLabel("without a baseline").check();
    await page.getByRole("button", { name: "Scan IP" }).click();
    await watch("ipscan-cisa");
    const c = await page.getAttribute("[data-ipcisa]", "data-ipcisa").catch(() => null);
    const cf = page.locator(".fp-findings li", { hasText: "CISA ARTEX indicators" }).first();
    const cfSev = await cf.locator(".fp-badge").textContent().catch(() => "");
    check("IP scan: CISA ARTEX hits of the address (entraprintipscan)", c === "strong" && cfSev === "high"
      && (await cf.getAttribute("class")) === "sev-3"
      && (await page.locator(".fp-table tbody .fp-badge.cisa-strong").count()) >= 1, String(c));
    await shot("ipscan-cisa");
    await page.getByTestId("ipscan-input").fill("192.0.2.140");
    await page.getByLabel(/with the baseline/).check();
    await page.getByRole("button", { name: "Scan IP" }).click();
    await watch("ipscan-baseline-again");
  }
  await page.getByRole("button", { name: "Open in Overview & Anomalies" }).click();
  await idle();
  await page.waitForSelector(".fp-tiles", { timeout: 30000 });
  const runTiles = await page.$$eval(".fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
  check("the IP's sessions open as the current run", Number(runTiles["Sessions analysed"]) === rows1, JSON.stringify(runTiles));

  // IP scan of several addresses and ranges (entraprintipscan ip="a,b/30"): the cidrmatch subsearch,
  // a combined verdict, the targeted-scan banner and a row per target and per address
  await tab("IP scan");
  await page.fill("[data-testid=ipscan-input]", "192.0.2.140, 192.0.2.160/30");
  check("IP scan: a too-broad range is refused before searching", await (async () => {
    await page.fill("[data-testid=ipscan-input]", "192.0.2.140, 10.0.0.0/8");
    const bad = /too broad/.test(await page.textContent("[data-testid=ipscan-error]"));
    await page.fill("[data-testid=ipscan-input]", "192.0.2.140, 192.0.2.160/30");
    return bad;
  })());
  await page.getByLabel(/with the baseline/).check();
  await page.getByRole("button", { name: "Scan IP" }).click();
  await watch("ipscan-multi");
  await page.waitForSelector("text=Per target", { timeout: 60000 });
  const vm = await page.getAttribute("[data-ipverdict]", "data-ipverdict").catch(() => null);
  const bm = (await page.textContent("[data-testid=target-banner]")).replace(/\s+/g, " ");
  const tm = await page.locator(".fp-card:has-text('Per target') .fp-table").first().locator("tbody tr").count();
  check("IP scan of several targets (combined verdict, banner, per target, per address)", vm === "likely_malicious" && /Targeted scan: 192\.0\.2\.140, 192\.0\.2\.160\/30/.test(bm) && tm === 2
    && /Addresses seen \(5\)/.test(await page.textContent("main")), `${vm}, ${tm} targets`);
  await page.locator(".fp-table tbody tr.clickable").first().click();
  check("IP scan of several targets: session detail lists the sign-ins from the target ranges", /Sign-ins from/.test(await page.textContent(".fp-ipsession"))
    && !/Only in the session's longer edge list/.test(await page.textContent(".fp-ipsession")));
  await shot("ipscan-multi");
  {
    // a /24 is a long _ipscan row, sent in parts (splunk_commands.py, engine.js joinParts): it arrives whole
    await page.fill("[data-testid=ipscan-input]", "192.0.2.0/24");
    await page.getByLabel(/with the baseline/).check();
    await page.getByRole("button", { name: "Scan IP" }).click();
    await watch("ipscan-range");
    await page.waitForSelector("text=Per target", { timeout: 120000 });
    const vr = await page.getAttribute("[data-ipverdict]", "data-ipverdict").catch(() => null);
    const toasts = await toastText();
    check("IP scan of a /24: the result in parts arrives whole", vr === "likely_malicious" && !/arrived incomplete/.test(toasts)
      && /Addresses seen \((\d+)\)/.test(await page.textContent("main")) && Number((await page.textContent("main")).match(/Addresses seen \((\d+)\)/)[1]) >= 5, `${vr} ${toasts}`);
    await shot("ipscan-range");
  }

  // the header search box over the open run: "/" focuses it, Enter searches, the /24, raw events link, scan this IP
  await tab("Overview");
  await page.locator("main").click({ position: { x: 5, y: 5 } });
  await page.keyboard.press("/");
  await page.keyboard.type("192.0.2.140");
  await page.keyboard.press("Enter");
  await page.waitForSelector("[data-testid=search-view]");
  const st = Number(await page.getAttribute("[data-search-total]", "data-search-total"));
  const rawHref = await page.getAttribute("a:has-text('Raw events in Search')", "href").catch(() => null);
  check("search box: an address in the open run, its /24 and the raw events link", st > 0 && /Same \/24/.test(await page.textContent("main")) && /search\?q=/.test(rawHref || ""), `${st} sessions, ${rawHref}`);
  await shot("search");
  {
    // a range, an identity and a session id, in the same box
    const find = async (q) => {
      await page.fill("[data-testid=search-box]", q);
      await page.press("[data-testid=search-box]", "Enter");
      await page.waitForSelector(`text=Search: ${q}`, { timeout: 30000 });
      return Number(await page.getAttribute("[data-search-total]", "data-search-total"));
    };
    // the open run here is the IP scan's (192.0.2.140's sessions), so query what is in it
    const nr = await find("192.0.2.0/24");
    check("search box: a CIDR range finds the sessions from it", nr >= 1 && /Search: 192\.0\.2\.0\/24/.test(await page.textContent("main")), `${nr} sessions`);
    const ni = await find("contoso.com.au");
    check("search box: an identity", ni >= 1 && /UPN/.test(await page.textContent("main")), `${ni} sessions`);
    // the selected result's session panel heads with its session id (SessionPanel)
    await page.waitForSelector("text=Triage (heuristic)", { timeout: 30000 }).catch(() => {});
    const sidText = ((await page.locator(".fp-card-head h2.fp-mono").first().textContent().catch(() => "")) || "").trim();
    if (sidText) {
      const ns = await find(sidText);
      check("search box: a session id", ns >= 1 && /session id/.test(await page.textContent("[data-testid=search-view]")), `${sidText}: ${ns}`);
    } else check("search box: a session id", false, "no session id shown");
    await find("192.0.2.140");
  }
  await page.getByRole("button", { name: "Scan this IP" }).click();
  check("search box: Scan this IP fills the IP scan tab", (await page.inputValue("[data-testid=ipscan-input]")) === "192.0.2.140");

  // Splunk ES context (DESIGN.md "Splunk ES context"): probes, then on; Analyse feeds ip_intel to
  // the run (threat_ips=); the ES context column, the session panel and the IP scan show it. With
  // ES_STUB=1 test_app.sh installs the stand-in app splunk/docker/entraprint_es_stub; without it
  // every source must read "not available" with its reason, never 0.
  {
    const STUB = !!process.env.ES_STUB;
    await tab("Settings");
    const esCard = page.locator("[data-testid=es-settings]");
    await esCard.getByRole("button", { name: "Check now" }).click();
    await page.waitForSelector("[data-testid=es-probe-notables]", { timeout: 120000 });
    const probe = await page.$$eval("[data-testid^=es-probe-]", (ds) => Object.fromEntries(ds.map((d) => [d.dataset.testid.slice(9), d.dataset.ok ?? d.textContent])));
    const cardText = await esCard.textContent();
    check(STUB ? "ES probes: the stub's notable and risk indexes, notable macro and ip_intel are readable" : "ES probes without ES: every source not available, with its reason",
      STUB ? probe.notables === "1" && probe.risk === "1" && probe.intel === "1" && /resolves to index=notable/.test(probe.macro)
        : probe.notables === "0" && probe.risk === "0" && probe.intel === "0" && /not available: your role cannot read the index/.test(cardText), JSON.stringify(probe));
    await page.check("[data-testid=es-enabled]");
    await esCard.locator("label", { hasText: "threat_activity" }).locator("input").check();
    await page.click("[data-testid=es-save]");
    await esCard.scrollIntoViewIfNeeded();
    await shot("es-settings");

    await tab("Data & baseline");
    await page.getByLabel("fold clean sessions into the baseline afterwards").uncheck();
    await page.getByRole("button", { name: "Analyse" }).click();
    await idle(600000);
    await tab("Anomalies");
    await page.waitForSelector(".fp-table th:has-text('ES context')", { timeout: 120000 });
    await page.waitForTimeout(1000);
    const feed = (await page.textContent("[data-testid=es-feed]").catch(() => "")) || "";
    check(STUB ? "Analyse feeds the stub's ip_intel entries to this run only (threat_ips=)" : "Analyse without ip_intel: nothing fed, and it says why",
      STUB ? /fed to this run: [1-9]/.test(feed) && /\b[1-9]\d* sessions hit/.test(feed) : /not fed: the ip_intel lookup|not fed: your role/.test(feed), feed.trim());
    const cells = await page.$$eval(".fp-es-cell", (cs) => cs.map((c) => c.dataset.es));
    check("the ES context column", cells.length > 0 && (STUB ? cells.some((c) => /\d notables?/.test(c)) && cells.some((c) => /TI/.test(c))
      : cells.every((c) => c === "–" || c === "not looked up")), [...new Set(cells)].slice(0, 6).join(" | "));
    await page.locator(".fp-table tbody tr.clickable").first().click();
    await page.waitForSelector("[data-testid=es-ctx]", { timeout: 120000 });
    const st = await page.$$eval("[data-testid=es-ctx] [data-es-source]", (ls) => ls.map((l) => `${l.dataset.esSource}:${l.dataset.status}`));
    check("ES context in the session panel", st.length === 4 && (STUB ? st.includes("notables:ok") && st.includes("ip_intel:ok") : st.every((x) => /not_available/.test(x))), st.join(", "));
    await shot("es-anomalies");

    await tab("IP scan");
    await page.waitForSelector("[data-testid=es-ctx]", { timeout: 120000 });
    const ipPanel = await page.textContent("[data-testid=es-ctx]");
    check("ES context of the scanned IP", STUB ? /Access - Brute Force/.test(ipPanel) && /open/.test(ipPanel) && /ES risk 80/.test(ipPanel) && !/someone_else/.test(ipPanel)
      : /not available/.test(ipPanel) && !/\b0 notables\b/.test(ipPanel), ipPanel.replace(/\s+/g, " ").slice(0, 160));
    await shot("es-ipscan");

    await tab("Settings");
    await page.uncheck("[data-testid=es-enabled]");
    await page.click("[data-testid=es-save]");
  }

  // export and import (Data > Export and import): the run, the baseline, the configuration
  {
    await tab("Data & baseline");
    const card = page.locator(".fp-card", { has: page.locator("[data-testid=export-card]") });
    await card.scrollIntoViewIfNeeded();
    const save = async (button) => {
      const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 300000 }), card.getByRole("button", { name: button, exact: true }).click()]);
      const file = path.join(OUT, dl.suggestedFilename());
      await dl.saveAs(file);
      return { file, name: dl.suggestedFilename(), text: fs.readFileSync(file, "utf8") };
    };
    const rep = await save("Report JSON");
    const doc = JSON.parse(rep.text);
    check("export the run as Report JSON", doc.format === "entraprint-run" && doc.version === 1 && doc.run.meta.baseline === NAME && doc.run.results.length > 0
      && doc.run.meta.engine && "score_distribution" in doc.run.meta, // the _run row from entraprintdetect, unchanged
      `${rep.name}, ${doc.run.results.length} sessions, blocks [${Object.keys(doc.run.blocks)}]`);
    const jl = (await save("Results JSONL")).text.trim().split("\n");
    check("export Results JSONL (one session per line)", jl.length === doc.run.results.length && JSON.parse(jl[0]).session_id, `${jl.length} lines`);
    const csv = (await save("CSV")).text.trim().split("\r\n");
    check("export CSV (one row per session)", csv.length === doc.run.results.length + 1 && csv[0].includes(",summary,") && csv[0].includes(",attack_techniques,") && csv[0].includes(",ips,"), `${csv.length - 1} rows`);
    const csvRow = (line) => { const out = []; let cur = "", q = false; for (let i = 0; i < line.length; i++) { const c = line[i]; if (q) { if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; } else if (c === '"') q = true; else if (c === ",") { out.push(cur); cur = ""; } else cur += c; } out.push(cur); return out; };
    const hdr = csvRow(csv[0]), ai = hdr.indexOf("archetype"), ei = hdr.indexOf("archetype_emerging");
    const emerging = csv.slice(1).map(csvRow).filter((r) => /^N\d+$/.test(r[ai] || "") && r[ei] === "1");
    check("export CSV carries the archetype columns (archetypes.py)", ai >= 0 && hdr[ai + 1] === "archetype_label" && ei === ai + 2 && emerging.length > 0,
      `${emerging.length} rows of emerging archetypes`);
    check("export CSV carries the Key Vault columns (kvreport)", ["kv_ops", "kv_vaults", "kv_distinct_objects", "kv_signals"].every((c) => hdr.includes(c))
      && csv.slice(1).map(csvRow).some((r) => r[hdr.indexOf("kv_vaults")]), `${csv.slice(1).map(csvRow).filter((r) => r[hdr.indexOf("kv_vaults")]).length} rows with Key Vault use`);
    const bl = JSON.parse((await save("Baseline JSON")).text);
    check("export the baseline (entraprintstate action=info, action=sessions)", bl.format === "entraprint-baseline" && bl.info.baseline === NAME && bl.sessions.length === bl.info.sessions && bl.sessions.length > BASE_N, `${bl.sessions.length} sessions`);
    const cfg = JSON.parse((await save("Config JSON")).text);
    check("export the configuration", cfg.format === "entraprint-config" && cfg.cfg.outlier_threshold === 0.81, `outlier ${cfg.cfg.outlier_threshold}`);
    await shot("data-export");

    // a malformed file and a newer format are refused with the reason, and nothing is opened
    const badJson = path.join(OUT, "bad-report.json");
    fs.writeFileSync(badJson, rep.text.slice(0, 2000));
    await page.setInputFiles("[data-testid=import-file]", badJson);
    await page.waitForSelector(".fp-toast.error", { timeout: 10000 });
    check("a malformed report is refused (not JSON)", /bad-report\.json: not JSON/.test(await page.textContent(".fp-toasts")) && !(await page.$("[data-testid=import-banner]")));
    const newer = path.join(OUT, "newer-report.json");
    fs.writeFileSync(newer, JSON.stringify({ ...doc, version: 2 }));
    await page.setInputFiles("[data-testid=import-file]", newer);
    await page.waitForFunction(() => /newer entraprint \(format version 2\)/.test(document.querySelector(".fp-toasts")?.textContent || ""), null, { timeout: 10000 }).catch(() => {});
    check("a report of a newer format is refused with the reason", /newer entraprint \(format version 2\)/.test(await page.textContent(".fp-toasts")) && !(await page.$("[data-testid=import-banner]")));

    // reopen the report read-only: banner, Splunk actions off, then leave
    await page.setInputFiles("[data-testid=import-file]", rep.file);
    await page.waitForSelector("[data-testid=import-banner]", { timeout: 60000 });
    const banner = await page.textContent("[data-testid=import-banner]");
    check("import a Report JSON: read-only, with a banner", banner.includes(`Imported report (read-only): ${rep.name}, analysed`) && banner.includes(NAME), banner.replace(/\s+/g, " ").slice(0, 160));
    await shot("import-banner");
    await tab("IP scan");
    const scanOff = await page.getByRole("button", { name: "Scan IP" }).isDisabled();
    await tab("Data & baseline");
    const offs = await Promise.all(["Analyse", "Build baseline", "Auto-tune from baseline"].map((n) => page.getByRole("button", { name: n, exact: true }).isDisabled()));
    const searchOff = await page.getByRole("button", { name: "Search Splunk" }).first().isDisabled();
    check("while it is open, actions that need Splunk are off", scanOff && searchOff && offs.every(Boolean), `scan ${scanOff}, search ${searchOff}, ${offs}`);
    await page.getByRole("button", { name: "Leave imported report" }).click();
    await page.waitForFunction(() => !document.querySelector("[data-testid=import-banner]"));

    // a report written by the CLI (entraprint detect --ui-report FILE) opens the same way
    if (process.env.UI_REPORT) {
      await tab("Data & baseline");
      await shot("after-leave");
      await page.setInputFiles("[data-testid=import-file]", process.env.UI_REPORT);
      await page.waitForFunction(() => /written by the entraprint CLI/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 60000 });
      await tab("Overview");
      await page.waitForSelector(".fp-tile", { timeout: 30000 });
      const t3 = await page.$$eval(".fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
      check("a CLI report (detect --ui-report) opens read-only", Number(t3["Sessions analysed"]) > 0 && Number(t3["Anomalous sessions"]) > 0, JSON.stringify(t3));
      await shot("import-cli-report");
      await tab("Data & baseline");
      await page.getByRole("button", { name: "Leave imported report" }).click();
      await page.waitForFunction(() => !document.querySelector("[data-testid=import-banner]"));
    } else check("a CLI report (detect --ui-report) opens read-only", false, "UI_REPORT not set");

    // a config JSON: the diff, then the thresholds through entraprintstate action=set (admin)
    const cfgFile = path.join(OUT, "config-import.json");
    fs.writeFileSync(cfgFile, JSON.stringify({ ...cfg, cfg: { ...cfg.cfg, outlier_threshold: 0.82, idle_gap: 3600 } }));
    await tab("Data & baseline");
    await page.setInputFiles("[data-testid=import-file]", cfgFile);
    await page.waitForSelector("[data-testid=config-diff]");
    const diff = await page.textContent("[data-testid=config-diff]");
    check("import a config JSON shows the diff", /outlier_threshold[^]*Apply/.test(diff) && /idle_gap[^]*Not applied/.test(diff), diff.replace(/\s+/g, " ").slice(0, 200));
    await page.getByRole("button", { name: /^Apply 1 setting/ }).click();
    await idle();
    await page.waitForFunction(() => /Applied outlier_threshold/.test(document.querySelector(".fp-toasts")?.textContent || ""), null, { timeout: 60000 }).catch(() => {});
    const applied = await toastText();
    check("apply the config's threshold (entraprintstate action=set)", /Applied outlier_threshold/.test(applied) && /Outlier\s*0\.82/.test(await page.textContent("main")), applied);
  }

  // dark mode
  await page.click("button[title='Toggle light/dark']");
  await tab("Overview");
  await page.waitForTimeout(1200);
  check("dark mode", (await page.getAttribute(".fp-root", "data-theme")) === "dark");
  await shot("overview-dark");

  // the classic dashboard mounts the same page
  await page.goto(`${BASE}/en-US/app/entraprint/entraprint_classic`);
  await page.waitForSelector("#entraprint-classic-root .fp-header", { timeout: 60000 });
  check("classic dashboard mounts the page", true);
  // and the overview dashboard is still there
  await page.goto(`${BASE}/en-US/app/entraprint/entraprint_overview`);
  await page.waitForSelector(".dashboard-panel", { timeout: 60000 });
  check("overview dashboard still served", true);

  check("no page errors", !errors.length, errors.join(" | "));
  await browser.close();
  const prog = Object.fromEntries(Object.entries(progress).map(([k, v]) => [k, { steps: [...v.steps], texts: v.texts }]));
  fs.writeFileSync(path.join(OUT, "page.json"), JSON.stringify({ checks, errors, progress: prog }, null, 1));
  const failed = checks.filter((c) => !c.ok);
  console.log(`${checks.length - failed.length} of ${checks.length} page checks passed`);
  process.exit(failed.length ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
