// Open the static demo (docs/, as GitHub Pages serves it) in headless Chromium and check every tab.
//   python3 -m http.server -d docs 8765 &   URL=http://localhost:8765/ OUT=shots node splunk/ui/test/demo_site.cjs
// UI_REPORT=<file from `entraprint detect --ui-report`> also opens a CLI-written report.
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const URL = process.env.URL || "http://localhost:8765/";
const OUT = process.env.OUT || "demo-shots";
fs.mkdirSync(OUT, { recursive: true });
const checks = [];
const check = (name, ok, detail = "") => { checks.push({ name, ok: !!ok }); console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` - ${detail}` : ""}`); };

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: Number(process.env.SCALE || 1), acceptDownloads: true });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("requestfailed", (r) => errors.push(`request failed: ${r.url()}`));
  const shot = (n) => page.screenshot({ path: path.join(OUT, `${n}.png`) });
  const tab = (n) => page.getByRole("tab", { name: new RegExp(`^${n}`) }).click();
  const idle = () => page.waitForFunction(() => !document.querySelector(".fp-progress"), null, { timeout: 120000 });

  await page.goto(URL);
  await page.waitForSelector(".fp-tiles", { timeout: 60000 });
  const tiles = await page.$$eval(".fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
  check("opens on the overview of the demo run", tiles["Anomalous sessions"] === "70" && tiles["Sessions analysed"] === "127", JSON.stringify(tiles));
  check("demo pill", /demo\s*synthetic tenant/.test(await page.textContent(".fp-pills")));
  await page.waitForTimeout(1000);
  check("overview charts", (await page.$$("main canvas")).length >= 4);
  await shot("overview");

  await tab("Anomalies");
  await page.locator(".fp-table tbody tr.clickable").first().click();
  await page.waitForSelector("text=Triage (heuristic)");
  check("anomaly detail", /Same identity/.test(await page.textContent("main")));
  await shot("anomalies");
  const nb = page.locator(".fp-nb .fp-link").first();
  const id = await nb.textContent();
  await nb.click();
  await page.waitForSelector("text=baseline (search head)");
  check("baseline neighbour", (await page.textContent("main")).includes(id), id);

  await tab("Identity graph");
  await idle();
  await page.waitForSelector(".fp-graph canvas");
  await page.waitForTimeout(1500);
  check("identity graph", /identities · .* sessions/.test(await page.textContent("main")));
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


  await tab("Embedding map");
  await idle();
  check("embedding map", /baseline 710 of 710 · live 127 of 127/.test(await page.textContent("main")));
  await page.getByRole("button", { name: "UMAP" }).click();
  await idle();
  await page.waitForTimeout(800);
  await shot("map");

  await tab("Vector DB");
  await page.waitForSelector("text=Non-zeros / vector");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await page.waitForSelector("text=hits from");
  check("query by example", /^10 hits from 710 vectors/.test((await page.textContent("text=hits from")).trim()));
  await page.getByRole("button", { name: "Run tuning" }).click();
  check("tuning", /Suggested OUTLIER\s*0\.8198/.test(await page.textContent("main")));
  await shot("vdb");

  await tab("Data & baseline");
  await page.waitForSelector("text=Copy alert SPL");
  check("demo explained", /About this demo/.test(await page.textContent("main")));
  await shot("data");

  // export and import (Data > Export and import; src/app/transfer.js)
  {
    const card = page.locator(".fp-card", { has: page.locator("[data-testid=export-card]") });
    await card.scrollIntoViewIfNeeded();
    await shot("data-export");
    const save = async (button, name) => {
      const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 60000 }), card.getByRole("button", { name: button, exact: true }).click()]);
      const file = path.join(OUT, name || dl.suggestedFilename());
      await dl.saveAs(file);
      return { file, name: dl.suggestedFilename(), text: fs.readFileSync(file, "utf8") };
    };
    const rep = await save("Report JSON");
    const doc = JSON.parse(rep.text);
    check("export the run as Report JSON (versioned, with run.x blocks)", doc.format === "entraprint-run" && doc.version === 1 && /^\d+\.\d+\.\d+/.test(doc.engine)
      && doc.exported_at && doc.run.results.length === 127 && doc.run.meta.baseline === "default" && typeof doc.run.blocks === "object" && /^entraprint-run-default-\d{12}\.json$/.test(rep.name)
      && doc.run.meta.engine && doc.run.meta.score_distribution, // the _run row as the engine sent it, not rebuilt
      `${rep.name} ${(rep.text.length / 1048576).toFixed(1)} MB, ${doc.run.results.length} sessions, blocks [${Object.keys(doc.run.blocks)}]`);
    const jl = await save("Results JSONL");
    const lines = jl.text.trim().split("\n");
    check("export Results JSONL (one session per line)", lines.length === 127 && JSON.parse(lines[0]).session_id, `${lines.length} lines`);
    const csv = await save("CSV");
    const rows = csv.text.trim().split("\r\n");
    check("export CSV (one row per session, key columns)", rows.length === 128 && rows[0].startsWith("start,end,identity,display,kind,types,verdict,risk,nn_score") && rows[0].includes(",summary,") && rows[0].includes(",attack_techniques,") && rows[0].includes(",ips,"), rows[0]);
    const bl = JSON.parse((await save("Baseline JSON")).text);
    check("export the baseline (info and sessions)", bl.format === "entraprint-baseline" && bl.info.sessions === 710 && bl.sessions.length === 710, `${bl.sessions.length} sessions`);
    const cf = await save("Config JSON");
    const cfg = JSON.parse(cf.text);
    check("export the configuration", cfg.format === "entraprint-config" && typeof cfg.cfg.outlier_threshold === "number" && cfg.page.detectEarliest !== undefined, cf.name);

    // a bad file is refused with the reason
    const bad = path.join(OUT, "bad-report.json");
    fs.writeFileSync(bad, JSON.stringify({ ...doc, version: 2 }));
    await page.setInputFiles("[data-testid=import-file]", bad);
    await page.waitForSelector(".fp-toast.error", { timeout: 10000 });
    check("an unreadable report is refused with the reason", /newer entraprint \(format version 2\)/.test(await page.textContent(".fp-toasts")));

    // reopen the exported report, read-only, with a banner on every tab
    await page.setInputFiles("[data-testid=import-file]", rep.file);
    await page.waitForSelector("[data-testid=import-banner]", { timeout: 30000 });
    await page.waitForSelector(".fp-tiles");
    const t2 = await page.$$eval(".fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
    const banner = await page.textContent("[data-testid=import-banner]");
    check("import a Report JSON: it opens read-only with a banner", t2["Anomalous sessions"] === "70" && t2["Sessions analysed"] === "127"
      && banner.includes(`Imported report (read-only): ${rep.name}, analysed`) && /baseline\s*default/.test(banner), banner.replace(/\s+/g, " ").slice(0, 140));
    await shot("import-banner");
    await tab("Anomalies");
    const onAnomalies = await page.$("[data-testid=import-banner]");
    await page.locator(".fp-table tbody tr.clickable").first().click();
    await page.waitForSelector("text=Triage (heuristic)");
    await tab("IP scan");
    const onIpScan = await page.$("[data-testid=import-banner]"); // the demo has no Scan IP button (page.cjs checks it in Splunk)
    await tab("Data & baseline");
    const tuneOff = await page.getByRole("button", { name: "Auto-tune from baseline" }).isDisabled();
    check("the banner is on every tab, and actions that need Splunk are off", !!onAnomalies && !!onIpScan && tuneOff, `tune off ${tuneOff}`);

    // a config JSON: the diff, then only the safe keys
    const cfgFile = path.join(OUT, "config-import.json");
    fs.writeFileSync(cfgFile, JSON.stringify({ ...cfg, cfg: { ...cfg.cfg, outlier_threshold: 0.85, idle_gap: 3600 }, page: { ...cfg.page, detectEarliest: "-7d@d", baseSearch: "index=other" } }));
    await page.setInputFiles("[data-testid=import-file]", cfgFile);
    await page.waitForSelector("[data-testid=config-diff]");
    const diff = await page.textContent("[data-testid=config-diff]");
    const applyBtn = page.getByRole("button", { name: /^Apply \d+ setting/ });
    check("import a config JSON shows the diff, with what is not applied and why", /outlier_threshold/.test(diff) && /static demo cannot save thresholds/.test(diff)
      && /idle_gap[^]*fixed when the baseline is built/.test(diff) && /SPL from a file is never saved/.test(diff) && (await applyBtn.textContent()).includes("Apply 1 setting"), diff.replace(/\s+/g, " ").slice(0, 200));
    const asis = await page.$$eval("[data-testid=config-diff] h3 .fp-asis", (els) => els.map((e) => [e.textContent, getComputedStyle(e).textTransform]));
    check("the config diff shows the file and baseline names as they are", asis.length === 2 && asis.every(([, t]) => t === "none") && asis[0][0] === "config-import.json", JSON.stringify(asis));
    await page.locator("[data-testid=config-diff]").scrollIntoViewIfNeeded();
    await shot("config-diff");
    await applyBtn.click();
    await page.waitForSelector("text=Applied detectEarliest");
    check("apply only the safe keys (page time range)", await page.evaluate(() => JSON.parse(localStorage.getItem("entraprint:prefs")).detectEarliest === "-7d@d"));

    // a report written by the CLI (entraprint detect --ui-report FILE) opens the same way
    if (process.env.UI_REPORT) {
      await page.setInputFiles("[data-testid=import-file]", process.env.UI_REPORT);
      await page.waitForFunction(() => /written by the entraprint CLI/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
      const t3 = await page.$$eval(".fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
      check("a CLI report (detect --ui-report) opens read-only", t3["Sessions analysed"] === "127", JSON.stringify(t3));
      await tab("Data & baseline");
    }

    // leave the imported report: the demo run is back
    await page.getByRole("button", { name: "Leave imported report" }).click();
    await page.waitForFunction(() => !document.querySelector("[data-testid=import-banner]"));
    check("leave the imported report", !(await page.getByRole("button", { name: "Auto-tune from baseline" }).isDisabled()));

    // the Anomalies tab's CSV holds the rows its table shows, filters applied
    await tab("Anomalies");
    await page.locator(".fp-seg button", { hasText: "CLUSTER" }).first().click();
    const shown = await page.$$eval(".fp-table tbody tr.clickable", (trs) => trs.length);
    const [adl] = await Promise.all([page.waitForEvent("download", { timeout: 60000 }), page.getByRole("button", { name: "Export CSV" }).click()]);
    const afile = path.join(OUT, adl.suggestedFilename());
    await adl.saveAs(afile);
    const arows = fs.readFileSync(afile, "utf8").trim().split("\r\n").slice(1);
    check("Anomalies > Export CSV holds the filtered table's rows", arows.length === shown && shown > 0 && arows.every((r) => r.includes("CLUSTER")) && /filtered\.csv$/.test(afile), `${arows.length} rows, ${shown} shown`);
    await page.locator(".fp-seg button", { hasText: "Any type" }).first().click();
    await tab("Data & baseline");
  }
  await tab("Settings");
  await shot("settings");
  await page.click("button[title='Toggle light/dark']");
  await tab("Overview");
  await page.waitForTimeout(1000);
  await shot("overview-dark");
  {
    // the export card and the import banner in the dark theme
    await tab("Data & baseline");
    const card = page.locator(".fp-card", { has: page.locator("[data-testid=export-card]") });
    const rep = path.join(OUT, fs.readdirSync(OUT).find((f) => /^entraprint-run-default-\d{12}\.json$/.test(f)));
    await page.setInputFiles("[data-testid=import-file]", rep);
    await page.waitForSelector("[data-testid=import-banner]");
    await page.waitForTimeout(800);
    await shot("import-banner-dark");
    await tab("Data & baseline");
    await card.scrollIntoViewIfNeeded();
    await shot("data-export-dark");
    await page.getByRole("button", { name: "Leave imported report" }).click();
    await page.waitForFunction(() => !document.querySelector("[data-testid=import-banner]"));
  }

  check("no page errors", !errors.length, errors.join(" | "));
  await browser.close();
  const failed = checks.filter((c) => !c.ok).length;
  console.log(`${checks.length - failed} of ${checks.length} demo checks passed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
