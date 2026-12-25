// Open the static demo (docs/, as GitHub Pages serves it) in headless Chromium and check every tab.
//   python3 -m http.server -d docs 8765 &   URL=http://localhost:8765/ OUT=shots node splunk/ui/test/demo_site.cjs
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
  {
    // Splunk ES context: the demo has no Splunk, so the session panel says so for every source
    const es = page.locator("[data-testid=es-ctx-demo]");
    await es.waitFor({ timeout: 10000 });
    const states = await es.locator("[data-es-source]").evaluateAll((ls) => ls.map((l) => `${l.dataset.esSource}:${l.dataset.status}`));
    const txt = await es.textContent();
    check("ES context in the session panel: not available in the demo", states.length === 4 && states.every((x) => x.endsWith(":not_available"))
      && /not available in the demo/.test(txt) && !/\b0 notables\b/.test(txt), states.join(", "));
    check("no ES context column in the demo", !(await page.locator(".fp-table th", { hasText: "ES context" }).count()));
    await es.scrollIntoViewIfNeeded();
    await page.locator(".fp-tile, .fp-sig").first().count();
    await page.screenshot({ path: path.join(OUT, "es-context-panel.png"), clip: await es.boundingBox().then((b) => ({ x: Math.max(0, b.x - 12), y: Math.max(0, b.y - 12), width: b.width + 24, height: b.height + 24 })) });
  }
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
  await tab("Settings");
  {
    const card = page.locator("[data-testid=es-settings]");
    await card.waitFor({ timeout: 10000 });
    const t = await card.textContent();
    check("ES context settings card: not available in the demo, everything off", /not available in the demo/.test(t)
      && !(await page.isChecked("[data-testid=es-enabled]")) && await page.isDisabled("[data-testid=es-enabled]") && !(await card.locator("[data-testid=es-save]").count()), t.slice(0, 80));
    await card.scrollIntoViewIfNeeded();
    await shot("es-settings");
    await page.click("button[title='Toggle light/dark']");
    await page.waitForTimeout(300);
    await shot("es-settings-dark");
    await page.click("button[title='Toggle light/dark']");
    await page.evaluate(() => window.scrollTo(0, 0));
  }
  await shot("settings");
  await page.click("button[title='Toggle light/dark']");
  await tab("Overview");
  await page.waitForTimeout(1000);
  await shot("overview-dark");

  check("no page errors", !errors.length, errors.join(" | "));
  await browser.close();
  const failed = checks.filter((c) => !c.ok).length;
  console.log(`${checks.length - failed} of ${checks.length} demo checks passed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
