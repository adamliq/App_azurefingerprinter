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
  check("opens on the overview of the demo run", tiles["Anomalous sessions"] === "72" && tiles["Sessions analysed"] === "129", JSON.stringify(tiles));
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

  {
    // CISA ARTEX indicators: the type filter, the badge, the session block and its rule link
    await page.locator(".fp-seg button", { hasText: /^CISA$/ }).click();
    const n = await page.locator(".fp-table tbody tr.clickable").count();
    const badges = await page.locator(".fp-table tbody .fp-badge.cisa-strong").count();
    check("CISA filter: the planted ARTEX sessions, each with a strong CISA badge", n === 2 && badges === 2, `${n} rows, ${badges} badges`);
    await page.locator(".fp-table tbody tr.clickable").first().click();
    await page.waitForSelector(".fp-cisa");
    const blk = await page.textContent(".fp-cisa");
    const href = await page.getAttribute(".fp-cisa a", "href");
    check("CISA session block: strength, categories, ids, rule source", /CISA strong/.test(blk) && /ua \d+/.test(blk) && /c261455:280@a/.test(blk)
      && /c261455@[0-9a-f]{12}/.test(blk) && /^https:\/\/github\.com\/cisagov\//.test(href || ""), blk.replace(/\s+/g, " ").slice(0, 160));
    check("CISA hits of the run", /CISA ARTEX: \d+ records in 2 sessions \(2 strong/.test(await page.textContent("[data-cisa-run]")));
    await shot("cisa");
    await page.locator(".fp-seg button", { hasText: /^Any type$/ }).click();
    await page.selectOption("select[aria-label='CISA indicators']", "weak");
    check("CISA strength filter (weak: none in the demo)", (await page.locator(".fp-table tbody tr.clickable").count()) === 0);
    await page.selectOption("select[aria-label='CISA indicators']", "any");
  }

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
  check("embedding map", /baseline 710 of 710 · live 129 of 129/.test(await page.textContent("main")));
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
    const card = page.locator(".fp-card", { has: page.locator("h2", { hasText: "CISA ARTEX indicators" }) });
    const t = await card.textContent();
    check("Settings: CISA table card (provenance, sha256, TLP, digest, counts, matching on)", /TLP:CLEAR/.test(t)
      && /96969c4fa87c60628847d2c47c1352b588de9ca61674187b0eff39a9bf7a0767/.test(t) && /c261455@[0-9a-f]{12}/.test(t)
      && /454 · 4 shared-egress addresses/.test(t) && /ip 209/.test(t) && (await card.locator("[data-cisa-enabled]").getAttribute("data-cisa-enabled")) === "on",
      t.replace(/\s+/g, " ").slice(0, 160));
    await card.scrollIntoViewIfNeeded();
    await shot("settings-cisa");
  }
  await shot("settings");
  await page.click("button[title='Toggle light/dark']");
  await page.locator(".fp-card", { has: page.locator("h2", { hasText: "CISA ARTEX indicators" }) }).scrollIntoViewIfNeeded();
  await shot("settings-cisa-dark");
  await tab("Anomalies");
  await page.locator(".fp-seg button", { hasText: /^CISA$/ }).click();
  await page.locator(".fp-table tbody tr.clickable").first().click();
  await page.waitForSelector(".fp-cisa");
  await shot("cisa-dark");
  await page.locator(".fp-seg button", { hasText: /^Any type$/ }).click();
  await tab("Overview");
  await page.waitForTimeout(1000);
  await shot("overview-dark");

  check("no page errors", !errors.length, errors.join(" | "));
  await browser.close();
  const failed = checks.filter((c) => !c.ok).length;
  console.log(`${checks.length - failed} of ${checks.length} demo checks passed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
