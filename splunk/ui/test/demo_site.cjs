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

  {
    // filter presets, Dim mode, the filters panel, the Table view and its CSV
    const status = () => page.textContent(".fp-gf-status");
    const nums = (t) => (t.match(/[\d,]+/g) || []).map((x) => Number(x.replace(/,/g, "")));
    await page.locator("[data-preset=malicious]").click();
    await page.waitForTimeout(600); await idle();
    const hid = await status();
    const [hn, , hm, hs] = nums(hid);
    check("graph preset Likely malicious (Hide draws only the matching sessions)", /^Showing [\d,]+ nodes and [\d,]+ links · [\d,]+ of [\d,]+ sessions match/.test(hid) && hm > 0 && hm < hs
      && (await page.getAttribute("[data-preset=malicious]", "aria-pressed")) === "true", hid);
    await page.locator(".fp-gf-bar").getByRole("button", { name: "Dim", exact: true }).click();
    await page.waitForTimeout(800); await idle();
    await page.waitForTimeout(1200);
    const dimmed = await status();
    const d = nums(dimmed);
    check("graph Dim keeps every node: Highlighting N of M nodes and K of L links · X of Y sessions match",
      /^Highlighting [\d,]+ of [\d,]+ nodes and [\d,]+ of [\d,]+ links · [\d,]+ of [\d,]+ sessions match/.test(dimmed) && d[0] === hn && d[1] > d[0] && d[2] < d[3] && d[4] === hm && d[5] > d[4], dimmed);
    await shot("graph-dim");
    const before = fs.readFileSync(path.join(OUT, "graph-export.png"));
    await page.getByRole("button", { name: "Export image" }).click();
    const dlg = page.locator(".fp-graph-export");
    await dlg.getByRole("button", { name: "2×" }).click();
    const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 120000 }), dlg.getByRole("button", { name: "Download" }).click()]);
    const file = path.join(OUT, "graph-export-dim.png");
    await dl.saveAs(file);
    const png = fs.readFileSync(file);
    check("graph image export in Dim mode (dimmed nodes, status in the caption)", png.slice(1, 4).toString() === "PNG" && !png.equals(before) && png.readUInt32BE(20) > before.readUInt32BE(20), `${png.readUInt32BE(16)} × ${png.readUInt32BE(20)} px`);
    const toggle = page.locator(".fp-gf-bar").getByRole("button", { name: /^. Filters \(\d+ active\)$/ });
    const tl = await toggle.textContent();
    await toggle.click();
    const panelText = await page.textContent(".fp-graph-filters");
    const opts = await page.$$eval(".fp-graph-filters select[aria-label=Sessions] option", (os) => os.map((o) => o.textContent));
    check("graph Filters (1 active) panel with per-option counts", /Filters \(1 active\)/.test(tl) && /OUTLIER \(\d+\)/.test(opts.join("|")) && /likely malicious \(\d+\)/.test(panelText) && /users \(\d+\)/.test(panelText), `${tl} | ${opts.join("|")}`);
    await shot("graph-filters");
    await toggle.click();
    await page.getByRole("button", { name: "Table", exact: true }).click();
    await page.waitForSelector("[data-testid=graph-table] .fp-table tbody tr");
    const rowsN = await page.$$eval("[data-testid=graph-table] .fp-table tbody tr", (r) => r.length);
    const sessRow = await page.textContent("[data-testid=graph-table] .fp-table tbody");
    check("graph Table view lists the highlighted nodes (kind, label, session type, verdict, risk, start, links)", rowsN === d[0] && /Likely malicious/.test(sessRow)
      && (await page.$$eval("[data-testid=graph-table] thead th", (t) => t.map((x) => x.textContent.replace(/[ ▲▼]+$/, "")).join("|"))).startsWith("Kind|Label|Identity kind|Session type|Verdict|Risk|Start (UTC)|Links"), `${rowsN} rows, ${d[0]} highlighted`);
    await shot("graph-table");
    {
      // sorting covers every row (before the 2,000-row cap); only session rows are clickable / focusable
      const tbl = page.locator("[data-testid=graph-table]");
      await tbl.locator("thead th", { hasText: /^Risk/ }).click();
      const first = await tbl.locator(".fp-table tbody tr").first().locator("td").allTextContents();
      const risks = await tbl.locator(".fp-table tbody tr td:nth-child(6)").allTextContents();
      const maxRisk = Math.max(...risks.map((x) => Number(x) || 0));
      const focusable = await tbl.locator(".fp-table tbody tr[tabindex]").count();
      const sessions = await tbl.locator(".fp-table tbody tr", { hasText: /^session/ }).count();
      const named = await page.getByRole("group", { name: "Filtered-out nodes" }).count();
      check("graph Table sorts by risk; only session rows are focusable; labelled switches", first[0] === "session" && Number(first[5]) === maxRisk && maxRisk > 0
        && focusable === sessions && sessions > 0 && focusable < rowsN && named === 1, `first ${first[0]} risk ${first[5]} (max ${maxRisk}), ${focusable} focusable of ${rowsN}, ${sessions} sessions`);
    }
    await page.locator("[data-testid=graph-table]").getByRole("button", { name: "Links", exact: true }).click();
    const linksN = await page.$$eval("[data-testid=graph-table] .fp-table tbody tr", (r) => r.length);
    const [csvDl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download CSV" }).click()]);
    const csvFile = path.join(OUT, "graph-links.csv");
    await csvDl.saveAs(csvFile);
    const lines = fs.readFileSync(csvFile, "utf8").trim().split(/\r\n/);
    check("graph Table Links and CSV download", linksN === d[2] && lines.length === linksN + 1 && lines[0].startsWith("From,From kind,Link,To,To kind,Sign-ins,Failed"), `${linksN} links, ${lines.length} CSV lines, ${csvDl.suggestedFilename()}`);
    await page.getByRole("button", { name: "Graph", exact: true }).click();
    await page.locator("[data-preset=clear]").click();
    await page.locator(".fp-gf-bar").getByRole("button", { name: "Hide", exact: true }).click();
    await page.waitForTimeout(600); await idle();
    const cleared = nums(await status());
    check("graph presets clear", cleared[2] === cleared[3] && (await page.getAttribute("[data-preset=malicious]", "aria-pressed")) === "false", await status());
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
  await shot("settings");
  await page.click("button[title='Toggle light/dark']");
  await tab("Overview");
  await page.waitForTimeout(1000);
  await shot("overview-dark");
  await tab("Identity graph");
  await idle();
  await page.waitForSelector(".fp-graph canvas");
  await page.locator("[data-preset=suspicious]").click();
  await page.locator(".fp-gf-bar").getByRole("button", { name: "Dim", exact: true }).click();
  await page.waitForTimeout(800); await idle();
  await page.waitForTimeout(1200);
  check("graph Dim in the dark theme", /^Highlighting /.test(await page.textContent(".fp-gf-status")), await page.textContent(".fp-gf-status"));
  await shot("graph-dim-dark");
  await page.getByRole("button", { name: "Table", exact: true }).click();
  await page.waitForSelector("[data-testid=graph-table] .fp-table tbody tr");
  await shot("graph-table-dark");

  check("no page errors", !errors.length, errors.join(" | "));
  await browser.close();
  const failed = checks.filter((c) => !c.ok).length;
  console.log(`${checks.length - failed} of ${checks.length} demo checks passed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
