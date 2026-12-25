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
    // the header search box: "/" focuses it, Enter searches the open run, Escape clears
    await page.locator("main").click({ position: { x: 5, y: 5 } });
    await page.keyboard.press("/");
    check("search box: / focuses it", await page.evaluate(() => document.activeElement?.dataset?.testid === "search-box"));
    await page.keyboard.type("192.0.2.140");
    await page.keyboard.press("Enter");
    await page.waitForSelector("[data-testid=search-view]");
    const total = Number(await page.getAttribute("[data-search-total]", "data-search-total"));
    const main = (await page.textContent("main")).replace(/\s+/g, " ");
    check("search an address: its sessions with verdicts, and its /24", total >= 5 && /Likely malicious/.test(main) && /Same \/24: 192\.0\.2\.0\/24/.test(main)
      && (await page.evaluate(() => location.hash)) === "#search?q=192.0.2.140", `${total} sessions`);
    await page.waitForSelector("text=Triage (heuristic)");
    check("search: a result opens in the session panel", /Key signals/.test(await page.textContent("main")));
    await shot("search");
    // a range lists each address seen in it
    await page.fill("[data-testid=search-box]", "192.0.2.160/30");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("text=Search: 192.0.2.160/30");
    const rangeTotal = Number(await page.getAttribute("[data-search-total]", "data-search-total"));
    check("search a CIDR range", rangeTotal >= 4 && /Addresses of the range in the run \(4\)/.test(await page.textContent("main")), `${rangeTotal} sessions`);
    // an identity by display name, and a service principal by part of its id
    await page.fill("[data-testid=search-box]", "jane.citizen");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("text=Search: jane.citizen");
    check("search an identity", Number(await page.getAttribute("[data-search-total]", "data-search-total")) >= 1 && /UPN/.test(await page.textContent("main")));
    await page.fill("[data-testid=search-box]", "Key Vault");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("text=Search: Key Vault");
    check("search an application", Number(await page.getAttribute("[data-search-total]", "data-search-total")) >= 1 && /application|resource/.test(await page.textContent("main")));
    // a bad range is refused inline, and Escape clears the box
    await page.fill("[data-testid=search-box]", "10.0.0.0/4");
    await page.press("[data-testid=search-box]", "Enter");
    check("search: a too-broad range is refused inline", /too broad/.test(await page.textContent("[data-testid=search-box-error]")));
    await page.press("[data-testid=search-box]", "Escape");
    check("search: Escape clears", (await page.inputValue("[data-testid=search-box]")) === "");
    // show in graph: the graph opens filtered on the address
    await page.fill("[data-testid=search-box]", "192.0.2.140");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("text=Search: 192.0.2.140");
    await page.getByRole("button", { name: "Show in graph" }).click();
    await idle();
    await page.waitForSelector(".fp-graph canvas");
    const gtext = await page.inputValue("input[placeholder='e.g. 192.0.2. or Graph']").catch(() => "");
    check("search: show in graph (text filter)", gtext === "192.0.2.140", gtext);
    // scan this IP: the IP scan tab, filled in; the demo answers the scans it holds
    await page.fill("[data-testid=search-box]", "192.0.2.140");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("text=Search: 192.0.2.140");
    await page.getByRole("button", { name: "Scan this IP" }).click();
    check("search: scan this IP opens the IP scan tab filled in", (await page.inputValue("[data-testid=ipscan-input]")) === "192.0.2.140");
    await page.fill("[data-testid=ipscan-input]", "192.0.2.140, 10.0.0.0/8");
    check("IP scan: a too-broad range is refused", /too broad/.test(await page.textContent("[data-testid=ipscan-error]")));
    const demoList = await page.locator("[data-testid=demo-scans] li").allTextContents();
    check("IP scan: the demo lists its scans one per line, each with or without the baseline",
      demoList.length === 3 && demoList.every((t) => /(with the baseline|without a baseline)$/.test(t.trim())) && demoList[0].startsWith("192.0.2.140, 192.0.2.160/30"), demoList.join(" | "));
    await page.fill("[data-testid=ipscan-input]", "192.0.2.140, 192.0.2.160/30");
    await page.getByRole("button", { name: "Scan IP" }).click();
    await idle();
    await page.waitForSelector("text=Per target");
    const ipv = await page.getAttribute("[data-ipverdict]", "data-ipverdict");
    const banner = (await page.textContent("[data-testid=target-banner]")).replace(/\s+/g, " ");
    const perTarget = await page.locator(".fp-card:has-text('Per target') .fp-table").first().locator("tbody tr").count();
    check("IP scan of several targets: combined verdict, banner, a row per target and per address",
      ipv === "likely_malicious" && /Targeted scan: 192\.0\.2\.140, 192\.0\.2\.160\/30/.test(banner) && perTarget === 2 && /Addresses seen \(5\)/.test(await page.textContent("main")), `${ipv}, ${perTarget} targets | ${banner.slice(0, 120)}`);
    await page.locator(".fp-table tbody tr.clickable").first().click();
    check("IP scan of several targets: session detail lists the sign-ins from them", /Sign-ins from/.test(await page.textContent(".fp-ipsession"))
      && !/Only in the session's longer edge list/.test(await page.textContent(".fp-ipsession")));
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("ipscan-multi");
    await page.getByRole("button", { name: "Open in Overview & Anomalies" }).click();
    await idle();
    await page.waitForSelector(".fp-tiles");
    check("the scan opened as the run keeps the targeted-scan banner", await page.isVisible("[data-testid=target-banner]"));
    // without a baseline: the banner says what is not available
    await tab("IP scan");
    await page.fill("[data-testid=ipscan-input]", "192.0.2.160/30");
    await page.getByLabel("without a baseline").check();
    await page.getByRole("button", { name: "Scan IP" }).click();
    await idle();
    await page.waitForSelector("[data-testid=target-banner-nobaseline]");
    check("IP scan of a range without a baseline", /No baseline/.test(await page.textContent("[data-testid=target-banner]")) && (await page.getAttribute("[data-ipverdict]", "data-ipverdict")) !== null);
    // back to the demo run for the rest
    await tab("Data & baseline");
    await page.goto(URL);
    await page.waitForSelector(".fp-tiles", { timeout: 60000 });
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
  await page.fill("[data-testid=search-box]", "192.0.2.160/30");
  await page.press("[data-testid=search-box]", "Enter");
  await page.waitForSelector("[data-testid=search-view]");
  await page.waitForTimeout(500);
  await shot("search-dark");

  check("no page errors", !errors.length, errors.join(" | "));
  await browser.close();
  const failed = checks.filter((c) => !c.ok).length;
  console.log(`${checks.length - failed} of ${checks.length} demo checks passed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
