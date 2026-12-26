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
// the demo tenant's sizes (entraprint/synth.py, synth_kv.py, synth_st.py): live sessions and baseline sessions. The
// Key Vault context workload (mi-func-reports, synth_kv.reports_day) added one live and ten baseline sessions (149,
// 835 before); the Azure Storage workloads and attacks (synth_st.py) the rest: 18 live and 91 baseline sessions of
// keys, SAS, local users and anonymous callers with no sign-in (150, 845 before)
const LIVE_N = 168, BASE_N = 936;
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
  check("opens on the overview of the demo run", tiles["Anomalous sessions"] === "91" && tiles["Sessions analysed"] === String(LIVE_N), JSON.stringify(tiles));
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

  // known-pattern library (entraprint/patternrun.py): the anomaly's panel lists its matches
  await tab("Anomalies");
  // the riskiest anomaly with a known-pattern match (storage credential sessions have no pattern in the library)
  await page.locator(".fp-table tbody tr.clickable").filter({ has: page.locator("[data-testid=anomaly-pattern]") }).first().click();
  await page.waitForSelector("[data-testid=session-patterns]");
  check("anomaly panel shows its known patterns", (await page.locator("[data-testid=session-patterns] .fp-pattern").count()) >= 1
    && /\+|−/.test(await page.evaluate(() => getComputedStyle(document.querySelector(".fp-evidence li"), "::before").content)));
  // the best pattern is a second line under the top signal, and the table still fits its card
  const atab = await page.evaluate(() => {
    const w = document.querySelector(".fp-table-wrap");
    return { lines: document.querySelectorAll("[data-testid=anomaly-pattern]").length, fits: w.scrollWidth <= w.clientWidth + 1,
             missing: [...document.querySelectorAll("[data-testid=session-patterns] .fp-evidence li.missing")].map((li) => li.textContent) };
  });
  check("anomalies table names the best pattern and fits", atab.lines >= 10 && atab.fits, `${atab.lines} lines, fits ${atab.fits}`);
  check("missing evidence states the threshold, not a contradiction", atab.missing.every((t) => !/^not: /.test(t)), atab.missing.slice(0, 2).join(" | "));
  await tab("Patterns");
  await page.waitForSelector("[data-testid=pattern-library] tbody tr");
  const lib = await page.$$eval("[data-testid=pattern-library] tbody tr", (rs) => rs.map((r) => [...r.querySelectorAll("td")].map((td) => td.textContent.trim())));
  const row = (name) => lib.find((r) => r[0].startsWith(name)) || [];
  check("patterns tab lists the library with counts", lib.length >= 18 && lib.length <= 80 && Number(row("Password spray")[2]) > 0
    && Number(row("Spray over residential proxies")[2]) === 12 && Number(row("Device-code phishing")[2]) >= 1 && /T1528/.test(row("Device-code phishing")[6]),
    `${lib.length} patterns; spray ${row("Password spray").slice(2, 6).join("/")}`);
  check("library has attack and benign families", lib.some((r) => r[1] === "attack") && lib.some((r) => r[1] === "benign"));
  await page.locator("[data-testid=pattern-library] tbody tr", { hasText: "Device-code phishing" }).click();
  await page.waitForSelector("[data-testid=pattern-definition]");
  const ps = page.locator("[data-testid=pattern-sessions] tbody tr.clickable");
  check("a pattern lists its sessions", (await ps.count()) >= 1 && /Ruby Kelly/.test(await page.textContent("[data-testid=pattern-sessions]")));
  await ps.filter({ hasText: "Ruby Kelly" }).first().click();
  await page.waitForSelector("main [data-testid=session-patterns] [data-pattern=device_code_phishing]");
  check("opening one shows the session panel with the pattern's evidence",
    /redeemed from a new IP/.test(await page.textContent("[data-pattern=device_code_phishing]")) && /Triage \(heuristic\)/.test(await page.textContent("main")));
  check("the analyst names the pattern", /Known pattern: Device-code phishing/.test(await page.textContent("main")));
  await page.locator("main .fp-seg button", { hasText: "Benign" }).click();
  check("family filter", (await page.$$eval("[data-testid=pattern-library] tbody tr", (rs) => rs.every((r) => /benign/.test(r.textContent)))));
  await page.locator("main .fp-seg button", { hasText: "All" }).click();
  await shot("patterns");
  // archetypes (entraprint/archetypes.py): the Patterns tab's Emerging, Vanished and Drift sections
  {
    await page.waitForSelector("[data-testid=archetypes-emerging] tbody tr");
    const em = await page.$$eval("[data-testid=archetypes-emerging] tbody tr", (rs) => rs.map((r) => [...r.querySelectorAll("td")].map((td) => td.textContent.trim())));
    check("emerging archetypes: new groups with label, sessions, share and nearest pattern",
      em.length >= 3 && em.every((r) => /new behaviour|grown/.test(r[1])) && em.some((r) => /^N1 /.test(r[0]) && Number(r[2]) >= 3 && /→/.test(r[5]) && /spray/i.test(r[6])),
      JSON.stringify(em[0]));
    check("vanished section shows its table or why it is empty", (await page.locator("[data-testid=archetypes-vanished], [data-testid=archetypes-vanished-empty]").count()) === 1);
    check("drift section lists the measured archetypes", (await page.locator("[data-testid=archetypes-drift] tbody tr").count()) >= 1);
    await page.locator("[data-testid=archetypes-emerging] tbody tr", { hasText: "N1 " }).click();
    await page.waitForSelector("[data-testid=archetype-detail]");
    const ns = await page.locator("[data-testid=archetype-sessions] tbody tr.clickable").count();
    check("an archetype lists its sessions and its top features", ns >= 3 && (await page.locator("[data-testid=archetype-features] tbody tr").count()) >= 3
      && /Nearest pattern/.test(await page.textContent("[data-testid=archetype-detail]")), `${ns} sessions`);
    // crosslinks.js: the archetype names the campaigns its sessions are in
    const ac = page.locator("section[data-section=emerging] [data-testid=archetype-campaigns]");
    check("an emerging archetype names the campaigns that share its sessions", (await ac.count()) === 1 && /K-[0-9A-F]{8}/.test(await ac.textContent()),
      (await ac.count()) ? await ac.textContent() : "none");
    await page.locator("[data-testid=archetype-sessions] tbody tr.clickable").first().click();
    const sa = "section[data-section=emerging] [data-testid=session-archetype]";
    await page.waitForSelector(sa);
    check("the session panel shows the archetype", /^N1 .*emerging/.test(await page.textContent(sa)), await page.textContent(sa));
    // the archetype in a session panel opens it in the Patterns tab (here from Search)
    {
      const n1sid = await page.evaluate(async () => {
        const d = await (await fetch("demo/data.json")).json();
        const r = d.run.find((x) => x.archetype?.id === "N1");
        return r ? r.session_id : null;
      });
      if (n1sid) {
        await page.fill("[data-testid=search-box]", n1sid);
        await page.press("[data-testid=search-box]", "Enter");
        const link = page.locator("[data-testid=search-view] [data-testid=session-archetype-link]");
        await link.waitFor();
        await link.click();
        await page.waitForSelector("section[data-section=emerging] [data-testid=archetype-detail]");
        await page.waitForTimeout(500);
        const top = await page.locator("section[data-section=emerging]").evaluate((e) => e.getBoundingClientRect().top);
        check("the session panel's archetype opens it in the Patterns tab, scrolled to its section",
          /Patterns/.test(await page.textContent("[role=tab][aria-selected=true]"))
          && /^N1 /.test(await page.textContent("[data-testid=archetypes-emerging] tbody tr[aria-selected=true]")) && top >= 0 && top < 200, `section top ${top}`);
      } else check("the session panel's archetype opens it in the Patterns tab, scrolled to its section", false, "no N1 session in the demo's run rows");
      await tab("Patterns");
      await page.locator("[data-testid=archetypes-emerging] tbody tr", { hasText: "N1 " }).click();
      await page.locator("[data-testid=archetype-sessions] tbody tr.clickable").first().click();
      await page.waitForSelector(sa);
    }
    await page.locator("section[data-section=emerging]").scrollIntoViewIfNeeded();
    await shot("archetypes-emerging");
    await page.locator("[data-testid=archetypes-drift] tbody tr").first().click();
    await page.waitForSelector("[data-testid=archetype-moved] tbody tr");
    check("drift shows the centre similarity and the features that moved", (await page.locator("[data-testid=archetype-moved] tbody tr").count()) >= 1
      && /Centre similarity/.test(await page.textContent("section[data-section=drift]")));
    await page.locator("section[data-section=drift]").scrollIntoViewIfNeeded();
    await shot("archetypes-drift");
    await page.locator("[data-testid=archetypes-emerging] tbody tr", { hasText: "N1 " }).click();
    await page.locator("section[data-section=emerging] [data-testid=archetype-graph]").click();
    await page.waitForSelector("select[aria-label=Archetype]");
    await idle();
    await page.waitForTimeout(800);
    const gs = await page.textContent(".fp-gf-status").catch(() => "");
    check("Show in graph narrows the graph to the archetype's sessions", (await page.inputValue("select[aria-label=Archetype]")) === "N1"
      && new RegExp(`\\b${em.find((r) => /^N1 /.test(r[0]))[2]} of ${LIVE_N} sessions match`).test(gs), gs);
    await shot("archetypes-graph");
    await tab("Patterns");
  }
  await tab("Anomalies");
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

  {
    // two-axis classification (entraprint/classify.py): the Overview's matrix, a cell filters Anomalies
    // (kept in the URL), the two-part chip in a table that still fits, the session panel's explanation
    await tab("Overview");
    const mx = page.locator("[data-testid=class-matrix]");
    await mx.waitFor({ timeout: 10000 });
    const cellN = async (k) => Number((await mx.locator(`[data-cell='${k}']`).textContent().catch(() => "0")).replace(/,/g, ""));
    const attempted = await cellN("attack/attempted"), acted = await cellN("attack/acted");
    const rowsTxt = await mx.locator("tbody tr").allTextContents();
    check("class matrix on the Overview: attacks attempted and acted, benign look-alikes unusual", attempted >= 30 && acted >= 5
      && /Benign, unusual/.test(rowsTxt.join(" ")), `attack/attempted ${attempted}, attack/acted ${acted}`);
    await mx.scrollIntoViewIfNeeded();
    const mcard = page.locator(".fp-card", { has: mx });
    await mcard.screenshot({ path: path.join(OUT, "classes-matrix.png") });
    await mx.locator("[data-cell='attack/acted']").click();
    await page.waitForSelector("[data-testid=class-filter]");
    const anRows = () => page.locator("main .fp-grid.split .fp-table tbody tr.clickable");
    const chips = async () => page.$$eval("main .fp-grid.split .fp-table tbody [data-testid=class-chip]", (cs) => cs.map((c) => `${c.dataset.intent}/${c.dataset.outcome}`));
    let ch = await chips();
    check("a matrix cell filters Anomalies to that class, in the URL", (await anRows().count()) === acted && ch.length === acted && ch.every((c) => c === "attack/acted")
      && /#anomalies\?class=attack\/acted$/.test(page.url()), `${ch.length} rows, ${page.url().split("#")[1]}`);
    const fit = await page.evaluate(() => { const w = document.querySelector("main .fp-grid.split .fp-table-wrap"); return w.scrollWidth <= w.clientWidth + 1; });
    check("the Anomalies table with the class chip still fits its card", fit);
    await anRows().filter({ hasText: "Isla Johnson" }).first().click();
    await page.waitForSelector("[data-testid=session-class] [data-testid=class-chip][data-outcome=acted]", { timeout: 10000 }).catch(() => {});
    const sc = (await page.textContent("[data-testid=session-class]")).replace(/\s+/g, " ");
    const chipOf = await page.$eval("[data-testid=session-class] [data-testid=class-chip]", (c) => `${c.dataset.intent}/${c.dataset.outcome}`);
    check("session panel: the class, the rule that decided each axis and why", chipOf === "attack/acted" && /Succeeded and acted/.test(sc) && /i_malicious_pattern/.test(sc)
      && /change\(s\) in AuditLogs/.test(sc) && /never changes the verdict/.test(sc), sc.slice(0, 160));
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("classes-anomalies");
    // the URL keeps the filter: open it directly
    // (attack/attempted: the demo's only attack block came after a correct password, which reads as
    // partial - classify_rules.py o_blocked_confirmed)
    await page.goto(URL + "#anomalies?class=attack/attempted");
    await page.reload(); // a hash-only goto keeps the document: load it again from that URL
    await page.waitForSelector("[data-testid=class-filter]", { timeout: 60000 });
    await page.waitForSelector("main .fp-grid.split .fp-table tbody tr.clickable");
    ch = await chips();
    check("the class filter survives a reload from the URL", ch.length >= 1 && ch.every((c) => c === "attack/attempted")
      && (await page.inputValue("select[aria-label='Class outcome']")) === "attempted", `${ch.length} rows`);
    await page.selectOption("select[aria-label='Class intent']", "");
    await page.selectOption("select[aria-label='Class outcome']", "partial");
    await page.waitForFunction(() => /partial$/.test(decodeURIComponent(location.hash)), null, { timeout: 5000 }).catch(() => {});
    ch = await chips();
    check("the Outcome select filters the table", ch.length >= 2 && ch.every((c) => c.endsWith("/partial")) && /class=\*\/partial$/.test(decodeURIComponent(page.url())), `${ch.join(",")} ${page.url()}`);
    const [cdl] = await Promise.all([page.waitForEvent("download", { timeout: 60000 }), page.getByRole("button", { name: "Export CSV" }).click()]);
    const cfile = path.join(OUT, `classes-${cdl.suggestedFilename()}`);
    await cdl.saveAs(cfile);
    const clines = fs.readFileSync(cfile, "utf8").trim().split("\r\n");
    check("Export CSV has the class column", clines[0].split(",").includes("class") && clines.length - 1 === ch.length && clines.slice(1).every((l) => /,[a-z_]+\/partial,/.test(l)), clines[1]);
    await page.locator("[data-testid=class-filter] button").click();
    check("clearing the class filter shows every anomaly again", (await anRows().count()) === 91 && /#anomalies$/.test(page.url()));
    // the All sessions matrix: workloads doing their job are automation / succeeded
    await tab("Overview");
    await page.locator(".fp-card", { has: page.locator("[data-testid=class-matrix]") }).locator(".fp-seg button", { hasText: "All sessions" }).click();
    const auto = await cellN("automation/succeeded");
    await mx.locator("[data-cell='automation/succeeded']").click();
    await page.waitForSelector("[data-testid=class-filter]");
    ch = await chips();
    check("All sessions matrix: a cell opens the All sessions scope", auto >= 5 && ch.length === auto && ch.every((c) => c === "automation/succeeded")
      && /scope=all/.test(page.url()), `${auto} automation/succeeded`);
    await page.locator("[data-testid=class-filter] button").click();
    await page.locator("main .fp-seg button", { hasText: "Anomalies" }).first().click();
    // the identity graph filters by intent
    await tab("Identity graph");
    await idle();
    await page.waitForSelector(".fp-graph canvas");
    const fbtn = page.getByRole("button", { name: /Filters \(/ });
    if (!(await page.locator("[data-testid=graph-intent]").count())) await fbtn.click();
    await page.selectOption("[data-testid=graph-intent]", "benign_unusual");
    await page.waitForTimeout(600); await idle();
    const gst = await page.textContent(".fp-gf-status").catch(() => "");
    // the sessions that match are exactly the option's count, for each intent tried
    const optCount = async (k) => Number(((await page.$eval(`[data-testid=graph-intent] option[value=${k}]`, (o) => o.textContent)).match(/\((\d+)\)/) || [])[1]);
    const gmatched = async () => Number(await page.getAttribute(".fp-gf-status", "data-matched"));
    const unusualN = await optCount("benign_unusual"), unusualM = await gmatched();
    await page.selectOption("[data-testid=graph-intent]", "attack");
    await page.waitForTimeout(600); await idle();
    const attackN = await optCount("attack"), attackM = await gmatched();
    const gopt = await page.$eval("[data-testid=graph-intent] option[value=attack]", (o) => o.textContent);
    check("identity graph: filter by class intent, with counts", unusualN > 0 && attackN > 0 && unusualM === unusualN && attackM === attackN
      && /sessions match/i.test(gst || ""), `unusual ${unusualM}/${unusualN}, attack ${attackM}/${attackN} | ${gopt} | ${gst}`);
    await page.selectOption("[data-testid=graph-intent]", "");
    await page.waitForTimeout(400); await idle();
    await fbtn.click(); // close the panel again: the checks below open it
    // a session opened from elsewhere (here the Overview's table) is never hidden by the class filter: the
    // filter is dropped when the session is not in it, and the scope widens when it is no anomaly
    await tab("Overview");
    await mx.locator("[data-cell='attack/acted']").click();
    await page.waitForSelector("[data-testid=class-filter] button");
    await tab("Overview");
    const tcard = page.locator(".fp-card", { hasText: "Sessions over time" });
    await tcard.locator(".fp-seg button", { hasText: "Table" }).click();
    const lastRow = tcard.locator(".fp-table tbody tr.clickable").last();
    const lastWho = (await lastRow.locator("td").nth(1).textContent()).trim();
    await lastRow.click();
    await page.waitForSelector("[data-testid=session-class]");
    const selRows = await page.locator("main .fp-grid.split .fp-table tbody tr[aria-selected=true]").count();
    check("a session opened from the Overview is shown even with a class filter set", selRows === 1
      && !(await page.locator("[data-testid=class-filter] button").count()) && /scope=all/.test(page.url()), `${lastWho}: ${selRows} selected row, ${page.url().split("#")[1]}`);
    await page.locator("main .fp-seg button", { hasText: "Anomalies" }).first().click();
    // the tab bar opens Anomalies unfiltered, as its other filters start
    await tab("Overview");
    await tcard.locator(".fp-seg button", { hasText: "Chart" }).click();
    await mx.locator("[data-cell='attack/acted']").click();
    await page.waitForSelector("[data-testid=class-filter] button");
    await tab("Overview");
    await tab("Anomalies");
    check("the Anomalies tab from the tab bar starts without the class filter", !(await page.locator("[data-testid=class-filter] button").count())
      && (await anRows().count()) === 91 && /#anomalies$/.test(page.url()), page.url().split("#")[1]);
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
    // README's section "Identity graph: Dim, presets and Table view" quotes this line: keep it current
    {
      const readme = fs.readFileSync(path.join(__dirname, "..", "..", "..", "README.md"), "utf8").replace(/\s+/g, " ");
      const quoted = /says "(Highlighting [^"]+)" \(on the demo with \*Likely malicious\*\)/.exec(readme);
      check("README quotes the current Dim status line of Likely malicious", quoted && quoted[1] === dimmed.replace(/\s+/g, " ").trim(), `${quoted && quoted[1]} | ${dimmed}`);
    }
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
    const gtext = await page.inputValue(".fp-graph-filters input[type=search]").catch(() => "");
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
      demoList.length >= 3 && demoList.every((t) => /(with the baseline|without a baseline)$/.test(t.trim())) && demoList[0].startsWith("192.0.2.140, 192.0.2.160/30"), demoList.join(" | "));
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
    {
      // the scan's sessions carry their two-axis class (classify.classify_scan): a chip per row, the section in the detail
      const srows = await page.locator(".fp-grid.cols-2 .fp-table tbody tr.clickable").count();
      const schips = await page.$$eval(".fp-grid.cols-2 .fp-table tbody [data-testid=class-chip]", (cs) => cs.map((c) => c.dataset.intent));
      // the chip sits under the verdict, its two parts stacked: it may not widen the table at all (measured
      // with the chips hidden too; the table was already at its card's edge before the class)
      const over = () => page.evaluate(() => { const w = document.querySelector(".fp-grid.cols-2 .fp-table-wrap"); return w.scrollWidth - w.clientWidth; });
      const withChips = await over();
      const hide = await page.addStyleTag({ content: ".fp-class-line { display: none }" });
      const without = await over();
      await hide.evaluate((el) => el.remove());
      const sfit = withChips - without <= 0;
      check("IP scan sessions list their class, and the detail explains it", sfit && srows > 0 && schips.length === srows && schips.includes("attack")
        && (await page.locator(".fp-ipsession [data-testid=session-class]").count()) === 1, `${schips.length} of ${srows}: ${[...new Set(schips)].join(",")}, overflow ${withChips} px (${without} without the chips)`);
      await page.locator(".fp-ipsession [data-testid=session-class]").scrollIntoViewIfNeeded();
      await page.locator(".fp-grid.cols-2", { has: page.locator(".fp-ipsession") }).screenshot({ path: path.join(OUT, "classes-ipscan.png") });
    }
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
  // wait for the rendered counts (the layout can start after the first idle), not a fixed sleep
  const mapReady = await page.waitForFunction(() => ([b, l]) => new RegExp(`baseline ${b} of ${b} · live ${l} of ${l}`).test(document.querySelector("main")?.textContent || ""),
    [BASE_N, LIVE_N], { timeout: 60000 }).then(() => true, () => false);
  check("embedding map", mapReady);
  await page.getByRole("button", { name: "UMAP" }).click();
  await idle();
  await page.waitForTimeout(800);
  await shot("map");

  await tab("Vector DB");
  await page.waitForSelector("text=Non-zeros / vector");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await page.waitForSelector("text=hits from");
  check("query by example", new RegExp(`^10 hits from ${BASE_N} vectors`).test((await page.textContent("text=hits from")).trim()));
  await page.getByRole("button", { name: "Run tuning" }).click();
  check("tuning", /Suggested OUTLIER\s*0\.8195\b/.test(await page.textContent("main")), (await page.textContent("main")).match(/Suggested OUTLIER\s*[0-9.]+/)?.[0]);
  await shot("vdb");

  // ---- Threat IPs: tiles, series, the top-IP table, the drawer with the time lapse, scan and graph
  {
    // the block as the engine wrote it (in parts: uidata.block_rows), to compare with what the page shows
    const ips = await page.evaluate(async () => {
      const d = await (await fetch("demo/data.json")).json();
      const parts = d.run.filter((r) => r.session_id === "_x:ips").sort((a, b) => a.part - b.part);
      return JSON.parse(parts.map((p) => p.text).join(""));
    });
    await tab("Threat IPs");
    await page.waitForSelector(".fp-ips-tiles");
    await page.waitForTimeout(600);
    const tv = await page.$$eval(".fp-ips-tiles .fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
    check("Threat IPs: tiles show the block's totals", tv["Client IPs"] === String(ips.totals.ips) && tv["Likely malicious"] === String(ips.totals.likely_malicious)
      && Number(tv["Likely malicious"]) > 0 && tv["Malicious blocked"] === `${ips.totals.malicious_blocked[0]}/${ips.totals.malicious_blocked[1]}`, JSON.stringify(tv));
    check("Threat IPs: a delta against the first half", /vs first half/.test(await page.textContent(".fp-ips-tiles")));
    check("Threat IPs: success after block counts the blocked identities only, time to detect counts first-sign-in detections",
      tv["Success after block"] === String(ips.totals.success_after_block) && ips.totals.success_after_block <= ips.totals.ip_success_after_block
      && /by an identity after its own block/.test(await page.textContent(".fp-ips-tiles"))
      && (ips.totals.detected_ips ? new RegExp(`median of ${ips.totals.detected_ips} risky IPs.*${ips.totals.detected_on_first_sign_in} on their first`).test(await page.textContent(".fp-ips-tiles")) : !("Time to detect" in tv)),
      JSON.stringify(tv));
    check("Threat IPs: three series charts and the attack-type chart", (await page.$$(".fp-ips canvas")).length >= 4);
    const firstIp = () => page.locator(".fp-ips .fp-table tbody tr").first().locator("td").nth(1).locator(".fp-mono").first().textContent();
    check("Threat IPs: the enumeration agent is the first row", (await firstIp()) === "192.0.2.140" && ips.rows[0].ip === "192.0.2.140");
    const count = () => page.textContent(".fp-ips-count");
    check("Threat IPs: every kept row listed", new RegExp(`^${ips.rows_kept} of ${ips.rows_kept} IPs shown`).test(await count()), await count());
    await page.locator(".fp-ips-tiles .fp-tile-btn", { hasText: "Likely malicious" }).click();
    check("Threat IPs: the likely-malicious tile filters the table", (await count()).startsWith(`${ips.totals.likely_malicious} of `), await count());
    await page.locator(".fp-ips-tiles .fp-tile-btn", { hasText: "Likely malicious" }).click();
    await page.getByRole("button", { name: "Success after block", exact: true }).click();
    check("Threat IPs: filter success after a block", (await count()).startsWith(`${ips.totals.success_after_block_ips} of `), await count());
    await page.getByRole("button", { name: "All", exact: true }).click();
    await page.locator(".fp-ips th", { hasText: "Sign-ins" }).click();
    const busiest = [...ips.rows].sort((a, b) => b.sign_ins - a.sign_ins)[0].ip;
    check("Threat IPs: sort by sign-ins", (await firstIp()) === busiest, busiest);
    await page.locator(".fp-ips th", { hasText: "Risk" }).click();
    await shot("threat-ips");
    await page.fill(".fp-ips input[type=search]", "192.0.2.140");

    // the drawer: metrics, time lapse (chart, cursor, play, table, CSV)
    await page.locator(".fp-ips .fp-table tbody tr").first().click();
    const dlg = page.getByRole("dialog", { name: "Threat IP 192.0.2.140" });
    await dlg.waitFor();
    await page.waitForTimeout(600);
    const dtext = await dlg.textContent();
    check("Threat IPs drawer: metrics of the IP", /Likely malicious/.test(dtext) && /spray/.test(dtext) && /unknown account names tried/.test(dtext) && /Password Spraying/.test(dtext), dtext.slice(0, 200));
    check("Threat IPs drawer: anomalous sessions listed", (await dlg.locator("tbody tr[title='Open in Anomalies']").count()) === Math.min(20, ips.rows[0].anomalous_sessions));
    await page.keyboard.press("Escape");
    // the time lapse of the AiTM replay host: 15-minute buckets over its day
    const tlIp = "192.0.2.150";
    const tlRow = ips.rows.find((r) => r.ip === tlIp);
    await page.fill(".fp-ips input[type=search]", tlIp);
    await page.locator(".fp-ips .fp-table tbody tr").first().click();
    const dlg2 = page.getByRole("dialog", { name: `Threat IP ${tlIp}` });
    await dlg2.waitFor();
    await page.waitForTimeout(600);
    check("Threat IPs drawer: the time lapse chart", (await dlg2.locator("canvas").count()) >= 1
      && new RegExp(`${tlRow.timeline.rows.length} of ${tlRow.timeline.nb} buckets of 15 min have activity`).test(await dlg2.textContent()));
    const cur = () => dlg2.locator(".fp-tl-readout").getAttribute("data-cursor");
    await dlg2.getByRole("button", { name: "Step forward" }).click();
    check("time lapse: Step moves the cursor", (await cur()) === "1");
    const r1 = await dlg2.locator(".fp-tl-readout").textContent();
    await dlg2.getByRole("button", { name: "▶ Play" }).click();
    await page.waitForTimeout(1600);
    await dlg2.getByRole("button", { name: "❚❚ Pause" }).click();
    const c2 = Number(await cur());
    check("time lapse: Play advances, Pause stops", c2 >= 2 && (await dlg2.locator(".fp-tl-readout").textContent()) !== r1, `cursor ${c2}`);
    await page.waitForTimeout(800);
    check("time lapse: paused stays", Number(await cur()) === c2);
    const scrub = dlg2.locator("input[type=range]");
    await scrub.focus();
    await page.keyboard.press("End");
    check("time lapse: the scrubber reaches the last bucket and says when", /UTC$/.test((await scrub.getAttribute("aria-valuetext")) || "") && Number(await cur()) === Number(await scrub.getAttribute("max")));
    await scrub.fill(String(Math.floor(tlRow.timeline.nb / 2)));
    await page.waitForTimeout(300);
    await shot("threat-ips-drawer");
    await dlg2.getByRole("button", { name: "Table" }).click();
    const nb = Number(await scrub.getAttribute("max")) + 1;
    check("time lapse: the table lists every bucket, the cursor's marked", (await dlg2.locator(".fp-timelapse tbody tr").count()) === nb
      && (await dlg2.locator(".fp-timelapse tbody tr[aria-current='true']").count()) === 1, `${nb} buckets`);
    await shot("threat-ips-drawer-table");
    const [tdl] = await Promise.all([page.waitForEvent("download"), dlg2.getByRole("button", { name: "Download CSV" }).click()]);
    const tfile = path.join(OUT, "timelapse.csv");
    await tdl.saveAs(tfile);
    const csv = fs.readFileSync(tfile, "utf8").split("\n");
    check("time lapse: CSV download", /\.192\.0\.2\.150\.timelapse\.csv$/.test(tdl.suggestedFilename()) && csv[0].startsWith("bucket_start_utc,bucket_seconds,sign_ins,") && csv.length === nb + 1,
      `${tdl.suggestedFilename()} ${csv.length - 1} rows`);
    await dlg2.locator("select[aria-label='Bucket size']").selectOption({ index: 1 });
    check("time lapse: a coarser bucket", Number(await scrub.getAttribute("max")) + 1 < nb);
    // scrubbed to the end, then the coarsest bucket: the cursor moves to the bucket that holds the
    // same time, and nothing throws (the cursor was past the new last bucket)
    await dlg2.locator("select[aria-label='Bucket size']").selectOption({ index: 0 });
    await scrub.focus();
    await page.keyboard.press("End");
    const errsBefore = errors.length;
    const bopts = await dlg2.locator("select[aria-label='Bucket size'] option").count();
    await dlg2.locator("select[aria-label='Bucket size']").selectOption({ index: bopts - 1 });
    await page.waitForTimeout(300);
    const cmax = Number(await scrub.getAttribute("max"));
    check("time lapse: the coarsest bucket after scrubbing to the end keeps the cursor on the last bucket, no error",
      errors.length === errsBefore && Number(await cur()) === cmax && cmax + 1 < nb
      && /UTC:/.test(await dlg2.locator(".fp-tl-readout").textContent()), `${bopts} sizes, cursor ${await cur()} of ${cmax} ${errors.slice(errsBefore).join(" | ")}`);
    await page.keyboard.press("Escape");
    check("Threat IPs drawer: Esc closes it", (await page.getByRole("dialog").count()) === 0);

    // Show in graph: the graph's text filter
    await page.locator(".fp-ips .fp-table tbody tr").first().click();
    await page.getByRole("dialog").getByRole("button", { name: "Show in graph" }).click();
    await idle();
    await page.waitForSelector(".fp-graph canvas");
    check("Show in graph: sets the graph's text filter", (await page.inputValue(".fp-graph-filters input[type=search]")) === tlIp);
    await page.waitForTimeout(1200);
    await shot("threat-ips-graph");
    // an IP only identities with no anomaly used: the graph opens on all identities, and the
    // whole address matches that address only
    {
      const quiet = "198.51.100.52";
      await tab("Threat IPs");
      await page.fill(".fp-ips input[type=search]", quiet);
      await page.locator(".fp-ips .fp-table tbody tr").first().click();
      await page.getByRole("dialog", { name: `Threat IP ${quiet}` }).getByRole("button", { name: "Show in graph" }).click();
      await idle();
      await page.waitForSelector(".fp-gf-status");
      await page.waitForTimeout(800); await idle();
      const gs = await page.textContent(".fp-gf-status");
      const m = /([\d,]+) of ([\d,]+) sessions match/.exec(gs);
      check("Show in graph from Threat IPs: an IP of identities with no anomaly is drawn (scope all)", m && Number(m[1]) > 0 && !/No session matches the filters/.test(await page.textContent(".fp-main")), gs);
    }

    // Scan this IP: pre-fills the IP scan tab; the demo has the scan, with the same time lapse
    await tab("Threat IPs");
    await page.fill(".fp-ips input[type=search]", tlIp);
    await page.locator(".fp-ips .fp-table tbody tr").first().click();
    await page.getByRole("dialog").getByRole("button", { name: "Scan this IP" }).click();
    await page.waitForSelector("[data-testid=ipscan-input]");
    check("Scan this IP: pre-fills the IP scan tab", (await page.inputValue("[data-testid=ipscan-input]")) === tlIp);
    await page.locator("input[name=ipcmp]").first().check();   // the demo's Threat IPs scans are with the baseline
    await page.getByRole("button", { name: "Scan IP" }).click();
    await page.waitForSelector("[data-ipverdict]");
    await page.waitForTimeout(600);
    check("IP scan: the scan's verdict equals the Threat IPs row's", (await page.getAttribute("[data-ipverdict]", "data-ipverdict")) === tlRow.verdict);
    check("IP scan: the time lapse of the scanned IP", (await page.locator(".fp-ipscan-tl canvas").count()) === 1
      && new RegExp(`of ${tlRow.timeline.nb} buckets of 15 min have activity`).test(await page.textContent(".fp-ipscan-tl")));
    await shot("ipscan-timelapse");
    // scrubbed to the end, then a scan with fewer buckets: the time lapse starts over, no error
    {
      await page.locator(".fp-ipscan-tl input[type=range]").focus();
      await page.keyboard.press("End");
      const before = errors.length;
      await page.fill("[data-testid=ipscan-input]", "192.0.2.140");
      await page.getByRole("button", { name: "Scan IP" }).click();
      await page.waitForFunction(() => !/192\.0\.2\.150/.test(document.querySelector(".fp-ipscan-tl")?.textContent || "x"), null, { timeout: 15000 }).catch(() => {});
      await page.waitForTimeout(600);
      const sc = page.locator(".fp-ipscan-tl input[type=range]");
      check("IP scan: a shorter scan after scrubbing a longer one starts its time lapse over, no error",
        errors.length === before && (await sc.count()) === 1 && (await sc.inputValue()) === "0", `${errors.slice(before).join(" | ")}`);
    }
    await tab("Identity graph");
    await idle();
    check("the graph's text filter from Threat IPs is dropped once the graph is left", /Filters \(0 active\)/.test(await page.locator(".fp-gf-bar").getByRole("button", { name: /Filters \(\d+ active\)$/ }).textContent()));
  }

  // ---- Campaigns: the list, a multi-stage kill chain with AuditLogs steps, members, IPs, graph
  {
    const camps = await page.evaluate(async () => {
      const d = await (await fetch("demo/data.json")).json();
      const parts = d.run.filter((r) => r.session_id === "_x:campaigns").sort((a, b) => a.part - b.part);
      return JSON.parse(parts.map((p) => p.text).join(""));
    });
    await tab("Campaigns");
    await page.waitForSelector(".fp-camps .fp-table tbody tr");
    const rowsShown = await page.locator(".fp-camps .fp-table").first().locator("tbody tr").count();
    check("Campaigns: the tab sits after Threat IPs", await page.evaluate(() => {
      const t = [...document.querySelectorAll("[role=tab]")].map((x) => x.textContent);
      return t.findIndex((x) => x.startsWith("Campaigns")) === t.findIndex((x) => x.startsWith("Threat IPs")) + 1;
    }));
    check("Campaigns: every campaign of the block listed", rowsShown === camps.campaigns.length && camps.campaigns.length >= 2, `${rowsShown}`);
    check("Campaigns: every id is unique in the run (one session, one campaign)", new Set(camps.campaigns.map((c) => c.id)).size === camps.campaigns.length);
    check("Campaigns: the tile counts the campaigns", (await page.textContent(".fp-camps .fp-tile .value")) === String(camps.campaigns_total));
    check("Campaigns: rows carry stage chips and new/continuing", (await page.locator(".fp-camps .fp-table tbody tr").first().locator(".fp-stagechip.on").count()) >= 2
      && (await page.locator(".fp-camps .fp-table tbody .fp-tag.camp-new").count()) === camps.state.new);
    const deep = camps.campaigns.find((c) => (c.kill_chain.audit_stages || []).includes("persistence") && c.kill_chain.stages.length >= 4
      && c.members.some((m) => m.entity.startsWith("jane.")));
    check("Campaigns: the AiTM campaign has a multi-stage chain with AuditLogs persistence", !!deep);
    await shot("campaigns");
    await page.fill(".fp-camps input[type=search]", "jane.citizen");
    check("Campaigns: the text filter finds the campaign of an identity", (await page.locator(".fp-camps .fp-table").first().locator("tbody tr").count()) === 1);
    await page.locator(".fp-camps .fp-table tbody tr").first().click();
    const det = page.locator("[data-testid=campaign-detail]");
    await det.waitFor();
    check("Campaign detail: the clicked campaign", (await det.getAttribute("data-campaign")) === deep.id);
    const steps = await det.locator(".fp-kc-step").evaluateAll((ls) => ls.map((l) => [l.dataset.stage, l.classList.contains("on")]));
    check("Kill chain: eight stages left to right, the reached ones marked", steps.length === 8 && steps[0][0] === "recon" && steps[7][0] === "impact"
      && steps.filter((s) => s[1]).length === deep.kill_chain.stages.length, JSON.stringify(steps));
    const ktext = await det.locator("[data-testid=killchain]").textContent();
    check("Kill chain: the AuditLogs evidence of persistence and evasion", /Certificates and secrets/.test(ktext) && /AuditLogs/.test(ktext) && /conditional access/i.test(ktext), ktext.slice(0, 300));
    check("Kill chain: evidence in the order the stages were reached",
      JSON.stringify(await det.locator(".fp-kc-stage").evaluateAll((ls) => ls.map((l) => l.dataset.stage))) === JSON.stringify(deep.kill_chain.progression));
    check("Campaign detail: link reasons", /change/i.test(await det.locator("[data-testid=campaign-links]").textContent()));
    check("Campaign detail: compromised identities, by display name", /Jane Citizen/.test(await det.locator("[data-testid=campaign-compromised]").textContent())
      && (await det.locator("[data-testid=campaign-compromised] b").first().getAttribute("title")) === "jane.citizen@contoso.com.au");
    check("Campaign detail: the campaign's IPs", (await det.locator("[data-testid=campaign-ips] tbody tr").count()) === deep.ips.length);
    const ipsText = await det.locator("[data-testid=campaign-ips]").textContent();
    check("Campaign detail: the IPs name compromised identities, not entity keys", !/sp:[0-9a-f]{8}-/.test(ipsText) && /Jane Citizen/.test(ipsText), ipsText.slice(0, 200));
    check("Kill chain: collection names the most specific technique (mail first)", /T1114\.002/.test(ktext));
    // campaigns.py's Key Vault summary (only campaigns with Key Vault members carry one)
    if (deep.keyvault) {
      const kvt = await det.locator("[data-testid=campaign-keyvault]").textContent().catch(() => "");
      check("Campaign detail: the members' Key Vault activity", kvt.includes(`${deep.keyvault.secrets_read} secrets read`) && deep.keyvault.vaults.every((v) => kvt.includes(v)), kvt);
    } else check("Campaign detail: no Key Vault line without Key Vault members", (await det.locator("[data-testid=campaign-keyvault]").count()) === 0);
    // campaigns.py's Storage summary (only campaigns with Storage members carry one)
    if (deep.storage) {
      const stt = await det.locator("[data-testid=campaign-storage]").textContent().catch(() => "");
      check("Campaign detail: the members' Storage activity", stt.includes(`${deep.storage.requests.toLocaleString("en-US")} request`) && deep.storage.accounts.every((a) => stt.includes(a)), stt);
    } else check("Campaign detail: no Storage line without Storage members", (await det.locator("[data-testid=campaign-storage]").count()) === 0);
    await det.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(OUT, "campaign-killchain.png"), clip: await det.boundingBox().then((b) => ({ x: b.x - 8, y: Math.max(0, b.y - 8), width: b.width + 16, height: Math.min(b.height + 16, 1400) })) }).catch(() => shot("campaign-killchain"));
    // a member session opens in the session panel, which names its campaign
    await det.locator(".fp-table tbody tr").first().click();
    await page.waitForSelector("[data-testid=session-campaign]");
    check("Session panel: shows the session's campaign", (await page.textContent("[data-testid=session-campaign]")).includes(deep.id));
    await shot("session-campaign");
    // back to the campaign from the session panel; then an IP to the Threat IPs drawer
    await page.locator("[data-testid=session-campaign] button.fp-link").click();
    await page.waitForSelector("[data-testid=campaign-detail]");
    check("Session panel: the campaign link opens the campaign", (await page.getAttribute("[data-testid=campaign-detail]", "data-campaign")) === deep.id);
    const ipRow = page.locator("[data-testid=campaign-ips] tbody tr", { has: page.locator("button", { hasText: "Threat IPs" }) }).first();
    if (await ipRow.count()) {
      const ip = await ipRow.locator("td").first().textContent();
      await ipRow.getByRole("button", { name: "Threat IPs" }).click();
      await page.waitForSelector("[role=dialog]");
      check("Campaign IP: opens the Threat IPs drawer of the IP", (await page.getByRole("dialog").textContent()).includes(ip), ip);
      await page.keyboard.press("Escape");
      await tab("Campaigns");
      await page.fill(".fp-camps input[type=search]", "jane.citizen");
      await page.locator(".fp-camps .fp-table tbody tr").first().click();
    } else check("Campaign IP: opens the Threat IPs drawer of the IP", false, "no IP of the campaign is in Threat IPs");
    // Show in graph: the graph keeps the campaign's members
    await page.locator("[data-testid=campaign-detail]").getByRole("button", { name: "Show in graph" }).click();
    await idle();
    await page.waitForSelector("[data-testid=graph-campaign-filter]");
    await page.waitForTimeout(1200); await idle();
    const st = await page.getAttribute(".fp-gf-status", "data-matched");
    check("Show in graph: the graph is filtered to the campaign", (await page.textContent("[data-testid=graph-campaign-filter]")).includes(deep.id)
      && /Filters \(1 active\)/.test(await page.locator(".fp-gf-bar").getByRole("button", { name: /Filters \(\d+ active\)$/ }).textContent()), String(st));
    await shot("campaign-graph");
    await page.getByRole("button", { name: "Table", exact: true }).click();
    await page.waitForSelector("[data-testid=graph-table] .fp-table tbody tr");
    const sess = await page.locator("[data-testid=graph-table]").textContent();
    check("Show in graph: the campaign's identities are drawn, and no other", deep.members.every((m) => sess.includes(m.display || m.entity))
      && !sess.includes("olivia.smith"), "");
    await page.getByRole("button", { name: "Graph", exact: true }).click();
    // the remembered campaigns: the demo has none, and says why
    await tab("Campaigns");
    await page.locator(".fp-card", { hasText: "Remembered by the baseline" }).getByRole("button", { name: "Load" }).click();
    await page.waitForSelector("text=The static demo remembers no campaign");
    check("Campaigns: the demo explains remembered campaigns", true);

    // where campaigns, classes, archetypes, Threat IPs, search and the graph meet (src/app/crosslinks.js)
    check("Campaigns: each row shows the worst class of its members", (await page.locator(".fp-camps [data-testid=campaign-worst-class]").count()) === camps.campaigns.length);
    await page.fill(".fp-camps input[type=search]", "jane.citizen");
    await page.locator(".fp-camps .fp-table tbody tr").first().click();
    const det2 = page.locator("[data-testid=campaign-detail]");
    await det2.waitFor();
    const ctext = (await det2.locator("[data-testid=campaign-classes]").count()) ? await det2.locator("[data-testid=campaign-classes]").textContent() : "";
    check("Campaign detail: the worst class and the members' classes", /Worst class/.test(ctext) && /Attack/.test(ctext)
      && (await det2.locator(".fp-table tbody [data-testid=class-chip]").count()) >= 1, ctext.slice(0, 200));
    await det2.scrollIntoViewIfNeeded();
    await shot("campaign-classes");
    await tab("Threat IPs");
    await page.waitForSelector(".fp-ips .fp-table tbody tr");
    const ipc = page.locator("[data-testid=ip-campaign]");
    check("Threat IPs: rows name the campaign of their IP", (await ipc.count()) >= 1, String(await ipc.count()));
    if (await ipc.count()) {
      const cid = (await ipc.first().locator("button").first().textContent()).trim();
      await ipc.first().locator("button").first().click();
      await page.waitForSelector("[data-testid=campaign-detail]");
      check("Threat IPs: the campaign link opens the campaign", (await page.getAttribute("[data-testid=campaign-detail]", "data-campaign")) === cid, cid);
    }
    await page.fill("[data-testid=search-box]", deep.id);
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("[data-testid=search-campaigns] tbody tr");
    check("search a campaign id: the campaign and its sessions", (await page.locator("[data-testid=search-campaigns] tbody tr").count()) === 1
      && Number(await page.getAttribute("[data-search-total]", "data-search-total")) === deep.sessions, await page.getAttribute("[data-search-total]", "data-search-total"));
    await shot("search-campaign");
    await page.locator("[data-testid=search-campaigns] tbody tr").first().click();
    await page.waitForSelector("[data-testid=campaign-detail]");
    check("search: a campaign opens on the Campaigns tab", (await page.getAttribute("[data-testid=campaign-detail]", "data-campaign")) === deep.id);
    await page.fill("[data-testid=search-box]", "N1");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("[data-testid=search-archetypes] tbody tr");
    check("search an archetype id: the archetype and its sessions", /N1/.test(await page.textContent("[data-testid=search-archetypes]"))
      && Number(await page.getAttribute("[data-search-total]", "data-search-total")) >= 3);
    await page.locator("[data-testid=search-archetypes] tbody tr").first().click();
    await page.waitForSelector("section[data-section=emerging] [data-testid=archetype-detail]");
    check("search: an archetype opens on the Patterns tab", /^N1 /.test(await page.locator("section[data-section=emerging] .fp-card", { has: page.locator("[data-testid=archetype-detail]") }).locator("h2, .fp-card-head").first().textContent()),
      await page.locator("section[data-section=emerging] .fp-card", { has: page.locator("[data-testid=archetype-detail]") }).locator("h2, .fp-card-head").first().textContent());
    // the graph presets of wave 2: campaign members, attack intent, a known attack pattern
    await tab("Identity graph");
    await page.waitForSelector("[data-preset=campaign]");
    const presetCounts = {};
    for (const k of ["campaign", "attack", "pattern"]) {
      await page.locator(`[data-preset=${k}]`).click();
      await page.waitForTimeout(600); await idle();
      const m = (await page.textContent(".fp-gf-status")).match(/([\d,]+) of ([\d,]+) sessions match/);
      presetCounts[k] = m ? Number(m[1].replace(/,/g, "")) : -1;
      if (k === "campaign") await shot("graph-campaign-members");
      await page.locator(`[data-preset=${k}]`).click();
      await page.waitForTimeout(400); await idle();
    }
    check("graph presets: campaign members, attack intent, known pattern matched", presetCounts.campaign === camps.sessions_in_campaigns
      && presetCounts.attack > 0 && presetCounts.pattern > 0, JSON.stringify(presetCounts));
  }

  // ---- Azure Key Vault (kvreport.py, src/app/keyvault.js): the tab, a vault drawer, a principal, the session
  // panel's section, the Anomalies filter and indicator, the graph's vaults, the Threat IPs drawer, the search box
  {
    const kvb = await page.evaluate(async () => {
      const d = await (await fetch("demo/data.json")).json();
      const r = d.run.find((x) => x.session_id === "_x:keyvault");
      return r?.block || null;
    });
    await tab("Key Vault");
    await page.waitForSelector("[data-testid=kv-view]", { timeout: 20000 });
    check("Key Vault: the tab sits after Campaigns", await page.evaluate(() => {
      const t = [...document.querySelectorAll(".fp-tab")].map((b) => b.textContent);
      return t.findIndex((x) => x.startsWith("Key Vault")) === t.findIndex((x) => x.startsWith("Campaigns")) + 1;
    }));
    const kt = await page.$$eval("[data-testid=kv-tiles] .fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, t.querySelector(".value").textContent])));
    check("Key Vault: tiles (vaults, principals, reads, lists, crypto, denied, firewall, unauthenticated, destructive, changes, silent)",
      ["Vaults seen", "Principals", "Reads", "Lists", "Crypto ops", "Denied", "Firewall-denied", "Unauthenticated", "Destructive", "Config changes", "Silent vaults"].every((k) => kt[k] !== undefined)
      && kt["Vaults seen"] === String(kvb.totals.vaults) && kt["Principals"] === String(kvb.totals.principals) && kt["Unauthenticated"] === String(kvb.totals.unauthenticated)
      && Number(kt["Silent vaults"]) >= 1, JSON.stringify(kt));
    check("Key Vault: every vault and principal listed; run findings shown", (await page.locator("[data-testid=kv-vaults] tbody tr").count()) === kvb.vaults.length
      && (await page.locator("[data-testid=kv-principals] tbody tr").count()) === kvb.principals.length
      && (await page.locator("[data-testid=kv-findings] li").count()) === kvb.findings.length);
    check("Key Vault: the silent vault is flagged first, logging disabled named", /silent/.test(await page.locator("[data-testid=kv-vaults] tbody tr").first().textContent())
      && (await page.locator("[data-testid=kv-vaults] .kv-flag-log").count()) >= 1);
    const jane = page.locator("[data-testid=kv-principals] tbody tr", { hasText: "Jane Citizen" });
    check("Key Vault: a principal row has its vaults, breadth and signals", /kv-finance/.test(await jane.textContent()) && /25 objects · burst 25/.test(await jane.textContent())
      && /bulk secret read/.test(await jane.textContent()), (await jane.textContent()).slice(0, 160));
    check("Key Vault: Activity Log changes and probing listed", (await page.locator("[data-testid=kv-changes] tbody tr").count()) === kvb.changes.length
      && (await page.locator("[data-testid=kv-probing] tbody tr").count()) === kvb.probing.length);
    const cov = await page.locator("[data-testid=kv-coverage] tbody tr").count();
    check("Key Vault: the coverage card lists the 31 catalogue rows", cov === 31 && /21 covered, 9 partly, 1 not covered/.test(await page.textContent(".fp-kv-view")), `${cov} rows`);
    await page.locator(".fp-kv-view .fp-seg button", { hasText: "Not covered" }).click();
    check("Key Vault: coverage filter (not covered: KV-029)", (await page.locator("[data-testid=kv-coverage] tbody tr").count()) === 1 && /KV-029/.test(await page.textContent("[data-testid=kv-coverage]")));
    await page.locator(".fp-kv-view .fp-seg button", { hasText: "All rows" }).click();
    // the Activity Log context (kvreport.py defender / health / policy): Defender alerts, policy findings, health events
    check("Key Vault: the Defender alerts card lists every alert with the sessions it names",
      (kvb.defender || []).length >= 1 && (await page.locator("[data-testid=kv-defender] tbody tr").count()) === kvb.defender.length
      && /Access from a suspicious IP address to a key vault/.test(await page.textContent("[data-testid=kv-defender]"))
      && (await page.locator("[data-testid=kv-defender] .fp-link", { hasText: "Jane Citizen" }).count()) >= 1, String((kvb.defender || []).length));
    check("Key Vault: the Azure Policy card lists the non-compliant vaults, the recovery definition tagged",
      (kvb.policy || []).length >= 2 && (await page.locator("[data-testid=kv-policy] tbody tr").count()) === kvb.policy.length
      && (await page.locator("[data-testid=kv-policy] .kv-flag-policy").count()) === kvb.policy.filter((p) => p.recovery).length
      && (await page.locator("[data-testid=kv-findings] li", { hasText: "recovery controls" }).count()) === 1);
    check("Key Vault: the health events card names the event that explains kv-reports' silence",
      (await page.locator("[data-testid=kv-health] li").count()) === (kvb.health || []).length && /explains kv-reports/.test(await page.textContent("[data-testid=kv-health]")));
    const sev = (kvb.findings || []).find((f) => f.kind === "kv_silence" && f.vault === "kv-reports");
    check("Key Vault: the explained silence is a low finding that names the health event", sev && sev.severity === 1
      && /Key vault unavailable/.test(await page.locator("[data-testid=kv-findings] li.sev-1", { hasText: "kv-reports" }).first().textContent()));
    await page.locator(".fp-kv-view .fp-seg button", { hasText: "Azure context" }).click();
    const ctxVaults = await page.$$eval("[data-testid=kv-vaults] tbody tr td:first-child b", (xs) => xs.map((x) => x.textContent).sort());
    check("Key Vault: the Azure context filter keeps the vaults with Defender, policy or health context",
      ["kv-deploy", "kv-dev", "kv-finance", "kv-reports"].every((v) => ctxVaults.includes(v)) && !ctxVaults.includes("kv-signing"), ctxVaults.join(","));
    await page.locator(".fp-kv-view .fp-seg button", { hasText: /^All$/ }).click();
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("keyvault");
    for (const [vault, testid, rx] of [["kv-finance", "kv-vault-defender", /Access from a suspicious IP address/], ["kv-dev", "kv-vault-policy", /deletion protection/],
      ["kv-reports", "kv-vault-silence-health", /Explained by Azure: Resource Health "Key vault unavailable"/]]) {
      await page.locator("[data-testid=kv-vaults] tbody tr", { hasText: vault }).first().click();
      await page.locator(`[data-testid=kv-vault-drawer][data-vault=${vault}]`).waitFor();
      const t = (await page.locator(`[data-testid=${testid}]`).count()) ? await page.textContent(`[data-testid=${testid}]`) : "";
      check(`Key Vault: the ${vault} drawer shows its ${testid.replace("kv-vault-", "")}`, rx.test(t), t.slice(0, 160));
      if (vault === "kv-reports") {
        check("Key Vault: the kv-reports drawer lists its health event", (await page.locator("[data-testid=kv-vault-health] li").count()) >= 1);
        await shot("keyvault-drawer-health");
      }
      await page.waitForTimeout(300);
      await page.keyboard.press("Escape");
      await page.locator("[data-testid=kv-vault-drawer]").waitFor({ state: "detached" });
    }
    await page.locator("[data-testid=kv-vaults] tbody tr", { hasText: "kv-app-prod" }).click();
    const dr = page.locator("[data-testid=kv-vault-drawer]");
    await dr.waitFor();
    await page.waitForTimeout(600);
    check("Key Vault: the vault drawer (callers, objects with critical flags, timeline, sessions)", (await dr.getAttribute("data-vault")) === "kv-app-prod"
      && (await dr.locator("[data-testid=kv-vault-callers] tbody tr").count()) >= 4 && (await dr.locator("[data-testid=kv-vault-objects] .kv-crit").count()) >= 1
      && (await dr.locator("canvas").count()) >= 1 && (await dr.locator("[data-testid=kv-vault-sessions] tbody tr").count()) >= 4);
    await shot("keyvault-drawer");
    await dr.locator("[data-testid=kv-vault-sessions] tbody tr").first().click();
    await page.waitForSelector("[data-testid=session-keyvault]");
    check("Key Vault: a drawer session opens with its Key Vault section", /kv-app-prod/.test(await page.textContent("[data-testid=session-keyvault]")));
    await tab("Key Vault");
    await page.locator("[data-testid=kv-vaults] tbody tr", { hasText: "kv-legacy" }).click();
    await page.waitForSelector("[data-testid=kv-vault-silence]");
    check("Key Vault: a silent vault's drawer explains the silence and its logging change", /silent|No request for/.test(await page.textContent("[data-testid=kv-vault-silence]"))
      && (await page.locator("[data-testid=kv-vault-changes] tbody tr").count()) >= 1);
    check("Key Vault: the silence names the callers still signing in by display name", !/kept signing in/.test(await page.textContent("[data-testid=kv-vault-silence]"))
      || !/(sp|mi|kvcaller):[0-9a-f-]{8}/.test(await page.textContent("[data-testid=kv-vault-silence]")), await page.textContent("[data-testid=kv-vault-silence]"));
    await page.keyboard.press("Escape");
    // a principal with no anomalous session still opens its (normal) session
    const calm = kvb.principals.find((p) => !(p.anomalous_sessions || []).length && (p.sessions || []).length);
    if (calm) {
      const row = page.locator("[data-testid=kv-principals] tbody tr", { hasText: calm.display || calm.entity }).first();
      check("Key Vault: a principal without an anomalous session is clickable", /clickable/.test(await row.getAttribute("class") || ""), calm.display);
      await row.click();
      await page.waitForFunction((sid) => (document.querySelector("[data-testid=session-keyvault]")?.closest("aside, .fp-card, section")?.textContent || "").length > 0 && location.hash.startsWith("#anomalies"), calm.sessions[0], { timeout: 10000 }).catch(() => {});
      check("Key Vault: clicking it opens its session on Anomalies", /^#anomalies/.test(await page.evaluate(() => location.hash)) && (await page.locator("[data-testid=session-keyvault]").count()) === 1);
      await tab("Key Vault");
    }
    // the tab's link to Anomalies presets the Key Vault filter
    await page.locator("[data-testid=kv-open-anomalies] .fp-link").first().click();
    await page.waitForSelector("[data-testid=kv-filter]");
    check("Key Vault: the tab's link opens all sessions on Anomalies filtered to Key Vault activity", (await page.inputValue("[data-testid=kv-filter]")) === "activity"
      && (await page.locator("main .fp-grid.split .fp-table").first().locator("tbody tr.clickable").count()) === kvb.totals.kv_sessions, `${await page.locator("main .fp-grid.split .fp-table").first().locator("tbody tr.clickable").count()} rows`);
    await page.selectOption("[data-testid=kv-filter]", "");
    await page.locator(".fp-seg button", { hasText: "Anomalies" }).first().click();
    await tab("Key Vault");

    // Anomalies: the Key Vault filter and the compact indicator (the table still fits its card)
    await tab("Anomalies");
    await page.selectOption("[data-testid=kv-filter]", "signals");
    await page.waitForTimeout(300);
    const nSig = await page.locator("main .fp-grid.split .fp-table tbody tr.clickable").count();
    const nInd = await page.locator("main .fp-grid.split [data-testid=kv-indicator]").count();
    const fitKv = await page.evaluate(() => { const w = document.querySelector(".fp-table-wrap"); return w.scrollWidth <= w.clientWidth + 1; });
    check("Anomalies: the Key Vault filter keeps sessions with Key Vault signals, each with its indicator; the table fits", nSig >= 5 && nInd === nSig && fitKv, `${nSig} rows, ${nInd} indicators`);
    await page.locator("main .fp-grid.split .fp-table tbody tr.clickable", { hasText: "Jane Citizen" }).first().click();
    await page.waitForFunction(() => /kv-finance/.test(document.querySelector("[data-testid=session-keyvault]")?.textContent || ""), null, { timeout: 10000 });
    const ks = await page.textContent("[data-testid=session-keyvault]");
    check("session panel: the Key Vault section (classes, vaults, objects, list then read, signals)", /read 25/.test(ks) && /kv-finance/.test(ks)
      && (await page.locator("[data-testid=kv-list-read]").count()) === 1 && (await page.locator("[data-testid=kv-session-signals] li").count()) >= 2, ks.slice(0, 200));
    const kd = (await page.locator("[data-testid=kv-session-defender]").count()) ? await page.textContent("[data-testid=kv-session-defender]") : "";
    check("session panel: the Defender alert that names Jane's address, as context", /Access from a suspicious IP address to a key vault/.test(kd) && /matches its address 192\.0\.2\.77|matches its principal/.test(kd)
      && /does not change this session's verdict/.test(kd), kd.slice(0, 200));
    check("session panel: the Key Vault section after CISA and before the campaign and ES context", await page.evaluate(() => {
      const kv = document.querySelector("[data-testid=session-keyvault]");
      const es = document.querySelector("[data-testid=es-ctx-demo]");
      return !!kv && !!es && !!(kv.compareDocumentPosition(es) & Node.DOCUMENT_POSITION_FOLLOWING);
    }));
    await page.locator("[data-testid=session-keyvault]").scrollIntoViewIfNeeded();
    await shot("anomalies-keyvault");
    await page.locator("[data-testid=kv-session-vaults] .fp-link", { hasText: "kv-finance" }).click();
    await page.waitForSelector("[data-testid=kv-vault-drawer][data-vault=kv-finance]");
    check("session panel: a vault opens its drawer on the Key Vault tab", true);
    await page.keyboard.press("Escape");
    await tab("Anomalies");
    await page.selectOption("[data-testid=kv-filter]", "activity");
    await page.waitForTimeout(300);
    check("Anomalies: with Key Vault activity keeps more than with signals", (await page.locator("main .fp-grid.split .fp-table tbody tr.clickable").count()) >= nSig);
    await page.selectOption("[data-testid=kv-filter]", "");

    // the graph: the Key Vault activity preset draws the vaults
    await tab("Identity graph");
    await page.waitForSelector("[data-preset=keyvault]");
    await idle();
    await page.locator("[data-preset=keyvault]").click();
    await page.waitForTimeout(800); await idle();
    await page.waitForTimeout(800);
    const km = (await page.textContent(".fp-gf-status")).match(/([\d,]+) of ([\d,]+) sessions match/);
    const vm = (await page.textContent("main")).match(/· (\d+) vaults ·/);
    check("graph: the Key Vault activity preset keeps the Key Vault sessions and draws their vaults", km && Number(km[1]) > 0 && Number(km[1]) <= kvb.totals.kv_sessions
      && vm && Number(vm[1]) >= 2 && Number(vm[1]) <= kvb.totals.vaults, `${km?.[0]} · ${vm?.[0]}`);
    check("graph: vault legend and counts", (await page.locator("[data-testid=graph-legend-vault]").count()) === 1 && /\d+ vaults/.test(await page.textContent("main")));
    await shot("graph-keyvault");
    await page.locator("[data-preset=keyvault]").click();
    await page.waitForTimeout(600); await idle();

    // Threat IPs drawer: Key Vault calls from the IP
    await tab("Threat IPs");
    await page.fill(".fp-ips input[type=search]", "192.0.2.77");
    await page.waitForTimeout(300);
    if (await page.locator(".fp-ips .fp-table tbody tr.clickable").count()) {
      await page.locator(".fp-ips .fp-table tbody tr.clickable").first().click();
      await page.getByRole("dialog").waitFor();
      check("Threat IPs drawer: Key Vault calls from the IP", /26 authenticated requests/.test(await page.textContent("[data-testid=ip-keyvault]")), await page.textContent("[data-testid=ip-keyvault]"));
      // ipstats.py's row field: outcomes, distinct secrets read and the malicious-reads flag
      check("Threat IPs drawer: the row's Key Vault outcomes and malicious-reads flag", /distinct secrets? read/.test(await page.textContent("[data-testid=ip-keyvault-outcomes]").catch(() => ""))
        && /likely-malicious sessions/.test(await page.textContent("[data-testid=ip-keyvault-flag]").catch(() => "")), await page.textContent("[data-testid=ip-keyvault]"));
      await shot("threat-ips-keyvault");
      await page.keyboard.press("Escape");
    } else check("Threat IPs drawer: Key Vault calls from the IP", false, "192.0.2.77 not listed");
    await page.fill(".fp-ips input[type=search]", "");

    // the search box: a vault name finds the vault, and the row opens its drawer
    await page.fill("[data-testid=search-box]", "kv-payroll");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("[data-testid=search-vaults] tbody tr");
    check("search: a vault name finds the vault and the sessions that used it", /kv-payroll/.test(await page.textContent("[data-testid=search-vaults]"))
      && Number(await page.getAttribute("[data-search-total]", "data-search-total")) >= 2);
    await page.locator("[data-testid=search-vaults] tbody tr").first().click();
    await page.waitForSelector("[data-testid=kv-vault-drawer][data-vault=kv-payroll]");
    check("search: the vault opens its drawer", true);
    await page.keyboard.press("Escape");
  }

  // ---- Azure Storage (streport.py, src/app/storage.js): the tab, an account drawer, the principals and credentials,
  // the session panel's section, the Anomalies filter and indicator, the graph's accounts, the Threat IPs drawer, search
  {
    const stb = await page.evaluate(async () => {
      const d = await (await fetch("demo/data.json")).json();
      const r = d.run.find((x) => x.session_id === "_x:storage");
      return r?.block || null;
    });
    check("Storage: the demo run carries the storage block", !!stb && stb.accounts.length === 4);
    await tab("Storage");
    await page.waitForSelector("[data-testid=st-view]", { timeout: 20000 });
    check("Storage: the tab sits after Key Vault", await page.evaluate(() => {
      const t = [...document.querySelectorAll(".fp-tab")].map((b) => b.textContent);
      return t.findIndex((x) => x.startsWith("Storage")) === t.findIndex((x) => x.startsWith("Key Vault")) + 1;
    }));
    const stt = await page.$$eval("[data-testid=st-tiles] .fp-tile", (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label").textContent, [t.querySelector(".value").textContent, t.querySelector(".note")?.textContent || ""]])));
    check("Storage: tiles (accounts, principals, credentials, reads, bytes out, writes, deletes, denied, anonymous, changes, silent)",
      ["Accounts", "Principals", "Credentials", "Reads", "Bytes out", "Writes", "Deletes", "Denied", "Anonymous", "Config changes", "Silent accounts"].every((k) => stt[k])
      && stt.Accounts[0] === "4" && stt.Principals[0] === "7" && stt.Credentials[0] === "3" && /1 account key · 1 SAS · 1 local user/.test(stt.Credentials[1])
      && stt.Principals[1].startsWith(`${stb.totals.identity_sessions} session`) && stb.totals.identity_sessions < stb.totals.st_sessions
      && /GB$/.test(stt["Bytes out"][0]) && stt["Config changes"][0] === String(stb.totals.changes) && stt.Anonymous[0] === String(stb.totals.anonymous), JSON.stringify(stt));
    check("Storage: every account and principal listed; run findings shown", (await page.locator("[data-testid=st-accounts] tbody tr").count()) === stb.accounts.length
      && (await page.locator("[data-testid=st-principals] tbody tr").count()) === stb.principals.length
      && (await page.locator("[data-testid=st-findings] li").count()) === stb.findings.length);
    const app = page.locator("[data-testid=st-accounts] tbody tr", { hasText: "stappdata01" });
    const lake = page.locator("[data-testid=st-accounts] tbody tr", { hasText: "stdatalake01" });
    check("Storage: account flags (public, recovery off, logging disabled on stappdata01; Defender and malware on stdatalake01; shared key on stbackup01)",
      (await app.locator(".st-flag-public").count()) === 1 && (await app.locator(".st-flag-recovery").count()) === 1 && (await app.locator(".kv-flag-log").count()) === 1
      && (await lake.locator(".kv-flag-defender").count()) === 1 && (await lake.locator(".st-flag-malware").count()) === 1
      && (await page.locator("[data-testid=st-accounts] tbody tr", { hasText: "stbackup01" }).locator(".st-flag-keyuse").count()) === 1, await app.textContent());
    await page.locator("[data-testid=st-view] [aria-label='Account flags'] button", { hasText: "Recovery off" }).click();
    check("Storage: the Recovery off filter keeps stappdata01 only", (await page.locator("[data-testid=st-accounts] tbody tr").count()) === 1 && /stappdata01/.test(await page.textContent("[data-testid=st-accounts]")));
    await page.locator("[data-testid=st-view] [aria-label='Account flags'] button", { hasText: /^All$/ }).click();
    const sas = page.locator("[data-testid=st-principals] tbody tr", { hasText: "SAS 5a5a3c3c on stdatalake01" });
    check("Storage: a credential row has its accounts, volume vs normal and signals", (await sas.count()) === 1 && /stdatalake01/.test(await sas.textContent())
      && /220 objects · 651\.0 MB this run · largest burst 220 · 651\.0 MB \(usual burst ≤ 0 · 0 B\)/.test(await sas.textContent()) && /credential/.test(await sas.textContent())
      && (await sas.locator(".fp-warnnum[data-testid=st-volume]").count()) === 1, await sas.textContent());
    const jn = page.locator("[data-testid=st-principals] tbody tr", { hasText: "Jane Citizen" });
    check("Storage: an identity without Storage history in the baseline is new to Storage", /new to Storage/.test(await jn.textContent()), await jn.textContent());
    await page.locator("[data-testid=st-tile-credentials]").click();
    check("Storage: the Credentials tile filters the table to keys, SAS and local users", (await page.locator("[data-testid=st-principals] tbody tr").count()) === 3);
    await page.locator("[data-testid=st-tile-credentials]").click();
    check("Storage: Activity Log changes and anonymous access listed", (await page.locator("[data-testid=st-changes] tbody tr").count()) === stb.changes.length
      && (await page.locator("[data-testid=st-anonymous] tbody tr").count()) === stb.anonymous.length
      && /first anonymous use/.test(await page.textContent("[data-testid=st-anonymous]")) && /192\.0\.2\.140/.test(await page.textContent("[data-testid=st-anonymous]")));
    check("Storage: the Defender and malware cards list their rows with the sessions they name (context)",
      (await page.locator("[data-testid=st-defender] tbody tr").count()) === stb.defender.length && /Access from a suspicious IP address/.test(await page.textContent("[data-testid=st-defender]"))
      && (await page.locator("[data-testid=st-defender] .fp-link", { hasText: "Jane Citizen" }).count()) >= 1
      && (await page.locator("[data-testid=st-malware] tbody tr").count()) === stb.malware.length && /AgentTesla/.test(await page.textContent("[data-testid=st-malware]")));
    const scov = await page.locator("[data-testid=st-coverage] tbody tr").count();
    const nst = (s) => stb.coverage.filter((c) => c.status === s).length;
    check("Storage: the coverage card lists the 40 catalogue rows", scov === 40 && new RegExp(`${nst("yes")} covered, ${nst("partial")} partly, ${nst("no")} not covered`).test(await page.textContent("[data-testid=st-view]")), `${scov} rows`);
    await page.locator("[data-testid=st-view] [aria-label=Coverage] button", { hasText: "Not covered" }).click();
    check("Storage: coverage filter (not covered)", (await page.locator("[data-testid=st-coverage] tbody tr").count()) === nst("no"));
    await page.locator("[data-testid=st-view] [aria-label=Coverage] button", { hasText: "All rows" }).click();
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("storage");
    // the account drawer: stappdata01 (ransomware: recovery off, logging deleted, deletes, public)
    await app.click();
    const sd = page.locator("[data-testid=st-account-drawer]");
    await sd.waitFor();
    await page.waitForTimeout(500);
    check("Storage: the account drawer (callers by auth, containers, timeline, bytes, recovery, changes, sessions)", (await sd.getAttribute("data-account")) === "stappdata01"
      && (await sd.locator("[data-testid=st-account-callers] tbody tr").count()) >= 2 && (await sd.locator("[data-testid=st-account-containers] tbody tr").count()) >= 2
      && (await sd.locator("canvas").count()) >= 1 && /isVersioningEnabled/.test(await sd.locator("[data-testid=st-account-recovery]").textContent())
      && (await sd.locator("[data-testid=st-account-changes] tbody tr").count()) === stb.changes.filter((c) => c.account === "stappdata01").length
      && (await sd.locator("[data-testid=st-account-sessions] tbody tr").count()) >= 3 && /read · /.test(await sd.locator("[data-testid=st-account-bytes]").textContent()));
    await shot("storage-drawer");
    await page.keyboard.press("Escape");
    await sd.waitFor({ state: "detached" });
    await lake.click();
    await sd.waitFor();
    check("Storage: the stdatalake01 drawer shows its Defender alert and malware result", (await sd.locator("[data-testid=st-account-defender] tbody tr").count()) === 1
      && /AgentTesla/.test(await sd.locator("[data-testid=st-account-malware]").textContent()));
    await sd.locator("[data-testid=st-account-sessions] tbody tr", { hasText: "Jane Citizen" }).first().click();
    await page.waitForSelector("[data-testid=session-storage]");
    check("Storage: a drawer session opens with its Storage section", /stdatalake01/.test(await page.textContent("[data-testid=session-storage]")));
    await tab("Storage");
    // the tab's link to Anomalies presets the Storage filter
    await page.locator("[data-testid=st-open-anomalies] .fp-link").first().click();
    await page.waitForSelector("[data-testid=st-filter]");
    const nAct = await page.locator("main .fp-grid.split .fp-table").first().locator("tbody tr.clickable").count();
    check("Storage: the tab's link opens all sessions on Anomalies filtered to Storage activity", (await page.inputValue("[data-testid=st-filter]")) === "activity" && nAct === stb.totals.st_sessions, `${nAct} rows`);
    await page.selectOption("[data-testid=st-filter]", "");
    await page.locator(".fp-seg button", { hasText: "Anomalies" }).first().click();

    // Anomalies: the Storage filter and the compact indicator; the STORAGE type
    await page.selectOption("[data-testid=st-filter]", "signals");
    await page.waitForTimeout(300);
    const sSig = await page.locator("main .fp-grid.split .fp-table tbody tr.clickable").count();
    const sInd = await page.locator("main .fp-grid.split [data-testid=st-indicator]").count();
    const fitSt = await page.evaluate(() => { const w = document.querySelector(".fp-table-wrap"); return w.scrollWidth <= w.clientWidth + 1; });
    check("Anomalies: the Storage filter keeps sessions with Storage signals, each with its indicator; the table fits", sSig >= 10 && sInd === sSig && fitSt, `${sSig} rows, ${sInd} indicators`);
    await page.locator("main .fp-grid.split .fp-table tbody tr.clickable", { hasText: "Jane Citizen" }).first().click();
    await page.waitForFunction(() => /stdatalake01/.test(document.querySelector("[data-testid=session-storage]")?.textContent || ""), null, { timeout: 10000 });
    const ss = await page.textContent("[data-testid=session-storage]");
    check("session panel: the Storage section (accounts, auth, classes, bytes, list then read, containers, signals)", /read 400/.test(ss) && /Entra identity \(OAuth\) 406/.test(ss)
      && (await page.locator("[data-testid=st-list-read]").count()) === 1 && (await page.locator("[data-testid=st-session-containers] tbody tr").count()) === 5
      && (await page.locator("[data-testid=st-session-signals] li").count()) >= 3 && /GB read/.test(await page.textContent("[data-testid=st-session-bytes]")), ss.slice(0, 200));
    const sdf = (await page.locator("[data-testid=st-session-defender]").count()) ? await page.textContent("[data-testid=st-session-defender]") : "";
    check("session panel: the Defender for Storage alert that names Jane's address, as context", /Access from a suspicious IP address/.test(sdf) && /matches its address 192\.0\.2\.77/.test(sdf)
      && /does not change this session's verdict/.test(sdf), sdf.slice(0, 200));
    check("session panel: the Storage section after the Key Vault section, before the ES context", await page.evaluate(() => {
      const st = document.querySelector("[data-testid=session-storage]");
      const kv = document.querySelector("[data-testid=session-keyvault]");
      const es = document.querySelector("[data-testid=es-ctx-demo]");
      return !!st && !!es && !!(st.compareDocumentPosition(es) & Node.DOCUMENT_POSITION_FOLLOWING) && (!kv || !!(kv.compareDocumentPosition(st) & Node.DOCUMENT_POSITION_FOLLOWING));
    }));
    await page.locator("[data-testid=session-storage]").scrollIntoViewIfNeeded();
    await shot("anomalies-storage");
    // a credential session: the panel says what the caller is
    await page.locator("main .fp-grid.split .fp-table tbody tr.clickable", { hasText: "SAS 5a5a3c3c" }).first().click();
    await page.waitForFunction(() => /storage credential/.test(document.querySelector("[data-testid=st-caller-type]")?.textContent || ""), null, { timeout: 10000 }).catch(() => {});
    check("session panel: a credential session says it is a storage credential, not an identity", /storage credential/.test(await page.textContent("[data-testid=st-caller-type]").catch(() => "")));
    await page.locator("[data-testid=st-session-accounts] .fp-link", { hasText: "stdatalake01" }).first().click();
    await page.waitForSelector("[data-testid=st-account-drawer][data-account=stdatalake01]");
    check("session panel: an account opens its drawer on the Storage tab", true);
    await page.keyboard.press("Escape");
    await tab("Anomalies");
    await page.selectOption("[data-testid=st-filter]", "");
    await page.locator(".fp-seg button", { hasText: "STORAGE" }).first().click();
    await page.waitForTimeout(300);
    const nType = await page.locator("main .fp-grid.split .fp-table tbody tr.clickable").count();
    check("Anomalies: the STORAGE type option keeps the STORAGE anomalies", nType >= 1 && (await page.locator("main .fp-grid.split .fp-badge.type-STORAGE").count()) >= nType, `${nType} rows`);
    await page.locator(".fp-seg button", { hasText: "Any type" }).first().click();

    // the graph: the Storage activity preset draws the accounts
    await tab("Identity graph");
    await page.waitForSelector("[data-preset=storage]");
    await idle();
    await page.locator("[data-preset=storage]").click();
    await page.waitForTimeout(800); await idle();
    await page.waitForTimeout(800);
    const sm = (await page.textContent(".fp-gf-status")).match(/([\d,]+) of ([\d,]+) sessions match/);
    const am = (await page.textContent("main")).match(/· (\d+) storage accounts ·/);
    check("graph: the Storage activity preset keeps the Storage sessions and draws their accounts", sm && Number(sm[1]) > 0 && Number(sm[1]) <= stb.totals.st_sessions
      && am && Number(am[1]) >= 2 && Number(am[1]) <= stb.accounts.length, `${sm?.[0]} · ${am?.[0]}`);
    check("graph: storage legend and Show: storage ticked", (await page.locator("[data-testid=graph-legend-storage]").count()) === 1);
    await shot("graph-storage");
    await page.locator("[data-preset=storage]").click();
    await page.waitForTimeout(600); await idle();

    // Threat IPs drawer: Storage requests from Jane's address
    await tab("Threat IPs");
    await page.fill(".fp-ips input[type=search]", "192.0.2.77");
    await page.waitForTimeout(300);
    if (await page.locator(".fp-ips .fp-table tbody tr.clickable").count()) {
      await page.locator(".fp-ips .fp-table tbody tr.clickable").first().click();
      await page.getByRole("dialog").waitFor();
      check("Threat IPs drawer: Storage requests from the IP", /406 requests by 1 caller/.test(await page.textContent("[data-testid=ip-storage]")) && /stdatalake01/.test(await page.textContent("[data-testid=ip-storage]")),
        await page.textContent("[data-testid=ip-storage]"));
      // the engine's per-IP figures (ipstats.st_ip_rows): outcomes and operations
      check("Threat IPs drawer: the engine's Storage outcomes and operations for the IP", (await page.locator("[data-testid=ip-storage-ops]").count()) === 1
        && /ok \d/.test(await page.textContent("[data-testid=ip-storage-outcomes]")), await page.textContent("[data-testid=ip-storage]"));
      await page.locator("[data-testid=ip-storage]").scrollIntoViewIfNeeded();
      await shot("threat-ips-storage");
      await page.keyboard.press("Escape");
    } else check("Threat IPs drawer: Storage requests from the IP", false, "192.0.2.77 not listed");
    await page.fill(".fp-ips input[type=search]", "");
    // Storage callers with no row in the table (a key, SAS or anonymous caller with no sign-in): blocks.ips.storage.st_only
    {
      const sto = await page.evaluate(async () => {
        const d = await (await fetch("demo/data.json")).json();
        const parts = d.run.filter((r) => r.session_id === "_x:ips").sort((a, b) => a.part - b.part);
        return parts.length ? JSON.parse(parts.map((p) => p.text).join("")).storage || null : null;
      });
      const n = await page.locator("[data-testid=ips-st-only] tbody tr").count();
      const txt = n ? await page.textContent("[data-testid=ips-st-only]") : "";
      check("Threat IPs: the most suspicious Storage callers with no sign-in row are listed first, each with its Scan button", sto && sto.st_only.length > 0
        && n === Math.min(15, sto.st_only.length) && txt.includes(sto.st_only[0].ip)
        && (await page.locator("[data-testid=ips-st-only] button", { hasText: "Scan" }).count()) === n, `${n} rows of ${sto?.st_only?.length}`);
      await page.locator("[data-testid=ips-st-only]").scrollIntoViewIfNeeded().catch(() => {});
      await shot("ips-st-only");
      if (sto && sto.st_only.length > 15) {
        await page.locator("[data-testid=ips-st-only-all]").click();
        check("Threat IPs: Show all lists every Storage caller with no row", (await page.locator("[data-testid=ips-st-only] tbody tr").count()) === sto.st_only.length);
      }
    }

    // the search box: a container name finds its account, and the row opens the drawer; an address finds the accounts it called
    await page.fill("[data-testid=search-box]", "partner-inbox");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("[data-testid=search-accounts] tbody tr");
    check("search: a container name finds its account and the sessions that used it", /stdatalake01/.test(await page.textContent("[data-testid=search-accounts]"))
      && /partner-inbox/.test(await page.textContent("[data-testid=search-containers]")) && Number(await page.getAttribute("[data-search-total]", "data-search-total")) >= 2);
    await page.locator("[data-testid=search-accounts] tbody tr").first().click();
    await page.waitForSelector("[data-testid=st-account-drawer][data-account=stdatalake01]");
    check("search: the account opens its drawer", true);
    await page.keyboard.press("Escape");
    await page.fill("[data-testid=search-box]", "192.0.2.140");
    await page.press("[data-testid=search-box]", "Enter");
    await page.waitForSelector("[data-testid=search-accounts] tbody tr", { timeout: 10000 }).catch(() => {});
    check("search: an anonymous hunter's address finds the account it hunted", /stcdnweb01/.test(await page.textContent("[data-testid=search-accounts]").catch(() => "")));
    await page.fill("[data-testid=search-box]", "");
  }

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
      && doc.exported_at && doc.run.results.length === LIVE_N && doc.run.meta.baseline === "default" && ["patterns", "cisa", "ips", "lookup", "escontext", "campaigns", "classes", "archetypes", "keyvault"].every((k) => doc.run.blocks[k]) && /^entraprint-run-default-\d{12}\.json$/.test(rep.name)
      && doc.run.meta.engine && doc.run.meta.score_distribution, // the _run row as the engine sent it, not rebuilt
      `${rep.name} ${(rep.text.length / 1048576).toFixed(1)} MB, ${doc.run.results.length} sessions, blocks [${Object.keys(doc.run.blocks)}]`);
    const jl = await save("Results JSONL");
    const lines = jl.text.trim().split("\n");
    check("export Results JSONL (one session per line)", lines.length === LIVE_N && JSON.parse(lines[0]).session_id, `${lines.length} lines`);
    const csv = await save("CSV");
    const rows = csv.text.trim().split("\r\n");
    check("export CSV (one row per session, key columns)", rows.length === LIVE_N + 1 && rows[0].includes(",top_pattern,cisa") && rows[0].startsWith("start,end,identity,display,kind,types,verdict,risk,nn_score") && rows[0].includes(",summary,") && rows[0].includes(",attack_techniques,") && rows[0].includes(",ips,"), rows[0]);
    // the archetype columns (archetypes.py): id, label, emerging 1 / 0 - the planted sprays are emerging N groups
    // (then the Key Vault columns, kvreport.compact, and the storage ones, streport.compact: empty for a
    // session without Key Vault or storage requests)
    const emergingRows = rows.filter((r) => /,N\d+,"?[^,]*.*,1,,,,,,,,,$/.test(r));
    const kvRows = rows.filter((r) => /,kv-finance,25,[^,]*kv_bulk_read/.test(r));
    const stRows = rows.filter((r) => /,stdatalake01,\d+,\d+,[^,]*st_bulk_read/.test(r));
    check("export CSV carries the archetype, Key Vault and storage columns", rows[0].endsWith(",archetype,archetype_label,archetype_emerging,kv_ops,kv_vaults,kv_distinct_objects,kv_signals,st_ops,st_accounts,st_objects,st_bytes_out,st_signals") && emergingRows.length >= 14 && kvRows.length >= 1
      && stRows.length >= 1 && rows.slice(1).some((r) => /,A\d\d,.*,0,,,,,,,,,$/.test(r)), `${emergingRows.length} rows of emerging archetypes, ${kvRows.length} Key Vault harvest rows, ${stRows.length} storage bulk-read rows`);
    const bl = JSON.parse((await save("Baseline JSON")).text);
    check("export the baseline (info and sessions)", bl.format === "entraprint-baseline" && bl.info.sessions === BASE_N && bl.sessions.length === BASE_N, `${bl.sessions.length} sessions`);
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
    check("import a Report JSON: it opens read-only with a banner", t2["Anomalous sessions"] === "91" && t2["Sessions analysed"] === String(LIVE_N)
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
      check("a CLI report (detect --ui-report) opens read-only", t3["Sessions analysed"] === String(LIVE_N), JSON.stringify(t3));
      await tab("Data & baseline");
    }

    // a report made before the pattern library: the Patterns tab says so, and still lists the library
    {
      const old = JSON.parse(JSON.stringify(doc));
      delete old.run.blocks.patterns;
      for (const r of old.run.results) delete r.patterns;
      const oldFile = path.join(OUT, "old-report.json");
      fs.writeFileSync(oldFile, JSON.stringify(old));
      await page.setInputFiles("[data-testid=import-file]", oldFile);
      await page.waitForFunction(() => /old-report\.json/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
      await tab("Patterns");
      await page.waitForSelector("[data-testid=patterns-unscored]");
      const n = await page.locator("[data-testid=pattern-library] tbody tr").count();
      const ptext = await page.textContent("main");
      check("an old report without pattern scores: the Patterns tab says so and lists the library without counts",
        n >= 18 && /Pattern library \(\d+\)/.test(ptext) && !/This is the static demo/.test(ptext), `${n} patterns`);
      await shot("import-old-patterns");
      await tab("Data & baseline");
    }

    // a report made before Key Vault support: the Key Vault tab says what to collect;
    // a run against a baseline without Key Vault history says to rebuild it
    {
      const old = JSON.parse(JSON.stringify(doc));
      delete old.run.blocks.keyvault;
      for (const r of old.run.results) delete r.keyvault;
      const oldFile = path.join(OUT, "old-report-kv.json");
      fs.writeFileSync(oldFile, JSON.stringify(old));
      await page.setInputFiles("[data-testid=import-file]", oldFile);
      await page.waitForFunction(() => /old-report-kv\.json/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
      await tab("Key Vault");
      await page.waitForSelector("[data-testid=kv-empty]");
      check("an old report without Key Vault: the empty state says what to collect", /No Key Vault records in this run/.test(await page.textContent("main"))
        && /AuditEvent/.test(await page.textContent("main")) && /Activity Log/.test(await page.textContent("main")));
      await shot("import-old-keyvault");
      await tab("Anomalies");
      check("an old report without Key Vault: no Key Vault filter on Anomalies", !(await page.locator("[data-testid=kv-filter]").count()));
      await tab("Identity graph");
      await page.waitForSelector("[data-preset=clear]", { timeout: 30000 });
      check("an old report without Key Vault: no Key Vault preset on the graph", !(await page.locator("[data-preset=keyvault]").count()));
      // a report from before the Activity Log context: no defender / health / policy, no kv_defender, no vault
      // context: the tab and the session section render without them
      {
        const pre = JSON.parse(JSON.stringify(doc));
        const pb = pre.run.blocks.keyvault;
        delete pb.defender; delete pb.health; delete pb.policy;
        pb.findings = pb.findings.filter((f) => f.kind !== "kv_policy_recovery").map((f) => { const g = { ...f }; delete g.health; return g; });
        for (const v of pb.vaults) { delete v.defender; delete v.health; delete v.policy; delete v.region; if (v.silence) delete v.silence.health; }
        for (const r of pre.run.results) delete r.kv_defender;
        for (const a of pre.run.anomalies || []) delete a.kv_defender;
        const preFile = path.join(OUT, "pre-context-report-kv.json");
        fs.writeFileSync(preFile, JSON.stringify(pre));
        await tab("Data & baseline");
        await page.setInputFiles("[data-testid=import-file]", preFile);
        await page.waitForFunction(() => /pre-context-report-kv\.json/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
        await tab("Key Vault");
        await page.waitForSelector("[data-testid=kv-view]");
        check("an older report without the Activity Log context: the tab renders, with no Defender, policy or health card",
          !(await page.locator("[data-testid=kv-defender], [data-testid=kv-policy], [data-testid=kv-health]").count())
          && (await page.locator("[data-testid=kv-vaults] tbody tr").count()) === pb.vaults.length);
        await page.locator("[data-testid=kv-vaults] tbody tr", { hasText: "kv-finance" }).first().click();
        await page.locator("[data-testid=kv-vault-drawer][data-vault=kv-finance]").waitFor();
        check("an older report without the Activity Log context: a vault drawer opens without context sections", !(await page.locator("[data-testid=kv-vault-defender]").count()));
        await page.waitForTimeout(300);
        await page.keyboard.press("Escape");
        await page.locator("[data-testid=kv-vault-drawer]").waitFor({ state: "detached" });
        const pj = pb.principals.find((p) => p.display === "Jane Citizen");
        if (pj) {
          await page.locator("[data-testid=kv-principals] tbody tr", { hasText: "Jane Citizen" }).first().click();
          await page.waitForSelector("[data-testid=session-keyvault]", { timeout: 10000 }).catch(() => {});
          check("an older report without the Activity Log context: the session section has no Defender line",
            (await page.locator("[data-testid=session-keyvault]").count()) === 1 && !(await page.locator("[data-testid=kv-session-defender]").count()));
        }
        await tab("Data & baseline");
      }
      const nohist = JSON.parse(JSON.stringify(doc));
      nohist.run.blocks.keyvault.history = false;
      nohist.run.blocks.keyvault.notes = ["the baseline has no Key Vault history: rebuild it with the Key Vault records (no vault silence, and no novelty in the sessions' signals)"];
      // as the engine writes it (entraprint detect --ui-report against a baseline built without Key
      // Vault): no baseline breadth for anyone; only ANOMALOUS sessions carry features, so only they
      // have the note; a normal Key Vault session has its "keyvault" entry and no features
      for (const p of nohist.run.blocks.keyvault.principals) p.baseline = null;
      const nhNote = "the baseline has no Key Vault history: rebuild it";
      for (const r of nohist.run.results) {
        if (!r.keyvault) continue;
        if (r.types?.length && r.features?.keyvault) r.features.keyvault.notes = [nhNote];
        else if (r.features) delete r.features;
      }
      // a normal Key Vault session (no features, no note): its panel must not claim it matched a history
      const isQuiet = (r) => r && r.keyvault && !r.types?.length && !r.features && !(r.signals || []).some((x) => String(x.kind || "").startsWith("kv_"));
      const byId = new Map(nohist.run.results.map((r) => [r.session_id, r]));
      const qrow = nohist.run.blocks.keyvault.principals.find((p) => !(p.anomalous_sessions || []).length && isQuiet(byId.get((p.sessions || [])[0])));
      const quiet = qrow ? byId.get(qrow.sessions[0]) : null;
      // a Key Vault caller IP with no sign-in row (the Threat IPs card "Key Vault callers not in the table")
      const kvi = nohist.run.blocks.ips?.keyvault;
      if (kvi) {
        kvi.kv_only = [{ ip: "198.51.100.77", requests: 12, secrets_read: 4, denied: 1, firewall: 0, unauth: 2, throttled: 0, changes: 0, ok: 9,
          vaults: ["kv-app-prod"], vaults_more: 0, callers: [["svc-orders-api", 12]], callers_more: 0, sign_ins: false, malicious_reads: 0,
          worst_verdict: null }];
        kvi.kv_only_total = 1; kvi.kv_only_more = 0;
      }
      const nhFile = path.join(OUT, "nohist-report-kv.json");
      fs.writeFileSync(nhFile, JSON.stringify(nohist));
      await tab("Data & baseline");
      await page.setInputFiles("[data-testid=import-file]", nhFile);
      await page.waitForFunction(() => /nohist-report-kv\.json/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
      await tab("Key Vault");
      await page.waitForSelector("[data-testid=kv-view]");
      check("a baseline without Key Vault history: the tab says to rebuild it", /rebuild it/.test(await page.textContent("[data-testid=kv-no-history]")));
      const brs = await page.$$eval("[data-testid=kv-breadth]", (xs) => xs.map((x) => x.textContent));
      check("a baseline without Key Vault history: no principal is called new to Key Vault or marked wide", brs.length > 0 && brs.every((t) => /no Key Vault history/.test(t) && !/new to Key Vault/.test(t))
        && !(await page.locator("[data-testid=kv-principals] .fp-warnnum[data-testid=kv-breadth]").count()), brs.slice(0, 3).join(" | "));
      check("a baseline without Key Vault history: the report has a normal Key Vault session without features", !!quiet);
      if (quiet) {
        {
          await page.locator("[data-testid=kv-principals] tbody tr", { hasText: qrow.display || qrow.entity }).first().click();
          await page.waitForSelector("[data-testid=kv-no-signal]", { timeout: 10000 }).catch(() => {});
          const ns = (await page.locator("[data-testid=kv-no-signal]").count()) ? await page.textContent("[data-testid=kv-no-signal]") : "";
          const banner = (await page.locator("[data-testid=session-keyvault] [data-testid=kv-no-history]").count()) > 0;
          check("a baseline without Key Vault history: a normal session (no note of its own) says novelty is off, with the rebuild banner",
            /novelty is off/.test(ns) && !/matched the identity/.test(ns) && banner, ns);
          await shot("nohist-normal-session");
          await tab("Key Vault");
        }
      }
      if (kvi) {
        await tab("Threat IPs");
        await page.waitForSelector("[data-testid=ips-kv-only]", { timeout: 15000 }).catch(() => {});
        const kvo = (await page.locator("[data-testid=ips-kv-only] tbody tr").count());
        const txt = kvo ? await page.textContent("[data-testid=ips-kv-only]") : "";
        check("Threat IPs: a Key Vault caller with no sign-in row is listed with its Scan button",
          kvo === 1 && /198\.51\.100\.77/.test(txt) && /svc-orders-api/.test(txt)
          && (await page.locator("[data-testid=ips-kv-only] button", { hasText: "Scan" }).count()) === 1, txt.slice(0, 160));
        await shot("ips-kv-only");
      }
      await tab("Data & baseline");
    }

    // a report made before Storage support: the Storage tab says what to collect, no filter, no preset; a baseline
    // without Storage history says to rebuild it; a block from before the page fields (timeline, recovery, window)
    {
      const old = JSON.parse(JSON.stringify(doc));
      delete old.run.blocks.storage;
      for (const r of old.run.results) { delete r.storage; delete r.st_defender; if (r.features) delete r.features.storage; }
      const oldFile = path.join(OUT, "old-report-st.json");
      fs.writeFileSync(oldFile, JSON.stringify(old));
      await page.setInputFiles("[data-testid=import-file]", oldFile);
      await page.waitForFunction(() => /old-report-st\.json/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
      await tab("Storage");
      await page.waitForSelector("[data-testid=st-empty]");
      check("an old report without Storage: the empty state says what to collect", /No Azure Storage records in this run/.test(await page.textContent("main"))
        && /StorageRead/.test(await page.textContent("main")) && /Activity Log/.test(await page.textContent("main")));
      await shot("import-old-storage");
      await tab("Anomalies");
      check("an old report without Storage: no Storage filter or STORAGE type on Anomalies", !(await page.locator("[data-testid=st-filter]").count())
        && !(await page.locator(".fp-seg button", { hasText: "STORAGE" }).count()));
      await tab("Identity graph");
      await page.waitForSelector("[data-preset=clear]", { timeout: 30000 });
      check("an old report without Storage: no Storage preset on the graph", !(await page.locator("[data-preset=storage]").count()));
      await tab("Data & baseline");

      const pre = JSON.parse(JSON.stringify(doc));
      const sb = pre.run.blocks.storage;
      delete sb.window; delete sb.defender; delete sb.malware; delete sb.health; delete sb.policy; delete sb.coverage;
      for (const a of sb.accounts) { delete a.timeline; delete a.timeline_dropped; delete a.recovery; for (const d of a.defender || []) delete d.kind; }
      // an account silent the whole run, from before streport gave such an account a row: the finding only
      sb.findings = [...(sb.findings || []), { kind: "st_silence", severity: 2, account: "starchive01", ts: sb.accounts[0].first, catalogue: ["ST-027"],
        text: "starchive01 silent for 6.0 h at the end of the run, with no request in the whole run: the baseline expected about 40 requests in that time" }];
      const preFile = path.join(OUT, "pre-page-report-st.json");
      fs.writeFileSync(preFile, JSON.stringify(pre));
      await page.setInputFiles("[data-testid=import-file]", preFile);
      await page.waitForFunction(() => /pre-page-report-st\.json/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
      await tab("Storage");
      await page.waitForSelector("[data-testid=st-view]");
      check("an older Storage block: the tab renders without context cards or coverage rows, recovery still flagged from the changes",
        !(await page.locator("[data-testid=st-defender], [data-testid=st-malware], [data-testid=st-coverage]").count())
        && (await page.locator("[data-testid=st-accounts] tbody tr", { hasText: "stappdata01" }).locator(".st-flag-recovery").count()) === 1);
      await page.locator("[data-testid=st-accounts] tbody tr", { hasText: "stdatalake01" }).first().click();
      await page.locator("[data-testid=st-account-drawer]").waitFor();
      check("an older Storage block: the drawer says there is no timeline, and lists the account's own Defender rows",
        (await page.locator("[data-testid=st-no-timeline]").count()) === 1 && (await page.locator("[data-testid=st-account-defender] li").count()) === 2);
      await page.keyboard.press("Escape");
      // the Silent tile counts the account with no request, its filter lists it, and its drawer opens
      const silentTile = await page.textContent("[data-testid=st-tile-silent]");
      await page.locator("[data-testid=st-tile-silent]").click();
      const silentRows = await page.$$eval("[data-testid=st-accounts] tbody tr", (rs) => rs.map((r) => r.textContent));
      check("an account silent the whole run: the Silent tile, its filter and the table agree", /Silent accounts\s*1(?!\d)/.test(silentTile) && silentRows.length === 1
        && /starchive01/.test(silentRows[0]) && /none this run/.test(silentRows[0]), `${silentTile} | ${silentRows.join(" | ")}`);
      await page.locator("[data-testid=st-accounts] tbody tr", { hasText: "starchive01" }).first().click();
      await page.locator("[data-testid=st-account-drawer][data-account=starchive01]").waitFor({ timeout: 10000 });
      check("an account silent the whole run: its drawer says so", /no request in the whole run/.test(await page.textContent("[data-testid=st-account-silence]")));
      await shot("storage-silent-drawer");
      await page.keyboard.press("Escape");
      await page.locator("[data-testid=st-tile-silent]").click();
      await tab("Data & baseline");

      const nh = JSON.parse(JSON.stringify(doc));
      nh.run.blocks.storage.history = false;
      nh.run.blocks.storage.notes = ["the baseline has no Azure Storage history: rebuild it with the Storage records (no account silence, and no novelty in the sessions' signals)"];
      for (const x of nh.run.blocks.storage.principals) x.baseline = null;
      for (const a of nh.run.blocks.storage.accounts) a.baseline = null;
      const nhFile = path.join(OUT, "nohist-report-st.json");
      fs.writeFileSync(nhFile, JSON.stringify(nh));
      await page.setInputFiles("[data-testid=import-file]", nhFile);
      await page.waitForFunction(() => /nohist-report-st\.json/.test(document.querySelector("[data-testid=import-banner]")?.textContent || ""), null, { timeout: 30000 });
      await tab("Storage");
      await page.waitForSelector("[data-testid=st-view]");
      check("a baseline without Storage history: the tab says to rebuild it", /rebuild it/.test(await page.textContent("[data-testid=st-no-history]")));
      const vols = await page.$$eval("[data-testid=st-volume]", (xs) => xs.map((x) => x.textContent));
      check("a baseline without Storage history: no caller is called new to Storage or marked wide", vols.length > 0 && vols.every((t) => /no Storage history/.test(t) && !/new to Storage/.test(t))
        && !(await page.locator("[data-testid=st-principals] .fp-warnnum[data-testid=st-volume]").count()), vols.slice(0, 3).join(" | "));
      await page.locator("[data-testid=st-principals] tbody tr", { hasText: "mi-storage-web" }).first().click();
      await page.waitForSelector("[data-testid=session-storage]", { timeout: 10000 }).catch(() => {});
      check("a baseline without Storage history: a normal storage session says novelty is off, with the rebuild banner",
        /novelty is off/.test(await page.textContent("[data-testid=st-no-signal]").catch(() => "")) && (await page.locator("[data-testid=session-storage] [data-testid=st-no-history]").count()) === 1);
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
  await tab("Patterns");
  // the IP scan checks reload the page (page.goto), which drops the pattern picked earlier: pick it again
  if (!(await page.$("[data-testid=pattern-definition]"))) await page.locator("[data-testid=pattern-library] tbody tr", { hasText: "Device-code phishing" }).click();
  await page.waitForSelector("[data-testid=pattern-sessions] tbody tr");
  await shot("patterns-dark");
  await page.locator("[data-testid=archetypes-emerging] tbody tr", { hasText: "N1 " }).click();
  await page.waitForSelector("[data-testid=archetype-sessions] tbody tr");
  await page.locator("section[data-section=emerging]").scrollIntoViewIfNeeded();
  await shot("archetypes-emerging-dark");
  await tab("Threat IPs");
  await page.waitForTimeout(800);
  await shot("threat-ips-dark");
  await page.locator(".fp-ips .fp-table tbody tr").first().click();
  await page.waitForTimeout(800);
  check("Threat IPs drawer in dark", (await page.getByRole("dialog").count()) === 1);
  await shot("threat-ips-drawer-dark");
  await page.keyboard.press("Escape");
  await tab("Key Vault");
  await page.waitForSelector("[data-testid=kv-view]");
  await page.waitForTimeout(400);
  await shot("keyvault-dark");
  await page.locator("[data-testid=kv-vaults] tbody tr", { hasText: "kv-app-prod" }).click();
  await page.waitForSelector("[data-testid=kv-vault-drawer] canvas");
  await page.waitForTimeout(600);
  check("Key Vault drawer in dark", (await page.getByRole("dialog").count()) === 1);
  await shot("keyvault-drawer-dark");
  await page.keyboard.press("Escape");
  await tab("Storage");
  await page.waitForSelector("[data-testid=st-view]");
  await page.waitForTimeout(400);
  await shot("storage-dark");
  await page.locator("[data-testid=st-accounts] tbody tr", { hasText: "stappdata01" }).click();
  await page.waitForSelector("[data-testid=st-account-drawer] canvas");
  await page.waitForTimeout(600);
  check("Storage drawer in dark", (await page.getByRole("dialog").count()) === 1);
  await shot("storage-drawer-dark");
  await page.keyboard.press("Escape");
  await tab("Anomalies");
  await page.selectOption("[data-testid=st-filter]", "signals");
  await page.locator("main .fp-grid.split .fp-table tbody tr.clickable", { hasText: "svc-ops-runner" }).first().click();
  await page.waitForSelector("[data-testid=session-storage]");
  await page.locator("[data-testid=session-storage]").scrollIntoViewIfNeeded();
  await shot("anomalies-storage-dark");
  await page.selectOption("[data-testid=st-filter]", "");
  await tab("Identity graph");
  await page.waitForSelector("[data-preset=storage]");
  await idle();
  await page.locator("[data-preset=storage]").click();
  await page.waitForTimeout(1200); await idle();
  await shot("graph-storage-dark");
  await page.locator("[data-preset=storage]").click();
  await page.waitForTimeout(600); await idle();
  await tab("Campaigns");
  await page.waitForSelector(".fp-camps .fp-table tbody tr");
  await page.locator(".fp-camps .fp-table tbody tr").first().click();
  await page.waitForSelector("[data-testid=campaign-detail]");
  await page.waitForTimeout(400);
  check("Campaigns in dark: the kill chain marks its stages", (await page.locator("[data-testid=campaign-detail] .fp-kc-step.on").count()) >= 2);
  await shot("campaigns-dark");
  await page.fill("[data-testid=search-box]", "192.0.2.160/30");
  await page.press("[data-testid=search-box]", "Enter");
  await page.waitForSelector("[data-testid=search-view]");
  await page.waitForTimeout(500);
  await shot("search-dark");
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

  {
    // classification in the dark theme: the matrix and the chips
    if (!(await page.evaluate(() => document.querySelector(".fp-root").dataset.theme === "dark"))) await page.click("button[title='Toggle light/dark']");
    await tab("Overview");
    const mx = page.locator("[data-testid=class-matrix]");
    await mx.waitFor({ timeout: 10000 });
    await mx.scrollIntoViewIfNeeded();
    await page.locator(".fp-card", { has: mx }).screenshot({ path: path.join(OUT, "classes-matrix-dark.png") });
    await mx.locator("[data-cell='attack/partial']").click();
    await page.waitForSelector("main .fp-grid.split .fp-table tbody [data-testid=class-chip]");
    await page.locator("main .fp-grid.split .fp-table tbody tr.clickable").first().click();
    await page.waitForSelector("[data-testid=session-class]");
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("classes-anomalies-dark");
    check("classification in the dark theme", (await page.locator("main [data-testid=class-chip]").count()) >= 2);
    await page.locator("[data-testid=class-filter] button").click();
  }

  {
    // a deep link edited in the open page applies at once (hashchange), without a reload
    await page.evaluate(() => { location.hash = "#anomalies?class=attack/attempted"; });
    await page.waitForSelector("[data-testid=class-filter]", { timeout: 10000 });
    await page.waitForTimeout(400);
    const okAn = (await page.inputValue("select[aria-label='Class outcome']")) === "attempted";
    await page.evaluate(() => { location.hash = "#search?q=192.0.2.140"; });
    await page.waitForSelector("text=Search: 192.0.2.140", { timeout: 10000 }).catch(() => {});
    check("a deep link changed in the open page applies without a reload", okAn && /Search: 192\.0\.2\.140/.test(await page.textContent(".fp-main")));
    if (await page.locator("[data-testid=class-filter] button").count()) await page.locator("[data-testid=class-filter] button").click();

    // "/" while the Threat IPs drawer is open keeps the focus in the drawer
    await tab("Threat IPs");
    await page.fill(".fp-ips input[type=search]", "192.0.2.140");
    await page.locator(".fp-ips .fp-table tbody tr").first().click();
    await page.getByRole("dialog").waitFor();
    await page.getByRole("dialog").getByRole("button", { name: "Scan this IP" }).focus();
    await page.keyboard.press("/");
    check("'/' with the Threat IPs drawer open keeps the focus in the drawer", await page.evaluate(() => !!document.activeElement?.closest(".fp-drawer")));
    await page.keyboard.press("Escape");

    // at 1280 px every tab fits the tab bar (fourteen tabs with Storage): nothing behind the scroll
    await page.setViewportSize({ width: 1280, height: 900 });
    const nav1280 = await page.evaluate(() => { const t = document.querySelector(".fp-tabs"); const r = t.getBoundingClientRect();
      return { fits: t.scrollWidth <= t.clientWidth + 1, hidden: [...t.querySelectorAll('[role="tab"]')].filter((b) => b.getBoundingClientRect().right > r.right + 1).map((b) => b.textContent) }; });
    check("1280 px: every tab fits the tab bar", nav1280.fits, nav1280.hidden.join(", "));
    await shot("tabs-1280");
    // at 1024 px the header keeps one line and the sticky tab bar sits under it, not behind it
    await page.setViewportSize({ width: 1024, height: 800 });
    await tab("Anomalies");
    await page.waitForTimeout(300);
    await page.evaluate(() => window.scrollTo(0, 600));
    await page.waitForTimeout(300);
    const geo = await page.evaluate(() => {
      const h = document.querySelector(".fp-header").getBoundingClientRect();
      const t = document.querySelector(".fp-tabs");
      return { hb: h.bottom, hh: h.height, tt: t.getBoundingClientRect().top, over: t.scrollWidth > t.clientWidth, fade: t.classList.contains("more-right") || t.classList.contains("more-left") };
    });
    check("1024 px: one-line header, the tab bar below it when scrolled, a fade when tabs overflow",
      geo.hh < 60 && Math.abs(geo.tt - geo.hb) <= 1.5 && (!geo.over || geo.fade), JSON.stringify(geo));
    await shot("header-1024");
    await page.selectOption("[data-testid=kv-filter]", "signals");
    await page.waitForTimeout(300);
    check("1024 px: the Anomalies table with Key Vault indicators fits its card", await page.evaluate(() => { const w = document.querySelector(".fp-table-wrap"); return w.scrollWidth <= w.clientWidth + 1; }));
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("anomalies-keyvault-1024");
    await page.selectOption("[data-testid=kv-filter]", "");
    await tab("Key Vault");
    await page.waitForSelector("[data-testid=kv-view]");
    await page.waitForTimeout(300);
    check("1024 px: the Key Vault tables fit their cards", await page.evaluate(() => [...document.querySelectorAll(".fp-kv-view .fp-table-wrap")].every((w) => w.scrollWidth <= w.clientWidth + 1)));
    await shot("keyvault-1024");
    await tab("Anomalies");
    await page.selectOption("[data-testid=st-filter]", "signals");
    await page.waitForTimeout(300);
    check("1024 px: the Anomalies table with Storage indicators fits its card", await page.evaluate(() => { const w = document.querySelector(".fp-table-wrap"); return w.scrollWidth <= w.clientWidth + 1; }));
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("anomalies-storage-1024");
    await page.selectOption("[data-testid=st-filter]", "");
    await tab("Storage");
    await page.waitForSelector("[data-testid=st-view]");
    await page.waitForTimeout(300);
    const stFit = await page.evaluate(() => [...document.querySelectorAll("[data-testid=st-view] .fp-table-wrap")].map((w) => w.scrollWidth - w.clientWidth));
    check("1024 px: the Storage tables fit their cards", stFit.every((d) => d <= 1), stFit.join(","));
    await shot("storage-1024");
    await page.locator("[data-testid=st-accounts] tbody tr", { hasText: "stdatalake01" }).click();
    await page.waitForSelector("[data-testid=st-account-drawer] canvas");
    await page.waitForTimeout(500);
    await shot("storage-drawer-1024");
    await page.keyboard.press("Escape");
    await tab("Settings");
    await page.waitForTimeout(200);
    check("1024 px: the selected tab is scrolled into view", await page.evaluate(() => {
      const t = document.querySelector(".fp-tabs").getBoundingClientRect();
      const b = document.querySelector(".fp-tab[aria-selected=true]").getBoundingClientRect();
      return b.left >= t.left - 1 && b.right <= t.right + 1;
    }));
    await page.setViewportSize({ width: 1440, height: 1000 });
  }

  check("no page errors", !errors.length, errors.join(" | "));
  await browser.close();
  const failed = checks.filter((c) => !c.ok).length;
  console.log(`${checks.length - failed} of ${checks.length} demo checks passed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
