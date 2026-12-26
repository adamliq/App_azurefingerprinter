// node --test test/  (npm test): the page's own computations, outside a browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildGraph, columnsLayout, forceLayout, sessionLabel, NO_FILTER, structFilter, activeCount, PRESETS, presetActive, applyPreset, filterCounts,
  graphMatch, hideCounts, statusText, nodeRows, linkRows, NODE_COLS, LINK_COLS, toCsv, scopeSessions, sortRows, dimsSomething, filterSessions } from "../src/app/graph.js";
import { exactKnn, pca2, sparseStats } from "../src/app/project.js";

const edge = (ip, app, failed = 0) => ({ ip, asn: 13335, location: "Sydney, AU", app, resource: "Microsoft Graph", client: "Browser", sign_ins: 1 + failed, succeeded: 1, failed, interactive: 1, errors: {}, offset_s: 0 });
const run = { results: [
  { session_id: "a@contoso.com@20261214T100000Z", entity: "a@contoso.com", display: "A", kind: "user", types: ["OUTLIER"], nn_score: 0.4, cluster: null, signal_kinds: ["novel_ip"], edges: [edge("192.0.2.1", "Teams", 2), edge("192.0.2.1", "Outlook")] },
  { session_id: "a@contoso.com@20261214T150000Z", entity: "a@contoso.com", display: "A", kind: "user", types: [], nn_score: 0.99, cluster: null, signal_kinds: [], edges: [edge("198.51.100.7", "Teams")] },
  { session_id: "b@contoso.com@20261214T100000Z", entity: "b@contoso.com", display: "B", kind: "user", types: ["OUTLIER", "CLUSTER"], nn_score: 0.5, cluster: { id: "C1" }, signal_kinds: [], edges: [edge("192.0.2.1", "Teams")] },
  { session_id: "c@contoso.com@20261214T100000Z", entity: "c@contoso.com", display: "C", kind: "user", types: ["OUTLIER", "CLUSTER"], nn_score: 0.5, cluster: { id: "C1" }, signal_kinds: [], edges: [edge("192.0.2.1", "Teams")] },
  { session_id: "d@contoso.com@20261214T100000Z", entity: "d@contoso.com", display: "D", kind: "user", types: [], nn_score: 0.98, cluster: null, signal_kinds: [], edges: [edge("203.0.113.9", "Teams")] },
] };

test("graph: identities own sessions; sessions link to IPs and apps; cluster members to each other", () => {
  const g = buildGraph(run, { scope: "anomalies" });
  const kinds = g.nodes.reduce((m, n) => ({ ...m, [n.kind]: (m[n.kind] || 0) + 1 }), {});
  assert.deepEqual(kinds, { identity: 3, session: 4, ip: 2, app: 2 }); // d has no anomaly: left out
  const ip = g.nodes.find((n) => n.key === "n:192.0.2.1");
  assert.equal(ip.fanIn, 3);
  assert.equal(ip.identities, 3);
  const flow = g.edges.find((e) => e.source === "s:a@contoso.com@20261214T100000Z" && e.target === "n:192.0.2.1");
  assert.equal(flow.signIns, 4); // two edges (Teams with 2 failures, Outlook) to the same IP
  assert.equal(flow.failed, 2);
  assert.deepEqual(g.edges.filter((e) => e.kind === "similar").map((e) => e.cluster), ["C1"]);
  assert.equal(sessionLabel("a@contoso.com@20261214T100000Z"), "20261214T100000Z");
  assert.equal(buildGraph(run, { scope: "all" }).nodes.filter((n) => n.kind === "identity").length, 4);
  assert.equal(buildGraph(run, { scope: "entity", entity: "d@contoso.com" }).sessions, 1);
  const capped = buildGraph(run, { scope: "all", maxSessions: 2 });
  assert.equal(capped.dropped, 3);
});

test("graph layouts place every node", () => {
  const g = buildGraph(run, { scope: "all" });
  for (const pos of [columnsLayout(g), forceLayout(g, { iterations: 50 })]) {
    assert.equal(Object.keys(pos).length, g.nodes.length);
    for (const [x, y] of Object.values(pos)) assert.ok(Number.isFinite(x) && Number.isFinite(y));
  }
});

// verdicts and identity kinds for the dim / preset / table tests
const run2 = { results: run.results.map((r, i) => ({ ...r, start: 1797242400 + i * 60, analysis: { verdict: ["likely_malicious", "benign", "suspicious", "suspicious", "benign"][i], risk_score: [8, 0, 4, 3, 0][i] },
  risk: [8, 0, 4, 3, 0][i], kind: i === 3 ? "sp" : "user" })) };

test("graph presets toggle their keys; Clear resets; active filters are counted", () => {
  let f = applyPreset(NO_FILTER, "malicious");
  assert.deepEqual(f.verdicts, ["likely_malicious"]);
  assert.ok(presetActive(f, "malicious") && !presetActive(f, "suspicious") && !presetActive(f, "clear"));
  f = applyPreset(f, "workload");
  assert.deepEqual(f.kinds, ["sp", "mi"]);
  assert.equal(activeCount(f), 2);
  f = applyPreset(f, "malicious"); // pressed again: off, the other preset stays
  assert.deepEqual(f.verdicts, []);
  assert.ok(presetActive(f, "workload"));
  assert.equal(activeCount({ ...f, from: 1, to: 2 }), 2); // a time window counts once
  assert.ok(presetActive(applyPreset(f, "clear"), "clear"));
  assert.deepEqual(PRESETS.map((p) => p[1]), ["Likely malicious", "Suspicious or worse", "Anomalous", "CLUSTER members", "Failed sign-ins", "Workload identities", "Campaign members", "Intent: attack", "Known pattern matched", "Key Vault activity", "Storage activity", "Clear"]);
  assert.deepEqual(structFilter({ ...f, showApps: false }), { ...NO_FILTER, showApps: false });
  // the Verdict checkboxes build the array in their own order: the preset still shows as on, and pressing it turns it off
  const byBoxes = { ...NO_FILTER, verdicts: ["likely_malicious", "suspicious"] };
  assert.ok(presetActive(byBoxes, "suspicious"));
  assert.deepEqual(applyPreset(byBoxes, "suspicious").verdicts, []);
  assert.ok(presetActive({ ...NO_FILTER, verdicts: ["suspicious", "likely_malicious"] }, "suspicious"));
  assert.ok(presetActive({ ...NO_FILTER, kinds: ["mi", "sp"] }, "workload"));
});

test("graph filter counts per option over the scope", () => {
  const c = filterCounts(scopeSessions(run2, "all"));
  assert.deepEqual(c.type, { any: 5, anomalous: 3, OUTLIER: 3, CLUSTER: 2, normal: 2 });
  assert.deepEqual(c.kinds, { user: 4, sp: 1 });
  assert.deepEqual(c.verdicts, { likely_malicious: 1, benign: 2, suspicious: 2 });
  assert.deepEqual(c.signals, [["novel_ip", 1]]);
  assert.equal(c.failed, 1);
});

test("graph dim mode keeps every node and highlights the matching part", () => {
  const all = buildGraph(run2, { scope: "all" });
  const m = graphMatch(all, run2.results, { ...NO_FILTER, verdicts: ["likely_malicious"] });
  // the one likely malicious session, its identity, its IP and its two apps
  assert.deepEqual([...m.nodes].sort(), ["a:Outlook", "a:Teams", "i:a@contoso.com", "n:192.0.2.1", "s:a@contoso.com@20261214T100000Z"]);
  assert.equal(m.counts.edges, 4); // owns + flow to the IP + two flows to apps
  assert.equal(m.counts.nodesTotal, all.nodes.length);
  assert.equal(m.counts.matched, 1);
  assert.equal(m.counts.sessions, 5);
  assert.equal(statusText(m.counts, { mode: "dim" }), `Highlighting 5 of ${all.nodes.length} nodes and 4 of ${all.edges.length} links · 1 of 5 sessions match`);
  // hide: the same filter draws a smaller graph
  const hid = buildGraph(run2, { scope: "all", filter: { verdicts: ["likely_malicious"] } });
  assert.equal(hid.nodes.length, 5);
  assert.equal(statusText(hideCounts(hid), { dropped: 2 }), "Showing 5 nodes and 4 links · 1 of 5 sessions match · 2 matching sessions not drawn (max sessions)");
  assert.ok(dimsSomething(m.counts));
  assert.ok(!dimsSomething(graphMatch(all, run2.results, NO_FILTER).counts)); // no session filter: nothing greyed
  // workload identities
  assert.equal(graphMatch(all, run2.results, applyPreset(NO_FILTER, "workload")).counts.matched, 1);
});

test("graph dim mode under the max-sessions cap counts the whole scope and draws the matching sessions first", () => {
  // 10 sessions; the 5 normal ones (left out first by the cap) are the ones with failed sign-ins
  const results = Array.from({ length: 10 }, (_, i) => ({ session_id: `u${i}@contoso.com@2026121${i}T100000Z`, entity: `u${i}@contoso.com`, kind: "user",
    nn_score: 0.5, types: i < 5 ? ["OUTLIER"] : [], signal_kinds: [], edges: [{ ip: `192.0.2.${i}`, app: "Outlook", sign_ins: 2, failed: i < 5 ? 0 : 1, succeeded: 1 }] }));
  const r = { results }, f = { ...NO_FILTER, failedOnly: true };
  const scoped = scopeSessions(r, "all");
  const hid = buildGraph(r, { scope: "all", maxSessions: 5, filter: f });
  assert.equal(statusText(hideCounts(hid), { dropped: hid.dropped }), `Showing ${hid.nodes.length} nodes and ${hid.edges.length} links · 5 of 10 sessions match`);
  // Dim without prefer: the cap keeps the anomalous ones, none matches; still counted over the scope
  const plain = buildGraph(r, { scope: "all", maxSessions: 5, filter: structFilter(f) });
  const m0 = graphMatch(plain, results, f, scoped);
  assert.deepEqual([m0.counts.matched, m0.counts.sessions, m0.counts.notDrawn], [5, 10, 5]);
  assert.match(statusText(m0.counts, { mode: "dim", dropped: plain.dropped }), /· 5 of 10 sessions match · 5 sessions in scope not drawn \(max sessions\), 5 of them matching$/);
  // with prefer, the matching sessions are drawn
  const dim = buildGraph(r, { scope: "all", maxSessions: 5, filter: structFilter(f), prefer: f });
  const m = graphMatch(dim, results, f, scoped);
  assert.deepEqual([m.counts.matched, m.counts.matchedDrawn, m.counts.notDrawn], [5, 5, 0]);
  assert.match(statusText(m.counts, { mode: "dim", dropped: dim.dropped }), /· 5 of 10 sessions match · 5 sessions in scope not drawn \(max sessions\), none of them matching$/);
});

test("normal sessions are benign with risk 0 in the filter, the counts and the table alike", () => {
  const r = { results: run.results.map((x) => ({ ...x, analysis: undefined, risk: undefined, verdict: undefined })) };
  assert.equal(filterSessions(r.results, { ...NO_FILTER, verdicts: ["benign"] }).length, r.results.length);
  assert.equal(filterCounts(r.results).verdicts.benign, r.results.length);
  const ses = nodeRows(buildGraph(r, { scope: "all" })).filter((x) => x.session_id);
  assert.ok(ses.length && ses.every((x) => x.verdict === "Benign" && x.verdictKey === "benign" && x.risk === 0));
});

test("graph table sorts every row before the cap", () => {
  // more than 2,000 rows: the riskiest is the last one built
  const rows = Array.from({ length: 2500 }, (_, i) => ({ key: String(i), risk: i === 2499 ? 10 : i % 7, start: i % 3 ? "2026-12-14 10:00:00" : "" }));
  assert.equal(sortRows(rows, "risk", "desc").slice(0, 2000)[0].key, "2499");
  assert.equal(sortRows(rows, "risk", "asc")[2499].key, "2499");
  const byStart = sortRows(rows, "start", "asc");
  assert.equal(byStart[byStart.length - 1].start, ""); // blanks last either way
  assert.equal(sortRows(rows, "start", "desc").at(-1).start, "");
  assert.equal(sortRows(rows, null), rows);
});

test("graph table rows and CSV", () => {
  const all = buildGraph(run2, { scope: "all" });
  const m = graphMatch(all, run2.results, { ...NO_FILTER, verdicts: ["likely_malicious"] });
  const rows = nodeRows(all, m);
  assert.equal(rows.length, 5);
  const s = rows.find((r) => r.kind === "session");
  assert.deepEqual([s.label, s.type, s.verdict, s.risk, s.start, s.links], ["a@contoso.com@20261214T100000Z", "OUTLIER", "Likely malicious", 8, "2026-12-14 10:00:00", 4]);
  const every = nodeRows(all, m, { all: true });
  assert.equal(every.length, all.nodes.length);
  assert.equal(every.filter((r) => r.shown === "Dimmed").length, all.nodes.length - 5);
  assert.equal(nodeRows(all).length, all.nodes.length);
  const links = linkRows(all, m);
  assert.equal(links.length, 4);
  assert.ok(links.some((l) => l.kind === "signed in" && l.b === "192.0.2.1" && l.signIns === 4 && l.failed === 2));
  assert.equal(linkRows(all).length, all.edges.length);
  const csv = toCsv(NODE_COLS, rows).split("\r\n");
  assert.equal(csv[0], "Kind,Label,Identity kind,Session type,Verdict,Risk,Start (UTC),Links,Shown");
  assert.equal(csv.length, rows.length + 2);
  assert.equal(toCsv([["a", "A"]], [{ a: "=cmd()" }, { a: 'x,"y"' }, { a: -3 }]), "A\r\n'=cmd()\r\n\"x,\"\"y\"\"\"\r\n-3\r\n");
  const one = (v) => toCsv([["a", "A"]], [{ a: v }]).split("\r\n")[1];
  assert.equal(one("-1+1"), "'-1+1");
  assert.equal(one("@SUM(A1)"), "'@SUM(A1)");
  assert.equal(one('-1+HYPERLINK("http://x")'), `"'-1+HYPERLINK(""http://x"")"`);
  assert.equal(one("+1"), "+1");
  assert.equal(one("-2.5"), "-2.5");
  assert.equal(one(-2.5), "-2.5");
  assert.equal(one("\tx"), "'\tx");
  assert.ok(toCsv(LINK_COLS, links).startsWith("From,From kind,Link,To,To kind,Sign-ins,Failed,Shown"));
});

// random sparse unit vectors
function rows(n, dim, seed = 1) {
  let s = seed;
  const rnd = () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32);
  return Array.from({ length: n }, () => {
    const idx = [...new Set(Array.from({ length: 8 }, () => Math.floor(rnd() * dim)))].sort((a, b) => a - b);
    const val = idx.map(() => rnd() - 0.5);
    const nrm = Math.hypot(...val);
    return { idx: Int32Array.from(idx), val: Float32Array.from(val.map((v) => v / nrm)) };
  });
}

test("exact kNN equals brute force", () => {
  const dim = 64, R = rows(60, dim);
  const dense = R.map((r) => { const d = new Float64Array(dim); r.idx.forEach((j, t) => { d[j] = r.val[t]; }); return d; });
  const knn = exactKnn(R, dim, 5);
  for (let i = 0; i < R.length; i++) {
    const brute = dense.map((d, c) => [c, c === i ? -Infinity : d.reduce((s, v, j) => s + v * dense[i][j], 0)]).sort((a, b) => b[1] - a[1]).slice(0, 5);
    assert.deepEqual(knn[i].map((h) => h[1].toFixed(5)), brute.map((h) => h[1].toFixed(5)));
  }
});

test("pca2 and store statistics", () => {
  const R = rows(40, 32);
  const { xy, explained } = pca2(R, 32);
  assert.equal(xy.length, 80);
  assert.ok(explained[0] >= explained[1] && explained[1] > 0);
  const st = sparseStats(R.map((r) => [...r.idx].map((j, t) => [j, r.val[t]])), 32, 7);
  assert.equal(st.rows, 40);
  assert.equal(st.entities, 7);
  assert.equal(st.nnz_histogram.reduce((a, [, c]) => a + c, 0), 40);
  assert.equal(st.posting_hist.counts.reduce((a, b) => a + b, 0), st.dims_used);
});

test("progress: the newest ENTRAPRINT_PROGRESS line of a search.log", async () => {
  const { lastProgress } = await import("../src/app/engine.js");
  const log = [
    "12-17-2026 10:00:00.100 INFO  SearchParser - PARSING: | entraprintstate action=build",
    '12-17-2026 10:00:01.000 ERROR ChunkedExternProcessor [1 ChunkedExternProcessorStderrLogger] - stderr: ENTRAPRINT_PROGRESS {"op":"build","step":"load","label":"Loading","done":null,"total":null,"elapsed":0.1,"steps":[]}',
    '12-17-2026 10:00:02.000 ERROR ChunkedExternProcessor [1 ChunkedExternProcessorStderrLogger] - stderr: ENTRAPRINT_PROGRESS {"op":"build","step":"embed","label":"Embedding","done":300,"total":700,"elapsed":1.5,"steps":[["load","Loading",0.2]],"sessions":700}',
    "12-17-2026 10:00:02.100 INFO  SearchStatusEnforcer - state=RUNNING",
  ].join("\n");
  const p = lastProgress(log);
  assert.equal(p.step, "embed");
  assert.equal(p.done, 300);
  assert.deepEqual(p.steps, [["load", "Loading", 0.2]]);
  assert.equal(lastProgress("no progress here"), null);
  assert.equal(lastProgress("ENTRAPRINT_PROGRESS {broken"), null);
});

test("graph filters: type, kind, risk, signal, text, failures, time, shared nodes", async () => {
  const { filterSessions, filterIsEmpty, NO_FILTER } = await import("../src/app/graph.js");
  const rs = run.results.map((r, i) => ({ ...r, risk: i * 2, start: 1000 + i * 100 }));
  const ids = (f) => filterSessions(rs, { ...NO_FILTER, ...f }).map((r) => r.entity);
  assert.equal(filterSessions(rs).length, 5);
  assert.deepEqual(ids({ type: "CLUSTER" }), ["b@contoso.com", "c@contoso.com"]);
  assert.deepEqual(ids({ type: "normal" }), ["a@contoso.com", "d@contoso.com"]);
  assert.deepEqual(ids({ minRisk: 6 }), ["c@contoso.com", "d@contoso.com"]);
  assert.deepEqual(ids({ signal: "novel_ip" }), ["a@contoso.com"]);
  assert.deepEqual(ids({ text: "198.51.100" }), ["a@contoso.com"]);
  assert.deepEqual(ids({ text: "203.0.113.9" }), ["d@contoso.com"]);
  // a whole address matches that address only; part of one matches by substring
  const ten = [...rs, { ...rs[0], session_id: "z@1", entity: "z@contoso.com", edges: [{ ip: "192.0.2.10", app: "Teams" }] }];
  const tids = (text) => filterSessions(ten, { ...NO_FILTER, text }).map((r) => r.entity);
  assert.ok(!tids("192.0.2.1").includes("z@contoso.com") && tids("192.0.2.1").includes("a@contoso.com"));
  assert.ok(tids("192.0.2.").includes("z@contoso.com") && tids("192.0.2.10").includes("z@contoso.com"));
  assert.deepEqual(ids({ failedOnly: true }), ["a@contoso.com"]);
  assert.deepEqual(ids({ from: 1150, to: 1350 }), ["b@contoso.com", "c@contoso.com"]);
  assert.deepEqual(ids({ kinds: ["sp"] }), []);
  assert.ok(filterIsEmpty({ ...NO_FILTER }) && !filterIsEmpty({ ...NO_FILTER, minRisk: 1 }));
  // nodes: hide apps; keep only the IPs several identities share
  const g = buildGraph(run, { scope: "all", filter: { showApps: false, minShared: 3 } });
  assert.ok(!g.nodes.some((n) => n.kind === "app"));
  assert.deepEqual(g.nodes.filter((n) => n.kind === "ip").map((n) => n.label), ["192.0.2.1"]);
  assert.ok(g.edges.every((e) => g.nodes.some((n) => n.key === e.target)));
  assert.equal(buildGraph(run, { scope: "all", filter: { type: "OUTLIER" } }).matched, 3);
});

// ---- known-pattern library (src/app/patterns.js)
import { describe as describePattern, libraryRows, sessionsOf } from "../src/app/patterns.js";

test("patterns: library rows carry counts; sessions of a pattern come from the run, best first", () => {
  const def = { id: "password_spray", name: "Password spray", family: "attack", kinds: ["probe", "user"],
    require: [], any_of: [{ what: "sig", arg: "credential_validation", weight: 4, text: "tested from one network" }],
    support: [{ what: "f", arg: "accounts_tested", value: 10, text: "{v:.0f} accounts tested" }],
    against: [{ what: "sig", arg: "hosting_network", op: "<=", value: 0 }], mitre: ["T1110.003 Brute Force: Password Spraying"], catalogue: ["SIN-001"] };
  const block = { version: "abc", scope: "sessions", patterns: [{ ...def, sessions: 2, identities: 2, anomalies: 1, matches: [] }, { ...def, id: "benign_x", family: "benign" }] };
  const rows = libraryRows(block);
  assert.deepEqual(rows.map((r) => [r.id, r.sessions, r.mitreIds[0]]), [["password_spray", 2, "T1110.003"], ["benign_x", 0, "T1110.003"]]);
  assert.deepEqual(libraryRows(null), []);
  const m = (id, score) => ({ id, name: id, family: "attack", score, confidence: "high" });
  const run = { x: { patterns: block }, results: [
    { session_id: "s1", start: 1, patterns: [m("password_spray", 0.6)], analysis: { risk_score: 9 } },
    { session_id: "s2", start: 2, patterns: [m("other", 0.9), m("password_spray", 0.8)] },
    { session_id: "s3", start: 3, patterns: [] },
  ] };
  const got = sessionsOf(run, "password_spray");
  assert.deepEqual(got.rows.map((r) => [r.session_id, r.match.score, r.rank]), [["s2", 0.8, 1], ["s1", 0.6, 0]]);
  assert.equal(got.more, 0);
  // a run with only the block's match list (no per-session patterns)
  const thin = { results: [{ session_id: "s9", start: 1 }], x: { patterns: { patterns: [{ id: "p", matches: [{ session_id: "s9", score: 0.7, confidence: "medium", anomaly: true }], matches_more: 4 }] } } };
  const t = sessionsOf(thin, "p");
  assert.deepEqual([t.rows.length, t.rows[0].types, t.more], [1, ["OUTLIER"], 4]);
  // the block's match keeps the anomaly's types (a CLUSTER is not shown as an OUTLIER)
  thin.x.patterns.patterns[0].matches[0].types = ["CLUSTER"];
  assert.deepEqual(sessionsOf(thin, "p").rows[0].types, ["CLUSTER"]);
  const d = describePattern(def);
  assert.deepEqual(d.map((g) => g.label), ["Any of", "Supported by", "Against"]);
  assert.equal(d[1].items[0].text, "n accounts tested");
  assert.equal(d[2].items[0].rule, "no hosting_network signal");
  assert.equal(d[0].items[0].rule, "signal credential_validation ×4");
});

test("CISA: filter by strength, categories text, ids and the run line", async () => {
  const { baseId, cisaMatch, catsText, cisaRunText } = await import("../src/app/cisa.js");
  const strong = { cisa: { strength: "strong" } }, weak = { cisa: { strength: "weak" } }, none = { cisa: null };
  assert.deepEqual([strong, weak, none].filter((r) => cisaMatch(r, "any")).length, 3);
  assert.deepEqual([strong, weak, none].filter((r) => cisaMatch(r, "hit")), [strong, weak]);
  assert.deepEqual([strong, weak, none].filter((r) => cisaMatch(r, "weak")), [weak]);
  assert.equal(cisaMatch({}, "strong"), false);
  assert.equal(catsText({ ip: 4, account: 1, ua: 4 }), "ip 4 · ua 4 · account 1");
  assert.equal(catsText(null), "");
  assert.equal(baseId("c261455:280@a"), "c261455:280");
  assert.equal(cisaRunText({ enabled: false, hits: null }), "CISA matching is off");
  assert.equal(cisaRunText({ enabled: true, hits: { records: 0 } }), "no CISA ARTEX indicator hits");
  assert.match(cisaRunText({ enabled: true, hits: { records: 4, sessions: 2, by_strength: { strong: 2, medium: 0, weak: 0 }, ips: 1, identities: 2 } }),
    /^CISA ARTEX: 4 records in 2 sessions \(2 strong, 0 medium, 0 weak\), 1 IP, 2 identities$/);
});

test("IP scan: a long _ipscan result arrives in parts and is joined in part order", async () => {
  const { scanHead } = await import("../src/app/engine.js");
  const scan = { ip: "192.0.2.1", sessions: [{ session_id: "a" }] };
  assert.deepEqual(scanHead([{ session_id: "_ipscan", json: JSON.stringify(scan) }]), scan);
  const text = JSON.stringify(scan), cut = 7;
  const rows = [text.slice(cut), text.slice(0, cut)].map((t, i) => ({ session_id: "_ipscan", json: JSON.stringify({ part: 1 - i, parts: 2, text: t }) }));
  assert.deepEqual(scanHead([rows[1], rows[0]]), scan);
  assert.throws(() => scanHead([rows[1]]), /incomplete/);
});

// ---- search box and IP scan over ranges (src/app/target.js, src/app/lookup.js, ipScanSpl)
import { inCidr, normIp, parseTargets, prefilterTerms, splitItems, SEARCH_MIN_PREFIX } from "../src/app/target.js";
import { checkSearch, lookup, rawSearch } from "../src/app/lookup.js";
import { ipScanSpl, targetText } from "../src/app/engine.js";

test("target grammar: normalised CIDRs, strict errors, at most 16", () => {
  const t = parseTargets(splitItems("192.0.2.160/30, 192.0.2.140 2001:DB8:0:0:1::1/64,192.0.2.140/32"));
  assert.deepEqual(t.cidrs, ["192.0.2.140/32", "192.0.2.160/30", "2001:db8:0:0::/64"].map((c) => (c === "2001:db8:0:0::/64" ? "2001:db8::/64" : c)));
  assert.deepEqual(t.errors, []);
  const codes = (x, m) => parseTargets([x], m).errors.map((e) => e.code);
  assert.deepEqual(codes("10.0.0.0/8"), ["too_broad"]);
  assert.deepEqual(codes("10.0.0.0/8", SEARCH_MIN_PREFIX), []);
  assert.deepEqual(codes("2001:db8::/32"), ["too_broad"]);
  assert.deepEqual(codes("::ffff:1.2.3.4"), ["mapped"]);
  assert.deepEqual(codes("::ffff:102:304"), ["mapped"]);
  assert.deepEqual(codes("1.2.3.4:443"), ["address"]);
  assert.deepEqual(codes("01.2.3.4"), ["address"]);
  assert.deepEqual(codes("example.com"), ["chars"]);
  assert.deepEqual(codes("1.2.3.4/33"), ["prefix"]);
  assert.deepEqual(parseTargets([]).errors, [{ item: "", code: "empty" }]);
  const many = parseTargets(Array.from({ length: 18 }, (_, i) => `198.51.100.${i}`));
  assert.equal(many.cidrs.length, 16);
  assert.deepEqual(many.errors, [{ item: "198.51.100.16", code: "too_many" }]);
  assert.equal(normIp("2001:0DB8:0:0:0:0:0:1"), "2001:db8::1");
  assert.equal(normIp("1:0:0:2:0:0:3:4"), "1::2:0:0:3:4");
  const net = parseTargets(["192.0.2.160/30"]).cidrs[0];
  const parsed = checkSearch(net).net;
  assert.ok(inCidr(parsed, "192.0.2.163") && !inCidr(parsed, "192.0.2.164") && !inCidr(parsed, "2001:db8::1"));
});

test("ipScanSpl: one address keeps its search; ranges get a raw-term prefilter and an exact cidrmatch", () => {
  const one = ipScanSpl("`entraprint_base`", "192.0.2.140", true, '"default"');
  assert.match(one, /\[search `entraprint_base` "192\.0\.2\.140"\n/);
  assert.match(one, /entraprintipscan ip=192\.0\.2\.140 compare=t baseline="default"$/);
  const multi = ipScanSpl("`entraprint_base`", "192.0.2.160/30, 192.0.2.140, 10.1.0.0/16", false, '"default"');
  assert.match(multi, /^search `entraprint_base` \[search `entraprint_base` \(TERM\(10\.1\.\*\) OR TERM\(192\.0\.2\.\*\)\)\n/);
  assert.match(multi, /\n  \| where cidrmatch\("10\.1\.0\.0\/16", ip\) OR cidrmatch\("192\.0\.2\.140\/32", ip\) OR cidrmatch\("192\.0\.2\.160\/30", ip\)\n/);
  assert.match(multi, /entraprintipscan ip="10\.1\.0\.0\/16,192\.0\.2\.140,192\.0\.2\.160\/30" compare=f/);
  // an IPv6 range has no raw term: no prefilter; the addresses seen replace it
  const v6 = ipScanSpl("`entraprint_base`", "2001:db8::/48", true, '"default"');
  assert.match(v6, /^search `entraprint_base` \[search `entraprint_base`\n/);
  assert.match(v6, /mvjoin\(mvindex\(ip, 0, 999\)/);
  assert.deepEqual(prefilterTerms(["10.0.0.0/8", "192.0.2.0/24", "192.0.2.7/32"]), { terms: ["TERM(10.*)", "TERM(192.0.2.*)"], complete: true });
  assert.deepEqual(prefilterTerms(["192.0.2.7/32", "198.51.100.0/24"]), { terms: ['"192.0.2.7"', "TERM(198.51.100.*)"], complete: true });
  assert.throws(() => prefilterTerms(['1.2.3.4" OR *']), /not a normalised CIDR/);
  // /17-/23: one term per /24 of the range, not the whole /16
  assert.deepEqual(prefilterTerms(["10.1.2.0/23"]), { terms: ["TERM(10.1.2.*)", "TERM(10.1.3.*)"], complete: true });
  assert.equal(prefilterTerms(["10.1.128.0/17"]).terms.length, 128);
  assert.deepEqual(prefilterTerms(["10.1.0.0/16"]), { terms: ["TERM(10.1.*)"], complete: true });
  assert.deepEqual(prefilterTerms(["10.1.0.0/17", "10.2.0.0/17", "10.3.0.0/17"]).terms.slice(-1), ["TERM(10.3.*)"]);
  assert.throws(() => ipScanSpl("`entraprint_base`", "10.0.0.0/8, 192.0.2.1", true, '"default"'), /too broad/);
  // a base search that starts with a pipe filters in the pipeline
  assert.match(ipScanSpl("| inputlookup x", "192.0.2.0/24", true, '"d"'), /^\| inputlookup x\n\| search \(TERM\(192\.0\.2\.\*\)\)\n.*\n\| where cidrmatch\("192\.0\.2\.0\/24", ip\)/);
});

test("lookup: the open run by address, range, identity, id and application", () => {
  const r = (sid, entity, ips, extra = {}) => ({ session_id: sid, entity, display: extra.display || entity, kind: entity.startsWith("sp:") ? "sp" : "user", start: 100, end: 200, types: extra.types || [],
    analysis: { risk_score: extra.risk ?? 0, verdict: extra.verdict || "benign" }, edges: ips.slice(0, 1).map((ip) => edge(ip, extra.app || "Teams")),
    lookup: { ips, apps: [extra.app || "Teams"], app_ids: extra.app_ids || [], object_ids: extra.oid ? [extra.oid] : [] } });
  const run = { results: [
    r("a@x@1", "a@x", ["192.0.2.140", "198.51.100.7"], { risk: 9, verdict: "likely_malicious", types: ["OUTLIER"], oid: "11111111-2222" }),
    r("b@x@1", "b@x", ["192.0.2.141"], { risk: 3, verdict: "suspicious" }),
    r("c@x@1", "c@x", ["203.0.113.9"], { display: "Carol Jones" }),
    r("sp:9f8e@1", "sp:9f8e-7d6c", ["2001:db8::5"], { app: "Azure Key Vault", app_ids: ["0a1b-2c3d"] }),
  ] };
  const ip = lookup(run, "192.0.2.140");
  assert.equal(ip.kind, "ip");
  assert.deepEqual(ip.rows.map((x) => x.r.session_id), ["a@x@1"]);
  assert.deepEqual(ip.neighbours.rows.map((x) => x.r.session_id), ["b@x@1"]);
  assert.equal(ip.neighbours.cidr, "192.0.2.0/24");
  const range = lookup(run, "192.0.2.128/25");
  assert.deepEqual(range.rows.map((x) => x.r.session_id), ["a@x@1", "b@x@1"]);
  assert.deepEqual(range.addresses.map((a) => a.ip), ["192.0.2.140", "192.0.2.141"]);
  assert.deepEqual(lookup(run, "2001:DB8:0::5").rows.map((x) => x.r.session_id), ["sp:9f8e@1"]);
  assert.equal(lookup(run, "2001:db8::5").neighbours.cidr, "2001:db8::/64");
  assert.deepEqual(lookup(run, "carol").rows[0].why, ["display name"]);
  assert.deepEqual(lookup(run, "11111111").rows[0].why, ["object id"]);
  assert.deepEqual(lookup(run, "0a1b").rows[0].why, ["app id"]);
  assert.deepEqual(lookup(run, "9f8e").rows[0].why.slice(0, 1), ["service principal id"]);
  assert.deepEqual(lookup(run, "key vault").rows[0].why, ["application"]);
  // Azure Key Vault (lookup.py kv_vaults / kv_objects): vault and object names find the session
  const kvRun = { results: [{ ...run.results[2], lookup: { ...run.results[2].lookup, kv_vaults: ["kv-finance"], kv_objects: ["kv-finance/secrets/fin-db-password"] } }] };
  assert.deepEqual(lookup(kvRun, "kv-fin").rows[0].why, ["key vault", "Key Vault object"]);
  assert.deepEqual(lookup(kvRun, "fin-db-pass").rows[0].why, ["Key Vault object"]);
  // Azure Storage (lookup.py st_*): accounts, containers, sample objects and key / SAS hashes find the session
  const stRun = { results: [{ ...run.results[2], lookup: { ...run.results[2].lookup, st_accounts: ["stdatalake01"],
    st_containers: ["stdatalake01/finance"], st_objects: ["stdatalake01/finance/2026/q4.xlsx"], st_credentials: ["5a5a3c3c"] } }] };
  assert.deepEqual(lookup(stRun, "stdatalake").rows[0].why, ["storage account", "storage container", "storage object"]);
  assert.deepEqual(lookup(stRun, "q4.xlsx").rows[0].why, ["storage object"]);
  assert.deepEqual(lookup(stRun, "5a5a3c3c").rows[0].why, ["storage key or SAS hash"]);
  // only sample objects are indexed: the objects beyond them make a text search say it may be incomplete
  assert.equal(lookup(stRun, "q3.xlsx").incomplete, 0);
  const stMore = { results: [{ ...stRun.results[0], lookup: { ...stRun.results[0].lookup, st_objects_more: 395 } }] };
  assert.equal(lookup(stMore, "q3.xlsx").incomplete, 1);
  assert.equal(lookup({ results: [{ ...stRun.results[0], lookup: { ...stRun.results[0].lookup, st_credentials_more: 2 } }] }, "deadbeef").incomplete, 1);
  assert.deepEqual(lookup({ results: [{ ...run.results[2], storage: { accounts: { stbackup01: 3 }, containers: { "stbackup01/nightly": {} } } }] }, "nightly").rows[0].why, ["storage container"]);
  assert.match(lookup(run, "10.0.0.0/7").error, /too broad/);
  assert.match(lookup(run, "1.2.3.999").error, /not an IPv4/);
  assert.ok(checkSearch("a").message);
  // raw events in Search: quoted address; range: TERM prefix then cidrmatch; text: the identities
  assert.equal(rawSearch(ip, "`entraprint_base`").spl, '`entraprint_base` "192.0.2.140"');
  assert.deepEqual([rawSearch(ip, "x").earliest, rawSearch(ip, "x").latest], [-200, 500]);
  assert.match(rawSearch(range, "`entraprint_base`").spl, /^`entraprint_base` TERM\(192\.0\.2\.\*\) \| spath .* \| where cidrmatch\("192\.0\.2\.128\/25", ip\)$/);
  assert.equal(rawSearch(lookup(run, "9f8e"), "search `b`").spl, '`b` ("9f8e-7d6c")');
});

test("targetText: the Copy SPL text is the SPL the scan runs (a /32, an uncompressed IPv6 address)", () => {
  assert.equal(targetText("192.0.2.140/32"), "192.0.2.140");
  assert.equal(targetText(" 2001:0DB8:0::1 "), "2001:db8::1");
  assert.equal(targetText("192.0.2.160/30,192.0.2.140"), "192.0.2.140, 192.0.2.160/30");
  assert.throws(() => targetText("10.0.0.0/8"), /too broad/);
  const run = (t) => ipScanSpl("`entraprint_base`", targetText(t), true, '"default"');
  assert.equal(run("192.0.2.140/32"), ipScanSpl("`entraprint_base`", "192.0.2.140", true, '"default"'));
  assert.match(run("2001:0DB8:0::1"), /"2001:db8::1"[\s\S]*entraprintipscan ip=2001:db8::1 /);
  assert.doesNotMatch(run("2001:0DB8:0::1"), /0DB8/);
});

test("lookup: a session whose address index is capped still matches on its edges, and the result says it may be incomplete", () => {
  const many = Array.from({ length: 1024 }, (_, i) => `198.18.${i >> 8}.${i & 255}`);
  const s = (sid, ips, edgeIp, more) => ({ session_id: sid, entity: sid, display: sid, kind: "user", start: 1, end: 2, types: [],
    analysis: { risk_score: 5, verdict: "suspicious" }, edges: [edge(edgeIp, "Teams")],
    lookup: { ips, ips_more: more, apps: ["Teams"], apps_more: 0, app_ids: [], app_ids_more: 0, object_ids: [] } });
  const run = { results: [
    s("spray@1", many, "203.0.113.77", 300),      // 203.0.113.77 is not in the capped index, but is a top edge
    s("other@1", many, "198.18.0.1", 5),          // capped, no match: it may hold the address among the omitted
    s("plain@1", ["192.0.2.1"], "192.0.2.1", 0),
  ] };
  const f = lookup(run, "203.0.113.77");
  assert.deepEqual(f.rows.map((x) => x.r.session_id), ["spray@1"]);
  assert.equal(f.incomplete, 1);
  assert.equal(lookup(run, "192.0.2.1").incomplete, 2);
  assert.equal(lookup(run, "Teams").incomplete, 0);
});

test("lookup: probe pseudo-identities are counted apart from identities, as Campaigns and Threat IPs count them", () => {
  const s = (entity, kind) => ({ session_id: `${entity}@1`, entity, display: entity, kind, start: 1, end: 2, types: [], edges: [edge("192.0.2.140", "Teams")] });
  const f = lookup({ results: [s("a@x", "user"), s("b@x", "user"), s("probe:AS64500", "probe")] }, "192.0.2.140");
  assert.equal(f.total, 3);
  assert.equal(f.identities, 2);
  assert.equal(f.probes, 1);
});

// ---- export and import (src/app/transfer.js)
import { reportFromRun, parseReport, rowsFromReport, resultsJsonl, resultsCsv, csvCell, runFileName, configDoc, parseConfig, configDiff, configPatch, kindOf, MAX_BYTES } from "../src/app/transfer.js";

const sess = (id, types, extra = {}) => ({ session_id: id, entity: id.split("@20")[0], display: "X", kind: "user", start: Date.UTC(2026, 11, 14, 10) / 1000, end: Date.UTC(2026, 11, 14, 11) / 1000, types,
  nn_score: 0.5, own_history_score: 0.4, cluster: null, signals: [{ pillar: "novelty", kind: "novel_ip", severity: 2, text: "=new IP", catalogue: ["SIN-001"] }],
  edges: [edge("192.0.2.1", "Teams"), edge("192.0.2.1", "Outlook"), edge("198.51.100.7", "Teams")], vector: [[1, 0.5]], risk: 9, signal_kinds: ["novel_ip"],
  ...(types.length ? { analysis: { risk_score: 9, verdict: "likely_malicious", catalogue: ["SIN-001"], summary: "OUTLIER session", attack_techniques: ["T1078 Valid Accounts"] } } : {}), ...extra });
const openRun = { at: Date.UTC(2026, 11, 14, 12, 6), baseline: "default", thresholds: { outlier: 0.9, cluster: 0.97 }, x: { patterns: { n: 1 } },
  results: [sess("a@contoso.com@20261214T100000Z", ["OUTLIER"]), sess("b@contoso.com@20261214T100000Z", [])],
  summary: { records: 10, skipped: 0, sessions: 2, anomalies: 1, learned: 0, timing: null, source: { sid: "1" } } };

test("transfer: a run exports as Report JSON and opens again through the same rows", () => {
  const doc = reportFromRun(openRun, { version: "0.5.1", label: "x", now: Date.UTC(2026, 11, 25) });
  assert.equal(doc.format, "entraprint-run");
  assert.equal(doc.version, 1);
  assert.equal(doc.engine, "0.5.1");
  assert.equal(doc.exported_at, "2026-12-25T00:00:00Z");
  assert.deepEqual(doc.run.blocks, { patterns: { n: 1 } });
  assert.equal(doc.run.meta.at, Date.UTC(2026, 11, 14, 12, 6) / 1000);
  assert.equal(doc.run.results[0].risk, undefined); // derived by buildRun, not exported
  const back = parseReport(JSON.stringify(doc), "r.json");
  const rows = rowsFromReport(back);
  assert.equal(rows[0].session_id, "_run");
  assert.equal(rows[1].session_id, "_x:patterns");
  assert.equal(JSON.parse(rows[1].json).block.n, 1);
  assert.equal(rows.length, 4);
  assert.equal(runFileName(openRun, "csv"), "entraprint-run-default-202612141206.csv");
});

test("transfer: a Report JSON is refused with the reason", () => {
  const good = reportFromRun(openRun, { version: "0.5.1" });
  const bad = (mut) => { const d = JSON.parse(JSON.stringify(good)); mut(d); return () => parseReport(JSON.stringify(d), "f.json"); };
  assert.throws(() => parseReport("{nope", "f.json"), /f\.json: not JSON/);
  assert.throws(bad((d) => { d.format = "webprint-run"; }), /not an entraprint report/);
  assert.throws(bad((d) => { d.format = "entraprint-config"; }), /a config JSON, not a report/);
  assert.throws(bad((d) => { d.version = 2; }), /newer entraprint \(format version 2\)/);
  assert.throws(bad((d) => { delete d.version; }), /no format version/);
  assert.throws(bad((d) => { delete d.run.meta.baseline; }), /names no baseline/);
  assert.throws(bad((d) => { d.run.results[1].start = "x"; }), /session 2 has no start time/);
  assert.throws(bad((d) => { delete d.run.results[0].analysis; }), /session 1 is an anomaly without its analysis/);
  assert.throws(bad((d) => { d.run.results[0].signals.push(null); }), /session 1: signal 2 is not an object with a kind/);
  assert.throws(bad((d) => { d.run.results[0].types.push(3); }), /session 1: a type is not a string/);
  assert.throws(bad((d) => { d.run.results[0].edges = null; d.run.results[1].edges = {}; }), /session 2: edges is not a list/);
  assert.throws(bad((d) => { d.run.results[0].edges.push(null); }), /session 1: an edge is not an object/);
  assert.throws(bad((d) => { d.run.results[0].cluster = "c1"; }), /session 1: cluster is not an object/);
  assert.throws(bad((d) => { d.run.results[0].nn_score = true; }), /session 1 has no nn_score/);
  // edges: null is allowed and defaults to [] (it must not override the default)
  const nul = JSON.parse(JSON.stringify(good)); nul.run.results[0].edges = null;
  assert.deepEqual(JSON.parse(rowsFromReport(parseReport(JSON.stringify(nul))).find((r) => r.session_id === nul.run.results[0].session_id).json).edges, []);
  assert.throws(() => parseReport("{}", "big.json", MAX_BYTES + 1), /the limit is/);
  assert.equal(kindOf(good), "run");
});

test("transfer: JSONL is one session per line; CSV has the key columns and defuses formulas", () => {
  const lines = resultsJsonl(openRun).trim().split("\n");
  assert.equal(lines.length, 2);
  assert.equal(JSON.parse(lines[0]).session_id, "a@contoso.com@20261214T100000Z");
  const csv = resultsCsv(openRun.results).trim().split("\r\n");
  assert.equal(csv[0], "start,end,identity,display,kind,types,verdict,risk,nn_score,own_history_score,cluster,summary,signals,catalogue,attack_techniques,ips,session_id,top_pattern,cisa,class,archetype,archetype_label,archetype_emerging,kv_ops,kv_vaults,kv_distinct_objects,kv_signals,st_ops,st_accounts,st_objects,st_bytes_out,st_signals");
  assert.equal(csv.length, 3);
  assert.match(csv[1], /^2026-12-14T10:00:00Z,2026-12-14T11:00:00Z,a@contoso\.com,X,user,OUTLIER,likely_malicious,9,0\.5,0\.4,,OUTLIER session,'=new IP,SIN-001,T1078 Valid Accounts,192\.0\.2\.1; 198\.51\.100\.7,/);
  assert.match(csv[2], /,,normal,0,/);
  const withArch = resultsCsv([{ ...openRun.results[0], archetype: { id: "N1", label: "user, ROPC", emerging: true } }]).trim().split("\r\n");
  assert.match(withArch[1], /,N1,"user, ROPC",1,,,,,,,,,$/);
  // Azure Key Vault columns (kvreport.compact on the session): operation classes, vaults, objects, kv_* signals
  const withKv = resultsCsv([{ ...openRun.results[0], keyvault: { ops: { read: 25, list: 1 }, vaults: { "kv-finance": {} },
    objects: [{ name: "a" }, { name: "b" }], objects_more: 3 }, signals: [{ kind: "kv_bulk_read", text: "bulk" }, { kind: "novel_ip", text: "ip" }] }]).trim().split("\r\n");
  assert.match(withKv[1], /,read x25; list x1,kv-finance,5,kv_bulk_read,,,,,$/);
  // Azure Storage columns (streport.compact on the session): operation classes, accounts, objects, bytes read, st_* signals
  const withSt = resultsCsv([{ ...openRun.results[0], storage: { ops: { read: 400, list: 6 }, accounts: { stdatalake01: 406 },
    objects_read: 400, objects_written: 2, objects_deleted: 1, bytes_out: 3482320896 },
  signals: [{ kind: "st_bulk_read", text: "bulk" }, { kind: "st_enum_then_read", text: "enum" }, { kind: "novel_ip", text: "ip" }] }]).trim().split("\r\n");
  assert.match(withSt[1], /,,,,,read x400; list x6,stdatalake01,403,3482320896,st_bulk_read; st_enum_then_read$/);
  assert.match(csv[2], /,,,,,,,,$/);
  assert.equal(csvCell(-0.5), "-0.5");
  assert.equal(csvCell("-cmd"), "'-cmd");
  assert.equal(csvCell("@SUM(A1)"), "'@SUM(A1)");
  assert.equal(csvCell("+1"), "'+1");
  assert.equal(csvCell("=1"), "'=1");
  assert.equal(csvCell('a,"b"'), '"a,""b"""');
});

test("transfer: a config JSON is compared and only safe keys are applied", () => {
  const cfg = { outlier_threshold: 0.9, cluster_threshold: 0.97, idle_gap: 7200, break_glass: [] };
  const settings = { baseline: "default", baseSearch: "`entraprint_base`", detectEarliest: "-24h@h", detectLatest: "now" };
  const doc = configDoc({ baseline: "default", cfg: { ...cfg, outlier_threshold: 0.85, idle_gap: 3600, break_glass: ["bg@contoso.com"], bogus: 1 },
    settings: { ...settings, baseSearch: "index=x | delete", detectEarliest: "-7d@d", baseline: "other" }, version: "0.5.1" });
  const parsed = parseConfig(JSON.stringify(doc), "c.json");
  const rows = configDiff({ cfg, settings }, parsed);
  const by = Object.fromEntries(rows.map((r) => [`${r.scope}.${r.key}`, r]));
  assert.equal(by["cfg.outlier_threshold"].action, "apply");
  assert.equal(by["cfg.cluster_threshold"].action, "same");
  assert.equal(by["cfg.idle_gap"].action, "skip");
  assert.match(by["cfg.idle_gap"].reason, /rebuild/);
  assert.match(by["cfg.break_glass"].reason, /--break-glass/);
  assert.match(by["cfg.bogus"].reason, /not a setting/);
  assert.equal(by["page.baseSearch"].action, "skip");
  assert.equal(by["page.baseline"].action, "skip");
  assert.equal(by["page.detectEarliest"].action, "apply");
  assert.deepEqual(configPatch(rows), { cfg: { outlier_threshold: 0.85 }, settings: { detectEarliest: "-7d@d" } });
  const demo = configDiff({ cfg, settings }, parsed, { canSetThresholds: false, thresholdsWhy: "the static demo" });
  assert.equal(demo.find((r) => r.key === "outlier_threshold").reason, "the static demo");
  assert.throws(() => parseConfig(JSON.stringify(reportFromRun(openRun, {})), "r.json"), /a report, not a config/);
  const wild = configDiff({ cfg, settings }, { cfg: { outlier_threshold: 7 }, page: { detectLatest: "now | delete" } });
  assert.deepEqual(wild.map((r) => r.action), ["skip", "skip"]);
});

import { EngineClient } from "../src/app/engine.js";
const rowsOf = (meta, results, blocks = {}) => [{ session_id: "_run", json: JSON.stringify(meta) },
  ...Object.entries(blocks).map(([k, b]) => ({ session_id: `_x:${k}`, json: JSON.stringify({ block: b }) })),
  ...results.map((r) => ({ session_id: r.session_id, json: JSON.stringify(r) }))];

test("transfer: a live run's Report JSON keeps the _run row as the engine sent it", () => {
  const e = new EngineClient({});
  const meta = { baseline: "default", at: 1765713960, records: 10, skipped: 0, sessions: 2, anomalies: 1, thresholds: { outlier: 0.9, cluster: 0.97 },
    engine: "9.9.9", score_distribution: { p50: 0.95 }, future_key: { a: [1] } };
  const { risk, signal_kinds, ...plainSess } = sess("a@contoso.com@20261214T100000Z", ["OUTLIER"]);
  const run = e.buildRun(rowsOf(meta, [plainSess], { patterns: { n: 1 } }), { sid: "1", range: ["-24h@h", "now"] });
  const doc = reportFromRun(run, { version: "0.5.1" });
  assert.equal(doc.run.meta.engine, "9.9.9");
  assert.deepEqual(doc.run.meta.score_distribution, { p50: 0.95 });
  assert.deepEqual(doc.run.meta.future_key, { a: [1] });
  assert.deepEqual(doc.run.meta.source, { sid: "1", range: ["-24h@h", "now"] }); // the page's source, as the row had none
  e.m_importReport({ text: JSON.stringify(doc), name: "r.json" });
  assert.equal(e.imported.engine, "0.5.1");
  assert.deepEqual(reportFromRun(e.run, {}).run.meta.future_key, { a: [1] });
  // a malformed file is refused with the reason, not a TypeError from buildRun
  const bad = JSON.parse(JSON.stringify(doc)); bad.run.results[0].signals.push(null);
  assert.throws(() => e.m_importReport({ text: JSON.stringify(bad), name: "b.json" }), /b\.json: session 1: signal 2/);
});

test("transfer: config apply saves the thresholds first and nothing else when they fail", async () => {
  const e = new EngineClient({});
  const before = e.settings.detectEarliest;
  const rows = [{ scope: "page", key: "detectEarliest", imported: "-7d@d", action: "apply" },
                { scope: "cfg", key: "outlier_threshold", imported: 0.85, action: "apply" }];
  e.state = async () => { throw new Error("admin_all_objects required"); };
  const r = await e.m_applyConfig({ rows });
  assert.deepEqual(r.applied, []);
  assert.deepEqual(r.failed.map((f) => f.key), ["outlier_threshold", "detectEarliest"]);
  assert.match(r.failed[0].reason, /admin_all_objects/);
  assert.equal(e.settings.detectEarliest, before);
  e.demo = true; // checked again here, whatever the preview said
  await assert.rejects(e.m_applyConfig({ rows }), /static demo/);
  assert.equal(e.settings.detectEarliest, before);
  e.demo = false;
  e.state = async () => [{ ok: "1" }];
  e.refreshInfo = async () => {};
  const ok = await e.m_applyConfig({ rows });
  assert.deepEqual(ok.applied, ["detectEarliest", "outlier_threshold"]);
  assert.equal(e.settings.detectEarliest, "-7d@d");
});

import { threatIpRows } from "../src/app/lookup.js";
import { filterIpRows, ipRowsCsv } from "../src/app/ips.js";

test("integration: the search finds Threat IPs rows; their CISA and known patterns filter and export", () => {
  const row = (ip, risk, extra = {}) => ({ ip, threat_risk: risk, threat_verdict: risk >= 7 ? "likely_malicious" : "benign", sign_ins: 3, failures: 1,
    identity_list: [["Ann", "ann@contoso.com", "user", 3]], attack_types: [], asns: [64500], hosting: [], first: 0, last: 60, cisa: null, patterns: [], ...extra });
  const run = { results: [], x: { ips: { rows: [row("192.0.2.140", 9, { cisa: { strength: "strong" }, patterns: [["Password spray", 2]] }), row("192.0.2.7", 2), row("198.51.100.1", 5)] } } };
  assert.deepEqual(threatIpRows(run, checkSearch("192.0.2.0/24")).rows.map((r) => r.ip), ["192.0.2.140", "192.0.2.7"]);
  assert.deepEqual(threatIpRows(run, checkSearch("198.51.100.1")).rows.map((r) => r.ip), ["198.51.100.1"]);
  assert.equal(threatIpRows(run, checkSearch("ann@contoso")).rows.length, 3);
  assert.deepEqual(threatIpRows({ results: [] }, checkSearch("192.0.2.1")), { rows: [], more: 0 });
  assert.equal(lookup(run, "192.0.2.140").threatIps.rows[0].cisa.strength, "strong");
  // the Threat IPs tab's own filter finds them by pattern name and by CISA strength
  assert.deepEqual(filterIpRows(run.x.ips.rows, { q: "password spray" }).map((r) => r.ip), ["192.0.2.140"]);
  assert.deepEqual(filterIpRows(run.x.ips.rows, { q: "cisa strong" }).map((r) => r.ip), ["192.0.2.140"]);
  const csv = ipRowsCsv(run.x.ips.rows).split("\n");
  assert.ok(csv[0].endsWith(",cisa,patterns") && csv[1].endsWith(",strong,Password spray"));
});

test("integration: the results CSV carries the top known pattern and the CISA strength", () => {
  const r = { session_id: "s1", entity: "a@b", kind: "user", types: ["OUTLIER"], start: 0, end: 60, edges: [], signals: [],
    analysis: { verdict: "suspicious", risk_score: 5 }, patterns: [{ name: "Password spray", score: 0.812, confidence: "high" }], cisa: { strength: "weak" } };
  const lines = resultsCsv([r]).trim().split("\r\n");
  assert.ok(lines[1].includes(",s1,\"Password spray (0.81, high)\",weak,"));  // class and archetype columns follow
});

test("classification: class filter, URL state, matrix and CSV column", async () => {
  const C = await import("../src/app/classify.js");
  const a = { session_id: "a", types: ["OUTLIER"], class: { intent: "attack", outcome: "blocked", confidence: "high", rule: "i_x + o_y", why: ["w1", "w2"] } };
  const b = { session_id: "b", types: [], class: { intent: "benign", outcome: "succeeded" } };
  const c = { session_id: "c", types: [] };
  assert.ok(C.classMatch(c, C.NO_CLASS) && C.classMatch(a, { intent: "attack", outcome: "" }));
  assert.ok(!C.classMatch(b, { intent: "attack", outcome: "" }) && !C.classMatch(c, { intent: "", outcome: "blocked" }));
  assert.ok(C.classMatch(a, { intent: "attack", outcome: "blocked" }) && !C.classMatch(a, { intent: "attack", outcome: "acted" }));
  // the hash round-trips; unknown values are "any"
  assert.equal(C.anomaliesHash({ cls: { intent: "attack", outcome: "blocked" }, scope: "all" }), "#anomalies?class=attack/blocked&scope=all");
  assert.deepEqual(C.parseAnomaliesHash("#anomalies?class=attack/blocked&scope=all"), { cls: { intent: "attack", outcome: "blocked" }, scope: "all" });
  assert.deepEqual(C.parseAnomaliesHash("#anomalies?class=*/acted"), { cls: { intent: "", outcome: "acted" }, scope: "anomalies" });
  assert.deepEqual(C.parseAnomaliesHash("#anomalies?class=evil/x"), { cls: { intent: "", outcome: "" }, scope: "anomalies" });
  assert.equal(C.parseAnomaliesHash("#overview"), null);
  assert.equal(C.anomaliesHash({ cls: C.NO_CLASS }), "#anomalies");
  // the matrix from the block, or counted from the sessions when a report has no block
  const run = { results: [a, b, c], anomalies: [a], x: {} };
  let m = C.matrixRows(run, "all");
  assert.equal(m.total, 2);
  assert.equal(m.rows.find((r) => r.intent === "attack").cells.find((x) => x.outcome === "blocked").n, 1);
  m = C.matrixRows(run, "anomalies");
  assert.equal(m.total, 1);
  const block = { intents: C.INTENTS, outcomes: C.OUTCOMES, matrix: C.INTENTS.map(() => [1, 0, 0, 0, 0]), anomaly_matrix: C.INTENTS.map(() => [0, 0, 0, 0, 2]) };
  m = C.matrixRows({ ...run, x: { classes: block } }, "anomalies");
  assert.equal(m.total, 10);
  assert.equal(m.cols.find((x) => x.outcome === "acted").total, 10);
  assert.equal(C.classText(a.class), "Attack · Blocked");
  const { resultsCsv } = await import("../src/app/transfer.js");
  const lines = resultsCsv([a, c]).trim().split("\r\n");
  assert.ok(lines[0].includes(",class,") && lines[1].includes(",attack/blocked,") && lines[2].endsWith(",,,,")); // the archetype columns follow
  // the graph's intent filter
  const { filterSessions, filterCounts, NO_FILTER, filterIsEmpty } = await import("../src/app/graph.js");
  const rs = [a, b, c].map((r) => ({ ...r, kind: "user", entity: r.session_id, edges: [], signals: [] }));
  assert.deepEqual(filterSessions(rs, { ...NO_FILTER, intent: "attack" }).map((r) => r.session_id), ["a"]);
  assert.equal(filterCounts(rs).intents.benign, 1);
  assert.ok(filterIsEmpty({ ...NO_FILTER }) && !filterIsEmpty({ ...NO_FILTER, intent: "benign" }));
});

test("classification: opening a session never hides it behind the class filter; class sort key", async () => {
  const C = await import("../src/app/classify.js");
  const cls = (intent, outcome) => ({ intent, outcome });
  const run = {
    anomalies: [{ session_id: "a1", types: ["OUTLIER"], class: cls("attack", "acted") }, { session_id: "a2", types: ["OUTLIER"], class: cls("attack", "attempted") }],
    results: [{ session_id: "a1", types: ["OUTLIER"] }, { session_id: "a2", types: ["OUTLIER"] }, { session_id: "n1", types: [], class: cls("benign", "succeeded") }],
  };
  const f0 = { session: null, cls: { intent: "attack", outcome: "acted" }, anScope: "anomalies", pattern: "x" };
  // the session passes the filter: kept
  assert.deepEqual(C.focusForSession(f0, run, "a1"), { ...f0, session: "a1" });
  // an anomaly of another class: the filter goes, the scope stays
  assert.deepEqual(C.focusForSession(f0, run, "a2"), { ...f0, session: "a2", cls: null });
  // not an anomaly: the filter goes and the scope widens to all sessions
  assert.deepEqual(C.focusForSession(f0, run, "n1"), { ...f0, session: "n1", cls: null, anScope: "all" });
  // unknown session (no run yet): no filter
  assert.equal(C.focusForSession(f0, null, "zz").cls, null);
  // sort: attack before benign; within an intent, the furthest outcome first
  const keys = [cls("benign", "succeeded"), cls("attack", "attempted"), cls("attack", "acted")].map(C.classSortKey);
  assert.deepEqual([...keys].sort(), [keys[2], keys[1], keys[0]]);
  assert.equal(C.classSortKey(null), "9/9");
});

// ---- campaigns and the kill chain (src/app/campaigns.js; entraprint/campaigns.py)
import { STAGES as CAMP_STAGES, campaignOf, campaignsCsv, filterCampaigns, fmtElapsed, membersOf, progressionText, stagesOf } from "../src/app/campaigns.js";
import { filterSessions as filterCampaignSessions, filterIsEmpty as campFilterEmpty } from "../src/app/graph.js";

const camp = (id, over = {}) => ({
  id, label: `${id} label`, status: "new", worst_verdict: "suspicious", max_risk: 5, sessions: 2, first_seen: 100, last_seen: 200,
  members: [{ session_id: `${id}-a`, entity: "a@x" }], identities: { targeted: ["a@x"], targeted_total: 1, compromised: [] },
  ips: [{ ip: "192.0.2.1", network: "192.0.2.0/24", asn: 64500, asn_name: "Example Host" }], patterns: [["p", "Password spray", 2]],
  attack: ["T1110.003 Password Spraying"], links: [{ kind: "ip", label: "same IP", value: "192.0.2.1", links: 1 }], user_agents: [],
  kill_chain: { stages: [{ stage: "initial_access", ts: 100 }], progression: ["initial_access"] }, ...over,
});

test("campaigns: the eight stages in order; filters by status, verdict, stage and text", () => {
  assert.deepEqual(CAMP_STAGES.map((s) => s[0]), ["recon", "initial_access", "credential_access", "persistence", "privilege_escalation",
    "defense_evasion", "lateral_movement", "impact"]);
  const deep = camp("K-2", { status: "continuing", worst_verdict: "likely_malicious", max_risk: 9,
    kill_chain: { stages: [{ stage: "initial_access", ts: 1 }, { stage: "persistence", ts: 5 }], progression: ["initial_access", "persistence"] },
    identities: { targeted: ["jane@x"], targeted_total: 1, compromised: [{ entity: "jane@x", display: "Jane Citizen", at: 2, ip: "198.51.100.7" }] } });
  const rows = [camp("K-1"), deep];
  assert.deepEqual(filterCampaigns(rows, { q: "jane citizen" }).map((c) => c.id), ["K-2"]);
  assert.deepEqual(filterCampaigns(rows, { status: "continuing" }).map((c) => c.id), ["K-2"]);
  assert.deepEqual(filterCampaigns(rows, { verdict: "suspicious" }).map((c) => c.id), ["K-1"]);
  assert.deepEqual(filterCampaigns(rows, { stage: "persistence" }).map((c) => c.id), ["K-2"]);
  assert.deepEqual(filterCampaigns(rows, { q: "JANE" }).map((c) => c.id), ["K-2"]);
  assert.deepEqual(filterCampaigns(rows, { q: "as64500" }).map((c) => c.id), ["K-1", "K-2"]);
  assert.deepEqual(filterCampaigns(rows, { q: "t1110" }).length, 2);
  assert.deepEqual([...stagesOf(deep)], ["initial_access", "persistence"]);
  assert.equal(progressionText(deep), "Initial access → Persistence");
  assert.equal(progressionText(deep, true), "Access → Persist");
  assert.equal(fmtElapsed(45), "45 s");
  assert.equal(fmtElapsed(3 * 3600 + 20 * 60), "3 h 20 min");
  assert.equal(fmtElapsed(3 * 86400), "3.0 d");
});

test("campaigns: a session's campaign, the members from the run, and the CSV", () => {
  const block = { campaigns: [camp("K-1")] };
  const run = { x: { campaigns: block }, results: [{ session_id: "s1", campaign: "K-1" }, { session_id: "s2", campaign: "K-1" }, { session_id: "s3" }] };
  assert.equal(campaignOf(run, "s2").id, "K-1");
  assert.equal(campaignOf(run, "s3"), null);
  assert.equal(campaignOf({ results: run.results }, "s1"), null); // a run from before the feature
  assert.deepEqual(membersOf(run, block.campaigns[0]).map((r) => r.session_id), ["s1", "s2"]);
  // the block's member list when the run's rows carry no campaign
  assert.deepEqual(membersOf({ results: [] }, block.campaigns[0]).map((r) => r.session_id), ["K-1-a"]);
  const csv = campaignsCsv([camp("K-1", { label: '=cmd "x", y' })]).trim().split("\n");
  assert.equal(csv.length, 2);
  assert.ok(csv[0].startsWith("id,status,label,worst_verdict"));
  assert.ok(csv[1].includes(`"'=cmd ""x"", y"`)); // formula-safe and quoted
  assert.ok(csv[1].includes("initial_access") && csv[1].includes("T1110.003"));
});

test("graph filter: Show in graph keeps the members of one campaign", () => {
  const rows = [{ session_id: "a", campaign: "K-1", types: ["OUTLIER"], start: 1 }, { session_id: "b", types: ["OUTLIER"], start: 2 },
    { session_id: "c", campaign: "K-2", types: [], start: 3 }];
  assert.ok(campFilterEmpty({ ...NO_FILTER }));
  const f = { ...NO_FILTER, campaign: "K-1" };
  assert.ok(!campFilterEmpty(f) && activeCount(f) === 1);
  assert.deepEqual(filterCampaignSessions(rows, f).map((r) => r.session_id), ["a"]);
  assert.deepEqual(structFilter(f), structFilter(NO_FILTER));
});


// ---- archetypes (entraprint/archetypes.py; src/app/archetypes.js)
import { archetypeBlock, sectionRows, membersOf as archMembersOf, summaryText, featureRows, pct } from "../src/app/archetypes.js";

test("archetypes: sections, members and the graph filter", () => {
  const arch = (id, status, extra = {}) => ({ id, status, emerging: status === "new" || status === "grown", label: `label ${id}`, sessions: 2, similarity: null, moved: [], features: [], members: [], members_more: 0, ...extra });
  const block = { available: true, summary: { emerging: 1, new: 1, grown: 0, vanished: 1, drift: 1 }, baseline: { archetypes: 3, sessions: 10, unassigned: 1 },
    emerging: [arch("N1", "new", { members: [{ session_id: "x", entity: "e", start: 1, sim: 0.95, types: ["OUTLIER"] }], members_more: 3 })],
    vanished: [arch("A02", "vanished", { sessions: 0 })],
    archetypes: [arch("A01", "drift", { similarity: 0.8 }), arch("A02", "vanished", { sessions: 0 }), arch("A03", "stable", { similarity: 0.97 })] };
  const results = [
    { session_id: "s1", start: 3, types: [], archetype: { id: "N1", label: "label N1", emerging: true, sim: 0.91 } },
    { session_id: "s2", start: 2, types: ["OUTLIER"], analysis: { risk_score: 9 }, archetype: { id: "N1", label: "label N1", emerging: true, sim: 0.9 } },
    { session_id: "s3", start: 1, types: [], archetype: { id: "A01", label: "label A01", emerging: false, sim: 0.7 } },
    { session_id: "s4", start: 1, types: [], archetype: { id: null, label: "unassigned", emerging: false, sim: 0.2 } },
  ];
  const run = { results, x: { archetypes: block } };
  assert.equal(archetypeBlock(run), block);
  assert.equal(archetypeBlock({ x: {} }), null);
  assert.deepEqual(sectionRows(block, "emerging").map((a) => a.id), ["N1"]);
  assert.deepEqual(sectionRows(block, "vanished").map((a) => a.id), ["A02"]);
  // drift: every measured archetype, lowest similarity first; the drifting ones marked
  const d = sectionRows(block, "drift");
  assert.deepEqual(d.map((a) => [a.id, a.drifting]), [["A01", true], ["A03", false]]);
  assert.deepEqual(sectionRows({ available: false, note: "old" }, "emerging"), []);
  // members: the run's sessions in the archetype, anomalies first
  assert.deepEqual(archMembersOf(run, "N1").rows.map((r) => r.session_id), ["s2", "s1"]);
  // without per-session archetypes (an anomalies-only report): the block's bounded list and its counter
  const m = archMembersOf({ results: [{ session_id: "y", types: [] }], x: { archetypes: block } }, "N1");
  assert.deepEqual([m.rows.map((r) => r.session_id), m.more], [["x"], 3]);
  assert.match(summaryText(block), /3 archetypes in the baseline .* 1 emerging \(1 new, 0 grown\), 1 vanished, 1 drifting/);
  assert.equal(summaryText({ available: false, note: "saved before archetypes" }), "saved before archetypes");
  assert.deepEqual(featureRows({ features: [{ key: "k", base: 0.25, live: 0.75 }, { key: "n", base: null, live: 1 }] }).map((f) => f.delta), [0.5, null]);
  assert.equal(pct(0.125, 1), "12.5%");
  assert.equal(pct(null), "–");
  // the graph: an archetype filter keeps its sessions; the panel counts them, emerging first
  assert.deepEqual(filterSessions(results, { ...NO_FILTER, archetype: "N1" }).map((r) => r.session_id), ["s1", "s2"]);
  assert.equal(filterSessions(results, NO_FILTER).length, 4);
  assert.deepEqual(filterCounts(results.map((r) => ({ ...r, kind: "user", edges: [] }))).archetypes, [["N1", "label N1", 2, true], ["A01", "label A01", 1, false]]);
  assert.equal(activeCount({ ...NO_FILTER, archetype: "N1" }), 1);
});

// ---- where the wave-2 features meet (src/app/crosslinks.js): campaigns x class x archetypes, search, presets
test("crosslinks: a campaign's classes, an archetype's campaigns, IPs' campaigns, search and presets", async () => {
  const X = await import("../src/app/crosslinks.js");
  const { lookup } = await import("../src/app/lookup.js");
  const G = await import("../src/app/graph.js");
  const cls = (intent, outcome) => ({ intent, outcome, confidence: "high", why: [], rule: "r" });
  const results = [
    { session_id: "s1", entity: "a@x", types: ["OUTLIER"], start: 1, campaign: "K-1", class: cls("attack", "attempted"), archetype: { id: "N1", label: "spray", emerging: true },
      patterns: [{ id: "p", name: "Password spray", family: "attack", score: 0.8 }] },
    { session_id: "s2", entity: "b@x", types: ["OUTLIER"], start: 2, campaign: "K-1", class: cls("attack", "acted"), archetype: { id: "N1", label: "spray", emerging: true }, patterns: [] },
    { session_id: "s3", entity: "c@x", types: [], start: 3, class: cls("benign", "succeeded"), archetype: { id: "A01", label: "office work" },
      patterns: [{ id: "b", name: "Ordinary user", family: "benign", score: 0.9 }] },
  ];
  const k1 = { id: "K-1", label: "spray from one host", max_risk: 9, worst_verdict: "likely_malicious", sessions: 2, members: [], identities: { targeted: [], compromised: [] },
    ips: [{ ip: "192.0.2.7", network: "192.0.2.0/24", asn: 64500 }], patterns: [], attack: [], links: [], user_agents: [], kill_chain: { stages: [] } };
  const run = { results, x: { campaigns: { campaigns: [k1] },
    archetypes: { available: true, archetypes: [{ id: "A01", label: "office work", status: "stable", similarity: 0.99 }], emerging: [{ id: "N1", label: "spray", status: "new" }] } } };
  const k = X.campaignClasses(run, k1);
  assert.deepEqual(k.worst, { intent: "attack", outcome: "acted" });
  assert.equal(k.classified, 2);
  assert.deepEqual(X.campaignsOfArchetype(run, "N1"), [{ id: "K-1", label: "spray from one host", sessions: 2 }]);
  assert.deepEqual(X.campaignsOfArchetype(run, "A01"), []);
  assert.deepEqual(X.campaignsByIp(run).get("192.0.2.7"), ["K-1"]);
  assert.equal(X.archetypeSection({ status: "new" }), "emerging");
  assert.equal(X.archetypeSection({ status: "stable", similarity: null }), null);
  // the header search: a campaign by id, label or address; an archetype by id or label; their sessions by id
  let f = lookup(run, "k-1");
  assert.deepEqual([f.campaigns.rows.map((c) => c.id), f.rows.map((x) => x.r.session_id).sort()], [["K-1"], ["s1", "s2"]]);
  assert.deepEqual(lookup(run, "192.0.2.0/24").campaigns.rows.map((c) => c.id), ["K-1"]);
  f = lookup(run, "office");
  assert.deepEqual([f.archetypes.rows.map((a) => a.id), f.campaigns.rows.length], [["A01"], 0]);
  assert.deepEqual(lookup(run, "a01").rows.map((x) => x.r.why ?? x.why), [["archetype"]]);
  // the graph presets: campaign members, attack intent, a known attack / abuse pattern
  const sids = (key) => G.filterSessions(results, G.applyPreset({ ...G.NO_FILTER }, key)).map((r) => r.session_id);
  assert.deepEqual(sids("campaign"), ["s1", "s2"]);
  assert.deepEqual(sids("attack"), ["s1", "s2"]);
  assert.deepEqual(sids("pattern"), ["s1"]);
  assert.ok(G.presetActive({ ...G.NO_FILTER, campaign: G.ANY_CAMPAIGN }, "campaign") && !G.presetActive({ ...G.NO_FILTER, campaign: "K-1" }, "campaign"));
  const c = G.filterCounts(results.map((r) => ({ ...r, kind: "user", edges: [] })));
  assert.deepEqual([c.campaigns, c.patternMatched], [2, 1]);
});

import { DEFAULT_SETTINGS, migratePrefs } from "../src/app/engine.js";

test("base search: entraprint_data (Entra ID and Key Vault); the old default moves to it, a custom one stays", () => {
  assert.equal(DEFAULT_SETTINGS.baseSearch, "`entraprint_data`");
  assert.equal(migratePrefs({ baseSearch: "`entraprint_base`", baseline: "b1" }).baseSearch, "`entraprint_data`");
  assert.equal(migratePrefs({ baseSearch: "`entraprint_base`", baseline: "b1" }).baseline, "b1");
  assert.equal(migratePrefs({ baseSearch: "index=entra sourcetype=x" }).baseSearch, "index=entra sourcetype=x");
  assert.equal(migratePrefs({}).baseSearch, "`entraprint_data`");
  assert.equal(migratePrefs(null).detectLatest, "now");
  // once: a page that saved its migrated preferences, then chose `entraprint_base` on purpose, keeps it
  const once = migratePrefs({ baseSearch: "`entraprint_base`" });
  assert.equal(once.prefsVersion, 2);
  assert.equal(migratePrefs({ ...once, baseSearch: "`entraprint_base`" }).baseSearch, "`entraprint_base`");
});
