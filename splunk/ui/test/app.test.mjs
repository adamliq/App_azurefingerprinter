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
  assert.deepEqual(PRESETS.map((p) => p[1]), ["Likely malicious", "Suspicious or worse", "Anomalous", "CLUSTER members", "Failed sign-ins", "Workload identities", "Clear"]);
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
