// node --test test/  (npm test): the page's own computations, outside a browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildGraph, columnsLayout, forceLayout, sessionLabel } from "../src/app/graph.js";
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
  assert.equal(csv[0], "start,end,identity,display,kind,types,verdict,risk,nn_score,own_history_score,cluster,summary,signals,catalogue,attack_techniques,ips,session_id");
  assert.equal(csv.length, 3);
  assert.match(csv[1], /^2026-12-14T10:00:00Z,2026-12-14T11:00:00Z,a@contoso\.com,X,user,OUTLIER,likely_malicious,9,0\.5,0\.4,,OUTLIER session,'=new IP,SIN-001,T1078 Valid Accounts,192\.0\.2\.1; 198\.51\.100\.7,/);
  assert.match(csv[2], /,,normal,0,/);
  assert.equal(csvCell(-0.5), "-0.5");
  assert.equal(csvCell("-cmd"), "'-cmd");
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
