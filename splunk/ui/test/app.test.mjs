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
