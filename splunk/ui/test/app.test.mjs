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
