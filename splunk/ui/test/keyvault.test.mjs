// node --test: Azure Key Vault on the page (src/app/keyvault.js) and the graph's vault nodes (src/app/graph.js).
import { test } from "node:test";
import assert from "node:assert/strict";
import { breadth, coverageSummary, defenderMatchText, filterPrincipals, filterVaults, findVaults, hasKv, hasKvSignals, healthText, kvContext, kvFilterMatch, kvCampaignText, kvForIp, kvForScan, kvIndicator,
  kvNoSignalText, kvTiles, sessionDefender, vaultContext, noHistoryIn, opsList, entityNames, spanText, outcomesList, sessionKvView, vaultFlags, vaultObjects, vaultSessions, vaultTimeline, vaultChanges } from "../src/app/keyvault.js";
import { buildGraph, columnsLayout, filterCounts, filterSessions, graphMatch, linkRows, nodeRows, NO_FILTER, presetActive, applyPreset, structFilter, scopeSessions } from "../src/app/graph.js";
import { checkSearch, lookup } from "../src/app/lookup.js";

const edge = (ip, app) => ({ ip, asn: 13335, location: "Sydney, AU", app, resource: "Azure Key Vault", client: "Browser", sign_ins: 1, succeeded: 1, failed: 0, errors: {}, offset_s: 0 });
const kvEntry = (vaults, o = {}) => ({
  events: Object.values(vaults).reduce((a, v) => a + v.n, 0), activity: 0, first: 1797253453, last: 1797257053,
  ops: { read: 10, list: 1 }, outcomes: { ok: 10, denied: 1 },
  vaults: Object.fromEntries(Object.entries(vaults).map(([k, v]) => [k, { n: v.n, ok: v.ok ?? v.n, sub: "sub-1", rg: "rg-a", ops: v.ops || { read: v.n } }])),
  objects: [{ vault: Object.keys(vaults)[0], kind: "secrets", name: "db-conn", ops: { read: 3 }, ok: 3, bad: 0, crit: false },
    { vault: Object.keys(vaults)[0], kind: "secrets", name: "root-key", ops: { read: 1 }, ok: 1, bad: 0, crit: true }],
  objects_more: 0, secrets_read: 2, read_burst: 2, list_then_read: 2, vault_burst: 1, denied_then_ok: [], crypto: {}, deletes: [], purges: [], writes: [], backups: [],
  ips: { "192.0.2.77": 11 }, clients: { "Azure.Security.KeyVault.Secrets": 11 }, changes: [], granted_before: [], ...o,
});
const sig = (kind, severity, text = kind) => ({ pillar: "novelty", kind, severity, text, catalogue: ["KV-001"] });
const run = { results: [
  { session_id: "jane@c@20261214T100000Z", entity: "jane@c", display: "Jane", kind: "user", types: ["OUTLIER", "KEYVAULT"], nn_score: 0.4, risk: 9,
    analysis: { risk_score: 9, verdict: "likely_malicious" }, signals: [sig("kv_bulk_read", 3), sig("novel_ip", 2)], signal_kinds: ["kv_bulk_read", "novel_ip"],
    edges: [edge("192.0.2.77", "Azure Portal")], keyvault: kvEntry({ "kv-finance": { n: 11 } }), features: { keyvault: { notes: [] } } },
  { session_id: "sp:app@20261214T100000Z", entity: "sp:app", display: "svc-app", kind: "sp", types: [], nn_score: 0.99, risk: 0,
    signals: [], signal_kinds: [], edges: [edge("20.53.110.60", "Azure Key Vault")],
    keyvault: kvEntry({ "kv-app": { n: 40 }, "kv-finance": { n: 2, ok: 1 } }, { ips: { "20.53.110.60": 42 }, objects: [{ vault: "kv-finance", kind: "secrets", name: "db-conn", ops: { read: 1 }, ok: 1, bad: 0, crit: false }] }) },
  { session_id: "bob@c@20261214T100000Z", entity: "bob@c", display: "Bob", kind: "user", types: [], nn_score: 0.98, risk: 0,
    signals: [], signal_kinds: [], edges: [edge("198.51.100.7", "Outlook")] },
  { session_id: "ops@c@20261214T110000Z", entity: "ops@c", display: "Ops", kind: "user", types: ["KEYVAULT"], nn_score: 0.95, risk: 6,
    analysis: { risk_score: 6, verdict: "suspicious" }, signals: [sig("kv_logging_disabled", 3)], signal_kinds: ["kv_logging_disabled"], edges: [edge("203.0.113.45", "Azure Portal")],
    keyvault: { events: 0, activity: 1, vaults: {}, objects: [], changes: [{ ts: 1797260000, kind: "diag_delete", vault: "kv-legacy", outcome: "ok", targets: [], detail: ["logs=AuditEvent"] }] },
    features: { keyvault: { notes: ["the baseline has no Key Vault history: rebuild it with the Key Vault records"] } } },
] };
const block = {
  version: 1, available: true, history: true, baseline: { vaults: 3, identities: 2 },
  totals: { events: 53, activity: 1, unauthenticated: 40, vaults: 3, principals: 2, kv_sessions: 3, anomalous_sessions: 2 },
  findings: [{ kind: "kv_silence", severity: 3, vault: "kv-legacy", text: "silent" }, { kind: "kv_logging_disabled", severity: 3, vault: "kv-legacy", text: "off" }],
  vaults: [
    { vault: "kv-legacy", subscription: "sub-1", resource_group: "rg-legacy", events: 0, activity: 1, unauthenticated: 0, ops: {}, outcomes: {}, callers: 0, caller_list: [],
      anomalous_sessions: ["ops@c@20261214T110000Z"], silence: { since: 1, gap_s: 36000, expected: 39 }, changes: [{ ts: 1797260000, what: "diagnostic setting deleted", actor: "ops@c", outcome: "ok" }], timeline: [] },
    { vault: "kv-finance", subscription: "sub-1", resource_group: "rg-a", events: 13, activity: 0, unauthenticated: 13, ops: { read: 11, list: 1, delete: 1 }, outcomes: { ok: 12, denied: 1, firewall: 0 },
      callers: 2, caller_list: [["jane@c", 11], ["sp:app", 2]], anomalous_sessions: ["jane@c@20261214T100000Z"], silence: null, changes: [], new_vault: true,
      timeline: [[499237, { read: 6 }], [499239, { read: 5, list: 1, delete: 1 }]] },
    { vault: "kv-app", subscription: "sub-2", resource_group: "rg-app", events: 40, activity: 0, unauthenticated: 0, ops: { read: 38, crypto: 2 }, outcomes: { ok: 40 },
      callers: 1, caller_list: [["sp:app", 40]], anomalous_sessions: [], silence: null, changes: [] },
  ],
  principals: [
    { entity: "jane@c", display: "Jane", kind: "user", events: 11, vaults: { "kv-finance": 11 }, ops: { read: 10, list: 1 }, signals: ["kv_bulk_read"], anomalous_sessions: ["jane@c@20261214T100000Z"], sessions: ["jane@c@20261214T100000Z"],
      worst_verdict: "likely_malicious", max_risk: 9, objects: 25, read_burst: 25, baseline: { breadth: 3, objects: 4, vaults: 1, sessions: 9 } },
    { entity: "sp:app", display: "svc-app", kind: "sp", events: 42, vaults: { "kv-app": 40, "kv-finance": 2 }, ops: { read: 42 }, signals: [], anomalous_sessions: [], sessions: ["sp:app@20261214T100000Z"],
      objects: 2, read_burst: 1, baseline: null },
  ],
  changes: [{ ts: 1797260000, kind: "diag_delete", what: "diagnostic setting deleted", vault: "kv-legacy", outcome: "ok", actor: "ops@c", session_id: "ops@c@20261214T110000Z", targets: [] },
    { ts: 1797250000, kind: "access_policy", what: "access policy change", vault: "kv-finance", outcome: "ok", actor: "ops@c", session_id: null, targets: ["sp:app"] }],
  probing: [{ ip: "192.0.2.150", events: 40, vaults: { "kv-finance": 13, "kv-deploy": 27 }, objects: 7, first: 1797261240, last: 1797261313 }],
  coverage: [{ id: "KV-001", status: "yes", hits: 2 }, { id: "KV-012", status: "partial", hits: 0 }, { id: "KV-029", status: "no", hits: 0 }],
};
run.x = { keyvault: block };

test("Key Vault: a session with activity, with signals; the Anomalies filter", () => {
  const [jane, app, bob, ops] = run.results;
  assert.ok(hasKv(jane) && hasKv(app) && !hasKv(bob) && hasKv(ops));
  assert.ok(hasKvSignals(jane) && !hasKvSignals(app) && hasKvSignals(ops));
  const ids = (mode) => run.results.filter((r) => kvFilterMatch(r, mode)).map((r) => r.entity);
  assert.deepEqual(ids(""), ["jane@c", "sp:app", "bob@c", "ops@c"]);
  assert.deepEqual(ids("activity"), ["jane@c", "sp:app", "ops@c"]);
  assert.deepEqual(ids("signals"), ["jane@c", "ops@c"]);
});

test("Key Vault: the row indicator counts requests, changes and signals; none without activity", () => {
  const k = kvIndicator(run.results[0]);
  assert.equal(k.events, 11);
  assert.equal(k.signals, 1);
  assert.equal(k.worst, 3);
  assert.match(k.text, /^Key Vault: 11 requests · 1 vault \(kv-finance\)\nsev 3 · kv_bulk_read$/);
  assert.equal(kvIndicator(run.results[2]), null);
  assert.equal(kvIndicator(run.results[3]).activity, 1);
});

test("Key Vault: tiles from the block", () => {
  const t = kvTiles(block);
  assert.deepEqual([t.vaults, t.principals, t.reads, t.lists, t.crypto, t.denied, t.firewall, t.unauth, t.destructive, t.changes, t.silent, t.logging, t.probing],
    [3, 2, 49, 1, 2, 1, 0, 40, 1, 1, 1, 1, 1]);
  assert.equal(kvTiles(null), null);
});

test("Key Vault: vault flags and filters; principal breadth against the baseline", () => {
  const f = vaultFlags(block, block.vaults[0]);
  assert.ok(f.silent && f.loggingDisabled && f.loggingChanged && !f.newVault);
  assert.ok(vaultFlags(block, block.vaults[1]).newVault);
  const names = (o) => filterVaults(block, o).map((v) => v.vault);
  assert.deepEqual(names({ flag: "silent" }), ["kv-legacy"]);
  assert.deepEqual(names({ flag: "anomalous" }), ["kv-legacy", "kv-finance"]);
  assert.deepEqual(names({ flag: "logging" }), ["kv-legacy"]);
  assert.deepEqual(names({ flag: "new" }), ["kv-finance"]);
  assert.deepEqual(names({ q: "sp:app" }), ["kv-finance", "kv-app"]); // a caller
  assert.deepEqual(names({ q: "RG-APP" }), ["kv-app"]);
  const b = breadth(block.principals[0]);
  assert.equal(b.text, "25 objects · burst 25 (usual 3)");
  assert.ok(b.wide);
  assert.equal(breadth(block.principals[1]).text, "2 objects · burst 1 · new to Key Vault");
  assert.ok(!breadth(block.principals[1]).wide);
  // a baseline without Key Vault history (the engine sets every baseline to null): no "new to Key Vault", never wide
  const nh = breadth({ ...block.principals[0], baseline: null }, false);
  assert.equal(nh.text, "25 objects · burst 25 · no Key Vault history");
  assert.ok(!nh.wide && nh.usual === null);
  assert.ok(!/new to Key Vault/.test(breadth({ ...block.principals[1], baseline: null }, false).text));
  assert.match(kvNoSignalText(true), /novelty is off/);
  assert.doesNotMatch(kvNoSignalText(true), /matched the identity's history/);
  assert.match(kvNoSignalText(false), /matched the identity's history/);
  assert.deepEqual(filterPrincipals(block, { flagged: true }).map((p) => p.entity), ["jane@c"]);
  assert.deepEqual(filterPrincipals(block, { q: "kv-app" }).map((p) => p.entity), ["sp:app"]);
  assert.deepEqual(filterPrincipals(block, { q: "bulk" }).map((p) => p.entity), ["jane@c"]);
});

test("Key Vault: a vault's sessions, objects, timeline and changes", () => {
  assert.deepEqual(vaultSessions(run, "kv-finance").map((x) => x.r.entity), ["jane@c", "sp:app"]); // riskiest first
  assert.deepEqual(vaultSessions(run, "kv-legacy").map((x) => [x.r.entity, x.changes]), [["ops@c", 1]]); // a change counts
  const o = vaultObjects(run, "kv-finance");
  assert.deepEqual(o.rows.map((x) => [x.name, x.ok, x.crit, x.callers.length]), [["root-key", 1, true, 1], ["db-conn", 4, false, 2]]); // critical first
  const tl = vaultTimeline(block.vaults[1]);
  assert.deepEqual(tl.hours, [499237 * 3600, 499238 * 3600, 499239 * 3600]); // the empty hour filled in
  assert.deepEqual(tl.classes, ["read", "list", "delete"]); // the engine's class order
  assert.deepEqual(tl.series.read, [6, 0, 5]);
  assert.deepEqual(vaultTimeline(block.vaults[0]).hours, []);
  // the axis runs to the run's end, so a silent vault's empty hours show
  const end = vaultTimeline(block.vaults[1], 336, 499242 * 3600 + 1800);
  assert.equal(end.hours.length, 6);
  assert.deepEqual(end.series.read, [6, 0, 5, 0, 0, 0]);
  // longer than the cap: the newest hours stay (a burst on the last day), the dropped requests are counted
  const day = 24, h0 = 470000;
  const long = { timeline: [...Array.from({ length: 60 }, (_, d) => [h0 + d * day, { read: 1 }]), [h0 + 60 * day, { read: 500, recover: 2, auth: 3 }]] };
  const lt = vaultTimeline(long, 336);
  assert.equal(lt.hours.length, 336);
  assert.equal(lt.hours[lt.hours.length - 1], (h0 + 60 * day) * 3600);
  assert.equal(lt.series.read[lt.hours.length - 1], 500);
  assert.equal(lt.series.read.reduce((a, b) => a + b, 0) + lt.dropped, 560);
  assert.deepEqual(lt.classes, ["read", "auth", "other"]); // recover folds into other
  assert.equal(lt.series.other[lt.hours.length - 1], 2);
  assert.deepEqual(vaultChanges(block, "kv-finance").map((c) => c.kind), ["access_policy"]);
});

test("Key Vault: the session panel's view, ops and outcomes in order, the old-baseline note", () => {
  const v = sessionKvView(run.results[0]);
  assert.deepEqual(v.ops, [["read", 10], ["list", 1]]);
  assert.deepEqual(v.outcomes, [["ok", 10], ["denied", 1]]);
  assert.equal(v.objects[0].name, "root-key"); // critical first
  assert.equal(v.critical, 1);
  assert.equal(v.listThenRead, 2);
  assert.deepEqual(v.signals.map((s) => s.kind), ["kv_bulk_read"]);
  assert.equal(sessionKvView(run.results[2]), null);
  assert.ok(noHistoryIn(sessionKvView(run.results[3]).notes));
  assert.ok(!noHistoryIn(v.notes));
  assert.deepEqual(opsList({ purge: 1, read: 2, auth: 0 }), [["read", 2], ["purge", 1]]);
  assert.deepEqual(outcomesList({ firewall: 1, ok: 3 }), [["ok", 3], ["firewall", 1]]);
  // a session that only has its features' summary (no "keyvault" entry) still shows
  const f = sessionKvView({ features: { keyvault: { events: 3, activity: 0, vaults: ["kv-x"], ops: { read: 3 }, outcomes: { ok: 3 }, notes: [] } }, signals: [] });
  assert.ok(f.summaryOnly && f.vaults[0].vault === "kv-x");
});

test("Key Vault: calls from an IP, from the Threat IPs row or the sessions, with probing", () => {
  const a = kvForIp(run, "192.0.2.77");
  assert.equal(a.source, "sessions");
  assert.equal(a.events, 11);
  assert.deepEqual(a.vaults, { "kv-finance": 1 });
  const p = kvForIp(run, "192.0.2.150"); // unauthenticated probing only
  assert.equal(p.unauth, 40);
  assert.equal(p.sessions.length, 0);
  assert.equal(kvForIp(run, "198.51.100.7"), null);
  const own = kvForIp(run, "192.0.2.77", { ip: "192.0.2.77", keyvault: { events: 12, identities: 1, vaults: { "kv-finance": 12 }, ops: { read: 12 }, unauthenticated: 2 } });
  assert.deepEqual([own.source, own.events, own.unauth, own.vaults["kv-finance"]], ["ipstats", 12, 2, 12]);
  // the shape ipstats.kv_ip_rows writes on a Threat IPs row
  const ip = kvForIp(run, "192.0.2.77", { ip: "192.0.2.77", keyvault: { requests: 9, changes: 1, ok: 7, denied: 2, firewall: 0, unauth: 0, throttled: 0,
    ops: { read: 9 }, secrets_read: 6, vaults: ["kv-finance", "kv-hr"], vaults_more: 0, callers: [["Jane", "oid-j", "user", 9]], callers_more: 0,
    malicious_reads: 6, flag: "6 successful secret read(s) ..." } });
  assert.deepEqual([ip.source, ip.events, ip.identities, Object.keys(ip.vaults), ip.outcomes, ip.secretsRead, ip.maliciousReads, ip.changes],
    ["ipstats", 9, 1, ["kv-finance", "kv-hr"], { ok: 7, denied: 2 }, 6, 6, 1]);
  assert.ok(ip.vaults["kv-finance"] > ip.vaults["kv-hr"]); // the row's order is kept
  assert.equal(kvCampaignText({ sessions: 2, events: 40, vaults: ["kv-a"], secrets_read: 25, critical: 1, deletes: 0, purges: 1, changes: 2 }),
    "2 member sessions with 40 requests · 25 secrets read · 1 critical object read · 1 purge · 2 Activity Log changes");
  assert.equal(kvForScan({ sessions: [{ keyvault: { events: 3, vaults: { "kv-a": {} } } }, {}] }).events, 3);
  assert.equal(kvForScan({ sessions: [{}] }), null);
});

test("Key Vault: the search box finds vaults by name and by caller address; coverage counts", () => {
  const byName = findVaults(run, checkSearch("kv-fin"));
  assert.deepEqual(byName.rows.map((v) => v.vault), ["kv-finance"]);
  assert.deepEqual(findVaults(run, checkSearch("rg-legacy")).rows.map((v) => v.vault), ["kv-legacy"]);
  assert.deepEqual(findVaults(run, checkSearch("192.0.2.0/24")).rows.map((v) => v.vault).sort(), ["kv-finance"]); // jane's requests and the probe
  assert.deepEqual(findVaults(run, checkSearch("20.53.110.60")).rows.map((v) => v.vault).sort(), ["kv-app", "kv-finance"]);
  const found = lookup(run, "kv-legacy");
  assert.deepEqual(found.vaults.rows.map((v) => v.vault), ["kv-legacy"]);
  assert.deepEqual(found.rows.map((x) => [x.r.entity, x.why.join()]), [["ops@c", "key vault"]]); // a session that changed it
  assert.deepEqual(findVaults({ results: [] }, checkSearch("kv")), { rows: [], more: 0 });
  const c = coverageSummary(block);
  assert.deepEqual([c.yes, c.partial, c.no, c.hit], [1, 1, 1, 1]);
});

test("graph: vaults are nodes behind Show: vaults, linked to the sessions that used or changed them", () => {
  const off = buildGraph(run, { scope: "all" });
  assert.ok(!off.nodes.some((n) => n.kind === "vault")); // off by default: the graph of a run without Key Vault
  const g = buildGraph(run, { scope: "all", filter: { showVaults: true } });
  const vaults = g.nodes.filter((n) => n.kind === "vault");
  assert.deepEqual(vaults.map((n) => n.label).sort(), ["kv-app", "kv-finance", "kv-legacy"]);
  const fin = vaults.find((n) => n.vault === "kv-finance");
  assert.deepEqual([fin.fanIn, fin.identities, fin.requests], [2, 2, 13]);
  const e = g.edges.find((x) => x.kind === "kv" && x.source === "s:sp:app@20261214T100000Z" && x.target === "v:kv-finance");
  assert.deepEqual([e.requests, e.failed], [2, 1]);
  assert.equal(g.edges.find((x) => x.target === "v:kv-legacy").changes, 1);
  // shared by ≥ 2 identities keeps kv-finance only
  assert.deepEqual(buildGraph(run, { scope: "all", filter: { showVaults: true, minShared: 2 } }).nodes.filter((n) => n.kind === "vault").map((n) => n.vault), ["kv-finance"]);
  // the columns layout gives the vaults their own column; the table names them
  const pos = columnsLayout(g);
  assert.ok(vaults.every((n) => pos[n.key][0] > pos["n:192.0.2.77"][0]));
  assert.ok(nodeRows(g).some((r) => r.kind === "key vault" && r.label === "kv-finance"));
  const lr = linkRows(g).find((r) => r.b === "kv-finance" && r.a === "sp:app@20261214T100000Z");
  assert.deepEqual([lr.kind, lr.signIns, lr.failed, lr.bk], ["used vault", 2, 1, "key vault"]);
  assert.equal(linkRows(g).find((r) => r.b === "kv-legacy").kind, "changed vault");
  // showVaults shapes the drawing (structural), so Dim mode keeps it
  assert.equal(structFilter({ ...NO_FILTER, showVaults: true, keyvault: "activity" }).showVaults, true);
  assert.equal(structFilter({ ...NO_FILTER, showVaults: true, keyvault: "activity" }).keyvault, "");
});

test("graph: the Key Vault filter, its counts, the preset and Dim mode", () => {
  const ids = (f) => filterSessions(run.results, { ...NO_FILTER, ...f }).map((r) => r.entity);
  assert.deepEqual(ids({ keyvault: "activity" }), ["jane@c", "sp:app", "ops@c"]);
  assert.deepEqual(ids({ keyvault: "signals" }), ["jane@c", "ops@c"]);
  assert.deepEqual(ids({ text: "kv-legacy" }), ["ops@c"]); // the text filter finds a vault name
  const c = filterCounts(scopeSessions(run, "all"));
  assert.deepEqual([c.kvActivity, c.kvSignals], [3, 2]);
  const f = applyPreset(NO_FILTER, "keyvault");
  assert.ok(f.showVaults && f.keyvault === "activity" && presetActive(f, "keyvault"));
  const off = applyPreset(f, "keyvault");
  assert.ok(!off.showVaults && off.keyvault === "" && !presetActive(off, "keyvault"));
  // Dim: the vaults of matching sessions light up with them
  const g = buildGraph(run, { scope: "all", filter: structFilter(f) });
  const m = graphMatch(g, run.results, { ...NO_FILTER, keyvault: "signals" });
  assert.ok(m.nodes.has("v:kv-finance") && m.nodes.has("v:kv-legacy") && !m.nodes.has("v:kv-app"));
  assert.equal(m.counts.matched, 2);
  // the vault drawer's "Show in graph": the exact vault, not a substring ("kv-fin" is not "kv-finance")
  assert.deepEqual(ids({ vault: "kv-finance" }), ["jane@c", "sp:app"]);
  assert.deepEqual(ids({ vault: "kv-fin" }), []);
});

test("Key Vault: objects left out per vault; grant targets by name; a span over two days", () => {
  const r = { results: [{ session_id: "s1", entity: "e1", display: "E1", keyvault: { vaults: { a: { n: 60 }, b: { n: 5 } }, objects: [],
    objects_more: 12, objects_more_by_vault: { a: 12 } } }] };
  assert.equal(vaultObjects(r, "a").more, 12);
  assert.equal(vaultObjects(r, "b").more, 0); // left out in vault a only
  const names = entityNames(r, { principals: [{ entity: "sp:x", display: "svc-x" }] });
  assert.equal(names.get("e1"), "E1");
  assert.equal(names.get("sp:x"), "svc-x");
  const fmt = (t) => new Date(t * 1000).toISOString().replace("T", " ");
  assert.equal(spanText(fmt, 1797253453, 1797257053), "12-14 13:04 → 14:04");
  assert.equal(spanText(fmt, 1797253453, 1797253453 + 86400), "12-14 13:04 → 12-15 13:04");
});

test("Key Vault context: Defender alerts, health events and policy findings; an older block has none", () => {
  // an older block (before the Activity Log context): every list empty, no flag, the vault filter keeps nothing
  const old = kvContext(block);
  assert.deepEqual([old.defender, old.health, old.policy, old.policyFindings, old.explained], [[], [], [], [], []]);
  assert.deepEqual(vaultContext(block.vaults[0]), { region: "", defender: [], health: [], policy: [] });
  const f0 = vaultFlags(block, block.vaults[0]);
  assert.ok(!f0.defender && !f0.policy && !f0.recovery && !f0.unhealthy && !f0.explained);
  assert.deepEqual(filterVaults(block, { flag: "context" }), []);
  assert.deepEqual(sessionDefender(run.results[0]), []);
  // a block with the context fields (kvreport.py: defender, health, policy; vault rows; kv_defender on sessions)
  const alert = { kind: "defender", ts: 1797294300, vault: "kv-finance", title: "Suspicious access to Key Vault", alert_type: "KeyVault.SuspiciousAccess", severity: "High",
    status: "Active", ips: ["192.0.2.77"], principals: ["jane@c"], sessions: ["jane@c@20261214T100000Z"] };
  const rh = { kind: "resource_health", ts: 1797312720, vault: "kv-legacy", title: "Key vault unavailable", status: "Unavailable", regions: [],
    text: 'Resource Health "Key vault unavailable" (kv-legacy Unavailable) at 2026-12-15 05:32 UTC' };
  const pol = { kind: "policy", ts: 1797296400, vault: "kv-app", policy: "Key vaults should have deletion protection enabled", status: "NonCompliant", recovery: true };
  const b2 = { ...block,
    findings: [...block.findings.map((f) => (f.kind === "kv_silence" ? { ...f, severity: 1, health: rh } : f)),
      { kind: "kv_policy_recovery", severity: 1, vault: "kv-app", text: "non-compliant", catalogue: ["KV-026"] }],
    vaults: block.vaults.map((v) => (v.vault === "kv-legacy" ? { ...v, silence: { ...v.silence, health: rh }, health: [rh] }
      : v.vault === "kv-finance" ? { ...v, region: "australiaeast", defender: [alert] } : v.vault === "kv-app" ? { ...v, policy: [pol] } : v)),
    defender: [alert], health: [rh, { kind: "service_health", ts: 1, title: "Key Vault degraded", status: "Active", regions: ["southeastasia"] }], policy: [pol] };
  const c = kvContext(b2);
  assert.equal(c.defender.length, 1);
  assert.equal(c.policyFindings.length, 1);
  assert.deepEqual(c.explained.map((f) => f.vault), ["kv-legacy"]);
  const fl = (name) => vaultFlags(b2, b2.vaults.find((v) => v.vault === name));
  assert.ok(fl("kv-legacy").silent && fl("kv-legacy").explained && fl("kv-legacy").unhealthy);
  assert.equal(fl("kv-finance").defender, 1);
  // the engine's verdict on a health record wins over its status: an advisory (bad: false) is not unhealthy
  const adv = { kind: "service_health", ts: 2, title: "Action required: TLS retirement", status: "Active", regions: ["australiaeast"], bad: false };
  const b3 = { ...b2, vaults: b2.vaults.map((v) => (v.vault === "kv-app" ? { ...v, health: [adv] } : v)) };
  assert.ok(!vaultFlags(b3, b3.vaults.find((v) => v.vault === "kv-app")).unhealthy);
  assert.ok(fl("kv-app").recovery && fl("kv-app").policy === 1);
  assert.deepEqual(filterVaults(b2, { flag: "context" }).map((v) => v.vault), ["kv-legacy", "kv-finance", "kv-app"]);
  assert.equal(vaultContext(b2.vaults[1]).region, "australiaeast");
  assert.equal(healthText(rh), rh.text);
  assert.equal(healthText(b2.health[1]), 'Service Health "Key Vault degraded" (southeastasia): Active');
  // a session the alert names: display context only (types and verdict come from the engine, untouched here)
  const jane = { ...run.results[0], kv_defender: [{ ...alert, match: "ip 192.0.2.77" }] };
  assert.equal(sessionDefender(jane).length, 1);
  assert.equal(defenderMatchText("ip 192.0.2.77"), "its address 192.0.2.77");
  assert.equal(defenderMatchText("principal jane@c"), "its principal jane@c");
  assert.equal(defenderMatchText(undefined), "");
  assert.deepEqual(jane.types, run.results[0].types);
  // tiles do not count context: the same tiles with and without it
  assert.deepEqual(kvTiles(b2), kvTiles({ ...block, findings: b2.findings }));
});
