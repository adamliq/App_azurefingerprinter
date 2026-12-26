// node --test: Azure Storage on the page (src/app/storage.js) and the graph's storage account nodes (src/app/graph.js).
import { test } from "node:test";
import assert from "node:assert/strict";
import { accountChanges, accountContainers, accountContext, accountFlags, accountSessions, accountTimeline, callerType, changeLabel, fmtBytes, filterAccounts,
  filterPrincipals, findAccounts, hasSt, hasStSignals, noHistoryIn, opsText, parseCred, recoveryOff, sessionAccounts, sessionStDefender, sessionStView,
  stCampaignText, stDefenderWhy, stFilterMatch, stForIp, stForScan, stIndicator, stNoSignalText, stTextWhy, stTiles, volume, whereText } from "../src/app/storage.js";
import { applyPreset, buildGraph, columnsLayout, filterCounts, filterSessions, graphMatch, linkRows, nodeRows, NO_FILTER, presetActive, scopeSessions, structFilter } from "../src/app/graph.js";
import { checkSearch, lookup } from "../src/app/lookup.js";

const edge = (ip, app) => ({ ip, asn: 13335, location: "Sydney, AU", app, resource: "Azure Storage", client: "Browser", sign_ins: 1, succeeded: 1, failed: 0, errors: {}, offset_s: 0 });
const stEntry = (accounts, o = {}) => ({
  requests: Object.values(accounts).reduce((a, n) => a + n, 0), activity: 0, first: 1797253453, last: 1797257053,
  accounts, services: { blob: 1 }, auth: { oauth: 1 }, ops: { read: 10, list: 2 }, outcomes: { ok: 12 },
  bytes_out: 5 * 1048576, bytes_in: 0, objects_read: 10, objects_written: 0, objects_deleted: 0, read_burst: 10, list_then_read: 10,
  containers: Object.fromEntries(Object.keys(accounts).map((a) => [`${a}/finance`, { requests: accounts[a], read: accounts[a] - 1, write: 0, delete: 0, list: 1 }])),
  ips: { "192.0.2.77": { requests: 12, ok: 12 } }, clients: { "azsdk-python-storage-blob": 12 }, changes: [], ...o,
});
const sig = (kind, severity, text = kind) => ({ pillar: "novelty", kind, severity, text, catalogue: ["ST-013"] });
const run = { results: [
  { session_id: "jane@c@20261214T100000Z", entity: "jane@c", display: "Jane", kind: "user", types: ["OUTLIER", "STORAGE"], nn_score: 0.4, risk: 9,
    analysis: { risk_score: 9, verdict: "likely_malicious" }, signals: [sig("st_bulk_read", 3), sig("novel_ip", 2)], signal_kinds: ["st_bulk_read", "novel_ip"],
    edges: [edge("192.0.2.77", "Azure Portal")], storage: stEntry({ stdatalake01: 12 }), features: { storage: { notes: [] } },
    st_defender: [{ ts: 1797254000, title: "Access from a suspicious IP address", account: "stdatalake01", severity: "Medium", why: "ip 192.0.2.77" }] },
  { session_id: "stcred:stbackup01:accountkey:7c1e4a9b@20261214T100000Z", entity: "stcred:stbackup01:accountkey:7c1e4a9b", display: "Account key 7c1e4a9b on stbackup01",
    kind: "cred", types: [], nn_score: 0.99, risk: 0, signals: [], signal_kinds: [], edges: [],
    storage: stEntry({ stbackup01: 40, stdatalake01: 2 }, { auth: { accountkey: 42 }, outcomes: { ok: 41, denied: 1 }, ips: { "203.0.113.25": { requests: 42, ok: 41 } },
      containers: { "stbackup01/backups": { requests: 40, read: 40 }, "stdatalake01/finance": { requests: 2, read: 1, list: 1 } } }) },
  { session_id: "bob@c@20261214T100000Z", entity: "bob@c", display: "Bob", kind: "user", types: [], nn_score: 0.98, risk: 0,
    signals: [], signal_kinds: [], edges: [edge("198.51.100.7", "Outlook")] },
  { session_id: "ops@c@20261214T110000Z", entity: "ops@c", display: "Ops", kind: "user", types: ["STORAGE"], nn_score: 0.95, risk: 6,
    analysis: { risk_score: 6, verdict: "suspicious" }, signals: [sig("st_logging_disabled", 3)], signal_kinds: ["st_logging_disabled"], edges: [edge("203.0.113.45", "Azure Portal")],
    storage: { requests: 0, activity: 2, accounts: {}, ops: {}, outcomes: {}, changes: [
      { ts: 1797256000, account: "stappdata01", kind: "service_write", detail: ["deleteRetentionPolicy.enabled=false", "cors=true"], outcome: "ok" },
      { ts: 1797256100, account: "stappdata01", kind: "logging_deleted", detail: [], outcome: "ok" }] } },
  { session_id: "stanon:stcdnweb01@20261214T120000Z", entity: "stanon:stcdnweb01", display: "Anonymous access to stcdnweb01", kind: "anon", types: [], nn_score: 0.9, risk: 0,
    signals: [], signal_kinds: [], edges: [], storage: stEntry({ stcdnweb01: 30 }, { auth: { anonymous: 30 }, ips: { "192.0.2.140": { requests: 30, ok: 3 } } }) },
], x: { storage: {
  version: 1, history: true, notes: [], window: { first: 1797253200, last: 1797260400 },
  totals: { accounts: 4, requests: 84, st_sessions: 4, anomalous_sessions: 2, bytes_out: 15 * 1048576, bytes_in: 0, changes: 2, anonymous: 30, internal: 0 },
  accounts: [
    { account: "stdatalake01", subscription: "sub-1", resource_group: "rg-analytics", requests: 14, ops: { read: 12, list: 2 }, auth: { oauth: 12, accountkey: 2 },
      callers_by_auth: { oauth: ["jane@c"], accountkey: ["stcred:stbackup01:accountkey:7c1e4a9b"] }, denied: 0, bytes_out: 5242880, anonymous_ok: 0,
      anomalous_sessions: ["jane@c@20261214T100000Z"], baseline: { callers: 3 },
      defender: [{ ts: 1797254000, title: "Access from a suspicious IP address", kind: "defender" }, { ts: 1797250000, title: "Malicious invoice.zip", kind: "malware" }],
      timeline: [[499237, { read: 10, list: 2 }], [499238, { read: 2 }]], timeline_dropped: 0, recovery: [] },
    { account: "stbackup01", subscription: "sub-1", resource_group: "rg-backup", requests: 40, ops: { read: 40 }, auth: { accountkey: 40 }, denied: 1, bytes_out: 0,
      callers_by_auth: { accountkey: ["stcred:stbackup01:accountkey:7c1e4a9b"] }, anomalous_sessions: [], baseline: { callers: 1 }, timeline: [], recovery: [] },
    { account: "stappdata01", subscription: "sub-1", resource_group: "rg-app-prod", requests: 0, ops: {}, auth: {}, public: true, anomalous_sessions: ["ops@c@20261214T110000Z"],
      baseline: null },
    { account: "stcdnweb01", subscription: "sub-1", resource_group: "rg-web", requests: 30, ops: { read: 30 }, auth: { anonymous: 30 }, anonymous_ok: 3, anonymous_failed: 27,
      anomalous_sessions: [], baseline: { callers: 1 }, silence: { hours: 30 }, recovery: [] },
  ],
  principals: [
    { entity: "jane@c", display: "Jane", kind: "user", accounts: { stdatalake01: 12 }, objects_read: 10, bytes_out: 5242880, read_burst: 60, baseline: null, signals: ["st_bulk_read"],
      anomalous_sessions: ["jane@c@20261214T100000Z"] },
    { entity: "stcred:stbackup01:accountkey:7c1e4a9b", display: "Account key 7c1e4a9b on stbackup01", kind: "cred", accounts: { stbackup01: 40, stdatalake01: 2 }, objects_read: 41,
      bytes_out: 0, read_burst: 3, baseline: { read_max: 50, bytes_max: 1048576 }, signals: [], anomalous_sessions: [] },
    { entity: "stcred:stdatalake01:sas:5a5a3c3c", display: "SAS 5a5a3c3c on stdatalake01", kind: "cred", accounts: { stdatalake01: 1 }, objects_read: 0, bytes_out: 0, baseline: null, signals: [] },
    { entity: "stanon:stcdnweb01", display: "Anonymous access to stcdnweb01", kind: "anon", accounts: { stcdnweb01: 30 }, objects_read: 3, bytes_out: 0, signals: [] },
  ],
  changes: [
    { ts: 1797256000, account: "stappdata01", kind: "service_write", detail: ["deleteRetentionPolicy.enabled=false", "cors=true"], outcome: "ok" },
    { ts: 1797256100, account: "stappdata01", kind: "logging_deleted", detail: [], outcome: "ok" },
  ],
  anonymous: [{ account: "stcdnweb01", session_id: "stanon:stcdnweb01@20261214T120000Z", hunt: { "192.0.2.140": [27, 27, 30] } }],
  findings: [{ kind: "st_logging_disabled", account: "stappdata01", severity: 3 }, { kind: "st_public_access", account: "stappdata01", severity: 3 }],
  defender: [{ vault: "stdatalake01", title: "Access from a suspicious IP address" }], malware: [{ vault: "stdatalake01", title: "Malicious" }, { vault: "stother", title: "x" }],
  coverage: [],
} } };
const block = run.x.storage;
const byId = (id) => run.results.find((r) => r.session_id.startsWith(id));

test("callers: identity, credential, anonymous; credentials parse", () => {
  assert.equal(callerType("jane@c", "user"), "identity");
  assert.equal(callerType("stcred:a:sas:1234abcd"), "credential");
  assert.equal(callerType("x", "anon"), "anonymous");
  assert.deepEqual(parseCred("stcred:stbackup01:accountkey:7c1e4a9b"), { account: "stbackup01", type: "accountkey", hash: "7c1e4a9b" });
  assert.equal(parseCred("jane@c"), null);
});

test("bytes, labels and the no-history note", () => {
  assert.deepEqual([fmtBytes(0), fmtBytes(1023), fmtBytes(1024), fmtBytes(682622976), fmtBytes(null)], ["0 B", "1023 B", "1.0 KB", "651.0 MB", "–"]);
  assert.equal(changeLabel("logging_deleted").length > 0, true);
  assert.equal(changeLabel("some_new_kind"), "some new kind");
  assert.ok(noHistoryIn(["the baseline has no Azure Storage history: rebuild it"]) && !noHistoryIn([]) && !noHistoryIn(undefined));
  assert.match(stNoSignalText(true), /novelty is off/);
  assert.match(stNoSignalText(false), /matched the caller's history/);
  assert.equal(opsText({ list: 2, read: 10 }), "read 10 · list 2");
  assert.equal(whereText({ scope: "subscription", subscription: "sub-1" }), "subscription sub-1");
});

test("the Anomalies filter and the compact indicator", () => {
  const ids = (mode) => run.results.filter((r) => stFilterMatch(r, mode)).map((r) => r.entity);
  assert.equal(ids("").length, run.results.length);
  assert.deepEqual(ids("activity"), ["jane@c", "stcred:stbackup01:accountkey:7c1e4a9b", "ops@c", "stanon:stcdnweb01"]);
  assert.deepEqual(ids("signals"), ["jane@c", "ops@c"]);
  assert.ok(!hasSt(byId("bob")) && !hasStSignals(byId("bob")) && stIndicator(byId("bob")) === null);
  const ind = stIndicator(byId("jane"));
  assert.deepEqual([ind.requests, ind.accounts, ind.signals, ind.worst], [12, 1, 1, 3]);
  assert.match(ind.text, /^Storage: 12 requests, 5\.0 MB read · 1 account \(stdatalake01\)\nsev 3 · st_bulk_read$/);
  // a session with features only (an older report without the compact entry)
  const f = stIndicator({ signals: [], features: { storage: { requests: 3, accounts: ["a"] } } });
  assert.deepEqual([f.requests, f.accounts], [3, 1]);
});

test("tiles from the block; an empty or old block", () => {
  const t = stTiles(block);
  assert.deepEqual([t.accounts, t.principals, t.credentials, t.keys, t.sas, t.reads, t.lists, t.denied, t.anonymous, t.anonymousOk, t.changes, t.silent, t.logging],
    [4, 1, 2, 1, 1, 82, 2, 1, 30, 3, 2, 1, 1]);
  assert.equal(stTiles(null), null);
  const e = stTiles({});
  assert.deepEqual([e.accounts, e.requests, e.principals, e.changes, e.silent, e.defender], [0, 0, 0, 0, 0, 0]);
});

test("account flags, the recovery fallback and the flag filter", () => {
  const f = (a) => accountFlags(block, block.accounts.find((x) => x.account === a));
  const lake = f("stdatalake01");
  assert.deepEqual([lake.defender, lake.malware, lake.sharedKey, lake.public], [1, 1, true, false]);
  const app = f("stappdata01");
  // a block from before "recovery": the page reads it from the account's changes
  assert.deepEqual(app.recovery, ["deleteRetentionPolicy.enabled"]);
  assert.ok(app.public && app.loggingDisabled && !app.newAccount); // new needs requests: a change-only account is not "new"
  assert.ok(accountFlags(block, { account: "stnew", requests: 3, baseline: null }).newAccount);
  assert.ok(!accountFlags({ ...block, history: false }, { account: "stnew", requests: 3, baseline: null }).newAccount);
  assert.ok(f("stcdnweb01").silent && f("stcdnweb01").anonymous === 3);
  assert.deepEqual(f("stbackup01").recovery, []); // [] from the engine is kept, not recomputed
  const names = (o) => filterAccounts(block, o).map((a) => a.account);
  assert.deepEqual(names({ flag: "recovery" }), ["stappdata01"]);
  assert.deepEqual(names({ flag: "public" }), ["stappdata01", "stcdnweb01"]);
  assert.deepEqual(names({ flag: "sharedkey" }), ["stdatalake01", "stbackup01"]);
  assert.deepEqual(names({ flag: "silent" }), ["stcdnweb01"]);
  assert.deepEqual(names({ flag: "context" }), ["stdatalake01"]);
  assert.deepEqual(names({ flag: "anomalous" }), ["stdatalake01", "stappdata01"]);
  assert.deepEqual(names({ q: "rg-backup" }), ["stbackup01"]);
  assert.deepEqual(names({ q: "JANE" }), ["stdatalake01"]);
  assert.deepEqual(filterAccounts(null), []);
});

test("recoveryOff: only turned-off recovery controls, only when the change succeeded", () => {
  assert.deepEqual(recoveryOff({ kind: "service_write", detail: ["isVersioningEnabled=false", "changeFeed.enabled=False", "cors=false", "deleteRetentionPolicy.enabled=true"], outcome: "ok" }),
    ["isVersioningEnabled", "changeFeed.enabled"]);
  assert.deepEqual(recoveryOff({ kind: "service_write", detail: ["isVersioningEnabled=false"], outcome: "failed" }), []);
  assert.deepEqual(recoveryOff({ kind: "lock_removed", detail: [] }), ["resource lock deleted"]);
  assert.deepEqual(recoveryOff({ kind: "account_write", detail: ["isVersioningEnabled=false"] }), []);
  assert.deepEqual(recoveryOff(null), []);
});

test("the account drawer: sessions, containers, timeline, changes, context", () => {
  const s = accountSessions(run, "stdatalake01");
  assert.deepEqual(s.map((x) => [x.r.entity, x.n]), [["jane@c", 12], ["stcred:stbackup01:accountkey:7c1e4a9b", 2]]);
  assert.ok(s[0].ops && s[1].ops === null); // ops are exact only for a one-account session
  assert.deepEqual(accountSessions(run, "stappdata01").map((x) => [x.r.entity, x.changes]), [["ops@c", 2]]);
  const c = accountContainers(run, "stdatalake01");
  assert.deepEqual(c.rows.map((x) => [x.container, x.requests, x.sessions, x.callers.length]), [["finance", 14, 2, 2]]);
  assert.deepEqual(accountContainers(run, "nope"), { rows: [], more: 0 });
  // the timeline: empty hours filled in up to the run's end, classes in stack order
  const tl = accountTimeline(block.accounts[0], 336, block.window.last);
  assert.deepEqual(tl.classes, ["read", "list"]);
  assert.equal(tl.hours.length, Math.floor(block.window.last / 3600) - 499237 + 1);
  assert.deepEqual([tl.series.read[0], tl.series.read[1], tl.series.list[0], tl.series.read.at(-1)], [10, 2, 2, 0]);
  const cut = accountTimeline(block.accounts[0], 1);
  assert.deepEqual([cut.hours.length, cut.dropped, cut.series.read[0]], [1, 12, 2]);
  assert.deepEqual(accountTimeline({}), { hours: [], classes: [], series: {}, dropped: 0 });
  assert.deepEqual(accountTimeline({ timeline: [[1, { tier: 4 }]] }).classes, ["other"]);
  assert.deepEqual(accountChanges(block, "stappdata01").map((x) => x.kind), ["logging_deleted", "service_write"]);
  const ctx = accountContext(block, "stdatalake01");
  assert.deepEqual([ctx.defender.length, ctx.malware.length], [1, 1]);
  assert.deepEqual(accountContext({}, "x"), { defender: [], malware: [] });
});

test("principals and credentials: volume against the baseline, filters", () => {
  const p = (e) => block.principals.find((x) => x.entity === e);
  const jane = volume(p("jane@c"));
  assert.match(jane.text, /^10 objects · 5\.0 MB this run · largest burst 60 · new to Storage$/);
  assert.ok(jane.wide); // burst 60 with no history of its own
  const key = volume(p("stcred:stbackup01:accountkey:7c1e4a9b"));
  assert.equal(key.text, "41 objects · 0 B this run · largest burst 3 (usual burst ≤ 50 · 1.0 MB)");
  assert.ok(!key.wide);
  const nh = volume(p("jane@c"), false);
  assert.ok(/no Storage history$/.test(nh.text) && !nh.wide && nh.usualObjects === null);
  assert.match(volume(p("stanon:stcdnweb01")).text, /^3 objects · 0 B this run( · largest burst \d+)?$/); // no baseline field at all: says nothing
  // a backup app: 24 sessions each at its usual burst; the run's total is 24x the burst but no burst is over
  const MB = 1048576;
  const backup = volume({ objects_read: 480, bytes_out: 24 * 40 * MB, read_burst: 20, bytes_burst: 40 * MB, baseline: { read_max: 20, bytes_max: 40 * MB } });
  assert.ok(!backup.wide, backup.text);
  assert.equal(backup.text, "480 objects · 960.0 MB this run · largest burst 20 · 40.0 MB (usual burst ≤ 20 · 40.0 MB)");
  // one burst of 2 GB against a usual 40 MB is wide, the object count usual
  assert.ok(volume({ objects_read: 20, bytes_out: 2048 * MB, read_burst: 20, bytes_burst: 2048 * MB, baseline: { read_max: 20, bytes_max: 40 * MB } }).wide);
  // a block from before bytes_burst: the bytes are not compared (the total is no burst)
  assert.ok(!volume({ objects_read: 480, bytes_out: 24 * 40 * MB, read_burst: 20, baseline: { read_max: 20, bytes_max: 40 * MB } }).wide);
  const ids = (o) => filterPrincipals(block, o).map((x) => x.entity);
  assert.deepEqual(ids({ type: "credential" }), ["stcred:stbackup01:accountkey:7c1e4a9b", "stcred:stdatalake01:sas:5a5a3c3c"]);
  assert.deepEqual(ids({ type: "anonymous" }), ["stanon:stcdnweb01"]);
  assert.deepEqual(ids({ flagged: true }), ["jane@c"]);
  assert.deepEqual(ids({ q: "stbackup01" }), ["stcred:stbackup01:accountkey:7c1e4a9b"]);
  assert.deepEqual(ids({ q: "st_bulk" }), ["jane@c"]);
});

test("the session panel's view and Defender context", () => {
  const v = sessionStView(byId("jane"));
  assert.deepEqual(v.accounts, [["stdatalake01", 12]]);
  assert.deepEqual([v.listThenRead, v.ipCount, v.containers[0].container, v.signals.length, v.summaryOnly], [10, 1, "stdatalake01/finance", 1, false]);
  assert.deepEqual(v.auth, [["oauth", 1]]);
  assert.equal(sessionStView(byId("bob")), null);
  const fo = sessionStView({ signals: [], features: { storage: { requests: 2, accounts: ["a"], containers: ["a/b"], notes: ["n"] } } });
  assert.ok(fo.summaryOnly && fo.containers[0].container === "a/b" && fo.notes[0] === "n");
  assert.equal(sessionStView(byId("ops")).changes.length, 2);
  assert.equal(sessionStDefender(byId("jane")).length, 1);
  assert.deepEqual(sessionStDefender(byId("bob")), []);
  assert.equal(stDefenderWhy("ip 192.0.2.77"), "its address 192.0.2.77");
  assert.equal(stDefenderWhy("principal jane@c"), "its principal jane@c");
});

test("Threat IPs and IP scan: storage requests from an address", () => {
  const j = stForIp(run, "192.0.2.77");
  assert.deepEqual([j.source, j.requests, j.ok, j.callers, j.accounts.stdatalake01], ["sessions", 12, 12, 1, 12]);
  const h = stForIp(run, "192.0.2.140");
  assert.deepEqual([h.requests, h.anonymous, h.hunting.length, h.hunting[0].paths, h.hunting[0].failed], [30, 30, 1, 27, 27]);
  assert.equal(stForIp(run, "198.51.100.7"), null);
  assert.equal(stForIp({ results: [] }, "192.0.2.77"), null);
  // a row's own field (ipstats) wins, whatever its shape
  const own = stForIp(run, "192.0.2.77", { storage: { requests: 99, accounts: ["a", "b"], callers: ["x"], callers_more: 2 } });
  assert.deepEqual([own.source, own.requests, own.callers, Object.keys(own.accounts)], ["ipstats", 99, 3, ["a", "b"]]);
  // the engine's row (ipstats.st_ip_rows): outcomes from ok / denied / throttled / anonymous_failed, ops, estimated
  const ips = stForIp(run, "203.0.113.9", { storage: { ip: "203.0.113.9", requests: 40, ok: 30, denied: 6, throttled: 0, anonymous: 4, anonymous_failed: 4,
    bytes_out: 2048, bytes_in: 0, ops: { read: 30, list: 10 }, accounts: ["stdatalake01"], callers: [["SAS 5a5a3c3c", "stcred:x", "cred", 40]], callers_more: 0, estimated: true } });
  assert.deepEqual([ips.outcomes, ips.ops, ips.estimated, ips.bytesOut, ips.callers], [{ ok: 30, denied: 6, failed: 4 }, { read: 30, list: 10 }, true, 2048, 1]);
  assert.deepEqual(stForScan({ storage: { requests: 5 } }), { source: "ipscan", requests: 5 });
  const sc = stForScan({ sessions: [{ storage: { requests: 3, bytes_out: 10, accounts: { a: 3 } } }, {}] });
  assert.deepEqual([sc.sessions, sc.requests, sc.bytes_out, sc.accounts.a], [1, 3, 10, 1]);
  assert.equal(stForScan({}), null);
});

test("the search box finds accounts by name, container and address", () => {
  const names = (q) => findAccounts(run, checkSearch(q)).rows.map((a) => a.account);
  assert.deepEqual(names("stdatalake01"), ["stdatalake01"]);
  assert.deepEqual(names("rg-web"), ["stcdnweb01"]);
  const byCont = findAccounts(run, checkSearch("backups"));
  assert.deepEqual(byCont.rows.map((a) => [a.account, a.containers_hit]), [["stbackup01", ["backups"]]]);
  assert.deepEqual(names("192.0.2.0/24").sort(), ["stcdnweb01", "stdatalake01"]); // jane's requests and the anonymous hunter
  assert.deepEqual(names("203.0.113.25").sort(), ["stbackup01", "stdatalake01"]);
  assert.deepEqual(findAccounts({ results: [] }, checkSearch("st")), { rows: [], more: 0 });
  assert.deepEqual(stTextWhy(byId("jane"), "datalake"), ["storage account"]);
  assert.deepEqual(stTextWhy(byId("stcred"), "backups"), ["storage container"]);
  assert.deepEqual(stTextWhy(byId("bob"), "x"), []);
  const found = lookup(run, "backups");
  assert.deepEqual(found.accounts.rows.map((a) => a.account), ["stbackup01"]);
  // an IP search finds a storage-only session (no sign-in edge from it)
  assert.ok(lookup(run, "203.0.113.25").rows.some((x) => x.r.entity === "stcred:stbackup01:accountkey:7c1e4a9b"));
  // a SAS used from 300 addresses: the entry shows the 16 busiest; an address past them is found through the
  // engine's search index (lookup.ips, st_ips), and an index from before it says the search may be incomplete
  const ips16 = Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`198.51.100.${i + 1}`, { requests: 5, ok: 5 }]));
  const spread = (lk) => ({ results: [{ session_id: "stcred:acct:sas:abcd1234@x", entity: "stcred:acct:sas:abcd1234", types: [], start: 0, edges: [],
    storage: stEntry({ acct: 300 }, { ips: ips16, ip_count: 300 }), ...(lk ? { lookup: lk } : {}) }] });
  const old = lookup(spread(null), "203.0.113.9");
  assert.deepEqual([old.rows.length, old.incomplete], [0, 1]);
  assert.equal(lookup(spread(null), "198.51.100.0/24").rows.length, 1);
  const idx = lookup(spread({ ips: [...Object.keys(ips16), "203.0.113.9"], ips_more: 283, st_ips: 17 }), "203.0.113.9");
  assert.deepEqual([idx.rows.length, idx.incomplete], [1, 0]);
  const miss = lookup(spread({ ips: Object.keys(ips16), ips_more: 284, st_ips: 16 }), "203.0.113.200");
  assert.deepEqual([miss.rows.length, miss.incomplete], [0, 1]);
});

test("graph: storage accounts are nodes behind Show: storage, linked to the sessions that used or changed them", () => {
  // two accounts: the session's outcomes do not say which account failed, so ok (and the edge's failed) is unknown
  assert.deepEqual(sessionAccounts(byId("stcred")).map(([a, x]) => [a, x.n, x.ok]), [["stbackup01", 40, null], ["stdatalake01", 2, null]]);
  const one = { storage: stEntry({ stx: 10 }, { outcomes: { ok: 7, denied: 3 } }) };
  one.storage.requests = 10;
  assert.deepEqual(sessionAccounts(one), [["stx", { n: 10, ok: 7, changes: 0 }]]);
  assert.deepEqual(sessionAccounts(byId("ops")), [["stappdata01", { n: 0, ok: 0, changes: 2 }]]);
  assert.deepEqual(sessionAccounts(byId("bob")), []);
  const off = buildGraph(run, { scope: "all" });
  assert.ok(!off.nodes.some((n) => n.kind === "account"));
  const g = buildGraph(run, { scope: "all", filter: { showAccounts: true } });
  const accts = g.nodes.filter((n) => n.kind === "account");
  assert.deepEqual(accts.map((n) => n.label).sort(), ["stappdata01", "stbackup01", "stcdnweb01", "stdatalake01"]);
  const lake = accts.find((n) => n.account === "stdatalake01");
  assert.deepEqual([lake.identities, lake.requests], [2, 14]);
  assert.equal(g.edges.find((x) => x.kind === "st" && x.target === "sa:stappdata01").changes, 2);
  assert.deepEqual(buildGraph(run, { scope: "all", filter: { showAccounts: true, minShared: 2 } }).nodes.filter((n) => n.kind === "account").map((n) => n.account), ["stdatalake01"]);
  const pos = columnsLayout(g);
  assert.ok(accts.every((n) => pos[n.key][0] > pos["n:192.0.2.77"][0]));
  assert.ok(nodeRows(g).some((r) => r.kind === "storage account" && r.label === "stdatalake01"));
  assert.equal(linkRows(g).find((r) => r.b === "stappdata01").kind, "changed storage account");
  assert.equal(linkRows(g).find((r) => r.a.startsWith("stcred:stbackup01") && r.b === "stbackup01").failed, null);
  assert.equal(linkRows(g).find((r) => r.b === "stcdnweb01").kind, "used storage account");
  assert.equal(structFilter({ ...NO_FILTER, showAccounts: true, storage: "activity" }).showAccounts, true);
  assert.equal(structFilter({ ...NO_FILTER, showAccounts: true, storage: "activity" }).storage, "");
});

test("graph: the Storage filter, the account chip, counts, the preset and Dim mode", () => {
  const ids = (f) => filterSessions(run.results, { ...NO_FILTER, ...f }).map((r) => r.entity);
  assert.deepEqual(ids({ storage: "activity" }), ["jane@c", "stcred:stbackup01:accountkey:7c1e4a9b", "ops@c", "stanon:stcdnweb01"]);
  assert.deepEqual(ids({ storage: "signals" }), ["jane@c", "ops@c"]);
  assert.deepEqual(ids({ stAccount: "stdatalake01" }), ["jane@c", "stcred:stbackup01:accountkey:7c1e4a9b"]);
  assert.deepEqual(ids({ stAccount: "stdatalake0" }), []); // the exact account
  assert.deepEqual(ids({ text: "stappdata01" }), ["ops@c"]);
  const c = filterCounts(scopeSessions(run, "all"));
  assert.deepEqual([c.stActivity, c.stSignals], [4, 2]);
  const f = applyPreset(NO_FILTER, "storage");
  assert.ok(f.showAccounts && f.storage === "activity" && presetActive(f, "storage"));
  const back = applyPreset(f, "storage");
  assert.ok(!back.showAccounts && back.storage === "" && !presetActive(back, "storage"));
  const g = buildGraph(run, { scope: "all", filter: structFilter(f) });
  const m = graphMatch(g, run.results, { ...NO_FILTER, storage: "signals" });
  assert.ok(m.nodes.has("sa:stdatalake01") && m.nodes.has("sa:stappdata01") && !m.nodes.has("sa:stbackup01"));
  assert.equal(m.counts.matched, 2);
  // sessions without storage: the graph and the filters are unchanged
  const plain = { results: [byId("bob")] };
  assert.deepEqual(buildGraph(plain, { scope: "all", filter: { showAccounts: true } }).nodes.map((n) => n.kind).sort(), buildGraph(plain, { scope: "all" }).nodes.map((n) => n.kind).sort());
});

test("a silent account with no request in the run: the tile, the Silent filter and the drawer row agree", () => {
  // a block from before streport made rows for them: the finding only
  const old = { history: true, accounts: [{ account: "stlive", requests: 5 }], findings: [{ kind: "st_silence", account: "stgone", ts: 100, text: "stgone silent for 6.0 h" }] };
  assert.equal(stTiles(old).silent, 1);
  const rows = filterAccounts(old, { flag: "silent" });
  assert.deepEqual(rows.map((a) => [a.account, a.requests, !!a.silence]), [["stgone", 0, true]]);
  assert.ok(accountFlags(old, rows[0]).silent);
  assert.equal(stTiles(old).accounts, 2);
  // the engine's own row (0.8.0): no duplicate
  const now = { history: true, accounts: [{ account: "stlive", requests: 5 }, { account: "stgone", requests: 0, silence: { hours: 6, expected: 40, absent: true } }],
    findings: old.findings, totals: { accounts: 2 } };
  assert.deepEqual([stTiles(now).silent, filterAccounts(now, { flag: "silent" }).length, filterAccounts(now).length], [1, 1, 2]);
});

test("the tiles' notes: identity sessions only, and credentials other than keys and SAS", () => {
  const b = { accounts: [], totals: { st_sessions: 19, anomalous_sessions: 12, identity_sessions: 7, identity_anomalous: 3 },
    principals: [{ entity: "jane@c", kind: "user", sessions: ["a"] }, { entity: "stcred:a:accountkey:1", kind: "cred" }, { entity: "stcred:a:sas:2", kind: "cred" },
      { entity: "stcred:a:localuser:3", kind: "cred" }, { entity: "stanon:a", kind: "anon" }] };
  const t = stTiles(b);
  assert.deepEqual([t.principals, t.credentials, t.keys, t.sas, t.otherCreds, t.localUsers, t.idSessions, t.idAnomalous], [1, 3, 1, 1, 1, 1, 7, 3]);
  delete b.totals.identity_sessions; delete b.totals.identity_anomalous;
  assert.deepEqual([stTiles(b).idSessions, stTiles(b).idAnomalous], [1, 0]);
});

test("a campaign's Storage line (campaigns.py _st_summary)", () => {
  assert.equal(stCampaignText(null), "");
  assert.equal(stCampaignText({ sessions: 2, requests: 410, accounts: ["stdatalake01"], credentials: ["stcred:stdatalake01:sas:5a5a3c3c"], objects_read: 400,
    bytes_out: 3 * 1024 ** 3, objects_deleted: 0, overwritten: 0, copied_out: 1, changes: 1, stages: ["lateral_movement"] }),
  "2 member sessions with 410 requests · 400 objects read (3.0 GB) · 1 copy to another account · 1 Activity Log change · 1 key, SAS or anonymous caller");
  assert.equal(stCampaignText({ sessions: 1, requests: 1 }), "1 member session with 1 request");
});
