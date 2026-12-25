// Splunk ES context (src/app/escontext.js): SPL safety, address handling, the feed guard and the
// fetcher against mocked Splunk REST responses (available and unavailable roles).
import { test } from "node:test";
import assert from "node:assert/strict";
import * as ES from "../src/app/escontext.js";
import { SplunkClient } from "../src/splunk/rest.js";
import { EngineClient } from "../src/app/engine.js";
import { DemoEngine } from "../src/app/demo.js";

test("addresses: canonical text as Python's ipaddress writes it; CIDRs strict; global", () => {
  assert.equal(ES.canonIp("2001:DB8:0:0:0:0:0:1"), "2001:db8::1");
  assert.equal(ES.canonIp("2001:db8:0:1:0:0:0:0"), "2001:db8:0:1::");
  assert.equal(ES.canonIp("2001:0:0:1:0:0:0:1"), "2001:0:0:1::1");
  assert.equal(ES.canonIp("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");
  assert.equal(ES.canonIp("::"), "::");
  assert.equal(ES.canonIp("198.51.100.07"), null);
  assert.equal(ES.canonIp("1.2.3"), null);
  assert.equal(ES.canonIp("::ffff:1.2.3.4"), null); // embedded IPv4: never put into SPL
  assert.ok(ES.parseCidr("203.0.113.0/24") && !ES.parseCidr("203.0.113.1/24") && !ES.parseCidr("203.0.113.0/33"));
  assert.ok(ES.inCidr(ES.parseIp("203.0.113.9"), ES.parseCidr("203.0.113.0/24")));
  assert.ok(ES.isGlobal("198.51.100.7") && !ES.isGlobal("10.1.2.3") && !ES.isGlobal("172.16.0.0/12") && !ES.isGlobal("fe80::1"));
  assert.ok(!ES.isGlobal("8.0.0.0/4"), "a range that overlaps a non-global one");
});

test("SPL: only validated values reach a search; notable plans; owners become classes in SPL", () => {
  for (const bad of ['1.2.3.4" OR index=*', "1.2.3.4 ", "01.2.3.4", "*"]) assert.throws(() => ES.checkIp(bad), /canonical/);
  for (const bad of ['a"@x.com', "a@x", "a b@x.com", "a@x.com|delete", "`m`@x.com", "a\\@x.com"]) assert.throws(() => ES.checkUser(bad), /user principal/);
  assert.throws(() => ES.notablesSpl("raw", { ips: ["10.0.0.1 OR x"] }));
  assert.throws(() => ES.riskSpl({}), /nothing/);
  const raw = ES.notablesSpl("raw", { ips: ["198.51.100.7"], users: ["jane.citizen@contoso.com.au"] });
  assert.match(raw, /^search index=notable \("198\.51\.100\.7" OR "jane\.citizen@contoso\.com\.au"\) \| eval ep_eid=/);
  assert.ok(!raw.includes("`notable`") && !raw.includes("ep_oc") && raw.includes("head 2001"));
  const pipe = ES.notablesSpl("prefix_pipe", { ips: ["198.51.100.7"], splunkUser: "alice" });
  assert.match(pipe, /^search index=notable \("198\.51\.100\.7"\) \| search `notable` \| eval ep_se=mvindex\(status_end, -1\)/);
  assert.match(pipe, /ep_ow=="alice", "you"/);
  assert.ok(!/ep_ow(?! *=)/.test(pipe.split("| table")[1]), "the owner name is not returned");
  assert.match(ES.notablesSpl("prefix_search", { ips: ["198.51.100.7"], splunkUser: 'x" OR 1=1' }), /^search index=notable .* \| `notable` \| /);
  assert.ok(!ES.notablesSpl("prefix_search", { ips: ["198.51.100.7"], splunkUser: 'x" OR 1=1' }).includes("you"));
  assert.equal(ES.riskSpl({ ips: ["2001:db8::1"], users: ["a@x.com"] }).split(" | ")[0], 'search index=risk (risk_object="2001:db8::1" OR risk_object="a@x.com")');
  assert.match(ES.intelExactSpl(["198.51.100.7"]), /^\| inputlookup ip_intel where \(ip="198\.51\.100\.7"\) \| head 2001 \| table ip /);
  assert.equal(ES.macroPlan(["`get_notable_index` | eval x=1", "index=notable"]), "prefix_pipe");
  assert.equal(ES.macroPlan(["`get_notable_index` | eval x=1", "search index=notable"]), "prefix_search");
  assert.equal(ES.macroPlan(['index="notable" | eval a="|"']), "prefix_pipe");
  assert.equal(ES.macroPlan(["index=main | eval x=1"]), "raw");
  assert.equal(ES.macroPlan(["`get_notable_index` | x"]), "raw"); // the next macro unreadable: not known to be index=notable
  assert.equal(ES.macroPlan(null), "raw");
  assert.equal(ES.incidentReviewUrl({ eventId: "abc@@notable@@1", time: 1000000, root: "", locale: "en-GB" }),
    "/en-GB/app/SplunkEnterpriseSecuritySuite/incident_review?earliest=913600&latest=1086400&search=event_id%3Dabc%40%40notable%40%401");
  assert.equal(ES.incidentReviewUrl({ eventId: "x\" onclick=1" }), null);
  assert.equal(ES.clean("a\u202eb\u0000c"), "a b c");
  // Entra B2B guest UPNs carry #EXT#: valid, and quoted in SPL
  const guest = "jane_fabrikam.com#EXT#@contoso.onmicrosoft.com";
  assert.equal(ES.checkUser(guest), guest);
  assert.ok(ES.riskSpl({ users: [guest] }).includes(`risk_object="${guest}"`));
  assert.throws(() => ES.checkUser('a#"@x.com'), /user principal/);
});

test("summarize: one notable naming several values counts once; non-canonical IPs; past the kept identities", () => {
  const src = { notables: { status: "ok" }, risk: { status: "ok" } };
  const it = (id, open) => ({ n: 1, open: open ? 1 : 0, closed: open ? 0 : 1, unknown: 0, keys: [[id, open ? 1 : 0]] });
  const ctx = { enabled: true, sources: src, ips: { "198.51.100.7": { nb: it("a", 1) }, "198.51.100.8": { nb: it("a", 1) }, "2001:db8::1": { nb: it("b", 0) } },
    users: { "a@x.com": { nb: it("a", 1) } } };
  assert.deepEqual(ES.summarize(ctx, ["198.51.100.7", "198.51.100.8"], ["a@x.com"]).nb, 1);
  assert.equal(ES.summarize(ctx, ["198.51.100.7", "198.51.100.8"], ["a@x.com"]).open, 1);
  const sm = ES.summarize(ctx, ["2001:DB8:0:0:0:0:0:1", "198.51.100.7"], []);
  assert.deepEqual([sm.looked, sm.nb, sm.open], [true, 2, 1]);
  // a value with more notables than kept identities adds the rest as they are
  ctx.ips["198.51.100.9"] = { nb: { n: 3, open: 2, closed: 1, unknown: 0, keys: [["a", 1]] } };
  assert.deepEqual([ES.summarize(ctx, ["198.51.100.7", "198.51.100.9"], []).nb, ES.summarize(ctx, ["198.51.100.7", "198.51.100.9"], []).open], [3, 2]);
  // notables without an event id: time and rule
  const by = ES.notablesByValue([{ _time: "5", ep_rule: "r", src: "198.51.100.7", user: "a@x.com" }], ["198.51.100.7", "a@x.com"], "raw");
  assert.deepEqual(by["198.51.100.7"].keys, [["5|r", -1]]);
  assert.equal(ES.summarize({ enabled: true, sources: src, ips: { "198.51.100.7": { nb: by["198.51.100.7"] } }, users: { "a@x.com": { nb: by["a@x.com"] } } }, ["198.51.100.7"], ["a@x.com"]).nb, 1);
});

test("feed guard: exact listings of window IPs, ranges within the blast radius, never a cut range list", () => {
  const window = Array.from({ length: 100 }, (_, i) => [`198.51.100.${i + 1}`, 1]).concat([["10.0.0.5", 9]]);
  const exact = [{ ip: "198.51.100.1", weight: "3" }, { ip: "198.51.100.2", disabled: "1" }, { ip: "198.51.100.3", weight: "0" },
    { ip: "203.0.113.200" }, { ip: "10.0.0.5" }, { ip: "garbage" }];
  const ranges = [{ ip: "198.51.100.0/28" }, { ip: "198.51.100.0/24" }, { ip: "198.0.0.0/8" }, { ip: "203.0.113.0/24" }];
  const g = ES.guardFeed(window, exact, ranges);
  assert.deepEqual(g.entries, ["198.51.100.1", "198.51.100.0/28"]);
  assert.deepEqual(g.dropped, { disabled: 1, low_weight: 1, not_in_window: 2, invalid: 1, blast_radius: 1, too_wide: 1 });
  assert.equal(g.window, 100); // 10.0.0.5 is never looked up nor fed
  assert.deepEqual(g.hits["198.51.100.5"], ["198.51.100.0/28"]);
  const cut = ES.guardFeed(window, exact, ranges, { rangesCut: true });
  assert.deepEqual(cut.entries, ["198.51.100.1"]);
  assert.equal(cut.dropped.ranges_cut, 4);
  // ranges that together cover too much of the window: none is fed
  const many = Array.from({ length: 5 }, (_, i) => ({ ip: `198.51.100.${16 * i}/28` }));
  const big = ES.guardFeed(Array.from({ length: 300 }, (_, i) => [`198.51.${100 + (i >> 8)}.${i & 255}`, 1]), [], many);
  assert.equal(big.ranges, 0);
  assert.equal(big.dropped.ranges_total, 5);
  // the blast radius past 16: one range may cover at most 5% of the window (50 of 1,000 addresses)
  const win = (inRange) => Array.from({ length: 1000 }, (_, i) => [i < inRange ? `20.1.0.${i}` : `20.2.${i >> 8}.${i & 255}`, 1]);
  const at50 = ES.guardFeed(win(50), [], [{ ip: "20.1.0.0/26" }]);
  assert.deepEqual(at50.entries, ["20.1.0.0/26"]);
  const at51 = ES.guardFeed(win(51), [], [{ ip: "20.1.0.0/26" }]);
  assert.deepEqual(at51.entries, []);
  assert.equal(at51.dropped.blast_radius, 1);
});

// ---- a mocked splunkd: REST objects and search jobs (the search text decides the rows)
function mockSplunk({ rest = {}, search = () => ({ rows: [] }) } = {}) {
  const jobs = new Map(), calls = [];
  const json = (status, body) => ({ ok: status < 400, status, text: async () => JSON.stringify(body) });
  const fetchImpl = async (url, opts = {}) => {
    const u = new URL(url, "http://x");
    const path = decodeURIComponent(u.pathname);
    calls.push(`${opts.method || "GET"} ${path}`);
    if (path.endsWith("/search/jobs") && opts.method === "POST") {
      const form = new URLSearchParams(opts.body);
      const sid = `s${jobs.size + 1}`;
      jobs.set(sid, { spl: form.get("search"), earliest: form.get("earliest_time"), ...search(form.get("search")) });
      return json(201, { sid });
    }
    const m = /\/search\/(?:v2\/)?jobs\/([^/]+)(\/results|\/control)?$/.exec(path);
    if (m) {
      const j = jobs.get(m[1]);
      if (m[2] === "/control") return json(200, {});
      if (m[2] === "/results") {
        const off = Number(u.searchParams.get("offset") || 0);
        const rows = (j.rows || []).slice(off);
        const fields = [...new Set(rows.flatMap((r) => Object.keys(r)))];
        return json(200, { fields, columns: rows.length ? fields.map((f) => rows.map((r) => r[f] ?? null)) : [] });
      }
      if (j.fail) return json(200, { entry: [{ content: { dispatchState: "FAILED", isFailed: true, messages: [{ type: "FATAL", text: j.fail }] } }] });
      return json(200, { entry: [{ content: { dispatchState: "DONE", isDone: true, resultCount: (j.rows || []).length, messages: [] } }] });
    }
    for (const [k, v] of Object.entries(rest)) if (path.endsWith(k)) return typeof v === "number" ? json(v, { messages: [{ type: "ERROR", text: "nope" }] }) : json(200, v);
    return json(404, { messages: [{ type: "ERROR", text: "not found" }] });
  };
  const client = new SplunkClient({ splunkdPath: "/en-US/splunkd/__raw", app: "entraprint", user: "alice", fetchImpl });
  return { client, jobs, calls };
}

const entry = (content) => ({ entry: [{ content, acl: { app: "SA-ThreatIntelligence", sharing: "global" } }] });

const ES_SITE = {
  rest: {
    "/services/apps/local/SplunkEnterpriseSecuritySuite": entry({ version: "8.1.0" }),
    "/configs/conf-macros/notable": entry({ definition: "`get_notable_index` | lookup incident_review_lookup rule_id OUTPUT owner status | eval x=1" }),
    "/configs/conf-macros/get_notable_index": entry({ definition: "index=notable" }),
    "/data/transforms/lookups/ip_intel": entry({ match_type: "CIDR(ip)", fields_list: "ip,description" }),
  },
  search: (spl) => {
    if (spl.startsWith("| eventcount")) return { rows: [{ index: "notable", n: "40" }, { index: "risk", n: "9" }] };
    if (spl.startsWith("| inputlookup ip_intel max=1")) return { rows: [{ n: "1" }] };
    if (spl.startsWith('| inputlookup ip_intel where ip="*/*"')) return { rows: [{ ip: "203.0.113.0/24", description: "botnet C2\u202e", weight: "2" }] };
    if (spl.startsWith("| inputlookup ip_intel where (")) return { rows: [{ ip: "198.51.100.7", description: "proxy", weight: "1" }] };
    if (spl.startsWith("search index=notable")) {
      return { rows: [
        { _time: "1765700000", ep_eid: "n1@@notable@@1", ep_rule: "Access - Brute Force", ep_u: "4", ep_se: "false", ep_sl: "New", ep_oc: "unassigned", src: "198.51.100.7" },
        { _time: "1765600000", ep_eid: "n2@@notable@@2", ep_rule: "Threat - IP match", ep_u: "3", ep_se: "true", ep_sl: "Closed", ep_oc: "you", src: ["192.0.2.1", "198.51.100.7"], user: "JANE.citizen@contoso.com.au" },
        { _time: "1765500000", ep_rule: "unrelated", src: "198.51.100.70" },
      ] };
    }
    if (spl.startsWith("search index=risk")) return { rows: [{ risk_object: "jane.citizen@contoso.com.au", risk_object_type: "user", score: "80", n: "2", last: "1765700000", rules_n: "1", rules: "Risk - Entra sign-in" }] };
    return { rows: [] };
  },
};

test("fetcher, ES available: probes, notables with status and owner class, risk, ip_intel exact and range", async () => {
  const m = mockSplunk(ES_SITE);
  const f = new ES.EsContextFetcher({ client: m.client, user: "alice", now: () => 1765800000 });
  const p = await f.probe();
  assert.equal(p.es.present, true);
  assert.equal(p.plan, "prefix_pipe");
  assert.deepEqual(Object.fromEntries(Object.entries(p.sources).map(([k, v]) => [k, v.available || v.reason])),
    { notables: true, risk: true, threat_activity: "no_index", ip_intel: true });
  const r = await f.lookup({ ips: ["198.51.100.7", "203.0.113.9", "10.0.0.1", "bad"], users: ["jane.citizen@contoso.com.au", 'x"@y.com'],
    settings: { enabled: true, threat_activity: true } });
  assert.deepEqual(Object.keys(r.ips), ["198.51.100.7", "203.0.113.9"]); // private and invalid values are not looked up
  assert.deepEqual(Object.keys(r.users), ["jane.citizen@contoso.com.au"]);
  assert.equal(r.sources.notables.status, "ok");
  assert.equal(r.sources.threat_activity.status, "not_available");
  assert.equal(r.sources.threat_activity.reason, "no_index");
  const nb = r.ips["198.51.100.7"].nb;
  assert.deepEqual([nb.n, nb.open, nb.closed, nb.unknown, nb.urgency], [2, 1, 1, 0, 4]);
  assert.deepEqual(nb.items.map((x) => x.owner), ["unassigned", "you"]);
  assert.equal(r.users["jane.citizen@contoso.com.au"].nb.n, 1); // case-folded UPN in the user field
  assert.equal(r.ips["203.0.113.9"].nb.n, 0);
  assert.equal(r.users["jane.citizen@contoso.com.au"].risk.score, 80);
  assert.deepEqual(r.ips["198.51.100.7"].ti.map((t) => t.entry), ["198.51.100.7"]);
  assert.deepEqual(r.ips["203.0.113.9"].ti.map((t) => [t.entry, t.description]), [["203.0.113.0/24", "botnet C2"]]);
  assert.ok(!JSON.stringify(r).includes("alice"), "no owner or user name is kept");
  const spls = [...m.jobs.values()].map((j) => j.spl);
  assert.ok(spls.every((s) => !s.includes("10.0.0.1") && !s.includes('x"')));
  assert.ok([...m.jobs.values()].filter((j) => j.spl.startsWith("search index=")).every((j) => j.earliest === "-90d@d"));
  const sm = ES.summarize({ enabled: true, ...r }, ["198.51.100.7", "203.0.113.9"], ["jane.citizen@contoso.com.au"]);
  // n2 names both 198.51.100.7 and jane: two notables, counted once each
  assert.deepEqual(sm, { looked: true, nb: 2, open: 1, unknown: 0, risk: 80, ta: null, ti: 2, scored: false });

  // the pre-pass: exact listing + the range, guarded
  const feed = await f.feed({ window: [["198.51.100.7", 4], ["203.0.113.9", 1], ["192.0.2.1", 2]] });
  assert.deepEqual(feed.entries, ["198.51.100.7", "203.0.113.0/24"]);
  assert.equal(feed.status, "ok");
});

test("fetcher, no ES access: every source not available with its reason, never 0", async () => {
  const m = mockSplunk({
    rest: { "/configs/conf-macros/notable": 403, "/data/transforms/lookups/ip_intel": 403 },
    search: (spl) => (spl.startsWith("| eventcount") ? { rows: [] } : { rows: [], fail: "You do not have permission to search" }),
  });
  const f = new ES.EsContextFetcher({ client: m.client, user: "bob" });
  const p = await f.probe();
  assert.equal(p.es.present, false);
  assert.equal(p.plan, "raw");
  assert.deepEqual(Object.values(p.sources).map((s) => s.reason), ["no_index", "no_index", "no_index", "no_access"]);
  const r = await f.lookup({ ips: ["198.51.100.7"], users: ["a@x.com"], settings: { threat_activity: true } });
  assert.deepEqual(Object.values(r.sources).map((s) => s.status), ["not_available", "not_available", "not_available", "not_available"]);
  assert.deepEqual(r.ips["198.51.100.7"], {});
  const sm = ES.summarize({ enabled: true, ...r }, ["198.51.100.7"], []);
  assert.deepEqual([sm.nb, sm.risk, sm.ta, sm.ti], [null, null, null, null]);
  assert.equal((await f.feed({ window: [["198.51.100.7", 1]] })).status, "not_available");
  assert.ok(![...m.jobs.values()].some((j) => j.spl.startsWith("search index=")), "nothing searched that the probe ruled out");

  // a source that probes fine but whose search fails is an error with its reason
  const m2 = mockSplunk({ ...ES_SITE, search: (spl) => (spl.startsWith("search index=risk") ? { fail: "You do not have permission to search index=risk" } : ES_SITE.search(spl)) });
  const r2 = await new ES.EsContextFetcher({ client: m2.client }).lookup({ ips: ["198.51.100.7"], settings: {} });
  assert.deepEqual([r2.sources.risk.status, r2.sources.risk.reason, r2.sources.notables.status, r2.sources.threat_activity.status], ["error", "no_access", "ok", "off"]);
  assert.equal(ES.classify({ messages: ["Error in 'lookup' command: The lookup table 'ip_intel' does not exist"] }), "no_lookup");
});

test("engine: off by default; detect feeds ip_intel entries as threat_ips (not when learning); the demo says not available", async () => {
  const m = mockSplunk(ES_SITE);
  const env = { inSplunk: true, user: "alice", app: "entraprint", root: "", locale: "en-US" };
  const eng = new EngineClient(env);
  Object.defineProperty(eng, "client", { get: () => m.client });
  assert.deepEqual(await eng.call("context", { ips: ["198.51.100.7"] }), { enabled: false });
  assert.deepEqual(await eng.call("runContext"), { enabled: false });
  const calls = [];
  eng.state = async (args) => {
    calls.push(args);
    if (args === "action=ips") return [{ json: JSON.stringify({ ips: [["198.51.100.7", 3], ["203.0.113.9", 1]], total: 2, cut: 0 }) }];
    return [{ session_id: "_run", json: JSON.stringify({ at: 1, baseline: "default", thresholds: {} }) },
      { session_id: "_x:escontext", json: JSON.stringify({ block: { version: 1, scope: { ips: ["198.51.100.7"], users: [] }, feed: { entries: 2, hit_ips: ["198.51.100.7"], hit_sessions: 1 } } }) },
      { session_id: "s1", json: JSON.stringify({ session_id: "s1", start: 0, signals: [], types: [], nn_score: 1 }) }];
  };
  eng.datasets.live = { sessions: 1 };
  await eng.call("detect", {});
  assert.deepEqual(calls, ["action=detect"]); // off: no pre-pass
  eng.m_setContextSettings({ settings: { enabled: true } });
  calls.length = 0;
  const run = await eng.call("detect", {});
  assert.deepEqual(calls, ["action=ips", 'action=detect threat_ips="198.51.100.7,203.0.113.0/24"']);
  assert.deepEqual(run.esFeed.entries, ["198.51.100.7", "203.0.113.0/24"]);
  calls.length = 0;
  await eng.call("detect", { learn: true });
  assert.deepEqual(calls, ["action=detect learn=t"]);
  const rc = await eng.call("runContext");
  assert.equal(rc.enabled, true);
  assert.deepEqual(rc.scored, ["198.51.100.7"]);
  assert.equal(rc.ips["198.51.100.7"].nb.n, 2);
  // looked-up values are reused until the settings change
  const jobs = m.jobs.size;
  await eng.call("context", { ips: ["198.51.100.7"] });
  assert.equal(m.jobs.size, jobs);
  eng.m_setContextSettings({ settings: { lookback_days: 7 } });
  await eng.call("context", { ips: ["198.51.100.7"] });
  assert.ok(m.jobs.size > jobs);
  assert.ok([...m.jobs.values()].slice(jobs).some((j) => j.earliest === "-7d@d"));

  // values are canonicalised; guest UPNs are looked up; values the page cannot search are counted
  const c2 = await eng.call("context", { ips: ["198.51.100.7", "10.0.0.1"], users: ["jane_fabrikam.com#EXT#@contoso.onmicrosoft.com", "DOMAIN\\jane"] });
  assert.deepEqual(Object.keys(c2.users), ["jane_fabrikam.com#EXT#@contoso.onmicrosoft.com"]);
  assert.deepEqual([c2.cut.invalid_users, c2.cut.skipped_ips], [1, 1]);
  assert.ok([...m.jobs.values()].some((j) => j.spl.includes('"jane_fabrikam.com#EXT#@contoso.onmicrosoft.com"')));

  const demo = new DemoEngine({ inSplunk: false }, "data.json");
  const d = await demo.call("context", { ips: ["198.51.100.7"] });
  assert.equal(d.demo, true);
  assert.ok(Object.values(d.sources).every((s) => s.status === "not_available" && s.reason === "demo"));
  assert.match(ES.REASONS.demo, /not available in the demo/);
});

test("engine: a value whose source failed is searched again; Check now forgets the looked-up values", async () => {
  let failRisk = true;
  const m = mockSplunk({ ...ES_SITE, search: (spl) => (spl.startsWith("search index=risk") && failRisk ? { fail: "search was cancelled" } : ES_SITE.search(spl)) });
  const eng = new EngineClient({ inSplunk: true, user: "alice", app: "entraprint" });
  Object.defineProperty(eng, "client", { get: () => m.client });
  eng.m_setContextSettings({ settings: { enabled: true } });
  const risk = () => [...m.jobs.values()].filter((j) => j.spl.startsWith("search index=risk")).length;
  const a = await eng.call("context", { ips: ["198.51.100.7"] });
  assert.equal(a.sources.risk.status, "error");
  assert.equal(risk(), 1);
  failRisk = false;
  const b = await eng.call("context", { ips: ["198.51.100.7"] });
  assert.equal(risk(), 2, "searched again");
  assert.equal(b.sources.risk.status, "ok");
  await eng.call("context", { ips: ["198.51.100.7"] });
  assert.equal(risk(), 2, "kept once every source answered");
  await eng.call("contextProbe", { force: true });
  await eng.call("context", { ips: ["198.51.100.7"] });
  assert.equal(risk(), 3, "Check now forgets the values");
});

test("engine: Cancel during the ip_intel pre-pass stops it and the detect run does not start", async () => {
  let eng;
  const m = mockSplunk({ ...ES_SITE, search: (spl) => { if (spl.startsWith("| inputlookup ip_intel where (")) eng.cancel(); return ES_SITE.search(spl); } });
  eng = new EngineClient({ inSplunk: true, user: "alice", app: "entraprint" });
  Object.defineProperty(eng, "client", { get: () => m.client });
  eng.m_setContextSettings({ settings: { enabled: true } });
  const calls = [];
  eng.state = async (args) => { calls.push(args); return [{ json: JSON.stringify({ ips: [["198.51.100.7", 3]], total: 1, cut: 0 }) }]; };
  eng.datasets.live = { sessions: 1 };
  await assert.rejects(eng.call("detect", {}), (e) => e.name === "AbortError");
  assert.deepEqual(calls, ["action=ips"]);
});

test("fetcher: a notable search cut at its row limit leaves every value of the chunk incomplete, never 'no notables'", async () => {
  const noisy = Array.from({ length: 2001 }, (_, i) => ({ _time: String(1765700000 - i), ep_eid: `n${i}@@notable@@${i}`, ep_rule: "Noisy", ep_u: "2", ep_se: "false", src: "203.0.113.5" }));
  const m = mockSplunk({ ...ES_SITE, search: (spl) => (spl.startsWith("search index=notable") ? { rows: noisy } : ES_SITE.search(spl)) });
  const r = await new ES.EsContextFetcher({ client: m.client, now: () => 1765800000 }).lookup({ ips: ["203.0.113.5", "198.51.100.7"], settings: {} });
  assert.equal(r.sources.notables.status, "partial");
  assert.equal(r.ips["198.51.100.7"].nb.incomplete, true);
  const sm = ES.summarize({ enabled: true, ...r }, ["198.51.100.7"], []);
  assert.equal(sm.nb, 0);
  assert.equal(sm.nb_incomplete, true);
  const { summaryText } = await import("../src/ui/escontext.jsx").catch(() => ({}));
  if (summaryText) assert.equal(summaryText(sm, r).text.includes("no notables"), false);
});
