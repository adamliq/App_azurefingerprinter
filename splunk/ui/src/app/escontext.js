// Splunk Enterprise Security context of a run's IPs and identities (DESIGN.md "Splunk ES
// context"; adapted from webprint's ingest/context.js and context_spl.js).
//
// What ES already knows about an address or a user: notables that mention it, its events in the
// risk index, ES threat matches (threat_activity) and the ip_intel threat-intelligence lookup.
// Everything is off by default (Settings > Splunk ES context). Capability probes decide what can
// be searched; a source the role cannot read is "not available" with its reason, never 0.
//
// Only ip_intel can change a verdict, and only for one detect run: the pre-pass (feed) looks the
// collected window's IPs up in ip_intel, applies the guard below and passes the entries to
// `| entraprintstate action=detect threat_ips="..."`, which adds them to cfg.threat_ips for that
// run (entraprint/escontext.py validates them again). Notables, risk and threat_activity are
// display only.
//
// SPL safety: only canonical IP addresses, validated UPNs and integers from code are put into a
// search; every builder throws on anything else. Owners are reduced in SPL to unassigned / you /
// assigned, so no owner name ever reaches the page. The Incident Review link is built in code
// from a validated event id. Splunk strings (rule names, descriptions) are sanitised and shown
// as text.

import { SplunkError } from "../splunk/rest.js";

export const SETTINGS_KEY = "entraprint:escontext";
export const DEFAULTS = Object.freeze({
  enabled: false, notables: true, risk: true, threat_activity: false, ti_mode: "feed",
  lookback_days: 90, max_ips: 250, max_users: 100, chunk: 100, ti_min_weight: 1,
});
export const LIMITS = Object.freeze({ lookback_days: [1, 365], max_ips: [1, 500], max_users: [0, 250], chunk: [10, 250], ti_min_weight: [0, 100] });
export const TI_MODES = Object.freeze(["feed", "display", "off"]);
export const ROWS_MAX = 2000;      // rows read per search (head ROWS_MAX + 1: the extra row marks a cut)
export const RANGES_MAX = 5000;    // ip_intel range rows read (more: no range is fed)
export const FEED_MAX = 1000;      // entries one run may be fed (escontext.FEED_MAX)
export const SPL_MAX = 65536;      // bytes of one search
export const PROBE_TTL_S = 600;
export const MIN_PREFIX = Object.freeze({ 4: 16, 6: 32 });
export const ES_APP = "SplunkEnterpriseSecuritySuite";
export const DEMO_REASON = "not available in the demo: the static demo has no Splunk, so Enterprise Security cannot be searched";
const MACRO_DEPTH = 3;

// ------------------------------------------------------------------------------ settings

export function normSettings(s = {}) {
  const out = { ...DEFAULTS };
  for (const k of ["enabled", "notables", "risk", "threat_activity"]) if (typeof s[k] === "boolean") out[k] = s[k];
  if (TI_MODES.includes(s.ti_mode)) out.ti_mode = s.ti_mode;
  for (const [k, [lo, hi]] of Object.entries(LIMITS)) {
    const n = Number(s[k]);
    if (s[k] !== undefined && s[k] !== "" && Number.isFinite(n)) out[k] = Math.min(hi, Math.max(lo, Math.round(n)));
  }
  return out;
}

export function loadSettings(storage = globalThis.localStorage) {
  try { return normSettings(JSON.parse(storage?.getItem(SETTINGS_KEY) || "{}")); } catch { return { ...DEFAULTS }; }
}

export function saveSettings(s, storage = globalThis.localStorage) {
  const n = normSettings(s);
  try { storage?.setItem(SETTINGS_KEY, JSON.stringify(n)); } catch { /* storage blocked */ }
  return n;
}

// ------------------------------------------------------------------------------ addresses

const V4_RE = /^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$/;

/** {v: 4|6, n: BigInt} of an IPv4 or IPv6 address (IPv6 with embedded IPv4 is not accepted), or null */
export function parseIp(s) {
  if (typeof s !== "string") return null;
  const t = s.trim();
  if (V4_RE.test(t)) return { v: 4, n: t.split(".").reduce((a, x) => (a << 8n) + BigInt(Number(x)), 0n) };
  if (!/^[0-9A-Fa-f:]{2,39}$/.test(t) || t.includes(":::")) return null;
  const halves = t.split("::");
  if (halves.length > 2) return null;
  const part = (h) => (h === "" ? [] : h.split(":"));
  const a = part(halves[0]), b = halves.length === 2 ? part(halves[1]) : [];
  if ([...a, ...b].some((g) => !/^[0-9A-Fa-f]{1,4}$/.test(g))) return null;
  const fill = 8 - a.length - b.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  const groups = [...a, ...new Array(halves.length === 2 ? fill : 0).fill("0"), ...b];
  return { v: 6, n: groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g, 16)), 0n) };
}

/** The text Python's ipaddress gives an address (RFC 5952 for IPv6) */
export function fmtIp({ v, n }) {
  if (v === 4) return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join(".");
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(Number((n >> BigInt(16 * i)) & 0xffffn));
  let best = [-1, 0];
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > best[1] && j - i >= 2) best = [i, j - i];
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (best[0] < 0) return hex.join(":");
  return `${hex.slice(0, best[0]).join(":")}::${hex.slice(best[0] + best[1]).join(":")}`;
}

export const canonIp = (s) => { const p = parseIp(s); return p ? fmtIp(p) : null; };

/** {v, net, prefix} of a canonical CIDR (host bits zero), or null */
export function parseCidr(s) {
  if (typeof s !== "string") return null;
  const m = /^([^/\s]+)\/(\d{1,3})$/.exec(s.trim());
  if (!m) return null;
  const a = parseIp(m[1]);
  const prefix = Number(m[2]);
  if (!a || prefix > (a.v === 4 ? 32 : 128)) return null;
  const bits = BigInt(a.v === 4 ? 32 : 128);
  const host = (1n << (bits - BigInt(prefix))) - 1n;
  if ((a.n & host) !== 0n) return null;
  return { v: a.v, net: a.n, prefix, last: a.n | host };
}

export const inCidr = (ip, c) => ip.v === c.v && ip.n >= c.net && ip.n <= c.last;

// Not looked up and never fed (escontext.py NON_GLOBAL; the documentation ranges are allowed)
const NON_GLOBAL = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"].map(parseCidr);

export function isGlobal(x) {
  const p = typeof x === "string" ? (parseIp(x) || parseCidr(x)) : x;
  if (!p) return false;
  const lo = p.net ?? p.n, hi = p.last ?? p.n;
  return !NON_GLOBAL.some((c) => c.v === p.v && lo <= c.last && hi >= c.net);
}

// ------------------------------------------------------------------------------ SPL builders

// '#' is in Entra B2B guest UPNs (jane_fabrikam.com#EXT#@contoso.onmicrosoft.com); inside the
// double-quoted, re-escaped SPL string only " \ ` | and white space would matter
const USER_RE = /^[A-Za-z0-9._%+'#-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){1,8}$/;
const SPLUNK_USER_RE = /^[A-Za-z0-9._@-]{1,100}$/;
export const EVENT_ID_RE = /^[A-Za-z0-9._:@-]{1,200}$/;

const repr = (v) => JSON.stringify(String(v).slice(0, 80));

/** An address that may reach SPL: canonical, else throws */
export function checkIp(a) {
  if (typeof a !== "string" || canonIp(a) !== a) throw new Error(`not a canonical IP address: ${repr(a)}`);
  return a;
}

/** A user principal name that may reach SPL (letters, digits and ._%+'#- before one @ and a domain) */
export function checkUser(u) {
  if (typeof u !== "string" || !USER_RE.test(u)) throw new Error(`not a user principal name: ${repr(u)}`);
  return u;
}

function checkInt(x) {
  if (!Number.isInteger(x) || Math.abs(x) > 1e12) throw new Error(`not an integer: ${repr(x)}`);
  return x;
}

/** a double-quoted SPL string: the values are validated already; this escapes again */
const sq = (v) => `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

function cap(spl) {
  if (new TextEncoder().encode(spl).length > SPL_MAX) throw new Error(`search longer than ${SPL_MAX} bytes`);
  return spl;
}

function values(ips = [], users = []) {
  const v = [...ips.map(checkIp), ...users.map(checkUser)];
  if (!v.length) throw new Error("nothing to look up");
  return v;
}

/** First segment of a macro definition (before its first pipe outside double quotes) */
export function firstSegment(def) {
  let q = false;
  for (let i = 0; i < def.length; i++) {
    const ch = def[i];
    if (ch === "\\" && q) { i++; continue; }
    if (ch === '"') q = !q;
    else if (ch === "|" && !q) return def.slice(0, i);
  }
  return def;
}

const MACRO_CALL_RE = /^\s*`([A-Za-z0-9_]{1,100})`\s*$/;
const NOTABLE_FIRST_RE = /^\s*(search\s+)?index\s*=\s*"?notable"?\s*$/;

/** The zero-argument macro a definition's first segment calls, or null */
export function macroNext(def) {
  if (typeof def !== "string") return null;
  const m = MACRO_CALL_RE.exec(firstSegment(def));
  return m ? m[1] : null;
}

/**
 * How notables are searched, from the `notable` macro's resolution chain [def of notable, def of
 * the macro its first segment calls, ...] (definitions are matched here and never kept):
 * "prefix_search" / "prefix_pipe" when it resolves to index=notable (the macro adds the review
 * status and owner), else "raw" (index=notable, status unknown).
 */
export function macroPlan(chain) {
  if (!Array.isArray(chain) || typeof chain[0] !== "string") return "raw";
  let seg = firstSegment(chain[0]);
  for (const d of chain.slice(1, 1 + MACRO_DEPTH)) {
    if (!MACRO_CALL_RE.test(seg) || typeof d !== "string") break;
    seg = firstSegment(d);
  }
  if (!NOTABLE_FIRST_RE.test(seg)) return "raw";
  return /^\s*search\b/.test(seg) ? "prefix_search" : "prefix_pipe";
}

const NB_FIELDS = ["src", "src_ip", "dest", "dest_ip", "user", "src_user", "orig_user", "risk_object"];
const URGENCY = 'case(lower(urgency)=="critical", 5, lower(urgency)=="high", 4, lower(urgency)=="medium", 3, ' +
  'lower(urgency)=="low", 2, lower(urgency)=="informational", 1, true(), 0)';

/** Notables mentioning the values; status and owner class only with the notable macro */
export function notablesSpl(plan, { ips = [], users = [], splunkUser = null } = {}) {
  const v = values(ips, users);
  const terms = "(" + v.map(sq).join(" OR ") + ")";
  const first = `search index=notable ${terms}`;
  const head = plan === "prefix_pipe" ? `${first} | search \`notable\`` : plan === "prefix_search" ? `${first} | \`notable\`` : first;
  const me = typeof splunkUser === "string" && SPLUNK_USER_RE.test(splunkUser) && splunkUser !== "anonymous" ? splunkUser : null;
  const parts = [head];
  if (plan !== "raw") {
    parts.push("eval ep_se=mvindex(status_end, -1), ep_sl=mvindex(status_label, -1), ep_ow=mvindex(owner, -1)");
    // the owner is reduced to its class here: no name leaves Splunk
    parts.push(`eval ep_oc=case(isnull(ep_ow) OR ep_ow=="" OR lower(ep_ow)=="unassigned", "unassigned"${me ? `, ep_ow==${sq(me)}, "you"` : ""}, true(), "assigned")`);
  }
  parts.push('eval ep_eid=if(match(event_id, "^[A-Za-z0-9._:@-]{1,200}$"), event_id, null())');
  parts.push('eval ep_rule=coalesce(rule_name, rule_title, search_name, source, "(unknown)")');
  parts.push(`eval ep_u=${URGENCY}`);
  parts.push(`table _time ep_eid ep_rule ep_u ${plan !== "raw" ? "ep_se ep_sl ep_oc " : ""}${NB_FIELDS.join(" ")}`);
  parts.push("sort 0 - _time", `head ${checkInt(ROWS_MAX + 1)}`);
  return cap(parts.join(" | "));
}

/** Risk events with risk_object = an IP or a user */
export function riskSpl({ ips = [], users = [] } = {}) {
  const v = values(ips, users);
  return cap([`search index=risk (${v.map((x) => `risk_object=${sq(x)}`).join(" OR ")})`,
    "eval ep_rs=tonumber(risk_score)",
    "stats sum(ep_rs) AS score count AS n max(_time) AS last dc(source) AS rules_n values(source) AS rules BY risk_object risk_object_type",
    `head ${checkInt(ROWS_MAX + 1)}`].join(" | "));
}

/** ES threat matches (threat_activity) of IPs */
export function threatActivitySpl({ ips = [] } = {}) {
  const v = values(ips, []);
  return cap([`search index=threat_activity (${v.map((x) => `threat_match_value=${sq(x)}`).join(" OR ")})`,
    'eval ep_c=coalesce(threat_collection, "(unknown)")',
    "stats count AS n max(_time) AS last values(ep_c) AS collections BY threat_match_value",
    `head ${checkInt(ROWS_MAX + 1)}`].join(" | "));
}

const INTEL_FIELDS = "table ip description threat_key weight disabled time";

/** ip_intel rows listing exactly these addresses */
export function intelExactSpl(ips) {
  const v = values(ips, []);
  return cap([`| inputlookup ip_intel where (${v.map((x) => `ip=${sq(x)}`).join(" OR ")})`,
    `head ${checkInt(ROWS_MAX + 1)}`, INTEL_FIELDS].join(" | "));
}

/** ip_intel range rows (CIDR): the page matches them, with the guard */
export function intelRangesSpl() {
  return cap(`| inputlookup ip_intel where ip="*/*" | head ${checkInt(RANGES_MAX + 1)} | ${INTEL_FIELDS}`);
}

export const PROBE = Object.freeze({
  es: `/services/apps/local/${ES_APP}`,
  macro: (app, name) => {
    if (!/^[A-Za-z0-9_]{1,100}$/.test(name)) throw new Error(`not a macro name: ${repr(name)}`);
    return `/servicesNS/-/${encodeURIComponent(app)}/configs/conf-macros/${name}`;
  },
  intel: (app) => `/servicesNS/-/${encodeURIComponent(app)}/data/transforms/lookups/ip_intel`,
  indexes: "| eventcount summarize=false index=notable index=risk index=threat_activity | stats sum(count) AS n BY index",
  intelRead: "| inputlookup ip_intel max=1 | stats count AS n",
});

// ------------------------------------------------------------------------------ job messages

const NO_ACCESS = /(permission|not authori[sz]ed|insufficient|forbidden|do(es)? not have .*capabilit|access denied)/i;
const NO_LOOKUP = /(lookup table .*(does not exist|not found|is not available)|could not (find|load) .*lookup|lookup .*(does not exist|not found))/i;
const NO_MACRO = /(macro .*(cannot be found|not found|does not exist)|error in 'search' command: unable to find macro)/i;

/** The reason a context search failed: no_access | no_lookup | no_macro | session_expired | error */
export function classify(e) {
  if (e?.status === 401) return "session_expired";
  const texts = [e?.message || "", ...(e?.messages || [])].join(" ");
  if (NO_LOOKUP.test(texts)) return "no_lookup";
  if (NO_MACRO.test(texts)) return "no_macro";
  if (e?.status === 403 || NO_ACCESS.test(texts)) return "no_access";
  return "error";
}

export const REASONS = Object.freeze({
  off: "turned off in Settings",
  no_es: "Enterprise Security is not installed on this search head (or your role cannot see it)",
  no_index: "your role cannot read the index (or it does not exist)",
  no_access: "your role is not allowed to run this search",
  no_lookup: "the ip_intel lookup does not exist or your role cannot read it",
  no_macro: "the notable macro cannot be found",
  session_expired: "your Splunk session has expired: log in again",
  not_checked: "not checked yet: press Check now",
  error: "the search failed",
  learn: "a run that learns never gets a feed (it would reach the baseline)",
  demo: DEMO_REASON,
});

// ------------------------------------------------------------------------------ result rows

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const list = (v) => (Array.isArray(v) ? v : v === null || v === undefined || v === "" ? [] : [v]);
const num = (v) => { const n = Number(v); return v === null || v === undefined || v === "" || !Number.isFinite(n) ? null : n; };
const BAD_CHARS = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;

/** A Splunk string for display: control and bidi characters removed, at most n code points */
export function clean(v, n = 160) {
  if (typeof v !== "string") return null;
  const s = [...v.replace(BAD_CHARS, " ").trim()];
  return s.length > n ? `${s.slice(0, n - 1).join("")}…` : s.join("");
}

const keyOf = (v) => (v.includes("@") ? v.toLowerCase() : canonIp(v) || v);
const timeOf = (v) => { const n = num(v); if (n !== null) return n; const d = Date.parse(v); return Number.isFinite(d) ? d / 1000 : null; };

/** Notable identities kept per value (beyond it, summarize adds the rest without de-duplicating) */
export const KEYS_MAX = 500;

/**
 * Notable rows -> {value key: {n, open, closed, unknown, last, urgency, rules: [{...}]}} for the
 * asked values. A row counts for a value when one of its address or user fields equals it
 * (canonical IP, case-folded UPN). "Open" = the last status_end is false; no status = unknown.
 */
export function notablesByValue(rows, asked, plan) {
  const want = new Map(asked.map((v) => [keyOf(v), v]));
  const out = {};
  for (const r of rows || []) {
    if (!isObj(r)) continue;
    const hit = new Set();
    for (const f of NB_FIELDS) for (const x of list(r[f])) { if (typeof x === "string") { const k = keyOf(x.trim()); if (want.has(k)) hit.add(want.get(k)); } }
    if (!hit.size) continue;
    const se = typeof r.ep_se === "string" ? r.ep_se.toLowerCase() : null;
    const open = plan === "raw" || se === null ? null : !(se === "true" || se === "1");
    const eid = typeof r.ep_eid === "string" && EVENT_ID_RE.test(r.ep_eid) ? r.ep_eid : null;
    const item = { time: timeOf(r._time), rule: clean(r.ep_rule) || "(unknown)", urgency: num(r.ep_u) ?? 0, open,
      status: plan === "raw" ? null : clean(r.ep_sl, 40), owner: ["unassigned", "you", "assigned"].includes(r.ep_oc) ? r.ep_oc : null, event_id: eid };
    for (const v of hit) {
      const o = out[v] || (out[v] = { n: 0, open: 0, closed: 0, unknown: 0, last: null, urgency: 0, items: [], keys: [] });
      o.n++;
      // the notable's identity, so that a summary over several values counts it once
      if (o.keys.length < KEYS_MAX) o.keys.push([eid || `${item.time}|${item.rule}`, open === true ? 1 : open === false ? 0 : -1]);
      if (open === true) o.open++; else if (open === false) o.closed++; else o.unknown++;
      o.last = Math.max(o.last ?? 0, item.time ?? 0) || o.last;
      o.urgency = Math.max(o.urgency, item.urgency);
      if (o.items.length < 25) o.items.push(item);
    }
  }
  return out;
}

/** Risk rows -> {value: {score, n, last, rules, rules_n}} */
export function riskByValue(rows, asked) {
  const want = new Map(asked.map((v) => [keyOf(v), v]));
  const out = {};
  for (const r of rows || []) {
    if (!isObj(r) || typeof r.risk_object !== "string") continue;
    const v = want.get(keyOf(r.risk_object.trim()));
    if (!v) continue;
    const o = out[v] || (out[v] = { score: 0, n: 0, last: null, rules: [], rules_n: 0 });
    o.score += num(r.score) ?? 0;
    o.n += num(r.n) ?? 0;
    o.last = Math.max(o.last ?? 0, timeOf(r.last) ?? 0) || o.last;
    o.rules_n += num(r.rules_n) ?? 0;
    for (const x of list(r.rules)) if (o.rules.length < 5) { const c = clean(x, 120); if (c) o.rules.push(c); }
  }
  for (const o of Object.values(out)) o.score = Math.round(o.score * 10) / 10;
  return out;
}

/** threat_activity rows -> {ip: {n, last, collections}} */
export function activityByValue(rows, asked) {
  const want = new Map(asked.map((v) => [keyOf(v), v]));
  const out = {};
  for (const r of rows || []) {
    if (!isObj(r) || typeof r.threat_match_value !== "string") continue;
    const v = want.get(keyOf(r.threat_match_value.trim()));
    if (!v) continue;
    const o = out[v] || (out[v] = { n: 0, last: null, collections: [] });
    o.n += num(r.n) ?? 0;
    o.last = Math.max(o.last ?? 0, timeOf(r.last) ?? 0) || o.last;
    for (const x of list(r.collections)) if (o.collections.length < 5) { const c = clean(x, 80); if (c) o.collections.push(c); }
  }
  return out;
}

const truthy = (v) => v === true || v === 1 || v === "1" || (typeof v === "string" && v.toLowerCase() === "true");

/** One ip_intel row, checked: {entry, cidr|ip, description, threat_key, weight, disabled} or null */
export function intelRow(r) {
  if (!isObj(r) || typeof r.ip !== "string") return null;
  const t = r.ip.trim();
  const c = t.includes("/") ? parseCidr(t) : null;
  const a = c ? null : parseIp(t);
  if (!c && !a) return null;
  const single = c && c.prefix === (c.v === 4 ? 32 : 128);
  const ip = single ? { v: c.v, n: c.net } : a;
  const range = c && !single ? c : null;
  const entry = range ? `${fmtIp({ v: c.v, n: c.net })}/${c.prefix}` : fmtIp(ip);
  const w = num(r.weight);
  return { entry, range, ip, description: clean(r.description, 200), threat_key: clean(r.threat_key, 80),
    weight: w === null ? 1 : w, disabled: truthy(r.disabled) };
}

/**
 * The ip_intel feed for one detect run (the guard; DESIGN.md "Splunk ES context").
 * window: [[ip, count], ...] of the collected data; exact / ranges: ip_intel rows; rangesCut:
 * the range pull hit RANGES_MAX. An entry is fed when it is global, not disabled, has at least
 * min_weight, and is an exact listing of a window address or a range of at least /16 (IPv4) or
 * /32 (IPv6) that covers one. Blast radius: a range covering more than max(16, 5 %) of the
 * window's addresses is dropped; if the ranges together would cover more than max(64, 10 %),
 * no range is fed; a cut range pull feeds no range. At most FEED_MAX entries (exact first).
 * -> {entries, exact, ranges, dropped: {reason: n}, cut, hits: {ip: [entries]}}
 */
export function guardFeed(window, exact, ranges, { min_weight = 1, rangesCut = false } = {}) {
  const ips = [];
  for (const w of window || []) { const p = parseIp(Array.isArray(w) ? w[0] : w); if (p && isGlobal(p)) ips.push(p); }
  const byKey = new Map(ips.map((p) => [fmtIp(p), p]));
  const dropped = {};
  const drop = (why) => { dropped[why] = (dropped[why] || 0) + 1; };
  const ok = (row) => {
    if (row.disabled) { drop("disabled"); return false; }
    if (row.weight < min_weight) { drop("low_weight"); return false; }
    if (!isGlobal(row.range || row.ip)) { drop("not_global"); return false; }
    return true;
  };
  const hits = {};
  const exactEntries = [];
  for (const r of (exact || []).map(intelRow)) {
    if (!r) { drop("invalid"); continue; }
    if (r.range) continue;
    // never trust what the lookup returned: the entry must equal a window address
    if (!byKey.has(r.entry)) { drop("not_in_window"); continue; }
    if (!ok(r) || exactEntries.includes(r.entry)) continue;
    exactEntries.push(r.entry);
    (hits[r.entry] ||= []).push(r.entry);
  }
  const rangeEntries = [];
  if (rangesCut) dropped.ranges_cut = (ranges || []).length;
  else {
    const limit = Math.max(16, Math.ceil(0.05 * ips.length));
    const covered = new Set();
    for (const r of (ranges || []).map(intelRow)) {
      if (!r) { drop("invalid"); continue; }
      if (!r.range) continue;
      if (r.range.prefix < MIN_PREFIX[r.range.v]) { drop("too_wide"); continue; }
      if (!ok(r)) continue;
      const inside = ips.filter((p) => inCidr(p, r.range));
      if (!inside.length) continue;  // no window address: not needed for this run
      if (inside.length > limit) { drop("blast_radius"); continue; }
      if (rangeEntries.includes(r.entry)) continue;
      rangeEntries.push(r.entry);
      for (const p of inside) { const k = fmtIp(p); covered.add(k); (hits[k] ||= []).push(r.entry); }
    }
    if (covered.size > Math.max(64, Math.ceil(0.1 * ips.length))) {
      dropped.ranges_total = rangeEntries.length;
      for (const e of rangeEntries) for (const k of Object.keys(hits)) { hits[k] = hits[k].filter((x) => x !== e); if (!hits[k].length) delete hits[k]; }
      rangeEntries.length = 0;
    }
  }
  const all = [...exactEntries, ...rangeEntries];
  const entries = all.slice(0, FEED_MAX);
  return { entries, exact: exactEntries.length, ranges: rangeEntries.length, dropped, cut: all.length - entries.length, hits, window: ips.length };
}

/** ip_intel entries (exact or a covering range) of each asked IP, for display */
export function intelByValue(exact, ranges, asked) {
  const out = {};
  const want = asked.map((v) => [v, parseIp(v)]).filter(([, p]) => p);
  const rows = [...(exact || []), ...(ranges || [])].map(intelRow).filter(Boolean);
  for (const [v, p] of want) {
    for (const r of rows) {
      if (r.range ? inCidr(p, r.range) : r.entry === fmtIp(p)) {
        const o = out[v] || (out[v] = []);
        if (o.length < 10 && !o.some((x) => x.entry === r.entry)) o.push({ entry: r.entry, description: r.description, threat_key: r.threat_key, weight: r.weight, disabled: r.disabled });
      }
    }
  }
  return out;
}

/** Incident Review of one notable, built in code (same origin), or null */
export function incidentReviewUrl({ eventId, time = null, root = "", locale = "en-US" } = {}) {
  if (typeof eventId !== "string" || !EVENT_ID_RE.test(eventId)) return null;
  const rt = typeof root === "string" && /^(\/[A-Za-z0-9._-]+)*$/.test(root) ? root : "";
  const loc = /^[a-z]{2}-[A-Z]{2}$/.test(locale) ? locale : "en-US";
  const t = num(time);
  const qs = new URLSearchParams({ earliest: t !== null ? String(Math.floor(t) - 86400) : "-90d@d", latest: t !== null ? String(Math.floor(t) + 86400) : "now", search: `event_id=${eventId}` });
  return `${rt}/${loc}/app/${ES_APP}/incident_review?${qs}`;
}

/**
 * The context of a set of IPs and users from an engine `context` / `runContext` answer:
 * {looked, nb, open, unknown, risk, ta, ti, scored}. A field is null when its source is not
 * usable (off, not available, failed) or none of the values was looked up: never 0 for that.
 */
export function summarize(ctx, ips = [], users = [], esTi = []) {
  if (!ctx?.enabled) return null;
  const S = ctx.sources || {};
  const ent = [...new Set(ips.map((v) => canonIp(v) || v))].map((v) => ctx.ips?.[v])
    .concat([...new Set(users)].map((v) => ctx.users?.[v])).filter(Boolean);
  const out = { looked: ent.length > 0, nb: null, open: null, unknown: null, risk: null, ta: null, ti: null, scored: esTi.length > 0 };
  if (!ent.length) return out;
  const sum = (f) => ent.reduce((a, e) => a + (f(e) || 0), 0);
  if (usableSrc(S.notables)) {
    // one notable naming several of the values (src = the IP, user = the UPN) counts once:
    // de-duplicated by its identity (event id, else time and rule); the notables past a
    // value's KEYS_MAX identities are added as they are
    const seen = new Map();
    let nb = 0, open = 0, unknown = 0;
    for (const e of ent) {
      const keys = Array.isArray(e.nb?.keys) ? e.nb.keys : null;
      if (!keys) { nb += e.nb?.n || 0; open += e.nb?.open || 0; unknown += e.nb?.unknown || 0; continue; }
      for (const [k, o] of keys) if (!seen.has(k)) seen.set(k, o);
      const rest = Math.max(0, (e.nb.n || 0) - keys.length);
      if (rest) {
        const kOpen = keys.filter(([, o]) => o === 1).length, kUnk = keys.filter(([, o]) => o === -1).length;
        nb += rest; open += Math.max(0, (e.nb.open || 0) - kOpen); unknown += Math.max(0, (e.nb.unknown || 0) - kUnk);
      }
    }
    for (const o of seen.values()) { nb++; if (o === 1) open++; else if (o === -1) unknown++; }
    out.nb = nb; out.open = open; out.unknown = unknown;
    if (ent.some((e) => e.nb?.incomplete)) out.nb_incomplete = true; // a lower bound, maybe 0 of many
  }
  if (usableSrc(S.risk)) out.risk = Math.round(sum((e) => e.risk?.score) * 10) / 10;
  if (usableSrc(S.threat_activity)) out.ta = sum((e) => e.ta?.n);
  if (usableSrc(S.ip_intel)) out.ti = sum((e) => e.ti?.length);
  return out;
}

const usableSrc = (s) => !!s && (s.status === "ok" || s.status === "partial");

// ------------------------------------------------------------------------------ the fetcher

/** {fields, columns} pages -> [{field: value}] */
function rowsOf(pages) {
  const out = [];
  for (const p of pages) {
    const n = p.columns?.[0]?.length || 0;
    for (let i = 0; i < n; i++) {
      const r = {};
      p.fields.forEach((f, j) => { r[typeof f === "string" ? f : f.name] = p.columns[j][i]; });
      out.push(r);
    }
  }
  return out;
}

const content = (j) => (isObj(j?.entry?.[0]?.content) ? j.entry[0].content : {});

export class EsContextFetcher {
  /** client: a SplunkClient (same origin, this app's namespace); user: the Splunk user (compared with owners in SPL only) */
  constructor({ client, user = null, app = "entraprint", now = () => Date.now() / 1000 } = {}) {
    if (!client) throw new Error("EsContextFetcher needs a Splunk client");
    this.client = client;
    this.user = user;
    this.app = app;
    this.now = now;
    this.probed = null;
  }

  async get(path, signal) {
    try {
      return { status: 200, json: await this.client.request(`${this.client.base}${path}`, { params: { output_mode: "json" }, signal }) };
    } catch (e) {
      if (e instanceof SplunkError && [403, 404].includes(e.status)) return { status: e.status, json: null };
      throw e;
    }
  }

  /** One search, to completion: its rows (a SplunkError on failure) */
  async rows(spl, { earliest = "", latest = "", signal } = {}) {
    const pages = [];
    const r = await this.client.run(spl, { earliest, latest, signal, onPage: (p) => pages.push(p) });
    return { rows: rowsOf(pages), warnings: r.warnings || [] };
  }

  /** What the role can read. {at, es, plan, indexes, intel, sources: {name: {available, reason}}} */
  async probe({ force = false, signal } = {}) {
    if (!force && this.probed && this.now() - this.probed.at < PROBE_TTL_S) return this.probed;
    const out = { at: this.now(), es: { present: false, version: null }, plan: "raw", macro: "missing", indexes: {}, intel: null, sources: {} };
    const p1 = await this.get(PROBE.es, signal);
    if (p1.status === 200) out.es = { present: true, version: typeof content(p1.json).version === "string" ? clean(content(p1.json).version, 20) : null };
    // the notable macro chain: names followed, definitions matched and dropped
    const chain = [];
    let r = await this.get(PROBE.macro(this.app, "notable"), signal);
    out.macro = r.status === 200 ? "readable" : r.status === 403 ? "unreadable" : "missing";
    if (r.status === 200) {
      chain.push(typeof content(r.json).definition === "string" ? content(r.json).definition : "");
      for (let d = 0; d < MACRO_DEPTH; d++) {
        const next = macroNext(chain[chain.length - 1]);
        if (!next) break;
        r = await this.get(PROBE.macro(this.app, next), signal);
        if (r.status !== 200) break;
        chain.push(typeof content(r.json).definition === "string" ? content(r.json).definition : "");
      }
      out.plan = macroPlan(chain);
    }
    chain.length = 0;
    try {
      const { rows } = await this.rows(PROBE.indexes, { signal });
      for (const x of ["notable", "risk", "threat_activity"]) out.indexes[x] = rows.some((row) => row.index === x);
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      out.indexesReason = classify(e);
    }
    const p3 = await this.get(PROBE.intel(this.app), signal);
    if (p3.status === 200) {
      const c = content(p3.json);
      out.intel = { defined: true, match_type: c.match_type ? clean(String(c.match_type), 64) : null };
      try { await this.rows(PROBE.intelRead, { signal }); out.intel.readable = true; } catch (e) {
        if (e?.name === "AbortError") throw e;
        out.intel.readable = false; out.intel.reason = classify(e);
      }
    } else out.intel = { defined: false, readable: false, reason: p3.status === 403 ? "no_access" : "no_lookup" };
    const idx = (x) => (out.indexesReason ? { available: false, reason: out.indexesReason } : out.indexes[x] ? { available: true } : { available: false, reason: "no_index" });
    out.sources = {
      notables: idx("notable"), risk: idx("risk"), threat_activity: idx("threat_activity"),
      ip_intel: out.intel.readable ? { available: true } : { available: false, reason: out.intel.reason || "no_lookup" },
    };
    this.probed = out;
    return out;
  }

  /**
   * Look IPs and users up in every source the settings turn on and the probe found readable,
   * in chunks. -> {at, sources: {name: {status, reason?, cut?}}, ips: {ip: {nb, risk, ta, ti}}, users: {u: {nb, risk}}}
   * status: ok | partial (rows cut or warnings) | not_available | off | error.
   */
  async lookup({ ips = [], users = [], settings = DEFAULTS, signal } = {}) {
    const s = normSettings(settings);
    ips = [...new Set(ips.map(canonIp).filter((x) => x && isGlobal(x)))];
    users = [...new Set(users.filter((u) => typeof u === "string" && USER_RE.test(u)))];
    const probe = await this.probe({ signal });
    const res = { at: this.now(), lookback_days: s.lookback_days, plan: probe.plan, es: probe.es, sources: {}, ips: {}, users: {} };
    for (const v of ips) res.ips[v] = {};
    for (const v of users) res.users[v] = {};
    const earliest = `-${checkInt(s.lookback_days)}d@d`;
    const want = { notables: s.notables, risk: s.risk, threat_activity: s.threat_activity, ip_intel: s.ti_mode !== "off" };
    const chunks = (arr) => { const out = []; for (let i = 0; i < arr.length; i += s.chunk) out.push(arr.slice(i, i + s.chunk)); return out; };
    const run = async (name, fn) => {
      if (!want[name]) { res.sources[name] = { status: "off", reason: "off" }; return; }
      if (!probe.sources[name]?.available) { res.sources[name] = { status: "not_available", reason: probe.sources[name]?.reason || "error" }; return; }
      const st = { status: "ok", cut: 0, warnings: 0 };
      try { await fn(st); } catch (e) {
        if (e?.name === "AbortError") throw e;
        res.sources[name] = { status: "error", reason: classify(e) };
        return;
      }
      if (st.cut || st.warnings) st.status = "partial";
      res.sources[name] = st;
    };
    const merge = (into, key, byValue) => { for (const [v, x] of Object.entries(byValue)) if (into[v]) into[v][key] = x; };
    await run("notables", async (st) => {
      for (const part of [...chunks(ips).map((c) => ({ ips: c })), ...chunks(users).map((c) => ({ users: c }))]) {
        const { rows, warnings } = await this.rows(notablesSpl(probe.plan, { ...part, splunkUser: this.user }), { earliest, latest: "now", signal });
        const cut = rows.length > ROWS_MAX;
        if (cut) { st.cut++; rows.length = ROWS_MAX; }
        st.warnings += warnings.length;
        const asked = [...(part.ips || []), ...(part.users || [])];
        const by = notablesByValue(rows, asked, probe.plan);
        for (const v of asked) {
          by[v] ||= { n: 0, open: 0, closed: 0, unknown: 0, last: null, urgency: 0, items: [], keys: [] };
          // the newest ROWS_MAX rows of the chunk were kept: one noisy value can hide every other
          // one, so no value of a cut chunk has a known count ("never 0 for unknown")
          if (cut) by[v].incomplete = true;
        }
        merge(res.ips, "nb", by); merge(res.users, "nb", by);
      }
      st.status_known = probe.plan !== "raw";
    });
    await run("risk", async (st) => {
      for (const part of [...chunks(ips).map((c) => ({ ips: c })), ...chunks(users).map((c) => ({ users: c }))]) {
        const { rows, warnings } = await this.rows(riskSpl(part), { earliest, latest: "now", signal });
        if (rows.length > ROWS_MAX) { st.cut++; rows.length = ROWS_MAX; }
        st.warnings += warnings.length;
        const asked = [...(part.ips || []), ...(part.users || [])];
        const by = riskByValue(rows, asked);
        for (const v of asked) by[v] ||= { score: 0, n: 0, last: null, rules: [], rules_n: 0 };
        merge(res.ips, "risk", by); merge(res.users, "risk", by);
      }
    });
    await run("threat_activity", async (st) => {
      for (const c of chunks(ips)) {
        const { rows, warnings } = await this.rows(threatActivitySpl({ ips: c }), { earliest, latest: "now", signal });
        if (rows.length > ROWS_MAX) { st.cut++; rows.length = ROWS_MAX; }
        st.warnings += warnings.length;
        const by = activityByValue(rows, c);
        for (const v of c) by[v] ||= { n: 0, last: null, collections: [] };
        merge(res.ips, "ta", by);
      }
    });
    await run("ip_intel", async (st) => {
      const ranges = await this.ranges(signal);
      if (ranges.cut) st.cut++;
      for (const c of chunks(ips)) {
        const { rows } = await this.rows(intelExactSpl(c), { signal });
        if (rows.length > ROWS_MAX) { st.cut++; rows.length = ROWS_MAX; }
        const by = intelByValue(rows, ranges.rows, c);
        for (const v of c) by[v] ||= [];
        merge(res.ips, "ti", by);
      }
    });
    return res;
  }

  /** ip_intel range rows (cached with the probe) */
  async ranges(signal) {
    if (this.probed?.ranges && this.now() - this.probed.ranges.at < PROBE_TTL_S) return this.probed.ranges;
    const { rows } = await this.rows(intelRangesSpl(), { signal });
    const out = { at: this.now(), cut: rows.length > RANGES_MAX, rows: rows.slice(0, RANGES_MAX) };
    if (this.probed) this.probed.ranges = out;
    return out;
  }

  /**
   * The pre-pass: the ip_intel feed for the window's IPs ([[ip, count], ...] from
   * `| entraprintstate action=ips`). -> guardFeed(...) plus {status, reason}
   */
  async feed({ window = [], settings = DEFAULTS, signal } = {}) {
    const s = normSettings(settings);
    const probe = await this.probe({ signal });
    if (!probe.sources.ip_intel?.available) return { status: "not_available", reason: probe.sources.ip_intel?.reason || "no_lookup", entries: [] };
    const ips = [...new Set(window.map((w) => canonIp(Array.isArray(w) ? w[0] : w)).filter((x) => x && isGlobal(x)))];
    const exact = [];
    let cut = 0;
    for (let i = 0; i < ips.length; i += 250) {
      const { rows } = await this.rows(intelExactSpl(ips.slice(i, i + 250)), { signal });
      if (rows.length > ROWS_MAX) { cut++; rows.length = ROWS_MAX; }
      exact.push(...rows);
    }
    const ranges = await this.ranges(signal);
    const g = guardFeed(ips.map((x) => [x, 1]), exact, ranges.rows, { min_weight: s.ti_min_weight, rangesCut: ranges.cut });
    return { status: cut || ranges.cut ? "partial" : "ok", exact_cut: cut, ...g };
  }
}
