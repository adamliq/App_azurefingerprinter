// The header search box: looks a query up in the run that is open in the page. It computes
// nothing new and needs no engine, so it works the same in Splunk and in the static demo.
//
//   checkSearch(text)          {ok, kind: "ip"|"cidr"|"text", net?, message?}
//   lookup(run, text)          the sessions that match, why, and (for an address) its neighbourhood;
//                              `incomplete`: sessions whose capped index may hide a match
//   rawSearch(found, base)     {spl, earliest, latest} for Splunk Search, or null
//   threatIpRows(run, check)   the Threat IPs rows (run.x.ips) the query finds (lookup's threatIps)
//
// What a session offers to the search: its identity (UPN or sp:<id>), display name, session id,
// and its `lookup` entry (entraprint/lookup.py: every IP, application name and app id, and a
// user's object id), falling back on the top sign-in edges for runs made before that existed.
import { findArchetypes, findCampaigns } from "./crosslinks.js";
import { findVaults } from "./keyvault.js";
import { findAccounts } from "./storage.js";
import { inCidr, MESSAGES, neighbourhood, normIp, parseCidr, SEARCH_MIN_PREFIX, MIN_PREFIX } from "./target.js";

export const MAX_ROWS = 500;
const SEARCH_MESSAGES = { ...MESSAGES, too_broad: "too broad to search: a range must be /8 or narrower (IPv4) or /32 or narrower (IPv6)" };

/** Is it an address or range (strict grammar, with search's wider minimum prefix) or free text? */
export function checkSearch(text) {
  const q = String(text ?? "").trim();
  if (!q) return { ok: false, message: "Type an IP address, a CIDR range, an identity, an id, a session or an application" };
  // looks like an address: digits and dots with three dots, or hex and colons with two colons
  const looksIp = /^[0-9./]+$/.test(q) ? (q.split("/")[0].match(/\./g) || []).length === 3 : /^[0-9A-Fa-f:./]+$/.test(q) && (q.match(/:/g) || []).length >= 2;
  if (looksIp) {
    const { net, error } = parseCidr(q, SEARCH_MIN_PREFIX);
    if (error) return { ok: false, message: `${q}: ${SEARCH_MESSAGES[error]}` };
    const host = net.prefix === (net.version === 4 ? 32 : 128);
    return { ok: true, kind: host ? "ip" : "cidr", net, query: host ? net.text.replace(/\/\d+$/, "") : net.text };
  }
  if (q.length < 2) return { ok: false, message: "Type at least 2 characters" };
  return { ok: true, kind: "text", query: q };
}

/** can the IP scan take it as its target (IPv4 /16, IPv6 /48 or narrower)? */
export const scannable = (c) => c.ok && c.kind !== "text" && c.net.prefix >= MIN_PREFIX[c.net.version];

// the indexed addresses plus the top sign-in edges' (the edges also cover runs made before the
// index existed, and a capped index's omitted addresses when they are among the top edges)
// (and a storage session's busiest addresses, its "storage" entry: storage-only sessions have no sign-in edge)
const ipsOf = (r) => [...new Set([...(r.lookup?.ips || []), ...(r.edges || []).filter((e) => e.ip).map((e) => normIp(e.ip) || e.ip),
  ...Object.keys(r.storage?.ips || {}).map((ip) => normIp(ip) || ip)])];

/** did the session's index drop values (over a cap) that this kind of query looks at? Such a session
 * may match on an omitted value: the page says the result can be incomplete. */
// A storage session's entry shows its 16 busiest addresses (ip_count: how many it had): an index from before the
// engine added the storage addresses (no st_ips) cannot be complete for an address search past those
const stIpsCapped = (r) => !!r.storage && r.lookup?.st_ips === undefined && (r.storage.ip_count || 0) > Object.keys(r.storage.ips || {}).length;
export const capped = (r, kind) => (kind === "text" ? (r.lookup?.apps_more || 0) + (r.lookup?.app_ids_more || 0) + (r.lookup?.kv_vaults_more || 0) + (r.lookup?.kv_objects_more || 0) + (r.lookup?.st_accounts_more || 0) + (r.lookup?.st_containers_more || 0) + (r.lookup?.st_objects_more || 0) + (r.lookup?.st_credentials_more || 0) > 0
  : (r.lookup?.ips_more || 0) > 0 || stIpsCapped(r));

/** sign-ins and failures from the matching addresses, from the session's edges (the top 25) */
function fromEdges(r, match) {
  let signIns = 0, failed = 0;
  for (const e of r.edges || []) if (e.ip && match(e.ip)) { signIns += e.sign_ins || 0; failed += e.failed || 0; }
  return { signIns, failed };
}

function textWhy(r, needle) {
  const has = (v) => v && String(v).toLowerCase().includes(needle);
  const why = [];
  const ent = r.entity || "";
  if (has(ent)) why.push(ent.startsWith("sp:") ? "service principal id" : ent.startsWith("probe:") ? "source" : "UPN");
  if (has(r.display) && r.display !== r.entity) why.push("display name");
  if (has(r.session_id) && !why.length) why.push("session id");
  if ((r.lookup?.object_ids || []).some(has)) why.push("object id");
  if ((r.lookup?.app_ids || []).some(has)) why.push("app id");
  const apps = r.lookup?.apps?.length ? r.lookup.apps : (r.edges || []).map((e) => e.app);
  if (apps.some(has)) why.push("application");
  if ((r.edges || []).some((e) => has(e.resource))) why.push("resource");
  if (ipsOf(r).some(has)) why.push("IP");
  // Azure Key Vault: a vault the session called or changed (lookup.py's kv_vaults, a lookup index's
  // "vaults" when it has one, else the row's "keyvault" entry) and the objects it used ("vault/kind/name",
  // the name an "h:" hash with kv_hash_names)
  if ([...(r.lookup?.kv_vaults || []), ...(r.lookup?.vaults || []), ...Object.keys(r.keyvault?.vaults || {}), ...(r.keyvault?.changes || []).map((c) => c.vault)].some(has)) why.push("key vault");
  if ((r.lookup?.kv_objects || []).some(has)) why.push("Key Vault object");
  // Azure Storage (lookup.py's st_* keys, else the row's "storage" entry): an account, a container
  // ("account/container"), a sample object path and the 8-hex hash of a key or SAS the session used
  if ([...(r.lookup?.st_accounts || []), ...Object.keys(r.storage?.accounts || {}), ...(r.storage?.changes || []).map((c) => c.account)].some(has)) why.push("storage account");
  if ([...(r.lookup?.st_containers || []), ...Object.keys(r.storage?.containers || {})].some(has)) why.push("storage container");
  if ((r.lookup?.st_objects || []).some(has)) why.push("storage object");
  if ((r.lookup?.st_credentials || []).some(has)) why.push("storage key or SAS hash");
  // a campaign or archetype id, typed whole (campaigns.py, archetypes.py): its sessions
  if (r.campaign && String(r.campaign).toLowerCase() === needle) why.push("campaign");
  if (r.archetype?.id && String(r.archetype.id).toLowerCase() === needle) why.push("archetype");
  return why;
}

const verdicts = (rows) => rows.reduce((m, x) => { const v = x.r.analysis?.verdict || "unscored"; m[v] = (m[v] || 0) + 1; return m; }, {});

/**
 * The run's sessions that match the query, most risky first:
 * {query, kind, cidr, rows: [{r, why, ips, signIns, failed}], total, identities, verdicts,
 *  addresses: [{ip, sessions, identities, signIns, failed}], neighbours: {cidr, rows, total} | null}
 */
export function lookup(run, text) {
  const c = checkSearch(text);
  if (!c.ok) return { error: c.message };
  const results = run?.results || [];
  let rows = [], neighbours = null, addresses = [];
  const order = (a, b) => (b.r.analysis?.risk_score ?? 0) - (a.r.analysis?.risk_score ?? 0) || b.r.types.length - a.r.types.length || a.r.start - b.r.start;
  if (c.kind === "text") {
    const needle = c.query.toLowerCase();
    for (const r of results) {
      const why = textWhy(r, needle);
      if (why.length) rows.push({ r, why, ips: [], signIns: null, failed: null });
    }
  } else {
    const match = (ip) => inCidr(c.net, ip);
    const per = new Map();
    for (const r of results) {
      const ips = ipsOf(r).filter(match);
      if (!ips.length) continue;
      const fe = fromEdges(r, match);
      rows.push({ r, why: [c.kind === "ip" ? "IP" : "IP in range"], ips, ...fe });
      for (const ip of ips) {
        const a = per.get(ip) || { ip, sessions: 0, ids: new Set(), signIns: 0, failed: 0, risk: 0 };
        a.sessions++; a.ids.add(r.entity);
        const f1 = fromEdges(r, (x) => normIp(x) === ip);
        a.signIns += f1.signIns; a.failed += f1.failed;
        a.risk = Math.max(a.risk, r.analysis?.risk_score ?? 0);
        per.set(ip, a);
      }
    }
    addresses = [...per.values()].map(({ ids, ...a }) => ({ ...a, identities: ids.size })).sort((a, b) => b.risk - a.risk || b.sessions - a.sessions || (a.ip < b.ip ? -1 : 1));
    if (c.kind === "ip") {
      // the rest of the same /24 (/64): neighbours of an attacker's address often belong to it
      const nb = neighbourhood(c.query);
      const seen = new Set(rows.map((x) => x.r.session_id));
      const nrows = [];
      for (const r of results) {
        if (seen.has(r.session_id)) continue;
        const ips = ipsOf(r).filter((ip) => inCidr(nb, ip));
        if (ips.length) nrows.push({ r, why: ["same /" + nb.prefix], ips, ...fromEdges(r, (ip) => inCidr(nb, ip)) });
      }
      nrows.sort(order);
      neighbours = { cidr: nb.text, total: nrows.length, rows: nrows.slice(0, MAX_ROWS) };
    }
  }
  rows.sort(order);
  const hit = new Set(rows.map((x) => x.r.session_id));
  // sessions that did not match but whose index is capped: they may hold the query among the omitted values
  const incomplete = results.filter((r) => !hit.has(r.session_id) && capped(r, c.kind)).length;
  return {
    query: c.query, kind: c.kind, check: c, total: rows.length, rows: rows.slice(0, MAX_ROWS),
    // identities as Campaigns and Threat IPs count them: a probe ("probe:…", sign-in attempts
    // from a network for names that do not exist) is counted apart
    identities: new Set(rows.filter((x) => !isProbe(x.r)).map((x) => x.r.entity)).size,
    probes: new Set(rows.filter((x) => isProbe(x.r)).map((x) => x.r.entity)).size, verdicts: verdicts(rows),
    anomalies: rows.filter((x) => x.r.types.length).length, addresses, neighbours, incomplete,
    threatIps: threatIpRows(run, c),
    campaigns: findCampaigns(run, c), archetypes: findArchetypes(run, c), vaults: findVaults(run, c), accounts: findAccounts(run, c),
  };
}

/**
 * The run's Threat IPs rows (run.x.ips, entraprint/ipstats.py) a query finds: an address or range,
 * the rows inside it; text, the rows whose identities match it (an identity's IPs). Riskiest first,
 * at most MAX_THREAT_IPS; `more` counts the rest.
 */
export const MAX_THREAT_IPS = 20;
export function threatIpRows(run, c) {
  const all = run?.x?.ips?.rows || [];
  if (!all.length || !c?.ok) return { rows: [], more: 0 };
  const needle = c.kind === "text" ? c.query.toLowerCase() : "";
  const hit = all.filter((r) => (c.kind === "text"
    ? (r.identity_list || []).some((i) => String(i[0] || "").toLowerCase().includes(needle) || String(i[1] || "").toLowerCase().includes(needle))
    : inCidr(c.net, r.ip)));
  hit.sort((a, b) => b.threat_risk - a.threat_risk || b.sign_ins - a.sign_ins || (a.ip < b.ip ? -1 : 1));
  return { rows: hit.slice(0, MAX_THREAT_IPS), more: Math.max(0, hit.length - MAX_THREAT_IPS) };
}

const isProbe = (r) => r.kind === "probe" || String(r.entity || "").startsWith("probe:");

const q = (v) => `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

/**
 * Splunk Search for the raw events behind a lookup: an address, its quoted text; a range, its
 * raw-term prefix (TERM(a.b.c.*)) then cidrmatch; text, the matched identities (up to 20).
 * The time span covers the matched sessions, with 5 minutes either side.
 */
export function rawSearch(found, baseSearch) {
  if (!found || found.error || !found.rows.length) return null;
  const base = baseSearch.trim().replace(/^search\s+/, "");
  const rs = found.rows.map((x) => x.r);
  const earliest = Math.floor(Math.min(...rs.map((r) => r.start))) - 300;
  const latest = Math.ceil(Math.max(...rs.map((r) => r.end || r.start))) + 300;
  let spl;
  const c = found.check;
  if (c.kind === "ip") spl = `${base} ${q(c.query)}`;
  else if (c.kind === "cidr") {
    const [addr] = c.net.text.split("/");
    const term = c.net.version === 4 ? ` TERM(${addr.split(".").slice(0, c.net.prefix >= 24 ? 3 : c.net.prefix >= 16 ? 2 : 1).join(".")}.*)` : "";
    spl = `${base}${term} | spath output=ip path=properties.ipAddress | spath output=cip path=callerIpAddress | eval ip=coalesce(ip, cip) | where cidrmatch(${q(c.net.text)}, ip)`;
  } else {
    const ids = [...new Set(rs.map((r) => (r.entity.startsWith("sp:") ? r.entity.slice(3) : r.entity)).filter((e) => !e.startsWith("probe:")))];
    if (!ids.length || ids.length > 20) return null;
    spl = `${base} (${ids.map(q).join(" OR ")})`;
  }
  return { spl, earliest, latest };
}
