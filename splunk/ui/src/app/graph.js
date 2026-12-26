// Identity -> session -> network / application graph for the network view, built on
// the page from the last detection run (each session carries its top edges).
// Adapted from fortiprint's host -> session -> peer graph.
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import noverlap from "graphology-layout-noverlap";
import { normIp } from "./target.js";
import { sessionAccounts } from "./storage.js";

const sessionKey = (sid) => `s:${sid}`;
const idKey = (e) => `i:${e}`;
const ipKey = (ip) => `n:${ip}`;
const appKey = (a) => `a:${a}`;
const vaultKey = (v) => `v:${v}`;
const accountKey = (a) => `sa:${a}`;
export const sessionLabel = (sid) => sid.slice(sid.lastIndexOf("@") + 1);

export const NO_FILTER = { type: "any", kinds: [], verdicts: [], minRisk: 0, signal: "", text: "", failedOnly: false, from: null, to: null,
  showIps: true, showApps: true, minShared: 1,
  campaign: "", // campaign: "Show in graph" on a campaign keeps its member sessions (entraprint/campaigns.py)
  intent: "" }; // the session's class intent (classify.py), "" for any
// archetypes (entraprint/archetypes.py): an archetype id ("A03", "N1") keeps the sessions placed in it
NO_FILTER.archetype = "";
// known patterns (patternrun.py): only sessions whose best known-pattern match is an attack-family pattern
NO_FILTER.patternMatched = false;
// Azure Key Vault (keyvault.py, kvreport.py): "" any session, "activity" sessions with Key Vault requests or
// Activity Log changes, "signals" sessions with a Key Vault signal; showVaults draws the vaults as nodes
// (off by default: a graph without it is the graph of a run without Key Vault)
NO_FILTER.keyvault = "";
NO_FILTER.showVaults = false;
// one vault by its exact name (the vault drawer's "Show in graph"): the sessions that called or changed it
NO_FILTER.vault = "";
/** a session's Key Vault vaults (its "keyvault" entry: requests and Activity Log changes) */
export const sessionVaults = (r) => {
  const kv = r.keyvault;
  if (!kv) return [];
  const out = new Map();
  for (const [v, x] of Object.entries(kv.vaults || {})) if (v) out.set(v, { n: x.n || 0, ok: x.ok || 0, changes: 0 });
  for (const c of kv.changes || []) if (c.vault) { const x = out.get(c.vault) || { n: 0, ok: 0, changes: 0 }; x.changes++; out.set(c.vault, x); }
  return [...out.entries()];
};
// Azure Storage (storage.py, streport.py): the same three choices as Key Vault; showAccounts draws the storage
// accounts as nodes (off by default: a graph without it is the graph of a run without Storage); stAccount keeps
// the sessions that used or changed one account (the account drawer's "Show in graph")
NO_FILTER.storage = "";
NO_FILTER.showAccounts = false;
NO_FILTER.stAccount = "";
export { sessionAccounts };
const hasStSignal = (r) => (r.signal_kinds || (r.signals || []).map((x) => x.kind)).some((k) => String(k).startsWith("st_"));
const hasKvSignal = (r) => (r.signal_kinds || (r.signals || []).map((x) => x.kind)).some((k) => String(k).startsWith("kv_"));
/** campaign "*": the members of any campaign (the "Campaign members" preset); an id: the members of that one */
export const ANY_CAMPAIGN = "*";
/** a session's known-pattern matches that count for the "Known pattern matched" preset: not the benign family */
export const attackPatterns = (r) => (r.patterns || []).filter((p) => p.family !== "benign");

/** true when f narrows nothing */
export const filterIsEmpty = (f) => !f || Object.entries(NO_FILTER).every(([k, v]) => JSON.stringify(f[k] ?? v) === JSON.stringify(v));

/**
 * The sessions the graph's filters keep. f: {type: any|anomalous|normal|OUTLIER|CLUSTER, kinds: identity
 * kinds (empty = all), verdicts: heuristic verdicts (empty = all), minRisk, signal (a signal kind), text (a whole IP address, matched exactly, or part of an IP, app, resource, location,
 * network "AS…", identity or session id), failedOnly (a failed sign-in), from / to (session start, epoch s)}
 */
export function filterSessions(results, f = NO_FILTER) {
  const text = (f.text || "").trim().toLowerCase();
  // a whole address matches that address only ("192.0.2.1" is not "192.0.2.10"); part of one
  // ("192.0.2.") still matches by substring
  const addr = text ? normIp(text) : null;
  const kinds = new Set(f.kinds || []);
  return results.filter((r) => {
    if (f.type === "anomalous" && !r.types.length) return false;
    if (f.type === "normal" && r.types.length) return false;
    if ((f.type === "OUTLIER" || f.type === "CLUSTER") && !r.types.includes(f.type)) return false;
    if (kinds.size && !kinds.has(r.kind)) return false;
    if (f.verdicts?.length && !f.verdicts.includes(verdictOf(r))) return false;
    if (f.minRisk && riskOf(r) < f.minRisk) return false;
    if (f.intent && r.class?.intent !== f.intent) return false;
    if (f.signal && !(r.signal_kinds || (r.signals || []).map((x) => x.kind)).includes(f.signal)) return false;
    if (f.failedOnly && !(r.edges || []).some((e) => e.failed > 0)) return false;
    if (f.from != null && r.start < f.from) return false;
    if (f.to != null && r.start > f.to) return false;
    if (f.campaign && (f.campaign === ANY_CAMPAIGN ? !r.campaign : r.campaign !== f.campaign)) return false; // campaigns.py: the members of one (or any) campaign
    if (f.patternMatched && !attackPatterns(r).length) return false;
    if (f.archetype && r.archetype?.id !== f.archetype) return false;
    if (f.keyvault === "activity" && !r.keyvault) return false;
    if (f.keyvault === "signals" && !hasKvSignal(r)) return false;
    if (f.vault && !sessionVaults(r).some(([v]) => v === f.vault)) return false;
    if (f.storage === "activity" && !r.storage) return false;
    if (f.storage === "signals" && !hasStSignal(r)) return false;
    if (f.stAccount && !sessionAccounts(r).some(([a]) => a === f.stAccount)) return false;
    if (addr) {
      if (!(r.edges || []).some((e) => e.ip && normIp(e.ip) === addr)) return false;
    } else if (text) {
      const hay = [r.entity, r.display, r.session_id, ...(r.edges || []).flatMap((e) => [e.ip, e.app, e.resource, e.location, e.client, e.asn ? `as${e.asn}` : ""]),
        ...sessionVaults(r).map(([v]) => v), ...sessionAccounts(r).map(([a]) => a)];
      if (!hay.some((x) => x && String(x).toLowerCase().includes(text))) return false;
    }
    return true;
  });
}

/** A session's heuristic verdict and risk; a normal session (no analysis) is benign with risk 0, everywhere (filter, counts, table). */
export const verdictOf = (r) => r.analysis?.verdict ?? r.verdict ?? "benign";
export const riskOf = (r) => r.risk ?? r.analysis?.risk_score ?? 0;

/** The sessions a scope draws before any filter: anomalous identities (with their normal sessions for contrast), all, or one identity. */
export function scopeSessions(run, scope = "anomalies", entity = null) {
  if (scope === "anomalies") {
    const ids = new Set(run.results.filter((r) => r.types.length).map((r) => r.entity));
    return run.results.filter((r) => ids.has(r.entity));
  }
  if (scope === "entity" && entity) return run.results.filter((r) => r.entity === entity);
  return run.results;
}

/**
 * run: {results: [{session_id, entity, display, nn_score, types, cluster, signal_kinds, edges}]}
 * opts: {scope: "anomalies"|"all"|"entity", entity, maxSessions, filter, prefer}. prefer (Dim mode): a filter whose
 * matching sessions are drawn first when maxSessions cuts the scope, so the highlighted part is not the part left out.
 */
export function buildGraph(run, { scope = "anomalies", entity = null, maxSessions = 3000, includeSimilarity = true, filter = null, prefer = null } = {}) {
  const f = { ...NO_FILTER, ...(filter || {}) };
  let picked = scopeSessions(run, scope, entity);
  const inScope = picked.length;
  picked = filterSessions(picked, f);
  const matched = picked.length;
  const dropped = Math.max(0, picked.length - maxSessions);
  if (dropped) {
    const first = prefer && !filterIsEmpty(prefer) ? new Set(filterSessions(picked, { ...NO_FILTER, ...prefer }).map((r) => r.session_id)) : null;
    const pref = (r) => (first && first.has(r.session_id) ? 1 : 0);
    picked = [...picked].sort((a, b) => (pref(b) - pref(a)) || (b.types.length - a.types.length) || (a.nn_score - b.nn_score)).slice(0, maxSessions);
  }
  const nodes = new Map(), edges = [];
  const addNode = (key, attrs) => { if (!nodes.has(key)) nodes.set(key, { key, ...attrs }); return nodes.get(key); };
  for (const r of picked) {
    const h = addNode(idKey(r.entity), { kind: "identity", label: r.display || r.entity, entity: r.entity, identityKind: r.kind, sessions: 0, anomalous: false });
    h.sessions++;
    if (r.types.length) h.anomalous = true;
    const signIns = (r.edges || []).reduce((s, e) => s + (e.sign_ins || 0), 0);
    addNode(sessionKey(r.session_id), {
      kind: "session", label: sessionLabel(r.session_id), session_id: r.session_id, entity: r.entity, display: r.display,
      nn_score: r.nn_score, types: r.types, cluster: r.cluster?.id || r.cluster || null, signals: r.signal_kinds, signIns,
      identityKind: r.kind, verdict: verdictOf(r), risk: riskOf(r), start: r.start ?? null,
    });
    edges.push({ source: idKey(r.entity), target: sessionKey(r.session_id), kind: "owns", weight: 1 });
    const perIp = new Map(), perApp = new Map();
    for (const e of r.edges || []) {
      const add = (m, k, extra) => {
        let p = m.get(k);
        if (!p) { p = { signIns: 0, failed: 0, succeeded: 0, via: new Set(), ...extra }; m.set(k, p); }
        p.signIns += e.sign_ins || 0; p.failed += e.failed || 0; p.succeeded += e.succeeded || 0;
        return p;
      };
      if (e.ip && f.showIps) add(perIp, e.ip, { asn: e.asn, location: e.location }).via.add(e.app || e.resource || "");
      const app = e.app || e.resource;
      if (app && f.showApps) add(perApp, app, {}).via.add(e.resource || "");
    }
    for (const [ip, p] of perIp) {
      const n = addNode(ipKey(ip), { kind: "ip", label: ip, ip, asn: p.asn, location: p.location, fanIn: 0, identities: new Set() });
      n.fanIn++; n.identities.add(r.entity);
      edges.push({ source: sessionKey(r.session_id), target: ipKey(ip), kind: "flow", signIns: p.signIns, failed: p.failed, succeeded: p.succeeded,
                   via: [...p.via].filter(Boolean).slice(0, 8), weight: Math.log10(10 + p.signIns) });
    }
    for (const [app, p] of perApp) {
      const n = addNode(appKey(app), { kind: "app", label: app, app, fanIn: 0, identities: new Set() });
      n.fanIn++; n.identities.add(r.entity);
      edges.push({ source: sessionKey(r.session_id), target: appKey(app), kind: "flow", signIns: p.signIns, failed: p.failed, succeeded: p.succeeded,
                   via: [...p.via].filter(Boolean).slice(0, 8), weight: Math.log10(10 + p.signIns) });
    }
    if (f.showVaults) {
      // Key Vault: the vaults the session called (requests, with how many failed) or changed (Activity Log)
      for (const [v, x] of sessionVaults(r)) {
        const n = addNode(vaultKey(v), { kind: "vault", label: v, vault: v, fanIn: 0, identities: new Set(), requests: 0 });
        n.fanIn++; n.identities.add(r.entity); n.requests += x.n;
        edges.push({ source: sessionKey(r.session_id), target: vaultKey(v), kind: "kv", requests: x.n, failed: Math.max(0, x.n - x.ok), changes: x.changes,
                     weight: Math.log10(10 + x.n + x.changes) });
      }
    }
  }
  if (f.showAccounts) {
    // Azure Storage: the accounts each session called (requests, with how many failed) or changed (Activity Log)
    for (const r of picked) {
      for (const [a, x] of sessionAccounts(r)) {
        const n = addNode(accountKey(a), { kind: "account", label: a, account: a, fanIn: 0, identities: new Set(), requests: 0 });
        n.fanIn++; n.identities.add(r.entity); n.requests += x.n;
        edges.push({ source: sessionKey(r.session_id), target: accountKey(a), kind: "st", requests: x.n, failed: x.ok === null ? null : Math.max(0, x.n - x.ok), changes: x.changes,
                     weight: Math.log10(10 + x.n + x.changes) });
      }
    }
  }
  if (includeSimilarity) {
    // cluster members are linked to each other so a campaign across identities is visible
    const byCluster = new Map();
    for (const r of picked) {
      const c = r.cluster?.id || (typeof r.cluster === "string" ? r.cluster : null);
      if (c) { if (!byCluster.has(c)) byCluster.set(c, []); byCluster.get(c).push(r.session_id); }
    }
    for (const [cid, sids] of byCluster) {
      for (let i = 0; i < sids.length; i++) for (let j = i + 1; j < sids.length; j++) {
        edges.push({ source: sessionKey(sids[i]), target: sessionKey(sids[j]), kind: "similar", cluster: cid, weight: 2 });
      }
    }
  }
  let out = [...nodes.values()].map((n) => (n.identities ? { ...n, identities: n.identities.size } : n));
  let kept = edges;
  if (f.minShared > 1) {
    // only the IPs and apps several identities share: common infrastructure, or a campaign's
    const gone = new Set(out.filter((n) => (n.kind === "ip" || n.kind === "app" || n.kind === "vault" || n.kind === "account") && n.identities < f.minShared).map((n) => n.key));
    out = out.filter((n) => !gone.has(n.key));
    kept = edges.filter((e) => !gone.has(e.target));
  }
  return { nodes: out, edges: kept, dropped, sessions: picked.length, matched, inScope };
}

const COL = { identity: 0, session: 1, ip: 2, app: 3, vault: 4, account: 5 };

/** Deterministic layout: identities | sessions | IPs | applications | key vaults | storage accounts in columns. */
export function columnsLayout(data) {
  const cols = { identity: [], session: [], ip: [], app: [], vault: [], account: [] };
  for (const n of data.nodes) cols[n.kind].push(n);
  cols.identity.sort((a, b) => (a.label < b.label ? -1 : 1));
  const rank = new Map(cols.identity.map((h, i) => [h.entity, i]));
  cols.session.sort((a, b) => rank.get(a.entity) - rank.get(b.entity) || (a.label < b.label ? -1 : 1));
  const sessRank = new Map(cols.session.map((s, i) => [`s:${s.session_id}`, i]));
  const peerRank = new Map();
  for (const e of data.edges) if (e.kind === "flow" || e.kind === "kv" || e.kind === "st") {
    const r = sessRank.get(e.source);
    if (!peerRank.has(e.target) || r < peerRank.get(e.target)) peerRank.set(e.target, r);
  }
  for (const k of ["ip", "app", "vault", "account"]) cols[k].sort((a, b) => (peerRank.get(a.key) ?? 0) - (peerRank.get(b.key) ?? 0) || (a.label < b.label ? -1 : 1));
  const pos = {};
  const H = Math.max(...Object.values(cols).map((c) => c.length), 1);
  for (const [k, ci] of Object.entries(COL)) {
    const arr = cols[k];
    if (!arr.length) continue;
    arr.forEach((n, i) => { pos[n.key] = [ci * H * 0.5, -((i + 0.5) * H) / arr.length]; });
  }
  return pos;
}

/** ForceAtlas2 + noverlap layout. */
export function forceLayout(data, { iterations = 300, onProgress } = {}) {
  const g = new Graph({ type: "undirected", multi: true });
  let i = 0;
  for (const n of data.nodes) {
    const a = (2 * Math.PI * i++) / Math.max(1, data.nodes.length);
    const r = 10 + Math.min(2, COL[n.kind]) * 20;
    g.addNode(n.key, { x: r * Math.cos(a), y: r * Math.sin(a), size: n.kind === "identity" ? 6 : n.kind === "session" ? 4 : 2 });
  }
  for (const e of data.edges) if (g.hasNode(e.source) && g.hasNode(e.target)) g.addEdge(e.source, e.target, { weight: e.weight || 1 });
  const settings = { ...forceAtlas2.inferSettings(g), barnesHutOptimize: g.order > 1500, gravity: 1.5, scalingRatio: 6 };
  for (let it = 0; it < iterations; it += 50) {
    forceAtlas2.assign(g, { iterations: Math.min(50, iterations - it), settings, getEdgeWeight: "weight" });
    onProgress?.(it + 50, iterations, "ForceAtlas2");
  }
  if (g.order <= 5000) noverlap.assign(g, { maxIterations: 60, settings: { margin: 1, ratio: 1.2 } });
  const pos = {};
  g.forEachNode((k, a) => { pos[k] = [a.x, a.y]; });
  return pos;
}

// ------------------------------------------------------------------ dim mode, presets, counts, table
// (adapted from webprint's graphfilter.js: the filter either hides what it drops (a new layout of the
// matching sessions) or dims it (every node keeps its place; the matching part is highlighted).)

/** The filter keys that shape the drawn graph itself (which node kinds, which IPs / apps); the rest pick sessions. */
export const STRUCT_KEYS = ["showIps", "showApps", "minShared", "showVaults", "showAccounts"];
export const SESSION_KEYS = Object.keys(NO_FILTER).filter((k) => !STRUCT_KEYS.includes(k));
// arrays are sets here (kinds, verdicts): the checkboxes and the presets may list them in another order
const norm = (v) => (Array.isArray(v) ? [...v].sort() : v);
const same = (a, b) => JSON.stringify(norm(a)) === JSON.stringify(norm(b));

/** The filter without its session part: what the graph is drawn with in Dim mode. */
export const structFilter = (f) => ({ ...NO_FILTER, ...Object.fromEntries(STRUCT_KEYS.map((k) => [k, (f || NO_FILTER)[k] ?? NO_FILTER[k]])) });

/** The keys of f that narrow something, in NO_FILTER order ("Filters (n active)"). */
export const activeKeys = (f) => Object.keys(NO_FILTER).filter((k) => !same((f || {})[k] ?? NO_FILTER[k], NO_FILTER[k]));
/** from and to are one time window */
export const activeCount = (f) => { const a = activeKeys(f); return a.length - (a.includes("from") && a.includes("to") ? 1 : 0); };

/** The preset buttons: [key, label, filter patch]; "clear" resets the whole filter. */
export const PRESETS = [
  ["malicious", "Likely malicious", { verdicts: ["likely_malicious"] }],
  ["suspicious", "Suspicious or worse", { verdicts: ["likely_malicious", "suspicious"] }],
  ["anomalous", "Anomalous", { type: "anomalous" }],
  ["cluster", "CLUSTER members", { type: "CLUSTER" }],
  ["failed", "Failed sign-ins", { failedOnly: true }],
  ["workload", "Workload identities", { kinds: ["sp", "mi"] }],
  ["campaign", "Campaign members", { campaign: ANY_CAMPAIGN }],
  ["attack", "Intent: attack", { intent: "attack" }],
  ["pattern", "Known pattern matched", { patternMatched: true }],
  // the sessions with Key Vault requests or changes, with their vaults drawn
  ["keyvault", "Key Vault activity", { keyvault: "activity", showVaults: true }],
  // the sessions with Storage requests or changes, with their storage accounts drawn
  ["storage", "Storage activity", { storage: "activity", showAccounts: true }],
  ["clear", "Clear", null],
];
const presetPatch = (key) => PRESETS.find((p) => p[0] === key)?.[2];

/** Is the preset on: every key it sets has its value (Clear: nothing is filtered). */
export function presetActive(f, key) {
  if (key === "clear") return filterIsEmpty(f);
  const p = presetPatch(key);
  return !!p && Object.entries(p).every(([k, v]) => same((f || {})[k], v));
}

/** Press a preset: on, it sets its keys (the rest of the filter stays); pressed again, those keys go back to "any". */
export function applyPreset(f, key) {
  if (key === "clear") return { ...NO_FILTER };
  const p = presetPatch(key);
  if (!p) return { ...NO_FILTER, ...f };
  if (presetActive(f, key)) return { ...NO_FILTER, ...f, ...Object.fromEntries(Object.keys(p).map((k) => [k, NO_FILTER[k]])) };
  return { ...NO_FILTER, ...f, ...p };
}

/**
 * Per-option counts for the filters panel, over the scope's sessions before any filter:
 * {sessions, type: {any, anomalous, OUTLIER, CLUSTER, normal}, kinds: {user, sp, mi, probe}, verdicts: {...},
 *  signals: [[kind, n]] (most first), failed}
 */
export function filterCounts(sessions) {
  const out = { sessions: sessions.length, type: { any: sessions.length, anomalous: 0, OUTLIER: 0, CLUSTER: 0, normal: 0 }, kinds: {}, verdicts: {}, signals: [], failed: 0, intents: {} };
  const sig = new Map();
  for (const r of sessions) {
    if (r.types.length) out.type.anomalous++; else out.type.normal++;
    for (const t of ["OUTLIER", "CLUSTER"]) if (r.types.includes(t)) out.type[t]++;
    out.kinds[r.kind] = (out.kinds[r.kind] || 0) + 1;
    const v = verdictOf(r);
    out.verdicts[v] = (out.verdicts[v] || 0) + 1;
    for (const k of new Set(r.signal_kinds || (r.signals || []).map((x) => x.kind))) if (k !== "new_identity") sig.set(k, (sig.get(k) || 0) + 1);
    if ((r.edges || []).some((e) => e.failed > 0)) out.failed++;
    if (r.class) out.intents[r.class.intent] = (out.intents[r.class.intent] || 0) + 1;
    if (r.campaign) out.campaigns = (out.campaigns || 0) + 1;
    if (attackPatterns(r).length) out.patternMatched = (out.patternMatched || 0) + 1;
    if (r.keyvault) out.kvActivity = (out.kvActivity || 0) + 1;
    if (hasKvSignal(r)) out.kvSignals = (out.kvSignals || 0) + 1;
    if (r.storage) out.stActivity = (out.stActivity || 0) + 1;
    if (hasStSignal(r)) out.stSignals = (out.stSignals || 0) + 1;
  }
  out.signals = [...sig.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  // archetypes: [[id, label, n, emerging]] (emerging first, then most sessions)
  const arch = new Map();
  for (const r of sessions) {
    const x = r.archetype;
    if (!x?.id) continue;
    const h = arch.get(x.id) || [x.id, x.label, 0, !!x.emerging];
    h[2]++;
    arch.set(x.id, h);
  }
  out.archetypes = [...arch.values()].sort((a, b) => b[3] - a[3] || b[2] - a[2] || (a[0] < b[0] ? -1 : 1));
  return out;
}

/**
 * Dim mode: which drawn nodes and links the filter highlights. A session matches the filter; its
 * identity and the IPs and apps it links to light up with it; a link lights up when both its ends do.
 * results: the run's sessions (the graph's session nodes are looked up by session_id). scoped: the scope's
 * sessions (scopeSessions) - then matched / sessions count the whole scope, as in Hide mode, and notDrawn
 * the matching sessions the max-sessions cap left out; without it they count the drawn sessions.
 * -> {nodes: Set of node keys, edges: Set of edge indexes (into data.edges),
 *     counts: {nodes, nodesTotal, edges, edgesTotal, matched, sessions, matchedDrawn, notDrawn}}
 */
export function graphMatch(data, results, f = NO_FILTER, scoped = null) {
  const ff = { ...NO_FILTER, ...(f || {}) };
  const byId = new Map(results.map((r) => [r.session_id, r]));
  const drawn = data.nodes.filter((n) => n.kind === "session").map((n) => byId.get(n.session_id)).filter(Boolean);
  const ok = new Set(filterSessions(drawn, ff).map((r) => r.session_id));
  const nodes = new Set();
  for (const n of data.nodes) if (n.kind === "session" && ok.has(n.session_id)) nodes.add(n.key);
  for (const e of data.edges) {
    if (e.kind === "owns" && nodes.has(e.target)) nodes.add(e.source);
    else if ((e.kind === "flow" || e.kind === "kv" || e.kind === "st") && nodes.has(e.source)) nodes.add(e.target);
  }
  const edges = new Set();
  data.edges.forEach((e, i) => { if (nodes.has(e.source) && nodes.has(e.target)) edges.add(i); });
  const matched = scoped ? filterSessions(scoped, ff).length : ok.size;
  return { nodes, edges, counts: { nodes: nodes.size, nodesTotal: data.nodes.length, edges: edges.size, edgesTotal: data.edges.length,
    matched, sessions: scoped ? scoped.length : drawn.length, matchedDrawn: ok.size, notDrawn: Math.max(0, matched - ok.size) } };
}

/** The counts of the status line in Hide mode: everything drawn is shown. */
export const hideCounts = (data) => ({ nodes: data.nodes.length, nodesTotal: data.nodes.length, edges: data.edges.length, edgesTotal: data.edges.length,
  matched: data.matched, sessions: data.inScope, matchedDrawn: data.sessions, notDrawn: data.dropped || 0 });

/** Is anything greyed in Dim mode (else the dimmed legend entry and caption line are left out)? */
export const dimsSomething = (counts) => !!counts && (counts.nodes < counts.nodesTotal || counts.edges < counts.edgesTotal);

/**
 * The status line. Dim: "Highlighting N of M nodes and K of L links · X of Y sessions match";
 * Hide: "Showing N nodes and K links · X of Y sessions match" (X, Y: the whole scope in both modes); then
 * what the max-sessions cap left out (dropped: data.dropped; Hide: matching sessions, Dim: any session).
 */
export function statusText(counts, { mode = "hide", dropped = 0, fmt = (n) => Number(n).toLocaleString("en-US") } = {}) {
  if (!counts) return "";
  let s = mode === "dim"
    ? `Highlighting ${fmt(counts.nodes)} of ${fmt(counts.nodesTotal)} nodes and ${fmt(counts.edges)} of ${fmt(counts.edgesTotal)} links`
    : `Showing ${fmt(counts.nodes)} nodes and ${fmt(counts.edges)} links`;
  s += ` · ${fmt(counts.matched)} of ${fmt(counts.sessions)} sessions match`;
  const pl = (n) => `${fmt(n)} ${n === 1 ? "session" : "sessions"}`;
  if (mode === "dim") {
    if (dropped > 0) s += ` · ${pl(dropped)} in scope not drawn (max sessions), ${counts.notDrawn ? `${fmt(counts.notDrawn)} of them matching` : "none of them matching"}`;
  } else if (dropped > 0) s += ` · ${fmt(dropped)} matching ${dropped === 1 ? "session" : "sessions"} not drawn (max sessions)`;
  return s;
}

const KIND_TEXT = { identity: "identity", session: "session", ip: "IP address", app: "app / resource", vault: "key vault", account: "storage account" };
const VERDICT_TEXT = { likely_malicious: "Likely malicious", suspicious: "Suspicious", benign: "Benign" };
const isoUtc = (t) => (Number.isFinite(t) ? `${new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ")}` : "");
const sessionType = (n) => (n.types?.length ? n.types.join("+") : "normal");

/** Links per node among the given edges (indexes into data.edges; null = all). */
function degrees(data, edgeSet) {
  const d = new Map();
  data.edges.forEach((e, i) => {
    if (edgeSet && !edgeSet.has(i)) return;
    d.set(e.source, (d.get(e.source) || 0) + 1);
    d.set(e.target, (d.get(e.target) || 0) + 1);
  });
  return d;
}

/**
 * The Table view's Nodes rows: the shown nodes (Dim: the highlighted ones; all: every drawn node, with
 * Shown = Yes / Dimmed). Links counts the shown links. Columns NODE_COLS.
 */
export function nodeRows(data, match = null, { all = false } = {}) {
  const deg = degrees(data, match ? match.edges : null);
  const out = [];
  for (const n of data.nodes) {
    const shown = !match || match.nodes.has(n.key);
    if (!shown && !all) continue;
    const ses = n.kind === "session";
    out.push({ key: n.key, kind: KIND_TEXT[n.kind] || n.kind, label: ses ? n.session_id : n.label, session_id: ses ? n.session_id : null, entity: n.entity || null,
      identityKind: n.identityKind || "", type: ses ? sessionType(n) : "", verdict: ses ? VERDICT_TEXT[n.verdict] || n.verdict || "" : "", verdictKey: ses ? n.verdict : null,
      risk: ses ? n.risk ?? null : null, start: ses ? isoUtc(n.start) : "", links: deg.get(n.key) || 0, shown: shown ? "Yes" : "Dimmed" });
  }
  return out;
}

/** The Links rows: the shown links (all: every drawn link). Columns LINK_COLS. */
export function linkRows(data, match = null, { all = false } = {}) {
  const byKey = new Map(data.nodes.map((n) => [n.key, n]));
  const name = (n) => (n.kind === "session" ? n.session_id : n.label);
  const out = [];
  data.edges.forEach((e, i) => {
    const shown = !match || match.edges.has(i);
    if (!shown && !all) return;
    const a = byKey.get(e.source), b = byKey.get(e.target);
    if (!a || !b) return;
    out.push({ key: String(i), a: name(a), ak: KIND_TEXT[a.kind], kind: e.kind === "owns" ? "owns" : e.kind === "similar" ? `same cluster ${e.cluster}` : e.kind === "kv" ? (e.requests ? "used vault" : "changed vault") : e.kind === "st" ? (e.requests ? "used storage account" : "changed storage account") : "signed in",
      b: name(b), bk: KIND_TEXT[b.kind], signIns: e.kind === "flow" ? e.signIns : e.kind === "kv" || e.kind === "st" ? e.requests : null, failed: e.kind === "flow" || e.kind === "kv" || e.kind === "st" ? e.failed : null,
      session_id: a.kind === "session" ? a.session_id : b.kind === "session" ? b.session_id : null, shown: shown ? "Yes" : "Dimmed" });
  });
  return out;
}

/**
 * Sort table rows by a column, nulls last (the Table view sorts every row, then shows the first rows; sorting
 * only the shown rows would leave e.g. the riskiest sessions out). key: a row field (or sortKey(row)), dir asc|desc.
 */
export function sortRows(rows, key, dir = "desc", sortKey = null) {
  if (!key) return rows;
  const val = sortKey || ((r) => r[key]);
  return [...rows].sort((a, b) => {
    const x = val(a), y = val(b);
    if (x === y) return 0;
    if (x === null || x === undefined || x === "") return 1;
    if (y === null || y === undefined || y === "") return -1;
    const r = x < y ? -1 : 1;
    return dir === "asc" ? r : -r;
  });
}

export const NODE_COLS = [["kind", "Kind"], ["label", "Label"], ["identityKind", "Identity kind"], ["type", "Session type"], ["verdict", "Verdict"], ["risk", "Risk"],
  ["start", "Start (UTC)"], ["links", "Links"], ["shown", "Shown"]];
export const LINK_COLS = [["a", "From"], ["ak", "From kind"], ["kind", "Link"], ["b", "To"], ["bk", "To kind"], ["signIns", "Sign-ins"], ["failed", "Failed"], ["shown", "Shown"]];

/**
 * RFC 4180 CSV of rows over [key, header] columns. A text cell starting with = + - @ tab or CR gets a leading '
 * against spreadsheet formulas (labels come from tenant data, e.g. app names); only real numbers are left as they are.
 */
export function toCsv(cols, rows) {
  const cell = (v) => {
    let s = v === null || v === undefined ? "" : Array.isArray(v) ? v.join("; ") : String(v);
    if (typeof v !== "number" && /^[=+\-@\t\r]/.test(s) && !/^[-+]?\d+(\.\d+)?$/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [cols.map(([, h]) => cell(h)).join(","), ...rows.map((r) => cols.map(([k]) => cell(r[k])).join(","))].join("\r\n") + "\r\n";
}
