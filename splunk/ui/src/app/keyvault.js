// Azure Key Vault on the page: the run's "keyvault" block (entraprint/kvreport.py, run.x.keyvault)
// and each session's "keyvault" entry (kvreport.compact). Pure functions, no DOM: the Key Vault
// tab (src/ui/views/keyvault.jsx), the session panel's section, the Anomalies filter and indicator,
// the Threat IPs drawer and the search box read the run through these. Every field is optional:
// a run made before Key Vault support has no block and no session entries.
import { inCidr, normIp } from "./target.js";

/** The operation classes in the engine's order (config.KV_OP_CLASS_ORDER), with their labels. */
export const KV_CLASSES = [
  ["read", "read"], ["list", "list"], ["crypto", "crypto"], ["write", "write"], ["export", "key release / export"],
  ["backup", "backup"], ["restore", "restore"],
  ["delete", "delete"], ["purge", "purge"], ["recover", "recover"], ["meta", "metadata"], ["vault", "vault config"],
  ["auth", "unauthenticated"], ["system", "system"], ["other", "other"],
];
export const classLabel = (c) => (KV_CLASSES.find((x) => x[0] === c) || [c, c])[1];
/** Outcomes (parser._outcome), worst last: the page orders and labels them, never by colour alone. */
export const KV_OUTCOMES = [["ok", "ok"], ["notfound", "not found"], ["throttled", "throttled (429)"], ["disabled", "object disabled (403)"], ["failed", "failed"],
  ["unauth", "unauthenticated (401)"], ["denied", "denied (403)"], ["firewall", "firewall denied"]];
export const outcomeLabel = (o) => (KV_OUTCOMES.find((x) => x[0] === o) || [o, o])[1];
const ORDER = new Map(KV_CLASSES.map(([k], i) => [k, i]));
const OUT_ORDER = new Map(KV_OUTCOMES.map(([k], i) => [k, i]));

/** What to collect when a run has no Key Vault records (README "Azure Key Vault"). */
export const KV_COLLECT = "Send each vault's AuditEvent diagnostic logs (category AuditEvent) and the subscription's Azure Activity Log "
  + "(category Administrative) to the Event Hub this data comes from, then collect and analyse again.";
export const NO_HISTORY = "The baseline has no Key Vault history: rebuild it with the Key Vault records, or novelty (new vault, new object, first critical secret) and vault silence stay off.";

/** Activity Log change kinds (keyvault.ACTIVITY_KINDS) */
const CHANGE_KINDS = { access_policy: "access policy change", role_assignment: "role assignment", role_removal: "role assignment removed",
  vault_write: "vault configuration change", vault_delete: "vault deleted", vault_purge: "deleted vault purged", vault_other: "other vault change",
  private_endpoint: "private endpoint connection change", diag_write: "diagnostic setting written", diag_delete: "diagnostic setting deleted",
  object_write: "secret or key written through ARM" };
export const changeLabel = (k) => CHANGE_KINDS[k] || String(k || "").replace(/_/g, " ");

export const kvBlock = (run) => run?.x?.keyvault || null;
/** entity -> display name, from the run's sessions and the block's principals (a grant target or caller by name) */
export function entityNames(run, block) {
  const m = new Map();
  for (const r of run?.results || []) if (r.entity && r.display) m.set(r.entity, r.display);
  for (const p of block?.principals || []) if (p.display) m.set(p.entity, p.display);
  return m;
}
/** "a → b" of two epoch times: the end as a time only when both fall on the same UTC day */
export const spanText = (fmt, a, b) => {
  const x = fmt(a), y = fmt(b);
  return `${x.slice(5, 16)} → ${x.slice(0, 10) === y.slice(0, 10) ? y.slice(11, 16) : y.slice(5, 16)}`;
};
/** a session's Key Vault aggregate: the run row's "keyvault" (kvreport.compact), else its features' summary */
export const sessionKv = (r) => r?.keyvault || null;
export const hasKv = (r) => !!(r?.keyvault || r?.features?.keyvault);
export const kvSignals = (r) => (r?.signals || []).filter((s) => typeof s === "object" && String(s.kind || "").startsWith("kv_"));
const kindsOf = (r) => r?.signal_kinds || (r?.signals || []).map((s) => (typeof s === "string" ? s : s.kind));
export const hasKvSignals = (r) => kindsOf(r).some((k) => String(k).startsWith("kv_"));

/** The Anomalies filter: "" any session, "activity" sessions with Key Vault requests or changes, "signals" with a Key Vault signal. */
export const KV_FILTERS = [["", "any"], ["activity", "with Key Vault activity"], ["signals", "with Key Vault signals"]];
export function kvFilterMatch(r, mode) {
  if (!mode) return true;
  if (mode === "signals") return hasKvSignals(r);
  return hasKv(r);
}

/** The Notes of a session's features (keyvault.features): the old-baseline note among them. */
export const sessionKvNotes = (r) => r?.features?.keyvault?.notes || [];
/** The session panel's line for a Key Vault session without a Key Vault signal (noHist: the baseline has no Key Vault history). */
export const kvNoSignalText = (noHist) => (noHist
  ? "No Key Vault signal, but novelty is off until the baseline has Key Vault history: only the history-free checks (bulk reads, sequences, denials, destructive and configuration changes) ran."
  : "No Key Vault signal: this activity matched the identity's history.");
export const noHistoryIn = (notes) => (notes || []).some((n) => /no Key Vault history/i.test(n));

/**
 * The compact indicator of a table row: null without Key Vault activity, else
 * {events, activity, vaults, signals, worst, text} (text: the title, a line per signal).
 */
export function kvIndicator(r) {
  if (!hasKv(r)) return null;
  const kv = r.keyvault || {};
  const f = r.features?.keyvault || {};
  const sig = kvSignals(r);
  const vaults = kv.vaults ? Object.keys(kv.vaults).filter(Boolean) : f.vaults || [];
  const events = kv.events ?? f.events ?? 0, activity = kv.activity ?? f.activity ?? 0;
  const worst = sig.reduce((m, s) => Math.max(m, s.severity || 0), 0);
  const head = `Key Vault: ${events} request${events === 1 ? "" : "s"}${activity ? `, ${activity} Activity Log change${activity === 1 ? "" : "s"}` : ""} · ${vaults.length} vault${vaults.length === 1 ? "" : "s"}${vaults.length ? ` (${vaults.slice(0, 4).join(", ")}${vaults.length > 4 ? ", …" : ""})` : ""}`;
  return { events, activity, vaults: vaults.length, signals: sig.length, worst, text: [head, ...sig.map((s) => `sev ${s.severity ?? "?"} · ${s.text || s.kind}`)].join("\n") };
}

const sum = (rows, f) => rows.reduce((a, r) => a + (f(r) || 0), 0);

/** The Key Vault tab's tiles, from the block's vault rows, findings and totals. */
export function kvTiles(block) {
  if (!block) return null;
  const vs = block.vaults || [], t = block.totals || {};
  const op = (c) => sum(vs, (v) => v.ops?.[c]);
  const oc = (c) => sum(vs, (v) => v.outcomes?.[c]);
  const changes = block.changes || [];
  const destructiveChanges = changes.filter((c) => c.kind === "vault_delete" || c.kind === "vault_purge").length;
  return {
    vaults: t.vaults ?? vs.length, principals: t.principals ?? (block.principals || []).length, sessions: t.kv_sessions || 0,
    anomalous: t.anomalous_sessions || 0, events: t.events || 0,
    reads: op("read"), lists: op("list"), crypto: op("crypto"), writes: op("write"),
    denied: oc("denied"), firewall: oc("firewall"), throttled: oc("throttled"), unauth: t.unauthenticated ?? oc("unauth"),
    destructive: op("delete") + op("purge") + destructiveChanges, purges: op("purge"),
    changes: t.activity ?? changes.length, silent: vs.filter((v) => v.silence).length,
    logging: (block.findings || []).filter((f) => f.kind === "kv_logging_disabled").length,
    probing: (block.probing || []).length,
  };
}

/** A vault's flags for its table row and drawer: silent (and whether an Azure health event explains it), logging
 * changed or disabled, new, unauthenticated probing, Defender alerts, Azure Policy non-compliance (context). */
export function vaultFlags(block, v) {
  const fs = (block?.findings || []).filter((f) => f.vault === v.vault);
  const logChange = (v.changes || []).some((c) => /diagnostic/i.test(c.what || ""));
  const c = vaultContext(v);
  return {
    silent: !!v.silence, explained: !!v.silence?.health, loggingDisabled: fs.some((f) => f.kind === "kv_logging_disabled"), loggingChanged: logChange,
    newVault: !!v.new_vault, unauth: v.unauthenticated || 0, unapproved: fs.some((f) => f.kind === "kv_unapproved_caller"),
    defender: c.defender.length, policy: c.policy.length, recovery: c.policy.some((p) => p.recovery) || fs.some((f) => f.kind === "kv_policy_recovery"),
    // the engine's verdict when it gave one (an advisory or a resolved incident is not unhealthy); older blocks: by status
    unhealthy: c.health.some((h) => (typeof h.bad === "boolean" ? h.bad
      : h.kind === "resource_health" ? /unavailable|degraded/i.test(h.status || "") : !/resolved|complete/i.test(h.status || ""))),
  };
}

/**
 * Key Vault context of the Activity Log (parser.KvContext; kvreport ``defender``, ``health``, ``policy``): display only,
 * never a verdict. A block from an older engine has none of these fields: every list is then empty.
 */
export function kvContext(block) {
  const findings = block?.findings || [];
  return {
    defender: block?.defender || [], health: block?.health || [], policy: block?.policy || [],
    policyFindings: findings.filter((f) => f.kind === "kv_policy_recovery"),
    explained: findings.filter((f) => f.kind === "kv_silence" && f.health),
  };
}
/** A vault row's context: its region, Defender alerts, health events (its own and its region's) and policy results. */
export const vaultContext = (v) => ({ region: v?.region || "", defender: v?.defender || [], health: v?.health || [], policy: v?.policy || [] });
/** The Defender alerts that name a session's principal or address (kvreport ``kv_defender``): display context only. */
export const sessionDefender = (r) => (Array.isArray(r?.kv_defender) ? r.kv_defender : []);
/** One line for a health event: the engine's text when it gave one, else title, status and regions. */
export function healthText(h) {
  if (!h) return "";
  if (h.text && /^(Resource|Service) Health/.test(h.text)) return h.text;
  const where = h.vault || (h.regions || []).join(", ");
  return `${h.kind === "resource_health" ? "Resource Health" : "Service Health"} "${h.title || "?"}"${where ? ` (${where})` : ""}${h.status ? `: ${h.status}` : ""}`;
}
/** "ip 192.0.2.7" / "principal x@y" -> words for the session panel */
export const defenderMatchText = (m) => (String(m || "").startsWith("ip ") ? `its address ${m.slice(3)}` : String(m || "").startsWith("principal ") ? `its principal ${m.slice(10)}` : "");

/** Vault rows by filter: q (vault, subscription, resource group, caller), flag: "" | anomalous | silent | logging | new. */
export function filterVaults(block, { q = "", flag = "" } = {}) {
  const needle = q.trim().toLowerCase();
  return (block?.vaults || []).filter((v) => {
    const f = vaultFlags(block, v);
    if (flag === "anomalous" && !(v.anomalous_sessions || []).length) return false;
    if (flag === "silent" && !f.silent) return false;
    if (flag === "logging" && !(f.loggingDisabled || f.loggingChanged)) return false;
    if (flag === "new" && !f.newVault) return false;
    if (flag === "context" && !(f.defender || f.policy || f.unhealthy || f.explained)) return false;
    if (!needle) return true;
    return [v.vault, v.subscription, v.resource_group, ...(v.caller_list || []).map((c) => c[0])].some((x) => x && String(x).toLowerCase().includes(needle));
  });
}

const risk = (r) => r.analysis?.risk_score ?? r.risk ?? 0;

/** The run's sessions that used a vault, riskiest first: [{r, n, ok, ops}] (from each session's "keyvault" entry). */
export function vaultSessions(run, vault) {
  const out = [];
  for (const r of run?.results || []) {
    const v = r.keyvault?.vaults?.[vault];
    const changed = (r.keyvault?.changes || []).some((c) => c.vault === vault);
    if (v || changed) out.push({ r, n: v?.n || 0, ok: v?.ok || 0, ops: v?.ops || {}, changes: (r.keyvault?.changes || []).filter((c) => c.vault === vault).length });
  }
  return out.sort((a, b) => risk(b.r) - risk(a.r) || b.r.types.length - a.r.types.length || b.n - a.n);
}

/**
 * A vault's object coverage in the run: the objects its sessions touched (each session lists at most 50),
 * [{kind, name, ops, ok, bad, crit, callers: [entity], sessions}], critical first, then most requests.
 * `more`: objects the sessions' lists left out.
 */
export function vaultObjects(run, vault) {
  const m = new Map();
  let more = 0;
  for (const r of run?.results || []) {
    const kv = r.keyvault;
    if (!kv?.vaults?.[vault]) continue;
    // objects the session's list left out in THIS vault (kvreport.compact); an entry from before the
    // per-vault count says only how many it left out across its vaults
    if (kv.objects_more_by_vault) more += kv.objects_more_by_vault[vault] || 0;
    else if (kv.objects_more) more += kv.objects_more;
    for (const o of kv.objects || []) {
      if (o.vault !== vault) continue;
      const key = `${o.kind}/${o.name}`;
      const x = m.get(key) || { kind: o.kind, name: o.name, ops: {}, ok: 0, bad: 0, crit: false, callers: new Set(), sessions: 0 };
      for (const [c, n] of Object.entries(o.ops || {})) x.ops[c] = (x.ops[c] || 0) + n;
      x.ok += o.ok || 0; x.bad += o.bad || 0; x.crit = x.crit || !!o.crit; x.callers.add(r.entity); x.sessions++;
      m.set(key, x);
    }
  }
  const rows = [...m.values()].map((x) => ({ ...x, callers: [...x.callers] }))
    .sort((a, b) => b.crit - a.crit || (b.ok + b.bad) - (a.ok + a.bad) || (a.name < b.name ? -1 : 1));
  return { rows, more };
}

/** The classes the vault timeline draws, in stack order: the rest (recover, metadata, vault config, system, other) fold into "other". */
export const KV_CHART_CLASSES = ["read", "list", "crypto", "write", "backup", "restore", "delete", "purge", "auth", "other"];
const CHART = new Set(KV_CHART_CLASSES);
const chartClass = (c) => (CHART.has(c) ? c : "other");

/**
 * A vault's timeline by operation class: the block's hourly counts ([[epoch hour, {class: n}]]) with the
 * empty hours filled in, anchored at the end: the axis runs to the run's end (end, epoch s, e.g.
 * block.window.last) so a vault that fell silent shows its empty hours, and only the last maxHours hours are
 * drawn (the same cap as kvreport.TIMELINE_HOURS_MAX, which keeps the newest hours).
 * -> {hours: [epoch s], classes: [class], series: {class: [n]}, dropped: requests left out} (empty: hours = []).
 */
export function vaultTimeline(row, maxHours = 336, end = null) {
  const tl = row?.timeline || [];
  if (!tl.length) return { hours: [], classes: [], series: {}, dropped: 0 };
  const last = tl[tl.length - 1][0];
  const endH = Number.isFinite(end) ? Math.floor(end / 3600) : last;
  const hi = Math.max(last, endH);
  const lo = Math.max(tl[0][0], hi - maxHours + 1);
  const present = new Set(tl.flatMap(([, c]) => Object.keys(c).map(chartClass)));
  const classes = KV_CHART_CLASSES.filter((c) => present.has(c));
  const hours = [];
  for (let h = lo; h <= hi; h++) hours.push(h * 3600);
  const series = Object.fromEntries(classes.map((c) => [c, new Array(hours.length).fill(0)]));
  let dropped = 0;
  for (const [h, c] of tl) {
    for (const [k, n] of Object.entries(c)) {
      if (h < lo) dropped += n;
      else series[chartClass(k)][h - lo] += n;
    }
  }
  return { hours, classes, series, dropped };
}

/** The block's Activity Log changes on a vault (or on a parent scope naming it), newest first. */
export const vaultChanges = (block, vault) => (block?.changes || []).filter((c) => c.vault === vault).sort((a, b) => b.ts - a.ts);

/**
 * An identity's breadth against its normal: {objects, burst, usual, ratio, text, wide}; usual is null without
 * history. history false (the baseline has no Key Vault history) says so instead of "new to Key Vault" and never
 * marks the breadth as wide: the engine holds novelty back then, and so does the page.
 */
export function breadth(p, history = true) {
  const usual = history && p?.baseline ? p.baseline.breadth : null;
  const burst = p?.read_burst ?? 0;
  const objects = p?.objects ?? null;
  const ratio = usual ? burst / usual : null;
  let text = objects === null ? "–" : `${objects} object${objects === 1 ? "" : "s"}`;
  if (burst || usual !== null) text += ` · burst ${burst}`;
  if (!history) text += " · no Key Vault history";
  else text += usual === null ? (p?.baseline === undefined ? "" : " · new to Key Vault") : ` (usual ${usual})`;
  const wide = !history ? false : usual !== null ? burst > Math.max(usual * 1.5, usual + 2) : burst >= 10;
  return { objects, burst, usual, ratio, text, wide };
}

/** Principal rows by filter: q (identity, display, vault, signal), flagged: only those with an anomalous session. */
export function filterPrincipals(block, { q = "", flagged = false } = {}) {
  const needle = q.trim().toLowerCase();
  return (block?.principals || []).filter((p) => {
    if (flagged && !(p.anomalous_sessions || []).length) return false;
    if (!needle) return true;
    return [p.entity, p.display, ...Object.keys(p.vaults || {}), ...(p.signals || [])].some((x) => x && String(x).toLowerCase().includes(needle));
  });
}

/** Ops by class, in the engine's order: [[class, n]]. */
export const opsList = (ops) => Object.entries(ops || {}).filter(([, n]) => n).sort((a, b) => (ORDER.get(a[0]) ?? 99) - (ORDER.get(b[0]) ?? 99));
/** Outcomes, ok first and the worst last: [[outcome, n]]. */
export const outcomesList = (o) => Object.entries(o || {}).filter(([, n]) => n).sort((a, b) => (OUT_ORDER.get(a[0]) ?? 99) - (OUT_ORDER.get(b[0]) ?? 99));
export const opsText = (ops) => opsList(ops).map(([c, n]) => `${classLabel(c)} ${n}`).join(" · ");

/**
 * The session panel's Key Vault section, from a session row: what it did by class and outcome, its vaults,
 * its objects (critical first), list -> read, denied -> success, grants used, changes, notes, signals.
 */
export function sessionKvView(r) {
  const kv = r?.keyvault;
  const f = r?.features?.keyvault;
  if (!kv && !f) return null;
  const k = kv || { events: f.events, activity: f.activity, ops: f.ops, outcomes: f.outcomes, vaults: Object.fromEntries((f.vaults || []).map((v) => [v, { n: 0, ok: 0, ops: {} }])),
    objects: [], secrets_read: f.secrets_read, read_burst: f.read_burst, list_then_read: f.list_then_read, ips: Object.fromEntries((f.ips || []).map((i) => [i, 0])), clients: Object.fromEntries((f.clients || []).map((c) => [c, 0])) };
  const objects = [...(k.objects || [])].sort((a, b) => !!b.crit - !!a.crit || (b.ok + b.bad) - (a.ok + a.bad));
  return {
    events: k.events || 0, activity: k.activity || 0, first: k.first, last: k.last,
    ops: opsList(k.ops), outcomes: outcomesList(k.outcomes),
    vaults: Object.entries(k.vaults || {}).filter(([v]) => v).map(([v, x]) => ({ vault: v, n: x.n, ok: x.ok, sub: x.sub, rg: x.rg, ops: opsList(x.ops) })).sort((a, b) => b.n - a.n),
    objects, objectsMore: k.objects_more || 0, critical: objects.filter((o) => o.crit).length,
    secretsRead: k.secrets_read || 0, readBurst: k.read_burst || 0, listThenRead: k.list_then_read || 0, vaultBurst: k.vault_burst || 0,
    deniedThenOk: k.denied_then_ok || [], purges: k.purges || [], deletes: k.deletes || [], writes: k.writes || [], backups: k.backups || [],
    crypto: Object.entries(k.crypto || {}), changes: k.changes || [], granted: k.granted_before || [],
    ips: Object.keys(k.ips || {}), clients: Object.keys(k.clients || {}),
    notes: f?.notes || [], signals: kvSignals(r), summaryOnly: !kv,
  };
}

/**
 * Key Vault calls from one IP. The Threat IPs row's own "keyvault" field (ipstats.py, when it has one:
 * {events, sessions, identities, vaults: {name: n}, ops: {class: n}, outcomes: {outcome: n}, unauthenticated})
 * comes first; otherwise the page derives it from the sessions' entries (requests per IP are not split by
 * vault there, so `vaults` lists the vaults of the sessions that called from it) and the block's probing rows.
 * -> null when the run has no Key Vault call from it; {events, sessions: [r], identities, vaults, unauth, probing, source}
 */
export function kvForIp(run, ip, row = null) {
  const want = normIp(ip) || ip;
  const own = row?.keyvault || row?.kv || null;
  const probe = (kvBlock(run)?.probing || []).find((p) => (normIp(p.ip) || p.ip) === want) || null;
  const sessions = [];
  let events = 0;
  const vaults = {};
  for (const r of run?.results || []) {
    const ips = r.keyvault?.ips;
    if (!ips) continue;
    const n = Object.entries(ips).reduce((a, [k, v]) => a + ((normIp(k) || k) === want ? v : 0), 0);
    if (!n) continue;
    sessions.push(r);
    events += n;
    for (const v of Object.keys(r.keyvault.vaults || {})) if (v) vaults[v] = (vaults[v] || 0) + 1;
  }
  sessions.sort((a, b) => risk(b) - risk(a));
  if (own) {
    // ipstats.kv_ip_rows: {requests, changes, ok, denied, firewall, unauth, throttled, ops, secrets_read, vaults: [name],
    // vaults_more, callers: [[display, entity, kind, n]], callers_more, malicious_reads, flag, ...}
    const ownVaults = Array.isArray(own.vaults) ? Object.fromEntries(own.vaults.map((v, i) => [v, own.vaults.length - i])) : own.vaults;
    const outcomes = own.outcomes || (own.requests !== undefined
      ? Object.fromEntries(["ok", "denied", "firewall", "unauth", "throttled"].filter((k) => own[k]).map((k) => [k, own[k]])) : null);
    return { source: "ipstats", events: own.requests ?? own.events ?? events,
      identities: Array.isArray(own.callers) ? own.callers.length + (own.callers_more || 0) : (own.identities ?? new Set(sessions.map((r) => r.entity)).size),
      vaults: ownVaults || vaults, vaultsMore: own.vaults_more || 0, ops: own.ops || null, outcomes,
      unauth: own.unauthenticated ?? own.unauth ?? probe?.events ?? 0, changes: own.changes || 0, secretsRead: own.secrets_read || 0,
      maliciousReads: own.malicious_reads || 0, flag: own.flag || null, sessions, probing: probe };
  }
  if (!sessions.length && !probe) return null;
  return { source: "sessions", events, identities: new Set(sessions.map((r) => r.entity)).size, vaults, ops: null, outcomes: null,
    unauth: probe?.events || 0, sessions, probing: probe };
}

/** Key Vault calls from the targets of a scan, from its sessions' entries (ipscan rows may carry "keyvault"). */
export function kvForScan(scan) {
  const rows = (scan?.sessions || []).filter((s) => s.keyvault);
  if (scan?.keyvault) return { source: "ipscan", ...scan.keyvault };
  if (!rows.length) return null;
  const vaults = {};
  for (const s of rows) for (const v of Object.keys(s.keyvault.vaults || {})) if (v) vaults[v] = (vaults[v] || 0) + 1;
  return { source: "sessions", sessions: rows.length, events: rows.reduce((a, s) => a + (s.keyvault.events || 0), 0), vaults };
}

/**
 * The block's vaults a search finds: text, a vault whose name, subscription or resource group contains it;
 * an address or range, the vaults called from it (sessions' requests and unauthenticated probing).
 * -> {rows: [vault row], more}
 */
export const MAX_VAULTS = 20;
export function findVaults(run, c) {
  const block = kvBlock(run);
  const all = block?.vaults || [];
  if (!all.length || !c?.ok) return { rows: [], more: 0 };
  let hit;
  if (c.kind === "text") {
    const needle = c.query.toLowerCase();
    hit = all.filter((v) => [v.vault, v.subscription, v.resource_group].some((x) => x && String(x).toLowerCase().includes(needle)));
  } else {
    const names = new Set();
    for (const r of run.results || []) {
      if (!r.keyvault?.ips || !Object.keys(r.keyvault.ips).some((ip) => inCidr(c.net, ip))) continue;
      for (const v of Object.keys(r.keyvault.vaults || {})) names.add(v);
    }
    for (const p of block.probing || []) if (inCidr(c.net, p.ip)) for (const v of Object.keys(p.vaults || {})) names.add(v);
    hit = all.filter((v) => names.has(v.vault));
  }
  const exact = c.kind === "text" ? c.query.toLowerCase() : "";
  hit.sort((a, b) => (b.vault.toLowerCase() === exact) - (a.vault.toLowerCase() === exact) || (b.anomalous_sessions || []).length - (a.anomalous_sessions || []).length || b.events - a.events);
  return { rows: hit.slice(0, MAX_VAULTS), more: Math.max(0, hit.length - MAX_VAULTS) };
}

/** The coverage card's counts: {yes, partial, no, hit, rows} (rows: the block's catalogue rows, in catalogue order). */
export function coverageSummary(block) {
  const rows = block?.coverage || [];
  const n = { yes: 0, partial: 0, no: 0, hit: 0, rows };
  for (const r of rows) { n[r.status] = (n[r.status] || 0) + 1; if (r.hits) n.hit++; }
  return n;
}

/** The campaign's Key Vault line (campaigns.py ``_kv_summary``). */
export function kvCampaignText(k) {
  if (!k) return "";
  const p = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;
  const parts = [`${p(k.sessions, "member session")} with ${p(k.events, "request")}`];
  if (k.secrets_read) parts.push(`${p(k.secrets_read, "secret")} read`);
  if (k.critical) parts.push(`${p(k.critical, "critical object")} read`);
  if (k.deletes) parts.push(`${p(k.deletes, "delete")}`);
  if (k.purges) parts.push(`${p(k.purges, "purge")}`);
  if (k.changes) parts.push(`${p(k.changes, "Activity Log change")}`);
  return parts.join(" · ");
}
const fmtN = (n) => Number(n || 0).toLocaleString("en-US");
