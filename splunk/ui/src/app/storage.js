// Azure Storage on the page: the run's "storage" block (entraprint/streport.py, run.x.storage) and each
// session's "storage" entry (streport.compact). Pure functions, no DOM: the Storage tab
// (src/ui/views/storage.jsx), the session panel's section, the Anomalies filter and indicator, the graph's
// account nodes, the Threat IPs drawer, the IP scan and the search box read the run through these. Every
// field is optional: a run made before Storage support has no block and no session entries, and a block
// from an older engine lacks the fields added later (timeline, recovery, window).
import { inCidr, normIp } from "./target.js";
import { coverageSummary, spanText } from "./keyvault.js";

export { coverageSummary, spanText };

/** The operation classes in the engine's order (config.ST_OP_CLASS_ORDER), with their labels. */
export const ST_CLASSES = [
  ["read", "read"], ["list", "list"], ["meta", "metadata"], ["write", "write"], ["copy", "server-side copy"],
  ["delete", "delete"], ["undelete", "undelete"], ["snapshot", "snapshot"], ["tier", "tier change"], ["acl", "access control"],
  ["config", "service config"], ["lease", "lease"], ["credential", "user delegation key"], ["session", "SMB / preflight"], ["other", "other"],
];
export const classLabel = (c) => (ST_CLASSES.find((x) => x[0] === c) || [c, c])[1];
/** Outcomes (parser.st_outcome), ok first and the worst last: words, never colour alone. */
export const ST_OUTCOMES = [["ok", "ok"], ["notfound", "not found (404)"], ["conflict", "conflict (409)"], ["range", "range (416)"],
  ["throttled", "throttled"], ["failed", "failed"], ["network", "network rule refused"], ["denied", "denied (401/403)"]];
export const outcomeLabel = (o) => (ST_OUTCOMES.find((x) => x[0] === o) || [o, o])[1];
/** Authentication types (parser.ST_AUTH_TYPES): who the caller is when there is no Entra identity. */
export const ST_AUTH = [["oauth", "Entra identity (OAuth)"], ["kerberos", "Kerberos (SMB)"], ["delegationsas", "user delegation SAS"],
  ["sas", "SAS"], ["accountkey", "account key (Shared Key)"], ["localuser", "SFTP / local user"], ["anonymous", "anonymous"], ["other", "other"]];
export const authLabel = (a) => (ST_AUTH.find((x) => x[0] === a) || [a, a])[1];
const ORDER = new Map(ST_CLASSES.map(([k], i) => [k, i]));
const OUT_ORDER = new Map(ST_OUTCOMES.map(([k], i) => [k, i]));
const AUTH_ORDER = new Map(ST_AUTH.map(([k], i) => [k, i]));

/** What to collect when a run has no Storage records (README "Azure Storage"). */
export const ST_COLLECT = "Send each storage account's StorageRead, StorageWrite and StorageDelete diagnostic logs (one diagnostic setting per service: "
  + "blob, file, queue, table) and the subscription's Azure Activity Log (Administrative, Security) to the Event Hub this data comes from, then collect and analyse again.";
export const NO_HISTORY = "The baseline has no Azure Storage history: rebuild it with the Storage records, or novelty (new account, new container, a key or SAS from a new network) and account silence stay off.";
export const noHistoryIn = (notes) => (notes || []).some((n) => /no Azure Storage history/i.test(n));

/** Activity Log change kinds (storage.CHANGE_KINDS) */
const CHANGE_KINDS = {
  list_keys: "account keys listed", regenerate_key: "account key regenerated", sas_issued: "SAS issued through ARM", udk_issued: "user delegation key issued",
  udk_revoked: "user delegation keys revoked", failover: "account failover", restore: "blob ranges restored", immutability_removed: "immutability policy deleted",
  legal_hold_cleared: "legal hold cleared", immutability: "immutability policy change", container_write: "container / share written",
  container_delete: "container / share deleted", service_write: "service properties written", lifecycle: "lifecycle management policy change",
  inventory: "inventory policy change", replication: "object replication policy written", replication_removed: "object replication policy deleted",
  local_user: "SFTP / local user change", encryption: "encryption scope change", private_endpoint: "private endpoint connection change",
  account_delete: "storage account deleted", account_write: "storage account configuration change", account_other: "other storage account operation",
  diag_write: "diagnostic setting written", diag_delete: "diagnostic setting deleted", role_assignment: "role assignment", role_removal: "role assignment removed",
  lock_removed: "resource lock deleted", defender_settings: "Defender for Storage settings change",
};
export const changeLabel = (k) => CHANGE_KINDS[k] || String(k || "").replace(/_/g, " ");

export const stBlock = (run) => run?.x?.storage || null;
export const sessionSt = (r) => r?.storage || null;
export const hasSt = (r) => !!(r?.storage || r?.features?.storage);
export const stSignals = (r) => (r?.signals || []).filter((s) => typeof s === "object" && String(s.kind || "").startsWith("st_"));
const kindsOf = (r) => r?.signal_kinds || (r?.signals || []).map((s) => (typeof s === "string" ? s : s.kind));
export const hasStSignals = (r) => kindsOf(r).some((k) => String(k).startsWith("st_"));

/** Bytes as "651.0 MB" (1024-based, as the engine's _human). */
export function fmtBytes(b) {
  if (b === null || b === undefined || !Number.isFinite(Number(b))) return "–";
  let x = Number(b);
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  return `${x.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}
const p = (n, one, many = `${one}s`) => `${Number(n || 0).toLocaleString("en-US")} ${n === 1 ? one : many}`;

/** The Anomalies filter: "" any session, "activity" sessions with Storage requests or changes, "signals" with a Storage signal. */
export const ST_FILTERS = [["", "any"], ["activity", "with Storage activity"], ["signals", "with Storage signals"]];
export function stFilterMatch(r, mode) {
  if (!mode) return true;
  if (mode === "signals") return hasStSignals(r);
  return hasSt(r);
}

/** Who a principal of the block (or a session) is: "identity", "credential" (stcred:), "anonymous" (stanon:). */
export function callerType(entity, kind) {
  const e = String(entity || "");
  if (e.startsWith("stcred:") || kind === "cred") return "credential";
  if (e.startsWith("stanon:") || kind === "anon") return "anonymous";
  return "identity";
}
/** "stcred:<account>:<type>:<hash8>" -> {account, type, hash} (null for anything else). */
export function parseCred(entity) {
  const m = /^stcred:([^:]+):([^:]+):(.+)$/.exec(String(entity || ""));
  return m ? { account: m[1], type: m[2], hash: m[3] } : null;
}
export const CALLER_TYPES = [["", "All"], ["identity", "Identities"], ["credential", "Keys, SAS and local users"], ["anonymous", "Anonymous"]];

/** The session panel's line for a storage session without a Storage signal. */
export const stNoSignalText = (noHist) => (noHist
  ? "No Storage signal, but novelty is off until the baseline has Storage history: only the history-free checks (bursts, sequences, denials, destructive and configuration changes) ran."
  : "No Storage signal: this activity matched the caller's history.");

/**
 * The compact indicator of a table row: null without Storage activity, else
 * {requests, activity, accounts, signals, worst, bytesOut, text} (text: the title, a line per signal).
 */
export function stIndicator(r) {
  if (!hasSt(r)) return null;
  const st = r.storage || {};
  const f = r.features?.storage || {};
  const sig = stSignals(r);
  const accounts = st.accounts ? Object.keys(st.accounts).filter(Boolean) : (f.accounts || []);
  const requests = st.requests ?? f.requests ?? 0, activity = st.activity ?? f.activity ?? 0;
  const bytesOut = st.bytes_out ?? f.bytes_out ?? 0;
  const worst = sig.reduce((m, s) => Math.max(m, s.severity || 0), 0);
  const head = `Storage: ${p(requests, "request")}${activity ? `, ${p(activity, "Activity Log change")}` : ""}${bytesOut ? `, ${fmtBytes(bytesOut)} read` : ""} · ${p(accounts.length, "account")}${accounts.length ? ` (${accounts.slice(0, 4).join(", ")}${accounts.length > 4 ? ", …" : ""})` : ""}`;
  return { requests, activity, accounts: accounts.length, signals: sig.length, worst, bytesOut, text: [head, ...sig.map((s) => `sev ${s.severity ?? "?"} · ${s.text || s.kind}`)].join("\n") };
}

const sum = (rows, f) => rows.reduce((a, r) => a + (f(r) || 0), 0);

/**
 * The block's account rows, plus a row for each silent account (st_silence finding) the rows lack: an account with
 * no request in the whole run has a row of its own from streport 0.8.0 on (requests 0, silence, baseline); a block
 * from before has the finding only, so the page makes the row from it (the Silent tile, filter and drawer agree).
 */
export function blockAccounts(block) {
  const as = block?.accounts || [];
  const have = new Set(as.map((a) => a.account));
  const extra = [];
  for (const f of block?.findings || []) {
    if (f.kind !== "st_silence" || !f.account || have.has(f.account)) continue;
    have.add(f.account);
    extra.push({ account: f.account, requests: 0, ops: {}, auth: {}, outcomes: {}, services: {}, bytes_in: 0, bytes_out: 0,
      anonymous_ok: 0, anonymous_failed: 0, denied: 0, callers_by_auth: {}, anomalous_sessions: [], changes: [], defender: [],
      flags: ["silent"], recovery: [], timeline: [], timeline_dropped: 0, baseline: null,
      silence: { since: f.ts ?? null, absent: true, text: f.text || "" }, stub: true });
  }
  return extra.length ? [...as, ...extra] : as;
}

/** The Storage tab's tiles, from the block's account rows, principals, findings and totals. */
export function stTiles(block) {
  if (!block) return null;
  const as = blockAccounts(block), t = block.totals || {}, ps = block.principals || [];
  const op = (c) => sum(as, (a) => a.ops?.[c]);
  const types = ps.map((x) => callerType(x.entity, x.kind));
  return {
    accounts: Math.max(t.accounts ?? 0, as.length), requests: t.requests || 0, sessions: t.st_sessions || 0, anomalous: t.anomalous_sessions || 0,
    principals: types.filter((x) => x === "identity").length, credentials: types.filter((x) => x === "credential").length,
    keys: ps.filter((x) => parseCred(x.entity)?.type === "accountkey").length, sas: ps.filter((x) => /sas$/.test(parseCred(x.entity)?.type || "")).length,
    // the credential types that are neither (local users of SFTP, Kerberos without an Entra id, ...)
    otherCreds: types.filter((x, i) => x === "credential" && !/^(accountkey|.*sas)$/.test(parseCred(ps[i].entity)?.type || "")).length,
    localUsers: ps.filter((x) => parseCred(x.entity)?.type === "localuser").length,
    // sessions of Entra identities only (the Principals tile; credentials and anonymous callers have their own)
    // (a block from before the totals: from the principal rows, whose session lists hold 20 at most)
    idSessions: t.identity_sessions ?? ps.reduce((n, x, i) => n + (types[i] === "identity" ? (x.sessions || []).length : 0), 0),
    idAnomalous: t.identity_anomalous ?? ps.reduce((n, x, i) => n + (types[i] === "identity" ? (x.anomalous_sessions || []).length : 0), 0),
    reads: op("read"), lists: op("list"), writes: op("write") + op("copy"), deletes: op("delete"),
    bytesOut: t.bytes_out ?? sum(as, (a) => a.bytes_out), bytesIn: t.bytes_in ?? sum(as, (a) => a.bytes_in),
    denied: sum(as, (a) => a.denied), anonymous: t.anonymous ?? sum(as, (a) => (a.anonymous_ok || 0) + (a.anonymous_failed || 0)),
    anonymousOk: sum(as, (a) => a.anonymous_ok), changes: t.changes ?? (block.changes || []).length,
    silent: as.filter((a) => a.silence).length,
    logging: (block.findings || []).filter((f) => f.kind === "st_logging_disabled").length,
    internal: t.internal || 0, defender: t.defender ?? (block.defender || []).length, malware: t.malware ?? (block.malware || []).length,
  };
}

/** What an Activity Log change turned off among the recovery controls (streport.recovery_off, for blocks without "recovery"). */
const RECOVERY_KEYS = ["deleteRetentionPolicy", "containerDeleteRetentionPolicy", "shareDeleteRetentionPolicy", "isVersioningEnabled", "changeFeed", "restorePolicy"];
const RECOVERY_KINDS = { immutability_removed: "immutability policy deleted", legal_hold_cleared: "legal hold cleared", lock_removed: "resource lock deleted" };
export function recoveryOff(c) {
  if (!c || (c.outcome && c.outcome !== "ok")) return [];
  if (RECOVERY_KINDS[c.kind]) return [RECOVERY_KINDS[c.kind]];
  if (c.kind !== "service_write") return [];
  return (c.detail || []).filter((x) => /=false$/i.test(x) && RECOVERY_KEYS.includes(x.split("=")[0].split(".")[0])).map((x) => x.split("=")[0]);
}

/**
 * An account's flags for its table row and drawer: public (blob public access enabled, a container made public,
 * or anonymous reads), shared key (account key or SAS in use, or Shared Key re-enabled), recovery controls off,
 * silent, logging disabled, Defender alerts and malware results (context, never a verdict).
 */
export function accountFlags(block, a) {
  const fs = (block?.findings || []).filter((f) => f.account === a.account);
  const ctx = (a.defender || []);
  const isMalware = (d) => d.kind === "malware" || /malware/i.test(d.title || "");
  const changes = (block?.changes || []).filter((c) => c.account === a.account);
  const recovery = Array.isArray(a.recovery) ? a.recovery : [...new Set(changes.flatMap(recoveryOff))];
  return {
    public: !!a.public || fs.some((f) => f.kind === "st_public_access"), anonymous: a.anonymous_ok || 0,
    sharedKey: !!a.shared_key || !!(a.auth?.accountkey || a.auth?.sas), sharedKeyEnabled: !!a.shared_key || fs.some((f) => f.kind === "st_shared_key_enabled"),
    recovery, silent: !!a.silence || fs.some((f) => f.kind === "st_silence"), loggingDisabled: fs.some((f) => f.kind === "st_logging_disabled"),
    defender: ctx.filter((d) => !isMalware(d)).length, malware: ctx.filter(isMalware).length,
    newAccount: !!(block?.history && a.requests && !a.baseline),
  };
}

/** Account rows by filter: q (account, subscription, resource group, container of a session, caller), flag. */
export const AFLAGS = [["", "All"], ["anomalous", "With anomalies"], ["public", "Public"], ["sharedkey", "Shared Key"], ["recovery", "Recovery off"],
  ["silent", "Silent"], ["context", "Defender / malware"]];
export function filterAccounts(block, { q = "", flag = "" } = {}) {
  const needle = q.trim().toLowerCase();
  return blockAccounts(block).filter((a) => {
    const f = accountFlags(block, a);
    if (flag === "anomalous" && !(a.anomalous_sessions || []).length) return false;
    if (flag === "public" && !(f.public || f.anonymous)) return false;
    if (flag === "sharedkey" && !(f.sharedKey || f.sharedKeyEnabled)) return false;
    if (flag === "recovery" && !f.recovery.length) return false;
    if (flag === "silent" && !f.silent) return false;
    if (flag === "context" && !(f.defender || f.malware)) return false;
    if (!needle) return true;
    const callers = Object.values(a.callers_by_auth || {}).flat();
    return [a.account, a.subscription, a.resource_group, ...callers].some((x) => x && String(x).toLowerCase().includes(needle));
  });
}

const risk = (r) => r.analysis?.risk_score ?? r.risk ?? 0;

/** The run's sessions that used an account (requests or Activity Log changes), riskiest first: [{r, n, ops, changes}]. */
export function accountSessions(run, account) {
  const out = [];
  for (const r of run?.results || []) {
    const st = r.storage;
    if (!st) continue;
    const n = st.accounts?.[account] || 0;
    const changes = (st.changes || []).filter((c) => c.account === account).length;
    if (!n && !changes) continue;
    // ops are per session, not per account: exact only for a session on one account
    const one = Object.keys(st.accounts || {}).length <= 1;
    out.push({ r, n, changes, ops: one ? st.ops || {} : null, bytesOut: one ? st.bytes_out || 0 : null });
  }
  return out.sort((a, b) => risk(b.r) - risk(a.r) || b.r.types.length - a.r.types.length || b.n - a.n);
}

/**
 * An account's containers in the run, from its sessions' entries (each lists its 20 busiest containers):
 * [{container, requests, read, write, delete, list, callers: [entity], sessions}], busiest first; more: what the lists left
 * out across these sessions, an upper bound for this account (a session on several accounts counts its whole
 * containers_more, whichever account they were on: the compact entry does not say).
 */
export function accountContainers(run, account) {
  const m = new Map();
  let more = 0;
  const pre = `${account}/`;
  for (const r of run?.results || []) {
    const st = r.storage;
    if (!st?.accounts?.[account]) continue;
    more += st.containers_more || 0;
    for (const [k, c] of Object.entries(st.containers || {})) {
      if (!k.startsWith(pre)) continue;
      const name = k.slice(pre.length);
      const x = m.get(name) || { container: name, requests: 0, read: 0, write: 0, delete: 0, list: 0, callers: new Set(), sessions: 0 };
      for (const f of ["requests", "read", "write", "delete", "list"]) x[f] += c?.[f] || 0;
      x.callers.add(r.entity); x.sessions++;
      m.set(name, x);
    }
  }
  const rows = [...m.values()].map((x) => ({ ...x, callers: [...x.callers] })).sort((a, b) => b.requests - a.requests || (a.container < b.container ? -1 : 1));
  return { rows, more };
}

/** The classes the account timeline draws, in stack order; the rest fold into "other". */
export const ST_CHART_CLASSES = ["read", "list", "meta", "write", "copy", "delete", "snapshot", "acl", "other"];
const CHART = new Set(ST_CHART_CLASSES);
const chartClass = (c) => (CHART.has(c) ? c : "other");

/**
 * An account's requests per hour by class (the block's [[epoch hour, {class: n}]], streport ``timeline``), the
 * empty hours filled in and the axis anchored at the run's end (end, epoch s: block.window.last) so a silent
 * account shows its empty hours; only the last maxHours hours are drawn (storage.TIMELINE_HOURS_MAX).
 * -> {hours: [epoch s], classes, series: {class: [n]}, dropped} (hours = [] without a timeline).
 */
export function accountTimeline(row, maxHours = 336, end = null) {
  const tl = (row?.timeline || []).filter((x) => Array.isArray(x) && Number.isFinite(x[0]));
  if (!tl.length) return { hours: [], classes: [], series: {}, dropped: 0 };
  const last = Math.max(...tl.map((x) => x[0]));
  const first = Math.min(...tl.map((x) => x[0]));
  const endH = Number.isFinite(end) ? Math.floor(end / 3600) : last;
  const hi = Math.max(last, endH);
  const lo = Math.max(first, hi - maxHours + 1);
  const present = new Set(tl.flatMap(([, c]) => Object.keys(c || {}).map(chartClass)));
  const classes = ST_CHART_CLASSES.filter((c) => present.has(c));
  const hours = [];
  for (let h = lo; h <= hi; h++) hours.push(h * 3600);
  const series = Object.fromEntries(classes.map((c) => [c, new Array(hours.length).fill(0)]));
  let dropped = 0;
  for (const [h, c] of tl) {
    for (const [k, n] of Object.entries(c || {})) {
      if (h < lo) dropped += n;
      else series[chartClass(k)][h - lo] += n;
    }
  }
  return { hours, classes, series, dropped };
}

/** The block's Activity Log changes on an account, newest first. */
export const accountChanges = (block, account) => (block?.changes || []).filter((c) => c.account === account).sort((a, b) => b.ts - a.ts);

/** An account's Defender alerts and malware results from the block's context lists (full rows) or its own short list. */
export function accountContext(block, account) {
  const d = (block?.defender || []).filter((x) => x.vault === account || x.account === account || x.compromised === account);
  const m = (block?.malware || []).filter((x) => x.vault === account || x.account === account);
  return { defender: d, malware: m };
}

/**
 * A principal's or credential's volume against its normal: {objects, bytes, burst, bytesBurst, usualObjects,
 * usualBytes, text, wide}. objects and bytes are the run's totals (every session); burst and bytesBurst its largest
 * Config.st_bulk_window, which is what the baseline's read_max and bytes_max are (the largest window of each past
 * session): only bursts are compared, so a backup reading its usual amount in many sessions is not wide. usual* are
 * null without history. history false says so and never marks the volume as wide (novelty is held back then, by the
 * engine and the page). A block from before bytes_burst compares objects only.
 */
export function volume(p, history = true) {
  const b = history ? p?.baseline : null;
  const objects = p?.objects_read ?? null, bytes = p?.bytes_out ?? null, burst = p?.read_burst ?? 0;
  const bytesBurst = p?.bytes_burst ?? null;
  const usualObjects = b ? b.read_max ?? null : null, usualBytes = b ? b.bytes_max ?? null : null;
  const n = (x) => Number(x || 0).toLocaleString("en-US");
  let text = objects === null ? "–" : `${n(objects)} object${objects === 1 ? "" : "s"} · ${fmtBytes(bytes)} this run`;
  if (objects !== null && (burst || bytesBurst)) text += ` · largest burst ${n(burst)}${bytesBurst === null ? "" : ` · ${fmtBytes(bytesBurst)}`}`;
  if (!history) text += " · no Storage history";
  else if (!b) text += p?.baseline === undefined ? "" : " · new to Storage";
  else text += ` (usual burst ≤ ${n(usualObjects)} · ${fmtBytes(usualBytes || 0)})`;
  const wideBytes = bytesBurst !== null && bytesBurst > Math.max((usualBytes || 0) * 5, 1e8);
  const wide = !history ? false : b ? burst > Math.max((usualObjects || 0) * 5, (usualObjects || 0) + 50) || wideBytes : burst >= 50 || (bytesBurst || 0) > 1e8;
  return { objects, bytes, burst, bytesBurst, usualObjects, usualBytes, text, wide };
}

/** Principal rows by filter: q (identity, display, account, signal), type (callerType), flagged. */
export function filterPrincipals(block, { q = "", type = "", flagged = false } = {}) {
  const needle = q.trim().toLowerCase();
  return (block?.principals || []).filter((x) => {
    if (flagged && !(x.anomalous_sessions || []).length) return false;
    if (type && callerType(x.entity, x.kind) !== type) return false;
    if (!needle) return true;
    return [x.entity, x.display, ...Object.keys(x.accounts || {}), ...(x.signals || [])].some((v) => v && String(v).toLowerCase().includes(needle));
  });
}

/** Ops by class, in the engine's order: [[class, n]]. */
export const opsList = (ops) => Object.entries(ops || {}).filter(([, n]) => n).sort((a, b) => (ORDER.get(a[0]) ?? 99) - (ORDER.get(b[0]) ?? 99));
/** Outcomes, ok first and the worst last: [[outcome, n]]. */
export const outcomesList = (o) => Object.entries(o || {}).filter(([, n]) => n).sort((a, b) => (OUT_ORDER.get(a[0]) ?? 99) - (OUT_ORDER.get(b[0]) ?? 99));
/** Authentication types, identities first: [[auth, n or list]]. */
export const authList = (a) => Object.entries(a || {}).filter(([, n]) => (Array.isArray(n) ? n.length : n)).sort((x, y) => (AUTH_ORDER.get(x[0]) ?? 99) - (AUTH_ORDER.get(y[0]) ?? 99));
export const opsText = (ops) => opsList(ops).map(([c, n]) => `${classLabel(c)} ${Number(n).toLocaleString("en-US")}`).join(" · ");

/**
 * The session panel's Storage section, from a session row: accounts, auth types, ops and outcomes, bytes, objects,
 * containers, bursts and sequences, copies, addresses and clients, changes, notes, signals.
 */
export function sessionStView(r) {
  const st = r?.storage;
  const f = r?.features?.storage;
  if (!st && !f) return null;
  const k = st || { requests: f.requests, activity: f.activity, ops: f.ops, outcomes: f.outcomes, auth: f.auth,
    accounts: Object.fromEntries((f.accounts || []).map((a) => [a, 0])), bytes_out: f.bytes_out, bytes_in: f.bytes_in,
    objects_read: f.objects_read, objects_written: f.objects_written, objects_deleted: f.objects_deleted,
    read_burst: f.read_burst, list_burst: f.list_burst, delete_burst: f.delete_burst, overwrite_burst: f.overwrite_burst,
    containers: Object.fromEntries((f.containers || []).map((c) => [c, null])), ips: Object.fromEntries((f.ips || []).map((i) => [i, null])),
    clients: Object.fromEntries((f.clients || []).map((c) => [c, 0])) };
  const conts = Object.entries(k.containers || {}).map(([c, x]) => ({ container: c, ...(x || {}) }))
    .sort((a, b) => (b.requests || 0) - (a.requests || 0));
  const ips = Object.entries(k.ips || {}).map(([ip, x]) => ({ ip, requests: typeof x === "object" && x ? x.requests : x, ok: typeof x === "object" && x ? x.ok : null }))
    .sort((a, b) => (b.requests || 0) - (a.requests || 0));
  const copies = Object.entries(k.copies || {}).map(([to, n]) => [to, typeof n === "object" && n ? n.n ?? n.requests ?? 0 : n]);
  return {
    requests: k.requests || 0, activity: k.activity || 0, first: k.first, last: k.last,
    accounts: Object.entries(k.accounts || {}).filter(([a]) => a).sort((a, b) => b[1] - a[1]),
    services: Object.keys(k.services || {}), auth: authList(k.auth), ops: opsList(k.ops), outcomes: outcomesList(k.outcomes),
    bytesOut: k.bytes_out || 0, bytesIn: k.bytes_in || 0, bytesBurst: k.bytes_burst || 0,
    objectsRead: k.objects_read || 0, objectsWritten: k.objects_written || 0, objectsDeleted: k.objects_deleted || 0, exact: k.objects_exact !== false,
    containers: conts, containersMore: k.containers_more || 0,
    readBurst: k.read_burst || 0, listBurst: k.list_burst || 0, listThenRead: k.list_then_read || 0, acctBurst: k.acct_burst || 0,
    deleteBurst: k.delete_burst || 0, overwriteBurst: k.overwrite_burst || 0, deniedThenOk: k.denied_then_success || 0, denied: k.denied || 0,
    snapshotDeletes: k.snapshot_deletes || 0, exeUploads: k.exe_uploads || 0, copies,
    ips, ipCount: Math.max(k.ip_count || 0, ips.length), clients: Object.keys(k.clients || {}),
    samples: k.samples || {}, hunt: Object.entries(k.hunt || {}), changes: k.changes || [], linked: k.linked || [],
    notes: f?.notes || [], signals: stSignals(r), summaryOnly: !st,
  };
}

/** Defender for Storage alerts and malware results that name a session (streport ``st_defender``): context only. */
export const sessionStDefender = (r) => (Array.isArray(r?.st_defender) ? r.st_defender : []);
/** "ip 192.0.2.7" / "principal x" / "uploaded a/b.zip" -> words for the session panel */
export const stDefenderWhy = (w) => {
  const s = String(w || "");
  if (s.startsWith("ip ")) return `its address ${s.slice(3)}`;
  if (s.startsWith("principal ")) return `its principal ${s.slice(10)}`;
  return s;
};

/**
 * Storage requests from one IP. The Threat IPs row's own "storage" field (when an engine writes one:
 * {requests, accounts: [name] | {name: n}, callers, outcomes, anonymous, bytes_out}) comes first; otherwise the
 * page derives it from the sessions' entries (each lists its 16 busiest addresses) and the block's anonymous
 * hunting sources. -> null when the run has no Storage request from it.
 */
export function stForIp(run, ip, row = null) {
  const want = normIp(ip) || ip;
  const own = row?.storage || row?.st || null;
  const sessions = [];
  let requests = 0, ok = 0;
  const accounts = {};
  for (const r of run?.results || []) {
    const ips = r.storage?.ips;
    if (!ips) continue;
    let n = 0, o = 0;
    for (const [k, v] of Object.entries(ips)) {
      if ((normIp(k) || k) !== want) continue;
      n += typeof v === "object" && v ? v.requests || 0 : Number(v) || 0;
      o += typeof v === "object" && v ? v.ok || 0 : 0;
    }
    if (!n) continue;
    sessions.push({ r, n });
    requests += n; ok += o;
    for (const a of Object.keys(r.storage.accounts || {})) if (a) accounts[a] = (accounts[a] || 0) + n;
  }
  const hunting = [];
  for (const x of stBlock(run)?.anonymous || []) {
    const h = Object.entries(x.hunt || {}).find(([k]) => (normIp(k) || k) === want);
    if (h) hunting.push({ account: x.account, session_id: x.session_id, paths: Array.isArray(h[1]) ? h[1][0] : h[1], failed: Array.isArray(h[1]) ? h[1][1] : null });
  }
  sessions.sort((a, b) => risk(b.r) - risk(a.r));
  if (own && typeof own === "object") {
    const acc = Array.isArray(own.accounts) ? Object.fromEntries(own.accounts.map((a, i) => [a, own.accounts.length - i])) : own.accounts || accounts;
    // ipstats.st_ip_rows writes ok / denied / throttled / anonymous_failed rather than an outcome map
    const outcomes = own.outcomes || (own.ok !== undefined
      ? Object.fromEntries([["ok", own.ok], ["denied", own.denied], ["throttled", own.throttled], ["failed", own.anonymous_failed]].filter(([, n]) => n))
      : null);
    return { source: "ipstats", requests: own.requests ?? own.events ?? requests, ok: own.ok ?? ok, accounts: acc,
      callers: Array.isArray(own.callers) ? own.callers.length + (own.callers_more || 0) : own.callers ?? new Set(sessions.map((x) => x.r.entity)).size,
      outcomes, anonymous: own.anonymous || 0, bytesOut: own.bytes_out || 0, bytesIn: own.bytes_in || 0, ops: own.ops || null,
      estimated: !!own.estimated, flag: own.flag || null, sessions, hunting };
  }
  if (!sessions.length && !hunting.length) return null;
  return { source: "sessions", requests, ok, accounts, callers: new Set(sessions.map((x) => x.r.entity)).size, outcomes: null,
    anonymous: sessions.filter((x) => callerType(x.r.entity, x.r.kind) === "anonymous").reduce((a, x) => a + x.n, 0), bytesOut: 0, flag: null, sessions, hunting };
}

/** Storage requests from the targets of a scan: the scan's own field, or its sessions' entries (ipscan rows may carry "storage"). */
export function stForScan(scan) {
  if (scan?.storage && typeof scan.storage === "object") return { source: "ipscan", ...scan.storage };
  const rows = (scan?.sessions || []).filter((s) => s.storage);
  if (!rows.length) return null;
  const accounts = {};
  for (const s of rows) for (const a of Object.keys(s.storage.accounts || {})) if (a) accounts[a] = (accounts[a] || 0) + 1;
  return { source: "sessions", sessions: rows.length, requests: rows.reduce((a, s) => a + (s.storage.requests || 0), 0),
    bytes_out: rows.reduce((a, s) => a + (s.storage.bytes_out || 0), 0), accounts };
}

/**
 * The block's accounts a search finds: text, an account whose name, subscription or resource group contains it, or
 * that has a container whose name contains it (the sessions' container lists); an address or range, the accounts
 * called from it (the sessions' addresses and the anonymous hunting sources). -> {rows: [{account row, containers}], more}
 */
export const MAX_ACCOUNTS = 20;
export function findAccounts(run, c) {
  const block = stBlock(run);
  const all = blockAccounts(block);
  if (!all.length || !c?.ok) return { rows: [], more: 0 };
  const hitConts = new Map();
  let names;
  if (c.kind === "text") {
    const needle = c.query.toLowerCase();
    names = new Set(all.filter((a) => [a.account, a.subscription, a.resource_group].some((x) => x && String(x).toLowerCase().includes(needle))).map((a) => a.account));
    for (const r of run.results || []) {
      for (const k of Object.keys(r.storage?.containers || {})) {
        const i = k.indexOf("/");
        if (i < 0 || !k.slice(i + 1).toLowerCase().includes(needle)) continue;
        const acct = k.slice(0, i);
        names.add(acct);
        const s = hitConts.get(acct) || new Set();
        s.add(k.slice(i + 1));
        hitConts.set(acct, s);
      }
    }
  } else {
    names = new Set();
    for (const r of run.results || []) {
      if (!r.storage?.ips || !Object.keys(r.storage.ips).some((ip) => inCidr(c.net, ip))) continue;
      for (const a of Object.keys(r.storage.accounts || {})) names.add(a);
    }
    for (const x of block.anonymous || []) if (Object.keys(x.hunt || {}).some((ip) => inCidr(c.net, ip))) names.add(x.account);
  }
  const exact = c.kind === "text" ? c.query.toLowerCase() : "";
  const hit = all.filter((a) => names.has(a.account)).sort((a, b) => (b.account.toLowerCase() === exact) - (a.account.toLowerCase() === exact)
    || (b.anomalous_sessions || []).length - (a.anomalous_sessions || []).length || b.requests - a.requests);
  return { rows: hit.slice(0, MAX_ACCOUNTS).map((a) => ({ ...a, containers_hit: [...(hitConts.get(a.account) || [])].sort() })), more: Math.max(0, hit.length - MAX_ACCOUNTS) };
}

/** Does a session's Storage entry match free text (an account or container): for the search box's "why". */
export function stTextWhy(r, needle) {
  const st = r?.storage;
  if (!st) return [];
  const has = (v) => v && String(v).toLowerCase().includes(needle);
  const why = [];
  if ([...Object.keys(st.accounts || {}), ...(st.changes || []).map((c) => c.account)].some(has)) why.push("storage account");
  else if (Object.keys(st.containers || {}).some((k) => has(k.slice(k.indexOf("/") + 1)))) why.push("storage container");
  return why;
}

/** A finding's or change's account text: the account, else the scope it was made at. */
export const whereText = (c) => c.account || [c.scope, c.resource_group || c.subscription].filter(Boolean).join(" ") || "?";

/**
 * The graph's storage accounts of a session (requests and Activity Log changes): [[account, {n, ok, changes}]].
 * Outcomes are per session in the compact entry, so ok is exact only for a session on one account; on more it is
 * null (the edge's failed count is then unknown, shown as "–", never a share made up from the session's).
 */
export function sessionAccounts(r) {
  const st = r?.storage;
  if (!st) return [];
  const out = new Map();
  const named = Object.entries(st.accounts || {}).filter(([a]) => a);
  const one = named.length <= 1;
  const okAll = Object.values(st.outcomes || {}).length ? st.outcomes.ok || 0 : null;
  for (const [a, n] of named) out.set(a, { n: n || 0, ok: one ? (okAll === null ? n || 0 : Math.min(n || 0, okAll)) : null, changes: 0 });
  for (const c of st.changes || []) if (c.account) { const x = out.get(c.account) || { n: 0, ok: 0, changes: 0 }; x.changes++; out.set(c.account, x); }
  return [...out.entries()];
}

/** A campaign's Storage summary (campaigns.py _st_summary): one line of what its members did in Azure Storage. */
export function stCampaignText(k) {
  if (!k) return "";
  const n = (x) => Number(x || 0).toLocaleString("en-US");
  const p = (x, one, many = `${one}s`) => `${n(x)} ${x === 1 ? one : many}`;
  const parts = [`${p(k.sessions, "member session")} with ${p(k.requests, "request")}`];
  if (k.objects_read) parts.push(`${p(k.objects_read, "object")} read${k.bytes_out ? ` (${fmtBytes(k.bytes_out)})` : ""}`);
  if (k.objects_deleted) parts.push(`${n(k.objects_deleted)} deleted`);
  if (k.overwritten) parts.push(`${n(k.overwritten)} overwritten in place`);
  if (k.copied_out) parts.push(`${p(k.copied_out, "copy", "copies")} to another account`);
  if (k.changes) parts.push(p(k.changes, "Activity Log change"));
  if (k.credentials?.length) parts.push(p(k.credentials.length, "key, SAS or anonymous caller", "keys, SAS or anonymous callers"));
  return parts.join(" · ");
}
