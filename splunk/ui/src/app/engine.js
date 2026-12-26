// The page's engine: answers the same calls as fortiprint's in-browser engine, but
// the work is done in Splunk, by entraprint's Python search commands on the search
// head. The baseline (vectors, profiles, thresholds) lives there, in
// $SPLUNK_HOME/var/lib/entraprint/<baseline>/, shared with the scheduled alert.
//
// As on fortiprint's page, collecting data and using it are two steps:
//
//   status / vdbStats   | entraprintstate action=list, action=info, action=dataset
//   loadSplunk          `entraprint_data` | fields _raw | entraprintcollect purpose=baseline|live
//                       (entraprint_data = (`entraprint_base`) OR (`entraprint_kv`): Entra ID and Key Vault)
//                       (the parsed records are kept on the search head, per Splunk user)
//   buildBaseline       | entraprintstate action=build mode=replace|append
//   detect              | entraprintstate action=detect [learn=t] [outlier_threshold=..]
//                       (re-score: the same, on the same collected data)
//   sessionDetail       the last run (in memory), or | entraprintstate action=session
//   query / tune        | entraprintstate action=query / action=tune
//   setConfig (cfg)     | entraprintstate action=set (admin_all_objects)
//   patterns            the run's block run.x.patterns, or | entraprintstate action=patterns (unscored: a run
//                       is open but carries no pattern scores, e.g. an older imported report)
//   context, runContext Splunk ES context (escontext.js): notables, risk, threat_activity, ip_intel
//                       of IPs and users, as the user; detect's ip_intel pre-pass reads
//                       | entraprintstate action=ips and passes threat_ips="..." to action=detect
//   export / import     the open run as Report JSON, JSONL or CSV; a Report JSON reopened
//                       read-only (importReport / leaveImport); the baseline (action=info +
//                       action=sessions) and the configuration as JSON; a config JSON compared
//                       and applied (previewConfig / applyConfig). Formats: transfer.js
//
// The last run is kept in page memory only. Page preferences (base search,
// baseline name, time ranges, theme) are kept in localStorage.
import { SplunkClient, csrfFromCookie } from "../splunk/rest.js";
import { buildGraph, columnsLayout, forceLayout } from "./graph.js";
import { pca2, umapLayout, sparseStats } from "./project.js";
import { cidrWhere, errorText, parseTargets, prefilterTerms, shortCidr, splitItems } from "./target.js";
import * as ES from "./escontext.js";
import { reportFromRun, runFileName, resultsJsonl, resultsCsv, parseReport, rowsFromReport, configDoc, parseConfig, configDiff, configPatch, baselineDoc } from "./transfer.js";

const PREFS_KEY = "entraprint:prefs";
const PROGRESS_TAG = "ENTRAPRINT_PROGRESS ";
// Kept for compatibility (exported before target.js); validation now uses parseTargets.
export const IP_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)$/;

/**
 * The scan's search: the identities that signed in from the IP (a subsearch on the raw IP), then
 * all their records in the range, so each session is complete, and the IP's own records (sign-in
 * attempts for account names that do not exist have no identity).
 */
/**
 * The scan's target as the engine is asked for it: one address in its short normal form (the
 * single-IP search as it always was), else the normalised ranges joined. The page's Copy SPL and
 * m_ipScan both use it, so the copied search is the one that runs. Throws on invalid input.
 */
export function targetText(text) {
  const t = parseTargets(splitItems(String(text ?? "").trim()));
  if (t.errors.length) throw new Error(errorText(t.errors));
  return t.cidrs.length === 1 && /\/(32|128)$/.test(t.cidrs[0]) && t.query.length === 1 ? shortCidr(t.cidrs[0]) : t.cidrs.map(shortCidr).join(", ");
}

export function ipScanSpl(baseSearch, ip, compare, b) {
  const raw = baseSearch.trim().replace(/^search\s+/, "");
  if (/[,/\s]/.test(ip.trim())) return ipScanTargetsSpl(baseSearch, ip, compare, b);
  const opts = `ip=${ip} compare=${compare ? "t" : "f"} baseline=${b}`;
  if (raw.startsWith("|")) return `${raw}\n| search "${ip}"\n| fields _raw\n| entraprintipscan ${opts}`;
  const ids = `[search ${raw} "${ip}"\n  | spath output=uid path=properties.userId | spath output=spid path=properties.servicePrincipalId\n`
    + `  | eval t=coalesce(if(len(uid)>8, uid, null()), if(len(spid)>8, spid, null()))\n`
    + `  | where isnotnull(t) AND t!="00000000-0000-0000-0000-000000000000" | stats values(t) as t\n`
    + `  | eval search=if(isnull(t), "\\"${ip}\\"", "(\\"${ip}\\" OR \\"" . mvjoin(t, "\\" OR \\"") . "\\")") | fields search]`;
  return `search ${raw} ${ids}\n| fields _raw\n| entraprintipscan ${opts}`;
}

/**
 * The scan's search for several addresses or ranges (or one range): the same two steps, kept
 * cheap and exact for ranges.
 *
 *   subsearch  `base` <raw-term prefilter>        (prefilterTerms: "a.b.c.d", TERM(a.b.c.*), TERM(a.b.*))
 *              | spath the sign-in's IP (properties.ipAddress, else callerIpAddress)
 *              | where cidrmatch("<cidr>", ip) OR ...           (exact: the prefilter is a superset)
 *              | the identities (userId / servicePrincipalId) of those sign-ins
 *              -> search = (<prefilter>) OR "<id>" OR ...      (the target's own records, and every
 *                                                                record of its identities)
 *   main       `base` [subsearch] | fields _raw | entraprintipscan ip="<cidrs>"
 *
 * The raw terms come from normalised CIDRs only. An IPv6 range has no raw term (an address has
 * many spellings, and ":" is a minor breaker), so with one the subsearch reads every event of the
 * time range, and returns the exact addresses it saw (up to 1,000) in place of the prefilter.
 * entraprintipscan then keeps exactly the sessions with a sign-in in the ranges.
 */
export function ipScanTargetsSpl(baseSearch, text, compare, b) {
  const { cidrs, errors } = parseTargets(splitItems(text));
  if (errors.length) throw new Error(errorText(errors));
  const raw = baseSearch.trim().replace(/^search\s+/, "");
  const opts = `ip="${cidrs.map(shortCidr).join(",")}" compare=${compare ? "t" : "f"} baseline=${b}`;
  const { terms, complete } = prefilterTerms(cidrs);
  const pre = complete ? `(${terms.join(" OR ")})` : "";
  const ipOf = "spath output=ip path=properties.ipAddress | spath output=cip path=callerIpAddress | eval ip=coalesce(ip, cip)";
  if (raw.startsWith("|")) return `${raw}\n${pre ? `| search ${pre}\n` : ""}| ${ipOf}\n| where ${cidrWhere(cidrs)}\n| fields _raw\n| entraprintipscan ${opts}`;
  const esc = (x) => x.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  // the target's own records: the prefilter, or (IPv6 ranges) the addresses seen, only address characters
  const own = complete ? `"${esc(pre)}"`
    : `if(isnull(ip), "\\"entraprint-no-match\\"", "(\\"" . mvjoin(mvindex(ip, 0, 999), "\\" OR \\"") . "\\")")`;
  const ids = `[search ${raw}${pre ? ` ${pre}` : ""}\n  | ${ipOf}\n  | where ${cidrWhere(cidrs)}\n`
    + `  | spath output=uid path=properties.userId | spath output=spid path=properties.servicePrincipalId\n`
    + `  | eval t=coalesce(if(len(uid)>8, uid, null()), if(len(spid)>8, spid, null()))\n`
    + `  | eval t=if(t=="00000000-0000-0000-0000-000000000000", null(), t) | stats values(t) as t values(ip) as ip\n`
    + `  | eval ip=mvfilter(match(ip, "^[0-9A-Fa-f:.]+$")), own=${own}\n`
    + `  | eval search=if(isnull(t), own, own . " OR (\\"" . mvjoin(t, "\\" OR \\"") . "\\")") | fields search]`;
  return `search ${raw} ${ids}\n| fields _raw\n| entraprintipscan ${opts}`;
}

/** The newest progress line the engine wrote to the job's search.log (entraprint/progress.py), or null. */
export function lastProgress(log) {
  const at = log.lastIndexOf(PROGRESS_TAG);
  if (at < 0) return null;
  const end = log.indexOf("\n", at);
  try { return JSON.parse(log.slice(at + PROGRESS_TAG.length, end < 0 ? undefined : end)); } catch { return null; }
}
export const DEFAULT_SETTINGS = {
  baseline: "default",
  baseSearch: "`entraprint_data`",
  baselineEarliest: "-30d@d", baselineLatest: "@d",
  detectEarliest: "-24h@h", detectLatest: "now",
  prefsVersion: 2,
};
const PREFS_VERSION = 2;   // 2: 0.7.0 (base search `entraprint_data`); absent before
const NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;
const q = (v) => `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const jsonRows = (rows) => rows.map((r) => JSON.parse(r.json));

/** Saved preferences over the defaults. The default base search before Key Vault support (0.7.0) was
 *  `entraprint_base` (Entra ID only). Preferences saved before 0.7.0 (no prefsVersion) that kept it
 *  move to `entraprint_data`, which adds the Key Vault records, once: the result carries
 *  prefsVersion, so a user who picks `entraprint_base` later (to leave Key Vault out) keeps it. Any
 *  other base search is the user's and is kept. */
export function migratePrefs(saved) {
  const old = !saved || !saved.prefsVersion;
  const p = { ...DEFAULT_SETTINGS, ...(saved || {}), prefsVersion: PREFS_VERSION };
  if (old && String(p.baseSearch || "").trim() === "`entraprint_base`") p.baseSearch = DEFAULT_SETTINGS.baseSearch;
  return p;
}

function loadPrefs() {
  try { return migratePrefs(JSON.parse(localStorage.getItem(PREFS_KEY) || "{}")); } catch { return { ...DEFAULT_SETTINGS }; }
}

/** {fields, columns} pages -> [{field: value}] */
function rowsOf(pages) {
  const out = [];
  for (const p of pages) {
    const n = p.columns[0]?.length || 0;
    for (let i = 0; i < n; i++) {
      const r = {};
      p.fields.forEach((f, j) => { r[typeof f === "string" ? f : f.name] = p.columns[j][i]; });
      out.push(r);
    }
  }
  return out;
}

/** engine calls that need live Splunk data: refused while an imported report is open (read-only) */
export const LIVE_CALLS = new Set(["loadSplunk", "buildBaseline", "detect", "tune", "ipScan", "openIpScanRun"]);
export const READ_ONLY = "An imported report is open (read-only): leave it (the banner's button) to search, build, analyse, tune or save thresholds.";
// eslint-disable-next-line no-undef
const PAGE_VERSION = typeof __EP_VERSION__ === "string" ? __EP_VERSION__ : "";

/** The scan of entraprintipscan's "_ipscan" rows: one row with the JSON, or, for a long scan,
 * rows of {part, parts, text} slices joined in part order (as a long report block is). */
export function scanHead(heads) {
  const first = JSON.parse(heads[0].json);
  if (first.parts === undefined) return first;
  const texts = [];
  for (const h of heads) { const p = JSON.parse(h.json); texts[p.part] = p.text; }
  if (texts.filter((t) => t !== undefined).length !== first.parts) throw new Error("entraprintipscan's result arrived incomplete");
  return JSON.parse(texts.join(""));
}

export class EngineClient {
  constructor(env) {
    this.env = env;
    this.mode = "splunk";
    this.listeners = new Set();
    this.settings = loadPrefs();
    this.run = null;
    this.info = null;
    this.baselines = [];
    this.tuneResult = null;
    this.datasets = { baseline: null, live: null }; // what Search Splunk collected (entraprintcollect)
    this.vectors = null; // baseline vectors for the map: {key, rows}
    this.abort = null;
    this.sid = null;
    this.es = { settings: ES.loadSettings(), gen: 0, store: null, fetcher: null };
    this.imported = null; // {file, at, baseline, engine, exported_at, exported_by} while a Report JSON is open
    this.beforeImport = null; // the run that was open before it, back when it is left
  }

  async start() { return this; }
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  _emit(ev) { for (const fn of this.listeners) fn(ev); }
  _progress(op, done, total, phase) { this._emit({ type: "progress", op, done, total, phase }); }
  log(level, message) { this._emit({ type: "log", level, message }); }

  get client() {
    // the CSRF token changes when the user logs in again: read it fresh
    const csrf = csrfFromCookie(document.cookie, this.env.port) || this.env.csrf;
    return new SplunkClient({ splunkdPath: this.env.splunkdPath, csrf, app: this.env.app, user: this.env.user });
  }

  cancel() {
    this.abort?.abort();
  }

  /** Run one search and return its rows. */
  /**
   * Run one search and return its rows. With follow, the engine's own progress (the step it is
   * on, its count, the steps done and their seconds) is read from the job's search.log while
   * it runs and sent with each progress event as `engine`.
   */
  async search(spl, { earliest, latest, op = "search", phase = "Splunk search", follow = false } = {}) {
    if (!this.env.inSplunk) throw new Error("Open this page inside Splunk Web: the engine runs as Splunk search commands.");
    const ctl = new AbortController();
    this.abort = ctl;
    const pages = [];
    let engine = null, job = null;
    const t0 = Date.now();
    const emit = (done, total, text) => this._emit({ type: "progress", op, done, total, phase: text, engine, job, wall: (Date.now() - t0) / 1000 });
    try {
      const r = await this.client.run(spl, {
        earliest, latest, signal: ctl.signal, onPage: (p) => pages.push(p),
        onLog: follow ? (log) => { const e = lastProgress(log); if (e) engine = e; } : undefined,
        onProgress: (p) => {
          if (p.state !== "FETCHING") job = { state: p.state, events: p.events, scanned: p.scanned, results: p.results, progress: p.progress };
          emit(p.state === "FETCHING" ? p.fetched : Math.round(100 * (p.progress || 0)),
            p.state === "FETCHING" ? p.results : 100, p.state === "FETCHING" ? "reading results" : `${phase} · ${(p.state || "").toLowerCase()}${p.events ? ` · ${p.events.toLocaleString()} events` : ""}`);
        },
      });
      for (const w of r.warnings) this.log("warn", w);
      return rowsOf(pages);
    } finally {
      if (this.abort === ctl) this.abort = null;
    }
  }

  state(args, opts) {
    const b = this.settings.baseline;
    return this.search(`| entraprintstate baseline=${q(b)} ${args}`, { earliest: "", latest: "", ...opts });
  }

  async call(name, args = {}) {
    const fn = this[`m_${name}`];
    if (!fn) throw new Error(`unknown engine call ${name}`);
    if (this.imported && LIVE_CALLS.has(name)) throw new Error(READ_ONLY);
    return fn.call(this, args);
  }

  // ---- status
  async m_init() { return {}; }

  async m_status() {
    if (this.env.inSplunk) {
      // A read still running when Settings switches the baseline must not put the old
      // baseline's info back: read into locals, and start over if the name changed meanwhile.
      const name = this.settings.baseline;
      const list = await this.search("| entraprintstate action=list", { phase: "Reading baselines" });
      const baselines = list.map((r) => ({ name: r.baseline, sessions: Number(r.sessions), identities: Number(r.identities), saved: Date.parse(r._time) / 1000 }));
      const info = baselines.some((b) => b.name === name) ? JSON.parse((await this.state("action=info", { phase: "Reading the baseline" }))[0].json) : null;
      const ds = await this.state("action=dataset", { phase: "Reading collected data" });
      if (this.settings.baseline !== name) return this.m_status();
      this.baselines = baselines;
      this.info = info;
      this.datasets = { baseline: null, live: null };
      for (const r of ds) this.datasets[r.purpose] = JSON.parse(r.json);
    }
    const i = this.info;
    return {
      baseline: i ? { name: i.baseline, sessions: i.sessions, identities: i.identities, profiles: i.profiles, kinds: i.kinds,
                      built_at: i.built * 1000, from: i.from, to: i.to, path: i.path, embedder: i.embedder }
        : { name: this.settings.baseline, sessions: 0, identities: 0 },
      baselines: this.baselines,
      datasets: this.datasets,
      cfg: i?.cfg || null,
      cisa: i?.cisa || null,  // the CISA ARTEX table and whether matching is on (entraprintstate action=info)
      settings: this.settings,
      tune: this.tuneResult,
      run: this.run ? this.run.summary : null,
      imported: this.imported,
    };
  }

  async m_getRun() { return this.run; }

  m_setConfig({ settings, cfg } = {}) {
    if (settings) {
      if (settings.baseline !== undefined && !NAME.test(settings.baseline)) throw new Error("A baseline name is letters, digits, _ . - (up to 64)");
      const before = this.settings.baseline;
      this.settings = { ...this.settings, ...settings };
      try { localStorage.setItem(PREFS_KEY, JSON.stringify(this.settings)); } catch { /* storage blocked */ }
      if (this.settings.baseline !== before) { this.tuneResult = null; this.vectors = null; }
    }
    if (cfg) {
      if (this.imported) throw new Error(READ_ONLY);
      const parts = [];
      if (cfg.outlier_threshold !== undefined) parts.push(`outlier_threshold=${Number(cfg.outlier_threshold)}`);
      if (cfg.cluster_threshold !== undefined) parts.push(`cluster_threshold=${Number(cfg.cluster_threshold)}`);
      if (parts.length) return this.state(`action=set ${parts.join(" ")}`, { phase: "Saving thresholds" });
    }
    return {};
  }

  m_resetConfig() {
    const b = this.settings.baseline;
    this.settings = { ...DEFAULT_SETTINGS, baseline: b };
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(this.settings)); } catch { /* storage blocked */ }
    return {};
  }

  // ---- SPL
  spl() {
    const s = this.settings;
    // a REST search job needs the leading "search" command unless the search starts with a pipe
    const base = /^\s*(\||search\b)/.test(s.baseSearch) ? s.baseSearch.trim() : `search ${s.baseSearch.trim()}`;
    const b = q(s.baseline);
    return {
      collect: (purpose) => `${base}\n| fields _raw\n| entraprintcollect purpose=${purpose} baseline=${b}`,
      collectBaseline: `${base}\n| fields _raw\n| entraprintcollect purpose=baseline baseline=${b}`,
      build: `| entraprintstate baseline=${b} action=build mode=replace`,
      collectLive: `${base}\n| fields _raw\n| entraprintcollect purpose=live baseline=${b}`,
      detect: `| entraprintstate baseline=${b} action=detect`,
      baseline: `${base}\n| fields _raw\n| entraprintbaseline baseline=${b}`,
      alert: `${base}\n| fields _raw\n| entraprintdetect baseline=${b} recent=3600 min_risk=3`,
      ipscan: (ip, compare) => ipScanSpl(s.baseSearch, ip, compare, b),
    };
  }
  m_getSpl() { const { collect, ipscan, ...rest } = this.spl(); return rest; }

  // ---- one IP: every session with a sign-in from it, with or without the baseline
  async m_ipScan({ ip, earliest, latest, compare = true }) {
    ip = targetText(ip);
    const rows = await this.search(this.spl().ipscan(ip, compare), { earliest, latest, op: "ipScan", follow: true,
      phase: `Searching Splunk for ${ip} and the identities that used it` });
    const heads = rows.filter((r) => r.session_id === "_ipscan");
    if (!heads.length) throw new Error("entraprintipscan returned no row");
    const scan = scanHead(heads);
    scan.source = { ...scan.source, range: [earliest, latest] };
    this.ipScanResult = { scan, runRows: compare ? rows.filter((r) => r.session_id !== "_ipscan") : null };
    return scan;
  }
  m_getIpScan() { return this.ipScanResult?.scan || null; }
  /** the scan's sessions as the page's run (Overview, Anomalies, graph); with the baseline only */
  m_openIpScanRun() {
    const r = this.ipScanResult;
    if (!r?.runRows) throw new Error("Scan with the baseline to open the sessions as a run");
    const run = this.buildRun(r.runRows, { ...r.scan.source, ip: r.scan.ip });
    run.summary.ip = r.scan.ip;
    run.summary.target = r.scan.target ? { ...r.scan.target, compare: true } : null; // the page's target banner
    return run;
  }

  /** SPL that finds the raw events of one identity's session */
  rawSpl(entity) {
    const id = entity.startsWith("sp:") ? entity.slice(3) : entity;
    return `${this.settings.baseSearch} ${q(id)}`;
  }

  // ---- step 1: collect (Search Splunk)
  async m_loadSplunk({ purpose, earliest, latest }) {
    const rows = await this.search(this.spl().collect(purpose), { earliest, latest, op: "loadSplunk", follow: true, phase: `Searching Splunk for the ${purpose === "baseline" ? "baseline" : "data to analyse"}` });
    if (!rows.length) throw new Error("entraprintcollect returned no row");
    const ds = JSON.parse(rows[0].json);
    ds.source = { ...ds.source, range: [earliest, latest] };
    this.datasets = { ...this.datasets, [purpose]: ds };
    for (const w of ds.warnings || []) this.log("warn", w);
    return ds;
  }

  // ---- step 2: baseline
  async m_buildBaseline({ mode = "replace" } = {}) {
    if (!this.datasets.baseline?.sessions) throw new Error("Search Splunk for the baseline range first");
    const rows = await this.state(`action=build mode=${mode === "append" ? "append" : "replace"}`, { op: "buildBaseline", follow: true, phase: mode === "append" ? "Adding to the baseline on the search head" : "Building the baseline on the search head" });
    this.tuneResult = null; this.vectors = null;
    if (!rows.length) throw new Error("The baseline build returned no row");
    const r = rows[0];
    try { r.timing = JSON.parse(r.timing); } catch { r.timing = null; }
    return r;
  }

  m_tune({ outlierPct = 0.5, margin = 0.02 } = {}) {
    return this.state(`action=tune outlier_pct=${Number(outlierPct)} margin=${Number(margin)}`, { op: "tune", follow: true, phase: "Tuning on the search head" })
      .then((rows) => { this.tuneResult = JSON.parse(rows[0].json); this.tuneResult.at *= 1000; return this.tuneResult; });
  }

  // ---- step 2: detection, on what Search Splunk collected (rescore: again, other thresholds)
  async m_detect({ outlier, cluster, learn = false, rescore = false } = {}) {
    if (!this.datasets.live?.sessions) throw new Error("Search Splunk for the range to analyse first");
    let args = "action=detect";
    if (learn && !rescore) args += " learn=t";
    if (outlier !== undefined && outlier !== "" && outlier !== null) args += ` outlier_threshold=${Number(outlier)}`;
    if (cluster !== undefined && cluster !== "" && cluster !== null) args += ` cluster_threshold=${Number(cluster)}`;
    const feed = await this.esFeed({ learn: learn && !rescore });
    if (feed?.entries?.length) args += ` threat_ips=${q(feed.entries.join(","))}`;
    const rows = await this.state(args, { op: "detect", follow: true, phase: rescore ? "Re-scoring on the search head" : "Detecting on the search head" });
    const run = this.buildRun(rows);
    run.esFeed = feed;
    if (rescore) run.summary.source = { ...run.summary.source, rescored: true };
    if (run.summary.learned) { this.vectors = null; this.log("info", `${run.summary.learned} clean sessions added to the baseline`); }
    return run;
  }

  /** rows of entraprintdetect output=ui -> the page's run */
  buildRun(rows, source) {
    const head = rows.find((r) => r.session_id === "_run");
    if (!head) throw new Error("entraprintdetect returned no run summary");
    const meta = JSON.parse(head.json);
    // report-level blocks of the engine's enrich steps (entraprint/enrich.py): rows "_x:<name>"
    const isBlock = (r) => typeof r.session_id === "string" && r.session_id.startsWith("_x:");
    const x = {};
    const parts = {}; // a long block comes in several rows (uidata.block_rows): joined in part order
    for (const r of rows.filter(isBlock)) {
      const b = JSON.parse(r.json), name = r.session_id.slice(3);
      if (b.parts === undefined) x[name] = b.block;
      else (parts[name] ||= [])[b.part] = b.text;
    }
    for (const [name, p] of Object.entries(parts)) {
      try { x[name] = JSON.parse(p.join("")); } catch { this.log("warn", `The ${name} block arrived incomplete (${p.filter((t) => t !== undefined).length} parts)`); }
    }
    const results = jsonRows(rows.filter((r) => r !== head && !isBlock(r))).sort((a, b) => a.start - b.start);
    for (const r of results) {
      r.risk = r.analysis?.risk_score ?? 0;
      r.signal_kinds = r.signals.map((s) => s.kind);
    }
    const anomalies = results.filter((r) => r.types.length).sort((a, b) => b.analysis.risk_score - a.analysis.risk_score || a.nn_score - b.nn_score);
    const clusters = new Set(anomalies.filter((a) => a.cluster).map((a) => a.cluster.id));
    const hist = { lo: 0, hi: 1, counts: new Array(40).fill(0) };
    const lo = Math.min(0, ...results.map((r) => r.nn_score));
    hist.lo = Math.floor(lo * 10) / 10;
    const w = (hist.hi - hist.lo) / 40;
    for (const r of results) hist.counts[Math.min(39, Math.max(0, Math.floor((r.nn_score - hist.lo) / w)))]++;
    const at = meta.at * 1000;
    source = source || { ...(meta.source || {}), range: this.datasets.live?.source?.range };
    this.run = {
      meta, // the "_run" row as the engine sent it: a Report JSON exports it unchanged (transfer.js runMeta)
      at, baseline: meta.baseline, results, anomalies, thresholds: meta.thresholds, score_hist: hist, x,
      summary: {
        at, baseline: meta.baseline, records: meta.records, skipped: meta.skipped, sessions: results.length, anomalies: anomalies.length,
        outliers: anomalies.filter((a) => a.types.includes("OUTLIER")).length, clusters: clusters.size,
        identities: new Set(anomalies.map((a) => a.entity)).size, thresholds: meta.thresholds,
        learned: meta.learned || 0, timing: meta.timing || null, source,
      },
    };
    return this.run;
  }

  // ---- Splunk ES context (escontext.js; DESIGN.md "Splunk ES context")
  esFetcher() {
    if (!this.env.inSplunk) throw new Error("Splunk ES context needs Splunk Web");
    const f = this.es.fetcher || (this.es.fetcher = new ES.EsContextFetcher({ client: this.client, user: this.env.user, app: this.env.app }));
    f.client = this.client; // a fresh CSRF token
    return f;
  }

  m_contextSettings() {
    return { settings: this.es.settings, probe: this.es.fetcher?.probed || null, inSplunk: !!this.env.inSplunk, demo: !!this.demo };
  }

  m_setContextSettings({ settings }) {
    this.es.settings = ES.saveSettings({ ...this.es.settings, ...settings });
    this.es.gen++;
    this.es.store = null;
    return this.m_contextSettings();
  }

  /** What the role can read (ES app, notable macro plan, indexes, ip_intel), cached 10 minutes */
  async m_contextProbe({ force = false } = {}) {
    // "Check now" also forgets the looked-up values, so a source that failed is searched again
    if (force) { this.es.gen++; this.es.store = null; }
    return this.esFetcher().probe({ force });
  }

  /**
   * The ES context of IPs and users (the session panel, the IP scan, the Anomalies column).
   * Values are validated and capped (settings max_ips / max_users, with counters; values that
   * are not a global IP are counted in cut.skipped_ips, those not a user principal name in
   * cut.invalid_users); looked-up values
   * are kept for the page session until the settings change or "Check now", except those that a
   * source failed for: they are searched again on the next call.
   * -> {enabled, sources, ips: {ip: {nb, risk, ta, ti}}, users: {u: {nb, risk}}, cut, scored, es}
   */
  async m_context({ ips = [], users = [] } = {}) {
    const s = this.es.settings;
    if (!s.enabled) return { enabled: false };
    const want = (arr, ok, max) => {
      const all = [...new Set(arr)], v = all.filter(ok);
      return [v.slice(0, max), Math.max(0, v.length - max), all.length - v.length];
    };
    const [ip, ipCut, ipSkip] = want(ips.map((x) => ES.canonIp(x) || String(x)), (x) => ES.canonIp(x) === x && ES.isGlobal(x), s.max_ips);
    const [us, usCut, usBad] = want(users, (u) => { try { ES.checkUser(u); return true; } catch { return false; } }, s.max_users);
    const gen = this.es.gen;
    const st = this.es.store && this.es.store.gen === gen ? this.es.store : (this.es.store = { gen, ips: new Map(), users: new Map(), sources: {}, plan: null, es: null });
    const missIp = ip.filter((x) => !st.ips.has(x)), missUs = us.filter((x) => !st.users.has(x));
    let tmp = null;
    if (missIp.length || missUs.length) {
      const r = await this.esFetcher().lookup({ ips: missIp, users: missUs, settings: s });
      if (this.es.gen !== gen) return this.m_context({ ips, users });
      // a value that a source failed for is answered now but not kept: the next call searches again
      const failed = Object.values(r.sources || {}).some((x) => x.status === "error");
      const into = failed ? { ips: new Map(), users: new Map() } : st;
      for (const [k, v] of Object.entries(r.ips)) into.ips.set(k, { ...v, sources: r.sources });
      for (const [k, v] of Object.entries(r.users)) into.users.set(k, { ...v, sources: r.sources });
      if (failed) tmp = into;
      st.sources = r.sources; st.plan = r.plan; st.es = r.es; st.at = r.at;
    }
    const get = (m, k) => tmp?.[m].get(k) || st[m].get(k);
    const rank = { error: 4, not_available: 3, partial: 2, ok: 1, off: 0 };
    const sources = {};
    for (const e of [...ip.map((x) => get("ips", x)), ...us.map((x) => get("users", x))]) {
      for (const [n, v] of Object.entries(e?.sources || {})) if (!sources[n] || rank[v.status] > rank[sources[n].status]) sources[n] = v;
    }
    const pick = (m, keys) => Object.fromEntries(keys.map((k) => { const { sources: _s, ...rest } = get(m, k) || {}; return [k, rest]; }));
    const feed = this.run?.x?.escontext?.feed;
    return { enabled: true, gen, at: st.at, plan: st.plan, es: st.es, lookback_days: s.lookback_days, ti_mode: s.ti_mode,
             sources: Object.keys(sources).length ? sources : st.sources, ips: pick("ips", ip), users: pick("users", us),
             cut: { ips: ipCut, users: usCut, skipped_ips: ipSkip, invalid_users: usBad }, scored: feed?.hit_ips || [], fed: this.run?.esFeed || null };
  }

  /** The run's scope (report block escontext: the anomalous IPs and users first) looked up at once */
  async m_runContext() {
    const sc = this.run?.x?.escontext?.scope;
    if (!this.es.settings.enabled) return { enabled: false };
    if (!sc) return { enabled: true, scope: null, sources: {}, ips: {}, users: {} };
    const r = await this.m_context({ ips: sc.ips, users: sc.users });
    return { ...r, scope: sc };
  }

  /** The ip_intel pre-pass of a detect run: the guarded entries for threat_ips=, or null */
  async esFeed({ learn = false } = {}) {
    const s = this.es.settings;
    if (!s.enabled || s.ti_mode !== "feed" || !this.env.inSplunk) return null;
    if (learn) { this.log("info", "Threat intel from ES is not fed to a learning run: a feed never reaches the baseline"); return { status: "off", reason: "learn", entries: [] }; }
    try {
      const rows = await this.state("action=ips", { phase: "Listing the window's IPs for ES threat intel" });
      const w = JSON.parse(rows[0].json);
      this._progress("detect", 0, 0, "Looking the window's IPs up in ES threat intel (ip_intel)");
      // Cancel stops the pre-pass's searches, and the detect run does not start
      const ctl = new AbortController();
      this.abort = ctl;
      let f;
      try {
        f = await this.esFetcher().feed({ window: w.ips, settings: s, signal: ctl.signal });
        if (ctl.signal.aborted) throw new DOMException("cancelled", "AbortError");
      } finally { if (this.abort === ctl) this.abort = null; }
      return { ...f, window_cut: w.cut };
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      this.log("warn", `ES threat intel not fed: ${ES.REASONS[ES.classify(e)] || e.message}`);
      return { status: "error", reason: ES.classify(e), entries: [] };
    }
  }

  m_clear({ what }) { if (what === "run" || what === "all") this.run = null; return {}; }

  // ---- known-pattern library (entraprint/patternrun.py): the run's block "patterns", or, with no
  // run, the library the baseline uses (| entraprintstate action=patterns), without counts
  async m_patterns() {
    if (this.run?.x?.patterns) return this.run.x.patterns;
    const rows = await this.state("action=patterns", { phase: "Reading the pattern library" });
    const r0 = rows[0] || {};
    return { version: r0.version, library: rows.length, scope: null, source: r0.source || null,
             ...(r0.error ? { error: r0.error } : {}), ...(this.run ? { unscored: true } : {}), patterns: rows.map((r) => JSON.parse(r.json)) };
  }

  // ---- campaigns (entraprint/campaigns.py): the run's block "campaigns"; the campaigns the
  // baseline remembers from learning runs (| entraprintstate action=campaigns), newest first
  async m_campaigns() { return this.run?.x?.campaigns || null; }
  async m_campaignHistory() {
    const rows = await this.state("action=campaigns", { phase: "Reading the remembered campaigns" });
    return { rows: rows.map((r) => JSON.parse(r.json)) };
  }

  // ---- sessions
  async m_sessionDetail({ sessionId }) {
    const live = this.run?.results.find((r) => r.session_id === sessionId);
    if (live) {
      // kvHistory: the run's Key Vault block says whether the baseline has Key Vault history; the
      // engine writes the "no history" note into the features of anomalous sessions only
      // (stHistory: the same for Azure Storage, from the run's storage block)
      const kvb = this.run?.x?.keyvault;
      const stb = this.run?.x?.storage;
      return { collection: "live", doc: { ...live, text: live.fingerprint }, anomaly: live.types.length ? live : null,
               neighbours: live.neighbours, spl: this.rawSpl(live.entity), kvHistory: kvb ? kvb.history !== false : null,
               stHistory: stb ? stb.history !== false : null };
    }
    const rows = await this.state(`action=session session_id=${q(sessionId)}`, { phase: "Reading the baseline session" });
    const m = JSON.parse(rows[0].json);
    const signals = (m.signals || []).map((k) => (typeof k === "string" ? { kind: k } : k));
    return { collection: "baseline", doc: { ...m, signals, end: m.end || m.start }, anomaly: null, neighbours: null, spl: this.rawSpl(m.entity) };
  }

  m_prompt({ sessionId }) {
    const a = this.run?.results.find((r) => r.session_id === sessionId);
    if (!a?.prompt) throw new Error("No prompt: the session is not an anomaly of the last run");
    return { prompt: a.prompt };
  }

  async m_query({ sessionId, collection = "baseline", k = 10, scope = "any", entity, minScore, after, before }) {
    const live = this.run?.results.find((r) => r.session_id === sessionId);
    if (collection === "live") {
      // search the last run in the page (exact cosine over its sparse vectors)
      const src = live || (await this.m_sessionDetail({ sessionId })).doc;
      if (!src.vector) throw new Error("No vector for that session");
      const t0 = performance.now();
      const qv = new Map(src.vector);
      const ent = entity || src.entity;
      const hits = [];
      for (const r of this.run?.results || []) {
        if (r.session_id === sessionId) continue;
        if ((scope === "only" && r.entity !== ent) || (scope === "exclude" && r.entity === ent)) continue;
        if ((after !== undefined && r.start < after) || (before !== undefined && r.start > before)) continue;
        let s = 0;
        for (const [j, v] of r.vector) { const x = qv.get(j); if (x !== undefined) s += x * v; }
        if (minScore !== undefined && s < minScore) continue;
        hits.push({ score: Math.round(s * 1e4) / 1e4, meta: { session_id: r.session_id, entity: r.entity, display: r.display, start: r.start }, text: r.fingerprint });
      }
      hits.sort((a, b) => b.score - a.score);
      return { hits: hits.slice(0, k), searched: this.run?.results.length || 0, ms: performance.now() - t0, query: { nnz: qv.size } };
    }
    let args = `action=query k=${Number(k)} scope=${scope}`;
    if (live) args += ` vector=${q(live.vector.map(([j, v]) => `${j}:${v}`).join(","))}`;
    else args += ` session_id=${q(sessionId)}`;
    if (entity || (live && scope !== "any")) args += ` entity=${q(entity || live.entity)}`;
    if (minScore !== undefined) args += ` min_score=${Number(minScore)}`;
    if (after !== undefined) args += ` after=${Number(after)}`;
    if (before !== undefined) args += ` before=${Number(before)}`;
    const rows = await this.state(args, { phase: "Searching the vector store" });
    return JSON.parse(rows[0].json);
  }

  async m_vdbStats() {
    const out = { baseline: this.info?.store || null, files: this.info?.files || null, path: this.info?.path || null };
    if (this.run) out.live = sparseStats(this.run.results.map((r) => r.vector), this.info?.store?.dim || 2048, new Set(this.run.results.map((r) => r.entity)).size);
    if (out.baseline) out.baseline = { ...out.baseline, entities: this.info.identities };
    return out;
  }

  // ---- graph and map
  async m_graph({ scope = "anomalies", entity, layout = "force", maxSessions = 1500, filter = null, prefer = null }) {
    if (!this.run) throw new Error("No detection run yet");
    this._progress("graph", 0, 0, "building graph");
    await new Promise((r) => setTimeout(r, 0));
    const data = buildGraph(this.run, { scope, entity, maxSessions, filter, prefer });
    data.pos = layout === "columns" ? columnsLayout(data) : forceLayout(data, { onProgress: (d, t, p) => this._progress("graph", d, t, p) });
    return data;
  }

  async baselineVectors() {
    const key = `${this.settings.baseline}|${this.info?.built}`;
    if (this.vectors?.key !== key) {
      const rows = await this.state("action=sessions", { phase: "Reading baseline vectors" });
      this.vectors = { key, rows: jsonRows(rows) };
    }
    return this.vectors.rows;
  }

  async m_embeddingMap({ method = "pca", maxBaseline = 3000, maxLive = 6000, k = 15 }) {
    const base = this.info ? await this.baselineVectors() : [];
    const live = this.run?.results || [];
    // deterministic sample: every n-th session
    const sample = (arr, n) => (arr.length <= n ? arr : arr.filter((_, i) => i % Math.ceil(arr.length / n) === 0));
    const b = sample(base, maxBaseline), l = sample(live, maxLive);
    const items = [
      ...b.map((r) => ({ kind: "baseline", session_id: r.session_id, entity: r.entity, types: [], nn_score: null, vector: r.vector })),
      ...l.map((r) => ({ kind: "live", session_id: r.session_id, entity: r.entity, types: r.types, nn_score: r.nn_score, vector: r.vector })),
    ];
    const sparse = items.map((x) => ({ idx: Int32Array.from(x.vector, (p) => p[0]), val: Float32Array.from(x.vector, (p) => p[1]) }));
    const dim = this.info?.store?.dim || 2048;
    let xy;
    this._progress("embeddingMap", 0, 0, method === "umap" ? "UMAP" : "PCA");
    await new Promise((r) => setTimeout(r, 0));
    if (method === "umap" && items.length > 5) {
      const ctl = new AbortController();
      this.abort = ctl;
      try {
        ({ xy } = await umapLayout(sparse, dim, { k, signal: ctl.signal, onProgress: (d, t, p) => this._progress("embeddingMap", d, t, p) }));
      } finally { if (this.abort === ctl) this.abort = null; }
    } else ({ xy } = pca2(sparse, dim));
    const points = items.map((x, i) => ({ ...x, vector: undefined, x: xy[2 * i], y: xy[2 * i + 1] }));
    return { method: method === "umap" && items.length > 5 ? "umap" : "pca", points, sampled: { baseline: [b.length, base.length], live: [l.length, live.length] } };
  }

  // ---- export and import (transfer.js; DESIGN.md "Export and import")
  /**
   * the open run as a file: format json (Report JSON, always the whole run), jsonl (one session per
   * line) or csv; scope all|anomalies; ids (optional): only these sessions, in this order (what a
   * filtered table shows; the Anomalies tab passes them)
   */
  m_exportRun({ format = "json", scope = "all", ids = null } = {}) {
    const run = this.run;
    if (!run) throw new Error("No run to export: analyse a window or open a report first");
    if (format === "json") {
      const doc = reportFromRun(run, { version: PAGE_VERSION, label: this.imported?.file });
      return { name: runFileName(run, "json"), text: JSON.stringify(doc), mime: "application/json" };
    }
    let rows = scope === "anomalies" ? run.anomalies : run.results;
    let suffix = scope === "anomalies" ? "anomalies." : "";
    if (Array.isArray(ids)) {
      const byId = new Map(run.results.map((r) => [r.session_id, r]));
      rows = ids.map((id) => byId.get(id)).filter(Boolean);
      suffix += "filtered.";
    }
    if (format === "jsonl") return { name: runFileName(run, `${suffix}jsonl`), text: resultsJsonl({ results: rows }), mime: "application/x-ndjson" };
    if (format === "csv") return { name: runFileName(run, `${suffix}csv`), text: resultsCsv(rows), mime: "text/csv" };
    throw new Error(`unknown export format ${format}`);
  }

  /** open an exported Report JSON as the run, read-only; the run open before comes back on leaveImport */
  m_importReport({ text, name = "report.json", size }) {
    const doc = parseReport(text, name, size);
    const meta = doc.run.meta;
    const keep = this.imported ? this.beforeImport : this.run;
    this.buildRun(rowsFromReport(doc), meta.source || { imported: true });
    if (meta.ip) this.run.summary.ip = meta.ip;
    this.beforeImport = keep;
    this.imported = { file: name, at: meta.at * 1000, baseline: meta.baseline, engine: doc.engine || "", exported_at: doc.exported_at || null,
                      exported_by: doc.exported_by || null, label: doc.label || null };
    return this.run;
  }

  m_leaveImport() {
    if (this.imported) { this.run = this.beforeImport; this.beforeImport = null; this.imported = null; }
    return {};
  }

  /** the baseline's statistics (action=info) and session list (action=sessions) as one JSON file */
  async m_exportBaseline() {
    if (!this.info) throw new Error("No baseline to export: build one first");
    const sessions = await this.baselineVectors();
    const doc = baselineDoc({ baseline: this.info.baseline, info: this.info, sessions, version: PAGE_VERSION });
    const at = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    return { name: `entraprint-baseline-${this.info.baseline}-${at}.json`, text: JSON.stringify(doc), mime: "application/json" };
  }

  /** the baseline's effective configuration and thresholds, and the page's preferences */
  m_exportConfig() {
    const doc = configDoc({ baseline: this.settings.baseline, cfg: this.info?.cfg || {}, settings: this.settings, version: PAGE_VERSION });
    return { name: `entraprint-config-${this.settings.baseline}.json`, text: JSON.stringify(doc, null, 2), mime: "application/json" };
  }

  /** compare a config JSON with what is in use: rows with what would be applied and why not */
  m_previewConfig({ text, name = "config.json", size }) {
    const doc = parseConfig(text, name, size);
    const why = this.demo ? "the static demo cannot save thresholds (Splunk, admin_all_objects)"
      : this.imported ? "an imported report is open (read-only)" : "";
    const rows = configDiff({ cfg: this.info?.cfg || null, settings: this.settings }, doc, { canSetThresholds: !why, thresholdsWhy: why });
    return { file: name, baseline: doc.baseline || null, engine: doc.engine || "", rows };
  }

  /**
   * apply the rows previewConfig marked "apply". The thresholds go first (action=set): only when
   * they are saved, or there are none, are the page preferences written, so a failure leaves
   * nothing half-applied. The demo and read-only checks are made again here, not trusted from a
   * preview that may be stale. -> {applied: [key], failed: [{key, reason}]}
   */
  async m_applyConfig({ rows }) {
    const todo = (rows || []).filter((r) => r.action === "apply");
    const { cfg, settings } = configPatch(todo);
    const keys = (scope) => todo.filter((r) => r.scope === scope).map((r) => r.key);
    const failed = [];
    if (cfg) {
      const why = this.demo ? "the static demo cannot save thresholds" : this.imported ? "an imported report is open (read-only)" : "";
      if (why) throw new Error(`Nothing applied: ${why}. Compare the file again.`);
      try { await this.m_setConfig({ cfg }); } catch (e) {
        for (const key of keys("cfg")) failed.push({ key, reason: e.message });
        for (const key of keys("page")) failed.push({ key, reason: "not applied either, as the thresholds failed: apply the file again once they can be saved" });
        return { applied: [], failed };
      }
    }
    if (settings) this.m_setConfig({ settings });
    return { applied: todo.map((r) => r.key), failed };
  }
}
