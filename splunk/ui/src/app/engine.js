// The page's engine: answers the same calls as fortiprint's in-browser engine, but
// the work is done in Splunk, by entraprint's Python search commands on the search
// head. The baseline (vectors, profiles, thresholds) lives there, in
// $SPLUNK_HOME/var/lib/entraprint/<baseline>/, shared with the scheduled alert.
//
// As on fortiprint's page, collecting data and using it are two steps:
//
//   status / vdbStats   | entraprintstate action=list, action=info, action=dataset
//   loadSplunk          `entraprint_base` | fields _raw | entraprintcollect purpose=baseline|live
//                       (the parsed records are kept on the search head, per Splunk user)
//   buildBaseline       | entraprintstate action=build mode=replace|append
//   detect              | entraprintstate action=detect [learn=t] [outlier_threshold=..]
//                       (re-score: the same, on the same collected data)
//   sessionDetail       the last run (in memory), or | entraprintstate action=session
//   query / tune        | entraprintstate action=query / action=tune
//   setConfig (cfg)     | entraprintstate action=set (admin_all_objects)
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
import { reportFromRun, runFileName, resultsJsonl, resultsCsv, parseReport, rowsFromReport, configDoc, parseConfig, configDiff, configPatch, baselineDoc } from "./transfer.js";

const PREFS_KEY = "entraprint:prefs";
const PROGRESS_TAG = "ENTRAPRINT_PROGRESS ";
export const IP_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)$/;

/**
 * The scan's search: the identities that signed in from the IP (a subsearch on the raw IP), then
 * all their records in the range, so each session is complete, and the IP's own records (sign-in
 * attempts for account names that do not exist have no identity).
 */
export function ipScanSpl(baseSearch, ip, compare, b) {
  const raw = baseSearch.trim().replace(/^search\s+/, "");
  const opts = `ip=${ip} compare=${compare ? "t" : "f"} baseline=${b}`;
  if (raw.startsWith("|")) return `${raw}\n| search "${ip}"\n| fields _raw\n| entraprintipscan ${opts}`;
  const ids = `[search ${raw} "${ip}"\n  | spath output=uid path=properties.userId | spath output=spid path=properties.servicePrincipalId\n`
    + `  | eval t=coalesce(if(len(uid)>8, uid, null()), if(len(spid)>8, spid, null()))\n`
    + `  | where isnotnull(t) AND t!="00000000-0000-0000-0000-000000000000" | stats values(t) as t\n`
    + `  | eval search=if(isnull(t), "\\"${ip}\\"", "(\\"${ip}\\" OR \\"" . mvjoin(t, "\\" OR \\"") . "\\")") | fields search]`;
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
  baseSearch: "`entraprint_base`",
  baselineEarliest: "-30d@d", baselineLatest: "@d",
  detectEarliest: "-24h@h", detectLatest: "now",
};
const NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;
const q = (v) => `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const jsonRows = (rows) => rows.map((r) => JSON.parse(r.json));

function loadPrefs() {
  try { return { ...DEFAULT_SETTINGS, ...JSON.parse(localStorage.getItem(PREFS_KEY) || "{}") }; } catch { return { ...DEFAULT_SETTINGS }; }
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
    ip = String(ip || "").trim();
    if (!IP_RE.test(ip)) throw new Error("Enter an IPv4 or IPv6 address");
    const rows = await this.search(this.spl().ipscan(ip, compare), { earliest, latest, op: "ipScan", follow: true,
      phase: `Searching Splunk for ${ip} and the identities that used it` });
    const head = rows.find((r) => r.session_id === "_ipscan");
    if (!head) throw new Error("entraprintipscan returned no row");
    const scan = JSON.parse(head.json);
    scan.source = { ...scan.source, range: [earliest, latest] };
    this.ipScanResult = { scan, runRows: compare ? rows.filter((r) => r !== head) : null };
    return scan;
  }
  m_getIpScan() { return this.ipScanResult?.scan || null; }
  /** the scan's sessions as the page's run (Overview, Anomalies, graph); with the baseline only */
  m_openIpScanRun() {
    const r = this.ipScanResult;
    if (!r?.runRows) throw new Error("Scan with the baseline to open the sessions as a run");
    const run = this.buildRun(r.runRows, { ...r.scan.source, ip: r.scan.ip });
    run.summary.ip = r.scan.ip;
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
    const rows = await this.state(args, { op: "detect", follow: true, phase: rescore ? "Re-scoring on the search head" : "Detecting on the search head" });
    const run = this.buildRun(rows);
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
    for (const r of rows.filter(isBlock)) x[r.session_id.slice(3)] = JSON.parse(r.json).block;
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

  m_clear({ what }) { if (what === "run" || what === "all") this.run = null; return {}; }

  // ---- sessions
  async m_sessionDetail({ sessionId }) {
    const live = this.run?.results.find((r) => r.session_id === sessionId);
    if (live) {
      return { collection: "live", doc: { ...live, text: live.fingerprint }, anomaly: live.types.length ? live : null,
               neighbours: live.neighbours, spl: this.rawSpl(live.entity) };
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
  async m_graph({ scope = "anomalies", entity, layout = "force", maxSessions = 1500, filter = null }) {
    if (!this.run) throw new Error("No detection run yet");
    this._progress("graph", 0, 0, "building graph");
    await new Promise((r) => setTimeout(r, 0));
    const data = buildGraph(this.run, { scope, entity, maxSessions, filter });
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
