// The engine of the static demo (GitHub Pages): no Splunk. `entraprint demo-site` ran the
// engine on the synthetic tenant and saved what the search commands return in data.json; this
// class answers the page's calls from that file. Session detail, query by example, the graph
// and the embedding map work as in Splunk; building a baseline, detecting and saving
// thresholds need Splunk and say so.
import { EngineClient } from "./engine.js";
import { parseTargets, splitItems } from "./target.js";
import { DEFAULTS as ES_DEFAULTS } from "./escontext.js";

const SPLUNK_ONLY = "This is the static demo: it shows one detection run, computed with entraprint on a synthetic tenant. Building baselines, detecting and saving thresholds run in Splunk, in the entraprint app.";

export class DemoEngine extends EngineClient {
  constructor(env, url) {
    super(env);
    this.url = url;
    this.demo = true;
    this.mode = "demo";
    this.data = null;
  }

  async load() {
    if (!this.data) {
      this._progress("status", 0, 0, "loading the demo data");
      const res = await fetch(this.url);
      if (!res.ok) throw new Error(`Could not load ${this.url}: HTTP ${res.status}`);
      this.data = await res.json();
      this.info = this.data.info;
      this.baselines = this.data.list.map((r) => ({ name: r.baseline, sessions: r.sessions, identities: r.identities, saved: r._time }));
      this.settings = { ...this.settings, baseline: this.info.baseline };
      this.vectors = { key: `${this.info.baseline}|${this.info.built}`, rows: this.data.sessions };
      this.byId = new Map(this.data.sessions.map((s) => [s.session_id, s]));
      this.runFromRows(this.data.run, { earliest: "demo", latest: "day" });
      // the demo's pattern library, without its counts: what "| entraprintstate action=patterns"
      // would answer, for an imported report that carries no pattern scores
      const lib = this.run?.x?.patterns;
      this.library = lib ? { version: lib.version, library: (lib.patterns || []).length, scope: null, source: lib.source || null,
        patterns: (lib.patterns || []).map(({ sessions, identities, anomalies, top, ...p }) => p) } : null;
    }
    return this.data;
  }

  async m_patterns() {
    await this.load();
    if (this.run?.x?.patterns) return this.run.x.patterns;
    if (this.library) return { ...this.library, ...(this.run ? { unscored: true } : {}) };
    return super.m_patterns();
  }

  /** the same post-processing as m_detect, from already-parsed rows */
  runFromRows(rows, source) {
    const head = { session_id: "_run", json: JSON.stringify(rows[0]) };
    const rest = rows.slice(1).map((r) => ({ session_id: r.session_id, json: JSON.stringify(r) }));
    return this.buildRun([head, ...rest], source);
  }

  async search() { throw new Error(SPLUNK_ONLY); }

  async m_status() {
    await this.load();
    return super.m_status();
  }

  async m_detect() {
    await this.load();
    this.runFromRows(this.data.run, { earliest: "demo", latest: "day" });
    this.log("warn", SPLUNK_ONLY);
    return this.run;
  }

  async m_buildBaseline() { throw new Error(SPLUNK_ONLY); }

  /** the demo's baseline remembers no campaign: campaigns are remembered by learning runs, in Splunk */
  async m_campaignHistory() {
    return { rows: [], note: "The static demo remembers no campaign: a learning run (Analyse with Learn, in Splunk) saves the campaigns it finds with the baseline, and a campaign seen again reads as continuing." };
  }

  /** the IP scans data.json holds (entraprint/demo_site.py DEMO_SCANS): [{query, compare}] */
  demoScans() { return (this.data?.ipscans || []).map(({ query, compare }) => ({ query, compare })); }

  /** an IP scan, answered from data.json when it holds that target (same ranges) and baseline choice */
  async m_ipScan({ ip, compare = true }) {
    await this.load();
    const t = parseTargets(splitItems(String(ip || "")));
    if (t.errors.length) return super.m_ipScan({ ip }); // the same validation message as in Splunk
    const key = t.cidrs.join(",");
    const hit = (this.data.ipscans || []).find((d) => d.compare === !!compare && parseTargets(splitItems(d.query)).cidrs.join(",") === key);
    if (!hit) {
      throw new Error(`The demo holds the scans of ${this.demoScans().map((d) => `${d.query}${d.compare ? "" : " (without a baseline)"}`).join("; ")}. Scanning any other address or range runs in Splunk.`);
    }
    const scan = { ...hit.scan, source: { kind: "demo", range: ["demo", "day"] } };
    const runRows = hit.rows.length ? [{ session_id: "_run", json: JSON.stringify(hit.rows[0]) }, ...hit.rows.slice(1).map((r) => ({ session_id: r.session_id, json: JSON.stringify(r) }))] : null;
    this.ipScanResult = { scan, runRows };
    return scan;
  }

  // Splunk ES context: no Splunk, so every source reads "not available in the demo"
  esDemo() {
    const na = { available: false, reason: "demo" };
    return { demo: true, es: { present: false, version: null }, plan: "raw", macro: "missing", sources: { notables: na, risk: na, threat_activity: na, ip_intel: na } };
  }
  m_contextSettings() { return { settings: { ...ES_DEFAULTS }, probe: this.esDemo(), inSplunk: false, demo: true }; }
  m_setContextSettings() { throw new Error(SPLUNK_ONLY); }
  m_contextProbe() { return this.esDemo(); }
  m_context() {
    const na = { status: "not_available", reason: "demo" };
    return { enabled: false, demo: true, sources: { notables: na, risk: na, threat_activity: na, ip_intel: na }, ips: {}, users: {} };
  }
  m_runContext() { return { enabled: false, demo: true }; }

  m_setConfig({ settings, cfg } = {}) {
    if (cfg) throw new Error(SPLUNK_ONLY);
    if (settings?.baseline && settings.baseline !== this.info.baseline) throw new Error("The demo has one baseline, \"default\".");
    return super.m_setConfig({ settings });
  }

  m_tune() {
    this.tuneResult = { ...this.data.tune, at: this.data.tune.at * 1000 };
    return this.tuneResult;
  }

  async m_sessionDetail({ sessionId }) {
    const live = this.run?.results.find((r) => r.session_id === sessionId);
    if (live) return super.m_sessionDetail({ sessionId });
    const m = this.byId.get(sessionId);
    if (!m) throw new Error(`No session ${sessionId}`);
    return { collection: "baseline", doc: { ...m, signals: (m.signals || []).map((k) => ({ kind: k })), end: m.start }, anomaly: null, neighbours: null, spl: "" };
  }

  async m_query(args) {
    if (args.collection === "live") return super.m_query(args);
    // exact cosine over the baseline's sparse vectors, as entraprintstate action=query does
    const { sessionId, k = 10, scope = "any", entity, minScore, after, before } = args;
    const src = this.run?.results.find((r) => r.session_id === sessionId) || this.byId.get(sessionId);
    if (!src) throw new Error(`No session ${sessionId} in the last run or the baseline`);
    const t0 = performance.now();
    const qv = new Map(src.vector);
    const ent = entity || src.entity;
    const hits = [];
    for (const r of this.data.sessions) {
      if (r.session_id === sessionId) continue;
      if ((scope === "only" && r.entity !== ent) || (scope === "exclude" && r.entity === ent)) continue;
      if ((after !== undefined && r.start < after) || (before !== undefined && r.start > before)) continue;
      let s = 0;
      for (const [j, v] of r.vector) { const x = qv.get(j); if (x !== undefined) s += x * v; }
      if (minScore !== undefined && s < minScore) continue;
      hits.push({ score: Math.round(s * 1e4) / 1e4, meta: { session_id: r.session_id, entity: r.entity, display: r.display, start: r.start }, text: r.text });
    }
    hits.sort((a, b) => b.score - a.score);
    return { hits: hits.slice(0, k), searched: this.data.sessions.length, ms: performance.now() - t0, query: { nnz: qv.size } };
  }
}
