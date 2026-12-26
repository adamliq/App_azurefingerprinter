import { useState, useEffect, useCallback, useRef } from "preact/hooks";
import { createContext } from "preact";
import { fmtNum, fmtWhen } from "./format.js";
import { fmtSecs } from "./components.jsx";
import { OverviewView } from "./views/overview.jsx";
import { AnomaliesView } from "./views/anomalies.jsx";
import { GraphView } from "./views/graph.jsx";
import { MapView } from "./views/map.jsx";
import { VectorDbView } from "./views/vdb.jsx";
import { DataView } from "./views/data.jsx";
import { SettingsView } from "./views/settings.jsx";
import { IpScanView } from "./views/ipscan.jsx";
import { PatternsView } from "./views/patterns.jsx";
import { ThreatIpsView } from "./views/ips.jsx";
import { CampaignsView } from "./views/campaigns.jsx";
import { KeyVaultView } from "./views/keyvault.jsx";
import { StorageView } from "./views/storage.jsx";
import { SearchView } from "./views/search.jsx";
import { SearchBox, TargetBanner } from "./searchbox.jsx";
import { ImportBanner } from "./views/transfer.jsx";
import { parseAnomaliesHash, anomaliesHash, focusForSession } from "../app/classify.js";
import { archetypeBlock, archetypeIndex } from "../app/archetypes.js";
import { archetypeSection } from "../app/crosslinks.js";

export const Ctx = createContext(null);

const TABS = [
  ["overview", "Overview"], ["anomalies", "Anomalies"], ["patterns", "Patterns"], ["ips", "Threat IPs"], ["campaigns", "Campaigns"], ["keyvault", "Key Vault"], ["storage", "Storage"], ["graph", "Identity graph"], ["map", "Embedding map"],
  ["vdb", "Vector DB"], ["data", "Data & baseline"], ["ipscan", "IP scan"],
  ["search", "Search"],
  ["settings", "Settings"],
];
// the location hash: "#<tab>", or "#search?q=<query>" (the search box's last query)
const hashTab = () => { const t = location.hash.slice(1).split("?")[0]; return TABS.some(([k]) => k === t) ? t : null; };
const hashQuery = () => { const m = /^#search\?q=(.*)$/.exec(location.hash); try { return m ? decodeURIComponent(m[1]) : ""; } catch { return ""; } };

const OP_LABEL = {
  status: "Reading the baseline", loadSplunk: "Searching Splunk", buildBaseline: "Building baseline", detect: "Detecting anomalies", tune: "Tuning thresholds",
  ipScan: "Scanning IP", openIpScanRun: "Opening the IP's sessions", graph: "Laying out graph", embeddingMap: "Projecting embeddings", setConfig: "Saving thresholds", query: "Searching",
  exportRun: "Exporting the run", importReport: "Opening the report", leaveImport: "Leaving the imported report", exportBaseline: "Exporting the baseline",
  exportConfig: "Exporting the configuration", previewConfig: "Comparing the config file", applyConfig: "Applying the config file",
};

const FACTS = [["records", "records"], ["signins", "sign-ins"], ["audits", "audit events"], ["skipped", "skipped"],
  ["sessions", "sessions"], ["identities", "identities"], ["baseline_sessions", "in baseline"], ["ip_sessions", "sessions from the IP"], ["already_in_baseline", "already in baseline"]];

/** The progress panel: the engine's own step and counts when it reports them (Splunk), else the job status. */
function ProgressBody({ op }) {
  const e = op.engine && op.engine.step !== "done" ? op.engine : null;
  if (!e) {
    return (
      <>
        <div class={`track ${op.total ? "" : "indeterminate"}`}><i style={{ width: op.total ? `${Math.min(100, (100 * op.done) / op.total)}%` : "30%" }} /></div>
        <div class="fp-small fp-muted">{op.phase}{op.total && op.phase === "reading results" ? ` · ${fmtNum(op.done)} / ${fmtNum(op.total)}` : ""}</div>
        {op.engine && <StepList steps={op.engine.steps} />}
      </>
    );
  }
  const stepSecs = Math.max(0.01, e.elapsed - (e.steps || []).reduce((a, s) => a + s[2], 0));
  const has = e.total > 0 && e.done != null;
  const rate = has && e.done > 0 ? e.done / stepSecs : 0;
  const left = rate ? (e.total - e.done) / rate : null;
  const facts = FACTS.filter(([k]) => e[k] != null).map(([k, l]) => `${fmtNum(e[k])} ${l}`);
  return (
    <>
      <div class="fp-small" data-step={e.step}><b>{e.label}</b>{(e.steps || []).length ? <span class="fp-muted"> · step {(e.steps || []).length + 1}</span> : null}</div>
      <div class={`track ${has ? "" : "indeterminate"}`}><i style={{ width: has ? `${Math.min(100, (100 * e.done) / e.total)}%` : "30%" }} /></div>
      <div class="fp-small fp-muted">
        {has ? `${fmtNum(e.done)} / ${fmtNum(e.total)}${rate ? ` · ${fmtNum(Math.round(rate))}/s` : ""}${left != null ? ` · about ${fmtSecs(left)} left` : ""}`
          : e.done ? `${fmtNum(e.done)} so far` : "working"}
        {` · ${fmtSecs(e.elapsed)} in all`}
      </div>
      {facts.length > 0 && <div class="fp-small fp-muted">{facts.join(" · ")}</div>}
      <StepList steps={e.steps} />
      {op.job && <div class="fp-small fp-muted fp-job">Splunk job {(op.job.state || "").toLowerCase()}{op.job.events ? ` · ${fmtNum(op.job.events)} events` : ""}</div>}
    </>
  );
}

function StepList({ steps }) {
  if (!steps || !steps.length) return null;
  const shown = steps.slice(-6);
  return (
    <ul class="fp-steplist">
      {steps.length > shown.length && <li class="fp-muted">… {steps.length - shown.length} earlier</li>}
      {shown.map(([name, label, s]) => <li key={name + s}><span>✓ {label}</span><span>{fmtSecs(s)}</span></li>)}
    </ul>
  );
}

export function App({ engine, env }) {
  const [status, setStatus] = useState(null);
  const [run, setRun] = useState(null);
  const [tab, setTab] = useState(hashTab);
  const [searchQuery, setSearchQuery] = useState(hashQuery);
  const [op, setOp] = useState(null); // {name, done, total, phase}
  const [toasts, setToasts] = useState([]);
  const [fatal, setFatal] = useState(null);
  const [theme, setThemeState] = useState(() => {
    let t = null;
    try { t = localStorage.getItem("entraprint:theme"); } catch { /* storage blocked */ }
    t = t || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.querySelector(".fp-root")?.setAttribute("data-theme", t); // before the first render reads CSS vars
    return t;
  });
  // charts read CSS custom properties while rendering, so flip the attribute first
  const setTheme = useCallback((t) => { document.querySelector(".fp-root")?.setAttribute("data-theme", t); setThemeState(t); }, []);
  const [focus, setFocus] = useState(() => {
    // "#anomalies?class=attack/blocked&scope=all": the Anomalies tab's class filter and scope (classify.js)
    const an = parseAnomaliesHash(location.hash);
    return { session: null, graphEntity: null, pattern: null, cls: an?.cls || null, anScope: an?.scope || "anomalies" };
  });
  const logs = useRef([]);

  const toast = useCallback((message, level = "info") => {
    const id = Math.random();
    setToasts((t) => [...t.slice(-1), { id, message, level }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), level === "error" ? 9000 : level === "warn" ? 6000 : 3000);
  }, []);

  useEffect(() => { try { localStorage.setItem("entraprint:theme", theme); } catch { /* storage blocked */ } }, [theme]);

  useEffect(() => engine.on((ev) => {
    if (ev.type === "progress") setOp((o) => (o ? { ...o, done: ev.done, total: ev.total, phase: ev.phase, engine: ev.engine || null, job: ev.job || null, wall: ev.wall } : o));
    if (ev.type === "log") {
      logs.current = [...logs.current.slice(-200), ev];
      if (ev.level === "warn" || ev.level === "error") toast(ev.message, ev.level);
    }
  }), [engine]);

  const refresh = useCallback(async () => {
    const st = await engine.call("status");
    setStatus(st);
    setRun(st.run ? await engine.call("getRun") : null);
    return st;
  }, [engine]);

  useEffect(() => {
    setOp({ name: "status", done: 0, total: 0, phase: "" });
    refresh().then((st) => { if (!tab) setTab(st.run ? "overview" : "data"); },
      (e) => setFatal(e.message)).finally(() => setOp(null));
  }, []);

  useEffect(() => { if (tab) history.replaceState(null, "", tab === "search" && searchQuery ? `#search?q=${encodeURIComponent(searchQuery)}` : tab === "anomalies" ? anomaliesHash({ cls: focus.cls, scope: focus.anScope }) : `#${tab}`); }, [tab, searchQuery, focus.cls, focus.anScope]);
  // a link pasted or edited in the open page ("#search?q=…", "#anomalies?class=…") applies at once,
  // as it does on a reload (the page itself writes the hash with replaceState, which fires no event)
  useEffect(() => {
    const on = () => {
      const t = hashTab();
      if (!t) return;
      setTab(t);
      if (t === "search") setSearchQuery(hashQuery());
      if (t === "anomalies") {
        const an = parseAnomaliesHash(location.hash);
        setFocus((f) => ({ ...f, cls: an?.cls || null, anScope: an?.scope || "anomalies" }));
      }
    };
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  // The sticky tab bar sits under the header whatever its height (the header can wrap on a narrow
  // window): --fp-header-h follows the header's measured height. A tab bar wider than the window
  // fades at the side that has more tabs, and the selected tab is scrolled into view.
  const headerRef = useRef(null);
  const tabsRef = useRef(null);
  useEffect(() => {
    const h = headerRef.current;
    const t = tabsRef.current;
    if (!h || !t) return undefined;
    const root = h.closest(".fp-root") || document.documentElement;
    const update = () => {
      root.style.setProperty("--fp-header-h", `${Math.ceil(h.getBoundingClientRect().height)}px`);
      root.style.setProperty("--fp-tabs-h", `${Math.ceil(t.getBoundingClientRect().height)}px`);
      t.classList.toggle("more-left", t.scrollLeft > 1);
      t.classList.toggle("more-right", t.scrollLeft + t.clientWidth < t.scrollWidth - 1);
    };
    update();
    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(update) : null;
    ro?.observe(h);
    ro?.observe(t);
    t.addEventListener("scroll", update, { passive: true });
    addEventListener("resize", update);
    return () => { ro?.disconnect(); t.removeEventListener("scroll", update); removeEventListener("resize", update); };
  }, [!!status]);
  useEffect(() => {
    const t = tabsRef.current;
    const b = t?.querySelector("[aria-selected='true']");
    if (b && t.scrollWidth > t.clientWidth) {
      const l = b.offsetLeft - t.offsetLeft;
      if (l < t.scrollLeft || l + b.offsetWidth > t.scrollLeft + t.clientWidth) t.scrollLeft = Math.max(0, l - 40);
    }
  }, [tab]);
  // a new tab starts at its top: Analyse, at the foot of the Data tab, opens the overview
  const firstTab = useRef(true);
  useEffect(() => {
    if (firstTab.current) { firstTab.current = false; return; }
    const root = document.querySelector(".fp-root");
    if (root && root.getBoundingClientRect().top < 0) root.scrollIntoView({ block: "start" });
  }, [tab]);

  /** Run a long engine operation with the progress panel + error toast. */
  const runOp = useCallback(async (name, args = {}, { refreshAfter = true, quiet = false } = {}) => {
    setOp({ name, done: 0, total: 0, phase: "" });
    try {
      const r = await engine.call(name, args);
      if (refreshAfter) await refresh();
      return r;
    } catch (e) {
      if (e.name === "AbortError") toast("Cancelled", "warn");
      else if (!quiet) toast(e.message, "error");
      throw e;
    } finally {
      setOp(null);
    }
  }, [engine, refresh]);

  // the class filter and scope never hide the session opened (classify.js focusForSession)
  const runRef = useRef(null);
  runRef.current = run;
  const openSession = useCallback((sid) => { setFocus((f) => focusForSession(f, runRef.current, sid)); setTab("anomalies"); }, []);
  const showGraph = useCallback((entity) => { setFocus((f) => ({ ...f, graphEntity: entity })); setTab("graph"); }, []);
  const openPattern = useCallback((id) => { setFocus((f) => ({ ...f, pattern: id })); setTab("patterns"); }, []);
  // an archetype (a session panel's, a Search result): its section of the Patterns tab, scrolled to
  const openArchetype = useCallback((id) => {
    const a = archetypeIndex(archetypeBlock(runRef.current)).get(id);
    const section = archetypeSection(a);
    if (!section) { toast(`${id} is in no section of the Patterns tab: it had too few sessions in this run to compare`, "warn"); return; }
    setFocus((f) => ({ ...f, archetype: { id, section, scroll: true } }));
    setTab("patterns");
  }, []);

  // Threat IPs: "Scan this IP" pre-fills the IP scan tab; "Show in graph" sets the graph's text filter
  const scanIp = useCallback((ip) => { setFocus((f) => ({ ...f, scanIp: ip })); setTab("ipscan"); }, []);
  // (scope "all", as Search does: an IP used only by identities with no anomaly is still drawn;
  // a whole address in the text filter matches that address only, src/app/graph.js)
  const graphText = useCallback((text) => { setFocus((f) => ({ ...f, graphFilter: { text }, graphScope: "all" })); setTab("graph"); }, []);
  useEffect(() => { if (tab !== "graph") setFocus((f) => (f.graphFilter ? { ...f, graphFilter: null } : f)); }, [tab]);

  const search = useCallback((q) => { setSearchQuery(q); setTab("search"); }, []);
  // a vault (session panel, graph node, search result, Threat IPs drawer): its drawer on the Key Vault tab
  const openVault = useCallback((vault) => { setFocus((f) => ({ ...f, kvVault: vault })); setTab("keyvault"); }, []);
  // a storage account (session panel, graph node, search result, Threat IPs drawer): its drawer on the Storage tab
  const openAccount = useCallback((account) => { setFocus((f) => ({ ...f, stAccount: account })); setTab("storage"); }, []);
  // the Overview's class matrix: a cell opens Anomalies filtered to that class (intent and/or outcome)
  // (a selected session the filter would hide is closed, so the panel never shows a row the table hides)
  const openClass = useCallback((cls, scope = "anomalies") => { setFocus((f) => ({ ...f, cls, anScope: scope, session: null })); setTab("anomalies"); }, []);

  const ctx = { engine, env, status, run, refresh, runOp, toast, openSession, showGraph, openPattern, openArchetype, scanIp, graphText, focus, setFocus, setTab, logs, theme, searchQuery, search, openClass, openVault, openAccount };
  const anomalies = run?.anomalies?.length || 0;

  return (
    <Ctx.Provider value={ctx}>
      <header class="fp-header" ref={headerRef}>
        <div class="fp-brand">entraprint<small>behaviour fingerprinting · Entra ID sign-ins and audit logs</small></div>
        <SearchBox onSearch={search} value={searchQuery} />
        <div class="fp-pills">
          {status && <>
            {engine.demo
              ? <span class="fp-pill warn" title="A static demo: one detection run, computed with entraprint on a synthetic tenant">demo <b>synthetic tenant</b></span>
              : <span class="fp-pill" title="The engine runs as Splunk search commands on the search head">engine <b>Splunk search head</b></span>}
            <span class="fp-pill" title={`The baseline the page reads and detects against${status.baseline.sessions ? `: ${fmtNum(status.baseline.sessions)} sessions, ${fmtNum(status.baseline.identities)} identities` : ""}`}>baseline <b>{status.baseline.name}</b>{status.baseline.sessions ? <span class="fp-pill-more"> · <b>{fmtNum(status.baseline.sessions)}</b> sessions · <b>{fmtNum(status.baseline.identities)}</b> identities</span> : " · not built"}</span>
            {status.run && <span class="fp-pill fp-pill-opt">last run <b>{fmtWhen(status.run.at)}</b></span>}
          </>}
          <button class="fp-iconbtn" type="button" title="Toggle light/dark" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "☀" : "☾"}</button>
          {engine.demo && <a class="fp-iconbtn" href="https://github.com/adamliq/App_azurefingerprinter" title="entraprint on GitHub">GitHub ↗</a>}
          {env.inSplunk && <a class="fp-iconbtn" href={`${env.root}/${env.locale}/app/${env.app}/entraprint_overview`} title="The classic dashboard of the generated detections">Dashboard ↗</a>}
          {env.inSplunk && !window.ENTRAPRINT_MANUAL && <a class="fp-iconbtn" href={`${env.root}/${env.locale}/app/${env.app}/search`} title="Splunk search in this app">Search ↗</a>}
          {env.inSplunk && <a class="fp-iconbtn" href={`${env.root}/${env.locale}/app/launcher/home`} title="Back to Splunk">Splunk ↗</a>}
        </div>
      </header>
      <nav class="fp-tabs" role="tablist" ref={tabsRef}>
        {TABS.map(([k, label]) => (
          <button key={k} class="fp-tab" role="tab" type="button" aria-selected={tab === k ? "true" : "false"} onClick={() => {
            // the Anomalies tab opened from the tab bar starts unfiltered, as its other filters do
            if (k === "anomalies" && tab !== "anomalies") setFocus((f) => ({ ...f, cls: null, anScope: "anomalies" }));
            setTab(k);
          }}>
            {label}{k === "anomalies" && anomalies ? <span class="count">{anomalies}</span> : null}
          </button>
        ))}
      </nav>
      <main class="fp-main">
        {fatal ? <div class="fp-empty"><h2>entraprint could not {engine.demo ? "load the demo" : "read its baseline"}</h2><pre class="fp-pre" style={{ textAlign: "left" }}>{fatal}</pre></div>
          : !status ? <div class="fp-empty">Reading the baseline from the search head…</div> : (
          <>
            <ImportBanner />
            {run?.summary?.target && tab !== "ipscan" && <TargetBanner target={run.summary.target} sessions={run.summary.sessions} onOpenScan={() => setTab("ipscan")} />}
            {tab === "overview" && <OverviewView />}
            {tab === "anomalies" && <AnomaliesView />}
            {tab === "patterns" && <PatternsView />}
            {tab === "ips" && <ThreatIpsView />}
            {tab === "campaigns" && <CampaignsView />}
            {tab === "keyvault" && <KeyVaultView />}
            {tab === "storage" && <StorageView />}
            {tab === "graph" && <GraphView />}
            {tab === "map" && <MapView />}
            {tab === "vdb" && <VectorDbView />}
            {tab === "data" && <DataView />}
            {tab === "ipscan" && <IpScanView />}
            {tab === "search" && <SearchView />}
            {tab === "settings" && <SettingsView />}
          </>
        )}
      </main>
      {op && (
        <div class="fp-progress" role="status" aria-live="polite">
          <div class="fp-row" style={{ justifyContent: "space-between" }}>
            <b>{OP_LABEL[op.name] || op.name}</b>
            <button class="fp-btn sm" type="button" onClick={() => engine.cancel()}>Cancel</button>
          </div>
          <ProgressBody op={op} />
        </div>
      )}
      <div class="fp-toasts">{toasts.map((t) => <div key={t.id} class={`fp-toast ${t.level}`} role="alert">{t.message}</div>)}</div>
    </Ctx.Provider>
  );
}
