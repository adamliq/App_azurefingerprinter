import { useContext, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, CopyButton, Timing } from "../components.jsx";
import { fmtNum, fmtTime, fmtWhen } from "../format.js";
import { ExportImportCard } from "./transfer.jsx";

const PRESETS = {
  baseline: [["-30d@d|@d", "Previous 30 days"], ["-14d@d|@d", "Previous 14 days"], ["-7d@d|@d", "Previous 7 days"], ["-60d@d|@d", "Previous 60 days"]],
  live: [["-24h@h|now", "Last 24 hours"], ["-4h@m|now", "Last 4 hours"], ["-1d@d|@d", "Yesterday"], ["-7d@d|now", "Last 7 days"]],
  ip: [["-24h@h|now", "Last 24 hours"], ["-7d@d|now", "Last 7 days"], ["-30d@d|now", "Last 30 days"], ["-4h@m|now", "Last 4 hours"]],
};

const isEpoch = (v) => /^\d+(\.\d+)?$/.test(String(v ?? "").trim());
const pad = (n) => String(n).padStart(2, "0");
/** epoch seconds -> the value of an <input type="datetime-local"> (the browser's time zone), and back */
export const toLocalInput = (t) => {
  const d = new Date(Number(t) * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};
export const fromLocalInput = (v) => { const ms = new Date(v).getTime(); return Number.isFinite(ms) ? String(Math.floor(ms / 1000)) : ""; };
/** a range end as people read it: all time, now, a UTC time for an epoch, else the Splunk time as typed */
export const whenText = (v, empty) => (v === undefined || v === null || v === "" || v === "0" || v === 0 ? empty
  : isEpoch(v) ? fmtTime(Number(v)) : String(v));
const zoneText = () => {
  const off = -new Date().getTimezoneOffset();
  const z = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch { return ""; } })();
  return `${z ? `${z}, ` : ""}UTC${off >= 0 ? "+" : "−"}${pad(Math.floor(Math.abs(off) / 60))}:${pad(Math.abs(off) % 60)}`;
};

/**
 * The range to search: a preset, dates and times from two pickers (sent as epoch seconds), or
 * Splunk time modifiers typed by hand (-7d@d, @d, now, an epoch). Each field reports only itself.
 */
export function TimeRange({ purpose, earliest, latest, onChange }) {
  const key = `${earliest}|${latest}`;
  const presets = PRESETS[purpose];
  const preset = presets.some(([k]) => k === key);
  const [mode, setMode] = useState(() => (preset ? "preset" : isEpoch(earliest) && Number(earliest) > 0 && (isEpoch(latest) || latest === "now") ? "dates" : "spl"));
  const sel = mode === "preset" && preset ? key : mode === "dates" ? "dates" : "spl";
  const pick = (v) => {
    if (v === "dates") {
      setMode("dates");
      if (!(isEpoch(earliest) && Number(earliest) > 0)) {
        const now = Math.floor(Date.now() / 60000) * 60;
        const from = purpose === "baseline" ? now - 30 * 86400 : purpose === "ip" ? now - 7 * 86400 : now - 86400;
        onChange({ earliest: String(from), latest: purpose === "baseline" ? String(now) : "now" });
      }
    } else if (v === "spl") setMode("spl");
    else { setMode("preset"); const [a, b] = v.split("|"); onChange({ earliest: a, latest: b }); }
  };
  const bad = mode === "dates" && isEpoch(earliest) && isEpoch(latest) && Number(earliest) >= Number(latest);
  return (
    <>
      <div class="fp-row">
        <label class="fp-field">Range
          <select class="fp-input" value={sel} onChange={(e) => pick(e.target.value)}>
            {presets.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            <option value="dates">Date and time…</option>
            <option value="spl">Custom (Splunk time)…</option>
          </select>
        </label>
        {mode === "dates" ? <>
          {/* onInput: a change event can come only on blur, after a click on Search Splunk has read the range */}
          <label class="fp-field">From<input type="datetime-local" step="1" value={isEpoch(earliest) ? toLocalInput(earliest) : ""}
            onInput={(e) => onChange({ earliest: fromLocalInput(e.target.value) || earliest })} /></label>
          <label class="fp-field">To<input type="datetime-local" step="1" value={isEpoch(latest) ? toLocalInput(latest) : ""}
            onInput={(e) => onChange({ latest: e.target.value ? fromLocalInput(e.target.value) : "now" })} /></label>
          <button class="fp-btn sm" type="button" style={{ alignSelf: "flex-end" }} disabled={latest === "now"} onClick={() => onChange({ latest: "now" })}>To now</button>
        </> : <>
          <label class="fp-field">Earliest<input value={earliest} onInput={(e) => { setMode("spl"); onChange({ earliest: e.target.value }); }} style={{ width: "120px" }} /></label>
          <label class="fp-field">Latest<input value={latest} onInput={(e) => { setMode("spl"); onChange({ latest: e.target.value }); }} style={{ width: "120px" }} /></label>
        </>}
      </div>
      {mode === "dates" && <div class={`fp-small ${bad ? "fp-warntext" : "fp-muted"}`} style={{ margin: "-4px 0 8px" }} data-range>
        {bad ? "From must be before To. " : ""}{whenText(earliest, "all time")} → {whenText(latest, "now")} (picked in {zoneText()}; an empty To is now)
      </div>}
    </>
  );
}

const kindsText = (kinds) => Object.entries(kinds || {}).map(([k, n]) => `${fmtNum(n)} ${k}`).join(", ");

function DatasetSummary({ ds }) {
  if (!ds) return null;
  const src = ds.source || {};
  const range = src.range ? `${whenText(src.range[0], "all time")} → ${whenText(src.range[1], "now")}` : `${src.earliest ? fmtTime(src.earliest) : "all time"} → ${src.latest ? fmtTime(src.latest) : "now"}`;
  return (
    <dl class="fp-kv" style={{ margin: "10px 0" }}>
      <dt>Loaded</dt><dd><b>{fmtNum(ds.sessions)}</b> sessions from <b>{fmtNum(ds.identities)}</b> identities{ds.kinds && Object.keys(ds.kinds).length ? ` (${kindsText(ds.kinds)})` : ""}</dd>
      {ds.from && <><dt>Span</dt><dd>{fmtTime(ds.from)} → {fmtTime(ds.to)}</dd></>}
      <dt>Source</dt><dd>Splunk {range} (job {src.sid || "–"}, {fmtNum(ds.records)} records → {fmtNum(ds.signins)} sign-ins, {fmtNum(ds.audits)} audit events) · searched {fmtWhen((src.saved || src.at) * 1000)} <Timing timing={ds.timing} /></dd>
      {ds.warnings?.length > 0 && <><dt>Warnings</dt><dd class="fp-warntext">{ds.warnings.map((w) => <div key={w}>⚠ {w}</div>)}</dd></>}
    </dl>
  );
}

function FromCli({ purpose }) {
  return (
    <div class="fp-drop" style={{ textAlign: "left" }}>
      {purpose === "baseline"
        ? <>Event Hub JSON files go through the CLI on any machine: <span class="fp-mono">entraprint baseline LOG… --state DIR</span>. Copy <span class="fp-mono">DIR</span> to <span class="fp-mono">$SPLUNK_HOME/var/lib/entraprint/&lt;baseline&gt;/</span> on the search head and it is this page's baseline (the files are the same).</>
        : <>Analyse files with the CLI against the same baseline: <span class="fp-mono">entraprint detect LOG… --state DIR</span>. The page analyses what Splunk indexed.</>}
    </div>
  );
}

export function DataView() {
  const { engine, env, status, runOp, toast, setTab, run } = useContext(Ctx);
  const s = status.settings;
  const [range, setRange] = useState({ be: s.baselineEarliest, bl: s.baselineLatest, de: s.detectEarliest, dl: s.detectLatest });
  const [over, setOver] = useState({ outlier: "", cluster: "" });
  const [learn, setLearn] = useState(!!s.learn);
  const [tuned, setTuned] = useState(status.tune);
  const [spl, setSpl] = useState(null);
  const [built, setBuilt] = useState(null);
  useEffect(() => { engine.call("getSpl").then(setSpl); }, [s.baseSearch, s.baseline]);
  const b = status.baseline;
  const cfg = status.cfg;
  const dsB = status.datasets?.baseline, dsL = status.datasets?.live;
  // an imported report is open: what needs live Splunk data is off (engine.js LIVE_CALLS)
  const ro = !!status.imported;
  const roTitle = ro ? "An imported report is open (read-only): leave it first" : undefined;

  const loadSplunk = async (purpose) => {
    const [earliest, latest] = purpose === "baseline" ? [range.be, range.bl] : [range.de, range.dl];
    await engine.call("setConfig", { settings: purpose === "baseline" ? { baselineEarliest: earliest, baselineLatest: latest } : { detectEarliest: earliest, detectLatest: latest } });
    const r = await runOp("loadSplunk", { purpose, earliest, latest }).catch(() => null);
    if (r && !r.sessions) toast("No sessions found. Check that the entraprint_base macro (or the base search in Settings) names the index with your Entra ID sign-in logs.", "warn");
    else if (r) toast(`Loaded ${fmtNum(r.sessions)} sessions from Splunk`);
  };
  const build = async (mode) => {
    if (mode === "replace" && b.sessions && !confirm(`Replace the baseline "${b.name}" on the search head? ${b.name === "default" ? "The scheduled alert uses it too." : ""}`)) return;
    const r = await runOp("buildBaseline", { mode }).catch(() => null);
    if (r) {
      setBuilt(r);
      if (r.mode === "replace") setTuned(null);
      toast(r.mode === "append" ? `Baseline extended: ${fmtNum(Number(r.added))} sessions added, ${fmtNum(Number(r.sessions))} in all` : `Baseline built: ${fmtNum(Number(r.sessions))} sessions`);
    }
  };
  const detect = async (rescore = false) => {
    if (!rescore) await engine.call("setConfig", { settings: { learn } });
    const r = await runOp("detect", { outlier: over.outlier, cluster: over.cluster, learn, rescore }).catch(() => null);
    if (!r) return;
    if (rescore) toast("Last run re-scored with the current thresholds");
    else { toast(`${r.summary.anomalies} anomalies in ${fmtNum(r.summary.sessions)} sessions${r.summary.learned ? ` · ${fmtNum(r.summary.learned)} clean sessions learned` : ""}`); setTab("overview"); }
  };
  const splunkOnly = <p class="fp-muted fp-small">{engine.demo ? "In Splunk, search any time range here." : "Open this page inside Splunk Web: the engine runs as Splunk search commands."}</p>;

  return (
    <div class="fp-steps">
      {engine.demo && <Card title="About this demo" sub="This is the entraprint Splunk app's page, served as static files. Without Splunk it cannot search, so it shows one detection run that entraprint computed ahead of time (entraprint demo-site).">
        <ul style={{ margin: "0 0 0 18px", padding: 0 }}>
          <li>The data is a synthetic Entra ID tenant (<span class="fp-mono">entraprint synth</span>), in the Event Hub format: {fmtNum(b.identities)} users, service principals and managed identities. Ten days of normal activity make the baseline ({fmtNum(b.sessions)} sessions).</li>
          <li>Detection ran on the following day ({run ? `${fmtNum(run.summary.sessions)} sessions, ${fmtNum(run.summary.anomalies)} anomalies` : "–"}). Planted in it: an AiTM phishing sign-in, a password spray, an AI-agent-driven intrusion, reconnaissance and consent phishing from outside the tenant, a compromised guest, Conditional Access gap hunting, a leaked client secret, service-principal abuse and impossible travel.</li>
          <li>Everything else works as in Splunk: the anomaly list and each session's triage, nearest baseline sessions, the identity graph, the embedding map, query by example and the tuning charts.</li>
          <li>Building baselines, running detection and saving thresholds need Splunk. Install the app from the <a class="fp-link" href="https://github.com/adamliq/App_azurefingerprinter/tree/main/splunk/app">repository</a>.</li>
        </ul>
        <div class="fp-row" style={{ marginTop: "10px" }}><button class="fp-btn primary" type="button" onClick={() => setTab("overview")}>Open the overview</button></div>
      </Card>}
      <Card title="Baseline · learn normal behaviour" sub="Pull historical Entra ID sign-in and audit logs, cut them into per-identity sessions and store one fingerprint vector per session, with per-identity profiles, on the search head.">
        <dl class="fp-kv">
          <dt>Baseline</dt><dd><span class="fp-mono">{b.name}</span>{b.name === "default" ? " (the scheduled searches use this one)" : ""} · change it in <button class="fp-link" type="button" onClick={() => setTab("settings")}>Settings</button></dd>
          <dt>Current baseline</dt><dd>{b.sessions ? <><b>{fmtNum(b.sessions)}</b> sessions ({kindsText(b.kinds)}) · {fmtNum(b.identities)} identities · saved {fmtWhen(b.built_at)}</> : "none yet"}</dd>
          {b.from && <><dt>Covers</dt><dd>{fmtTime(b.from)} → {fmtTime(b.to)}</dd></>}
        </dl>
        <div class="fp-grid cols-2" style={{ marginTop: "12px" }}>
          <div>
            <h3>From Splunk</h3>
            {env.inSplunk ? <>
              <TimeRange purpose="baseline" earliest={range.be} latest={range.bl} onChange={({ earliest: a, latest: z }) => setRange((r) => ({ ...r, ...(a !== undefined && { be: a }), ...(z !== undefined && { bl: z }) }))} />
              <div class="fp-row"><button class="fp-btn" type="button" disabled={ro} title={roTitle} onClick={() => loadSplunk("baseline")}>Search Splunk</button></div>
            </> : splunkOnly}
          </div>
          <div>
            <h3>From files</h3>
            <FromCli purpose="baseline" />
          </div>
        </div>
        <DatasetSummary ds={dsB} />
        {env.inSplunk && <div class="fp-row" style={{ marginTop: "8px" }}>
          <button class="fp-btn primary" type="button" disabled={!dsB?.sessions || ro} title={roTitle} onClick={() => build("replace")}>Build baseline</button>
          <button class="fp-btn" type="button" disabled={!dsB?.sessions || !b.sessions || ro} title={roTitle} onClick={() => build("append")}>Append to baseline</button>
          {built && <span class="fp-small fp-muted">{built.mode === "append" ? `${fmtNum(Number(built.added))} sessions added (${fmtNum(Number(built.before))} → ${fmtNum(Number(built.sessions))})` : `${fmtNum(Number(built.sessions))} sessions, ${fmtNum(Number(built.identities))} identities · outlier threshold ${built.outlier_threshold}`} <Timing timing={built.timing} /></span>}
        </div>}
      </Card>

      <Card title="Thresholds" sub="OUTLIER = nearest baseline session less similar than the outlier threshold. CLUSTER = sessions from 3+ different identities more similar to each other than the cluster threshold (and with key signals, and no near-exact baseline match). Building a baseline tunes the outlier threshold from the baseline itself; appending keeps it. They are saved in the baseline; changing them there needs admin_all_objects. For one run, override them under Detect.">
        <div class="fp-row">
          <span>Outlier <b>{cfg?.outlier_threshold ?? "–"}</b> · Cluster <b>{cfg?.cluster_threshold ?? "–"}</b></span>
          <button class="fp-btn" type="button" disabled={b.sessions < 10 || ro} title={roTitle} onClick={async () => { const t = await runOp("tune", {}).catch(() => null); if (t) setTuned(t); }}>Auto-tune from baseline</button>
          {tuned && <>
            <span class="fp-muted">suggested outlier <b>{tuned.suggested_outlier_threshold}</b> <Timing timing={tuned.timing} /></span>
            <button class="fp-btn sm" type="button" disabled={ro} title={roTitle || "Needs admin_all_objects"} onClick={() => runOp("setConfig", { cfg: { outlier_threshold: tuned.suggested_outlier_threshold } }).then(() => toast("Saved to the baseline")).catch(() => {})}>Apply to the baseline</button>
            <button class="fp-btn sm" type="button" onClick={() => { setOver((o) => ({ ...o, outlier: String(tuned.suggested_outlier_threshold) })); toast("Set as this page's override for the next run"); }}>Use for the next run</button>
          </>}
          <button class="fp-link" type="button" onClick={() => setTab("vdb")}>distribution charts →</button>
        </div>
      </Card>

      <Card title="Detect · hunt OUTLIER and CLUSTER sessions" sub="Fingerprint recent sessions against the baseline, find each one's nearest baseline sessions, group near-identical sessions across identities, and triage them. Runs on the search head.">
        <div class="fp-grid cols-2">
          <div>
            <h3>From Splunk</h3>
            {env.inSplunk ? <>
              <TimeRange purpose="live" earliest={range.de} latest={range.dl} onChange={({ earliest: a, latest: z }) => setRange((r) => ({ ...r, ...(a !== undefined && { de: a }), ...(z !== undefined && { dl: z }) }))} />
              <div class="fp-row"><button class="fp-btn" type="button" disabled={ro} title={roTitle} onClick={() => loadSplunk("live")}>Search Splunk</button></div>
            </> : splunkOnly}
          </div>
          <div>
            <h3>From files</h3>
            <FromCli purpose="live" />
          </div>
        </div>
        <DatasetSummary ds={dsL} />
        {env.inSplunk && <>
          <div class="fp-row">
            <label class="fp-field">Outlier override<input type="number" step="0.005" min="-1" max="1" placeholder={String(cfg?.outlier_threshold ?? "")} value={over.outlier} onInput={(e) => setOver((o) => ({ ...o, outlier: e.target.value }))} style={{ width: "110px" }} /></label>
            <label class="fp-field">Cluster override<input type="number" step="0.001" min="-1" max="1" placeholder={String(cfg?.cluster_threshold ?? "")} value={over.cluster} onInput={(e) => setOver((o) => ({ ...o, cluster: e.target.value }))} style={{ width: "110px" }} /></label>
          </div>
          <div class="fp-row" style={{ marginTop: "8px" }}>
            <button class="fp-btn primary" type="button" disabled={!dsL?.sessions || !b.sessions || ro} title={roTitle} onClick={() => detect(false)}>Analyse</button>
            <label class="fp-check"><input type="checkbox" checked={learn} onChange={(e) => setLearn(e.target.checked)} /> fold clean sessions into the baseline afterwards</label>
            {!b.sessions && <span class="fp-muted fp-small">Build a baseline first.</span>}
            {run && dsL?.sessions > 0 && <button class="fp-btn sm" type="button" disabled={ro} title={roTitle} onClick={() => detect(true)}>Re-score last run</button>}
          </div>
          {run && <p class="fp-small fp-muted" style={{ margin: "6px 0 0" }}>last run: {fmtNum(run.summary.sessions)} sessions, {fmtNum(run.summary.anomalies)} anomalies{run.summary.learned ? `, ${fmtNum(run.summary.learned)} learned` : ""}{run.summary.source?.range ? ` · ${whenText(run.summary.source.range[0], "all time")} → ${whenText(run.summary.source.range[1], "now")}` : ""}{run.summary.source?.rescored ? " · re-scored" : ""}{run.summary.ip ? ` · sessions from IP ${run.summary.ip}` : ""} <Timing timing={run.summary.timing} /></p>}
        </>}
      </Card>

      <ExportImportCard />

      <Card title="The SPL behind it" sub="The page runs these as your Splunk user. Search Splunk keeps the parsed records on the search head for your user (entraprintcollect); Build baseline and Analyse then work on them (entraprintstate), so re-scoring or appending does not search again. The scheduled searches 'entraprint engine - Baseline' and 'entraprint engine - Anomaly detection' do both steps in one search. Edit the base search in Settings or the entraprint_base macro.">
        {spl ? <>
          <h3>Baseline: Search Splunk, then Build baseline</h3><pre class="fp-pre">{spl.collectBaseline}{"\n\n"}{spl.build}</pre>
          <h3>Detect: Search Splunk, then Analyse</h3><pre class="fp-pre">{spl.collectLive}{"\n\n"}{spl.detect}</pre>
          <h3>Scheduled baseline and hourly alert</h3><pre class="fp-pre">{spl.baseline}{"\n\n"}{spl.alert}</pre>
          <div class="fp-row" style={{ marginTop: "8px" }}>
            <CopyButton text={spl.alert} toast={toast} label="Copy alert SPL" />
            {env.inSplunk && <a class="fp-btn sm" target="_blank" rel="noopener" href={env.searchUrl(spl.alert, range.de, range.dl)}>Open the alert search</a>}
          </div>
        </> : "…"}
      </Card>
    </div>
  );
}
