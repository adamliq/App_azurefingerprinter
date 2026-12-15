import { useContext, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, CopyButton } from "../components.jsx";
import { fmtNum, fmtTime, fmtWhen } from "../format.js";

const PRESETS = {
  baseline: [["-30d@d|@d", "Previous 30 days"], ["-14d@d|@d", "Previous 14 days"], ["-7d@d|@d", "Previous 7 days"], ["-60d@d|@d", "Previous 60 days"]],
  live: [["-24h@h|now", "Last 24 hours"], ["-4h@m|now", "Last 4 hours"], ["-1d@d|@d", "Yesterday"], ["-7d@d|now", "Last 7 days"]],
};

function TimeRange({ purpose, earliest, latest, onChange }) {
  const key = `${earliest}|${latest}`;
  const presets = PRESETS[purpose];
  return (
    <div class="fp-row">
      <label class="fp-field">Range
        <select class="fp-input" value={presets.some(([k]) => k === key) ? key : "custom"} onChange={(e) => {
          if (e.target.value !== "custom") { const [a, b] = e.target.value.split("|"); onChange(a, b); }
        }}>
          {presets.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          <option value="custom">Custom…</option>
        </select>
      </label>
      <label class="fp-field">Earliest<input value={earliest} onChange={(e) => onChange(e.target.value, latest)} style={{ width: "120px" }} /></label>
      <label class="fp-field">Latest<input value={latest} onChange={(e) => onChange(earliest, e.target.value)} style={{ width: "120px" }} /></label>
    </div>
  );
}

export function DataView() {
  const { engine, env, status, runOp, toast, setTab, run } = useContext(Ctx);
  const s = status.settings;
  const [range, setRange] = useState({ be: s.baselineEarliest, bl: s.baselineLatest, de: s.detectEarliest, dl: s.detectLatest });
  const [over, setOver] = useState({ outlier: "", cluster: "" });
  const [tuned, setTuned] = useState(status.tune);
  const [spl, setSpl] = useState(null);
  const [built, setBuilt] = useState(null);
  useEffect(() => { engine.call("getSpl").then(setSpl); }, [s.baseSearch, s.baseline]);
  const b = status.baseline;
  const cfg = status.cfg;

  const build = async () => {
    if (b.sessions && !confirm(`Replace the baseline "${b.name}" on the search head? ${b.name === "default" ? "The scheduled alert uses it too." : ""}`)) return;
    await engine.call("setConfig", { settings: { baselineEarliest: range.be, baselineLatest: range.bl } });
    const r = await runOp("buildBaseline", { earliest: range.be, latest: range.bl }).catch(() => null);
    if (r) { setBuilt(r); setTuned(null); toast(`Baseline built: ${fmtNum(Number(r.sessions))} sessions`); }
  };
  const detect = async () => {
    await engine.call("setConfig", { settings: { detectEarliest: range.de, detectLatest: range.dl } });
    const r = await runOp("detect", { earliest: range.de, latest: range.dl, outlier: over.outlier, cluster: over.cluster }).catch(() => null);
    if (r) { toast(`${r.summary.anomalies} anomalies in ${fmtNum(r.summary.sessions)} sessions`); setTab("overview"); }
  };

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
      <Card title="Baseline · learn normal behaviour" sub="Search historical Entra sign-in and audit logs, cut them into per-identity sessions, and store one fingerprint vector per session, with per-identity profiles, on the search head. entraprintbaseline then tunes the outlier threshold from the baseline itself.">
        <dl class="fp-kv">
          <dt>Baseline</dt><dd><span class="fp-mono">{b.name}</span>{b.name === "default" ? " (the scheduled searches use this one)" : ""} · change it in <button class="fp-link" type="button" onClick={() => setTab("settings")}>Settings</button></dd>
          <dt>Current</dt><dd>{b.sessions ? <><b>{fmtNum(b.sessions)}</b> sessions · {fmtNum(b.identities)} identities ({Object.entries(b.kinds || {}).map(([k, n]) => `${n} ${k}`).join(", ")}) · saved {fmtWhen(b.built_at)}</> : "none yet"}</dd>
          {b.from && <><dt>Covers</dt><dd>{fmtTime(b.from)} → {fmtTime(b.to)}</dd></>}
        </dl>
        {env.inSplunk ? <>
          <TimeRange purpose="baseline" earliest={range.be} latest={range.bl} onChange={(a, z) => setRange((r) => ({ ...r, be: a, bl: z }))} />
          <div class="fp-row" style={{ marginTop: "8px" }}>
            <button class="fp-btn primary" type="button" onClick={build}>{b.sessions ? "Rebuild baseline" : "Build baseline"}</button>
            {built && <span class="fp-small fp-muted">{fmtNum(Number(built.records))} records → {fmtNum(Number(built.sessions))} sessions, {fmtNum(Number(built.identities))} identities · outlier threshold {built.outlier_threshold}</span>}
          </div>
        </> : <p class="fp-muted fp-small">{engine.demo ? "In Splunk, build or rebuild the baseline here over any time range." : "Open this page inside Splunk Web: the engine runs as Splunk search commands."}</p>}
      </Card>

      <Card title="Thresholds" sub="OUTLIER = nearest baseline session less similar than the outlier threshold. CLUSTER = sessions from 3+ different identities more similar to each other than the cluster threshold (and with key signals, and no near-exact baseline match). They are saved in the baseline; changing them there needs admin_all_objects. For one run, override them below.">
        <div class="fp-row">
          <span>Outlier <b>{cfg?.outlier_threshold ?? "–"}</b> · Cluster <b>{cfg?.cluster_threshold ?? "–"}</b></span>
          <button class="fp-btn" type="button" disabled={b.sessions < 10} onClick={async () => { const t = await runOp("tune", {}).catch(() => null); if (t) setTuned(t); }}>Auto-tune from baseline</button>
          {tuned && <>
            <span class="fp-muted">suggested outlier <b>{tuned.suggested_outlier_threshold}</b></span>
            <button class="fp-btn sm" type="button" title="Needs admin_all_objects" onClick={() => runOp("setConfig", { cfg: { outlier_threshold: tuned.suggested_outlier_threshold } }).then(() => toast("Saved to the baseline")).catch(() => {})}>Apply to the baseline</button>
            <button class="fp-btn sm" type="button" onClick={() => { setOver((o) => ({ ...o, outlier: String(tuned.suggested_outlier_threshold) })); toast("Set as this page's override for the next run"); }}>Use for the next run</button>
          </>}
          <button class="fp-link" type="button" onClick={() => setTab("vdb")}>distribution charts →</button>
        </div>
      </Card>

      <Card title="Detect · hunt OUTLIER and CLUSTER sessions" sub="Fingerprint recent sessions against the baseline, find each one's nearest baseline sessions, group near-identical sessions across identities, and triage them. Runs entraprintdetect on the search head; nothing is learned into the baseline.">
        {env.inSplunk ? <>
          <TimeRange purpose="live" earliest={range.de} latest={range.dl} onChange={(a, z) => setRange((r) => ({ ...r, de: a, dl: z }))} />
          <div class="fp-row">
            <label class="fp-field">Outlier override<input type="number" step="0.005" min="-1" max="1" placeholder={String(cfg?.outlier_threshold ?? "")} value={over.outlier} onInput={(e) => setOver((o) => ({ ...o, outlier: e.target.value }))} style={{ width: "110px" }} /></label>
            <label class="fp-field">Cluster override<input type="number" step="0.001" min="-1" max="1" placeholder={String(cfg?.cluster_threshold ?? "")} value={over.cluster} onInput={(e) => setOver((o) => ({ ...o, cluster: e.target.value }))} style={{ width: "110px" }} /></label>
          </div>
          <div class="fp-row" style={{ marginTop: "8px" }}>
            <button class="fp-btn primary" type="button" disabled={!b.sessions} onClick={detect}>Analyse</button>
            {!b.sessions && <span class="fp-muted fp-small">Build a baseline first.</span>}
            {run && <span class="fp-small fp-muted">last run: {fmtNum(run.summary.sessions)} sessions, {fmtNum(run.summary.anomalies)} anomalies · {run.summary.source.earliest} → {run.summary.source.latest}</span>}
          </div>
        </> : <p class="fp-muted fp-small">{engine.demo ? "In Splunk, run detection here over any time range." : "Open this page inside Splunk Web: the engine runs as Splunk search commands."}</p>}
      </Card>

      <Card title="The SPL behind it" sub="The page runs these as your Splunk user. The scheduled searches 'entraprint engine - Baseline' and 'entraprint engine - Anomaly detection' run the same commands; edit the base search in Settings or the entraprint_base macro.">
        {spl ? <>
          <h3>Baseline</h3><pre class="fp-pre">{spl.baseline}</pre>
          <h3>Detection (this page)</h3><pre class="fp-pre">{spl.detect}</pre>
          <h3>Hourly alert</h3><pre class="fp-pre">{spl.alert}</pre>
          <div class="fp-row" style={{ marginTop: "8px" }}>
            <CopyButton text={spl.alert} toast={toast} label="Copy alert SPL" />
            {env.inSplunk && <a class="fp-btn sm" target="_blank" rel="noopener" href={env.searchUrl(spl.alert.replace(" output=ui", ""), range.de, range.dl)}>Open the alert search</a>}
          </div>
        </> : "…"}
      </Card>
    </div>
  );
}
