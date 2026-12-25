// One IP's metrics card and its time lapse (Threat IPs drawer, IP scan result).
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Chart } from "./charts.jsx";
import { Risk, Seg, Verdict } from "./components.jsx";
import { download, fmtNum, fmtTime } from "./format.js";
import { ipTimelapseOption } from "./ipcharts.js";
import {
  AGGR_LABEL, BASELINE_LABEL, ERROR_LABEL, allowedSteps, bucketSummary, bucketText, fmtSpan, rebin, stepLabel, timelineCsv,
} from "../app/ips.js";

const KIND = { user: "user", sp: "service principal", mi: "managed identity", probe: "probe" };
const list = (pairs, n = 6) => (pairs || []).slice(0, n).map(([x, c]) => `${x} (${fmtNum(c)})`).join(", ") || "–";
const more = (n) => (n ? <span class="fp-muted"> +{fmtNum(n)} more</span> : null);
const reduceMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Everything a Threat IPs row knows about one IP, as a key/value grid. */
export function IpMetrics({ row: r, block }) {
  const failedOnly = r.identities_failed_only;
  const errs = Object.entries(r.error_codes || {});
  return (
    <div class="fp-ipmetrics">
      <div class="fp-row" style={{ gap: "14px", marginBottom: "8px" }}>
        <span>Threat: <Verdict verdict={r.threat_verdict} /></span>
        <span style={{ minWidth: "130px" }}><Risk score={r.threat_risk} /></span>
        <span class="fp-muted fp-small">the IP's own sign-ins: {r.verdict.replace("_", " ")} ({r.risk_score}/10){r.anomalous_sessions ? ` · its anomalous sessions: worst ${(r.worst_verdict || "").replace("_", " ")} (${r.max_risk}/10)` : ""}</span>
      </div>
      {r.findings.length > 0 && <ul class="fp-findings" style={{ marginBottom: "8px" }}>
        {r.findings.map((f) => <li key={f.text} class={`sev-${f.severity}`}>{f.text}</li>)}
      </ul>}
      <dl class="fp-kv">
        <dt>Seen</dt><dd>{fmtTime(r.first)} → {fmtTime(r.last)} · {fmtSpan(r.duration)} · {fmtNum(r.active_days)} day{r.active_days === 1 ? "" : "s"}, {fmtNum(r.active_hours)} hour{r.active_hours === 1 ? "" : "s"} active</dd>
        <dt>Baseline</dt><dd><span class={`fp-tag base-${r.baseline}`}>{BASELINE_LABEL[r.baseline] || r.baseline}</span>{r.baseline === "returning" ? (r.seen_ok ? " · signed in successfully before" : " · only failed before") : ""}{block?.baseline_source === "profiles" ? <span class="fp-muted"> (from the identities' history: an older baseline)</span> : null}{r.net ? <span class="fp-muted"> · network {r.net}</span> : null}</dd>
        <dt>Sign-ins</dt><dd>{fmtNum(r.sign_ins)}: {fmtNum(r.successes)} succeeded, {fmtNum(r.failures)} failed, {fmtNum(r.interrupts)} interrupted{r.interactive ? ` · ${fmtNum(r.interactive)} interactive` : ""}</dd>
        <dt>Identities</dt><dd>{fmtNum(r.identities)} ({Object.entries(r.kinds || {}).map(([k, n]) => `${fmtNum(n)} ${KIND[k] || k}`).join(", ") || "none"}) · {fmtNum(r.identities_succeeded)} succeeded{failedOnly ? `, ${fmtNum(failedOnly)} only failed` : ""}{r.account_names_tried ? ` · ${fmtNum(r.account_names_tried)} unknown account names tried` : ""}</dd>
        {r.identity_list?.length > 0 && <><dt>Who</dt><dd>{r.identity_list.map((i) => `${i[0]} (${fmtNum(i[3])})`).join(", ")}{more(r.identity_list_more)}</dd></>}
        <dt>Pattern</dt><dd>{AGGR_LABEL[r.aggressiveness] || r.aggressiveness}{r.aggressiveness === "spray" ? ": failures for many identities or names" : r.aggressiveness === "shared" ? ": many identities succeed (an office, VPN or proxy)" : ": a few identities"}</dd>
        <dt>Sessions</dt><dd>{fmtNum(r.sessions)} with a sign-in from it · {fmtNum(r.anomalous_sessions)} anomalous{r.anomalous_sessions ? `, ${fmtNum(r.implicated_sessions)} brought by this IP` : ""}</dd>
        <dt>Attacks</dt><dd>{r.attack_types.length ? r.attack_types.map(([x, n]) => `${x} (${n})`).join("; ") : "–"}{more(r.attack_types_more)}</dd>
        {r.catalogue?.length > 0 && <><dt>Catalogue</dt><dd>{r.catalogue.map(([x]) => x).join(", ")}{more(r.catalogue_more)}</dd></>}
        <dt>Detected</dt><dd>{r.detected_at ? <>{fmtTime(r.detected_at)} by {r.detected_by.replace("_", " ")} · time to detect {fmtSpan(r.time_to_detect)}</> : "not detected"}</dd>
        <dt>Blocked</dt><dd>{r.blocked ? <>{fmtNum(r.blocked)} sign-ins · first {fmtTime(r.first_block)} (error {r.block_code}) · time to block {fmtSpan(r.time_to_block)}{r.success_after_block ? <b> · {fmtNum(r.success_after_block)} successes by blocked identities after their block ({fmtNum(r.identities_after_block)} identities)</b> : ""}{r.ip_success_after_block > r.success_after_block ? ` · ${fmtNum(r.ip_success_after_block - r.success_after_block)} by other identities` : ""}</> : "never"}</dd>
        <dt>Error codes</dt><dd>{errs.length ? errs.map(([c, n]) => `${c} (${fmtNum(n)})`).join(", ") : "none"}{more(r.more?.error_codes)}</dd>
        <dt>Networks</dt><dd>{r.asns.length ? r.asns.map((a) => `AS${a}`).join(", ") : "–"}{r.hosting.length ? ` · hosting: ${r.hosting.join(", ")}` : ""}{r.private ? " · private address" : ""}{r.threat_list ? <b> · on the threat list</b> : ""}</dd>
        <dt>Locations</dt><dd>{list(r.locations, 5)}{more(r.more?.locations)}</dd>
        <dt>Apps</dt><dd>{list(r.apps)}{more(r.more?.apps)}</dd>
        <dt>Resources</dt><dd>{list(r.resources)}{more(r.more?.resources)}</dd>
        <dt>Clients</dt><dd>{list(r.clients)}{more(r.more?.clients)}{r.legacy_sign_ins ? <b> · legacy: {r.legacy_clients.join(", ")} ({fmtNum(r.legacy_sign_ins)})</b> : ""}</dd>
      </dl>
    </div>
  );
}

/**
 * The time lapse of one IP: a chart with a cursor (Step, Play, the scrubber), or the same buckets
 * as a table, downloadable as CSV. `timeline` is ipstats.ip_timeline's dict, `cols` its columns.
 */
export function IpTimelapse({ timeline, cols, ip, fileName, omitted }) {
  const steps = useMemo(() => allowedSteps(timeline), [timeline]);
  const [step, setStep] = useState(null);
  const [view, setView] = useState("chart");
  const [mode, setMode] = useState("highlight");
  const [cursor, setCursor] = useState(0);
  const [playing, setPlaying] = useState(false);
  const binned = useMemo(() => (timeline ? rebin(timeline, cols, step || timeline.step) : null), [timeline, cols, step]);
  const nb = binned?.nb || 0;
  // A new timeline (another IP, a rescan) starts over. This is done during render, not in an
  // effect, so the first render of a shorter timeline never reads a cursor past its end.
  const [seen, setSeen] = useState(timeline);
  if (seen !== timeline) { setSeen(timeline); setStep(null); setCursor(0); setPlaying(false); }
  useEffect(() => { setCursor((c) => Math.min(c, Math.max(0, nb - 1))); }, [nb]);
  const last = useRef(nb);
  last.current = nb;
  useEffect(() => {
    if (!playing) return undefined;
    const id = setInterval(() => setCursor((c) => Math.min(c + 1, Math.max(0, last.current - 1))), reduceMotion() ? 1500 : 650);
    return () => clearInterval(id);
  }, [playing]);
  useEffect(() => { if (playing && cursor >= nb - 1) setPlaying(false); }, [playing, cursor, nb]);
  // The cursor clamped to the current buckets: a coarser bucket or a shorter timeline can leave
  // the stored cursor past the end until the effects above catch up.
  const at = Math.min(cursor, Math.max(0, nb - 1));
  const option = useMemo(() => (binned && view === "chart" ? ipTimelapseOption({ binned, cursor: at, mode }) : null), [binned, at, mode, view]);

  if (!timeline) {
    return <p class="fp-muted fp-small">{omitted ? "This IP's time lapse was left out: the run's time lapses reached their size cap (40,000 buckets in all); the riskiest IPs keep theirs." : "No time lapse for this IP."}</p>;
  }
  const cur = binned.rows[at];
  // A new bucket size keeps the cursor on the bucket that holds the same time.
  const pickStep = (s) => {
    const k0 = Math.floor(timeline.t0 / s);
    const n = Math.floor((timeline.t0 + (timeline.nb - 1) * timeline.step) / s) - k0 + 1;
    setStep(s);
    setCursor(cur ? Math.max(0, Math.min(n - 1, Math.floor(cur.t / s) - k0)) : 0);
  };
  const go = (c) => { setPlaying(false); setCursor(Math.max(0, Math.min(nb - 1, c))); };
  const onKey = (e) => {
    if (e.target.tagName === "INPUT" || e.target.tagName === "SELECT") return;
    if (e.key === "ArrowLeft") { go(at - 1); e.preventDefault(); }
    if (e.key === "ArrowRight") { go(at + 1); e.preventDefault(); }
    if (e.key === " " && e.target.tagName !== "BUTTON") { setPlaying((p) => !p); e.preventDefault(); }
  };
  const csv = () => download(`${fileName || "entraprint"}.${ip.replace(/:/g, "_")}.timelapse.csv`, timelineCsv(binned), "text/csv");
  return (
    <div class="fp-timelapse" onKeyDown={onKey}>
      <div class="fp-row fp-tl-controls" role="toolbar" aria-label={`Time lapse of ${ip}`}>
        <button class="fp-btn sm" type="button" onClick={() => go(at - 1)} disabled={at <= 0} aria-label="Step back">◀ Step</button>
        <button class="fp-btn sm primary" type="button" onClick={() => { if (at >= nb - 1) setCursor(0); setPlaying((p) => !p); }}
          aria-pressed={playing ? "true" : "false"}>{playing ? "❚❚ Pause" : "▶ Play"}</button>
        <button class="fp-btn sm" type="button" onClick={() => go(at + 1)} disabled={at >= nb - 1} aria-label="Step forward">Step ▶</button>
        <input class="fp-tl-scrub" type="range" min="0" max={Math.max(0, nb - 1)} value={at} aria-label="Time lapse position"
          aria-valuetext={bucketText(cur.t, binned.step)} onInput={(e) => go(Number(e.target.value))} />
        <label class="fp-check fp-small">bucket
          <select class="fp-input" value={binned.step} onChange={(e) => pickStep(Number(e.target.value))} aria-label="Bucket size">
            {steps.map((s) => <option key={s} value={s}>{stepLabel(s)}</option>)}
          </select>
        </label>
        <Seg value={view} options={[["chart", "Chart"], ["table", "Table"]]} onChange={setView} />
        {view === "chart" && <Seg value={mode} options={[["highlight", "Highlight"], ["build", "Build up"]]} onChange={setMode} />}
        <button class="fp-btn sm" type="button" onClick={csv}>Download CSV</button>
      </div>
      <div class="fp-tl-readout fp-small" aria-live="polite" data-cursor={at}>{bucketSummary(cur, binned.step)}</div>
      {view === "chart"
        ? <Chart option={option} height={250} label={`Time lapse of ${ip}: ${nb} buckets of ${stepLabel(binned.step)}, ${binned.active} with activity; cursor at ${bucketText(cur.t, binned.step)}`}
            onClick={(p) => { if (typeof p.dataIndex === "number") go(p.dataIndex); }} />
        : <TimelapseTable binned={binned} cursor={at} onPick={go} />}
      <p class="fp-small fp-muted" style={{ margin: "4px 0 0" }}>
        {fmtNum(binned.active)} of {fmtNum(nb)} buckets of {stepLabel(binned.step)} have activity. A session counts from its first sign-in from this IP to its last; the diamonds mark anomalous sessions starting.
      </p>
    </div>
  );
}

function TimelapseTable({ binned, cursor, onPick }) {
  const ref = useRef(null);
  useEffect(() => { ref.current?.querySelector("tr[aria-current='true']")?.scrollIntoView?.({ block: "nearest" }); }, [cursor]);
  const errs = binned.cols.filter((c) => c.startsWith("err_"));
  return (
    <div class="fp-table-wrap" style={{ maxHeight: "300px" }} ref={ref}>
      <table class="fp-table fp-small">
        <thead><tr><th>Bucket (UTC)</th><th class="num">Sign-ins</th><th class="num">Succeeded</th><th class="num">Failed</th><th class="num">Interrupted</th>
          <th class="num">Blocked</th><th>Failures by kind</th><th class="num">Sessions started</th><th class="num">Active</th><th class="num">Anomalous</th><th class="num">Max risk</th></tr></thead>
        <tbody>
          {binned.rows.map((o, i) => (
            <tr key={o.t} aria-current={i === cursor ? "true" : undefined} class={`clickable${o.sign_ins || o.sessions_active ? "" : " fp-tl-empty"}`} onClick={() => onPick(i)}>
              <td class="fp-mono">{bucketText(o.t, binned.step).replace(" UTC", "")}</td>
              <td class="num">{o.sign_ins}</td><td class="num">{o.succeeded}</td><td class="num">{o.failed}</td><td class="num">{o.interrupted}</td><td class="num">{o.blocked}</td>
              <td>{errs.filter((c) => o[c]).map((c) => `${ERROR_LABEL[c.slice(4)] || c.slice(4)} ${o[c]}`).join(", ")}</td>
              <td class="num">{o.sessions_started}</td><td class="num">{o.sessions_active}</td><td class="num">{o.anomalous_started}</td><td class="num">{o.max_risk || ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
