import { useContext, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, CopyButton, DataTable, Risk, Tile, Timing, TypeBadges, Verdict } from "../components.jsx";
import { fmtNum, fmtScore, fmtTime } from "../format.js";
import { sigLabel } from "../signals.js";
import { TimeRange, whenText } from "./data.jsx";
import { CisaBadge, CisaIp, catsText } from "../cisa.jsx";
import { IpTimelapse } from "../iptl.jsx";
import { TargetBanner } from "../searchbox.jsx";
import { errorText, inCidr, normIp, parseCidr, parseTargets, splitItems } from "../../app/target.js";
import { targetText } from "../../app/engine.js";
import { ContextPanel } from "../escontext.jsx";
import { ClassChip, ClassSection } from "../classify.jsx";
import { ScanKeyVault } from "../keyvault.jsx";
import { ScanStorage } from "../storage.jsx";

const KIND = { user: "user", sp: "service principal", mi: "managed identity", probe: "probe", cred: "storage credential", anon: "anonymous storage" };
const kindsText = (k) => Object.entries(k || {}).map(([x, n]) => `${fmtNum(n)} ${KIND[x] || x}`).join(", ") || "–";
const listText = (pairs, n = 4) => (pairs || []).slice(0, n).map(([x, c]) => `${x} (${fmtNum(c)})`).join(", ") || "–";
const SEV = ["context", "low", "medium", "high"];

/**
 * One IP address: every session with a sign-in from it (entraprintipscan). With the baseline the
 * sessions are scored as Analyse scores them and can be opened as a run; without it only the
 * signals that need no history count, so it works before any baseline exists.
 */
export function IpScanView() {
  const { engine, env, status, runOp, toast, setTab, focus, setFocus } = useContext(Ctx);
  const s = status.settings;
  const b = status.baseline;
  // "Scan this IP" on Threat IPs (focus.scanIp) or on the Search tab (focus.ipscan) fills in the address or range
  const [ip, setIp] = useState(focus.scanIp || focus.ipscan || s.ipScanIp || "");
  useEffect(() => {
    const pre = focus.scanIp || focus.ipscan;
    if (pre) { setIp(pre); setFocus((f) => ({ ...f, scanIp: null, ipscan: null })); }
  }, [focus.scanIp, focus.ipscan]);
  const parsed = ip.trim() ? parseTargets(splitItems(ip)) : null;
  const ipError = parsed?.errors.length ? errorText(parsed.errors) : "";
  const [range, setRange] = useState({ e: s.ipScanEarliest || "-7d@d", l: s.ipScanLatest || "now" });
  const [compare, setCompare] = useState(s.ipScanCompare !== false && !!b.sessions);
  const [scan, setScan] = useState(null);
  const [sel, setSel] = useState(null);
  useEffect(() => { engine.call("getIpScan").then(setScan); }, []);
  useEffect(() => { if (!b.sessions) setCompare(false); }, [b.sessions]);

  const go = async () => {
    if (ipError) { toast(ipError, "error"); return; }
    await engine.call("setConfig", { settings: { ipScanIp: ip.trim(), ipScanEarliest: range.e, ipScanLatest: range.l, ipScanCompare: compare } });
    const r = await runOp("ipScan", { ip, earliest: range.e, latest: range.l, compare }, { refreshAfter: false }).catch(() => null);
    if (!r) return;
    setScan(r); setSel(r.sessions[0]?.session_id || null);
    toast(r.sessions.length ? `${fmtNum(r.sessions.length)} sessions with a sign-in from ${r.ip}` : `No sign-in from ${r.ip} in this time range`, r.sessions.length ? "info" : "warn");
  };
  const openRun = async () => {
    const r = await runOp("openIpScanRun", {}).catch(() => null);
    if (r) { toast(`Opened the ${fmtNum(r.summary.sessions)} sessions from ${scan.ip} as the current run`); setTab("overview"); }
  };

  let spl = "";
  // the SPL that m_ipScan runs: the same normalisation (targetText) as the scan itself
  try { spl = engine.spl && !ipError && ip.trim() ? engine.spl().ipscan?.(targetText(ip), compare) : ""; } catch { spl = ""; }
  const demoScans = engine.demo ? engine.demoScans?.() || [] : [];
  return (
    <div class="fp-steps">
      <Card title="Scan IP addresses" sub="Every session with a sign-in from the IP, kept whole, and what the IP itself did. Up to 16 addresses or CIDR ranges (IPv4 /16 or narrower, IPv6 /48 or narrower), separated by commas, add a combined verdict and a row per range and per address seen. With the baseline the sessions are scored as Analyse scores them (OUTLIER, CLUSTER, nearest baseline sessions). Without it only the signals that need no history count (spraying, enumeration, risky protocols, MFA fatigue, Conditional Access failures, hosting networks, impossible travel …), so it works before any baseline is built.">
        {env.inSplunk || engine.demo ? <>
          <div class="fp-row" style={{ alignItems: "flex-end" }}>
            <label class="fp-field">IP addresses or ranges<input class="fp-mono" value={ip} placeholder="192.0.2.10, 198.51.100.0/24, 2001:db8::/48" style={{ width: "420px" }}
              aria-invalid={ipError ? "true" : "false"} data-testid="ipscan-input"
              onInput={(e) => setIp(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") go(); }} /></label>
            {parsed && !ipError && parsed.cidrs.length > 1 && <span class="fp-small fp-muted">{fmtNum(parsed.cidrs.length)} targets</span>}
          </div>
          {ipError && <div class="fp-small fp-err" role="alert" data-testid="ipscan-error">{ipError}</div>}
          {engine.demo && <p class="fp-small fp-muted">The demo holds the answers of these scans, computed ahead of time on the synthetic tenant:</p>}
          {engine.demo && demoScans.length > 0 && <ul class="fp-small fp-demo-scans" data-testid="demo-scans">{demoScans.map((d) => <li key={d.query + d.compare}><button class="fp-link fp-mono" type="button" onClick={() => { setIp(d.query); setCompare(d.compare); }}>{d.query}</button> <span class="fp-muted">{d.compare ? "with the baseline" : "without a baseline"}</span></li>)}</ul>}
          {engine.demo && <p class="fp-small fp-muted">In Splunk, scan any address or range.</p>}
          <TimeRange purpose="ip" earliest={range.e} latest={range.l} onChange={({ earliest: a, latest: z }) => setRange((r) => ({ ...r, ...(a !== undefined && { e: a }), ...(z !== undefined && { l: z }) }))} />
          <div class="fp-row">
            <label class="fp-check" title={b.sessions ? "" : "No baseline built yet"}>
              <input type="radio" name="ipcmp" checked={compare} disabled={!b.sessions} onChange={() => setCompare(true)} /> with the baseline <b class="fp-mono">{b.name}</b>{b.sessions ? ` (${fmtNum(b.sessions)} sessions)` : " (not built)"}
            </label>
            <label class="fp-check"><input type="radio" name="ipcmp" checked={!compare} onChange={() => setCompare(false)} /> without a baseline</label>
          </div>
          <div class="fp-row" style={{ marginTop: "8px" }}>
            <button class="fp-btn primary" type="button" disabled={!ip.trim() || !!ipError || !!status.imported} title={status.imported ? "An imported report is open (read-only)" : undefined} onClick={go}>Scan IP</button>
            {spl && <CopyButton text={spl} label="Copy SPL" toast={toast} />}
          </div>
        </> : <p class="fp-muted fp-small">Open this page inside Splunk Web: the engine runs as Splunk search commands.</p>}
      </Card>
      {scan && <IpResult scan={scan} sel={sel} setSel={setSel} onOpenRun={engine.demo && !engine.ipScanResult?.runRows ? null : openRun} />}
    </div>
  );
}

function IpResult({ scan, sel, setSel, onOpenRun }) {
  const p = scan.profile;
  const src = scan.source || {};
  const range = src.range ? `${whenText(src.range[0], "all time")} → ${whenText(src.range[1], "now")}` : "";
  const sv = scan.session_verdicts || {};
  const columns = [
    { key: "display", label: "Identity", render: (r) => <span title={r.entity}>{r.display || r.entity}<span class="fp-muted"> · {KIND[r.kind] || r.kind}</span></span>, sort: (r) => r.display || r.entity },
    { key: "start", label: "Session start", render: (r) => fmtTime(r.start) },
    { key: "ip", label: scan.by_target ? "From the targets" : "From this IP", num: true, render: (r) => `${fmtNum(r.from_ip.sign_ins)} (${fmtNum(r.from_ip.succeeded)} ok, ${fmtNum(r.from_ip.failed)} failed)`, sort: (r) => r.from_ip.sign_ins },
    { key: "session_sign_ins", label: "Session sign-ins", num: true, render: (r) => fmtNum(r.session_sign_ins) },
    ...(scan.compare ? [
      { key: "types", label: "Type", render: (r) => <TypeBadges types={r.types} />, sort: (r) => r.types.length },
      { key: "nn_score", label: "NN sim", num: true, render: (r) => fmtScore(r.nn_score) },
    ] : []),
    { key: "cisa", label: "CISA", render: (r) => (r.cisa ? <CisaBadge cisa={r.cisa} /> : <span class="fp-muted">–</span>), sort: (r) => ({ strong: 3, medium: 2, weak: 1 })[r.cisa?.strength] || 0 },
    { key: "risk", label: "Risk", render: (r) => <Risk score={r.analysis.risk_score} />, sort: (r) => r.analysis.risk_score },
    // the two-axis class (classify.py) is a second line under the verdict, as on Anomalies (a column of its own did not fit)
    { key: "verdict", label: "Verdict", render: (r) => <><Verdict verdict={r.analysis.verdict} />{r.class && <div class="fp-class-line"><ClassChip cls={r.class} compact stacked /></div>}</>, sort: (r) => r.analysis.risk_score },
  ];
  const cur = scan.sessions.find((x) => x.session_id === sel);
  const many = !!scan.by_target;
  return (
    <>
      <TargetBanner target={scan.target} sessions={scan.sessions.length} compare={scan.compare} />
      <Card title={<>{many ? "IPs" : "IP"} <span class="fp-mono">{scan.ip}</span></>} sub={`${scan.compare ? `Scored against the baseline ${scan.baseline}` : "Without a baseline"} · ${range || (src.kind === "demo" ? "the demo's live day" : "")} · ${fmtNum(scan.records)} records searched, ${fmtNum(scan.sessions_scanned)} sessions, ${fmtNum(scan.sessions.length)} with a sign-in from ${many ? "these addresses" : "this IP"}`}
            actions={scan.compare && scan.sessions.length && onOpenRun ? <button class="fp-btn" type="button" onClick={onOpenRun}>Open in Overview &amp; Anomalies</button> : null}>
        <div class="fp-row" style={{ gap: "18px", marginBottom: "10px" }} data-ipverdict={scan.verdict}>
          <span>{many ? "Combined" : "This IP"}: <Verdict verdict={scan.verdict} /></span>
          <span style={{ minWidth: "140px" }}><Risk score={scan.risk_score} /></span>
          <span class="fp-muted fp-small">its sessions: {["likely_malicious", "suspicious", "benign"].filter((v) => sv[v]).map((v) => `${fmtNum(sv[v])} ${v.replace("_", " ")}`).join(", ") || "none"}</span>
          <Timing timing={scan.timing} />
        </div>
        {scan.findings.length > 0 && <ul class="fp-findings">
          {scan.findings.map((f) => <li key={f.text} class={`sev-${f.severity}`}><span class="fp-badge">{SEV[f.severity]}</span> {f.text}</li>)}
        </ul>}
        <div class="fp-tiles" style={{ marginTop: "12px" }}>
          <Tile label={many ? "Sign-ins from them" : "Sign-ins from it"} value={fmtNum(p.sign_ins)} note={`${fmtNum(p.successes)} succeeded · ${fmtNum(p.failures)} failed${p.interrupts ? ` · ${fmtNum(p.interrupts)} interrupted` : ""}`} />
          <Tile label="Identities" value={fmtNum(p.identities)} note={`${kindsText(p.kinds)}${p.account_names_tried ? ` · ${fmtNum(p.account_names_tried)} unknown names tried` : ""}`} />
          <Tile label="Succeeded for" value={fmtNum(p.identities_succeeded)} note={`${fmtNum(p.identities_failed_only)} identities only failed`} />
          {scan.compare && <Tile label="Anomalous sessions" value={fmtNum(scan.anomalies)} note={`OUTLIER < ${scan.thresholds?.outlier} · CLUSTER ≥ ${scan.thresholds?.cluster}`} />}
          <Tile label="First seen" value={p.first ? fmtTime(p.first).slice(5, 16) : "–"} note={p.first ? fmtTime(p.first) : ""} />
          <Tile label="Last seen" value={p.last ? fmtTime(p.last).slice(5, 16) : "–"} note={p.last ? fmtTime(p.last) : ""} />
        </div>
        <dl class="fp-kv">
          <dt>Networks</dt><dd>{p.asns.length ? p.asns.map((a) => `AS${a}`).join(", ") : "–"}{p.hosting.length ? ` · hosting: ${p.hosting.join(", ")}` : ""}{p.private ? " · private address" : ""}</dd>
          <dt>Locations</dt><dd>{listText(p.locations)}</dd>
          <dt>Apps</dt><dd>{listText(p.apps, 6)}</dd>
          <dt>Resources</dt><dd>{listText(p.resources, 6)}</dd>
          <dt>Clients</dt><dd>{listText(p.clients, 6)}</dd>
          <dt>Error codes</dt><dd>{Object.entries(p.error_codes).map(([c, n]) => `${c} (${fmtNum(n)})`).join(", ") || "none"}</dd>
          <CisaIp cisa={p.cisa} />
          <ScanKeyVault scan={scan} />
          <ScanStorage scan={scan} />
          <dt>Signals</dt><dd>{Object.entries(scan.signal_sessions || {}).slice(0, 12).map(([k, n]) => `${sigLabel(k)} (${fmtNum(n)})`).join(", ") || "none"}</dd>
        </dl>
        {/* several targets: the addresses seen (the riskiest listed), not the typed label */}
        <ContextPanel ips={many ? (scan.addresses || []).map((x) => x.ip) : [scan.ip]} title={`Splunk ES context of ${many ? "these addresses" : scan.ip}`} />
      </Card>
      {many && <TargetBreakdown scan={scan} />}
      <Card title={<>Time lapse of <span class="fp-mono">{scan.ip}</span></>} sub="The IP's sign-ins by outcome, bucket by bucket, with its sessions: the same time lapse as its Threat IPs row.">
        <div class="fp-ipscan-tl"><IpTimelapse timeline={scan.timeline} cols={scan.timeline_cols || []} ip={scan.ip} fileName="entraprint-ipscan" /></div>
      </Card>
      <div class="fp-grid cols-2" style={{ gridTemplateColumns: "minmax(0, 3fr) minmax(0, 2fr)" }}>
        <Card title={many ? "Sessions with a sign-in from these addresses" : "Sessions with a sign-in from this IP"} sub={`Sorted by risk. The whole session is scored: its other IPs are the context of what came from ${many ? "the targets" : "this one"}.`}>
          <DataTable rows={scan.sessions} columns={columns} selectedKey={sel} maxHeight={560} onRowClick={(r) => setSel(r.session_id)} />
        </Card>
        <Card style={{ position: "sticky", top: "calc(var(--fp-header-h, 49px) + var(--fp-tabs-h, 41px) + 10px)", maxHeight: "calc(100vh - var(--fp-header-h, 49px) - var(--fp-tabs-h, 41px) - 26px)", overflow: "auto" }}>
          {cur ? <IpSession s={cur} ip={scan.ip} compare={scan.compare} cidrs={scan.target?.cidrs} /> : <p class="fp-muted">Select a session.</p>}
        </Card>
      </div>
    </>
  );
}

/** a multi-target scan: each range, then each address seen (the riskiest first, capped) */
function TargetBreakdown({ scan }) {
  return (
    <Card title="Per target" sub={`Each address or range, and each address seen in them, judged on its own sign-ins. The combined verdict is the higher of the set as a whole and its riskiest address.`}>
      <DataTable rows={scan.by_target} rowKey={(t) => t.cidr} maxHeight={260} columns={[
        { key: "cidr", label: "Target", render: (t) => <span class="fp-mono">{t.cidr}</span> },
        { key: "addresses", label: "Addresses seen", num: true, render: (t) => fmtNum(t.addresses) },
        { key: "sign_ins", label: "Sign-ins", num: true, render: (t) => `${fmtNum(t.sign_ins)}${t.failures ? ` (${fmtNum(t.failures)} failed)` : ""}` },
        { key: "identities", label: "Identities", num: true, render: (t) => fmtNum(t.identities) },
        { key: "sessions", label: "Sessions", num: true, render: (t) => fmtNum(t.sessions) },
        { key: "risk_score", label: "Risk", render: (t) => <Risk score={t.risk_score} /> },
        { key: "verdict", label: "Verdict", sort: (t) => t.risk_score, render: (t) => (t.addresses ? <Verdict verdict={t.verdict} /> : <span class="fp-muted">no sign-in</span>) },
      ]} />
      <h3>Addresses seen ({fmtNum(scan.addresses_seen)}){scan.addresses_omitted ? <span class="fp-muted fp-small"> · the {fmtNum(scan.addresses.length)} riskiest listed, {fmtNum(scan.addresses_omitted)} more not listed</span> : null}</h3>
      <DataTable rows={scan.addresses} rowKey={(r) => r.ip} maxHeight={320} columns={[
        { key: "ip", label: "Address", render: (r) => <span class="fp-mono" title={r.cidr}>{r.ip}</span> },
        { key: "sign_ins", label: "Sign-ins", num: true, render: (r) => `${fmtNum(r.sign_ins)} (${fmtNum(r.successes)} ok, ${fmtNum(r.failures)} failed)` },
        { key: "identities", label: "Identities", num: true, render: (r) => `${fmtNum(r.identities)}${r.account_names_tried ? ` + ${fmtNum(r.account_names_tried)} unknown names` : ""}` },
        { key: "sessions", label: "Sessions", num: true, render: (r) => fmtNum(r.sessions) },
        { key: "asns", label: "Network", render: (r) => <span class="fp-small">{r.asns.map((x) => `AS${x}`).join(", ")}{r.locations?.[0] ? ` · ${r.locations[0][0]}` : ""}</span> },
        { key: "risk_score", label: "Risk", render: (r) => <Risk score={r.risk_score} /> },
        { key: "verdict", label: "Verdict", sort: (r) => r.risk_score, render: (r) => <span title={r.findings.join("\n")}><Verdict verdict={r.verdict} /></span> },
      ]} />
    </Card>
  );
}

function IpSession({ s, ip, compare, cidrs }) {
  const a = s.analysis;
  // a multi-target scan lists the session's target addresses (normalised); one IP is the scan's
  // with several targets, the edges are filtered by the target ranges themselves (s.ips is capped)
  const nets = s.ips ? (cidrs || []).map((c) => parseCidr(c, { 4: 0, 6: 0 }).net).filter(Boolean) : [];
  const targets = new Set(s.ips || [ip]);
  const mine = (s.edges || []).filter((e) => e.ip && (nets.length ? nets.some((n) => inCidr(n, e.ip)) : targets.has(e.ip) || targets.has(normIp(e.ip))));
  const more = s.ips_more || 0;
  ip = s.ips ? (s.ips.length === 1 && !more ? s.ips[0] : "these addresses") : ip;
  return (
    <div class="fp-ipsession">
      <h2 style={{ margin: "0 0 4px" }}>{s.display || s.entity}</h2>
      <div class="fp-small fp-muted fp-mono">{s.session_id}</div>
      <div class="fp-row" style={{ margin: "8px 0" }}><Verdict verdict={a.verdict} /><span style={{ minWidth: "120px" }}><Risk score={a.risk_score} /></span>{compare && <TypeBadges types={s.types} />}</div>
      <p style={{ margin: "6px 0" }}>{a.summary}</p>
      <dl class="fp-kv">
        <dt>Session</dt><dd>{fmtTime(s.start)} → {fmtTime(s.end)} · {fmtNum(s.session_sign_ins)} sign-ins</dd>
        <dt>From {ip}</dt><dd>{fmtNum(s.from_ip.sign_ins)} sign-ins, {fmtNum(s.from_ip.succeeded)} ok, {fmtNum(s.from_ip.failed)} failed{Object.keys(s.from_ip.errors).length ? ` · errors ${Object.entries(s.from_ip.errors).map(([c, n]) => `${c}×${n}`).join(", ")}` : ""}</dd>
        {s.cisa && <><dt>CISA ARTEX</dt><dd><CisaBadge cisa={s.cisa} /> {catsText(s.cisa.categories)} <div class="fp-mono fp-small">{s.cisa.ids.join(" ")}{s.cisa.ids_more ? ` +${fmtNum(s.cisa.ids_more)}` : ""}</div></dd></>}
        {compare && <><dt>Nearest baseline</dt><dd>{fmtScore(s.nn_score)}{s.own_history_score != null ? ` · own history ${fmtScore(s.own_history_score)}` : ""}{s.cluster ? ` · cluster ${s.cluster.id} (${s.cluster.identities.length} identities)` : ""}</dd></>}
      </dl>
      {s.class && <ClassSection cls={s.class} />}
      <h3>Signals</h3>
      {s.signals.length ? <ul class="fp-findings">{s.signals.map((x) => <li key={x.kind + x.text} class={`sev-${x.severity}`}><span class="fp-badge">{sigLabel(x.kind)}</span> {x.text}</li>)}</ul> : <p class="fp-muted fp-small">None.</p>}
      {a.recommended_actions?.length > 0 && <><h3>Recommended actions</h3><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{a.recommended_actions.map((t) => <li key={t}>{t}</li>)}</ul></>}
      {a.attack_techniques?.length > 0 && <p class="fp-small fp-muted">ATT&amp;CK: {a.attack_techniques.join(", ")}</p>}
      <h3>Sign-ins from {s.ips && s.ips.length > 1 ? "these addresses" : "this IP"}</h3>
      <table class="fp-table fp-small">
        <thead><tr>{s.ips && <th>IP</th>}<th>App</th><th>Client</th><th class="num">Sign-ins</th><th class="num">Failed</th><th>Errors</th></tr></thead>
        <tbody>{mine.map((e, i) => <tr key={i}>{s.ips && <td class="fp-mono">{e.ip}</td>}<td>{e.app}<div class="fp-muted">{e.resource}</div></td><td>{e.client}</td><td class="num">{fmtNum(e.sign_ins)}</td><td class="num">{fmtNum(e.failed)}</td><td>{Object.entries(e.errors || {}).map(([c, n]) => `${c}×${n}`).join(" ")}</td></tr>)}
          {!mine.length && <tr><td colSpan={s.ips ? 6 : 5} class="fp-muted">Only in the session's longer edge list (not among its 25 most informative).</td></tr>}
        </tbody>
      </table>
    </div>
  );
}
