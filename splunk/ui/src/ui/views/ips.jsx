// The Threat IPs tab: every client IP of the run (the engine's "ips" block, entraprint/ipstats.py).
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, Risk, Seg, Verdict } from "../components.jsx";
import { Chart, rankedBarsOption, themeVars } from "../charts.jsx";
import { download, fmtNum, fmtTime } from "../format.js";
import { ipSeriesOption } from "../ipcharts.js";
import { IpMetrics, IpTimelapse } from "../iptl.jsx";
import { CisaBadge, CisaIp } from "../cisa.jsx";
import { ContextPanel } from "../escontext.jsx";
import { IpKeyVault } from "../keyvault.jsx";
import { IpStorage, StoreMark } from "../storage.jsx";
import { fmtBytes } from "../../app/storage.js";
import { campaignsByIp } from "../../app/crosslinks.js";
import { AGGR_LABEL, BASELINE_LABEL, delta, filterIpRows, fmtSpan, ipRowsCsv, ipsBlock } from "../../app/ips.js";

/** "▲ +12 (+40%) vs first half": the arrow and the sign carry the direction, not colour alone. */
function Delta({ pair, labels, invert = false }) {
  if (!pair) return null;
  const d = delta(pair[0], pair[1]);
  const arrow = d.dir === "up" ? "▲" : d.dir === "down" ? "▼" : "=";
  const bad = invert ? d.dir === "down" : d.dir === "up";
  return (
    <span class={`fp-delta ${d.dir}${d.dir !== "flat" && bad ? " bad" : ""}`} title={`${labels[0]}: ${fmtNum(pair[0])} · ${labels[1]}: ${fmtNum(pair[1])}`}>
      {arrow} {d.diff > 0 ? "+" : ""}{fmtNum(d.diff)}{d.pct !== null ? ` (${d.pct > 0 ? "+" : ""}${d.pct}%)` : ""} vs {labels[0]}
    </span>
  );
}

function Tile({ label, value, note, delta: dl, onClick, active }) {
  const body = <><div class="label">{label}</div><div class="value">{value}</div>{dl}{note && <div class="note">{note}</div>}</>;
  return onClick
    ? <button type="button" class={`fp-tile fp-tile-btn${active ? " active" : ""}`} aria-pressed={active ? "true" : "false"} onClick={onClick}>{body}</button>
    : <div class="fp-tile">{body}</div>;
}

const FILTERS = [["all", "All"], ["anomalous", "Anomalous"], ["new", "New"], ["blocked", "Blocked"], ["after_block", "Success after block"]];
const VERDICTS = [["any", "Any verdict"], ["likely_malicious", "Likely malicious"], ["suspicious", "Suspicious"], ["benign", "Benign"]];

export function ThreatIpsView() {
  const { run, setTab, focus, setFocus } = useContext(Ctx);
  const block = ipsBlock(run);
  const [filter, setFilter] = useState("all");
  const [verdict, setVerdict] = useState("any");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(null); // ip of the drawer
  const opener = useRef(null);
  useEffect(() => {
    if (focus.ipsOpen && block?.rows?.some((r) => r.ip === focus.ipsOpen)) { setOpen(focus.ipsOpen); }
    if (focus.ipsOpen) setFocus((f) => ({ ...f, ipsOpen: null }));
  }, [focus.ipsOpen, block]);
  const rows = useMemo(() => filterIpRows(block?.rows, { filter, verdict, q }), [block, filter, verdict, q]);
  const campsByIp = useMemo(() => campaignsByIp(run), [run]); // campaigns.py: the campaigns an IP is in

  if (!run) return <Empty title="No detection run yet">Analyse recent sign-ins on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  if (!block) return <Empty title="This run has no Threat IPs">It was made before the Threat IPs step existed: analyse again on Data &amp; baseline.</Empty>;
  // a Storage-only run (no sign-in IP): the Storage callers are still listed (ipstats.py builds "storage" anyway)
  if (!block.available) return <>
    <Empty title="No client IPs in this run">{block.reason}{block.storage?.st_only?.length ? ": the Azure Storage callers of the run are listed below." : ""}</Empty>
    {block.storage && <div data-testid="ips-st-only-run"><StOnlyCard st={block.storage} /></div>}
  </>;

  const t = block.totals;
  const cmp = block.compare;
  const m = cmp.metrics;
  const labels = cmp.labels;
  const toggle = (f) => setFilter((x) => (x === f ? "all" : f));
  const notes = [];
  if (block.target) notes.push(`An IP scan run: only ${block.target} is listed, from the sessions with a sign-in from it.`);
  if (block.baseline_source === "profiles") notes.push("This baseline predates its IP history: \"seen before\" uses the identities' successful IPs and their networks. Build or append to the baseline to record every IP.");
  if (block.baseline_source === "profiles+ext") notes.push("This baseline's IP history began after it was built: IPs from before then are known from the identities' successful IPs only, without times.");
  if (block.baseline_source === null) notes.push("No baseline: IPs are not compared with what was seen before.");
  if (block.other.ips) notes.push(`${fmtNum(block.other.ips)} other IPs (${fmtNum(block.other.sign_ins)} sign-ins) are counted but not listed: every anomalous IP and the ${fmtNum(block.caps.top)} busiest others are.`);
  if (block.other.anomalous_ips) notes.push(`${fmtNum(block.other.anomalous_ips)} anomalous IPs beyond the cap of ${fmtNum(block.caps.anomalous_max)} are in that count.`);
  if (block.timeline.omitted_rows) notes.push(`${fmtNum(block.timeline.omitted_rows)} rows have no time lapse: the run's time lapses reached their cap of ${fmtNum(block.caps.timeline.points)} buckets.`);
  if (t.sign_ins_without_ip) notes.push(`${fmtNum(t.sign_ins_without_ip)} sign-ins had no IP address.`);
  const th = themeVars();
  const columns = [
    { key: "threat_risk", label: "Risk", num: true, render: (r) => <Risk score={r.threat_risk} /> },
    { key: "ip", label: "IP", sort: (r) => r.ip, render: (r) => <><span class="fp-mono" title={`${r.asns.map((a) => `AS${a}`).join(", ")}${r.hosting.length ? ` · ${r.hosting.join(", ")}` : ""}`}>{r.ip}</span>
      {r.cisa?.strength && <div><CisaBadge cisa={r.cisa} /></div>}
      {(campsByIp.get(r.ip) || []).length > 0 && <div class="fp-small fp-nowrap" data-testid="ip-campaign">{campsByIp.get(r.ip).slice(0, 2).map((id, i) => <span key={id}>{i ? " " : ""}
        <button class="fp-link fp-mono" type="button" title="Open the campaign" onClick={(e) => { e.stopPropagation(); setFocus((f) => ({ ...f, campaign: id })); setTab("campaigns"); }}>{id}</button></span>)}
        {campsByIp.get(r.ip).length > 2 ? ` +${campsByIp.get(r.ip).length - 2}` : ""}</div>}</> },
    { key: "threat_verdict", label: "Verdict", sort: (r) => r.threat_risk + 100 * ({ likely_malicious: 2, suspicious: 1 }[r.threat_verdict] || 0), render: (r) => <Verdict verdict={r.threat_verdict} /> },
    { key: "sign_ins", label: "Sign-ins", num: true, render: (r) => fmtNum(r.sign_ins) },
    { key: "failures", label: "Failed", num: true, render: (r) => fmtNum(r.failures) },
    { key: "blocked", label: "Blocked", num: true, render: (r) => (r.blocked ? <span class="fp-nowrap" title={`first block: error ${r.block_code}${r.success_after_block ? `; ${r.success_after_block} successful sign-ins by blocked identities after their block` : ""}`}>{fmtNum(r.blocked)}{r.success_after_block ? <b class="fp-warnnum"> · {fmtNum(r.success_after_block)} ok after</b> : ""}</span> : "") },
    { key: "identities", label: "Identities", num: true, sort: (r) => r.identities + r.account_names_tried, render: (r) => <>{fmtNum(r.identities)}{r.account_names_tried ? <span class="fp-muted" title="unknown account names tried"> +{fmtNum(r.account_names_tried)}?</span> : ""}</> },
    { key: "baseline", label: "Baseline", render: (r) => <span class={`fp-tag base-${r.baseline}`}>{BASELINE_LABEL[r.baseline] || r.baseline}</span> },
    { key: "anomalous_sessions", label: "Anomalous", num: true, render: (r) => (r.anomalous_sessions ? <span title={`${r.implicated_sessions} brought by this IP`}>{fmtNum(r.anomalous_sessions)}</span> : "") },
    { key: "attack", label: "ATT&CK", sort: (r) => r.attack_types[0]?.[0] || "", render: (r) => (r.attack_types.length
      ? <span class="fp-nowrap" title={r.attack_types.map(([x, n]) => `${x} (${n} sessions)`).join("\n")}>{r.attack_types.slice(0, 2).map((a) => a[0].split(" ")[0]).join(", ")}{r.attack_types.length > 2 || r.attack_types_more ? <span class="fp-muted"> +{r.attack_types.length - 2 + (r.attack_types_more || 0)}</span> : ""}</span> : "") },
    { key: "aggressiveness", label: "Pattern", render: (r) => AGGR_LABEL[r.aggressiveness] },
    { key: "time_to_detect", label: "To detect", num: true, sort: (r) => r.time_to_detect ?? Infinity, render: (r) => (r.time_to_detect === null ? "" : fmtSpan(r.time_to_detect)) },
    { key: "time_to_block", label: "To block", num: true, sort: (r) => r.time_to_block ?? Infinity, render: (r) => (r.time_to_block === null ? (r.threat_verdict !== "benign" ? <span class="fp-muted">never</span> : "") : fmtSpan(r.time_to_block)) },
    { key: "first", label: "First seen (UTC)", render: (r) => fmtTime(r.first).slice(5, 16) },
  ];
  const row = open ? block.rows.find((r) => r.ip === open) : null;
  const attackItems = block.attack_types.slice(0, 12).map((a) => ({ label: a.technique.length > 64 ? `${a.technique.slice(0, 62)}…` : a.technique, value: a.ips, id: a.technique }));
  const mix = (pairs) => {
    const sum = pairs.reduce((a, p) => a + p[1], 0) || 1;
    return (
      <div class="fp-mix">
        <div class="fp-mix-bar" role="img" aria-label={pairs.map(([l, n]) => `${l} ${n}`).join(", ")}>{pairs.filter((p) => p[1]).map(([l, n, c]) => <i key={l} style={{ width: `${(100 * n) / sum}%`, background: c }} title={`${l}: ${n}`} />)}</div>
        <div class="fp-legend">{pairs.map(([l, n, c]) => <span class="k" key={l}><span class="sw sq" style={{ background: c }} />{l} <b>{fmtNum(n)}</b></span>)}</div>
      </div>
    );
  };
  const pattern = { spray: 0, shared: 0, focused: 0 };
  for (const r of block.rows) pattern[r.aggressiveness] += 1;
  return (
    <div class="fp-ips">
      <div class="fp-tiles fp-ips-tiles">
        <Tile label="Client IPs" value={fmtNum(t.ips)} delta={<Delta pair={m.ips} labels={labels} />} note={`${fmtNum(t.sign_ins)} sign-ins`} />
        <Tile label="Likely malicious" value={fmtNum(t.likely_malicious)} delta={<Delta pair={m.likely_malicious} labels={labels} />} note={`${fmtNum(t.suspicious)} suspicious`}
          active={verdict === "likely_malicious"} onClick={() => setVerdict((v) => (v === "likely_malicious" ? "any" : "likely_malicious"))} />
        <Tile label="New vs baseline" value={fmtNum(t.new + t.new_in_known_net)} delta={<Delta pair={m.new_ips} labels={labels} />}
          note={block.baseline_source ? `${fmtNum(t.new)} new · ${fmtNum(t.new_in_known_net)} in a known network · ${fmtNum(t.returning)} returning` : "not compared"}
          active={filter === "new"} onClick={() => toggle("new")} />
        <Tile label="Failed sign-ins" value={fmtNum(t.failures)} delta={<Delta pair={m.failures} labels={labels} />} note={`${fmtNum(t.interrupts)} interrupted`} />
        <Tile label="Blocked sign-ins" value={fmtNum(t.blocked)} delta={<Delta pair={m.blocked} labels={labels} />} note={`from ${fmtNum(t.blocked_ips)} IPs (lockout, CA, disabled)${t.blocked_after_password ? `; ${fmtNum(t.blocked_after_password)} by CA after a right password` : ""}`}
          active={filter === "blocked"} onClick={() => toggle("blocked")} />
        <Tile label="Malicious blocked" value={`${fmtNum(t.malicious_blocked[0])}/${fmtNum(t.malicious_blocked[1])}`} note={`likely-malicious IPs blocked at least once${t.malicious_blocked_after_password ? `; ${fmtNum(t.malicious_blocked_after_password)} only after a right password (reset those accounts)` : ""}`} />
        <Tile label="Time to block" value={t.median_time_to_block === null ? "never" : fmtSpan(t.median_time_to_block)} note="median, risky IPs: first sign-in to the first block" />
        {t.detected_ips > 0 && <Tile label="Time to detect" value={fmtSpan(t.median_time_to_detect)}
          note={`median of ${fmtNum(t.detected_ips)} risky IPs: first sign-in to the first carrying a detection signal; ${fmtNum(t.detected_on_first_sign_in)} on their first`} />}
        <Tile label="Success after block" value={fmtNum(t.success_after_block)} delta={<Delta pair={m.success_after_block} labels={labels} />}
          note={`from ${fmtNum(t.success_after_block_ips)} IPs, by an identity after its own block`}
          active={filter === "after_block"} onClick={() => toggle("after_block")} />
      </div>
      {notes.length > 0 && <div class="fp-ips-notes">{notes.map((n) => <div key={n} class="fp-small fp-warntext">{n}</div>)}</div>}
      <Card title="Over the window" sub={`Per ${block.unit}, ${fmtTime(block.window[0])} → ${fmtTime(block.window[1])}. The shading marks the ${labels.join(" and the ")} the tiles compare.`}>
        <div class="fp-grid cols-3">
          <div><div class="fp-small fp-muted">Client IPs active</div><Chart option={ipSeriesOption({ block, key: "ips", name: "IPs", color: th.s1 })} height={150} label={`Client IPs active per ${block.unit}`} /></div>
          <div><div class="fp-small fp-muted">Likely-malicious IPs active</div><Chart option={ipSeriesOption({ block, key: "likely_malicious", name: "likely-malicious IPs", color: th.critical })} height={150} label={`Likely-malicious IPs per ${block.unit}`} /></div>
          <div><div class="fp-small fp-muted">Sign-ins</div><Chart option={ipSeriesOption({ block, key: "sign_ins", name: "sign-ins", color: th.s3 })} height={150} label={`Sign-ins per ${block.unit}`} /></div>
        </div>
      </Card>
      <Card title="Top IPs" sub="Every anomalous IP, then the busiest others. Risk and verdict are the worse of the IP's own sign-ins (as the IP scan judges them) and the anomalous sessions it brought. Click a row for its metrics and time lapse."
              actions={<button class="fp-btn sm" type="button" onClick={() => download(`entraprint-threat-ips-${new Date(run.at).toISOString().slice(0, 16).replace(/[:T]/g, "")}.csv`, ipRowsCsv(rows), "text/csv")}>Export CSV</button>}>
          <div class="fp-row" style={{ marginBottom: "8px" }}>
            <Seg value={filter} options={FILTERS} onChange={setFilter} />
            <Seg value={verdict} options={VERDICTS} onChange={setVerdict} />
            <input class="fp-input" type="search" placeholder="IP, network, location, identity, attack" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 180px" }} aria-label="Filter IPs" />
          </div>
          <div class="fp-small fp-muted fp-ips-count" style={{ marginBottom: "6px" }}>{fmtNum(rows.length)} of {fmtNum(block.rows_kept)} IPs shown{block.other.ips ? ` · ${fmtNum(block.other.ips)} others summarised` : ""}</div>
          <DataTable rows={rows} columns={columns} rowKey={(r) => r.ip} selectedKey={open} maxHeight={560}
            onRowClick={(r) => { opener.current = document.activeElement; setOpen(r.ip); }} />
      </Card>
      <div class="fp-grid fp-ips-main">
        <Card title="Attack types (ATT&CK)" sub="IPs per technique, from the anomalous sessions each IP brought. Click a bar to filter the table.">
          {attackItems.length ? <Chart option={rankedBarsOption({ items: attackItems, valueName: "IPs", color: th.s2 })} height={Math.max(160, 26 * attackItems.length + 40)}
            label={`IPs per ATT&CK technique: ${attackItems.map((a) => `${a.label} ${a.value}`).join(", ")}`} onClick={(p) => setQ(p.data?.id || p.name || "")} />
            : <p class="fp-muted fp-small">No anomalous session brought by a listed IP.</p>}
        </Card>
        <Card title="Engagement" sub="What kind of address each IP is, against the baseline and by the identities it tried.">
          <h3>Baseline (all IPs)</h3>
          {block.baseline_source ? mix([["new", t.new, th.s2], ["new in a known network", t.new_in_known_net, th.warning], ["returning", t.returning, th.s1]])
            : <p class="fp-muted fp-small">Not compared: no baseline.</p>}
          <h3>Pattern (listed IPs)</h3>
          {mix([["spray", pattern.spray, th.critical], ["shared", pattern.shared, th.s3], ["focused", pattern.focused, th.base]])}
          <p class="fp-small fp-muted">Spray: failures for {"≥"} 5 identities or unknown names (or 10+ targets, mostly failing). Shared: 5+ identities succeed (an office, VPN or proxy). Focused: the rest.</p>
          <h3>Outcome</h3>
          {mix([["succeeded", t.successes, th.good], ["interrupted", t.interrupts, th.warning], ["failed", t.failures - t.blocked, th.serious], ["blocked", t.blocked, th.critical]])}
          <dl class="fp-kv" style={{ marginTop: "10px" }}>
            <dt>Anomalous</dt><dd>{fmtNum(t.anomalous_ips)} IPs with an anomalous session</dd>
            <dt>Threat list</dt><dd>{fmtNum(t.threat_list)} IPs on the threat-intelligence list</dd>
          </dl>
        </Card>
      </div>
      <KvOnlyCard kv={block.keyvault} />
      <StOnlyCard st={block.storage} />
      {row && <IpDrawer row={row} block={block} onClose={() => { setOpen(null); opener.current?.focus?.(); }} />}
    </div>
  );
}

/** Key Vault IPs with no row in the table (ipstats.py "keyvault": no sign-in from them, or their row was not kept). */
function KvOnlyCard({ kv }) {
  const { scanIp } = useContext(Ctx);
  if (!kv?.kv_only?.length) return null;
  const dropped = Object.entries(kv.dropped || {}).filter(([, n]) => n).map(([k, n]) => `${fmtNum(n)} ${k}`).join(", ");
  return (
    <Card title="Key Vault callers not in the table" sub={`${fmtNum(kv.kv_only_total)} of the ${fmtNum(kv.ips)} IPs that called Key Vault have no row above: no sign-in from them in the window (a token used elsewhere, unauthenticated probing), or their sign-in row was beyond the listed IPs. Key Vault requests never change an IP's verdict.`}>
      <table class="fp-table fp-small" data-testid="ips-kv-only">
        <thead><tr><th>IP</th><th class="num">Requests</th><th class="num">Secrets read</th><th class="num">Refused</th><th class="num">Unauth.</th><th>Vaults</th><th>Callers</th><th>Sign-ins</th><th /></tr></thead>
        <tbody>{kv.kv_only.map((e) => (
          <tr key={e.ip}>
            <td><span class="fp-mono">{e.ip}</span>{e.flag && <div class="fp-warntext" title={e.flag}><b>{fmtNum(e.malicious_reads)} read{e.malicious_reads === 1 ? "" : "s"} in likely-malicious sessions</b></div>}</td>
            <td class="num">{fmtNum(e.requests)}</td>
            <td class="num">{fmtNum(e.secrets_read)}</td>
            <td class="num">{fmtNum(e.denied + e.firewall)}</td>
            <td class="num">{fmtNum(e.unauth)}</td>
            <td>{e.vaults.join(", ")}{e.vaults_more ? ` +${e.vaults_more}` : ""}</td>
            <td>{e.callers.map((c) => c[0]).join(", ")}{e.callers_more ? ` +${e.callers_more}` : ""}</td>
            <td>{e.sign_ins ? "yes (not listed)" : <span class="fp-muted">none</span>}</td>
            <td><button class="fp-btn sm" type="button" onClick={() => scanIp(e.ip)}>Scan</button></td>
          </tr>))}</tbody>
      </table>
      {kv.kv_only_more > 0 && <p class="fp-small fp-muted">+{fmtNum(kv.kv_only_more)} more IPs</p>}
      {dropped && <p class="fp-small fp-muted">Over the Key Vault tallies' caps (not counted): {dropped}.</p>}
    </Card>
  );
}

/** The drawer of one IP: its metrics, its time lapse, its anomalous sessions, and where to go next. */
function IpDrawer({ row, block, onClose }) {
  const { scanIp, graphText, openSession, run, openVault, openAccount } = useContext(Ctx);
  const ref = useRef(null);
  useEffect(() => {
    ref.current?.querySelector("button")?.focus();
    const onKey = (e) => {
      if (e.key === "Escape") { e.stopPropagation(); onClose(); }
      if (e.key === "Tab" && ref.current) { // keep the focus in the drawer
        const f = [...ref.current.querySelectorAll("button, input, select, a[href], [tabindex='0']")].filter((x) => !x.disabled);
        if (!f.length) return;
        if (e.shiftKey && document.activeElement === f[0]) { f[f.length - 1].focus(); e.preventDefault(); }
        else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { f[0].focus(); e.preventDefault(); }
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [row.ip]);
  const name = `entraprint-run-${new Date(run.at).toISOString().slice(0, 16).replace(/[:T]/g, "")}`;
  return (
    <div class="fp-drawer-wrap">
      <div class="fp-drawer-backdrop" onClick={onClose} />
      <aside class="fp-drawer" role="dialog" aria-modal="true" aria-label={`Threat IP ${row.ip}`} ref={ref}>
        <div class="fp-card-head">
          <h2 class="fp-mono" style={{ fontSize: "15px" }}>{row.ip}</h2>
          <div class="fp-row">
            <button class="fp-btn sm" type="button" onClick={() => scanIp(row.ip)}>Scan this IP</button>
            <button class="fp-btn sm" type="button" onClick={() => graphText(row.ip)}>Show in graph</button>
            <button class="fp-btn sm" type="button" onClick={onClose} aria-label="Close">✕</button>
          </div>
        </div>
        <IpMetrics row={row} block={block} />
        {(row.cisa || row.patterns?.length > 0) && <dl class="fp-kv" data-testid="ip-drawer-context">
          <CisaIp cisa={row.cisa} />
          {row.patterns?.length > 0 && <><dt>Known patterns</dt><dd>{row.patterns.map(([n, k]) => `${n} (${fmtNum(k)})`).join(", ")}{row.patterns_more ? ` +${fmtNum(row.patterns_more)} more` : ""}
            <span class="fp-muted fp-small"> · named by the analyst in the anomalous sessions this IP brought</span></dd></>}
        </dl>}
        <IpKeyVault run={run} ip={row.ip} row={row} onOpen={openSession} onVault={openVault} />
        <IpStorage run={run} ip={row.ip} row={row} onOpen={openSession} onAccount={openAccount} />
        <ContextPanel ips={[row.ip]} runScoped title={`Splunk ES context of ${row.ip}`} />
        <h3>Time lapse</h3>
        <IpTimelapse timeline={row.timeline} cols={block.timeline.cols} ip={row.ip} fileName={name} omitted={row.timeline_omitted} />
        {row.flagged.length > 0 && <>
          <h3>Anomalous sessions with a sign-in from it</h3>
          <table class="fp-table fp-small">
            <thead><tr><th>Identity</th><th>First sign-in from it</th><th>Verdict</th><th class="num">Risk</th><th>Known pattern</th><th>Brought by this IP</th></tr></thead>
            <tbody>{row.flagged.map((s) => (
              <tr key={s.session_id} class="clickable" tabIndex={0} onClick={() => openSession(s.session_id)} onKeyDown={(e) => { if (e.key === "Enter") openSession(s.session_id); }}
                  title="Open in Anomalies">
                <td>{s.display || s.entity}</td><td>{fmtTime(s.start)}</td><td><Verdict verdict={s.verdict} /></td><td class="num">{s.risk}</td><td>{s.pattern || <span class="fp-muted">–</span>}</td><td>{s.implicated ? "yes" : <span class="fp-muted">no: the identity's own IP</span>}</td>
              </tr>))}
            </tbody>
          </table>
          {row.flagged_more > 0 && <p class="fp-small fp-muted">+{fmtNum(row.flagged_more)} more</p>}
        </>}
      </aside>
    </div>
  );
}

/** Azure Storage IPs with no row in the table (ipstats.py "storage": a key, SAS or anonymous caller with no sign-in,
 * a token used elsewhere, or a sign-in row beyond the listed IPs). */
const ST_ONLY_SHOWN = 15;
function StOnlyCard({ st }) {
  const { scanIp } = useContext(Ctx);
  const [all, setAll] = useState(false);
  if (!st?.st_only?.length) return null;
  const shown = all ? st.st_only : st.st_only.slice(0, ST_ONLY_SHOWN);
  const dropped = Object.entries(st.dropped || {}).filter(([, n]) => n).map(([k, n]) => `${fmtNum(n)} ${k.replace(/_/g, " ")}`).join(", ");
  return (
    <Card title={<><StoreMark /> Azure Storage callers not in the table</>} sub={`${fmtNum(st.st_only_total)} of the ${fmtNum(st.ips)} IPs that called Azure Storage have no row above: no sign-in from them in the window (an account key, a SAS or anonymous requests from an unknown host, a token used elsewhere), or their sign-in row was beyond the listed IPs. Storage requests never change an IP's verdict.`}>
      <table class="fp-table fp-small" data-testid="ips-st-only">
        <thead><tr><th>IP</th><th class="num">Requests</th><th class="num">OK</th><th class="num">Refused</th><th class="num">Anonymous</th><th class="num">Read</th><th>Accounts</th><th>Callers</th><th>Signed in</th><th /></tr></thead>
        <tbody>{shown.map((e) => (
          <tr key={e.ip}>
            <td><span class="fp-mono">{e.ip}</span>{e.flag && <div class="fp-warntext" title={e.flag}><b>{fmtNum(e.malicious_reads)} read{e.malicious_reads === 1 ? "" : "s"} in likely-malicious sessions</b></div>}</td>
            <td class="num">{fmtNum(e.requests)}{e.estimated ? <span class="fp-muted" title="shared out from the callers' buckets (5 minutes, wider for the busiest callers)"> ~</span> : ""}</td>
            <td class="num">{fmtNum(e.ok)}</td>
            <td class="num">{fmtNum((e.denied || 0) + (e.anonymous_failed || 0))}</td>
            <td class="num">{fmtNum(e.anonymous)}</td>
            <td class="num">{e.bytes_out ? fmtBytes(e.bytes_out) : "–"}</td>
            <td>{(e.accounts || []).join(", ")}{e.accounts_more ? ` +${e.accounts_more}` : ""}</td>
            <td>{(e.callers || []).map((c) => c[0]).join(", ")}{e.callers_more ? ` +${e.callers_more}` : ""}</td>
            <td>{e.sign_ins ? "yes (not listed)" : <span class="fp-muted">none</span>}</td>
            <td><button class="fp-btn sm" type="button" onClick={() => scanIp(e.ip)}>Scan</button></td>
          </tr>))}</tbody>
      </table>
      {shown.length < st.st_only.length && <p class="fp-small"><button class="fp-link" type="button" data-testid="ips-st-only-all" onClick={() => setAll(true)}>Show all {fmtNum(st.st_only.length)} (the first {ST_ONLY_SHOWN} are the most suspicious: malicious reads, worst verdict, refusals, requests)</button></p>}
      {st.st_only_more > 0 && <p class="fp-small fp-muted">+{fmtNum(st.st_only_more)} more IPs</p>}
      {st.totals_complete === false && <p class="fp-small fp-muted">Some addresses were beyond a caller bucket's address cap: their requests are counted below, in no row.</p>}
      {dropped && <p class="fp-small fp-muted">Over the Storage tallies' caps (not counted per IP): {dropped}.</p>}
    </Card>
  );
}
