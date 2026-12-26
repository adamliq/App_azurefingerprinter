// The Storage tab: the run's Azure Storage activity (the engine's "storage" block, entraprint/streport.py, and the
// sessions' "storage" entries): tiles, run-level findings, Defender for Storage and malware scanning context, the
// accounts (with a drawer per account), the principals and credentials, the Activity Log changes, anonymous
// access and the catalogue's coverage. The model is src/app/storage.js.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, Risk, Seg, Verdict } from "../components.jsx";
import { Chart, themeVars } from "../charts.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { sigLabel } from "../signals.js";
import { StoreMark } from "../storage.jsx";
import { entityNames } from "../../app/keyvault.js";
import { AFLAGS, CALLER_TYPES, NO_HISTORY, ST_CHART_CLASSES, ST_COLLECT, accountChanges, accountContainers, accountContext, accountFlags, accountSessions,
  accountTimeline, authLabel, blockAccounts, authList, callerType, classLabel, coverageSummary, filterAccounts, filterPrincipals, fmtBytes, opsList, opsText,
  outcomeLabel, outcomesList, spanText, stBlock, stTiles, volume, whereText } from "../../app/storage.js";

function Tile({ label, value, note, onClick, active, testid }) {
  const body = <><div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}</>;
  return onClick
    ? <button type="button" class={`fp-tile fp-tile-btn${active ? " active" : ""}`} aria-pressed={active ? "true" : "false"} onClick={onClick} data-testid={testid}>{body}</button>
    : <div class="fp-tile" data-testid={testid}>{body}</div>;
}

const COVER = [["all", "All rows"], ["yes", "Covered"], ["partial", "Partly"], ["no", "Not covered"], ["hit", "Seen in this run"]];
const STATUS_TEXT = { yes: "covered", partial: "partly", no: "not covered" };
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const sevWord = (s) => (s >= 3 ? "high" : s === 2 ? "medium" : "low");
const sessionWho = (sid, names) => { const e = String(sid).replace(/@\d{8}T\d{6}Z$/, ""); return names?.get(e) || e; };

/** Flags of an account: text tags (shape and word, never colour alone). */
function AccountTags({ f }) {
  return (
    <span class="fp-kv-flags" data-testid="st-account-flags">
      {f.public && <span class="fp-tag st-flag-public" title="public blob access enabled, a container made public, or anonymous reads in the run">public</span>}
      {!f.public && f.anonymous > 0 && <span class="fp-tag st-flag-public" title="anonymous reads in the run">anonymous reads</span>}
      {f.sharedKeyEnabled && <span class="fp-tag st-flag-key" title="Shared Key authorization enabled in the run (account keys and SAS work again)">Shared Key enabled</span>}
      {!f.sharedKeyEnabled && f.sharedKey && <span class="fp-tag st-flag-keyuse" title="account key or SAS requests in the run: callers without an Entra identity">shared key</span>}
      {f.recovery.length > 0 && <span class="fp-tag st-flag-recovery" title={`recovery controls turned off: ${f.recovery.join(", ")}`}>recovery off</span>}
      {f.loggingDisabled && <span class="fp-tag kv-flag-log" title="a diagnostic setting was deleted or its logs turned off">logging disabled</span>}
      {f.silent && <span class="fp-tag kv-flag-silent" title="no request at the end of the run although the baseline expected some">silent</span>}
      {f.newAccount && <span class="fp-tag kv-flag-new" title="the baseline never saw this account">new</span>}
      {f.defender > 0 && <span class="fp-tag kv-flag-defender" title="Defender for Storage alerts on this account (context, no verdict)">Defender alert{f.defender === 1 ? "" : "s"}</span>}
      {f.malware > 0 && <span class="fp-tag st-flag-malware" title="Defender for Storage malware scanning results on this account (context, no verdict)">malware</span>}
    </span>
  );
}

export function StorageView() {
  const { run, setTab, focus, setFocus, openSession } = useContext(Ctx);
  const block = stBlock(run);
  const [aflag, setAflag] = useState("");
  const [aq, setAq] = useState("");
  const [pq, setPq] = useState("");
  const [ptype, setPtype] = useState("");
  const [pflag, setPflag] = useState(false);
  const [cover, setCover] = useState("all");
  const [open, setOpen] = useState(null);
  const opener = useRef(null);
  useEffect(() => {
    if (focus.stAccount) { if (blockAccounts(block).some((a) => a.account === focus.stAccount)) setOpen(focus.stAccount); setFocus((f) => ({ ...f, stAccount: null })); }
  }, [focus.stAccount, block]);
  const arows = useMemo(() => filterAccounts(block, { q: aq, flag: aflag }), [block, aq, aflag]);
  const prows = useMemo(() => filterPrincipals(block, { q: pq, type: ptype, flagged: pflag }), [block, pq, ptype, pflag]);
  const names = useMemo(() => entityNames(run, block), [run, block]);

  if (!run) return <Empty title="No detection run yet">Analyse recent sign-ins on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  const t = stTiles(block);
  if (!block || (!t.requests && !t.changes && !t.silent && !(block.accounts || []).length)) {
    return (
      <div data-testid="st-empty">
        <Empty title="No Azure Storage records in this run">
          <p>{ST_COLLECT}</p>
          <p class="fp-small fp-muted">{!block ? "This run carries no Storage block: it had no Storage records, or it was made before Storage support (analyse again on Data & baseline)."
            : "The baseline knows Azure Storage, but this run's window has no Storage request or change."}</p>
          {block && !block.history && <p class="fp-small fp-warntext" data-testid="st-no-history">{NO_HISTORY}</p>}
        </Empty>
      </div>
    );
  }
  const hist = block.history !== false;
  const allAccounts = blockAccounts(block);
  const row = open ? allAccounts.find((a) => a.account === open) : null;
  const cs = coverageSummary(block);
  const covRows = cs.rows.filter((r) => cover === "all" || (cover === "hit" ? r.hits > 0 : r.status === cover));
  const canOpen = new Set(allAccounts.map((a) => a.account));
  const openAcct = (a) => { if (canOpen.has(a)) setOpen(a); };
  const acols = [
    { key: "account", label: "Account", sort: (a) => a.account, render: (a) => <><b>{a.account}</b><div><AccountTags f={accountFlags(block, a)} /></div></> },
    { key: "subscription", label: "Subscription · RG", sort: (a) => `${a.subscription}|${a.resource_group}`,
      render: (a) => <span class="fp-small"><span class="fp-mono" title={a.subscription}>{a.subscription ? `${a.subscription.slice(0, 8)}…` : "–"}</span><div class="fp-muted">{a.resource_group || ""}</div></span> },
    { key: "callers", label: "Callers by auth", sort: (a) => Object.values(a.callers_by_auth || {}).flat().length,
      render: (a) => <span class="fp-small">{authList(a.callers_by_auth).map(([k, v]) => `${authLabel(k).replace(/ \(.*\)$/, "")} ${v.length}`).join(" · ") || "–"}
        {a.baseline ? <div class="fp-muted">{fmtNum(a.baseline.callers)} in the baseline</div> : null}</span> },
    { key: "requests", label: "Requests", num: true, render: (a) => <>{fmtNum(a.requests)}{a.internal ? <div class="fp-small fp-muted" title="Microsoft internal and trusted-service callers: counted, never judged">{fmtNum(a.internal)} internal</div> : null}</> },
    { key: "ops", label: "By class", sort: (a) => a.ops?.read || 0, render: (a) => <span class="fp-small">{opsText(a.ops) || "–"}{(a.changes || []).length ? <div class="fp-muted">{fmtNum(a.changes.length)} Activity Log</div> : null}</span> },
    { key: "bytes_out", label: "Bytes out · in", num: true, render: (a) => <span class="fp-small">{fmtBytes(a.bytes_out)}<div class="fp-muted">{fmtBytes(a.bytes_in)}</div></span> },
    { key: "denied", label: "Failed", num: true, sort: (a) => a.requests - (a.outcomes?.ok || 0),
      render: (a) => { const bad = outcomesList(a.outcomes).filter(([o]) => o !== "ok"); return bad.length ? <span class="fp-small" title={bad.map(([o, n]) => `${outcomeLabel(o)} ${n}`).join("\n")}>{bad.map(([o, n]) => `${n} ${o}`).join(", ")}</span> : ""; } },
    { key: "anomalous", label: "Anomalous", num: true, sort: (a) => (a.anomalous_sessions || []).length, render: (a) => ((a.anomalous_sessions || []).length ? <b class="fp-warnnum">{fmtNum(a.anomalous_sessions.length)}</b> : "") },
    { key: "last", label: "Last request (UTC)", render: (a) => (a.requests && a.last ? fmtTime(a.last).slice(5, 16) : <span class="fp-muted">{a.silence ? "none this run" : "–"}</span>) },
  ];
  const pcols = [
    { key: "entity", label: "Identity or credential", sort: (x) => x.display || x.entity, render: (x) => {
      const ty = callerType(x.entity, x.kind);
      return <span title={x.entity}>{x.display || x.entity}<span class="fp-muted fp-small"> · {ty === "identity" ? x.kind : ty}</span></span>;
    } },
    { key: "auth", label: "Auth", sort: (x) => Object.keys(x.auth || {}).join(","), render: (x) => <span class="fp-small">{authList(x.auth).map(([a]) => authLabel(a).replace(/ \(.*\)$/, "")).join(", ") || <span class="fp-muted">Activity Log only</span>}</span> },
    { key: "accounts", label: "Accounts", sort: (x) => Object.keys(x.accounts || {}).length, render: (x) => <span class="fp-small">{Object.keys(x.accounts || {}).map((a, i) => <span key={a}>{i ? ", " : ""}{canOpen.has(a) ? <button class="fp-link" type="button" onClick={(e) => { e.stopPropagation(); setOpen(a); }}>{a}</button> : a}</span>)}</span> },
    { key: "volume", label: "Objects and bytes vs normal", sort: (x) => x.bytes_out || 0, render: (x) => { const v = volume(x, hist); return <span class={`fp-small${v.wide ? " fp-warnnum" : ""}`} data-testid="st-volume">{v.text}</span>; } },
    { key: "ops", label: "By class", sort: (x) => x.requests, render: (x) => <span class="fp-small">{opsText(x.ops)}{x.changes ? <div class="fp-muted">{fmtNum(x.changes)} Activity Log</div> : null}</span> },
    { key: "signals", label: "Storage signals", sort: (x) => (x.signals || []).length, render: (x) => <span class="fp-small">{(x.signals || []).map(sigLabel).join(", ") || <span class="fp-muted">–</span>}</span> },
    { key: "worst_verdict", label: "Worst verdict", sort: (x) => x.max_risk ?? -1, render: (x) => (x.worst_verdict ? <><Verdict verdict={x.worst_verdict} /> <span class="fp-small fp-muted">{x.max_risk}</span></> : <span class="fp-muted">normal</span>) },
  ];
  const openAn = (k) => { setFocus((f) => ({ ...f, anScope: "all", anSt: k })); setTab("anomalies"); };
  const notes = [...(block.notes || [])];
  if (block.caps && Object.keys(block.caps).length) notes.push(`Capped or estimated: ${Object.entries(block.caps).map(([k, n]) => `${fmtNum(n)} ${k.replace(/_/g, " ")}`).join(", ")}.`);
  return (
    <div class="fp-kv-view" data-testid="st-view">
      <div class="fp-tiles fp-ips-tiles" data-testid="st-tiles">
        <Tile label="Accounts" value={fmtNum(t.accounts)} note={`${fmtNum(t.requests)} requests${t.internal ? ` · ${fmtNum(t.internal)} internal` : ""}`} />
        <Tile label="Principals" value={fmtNum(t.principals)} note={`${fmtNum(t.idSessions)} session${t.idSessions === 1 ? "" : "s"} · ${fmtNum(t.idAnomalous)} anomalous`} onClick={() => setPtype((x) => (x === "identity" ? "" : "identity"))} active={ptype === "identity"} testid="st-tile-principals" />
        <Tile label="Credentials" value={fmtNum(t.credentials)} note={`${fmtNum(t.keys)} account key${t.keys === 1 ? "" : "s"} · ${fmtNum(t.sas)} SAS${t.localUsers ? ` · ${fmtNum(t.localUsers)} local user${t.localUsers === 1 ? "" : "s"}` : ""}${t.otherCreds > t.localUsers ? ` · ${fmtNum(t.otherCreds - t.localUsers)} Kerberos` : ""}`} onClick={() => setPtype((x) => (x === "credential" ? "" : "credential"))} active={ptype === "credential"} testid="st-tile-credentials" />
        <Tile label="Reads" value={fmtNum(t.reads)} note={`${fmtNum(t.lists)} list calls`} />
        <Tile label="Bytes out" value={fmtBytes(t.bytesOut)} note={`${fmtBytes(t.bytesIn)} in`} testid="st-tile-bytes" />
        <Tile label="Writes" value={fmtNum(t.writes)} note="uploads, blocks and server-side copies" />
        <Tile label="Deletes" value={fmtNum(t.deletes)} note="blobs, files, containers, snapshots" />
        <Tile label="Denied" value={fmtNum(t.denied)} note="401 / 403 and network rules" />
        <Tile label="Anonymous" value={fmtNum(t.anonymous)} note={`${fmtNum(t.anonymousOk)} succeeded`} onClick={() => setPtype((x) => (x === "anonymous" ? "" : "anonymous"))} active={ptype === "anonymous"} testid="st-tile-anonymous" />
        <Tile label="Config changes" value={fmtNum(t.changes)} note={t.logging ? `${fmtNum(t.logging)} logging disabled` : "Azure Activity Log"} />
        <Tile label="Silent accounts" value={fmtNum(t.silent)} note={hist ? "quiet against the baseline" : "needs baseline history"} onClick={() => setAflag((f) => (f === "silent" ? "" : "silent"))} active={aflag === "silent"} testid="st-tile-silent" />
      </div>
      {t.sessions > 0 && <p class="fp-small" data-testid="st-open-anomalies">Open in Anomalies:{" "}
        <button class="fp-link" type="button" onClick={() => openAn("activity")}>the {fmtNum(t.sessions)} Storage session{t.sessions === 1 ? "" : "s"}</button>
        {" · "}<button class="fp-link" type="button" onClick={() => openAn("signals")}>those with a Storage signal</button></p>}
      {notes.length > 0 && <div class="fp-ips-notes">{notes.map((n) => <div key={n} class="fp-small fp-warntext" data-testid={/no Azure Storage history/i.test(n) ? "st-no-history" : undefined}>{/no Azure Storage history/i.test(n) ? NO_HISTORY : n}</div>)}</div>}
      {block.findings?.length > 0 && (
        <Card title={`Run findings (${fmtNum(block.findings.length)})`} sub="What no single session holds: logging disabled, public access, Shared Key re-enabled, account silence, and the Defender for Storage alerts and malware results (context).">
          <ul class="fp-findings" data-testid="st-findings">{block.findings.map((f, i) => (
            <li key={i} class={`sev-${f.severity}`}><FindingBody f={f} onAccount={canOpen.has(f.account) ? setOpen : null} onOpen={openSession} /></li>))}</ul>
        </Card>
      )}
      <ContextCards block={block} onAccount={openAcct} canOpen={canOpen} onOpen={openSession} names={names} />
      <Card title={`Storage accounts (${fmtNum(arows.length)})`} sub="Every account with requests or changes in the run, those touched by anomalous sessions first. Shared key: requests signed with an account key or a SAS, by callers without an Entra identity. Click a row for its callers, containers, timeline, changes, Defender context and sessions.">
        <div class="fp-row" style={{ marginBottom: "8px" }}>
          <Seg value={aflag} options={AFLAGS} onChange={setAflag} label="Account flags" />
          <input class="fp-input" type="search" placeholder="Account, subscription, resource group, caller" value={aq} onInput={(e) => setAq(e.target.value)} style={{ flex: "1 1 180px" }} aria-label="Filter accounts" />
        </div>
        <div data-testid="st-accounts"><DataTable rows={arows} columns={acols} rowKey={(a) => a.account} selectedKey={open} maxHeight={420}
          onRowClick={(a) => { opener.current = document.activeElement; setOpen(a.account); }} /></div>
      </Card>
      <Card title={`Principals and credentials (${fmtNum(prows.length)})`} sub={`The Entra identities, and the account keys, SAS and local users (followed by their signing key's hash, never the key), that used Storage, worst verdict first. Objects and bytes vs normal: distinct objects read and bytes returned this run, against the caller's largest burst in the baseline${hist ? "" : " (no Storage history: nothing to compare with)"}. Click a row to open its riskiest session.`}>
        <div class="fp-row" style={{ marginBottom: "8px" }}>
          <Seg value={ptype} options={CALLER_TYPES} onChange={setPtype} label="Caller type" />
          <label class="fp-check"><input type="checkbox" checked={pflag} onChange={(e) => setPflag(e.target.checked)} /> with anomalous sessions only</label>
          <input class="fp-input" type="search" placeholder="Identity, credential, account, signal" value={pq} onInput={(e) => setPq(e.target.value)} style={{ flex: "1 1 180px" }} aria-label="Filter principals and credentials" />
        </div>
        <div data-testid="st-principals"><DataTable rows={prows} columns={pcols} rowKey={(x) => x.entity} maxHeight={420}
          isClickable={(x) => (x.anomalous_sessions?.length || x.sessions?.length || 0) > 0}
          onRowClick={(x) => openSession((x.anomalous_sessions?.length ? x.anomalous_sessions : x.sessions)[0])} /></div>
      </Card>
      <Card title={`Activity Log changes (${fmtNum((block.changes || []).length)})`} sub="Keys listed or regenerated, SAS and user delegation keys issued, account and service configuration, containers, replication, local users, locks, roles and diagnostic settings, with the session that made them. The data-plane logs do not carry these: they come from the Azure Activity Log.">
        <ChangesTable rows={block.changes || []} onOpen={openSession} onAccount={openAcct} canOpen={canOpen} testid="st-changes" />
      </Card>
      <Card title={`Anonymous access (${fmtNum((block.anonymous || []).length)})`} sub="Requests with no credential at all, per account and session: those that hunt for blob names from one address (many paths, most failing) and anonymous reads of an account the baseline never saw read anonymously are what matter.">
        {(block.anonymous || []).length ? <table class="fp-table fp-small" data-testid="st-anonymous">
          <thead><tr><th>Account</th><th class="num">Requests</th><th class="num">OK</th><th class="num">Failed</th><th class="num">Addresses</th><th>Hunting</th><th>Baseline</th><th>Session</th></tr></thead>
          <tbody>{block.anonymous.map((x) => <tr key={x.session_id}>
            <td>{canOpen.has(x.account) ? <button class="fp-link" type="button" onClick={() => setOpen(x.account)}>{x.account}</button> : x.account}</td>
            <td class="num">{fmtNum(x.requests)}</td><td class="num">{fmtNum(x.ok)}</td><td class="num">{x.failed ? fmtNum(x.failed) : ""}</td><td class="num">{fmtNum(x.ips)}</td>
            <td class="fp-mono">{Object.entries(x.hunt || {}).map(([ip, h]) => `${ip} (${Array.isArray(h) ? `${h[0]} paths, ${h[1]} failed` : h})`).join(", ") || <span class="fp-muted">–</span>}</td>
            <td>{x.baseline_anonymous ? "anonymous before" : <b class="fp-warnnum">first anonymous use</b>}</td>
            <td><button class="fp-link" type="button" onClick={() => openSession(x.session_id)}>{x.session_id.slice(x.session_id.lastIndexOf("@") + 1)}</button>{x.anomalous ? <b class="fp-warnnum"> · anomalous</b> : ""}</td>
          </tr>)}</tbody>
        </table> : <p class="fp-small fp-muted">None in this run.</p>}
      </Card>
      <Card title="Catalogue coverage" sub={`The ${cs.rows.length || 40} Azure Storage behaviours of the attack catalogue (ST-001 … ST-040): ${fmtNum(cs.yes)} covered, ${fmtNum(cs.partial)} partly, ${fmtNum(cs.no)} not covered; ${fmtNum(cs.hit)} seen in this run.`}>
        {cs.rows.length ? <>
          <div class="fp-row" style={{ marginBottom: "8px" }}><Seg value={cover} options={COVER} onChange={setCover} label="Coverage" /></div>
          <div data-testid="st-coverage"><DataTable rows={covRows} rowKey={(r) => r.id} maxHeight={420} columns={[
            { key: "id", label: "ID", render: (r) => <span class="fp-mono fp-nowrap">{r.id}</span> },
            { key: "title", label: "Behaviour" },
            { key: "priority", label: "Priority", sort: (r) => ({ Critical: 3, High: 2, "Medium-High": 1 })[r.priority] || 0 },
            { key: "status", label: "Covered", render: (r) => <span class={`fp-tag kv-cov-${r.status}`}>{STATUS_TEXT[r.status] || r.status}</span> },
            { key: "hits", label: "In this run", num: true, render: (r) => (r.hits ? <b>{fmtNum(r.hits)}</b> : "") },
            { key: "how", label: "How", render: (r) => <span class="fp-small" title={(r.signals || []).join(", ")}>{String(r.how || "").replace(/`/g, "")}</span> },
          ]} /></div>
        </> : <p class="fp-small fp-muted">This run's block has no coverage table (made by an older engine): see docs/CATALOGUE.md.</p>}
        {(block.not_covered || []).length > 0 && <details class="fp-details"><summary>What the Storage records cannot show ({block.not_covered.length})</summary>
          <ul class="fp-small">{block.not_covered.map((n) => <li key={n}>{n}</li>)}</ul></details>}
        {block.parse && Object.keys(block.parse).length > 0 && <p class="fp-small fp-muted">Parsed: {Object.entries(block.parse).map(([k, n]) => `${k.replace(/_/g, " ")} ${fmtNum(n)}`).join(" · ")}.</p>}
      </Card>
      {row && <AccountDrawer row={row} block={block} names={names} onClose={() => { setOpen(null); opener.current?.focus?.(); }} />}
    </div>
  );
}

function FindingBody({ f, onAccount, onOpen }) {
  return <>
    <span class="fp-badge">{sevWord(f.severity)}</span>{f.context ? <> <span class="fp-badge fp-muted" title="Defender for Storage context: shown with the alert's own severity, never a verdict">context</span></> : null} <b>{((l) => l.charAt(0).toUpperCase() + l.slice(1))(sigLabel(f.kind))}</b>
    {f.account && <> · {onAccount ? <button class="fp-link" type="button" onClick={() => onAccount(f.account)}>{f.account}</button> : f.account}</>}: {f.text}
    <span class="fp-muted fp-small">{f.catalogue?.length ? ` · ${f.catalogue.join(", ")}` : ""}</span>
    {f.session_id && onOpen ? <> <button class="fp-link fp-small" type="button" onClick={() => onOpen(f.session_id)}>open session</button></> : null}
  </>;
}

/** Defender for Storage alerts (block ``defender``) or malware scanning results (``malware``): context, never a verdict. */
function ContextTable({ rows, onAccount, canOpen, onOpen, names, testid, malware = false }) {
  return <table class="fp-table fp-small" data-testid={testid}>
    <thead><tr><th>Time (UTC)</th>{onAccount && <th>Account</th>}<th>{malware ? "Result" : "Alert"}</th><th>Severity</th>{!malware && <th>Names</th>}{onOpen && <th>Sessions</th>}</tr></thead>
    <tbody>{rows.map((d, i) => <tr key={i} data-testid={malware ? "st-malware-row" : "st-defender-row"}>
      <td>{fmtTime(d.ts).slice(5, 16)}</td>
      {onAccount && <td>{d.vault ? (canOpen.has(d.vault) ? <button class="fp-link" type="button" onClick={() => onAccount(d.vault)}>{d.vault}</button> : d.vault) : <span class="fp-muted">–</span>}</td>}
      <td><b>{malware ? d.status || d.title : d.title || d.alert_type}</b><div class="fp-muted">{malware ? d.text : [d.title ? d.alert_type : "", d.status].filter(Boolean).join(" · ")}</div>
        {!malware && d.text ? <div class="fp-muted" title={d.text}>{String(d.text).slice(0, 140)}</div> : null}</td>
      <td>{String(d.severity || "–").toLowerCase()}</td>
      {/* an address never breaks in two (the list wraps between names); a long principal name may */}
      {!malware && <td class="fp-mono" data-testid="st-defender-names">{[...(d.ips || []).map((x) => [x, true]), ...(d.principals || []).map((x) => [x, false])].map(([x, ip], j, all) =>
        <span key={j} class={ip ? "fp-nowrap" : undefined} style={ip ? undefined : { wordBreak: "break-all" }}>{String(x)}{j < all.length - 1 ? ", " : ""}</span>)}{![...(d.ips || []), ...(d.principals || [])].length && <span class="fp-muted">–</span>}</td>}
      {onOpen && <td>{(d.sessions || []).length ? d.sessions.slice(0, 4).map((s, j) => { const sid = typeof s === "string" ? s : s.session_id; return <span key={sid} class="fp-nowrap">{j ? ", " : ""}<button class="fp-link" type="button" title={typeof s === "object" ? s.why : ""} onClick={() => onOpen(sid)}>{sessionWho(sid, names)}</button></span>; })
        : <span class="fp-muted">none matched</span>}{(d.sessions || []).length > 4 ? ` +${d.sessions.length - 4}` : ""}</td>}
    </tr>)}</tbody>
  </table>;
}

/** The context cards: Defender for Storage alerts, malware scanning results, health and policy (none for an older block). */
function ContextCards({ block, onAccount, canOpen, onOpen, names }) {
  const d = block.defender || [], m = block.malware || [], h = block.health || [], pol = block.policy || [];
  return <>
    {d.length > 0 && <Card title={`Defender for Storage alerts (${fmtNum(d.length)})`} sub="Microsoft Defender for Storage alerts from the Activity Log's Security category: context on the account and on the sessions near the alert's time whose principal it names, or that called the account from an address it names. They change no verdict.">
      <ContextTable rows={d} onAccount={onAccount} canOpen={canOpen} onOpen={onOpen} names={names} testid="st-defender" />
    </Card>}
    {m.length > 0 && <Card title={`Malware scanning results (${fmtNum(m.length)})`} sub="Defender for Storage malware scanning: the scanned blob, its verdict, and the session that uploaded it when one of the run's sessions wrote that name. Context: no verdict is changed by it.">
      <ContextTable rows={m} onAccount={onAccount} canOpen={canOpen} onOpen={onOpen} names={names} testid="st-malware" malware />
    </Card>}
    {(h.length > 0 || pol.length > 0) && <Card title={`Azure health and policy (${fmtNum(h.length + pol.length)})`} sub="Service Health, Resource Health and Azure Policy records about the run's storage accounts: a Resource Health outage during a silence downgrades it.">
      <ul class="fp-kv-changes" data-testid="st-health">{[...h, ...pol].map((x, i) => <li key={i}><span class="fp-muted">{fmtTime(x.ts).slice(5, 16)}</span> {x.kind === "policy" ? "Azure Policy" : x.kind === "resource_health" ? "Resource Health" : "Service Health"}: {x.title || x.policy || "?"}{x.status ? ` (${x.status})` : ""}{x.vault ? ` · ${x.vault}` : ""}</li>)}</ul>
    </Card>}
  </>;
}

function ChangesTable({ rows, onOpen, onAccount, canOpen = new Set(), testid }) {
  if (!rows.length) return <p class="fp-small fp-muted">None in this run.</p>;
  return (
    <div data-testid={testid}><DataTable rows={rows} rowKey={(c) => `${c.ts}|${c.op}|${c.account}|${c.actor}|${c.container}`} maxHeight={360} isClickable={(c) => !!c.session_id} onRowClick={(c) => onOpen(c.session_id)} columns={[
      { key: "ts", label: "Time (UTC)", render: (c) => fmtTime(c.ts).slice(5, 19) },
      { key: "what", label: "Change", render: (c) => <span>{c.what}{c.outcome && c.outcome !== "ok" ? <span class="fp-muted"> ({outcomeLabel(c.outcome)})</span> : ""}{c.detail?.length ? <div class="fp-small fp-muted" title={c.detail.join("\n")}>{c.detail.slice(0, 3).join(" · ")}</div> : null}</span> },
      { key: "account", label: "Account or scope", render: (c) => <>{c.account
        ? (onAccount && canOpen.has(c.account) ? <button class="fp-link" type="button" onClick={(e) => { e.stopPropagation(); onAccount(c.account); }}>{c.account}</button> : c.account)
        : <span class="fp-small">{whereText(c)}</span>}{c.container ? <span class="fp-muted">/{c.container}</span> : null}</> },
      { key: "actor", label: "By", sort: (c) => c.actor_display || c.actor, render: (c) => <span title={c.actor}>{c.actor_display || c.actor}{c.anomalous ? <b class="fp-warnnum"> · anomalous</b> : ""}</span> },
      { key: "ip", label: "From", render: (c) => <span class="fp-mono fp-small">{c.ip || ""}</span> },
    ]} /></div>
  );
}

// one categorical slot per charted class in the stack's fixed order (storage.js ST_CHART_CLASSES), never cycled;
// the folded rest in the light neutral
const CLASS_COLOR = (t) => ({ ...Object.fromEntries(ST_CHART_CLASSES.slice(0, 8).map((c, i) => [c, t.kv[i]])), other: t.base });

function timelineChartOption(tl) {
  const t = themeVars();
  const col = CLASS_COLOR(t);
  const x = tl.hours.map((h) => new Date(h * 1000).toISOString().slice(5, 13).replace("T", " ") + "h");
  return {
    animation: false,
    grid: { left: 44, right: 8, top: 26, bottom: 24 },
    legend: { top: 0, right: 0, textStyle: { color: t.text2, fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
    tooltip: { backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1, textStyle: { color: t.text, fontSize: 12 }, confine: true, trigger: "axis", axisPointer: { type: "shadow" },
      formatter: (ps) => `${esc(ps[0]?.axisValue || "")} UTC<br/>${ps.filter((p) => p.value).map((p) => `${esc(p.seriesName)} <b>${p.value}</b>`).join("<br/>")}` },
    xAxis: { type: "category", data: x, axisLine: { lineStyle: { color: t.axis } }, axisLabel: { color: t.text2, fontSize: 10 } },
    yAxis: { type: "value", minInterval: 1, axisLabel: { color: t.text2, fontSize: 11 }, splitLine: { lineStyle: { color: t.grid } } },
    series: tl.classes.map((c) => ({ type: "bar", stack: "ops", name: classLabel(c), data: tl.series[c], barMaxWidth: 16, itemStyle: { color: col[c] || t.axis } })),
  };
}

/** One account: callers by auth type, containers, the timeline by class, bytes, changes, Defender context and sessions. */
function AccountDrawer({ row, block, names, onClose }) {
  const { run, openSession, setFocus, setTab } = useContext(Ctx);
  const ref = useRef(null);
  useEffect(() => {
    ref.current?.querySelector("button")?.focus();
    const onKey = (e) => {
      if (e.key === "Escape") { e.stopPropagation(); onClose(); }
      if (e.key === "Tab" && ref.current) {
        const f = [...ref.current.querySelectorAll("button, input, select, a[href], [tabindex='0']")].filter((x) => !x.disabled);
        if (!f.length) return;
        if (e.shiftKey && document.activeElement === f[0]) { f[f.length - 1].focus(); e.preventDefault(); }
        else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { f[0].focus(); e.preventDefault(); }
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [row.account]);
  const flags = accountFlags(block, row);
  const conts = useMemo(() => accountContainers(run, row.account), [run, row.account]);
  const sess = useMemo(() => accountSessions(run, row.account), [run, row.account]);
  const tl = useMemo(() => accountTimeline(row, 336, block.window?.last ?? null), [row, block]);
  const chg = accountChanges(block, row.account);
  const ctx = accountContext(block, row.account);
  const fs = (block.findings || []).filter((f) => f.account === row.account);
  const who = (e) => <span title={e}>{names.get(e) || e}</span>;
  const showGraph = () => { setFocus((f) => ({ ...f, graphFilter: { stAccount: row.account, storage: "activity", showAccounts: true }, graphScope: "all" })); setTab("graph"); };
  const b = row.baseline;
  return (
    <div class="fp-drawer-wrap">
      <div class="fp-drawer-backdrop" onClick={onClose} />
      <aside class="fp-drawer" role="dialog" aria-modal="true" aria-label={`Storage account ${row.account}`} ref={ref} data-testid="st-account-drawer" data-account={row.account}>
        <div class="fp-card-head">
          <h2 style={{ fontSize: "15px" }}><StoreMark /> {row.account}</h2>
          <div class="fp-row">
            <button class="fp-btn sm" type="button" onClick={showGraph}>Show in graph</button>
            <button class="fp-btn sm" type="button" onClick={onClose} aria-label="Close">✕</button>
          </div>
        </div>
        <p class="sub"><AccountTags f={flags} /> subscription <span class="fp-mono">{row.subscription || "?"}</span> · resource group {row.resource_group || "?"}</p>
        <dl class="fp-kv">
          <dt>Requests</dt><dd>{fmtNum(row.requests)}{row.requests && row.first ? ` · ${spanText(fmtTime, row.first, row.last)}` : ""}{row.internal ? ` · ${fmtNum(row.internal)} internal (counted, not judged)` : ""}</dd>
          <dt>Services</dt><dd>{Object.entries(row.services || {}).map(([s, n]) => `${s} ${fmtNum(n)}`).join(" · ") || "–"}</dd>
          <dt>By class</dt><dd>{opsList(row.ops).map(([c, n]) => `${classLabel(c)} ${fmtNum(n)}`).join(" · ") || "–"}</dd>
          <dt>Outcomes</dt><dd>{outcomesList(row.outcomes).map(([o, n]) => `${outcomeLabel(o)} ${fmtNum(n)}`).join(" · ") || "–"}</dd>
          <dt>Bytes</dt><dd data-testid="st-account-bytes">{fmtBytes(row.bytes_out)} read · {fmtBytes(row.bytes_in)} written</dd>
          <dt>Authentication</dt><dd>{authList(row.auth).map(([a, n]) => `${authLabel(a)} ${fmtNum(n)}`).join(" · ") || "–"}</dd>
          {(row.anonymous_ok || row.anonymous_failed) ? <><dt>Anonymous</dt><dd>{fmtNum(row.anonymous_ok)} succeeded, {fmtNum(row.anonymous_failed)} failed{b ? (b.anonymous_ok ? " · anonymous reads in the baseline too" : " · none in the baseline") : ""}</dd></> : null}
          {flags.recovery.length > 0 && <><dt>Recovery off</dt><dd class="fp-warntext" data-testid="st-account-recovery">{flags.recovery.join(", ")}</dd></>}
          {b && <><dt>Baseline</dt><dd>{fmtNum(b.callers)} callers · about {fmtNum(b.requests_per_day)} requests a day, active in {Math.round((b.active_share || 0) * 100)}% of its hours{b.shared_key_sessions ? ` · ${fmtNum(b.shared_key_sessions)} key or SAS sessions` : " · no key or SAS use"}</dd></>}
          {row.silence && <><dt>Silence</dt><dd class="fp-warntext" data-testid="st-account-silence">{row.silence.hours == null ? (row.silence.text || "No request at the end of the run although the baseline expected some.")
            : <>No request for {fmtNum(row.silence.hours, 1)} h{row.silence.since ? ` since ${fmtTime(row.silence.since)}` : ""}{row.silence.absent ? " (none in the whole run)" : ""}; the baseline expected about {fmtNum(row.silence.expected)}.</>}
            {row.silence.explained_by_health ? <div class="fp-muted">A Resource Health event covers it (downgraded).</div> : null}</dd></>}
          {Object.keys(row.internal_agents || {}).length > 0 && <><dt>Internal callers</dt><dd class="fp-small">{Object.entries(row.internal_agents).map(([a, n]) => `${a} (${fmtNum(n)})`).join(", ")}</dd></>}
        </dl>
        {fs.length > 0 && <ul class="fp-findings">{fs.map((f, i) => <li key={i} class={`sev-${f.severity}`}><FindingBody f={f} onOpen={openSession} /></li>)}</ul>}
        {(ctx.defender.length > 0 || ctx.malware.length > 0 || (row.defender || []).length > 0) && <>
          <h3>Defender for Storage ({fmtNum(ctx.defender.length + ctx.malware.length || (row.defender || []).length)})</h3>
          <p class="fp-small fp-muted">Context from Microsoft Defender for Storage: no verdict is changed by it.</p>
          {ctx.defender.length > 0 && <ContextTable rows={ctx.defender} onOpen={openSession} names={names} testid="st-account-defender" />}
          {ctx.malware.length > 0 && <ContextTable rows={ctx.malware} onOpen={openSession} names={names} testid="st-account-malware" malware />}
          {!ctx.defender.length && !ctx.malware.length && <ul class="fp-kv-changes" data-testid="st-account-defender">{row.defender.map((d, i) => <li key={i}><span class="fp-muted">{fmtTime(d.ts).slice(5, 16)}</span> {d.title} ({String(d.severity || "?").toLowerCase()})</li>)}</ul>}
        </>}
        <h3>Requests per hour, by class</h3>
        {tl.hours.length ? <Chart option={timelineChartOption(tl)} height={170} label={`Requests per hour to ${row.account} by class: ${tl.classes.map((c) => `${classLabel(c)} ${tl.series[c].reduce((x, y) => x + y, 0)}`).join(", ")}`} />
          : <p class="fp-small fp-muted" data-testid="st-no-timeline">No timeline in this run's block{row.requests ? " (made by an older engine)" : ""}.</p>}
        {tl.hours.length > 0 && (tl.dropped > 0 || row.timeline_dropped > 0) && <p class="fp-small fp-muted">The last {fmtNum(tl.hours.length)} hours are drawn; {fmtNum(tl.dropped + (row.timeline_dropped || 0))} earlier requests are left out.</p>}
        <h3>Callers by authentication</h3>
        {authList(row.callers_by_auth).length ? <table class="fp-table fp-small" data-testid="st-account-callers">
          <thead><tr><th>Authentication</th><th>Callers</th></tr></thead>
          <tbody>{authList(row.callers_by_auth).map(([a, list]) => <tr key={a}><td>{authLabel(a)}</td><td>{list.map((e, i) => <span key={e}>{i ? ", " : ""}{who(e)}</span>)}</td></tr>)}</tbody>
        </table> : <p class="fp-small fp-muted">{row.requests ? "No caller session in the run (Activity Log changes or internal callers only)." : "No request in the run."}</p>}
        <h3>Containers ({fmtNum(conts.rows.length)})</h3>
        {conts.rows.length ? <table class="fp-table fp-small" data-testid="st-account-containers">
          <thead><tr><th>Container / share</th><th class="num">Requests</th><th class="num">Read</th><th class="num">Written</th><th class="num">Deleted</th><th class="num">Listed</th><th>Callers</th></tr></thead>
          <tbody>{conts.rows.slice(0, 40).map((c) => <tr key={c.container}><td class="fp-mono">{c.container}</td><td class="num">{fmtNum(c.requests)}</td><td class="num">{c.read ? fmtNum(c.read) : ""}</td>
            <td class="num">{c.write ? fmtNum(c.write) : ""}</td><td class="num">{c.delete ? fmtNum(c.delete) : ""}</td><td class="num">{c.list ? fmtNum(c.list) : ""}</td>
            <td>{c.callers.map((e, i) => <span key={e}>{i ? ", " : ""}{who(e)}</span>)}</td></tr>)}</tbody>
        </table> : <p class="fp-small fp-muted">No container-level request in the run's sessions.</p>}
        {(conts.rows.length > 40 || conts.more > 0) && <p class="fp-small fp-muted">{conts.rows.length > 40 ? `${fmtNum(conts.rows.length - 40)} more containers; ` : ""}{conts.more ? `the sessions left out ${fmtNum(conts.more)} containers (each lists its 20 busiest)` : ""}</p>}
        <h3>Activity Log changes ({fmtNum(chg.length)})</h3>
        <ChangesTable rows={chg} onOpen={openSession} testid="st-account-changes" />
        <h3>Sessions ({fmtNum(sess.length)})</h3>
        {sess.length ? <table class="fp-table fp-small" data-testid="st-account-sessions">
          <thead><tr><th>Caller</th><th>Start (UTC)</th><th class="num">Requests</th><th>By class</th><th>Verdict</th><th class="num">Risk</th></tr></thead>
          <tbody>{sess.slice(0, 30).map(({ r, n, ops, changes, bytesOut }) => (
            <tr key={r.session_id} class="clickable" tabIndex={0} onClick={() => openSession(r.session_id)} onKeyDown={(e) => { if (e.key === "Enter") openSession(r.session_id); }} title="Open in Anomalies">
              <td>{r.display || r.entity}</td><td>{fmtTime(r.start).slice(5, 16)}</td><td class="num">{fmtNum(n)}{changes ? ` +${changes} chg` : ""}</td>
              <td>{ops ? <>{opsText(ops)}{bytesOut ? <span class="fp-muted"> · {fmtBytes(bytesOut)}</span> : ""}</> : <span class="fp-muted">several accounts</span>}</td>
              <td>{r.analysis ? <Verdict verdict={r.analysis.verdict} /> : <span class="fp-muted">normal</span>}</td><td class="num">{r.analysis ? <Risk score={r.analysis.risk_score} /> : ""}</td>
            </tr>))}</tbody>
        </table> : <p class="fp-small fp-muted">No session of the run used it.</p>}
        {sess.length > 30 && <p class="fp-small fp-muted">+{fmtNum(sess.length - 30)} more sessions</p>}
      </aside>
    </div>
  );
}
