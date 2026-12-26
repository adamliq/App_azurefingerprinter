// The Key Vault tab: the run's Azure Key Vault activity (the engine's "keyvault" block,
// entraprint/kvreport.py, and the sessions' "keyvault" entries): tiles, run-level findings, the
// vaults (with a drawer per vault), the principals, the Activity Log changes, unauthenticated
// probing and the catalogue's coverage. The model is src/app/keyvault.js.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, Risk, Seg, Verdict } from "../components.jsx";
import { Chart, themeVars } from "../charts.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { sigLabel } from "../signals.js";
import { VaultMark } from "../keyvault.jsx";
import { KV_CHART_CLASSES, KV_COLLECT, NO_HISTORY, breadth, classLabel, coverageSummary, filterPrincipals, filterVaults, healthText, kvBlock, kvContext, kvTiles, opsList, opsText,
  outcomeLabel, outcomesList, vaultChanges, vaultContext, vaultFlags, vaultObjects, vaultSessions, vaultTimeline, entityNames, spanText } from "../../app/keyvault.js";

function Tile({ label, value, note, onClick, active, testid }) {
  const body = <><div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}</>;
  return onClick
    ? <button type="button" class={`fp-tile fp-tile-btn${active ? " active" : ""}`} aria-pressed={active ? "true" : "false"} onClick={onClick} data-testid={testid}>{body}</button>
    : <div class="fp-tile" data-testid={testid}>{body}</div>;
}

const VFLAGS = [["", "All"], ["anomalous", "With anomalies"], ["silent", "Silent"], ["logging", "Logging changed"], ["new", "New"], ["context", "Azure context"]];
const COVER = [["all", "All rows"], ["yes", "Covered"], ["partial", "Partly"], ["no", "Not covered"], ["hit", "Seen in this run"]];
const STATUS_TEXT = { yes: "covered", partial: "partly", no: "not covered" };
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/** Flags of a vault: text tags (shape and word, never colour alone). */
function VaultTags({ f }) {
  return (
    <span class="fp-kv-flags">
      {f.silent && <span class="fp-tag kv-flag-silent" title="no request at the end of the run although the baseline expected some">silent</span>}
      {f.loggingDisabled && <span class="fp-tag kv-flag-log" title="a diagnostic setting was deleted or AuditEvent turned off">logging disabled</span>}
      {!f.loggingDisabled && f.loggingChanged && <span class="fp-tag kv-flag-logchg" title="a diagnostic setting was written">logging changed</span>}
      {f.newVault && <span class="fp-tag kv-flag-new" title="the baseline never saw this vault">new</span>}
      {f.unapproved && <span class="fp-tag kv-flag-log" title="callers outside Config.kv_approved">unapproved caller</span>}
      {f.explained && <span class="fp-tag kv-flag-health" title="Azure reported Key Vault degraded or unavailable during the silence">health event</span>}
      {!f.explained && f.unhealthy && <span class="fp-tag kv-flag-health" title="Azure Service Health or Resource Health reported Key Vault degraded or unavailable">health event</span>}
      {f.defender > 0 && <span class="fp-tag kv-flag-defender" title="Microsoft Defender alerts on this vault (context, no verdict)">Defender alert{f.defender === 1 ? "" : "s"}</span>}
      {f.policy > 0 && <span class="fp-tag kv-flag-policy" title="Azure Policy reports this vault non-compliant">{f.recovery ? "recovery policy" : "policy"}</span>}
    </span>
  );
}

export function KeyVaultView() {
  const { run, setTab, focus, setFocus, openSession } = useContext(Ctx);
  const block = kvBlock(run);
  const [vflag, setVflag] = useState("");
  const [vq, setVq] = useState("");
  const [pq, setPq] = useState("");
  const [pflag, setPflag] = useState(false);
  const [cover, setCover] = useState("all");
  const [open, setOpen] = useState(null);
  const opener = useRef(null);
  useEffect(() => {
    if (focus.kvVault) { if (block?.vaults?.some((v) => v.vault === focus.kvVault)) setOpen(focus.kvVault); setFocus((f) => ({ ...f, kvVault: null })); }
  }, [focus.kvVault, block]);
  const vrows = useMemo(() => filterVaults(block, { q: vq, flag: vflag }), [block, vq, vflag]);
  const prows = useMemo(() => filterPrincipals(block, { q: pq, flagged: pflag }), [block, pq, pflag]);
  const names = useMemo(() => entityNames(run, block), [run, block]);

  if (!run) return <Empty title="No detection run yet">Analyse recent sign-ins on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  const t = kvTiles(block);
  if (!block || (!t.events && !t.changes && !t.unauth && !t.silent)) {
    return (
      <div data-testid="kv-empty">
        <Empty title="No Key Vault records in this run">
          <p>{KV_COLLECT}</p>
          <p class="fp-small fp-muted">{!block ? "This run carries no Key Vault block: it had no Key Vault records, or it was made before Key Vault support (analyse again on Data & baseline)."
            : "The baseline knows Key Vault, but this run's window has no Key Vault request or change."}</p>
          {block && !block.history && <p class="fp-small fp-warntext" data-testid="kv-no-history">{NO_HISTORY}</p>}
        </Empty>
      </div>
    );
  }
  const row = open ? block.vaults.find((v) => v.vault === open) : null;
  const cs = coverageSummary(block);
  const covRows = cs.rows.filter((r) => cover === "all" || (cover === "hit" ? r.hits > 0 : r.status === cover));
  const vcols = [
    { key: "vault", label: "Vault", sort: (v) => v.vault, render: (v) => <><b>{v.vault}</b><div><VaultTags f={vaultFlags(block, v)} /></div></> },
    { key: "subscription", label: "Subscription · RG", sort: (v) => `${v.subscription}|${v.resource_group}`,
      render: (v) => <span class="fp-small"><span class="fp-mono" title={v.subscription}>{v.subscription ? `${v.subscription.slice(0, 8)}…` : "–"}</span><div class="fp-muted">{v.resource_group || ""}</div></span> },
    { key: "callers", label: "Callers", num: true, render: (v) => <span title={(v.caller_list || []).map(([c, n]) => `${c} (${n})`).join("\n")}>{fmtNum(v.callers)}{v.baseline_callers ? <span class="fp-muted"> / {fmtNum(v.baseline_callers)}</span> : ""}</span> },
    { key: "events", label: "Requests", num: true, render: (v) => <>{fmtNum(v.events)}{v.unauthenticated ? <div class="fp-small fp-warnnum" title="unauthenticated (401)">{fmtNum(v.unauthenticated)} unauth</div> : null}</> },
    { key: "ops", label: "By class", sort: (v) => v.ops?.read || 0, render: (v) => <span class="fp-small">{opsText(v.ops) || "–"}{v.activity ? <div class="fp-muted">{fmtNum(v.activity)} Activity Log</div> : null}</span> },
    { key: "outcomes", label: "Failed", num: true, sort: (v) => v.events - (v.outcomes?.ok || 0),
      render: (v) => { const bad = outcomesList(v.outcomes).filter(([o]) => o !== "ok"); return bad.length ? <span class="fp-small" title={bad.map(([o, n]) => `${outcomeLabel(o)} ${n}`).join("\n")}>{bad.map(([o, n]) => `${n} ${o}`).join(", ")}</span> : ""; } },
    { key: "anomalous", label: "Anomalous", num: true, sort: (v) => (v.anomalous_sessions || []).length, render: (v) => ((v.anomalous_sessions || []).length ? <b class="fp-warnnum">{fmtNum(v.anomalous_sessions.length)}</b> : "") },
    { key: "last", label: "Last request (UTC)", render: (v) => (v.last ? fmtTime(v.last).slice(5, 16) : "–") },
  ];
  const pcols = [
    { key: "entity", label: "Identity", sort: (p) => p.display || p.entity, render: (p) => <span title={p.entity}>{p.display || p.entity}<span class="fp-muted fp-small"> · {p.kind}</span></span> },
    { key: "vaults", label: "Vaults", sort: (p) => Object.keys(p.vaults || {}).length, render: (p) => <span class="fp-small">{Object.keys(p.vaults || {}).join(", ")}</span> },
    { key: "breadth", label: "Objects vs normal", sort: (p) => breadth(p, block.history !== false).ratio ?? breadth(p, block.history !== false).burst, render: (p) => { const b = breadth(p, block.history !== false); return <span class={`fp-small${b.wide ? " fp-warnnum" : ""}`} data-testid="kv-breadth">{b.text}</span>; } },
    { key: "ops", label: "By class", sort: (p) => p.events, render: (p) => <span class="fp-small">{opsText(p.ops)}</span> },
    { key: "signals", label: "Key Vault signals", sort: (p) => (p.signals || []).length, render: (p) => <span class="fp-small">{(p.signals || []).map(sigLabel).join(", ") || <span class="fp-muted">–</span>}</span> },
    { key: "worst_verdict", label: "Worst verdict", sort: (p) => p.max_risk ?? -1, render: (p) => (p.worst_verdict ? <><Verdict verdict={p.worst_verdict} /> <span class="fp-small fp-muted">{p.max_risk}</span></> : <span class="fp-muted">normal</span>) },
  ];
  // Anomalies, all sessions, filtered to Key Vault (focus.anKv presets its Key Vault filter once)
  const openAn = (k) => { setFocus((f) => ({ ...f, anScope: "all", anKv: k })); setTab("anomalies"); };
  const notes = [...(block.notes || [])];
  if (block.caps && Object.keys(block.caps).length) notes.push(`Capped: ${Object.entries(block.caps).map(([k, n]) => `${fmtNum(n)} ${k}`).join(", ")} not listed.`);
  return (
    <div class="fp-kv-view" data-testid="kv-view">
      <div class="fp-tiles fp-ips-tiles" data-testid="kv-tiles">
        <Tile label="Vaults seen" value={fmtNum(t.vaults)} note={block.history && block.baseline ? `${fmtNum(block.baseline.vaults)} in the baseline` : "no baseline history"} />
        <Tile label="Principals" value={fmtNum(t.principals)} note={`${fmtNum(t.sessions)} sessions · ${fmtNum(t.anomalous)} anomalous`} onClick={() => setPflag((x) => !x)} active={pflag} />
        <Tile label="Reads" value={fmtNum(t.reads)} note="secret, key and certificate gets" />
        <Tile label="Lists" value={fmtNum(t.lists)} note="names and versions, no values" />
        <Tile label="Crypto ops" value={fmtNum(t.crypto)} note="decrypt, unwrap, sign, verify…" />
        <Tile label="Denied" value={fmtNum(t.denied)} note={t.throttled ? `${fmtNum(t.throttled)} throttled (429)` : "403 forbidden"} />
        <Tile label="Firewall-denied" value={fmtNum(t.firewall)} note="client address not authorised" />
        <Tile label="Unauthenticated" value={fmtNum(t.unauth)} note={t.probing ? `${fmtNum(t.probing)} probing address${t.probing === 1 ? "" : "es"}` : "401, no identity"} />
        <Tile label="Destructive" value={fmtNum(t.destructive)} note={t.purges ? `${fmtNum(t.purges)} purge attempt${t.purges === 1 ? "" : "s"}` : "deletes and purges"} />
        <Tile label="Config changes" value={fmtNum(t.changes)} note={t.logging ? `${fmtNum(t.logging)} logging disabled` : "Azure Activity Log"} />
        <Tile label="Silent vaults" value={fmtNum(t.silent)} note={block.history ? "quiet against the baseline" : "needs baseline history"} onClick={() => setVflag((f) => (f === "silent" ? "" : "silent"))} active={vflag === "silent"} testid="kv-tile-silent" />
      </div>
      {t.sessions > 0 && <p class="fp-small" data-testid="kv-open-anomalies">Open in Anomalies:{" "}
        <button class="fp-link" type="button" onClick={() => openAn("activity")}>the {fmtNum(t.sessions)} Key Vault session{t.sessions === 1 ? "" : "s"}</button>
        {" · "}<button class="fp-link" type="button" onClick={() => openAn("signals")}>those with a Key Vault signal</button></p>}
      {notes.length > 0 && <div class="fp-ips-notes">{notes.map((n) => <div key={n} class="fp-small fp-warntext" data-testid={/no Key Vault history/i.test(n) ? "kv-no-history" : undefined}>{/no Key Vault history/i.test(n) ? NO_HISTORY : n}</div>)}</div>}
      {block.findings?.length > 0 && (
        <Card title={`Run findings (${fmtNum(block.findings.length)})`} sub="What no single session holds: vault silence, logging disabled, unauthenticated probing from addresses that never authenticated, callers outside the approved inventory.">
          <ul class="fp-findings" data-testid="kv-findings">{block.findings.map((f, i) => (
            <li key={i} class={`sev-${f.severity}`}><KvFindingBody f={f} onVault={setOpen} /></li>))}</ul>
        </Card>
      )}
      <ContextCards block={block} onVault={setOpen} onOpen={openSession} names={names} />
      <Card title={`Vaults (${fmtNum(vrows.length)})`} sub="Every vault with requests or changes in the run, silent ones first, then those touched by anomalous sessions. Click a row for its callers, objects, timeline, changes and sessions.">
        <div class="fp-row" style={{ marginBottom: "8px" }}>
          <Seg value={vflag} options={VFLAGS} onChange={setVflag} label="Vault flags" />
          <input class="fp-input" type="search" placeholder="Vault, subscription, resource group, caller" value={vq} onInput={(e) => setVq(e.target.value)} style={{ flex: "1 1 180px" }} aria-label="Filter vaults" />
        </div>
        <div data-testid="kv-vaults"><DataTable rows={vrows} columns={vcols} rowKey={(v) => v.vault} selectedKey={open} maxHeight={420}
          onRowClick={(v) => { opener.current = document.activeElement; setOpen(v.vault); }} /></div>
      </Card>
      <Card title={`Principals (${fmtNum(prows.length)})`} sub="The identities that called a vault, worst verdict first. Objects vs normal: distinct objects this run, the largest burst of distinct secrets read within the bulk window, and the identity's largest burst in the baseline. Click a row to open its riskiest session.">
        <div class="fp-row" style={{ marginBottom: "8px" }}>
          <label class="fp-check"><input type="checkbox" checked={pflag} onChange={(e) => setPflag(e.target.checked)} /> with anomalous sessions only</label>
          <input class="fp-input" type="search" placeholder="Identity, vault, signal" value={pq} onInput={(e) => setPq(e.target.value)} style={{ flex: "1 1 180px" }} aria-label="Filter principals" />
        </div>
        <div data-testid="kv-principals"><DataTable rows={prows} columns={pcols} rowKey={(p) => p.entity} maxHeight={420}
          isClickable={(p) => (p.anomalous_sessions?.length || p.sessions?.length || 0) > 0}
          onRowClick={(p) => openSession((p.anomalous_sessions?.length ? p.anomalous_sessions : p.sessions)[0])} /></div>
      </Card>
      <Card title={`Activity Log changes (${fmtNum((block.changes || []).length)})`} sub="Access policies, role assignments, vault configuration, private endpoints and diagnostic settings, with the session that made them. AuditLogs do not record vault configuration: these come from the Azure Activity Log.">
          <ChangesTable rows={block.changes || []} onOpen={openSession} onVault={setOpen} names={names} testid="kv-changes" />
        </Card>
        <Card title={`Unauthenticated probing (${fmtNum((block.probing || []).length)})`} sub="Requests with no identity (401) from addresses that never made an authenticated Key Vault call. The Key Vault SDKs send one unauthenticated request before each authenticated one, so a workload's own address is left out.">
          {(block.probing || []).length ? <table class="fp-table fp-small" data-testid="kv-probing">
            <thead><tr><th>IP</th><th class="num">Requests</th><th>Vaults</th><th class="num">Names tried</th><th>When (UTC)</th></tr></thead>
            <tbody>{block.probing.map((p) => <tr key={p.ip}><td class="fp-mono">{p.ip}</td><td class="num">{fmtNum(p.events)}</td><td>{Object.entries(p.vaults || {}).map(([v, n]) => `${v} (${n})`).join(", ")}</td><td class="num">{fmtNum(p.objects)}</td><td>{spanText(fmtTime, p.first, p.last)}</td></tr>)}</tbody>
          </table> : <p class="fp-small fp-muted">None in this run.</p>}
        </Card>
      <Card title="Catalogue coverage" sub={`The ${cs.rows.length || 31} Key Vault behaviours of the attack catalogue (KV-001 … KV-031): ${fmtNum(cs.yes)} covered, ${fmtNum(cs.partial)} partly, ${fmtNum(cs.no)} not covered; ${fmtNum(cs.hit)} seen in this run.`}>
        {cs.rows.length ? <>
          <div class="fp-row" style={{ marginBottom: "8px" }}><Seg value={cover} options={COVER} onChange={setCover} label="Coverage" /></div>
          <div data-testid="kv-coverage"><DataTable rows={covRows} rowKey={(r) => r.id} maxHeight={420} columns={[
            { key: "id", label: "ID", render: (r) => <span class="fp-mono fp-nowrap">{r.id}</span> },
            { key: "title", label: "Behaviour" },
            { key: "priority", label: "Priority", sort: (r) => ({ Critical: 3, High: 2, "Medium-High": 1 })[r.priority] || 0 },
            { key: "status", label: "Covered", render: (r) => <span class={`fp-tag kv-cov-${r.status}`}>{STATUS_TEXT[r.status] || r.status}</span> },
            { key: "hits", label: "In this run", num: true, render: (r) => (r.hits ? <b>{fmtNum(r.hits)}</b> : "") },
            { key: "how", label: "How", render: (r) => <span class="fp-small" title={r.signals.join(", ")}>{r.how.replace(/`/g, "")}</span> },
          ]} /></div>
        </> : <p class="fp-small fp-muted">This run's block has no coverage table (made by an older engine): see docs/CATALOGUE.md.</p>}
        {(block.not_covered || []).length > 0 && <details class="fp-details"><summary>What the Key Vault records cannot show ({block.not_covered.length})</summary>
          <ul class="fp-small">{block.not_covered.map((n) => <li key={n}>{n}</li>)}</ul></details>}
        {block.parse && <p class="fp-small fp-muted">Parsed: {Object.entries(block.parse).map(([k, n]) => `${k.replace(/_/g, " ")} ${fmtNum(n)}`).join(" · ")}.</p>}
      </Card>
      {row && <VaultDrawer row={row} block={block} onClose={() => { setOpen(null); opener.current?.focus?.(); }} />}
    </div>
  );
}

const sessionWho = (sid, names) => { const e = String(sid).replace(/@\d{8}T\d{6}Z$/, ""); return names?.get(e) || e; };
const sevWord = (s) => String(s || "").toLowerCase() || "–";

/** Microsoft Defender alerts on a vault (block ``defender`` or a vault row's): time, vault, alert, the sessions it names. */
function DefenderTable({ rows, onVault, onOpen, names, testid, canOpen = () => true }) {
  return <table class="fp-table fp-small" data-testid={testid}>
    <thead><tr><th>Time (UTC)</th>{onVault && <th>Vault</th>}<th>Alert</th><th>Severity</th><th>Names</th>{onOpen && <th>Sessions</th>}</tr></thead>
    <tbody>{rows.map((d, i) => <tr key={i} data-testid="kv-defender-row">
      <td>{fmtTime(d.ts).slice(5, 16)}</td>
      {onVault && <td>{d.vault ? <VaultLink vault={d.vault} onVault={canOpen(d.vault) ? onVault : null} /> : <span class="fp-muted">–</span>}</td>}
      <td><b>{d.title || d.alert_type}</b><div class="fp-muted">{[d.title ? d.alert_type : "", d.status].filter(Boolean).join(" · ")}</div>{d.text ? <div class="fp-muted" title={d.text}>{String(d.text).slice(0, 140)}</div> : null}</td>
      <td>{sevWord(d.severity)}</td>
      <td class="fp-mono" style={{ wordBreak: "break-all" }}>{[...(d.ips || []), ...(d.principals || [])].join(", ") || <span class="fp-muted">–</span>}</td>
      {onOpen && <td>{(d.sessions || []).length ? d.sessions.slice(0, 4).map((sid, j) => <span key={sid}>{j ? ", " : ""}<button class="fp-link" type="button" onClick={() => onOpen(sid)}>{sessionWho(sid, names)}</button></span>)
        : <span class="fp-muted">{d.text_only ? "not linked: Key Vault only in its text" : "none matched"}</span>}{(d.sessions || []).length > 4 ? ` +${d.sessions.length - 4}` : ""}</td>}
    </tr>)}</tbody>
  </table>;
}

/** Azure Policy non-compliance of vaults (block ``policy``): recovery-control definitions are the kv_policy_recovery finding. */
function PolicyTable({ rows, onVault, testid, canOpen = () => true }) {
  return <table class="fp-table fp-small" data-testid={testid}>
    <thead><tr><th>Time (UTC)</th>{onVault && <th>Vault</th>}<th>Policy definition</th><th>Assignment</th><th>State</th></tr></thead>
    <tbody>{rows.map((p, i) => <tr key={i} data-testid="kv-policy-row">
      <td>{fmtTime(p.ts).slice(5, 16)}</td>
      {onVault && <td>{p.vault ? <VaultLink vault={p.vault} onVault={canOpen(p.vault) ? onVault : null} /> : "–"}</td>}
      <td>{p.policy || p.title}{p.recovery ? <> <span class="fp-tag kv-flag-policy" title="soft delete, purge protection or retention: catalogue KV-026">recovery control</span></> : null}</td>
      <td class="fp-muted">{p.assignment || "–"}</td><td>{p.status || "NonCompliant"}</td>
    </tr>)}</tbody>
  </table>;
}

/** A vault name: a link that opens its drawer when the block has a row for it (``onVault`` is null otherwise). */
function VaultLink({ vault, onVault }) {
  return onVault ? <button class="fp-link" type="button" onClick={() => onVault(vault)}>{vault}</button> : <span>{vault}</span>;
}

/** The Activity Log context cards of the tab: Defender alerts, Azure Policy findings, health events (none for an older block). */
function ContextCards({ block, onVault: openVault, onOpen, names }) {
  const c = kvContext(block);
  // a context record can name a vault with no row in the block (no request or change in the run): a plain name
  const rows = new Set((block.vaults || []).map((v) => v.vault));
  const canOpen = (v) => rows.has(v);
  const explains = (h) => c.explained.filter((f) => f.health?.ts === h.ts && f.health?.title === h.title);
  return <>
    {c.defender.length > 0 && <Card title={`Microsoft Defender alerts (${fmtNum(c.defender.length)})`} sub="Defender for Key Vault alerts from the Activity Log's Security category: context on the vault and on the sessions near the alert’s time whose principal it names, or that called the vault from an address it names. They change no verdict.">
      <DefenderTable rows={c.defender} onVault={openVault} canOpen={canOpen} onOpen={onOpen} names={names} testid="kv-defender" />
    </Card>}
    {c.policy.length > 0 && <Card title={`Azure Policy findings (${fmtNum(c.policy.length)})`} sub="Vaults Azure Policy reports non-compliant. A soft delete or purge protection definition is a recovery-control finding (low severity, KV-026): a deleted or purged object may not be recoverable.">
      <PolicyTable rows={c.policy} onVault={openVault} canOpen={canOpen} testid="kv-policy" />
    </Card>}
    {c.health.length > 0 && <Card title={`Azure health events (${fmtNum(c.health.length)})`} sub="Service Health and Resource Health events about Key Vault. An outage of a vault (or of Key Vault in its region) that covers a silence explains it: the silence finding is downgraded and names it. Advisories and latency-only incidents explain nothing.">
      <ul class="fp-kv-changes" data-testid="kv-health">{c.health.map((h, i) => <li key={i}><span class="fp-muted">{fmtTime(h.ts).slice(5, 16)}</span> {healthText(h)}
        {h.vault ? <> · <VaultLink vault={h.vault} onVault={canOpen(h.vault) ? openVault : null} /></> : null}
        {explains(h).length ? <b> · explains {explains(h).map((f) => f.vault).join(", ")}'s silence</b> : null}</li>)}</ul>
    </Card>}
  </>;
}

function KvFindingBody({ f, onVault }) {
  return <>
    <span class="fp-badge">{f.severity >= 3 ? "high" : f.severity === 2 ? "medium" : "low"}</span> <b>{sigLabel(f.kind)}</b>
    {f.vault && <> · <button class="fp-link" type="button" onClick={() => onVault(f.vault)}>{f.vault}</button></>}: {f.text}
    <span class="fp-muted fp-small">{f.technique ? ` · ${f.technique}` : ""}{f.catalogue?.length ? ` · ${f.catalogue.join(", ")}` : ""}</span>
  </>;
}

function ChangesTable({ rows, onOpen, onVault, testid, names = new Map() }) {
  if (!rows.length) return <p class="fp-small fp-muted">None in this run.</p>;
  return (
    <div data-testid={testid}><DataTable rows={rows} rowKey={(c) => `${c.ts}|${c.op}|${c.vault}|${c.actor}`} maxHeight={360} isClickable={(c) => !!c.session_id} onRowClick={(c) => onOpen(c.session_id)} columns={[
      { key: "ts", label: "Time (UTC)", render: (c) => fmtTime(c.ts).slice(5, 19) },
      { key: "what", label: "Change", render: (c) => <span>{c.what}{c.outcome !== "ok" ? <span class="fp-muted"> ({outcomeLabel(c.outcome)})</span> : ""}{c.detail?.length ? <div class="fp-small fp-muted" title={c.detail.join("\n")}>{c.detail.slice(0, 2).join(" · ")}</div> : null}</span> },
      { key: "vault", label: "Vault or scope", render: (c) => (c.vault ? (onVault ? <button class="fp-link" type="button" onClick={(e) => { e.stopPropagation(); onVault(c.vault); }}>{c.vault}</button> : c.vault) : <span class="fp-small">{c.scope || "–"}</span>) },
      { key: "actor", label: "By", sort: (c) => c.actor_display || c.actor, render: (c) => <span title={c.actor}>{c.actor_display || c.actor}{c.anomalous ? <b class="fp-warnnum"> · anomalous</b> : ""}</span> },
      { key: "targets", label: "Granted to", sort: (c) => (c.targets || []).map((t) => names.get(t) || t).join(","), render: (c) => {
        const ts = (c.targets || []).length ? c.targets : c.target ? [c.target] : [];
        return <span class="fp-small" style={{ wordBreak: "break-all" }}>{ts.map((t, i) => <span key={t} title={t}>{i ? ", " : ""}{names.get(t) || t}</span>)}</span>;
      } },
    ]} /></div>
  );
}

// one categorical slot per charted class in the stack's fixed order (keyvault.js KV_CHART_CLASSES), never
// cycled; unauthenticated (401) in the dark neutral and the folded rest in the light one
const CLASS_COLOR = (t) => ({ ...Object.fromEntries(KV_CHART_CLASSES.slice(0, 8).map((c, i) => [c, t.kv[i]])), auth: t.host, other: t.base });

function timelineChartOption(tl) {
  const t = themeVars();
  const col = CLASS_COLOR(t);
  const x = tl.hours.map((h) => new Date(h * 1000).toISOString().slice(5, 13).replace("T", " ") + "h");
  return {
    animation: false,
    grid: { left: 40, right: 8, top: 26, bottom: 24 },
    legend: { top: 0, right: 0, textStyle: { color: t.text2, fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
    tooltip: { backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1, textStyle: { color: t.text, fontSize: 12 }, confine: true, trigger: "axis", axisPointer: { type: "shadow" },
      formatter: (ps) => `${esc(ps[0]?.axisValue || "")} UTC<br/>${ps.filter((p) => p.value).map((p) => `${esc(p.seriesName)} <b>${p.value}</b>`).join("<br/>")}` },
    xAxis: { type: "category", data: x, axisLine: { lineStyle: { color: t.axis } }, axisLabel: { color: t.text2, fontSize: 10 } },
    yAxis: { type: "value", minInterval: 1, axisLabel: { color: t.text2, fontSize: 11 }, splitLine: { lineStyle: { color: t.grid } } },
    series: tl.classes.map((c) => ({ type: "bar", stack: "ops", name: classLabel(c), data: tl.series[c], barMaxWidth: 16, itemStyle: { color: col[c] || t.axis } })),
  };
}

/** One vault: callers, object coverage, the timeline by class, Activity Log changes and sessions. */
function VaultDrawer({ row, block, onClose }) {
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
  }, [row.vault]);
  const flags = vaultFlags(block, row);
  const objs = useMemo(() => vaultObjects(run, row.vault), [run, row.vault]);
  const sess = useMemo(() => vaultSessions(run, row.vault), [run, row.vault]);
  const tl = useMemo(() => vaultTimeline(row, 336, block.window?.last ?? null), [row, block]);
  const chg = vaultChanges(block, row.vault);
  // callers by display name (the principals' rows), the entity in the title
  const names = useMemo(() => entityNames(run, block), [block, run]);
  const who = (e) => <span title={e}>{names.get(e) || e}</span>;
  const fs = (block.findings || []).filter((f) => f.vault === row.vault);
  const ctx = vaultContext(row);
  const showGraph = () => { setFocus((f) => ({ ...f, graphFilter: { vault: row.vault, keyvault: "activity", showVaults: true }, graphScope: "all" })); setTab("graph"); };
  return (
    <div class="fp-drawer-wrap">
      <div class="fp-drawer-backdrop" onClick={onClose} />
      <aside class="fp-drawer" role="dialog" aria-modal="true" aria-label={`Key vault ${row.vault}`} ref={ref} data-testid="kv-vault-drawer" data-vault={row.vault}>
        <div class="fp-card-head">
          <h2 style={{ fontSize: "15px" }}><VaultMark /> {row.vault}</h2>
          <div class="fp-row">
            <button class="fp-btn sm" type="button" onClick={showGraph}>Show in graph</button>
            <button class="fp-btn sm" type="button" onClick={onClose} aria-label="Close">✕</button>
          </div>
        </div>
        <p class="sub"><VaultTags f={flags} /> subscription <span class="fp-mono">{row.subscription || "?"}</span> · resource group {row.resource_group || "?"}</p>
        <dl class="fp-kv">
          <dt>Requests</dt><dd>{fmtNum(row.events)}{row.first ? ` · ${fmtTime(row.first)} → ${fmtTime(row.last)}` : ""}{row.system ? ` · ${fmtNum(row.system)} system (Event Grid) not counted` : ""}</dd>
          <dt>By class</dt><dd>{opsList(row.ops).map(([c, n]) => `${classLabel(c)} ${fmtNum(n)}`).join(" · ") || "–"}</dd>
          <dt>Outcomes</dt><dd>{outcomesList(row.outcomes).map(([o, n]) => `${outcomeLabel(o)} ${fmtNum(n)}`).join(" · ") || "–"}</dd>
          <dt>Clients</dt><dd>{Object.entries(row.clients || {}).map(([c, n]) => `${c} (${fmtNum(n)})`).join(", ") || "–"}</dd>
          {row.silence && <><dt>Silence</dt><dd class="fp-warntext" data-testid="kv-vault-silence">No request for {(row.silence.gap_s / 3600).toFixed(1)} h since {fmtTime(row.silence.since)}; the baseline expected about {fmtNum(row.silence.expected)}
            {row.silence.callers_still_signing_in?.length ? `, while ${row.silence.callers_still_signing_in.map((e) => names.get(e) || e).join(", ")} kept signing in` : ""}{row.silence.logging_changes ? `, after ${row.silence.logging_changes} diagnostic setting change${row.silence.logging_changes === 1 ? "" : "s"}` : ""}.
            {row.silence.health ? <div class="fp-muted" data-testid="kv-vault-silence-health">Explained by Azure: {healthText(row.silence.health)} (downgraded).</div> : null}</dd></>}
          {ctx.region && <><dt>Region</dt><dd>{ctx.region}</dd></>}
        </dl>
        {fs.length > 0 && <ul class="fp-findings">{fs.map((f, i) => <li key={i} class={`sev-${f.severity}`}><KvFindingBody f={f} onVault={() => {}} /></li>)}</ul>}
        {ctx.defender.length > 0 && <><h3>Microsoft Defender alerts ({fmtNum(ctx.defender.length)})</h3>
          <p class="fp-small fp-muted">Context from Defender for Key Vault: no verdict is changed by it.</p>
          <DefenderTable rows={ctx.defender} testid="kv-vault-defender" /></>}
        {ctx.policy.length > 0 && <><h3>Azure Policy ({fmtNum(ctx.policy.length)})</h3>
          <PolicyTable rows={ctx.policy} testid="kv-vault-policy" /></>}
        {ctx.health.length > 0 && <><h3>Azure health ({fmtNum(ctx.health.length)})</h3>
          <ul class="fp-kv-changes" data-testid="kv-vault-health">{ctx.health.map((h, i) => <li key={i}><span class="fp-muted">{fmtTime(h.ts).slice(5, 16)}</span> {healthText(h)}</li>)}</ul></>}
        <h3>Requests per hour, by class</h3>
        {tl.hours.length ? <Chart option={timelineChartOption(tl)} height={170} label={`Requests per hour to ${row.vault} by class: ${tl.classes.map((c) => `${classLabel(c)} ${tl.series[c].reduce((a, b) => a + b, 0)}`).join(", ")}`} />
          : <p class="fp-small fp-muted">No timeline in this run's block{row.events ? " (made by an older engine)" : ""}.</p>}
        {tl.hours.length > 0 && (tl.dropped > 0 || row.timeline_dropped > 0) && <p class="fp-small fp-muted" data-testid="kv-timeline-dropped">The last {fmtNum(tl.hours.length)} hours are drawn; {fmtNum(tl.dropped + (row.timeline_dropped || 0))} earlier request{tl.dropped + (row.timeline_dropped || 0) === 1 ? " is" : "s are"} left out.</p>}
        <h3>Callers ({fmtNum(row.callers)}{row.baseline_callers ? `; ${fmtNum(row.baseline_callers)} in the baseline` : ""})</h3>
        <table class="fp-table fp-small" data-testid="kv-vault-callers">
          <thead><tr><th>Caller</th><th class="num">Requests</th></tr></thead>
          <tbody>{(row.caller_list || []).map(([c, n]) => <tr key={c}><td>{who(c)}{names.get(c) && names.get(c) !== c ? <span class="fp-muted fp-mono fp-small"> {c}</span> : null}</td><td class="num">{fmtNum(n)}</td></tr>)}</tbody>
        </table>
        {row.callers_more > 0 && <p class="fp-small fp-muted">+{fmtNum(row.callers_more)} more callers</p>}
        <h3>Object coverage ({fmtNum(objs.rows.length)}{objs.rows.filter((o) => o.crit).length ? `, ${objs.rows.filter((o) => o.crit).length} critical` : ""})</h3>
        {objs.rows.length ? <table class="fp-table fp-small" data-testid="kv-vault-objects">
          <thead><tr><th>Object</th><th>Operations</th><th class="num">OK</th><th class="num">Failed</th><th>Callers</th></tr></thead>
          <tbody>{objs.rows.slice(0, 40).map((o) => <tr key={`${o.kind}/${o.name}`}>
            <td><span class="fp-mono">{o.name}</span> <span class="fp-muted">{o.kind}</span>{o.crit ? <> <span class="fp-tag kv-crit">critical</span></> : null}</td>
            <td>{opsText(o.ops)}</td><td class="num">{fmtNum(o.ok)}</td><td class="num">{o.bad ? fmtNum(o.bad) : ""}</td><td>{o.callers.map((c, i) => <span key={c}>{i ? ", " : ""}{who(c)}</span>)}</td></tr>)}</tbody>
        </table> : <p class="fp-small fp-muted">No object-level request in the run's sessions.</p>}
        {(objs.rows.length > 40 || objs.more > 0) && <p class="fp-small fp-muted">{objs.rows.length > 40 ? `${fmtNum(objs.rows.length - 40)} more listed objects; ` : ""}{objs.more ? `the sessions left out ${fmtNum(objs.more)} objects (each lists at most 50)` : ""}</p>}
        <h3>Activity Log changes ({fmtNum(chg.length)})</h3>
        <ChangesTable rows={chg} onOpen={openSession} names={names} testid="kv-vault-changes" />
        <h3>Sessions ({fmtNum(sess.length)})</h3>
        {sess.length ? <table class="fp-table fp-small" data-testid="kv-vault-sessions">
          <thead><tr><th>Identity</th><th>Start (UTC)</th><th class="num">Requests</th><th>By class</th><th>Verdict</th><th class="num">Risk</th></tr></thead>
          <tbody>{sess.slice(0, 30).map(({ r, n, ops, changes }) => (
            <tr key={r.session_id} class="clickable" tabIndex={0} onClick={() => openSession(r.session_id)} onKeyDown={(e) => { if (e.key === "Enter") openSession(r.session_id); }} title="Open in Anomalies">
              <td>{r.display || r.entity}</td><td>{fmtTime(r.start).slice(5, 16)}</td><td class="num">{fmtNum(n)}{changes ? ` +${changes} chg` : ""}</td><td>{opsText(ops)}</td>
              <td>{r.analysis ? <Verdict verdict={r.analysis.verdict} /> : <span class="fp-muted">normal</span>}</td><td class="num">{r.analysis ? <Risk score={r.analysis.risk_score} /> : ""}</td>
            </tr>))}</tbody>
        </table> : <p class="fp-small fp-muted">No session of the run used it.</p>}
        {sess.length > 30 && <p class="fp-small fp-muted">+{fmtNum(sess.length - 30)} more sessions</p>}
      </aside>
    </div>
  );
}
