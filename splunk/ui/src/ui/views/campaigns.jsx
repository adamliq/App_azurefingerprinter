// The Campaigns tab: the run's suspicious sessions grouped into campaigns by shared evidence, each
// with its kill chain from sign-ins and AuditLogs (the engine's "campaigns" block, entraprint/campaigns.py).
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, Risk, Seg, Verdict } from "../components.jsx";
import { CisaBadge } from "../cisa.jsx";
import { KillChain, StageChips } from "../killchain.jsx";
import { download, fmtNum, fmtTime } from "../format.js";
import { ClassChip } from "../classify.jsx";
import { campaignClasses } from "../../app/crosslinks.js";
import { classSortKey, classText } from "../../app/classify.js";
import { kvCampaignText } from "../../app/keyvault.js";
import { stCampaignText } from "../../app/storage.js";
import { STAGES, campaignById, campaignOf, campaignsBlock, campaignsCsv, filterCampaigns, fmtElapsed, ipRow, membersOf, progressionText } from "../../app/campaigns.js";

const STATUS = [["all", "All"], ["new", "New"], ["continuing", "Continuing"]];
const VERDICTS = [["any", "Any verdict"], ["likely_malicious", "Likely malicious"], ["suspicious", "Suspicious"]];

/** New or continuing: text + outline, never colour alone. */
export const StatusTag = ({ c }) => (
  <span class={`fp-tag camp-${c.status}`} title={c.status === "continuing" ? `Seen before this window: first seen ${fmtTime(c.first_seen_ever)}` : "First seen in this window"}>
    {c.status === "continuing" ? "continuing" : "new"}
  </span>
);

function Tile({ label, value, note, onClick, active }) {
  const body = <><div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}</>;
  return onClick
    ? <button type="button" class={`fp-tile fp-tile-btn${active ? " active" : ""}`} aria-pressed={active ? "true" : "false"} onClick={onClick}>{body}</button>
    : <div class="fp-tile">{body}</div>;
}

export function CampaignsView() {
  const { run, setTab, focus, setFocus, engine, toast } = useContext(Ctx);
  const block = campaignsBlock(run);
  const [status, setStatus] = useState("all");
  const [verdict, setVerdict] = useState("any");
  const [stage, setStage] = useState("");
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(focus.campaign || null);
  const detailRef = useRef(null);
  useEffect(() => {
    if (focus.campaign) { setSel(focus.campaign); setFocus((f) => ({ ...f, campaign: null })); }
  }, [focus.campaign]);
  useEffect(() => { if (sel) detailRef.current?.scrollIntoView?.({ block: "start" }); }, [sel]);
  const rows = useMemo(() => filterCampaigns(block?.campaigns, { status, verdict, stage, q }), [block, status, verdict, stage, q]);

  if (!run) return <Empty title="No detection run yet">Analyse recent sign-ins on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;
  if (!block) return <Empty title="This run has no campaigns">It was made before the campaigns step existed: analyse again on Data &amp; baseline.</Empty>;

  const camps = block.campaigns || [];
  const c = campaignById(run, sel);
  const st = block.state || {};
  const deep = camps.filter((x) => (x.kill_chain?.audit_stages || []).length).length;
  const notes = [];
  if (!st.source) notes.push("No baseline: every campaign reads as new.");
  else if (!st.known && !st.saved) notes.push("The baseline remembers no campaign yet: every campaign reads as new. Analyse with \"Learn\" on to remember them, so a campaign seen again reads as continuing.");
  if (st.saved) notes.push(`This learning run saved ${fmtNum(block.campaigns_total)} campaigns with the baseline${st.evicted ? ` (${fmtNum(st.evicted)} older ones dropped)` : ""}.`);
  if (block.campaigns_more) notes.push(`${fmtNum(block.campaigns_more)} more campaigns are counted but not listed (cap ${fmtNum(block.caps.campaigns)}).`);
  if (block.candidates_cut) notes.push(`${fmtNum(block.candidates_cut)} suspicious sessions beyond the cap of ${fmtNum(block.caps.candidates)} were not grouped.`);
  if (block.audits?.source === "sessions") notes.push("AuditLogs come from the sessions they were joined to (a run on aggregates): changes outside a session are not seen.");
  if (block.audits?.source === "none") notes.push("No AuditLogs in this run: the kill chains show what sign-ins show. Stream AuditLogs to the same Event Hub to see persistence, privilege and evasion steps.");

  const columns = [
    { key: "max_risk", label: "Risk", num: true, render: (r) => <Risk score={r.max_risk} /> },
    { key: "id", label: "Campaign", sort: (r) => r.label, render: (r) => <><span class="fp-mono fp-small">{r.id}</span><div class="fp-camp-label">{r.label}</div></> },
    { key: "worst_verdict", label: "Worst verdict", sort: (r) => r.max_risk + 100 * ({ likely_malicious: 2, suspicious: 1 }[r.worst_verdict] || 0), render: (r) => <><Verdict verdict={r.worst_verdict} /><WorstClass run={run} c={r} /></> },
    { key: "stages", label: "Kill chain", sort: (r) => r.kill_chain.stages.length, render: (r) => <StageChips campaign={r} /> },
    { key: "sessions", label: "Sessions", num: true, render: (r) => fmtNum(r.sessions) },
    { key: "identities", label: "Identities", num: true, sort: (r) => r.identities.targeted_total,
      render: (r) => <span title={`${r.identities.targeted_total} targeted, ${r.identities.compromised.length + (r.identities.compromised_more || 0)} compromised`}>{fmtNum(r.identities.targeted_total)}{r.identities.compromised.length ? <b class="fp-warnnum"> · {fmtNum(r.identities.compromised.length + (r.identities.compromised_more || 0))} compromised</b> : ""}</span> },
    { key: "first_seen", label: "First seen (UTC)", render: (r) => fmtTime(r.first_seen).slice(5, 16) },
    { key: "last_seen", label: "Last seen (UTC)", render: (r) => fmtTime(r.last_seen).slice(5, 16) },
    { key: "status", label: "Status", render: (r) => <StatusTag c={r} /> },
  ];
  const name = `entraprint-campaigns-${new Date(run.at).toISOString().slice(0, 16).replace(/[:T]/g, "")}.csv`;
  return (
    <div class="fp-camps">
      <div class="fp-tiles fp-ips-tiles">
        <Tile label="Campaigns" value={fmtNum(block.campaigns_total)} note={`${fmtNum(block.sessions_in_campaigns)} of ${fmtNum(block.candidates)} suspicious sessions`} />
        <Tile label="New" value={fmtNum(st.new || 0)} note={`${fmtNum(st.continuing || 0)} continuing`} active={status === "new"} onClick={() => setStatus((s) => (s === "new" ? "all" : "new"))} />
        <Tile label="Continuing" value={fmtNum(st.continuing || 0)} note={st.source ? `${fmtNum(st.known || 0)} remembered by the baseline` : "no baseline"} active={status === "continuing"} onClick={() => setStatus((s) => (s === "continuing" ? "all" : "continuing"))} />
        <Tile label="Likely malicious" value={fmtNum(camps.filter((x) => x.worst_verdict === "likely_malicious").length)} active={verdict === "likely_malicious"}
          onClick={() => setVerdict((v) => (v === "likely_malicious" ? "any" : "likely_malicious"))} />
        <Tile label="With AuditLogs steps" value={fmtNum(deep)} note="persistence, privilege, evasion or impact from AuditLogs" />
        <Tile label="AuditLogs tied" value={`${fmtNum(block.audits?.tied || 0)}/${fmtNum(block.audits?.staged || 0)}`} note="kill-chain changes tied to a campaign" />
      </div>
      {notes.length > 0 && <div class="fp-ips-notes">{notes.map((n) => <div key={n} class="fp-small fp-warntext">{n}</div>)}</div>}
      {c && <CampaignDetail c={c} block={block} onClose={() => setSel(null)} innerRef={detailRef} />}
      <Card title={`Campaigns (${fmtNum(rows.length)})`}
            sub="Suspicious and likely-malicious sessions linked by shared evidence (the same IP, a CLUSTER, one spray, a change one member made to another, or two weaker traits together, close in time). Click a row for its kill chain."
            actions={<button class="fp-btn sm" type="button" onClick={() => download(name, campaignsCsv(rows), "text/csv")}>Export CSV</button>}>
        <div class="fp-row" style={{ marginBottom: "8px" }}>
          <Seg value={status} options={STATUS} onChange={setStatus} label="Status" />
          <Seg value={verdict} options={VERDICTS} onChange={setVerdict} label="Worst verdict" />
          <label class="fp-check">reached <select class="fp-input" value={stage} onChange={(e) => setStage(e.target.value)} aria-label="Reached stage">
            <option value="">any stage</option>{STAGES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select></label>
          <input class="fp-input" type="search" placeholder="Id, IP, network, identity, pattern, ATT&CK" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 180px" }} aria-label="Filter campaigns" />
        </div>
        <DataTable rows={rows} columns={columns} rowKey={(r) => r.id} selectedKey={sel} maxHeight={560} onRowClick={(r) => setSel(r.id)} />
        <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
          {fmtNum(block.not_in_campaign)} suspicious sessions are in no campaign (a single session whose kill chain has one stage, or a pair with no likely-malicious member).
          Links need the later session to start within {fmtElapsed(block.params.link_window)} of the earlier one; AuditLogs tie within {fmtElapsed(block.params.killchain_window)} of a compromise.
        </p>
      </Card>
      {block.unlinked?.length > 0 && (
        <Card title="AuditLogs changes in no campaign" sub="Kill-chain changes (persistence, privilege, evasion, impact) that no campaign's identities or IPs made. Often routine administration: check the actor.">
          <table class="fp-table fp-small" data-testid="camp-unlinked">
            <thead><tr><th>Time (UTC)</th><th>Stage</th><th>Activity</th><th>Actor</th><th>IP</th><th>Targets</th></tr></thead>
            <tbody>{block.unlinked.map((u, i) => <tr key={i}><td>{fmtTime(u.ts)}</td><td>{u.stage_label}</td><td>{u.activity}</td><td>{u.actor}</td><td class="fp-mono">{u.ip}</td><td>{u.targets.join(", ")}</td></tr>)}</tbody>
          </table>
          {block.unlinked_more > 0 && <p class="fp-small fp-muted">+{fmtNum(block.unlinked_more)} more</p>}
        </Card>
      )}
      <RememberedCard engine={engine} toast={toast} />
    </div>
  );
}

/** The campaigns the baseline remembers (| entraprintstate action=campaigns), on request. */
function RememberedCard({ engine, toast }) {
  const [rows, setRows] = useState(null);
  const load = () => engine.call("campaignHistory").then(setRows, (e) => toast(e.message, "warn"));
  return (
    <Card title="Remembered by the baseline" sub="Campaigns saved by learning runs (Analyse with Learn): a campaign seen again keeps its id and first-seen time and reads as continuing."
          actions={<button class="fp-btn sm" type="button" onClick={load}>{rows ? "Reload" : "Load"}</button>}>
      {rows === null ? <p class="fp-small fp-muted">Not loaded.</p> : rows.note ? <p class="fp-small fp-muted">{rows.note}</p> : !rows.rows.length
        ? <p class="fp-small fp-muted">The baseline remembers no campaign.</p>
        : <DataTable rows={rows.rows} rowKey={(r) => r.id} maxHeight={300} columns={[
          { key: "id", label: "Campaign", render: (r) => <><span class="fp-mono fp-small">{r.id}</span> {r.label}</> },
          { key: "first_seen", label: "First seen (UTC)", render: (r) => fmtTime(r.first_seen).slice(0, 16) },
          { key: "last_seen", label: "Last seen (UTC)", render: (r) => fmtTime(r.last_seen).slice(0, 16) },
          { key: "runs", label: "Runs", num: true },
          { key: "sessions", label: "Sessions", num: true },
          { key: "stages", label: "Stages", render: (r) => <StageChips campaign={{ kill_chain: { stages: (r.stages || []).map((s) => ({ stage: s })) } }} /> },
        ]} />}
    </Card>
  );
}

function CampaignDetail({ c, block, onClose, innerRef }) {
  const { run, openSession, setFocus, setTab, scanIp, openVault, openAccount } = useContext(Ctx);
  const members = membersOf(run, c);
  const classes = campaignClasses(run, c);
  const showGraph = () => { setFocus((f) => ({ ...f, graphFilter: { campaign: c.id }, graphScope: "anomalies" })); setTab("graph"); };
  const openIp = (ip) => { setFocus((f) => ({ ...f, ipsOpen: ip })); setTab("ips"); };
  const id = c.identities;
  return (
    <section class="fp-card fp-camp-detail" ref={innerRef} data-testid="campaign-detail" data-campaign={c.id}>
      <div class="fp-card-head">
        <h2><span class="fp-mono">{c.id}</span> · {c.label}</h2>
        <div class="fp-row">
          <button class="fp-btn sm" type="button" onClick={showGraph}>Show in graph</button>
          <button class="fp-btn sm" type="button" onClick={onClose} aria-label="Close">✕</button>
        </div>
      </div>
      <p class="sub">
        <StatusTag c={c} /> {c.status === "continuing" && c.prior ? `first seen ${fmtTime(c.first_seen_ever)} (${fmtNum(c.prior.runs)} earlier learning run${c.prior.runs === 1 ? "" : "s"}); ` : ""}
        {fmtNum(c.sessions)} sessions of {fmtNum(id.targeted_total)} identities from {fmtNum(c.ips_total)} IPs, {fmtTime(c.first_seen)} → {fmtTime(c.last_seen)}.
        {" "}<Verdict verdict={c.worst_verdict} /> risk {c.max_risk}/10{c.cisa?.strength ? <> · <CisaBadge cisa={c.cisa} /></> : null}
      </p>
      {classes.worst && <p class="sub" data-testid="campaign-classes">Worst class <WorstClass run={run} c={c} inline />{" "}
        <span class="fp-small fp-muted">members: {classes.cells.map(([k, n]) => `${classText({ intent: k.split("/")[0], outcome: k.split("/")[1] })} ${fmtNum(n)}`).join(", ")}</span></p>}
      <h3>Kill chain</h3>
      <KillChain campaign={c} />
      <div class="fp-grid fp-camp-grid">
        <div>
          <h3>Member sessions ({fmtNum(members.length)})</h3>
          <DataTable rows={members} rowKey={(r) => r.session_id} maxHeight={320} onRowClick={(r) => openSession(r.session_id)} columns={[
            { key: "risk", label: "Risk", num: true, sort: (r) => r.analysis?.risk_score ?? r.risk ?? 0, render: (r) => <Risk score={r.analysis?.risk_score ?? r.risk ?? 0} /> },
            { key: "verdict", label: "Verdict", sort: (r) => r.analysis?.risk_score ?? r.risk ?? 0, render: (r) => <Verdict verdict={r.analysis?.verdict || r.verdict} /> },
            { key: "entity", label: "Identity", sort: (r) => r.display || r.entity, render: (r) => <span title={r.entity}>{r.display || r.entity}</span> },
            { key: "start", label: "Start (UTC)", render: (r) => fmtTime(r.start).slice(5, 19) },
            { key: "class", label: "Class", sort: (r) => classSortKey(r.class), render: (r) => <ClassChip cls={r.class} compact /> },
            { key: "pattern", label: "Known pattern", sort: (r) => r.patterns?.[0]?.name || r.pattern || "", render: (r) => r.patterns?.[0]?.name || r.pattern || <span class="fp-muted">–</span> },
          ]} />
          {c.members_more > 0 && members.length <= c.members.length && <p class="fp-small fp-muted">+{fmtNum(c.members_more)} more sessions</p>}
          <h3>Why these sessions are linked</h3>
          <ul class="fp-camp-links" data-testid="campaign-links">
            {c.links.length ? c.links.map((l, i) => <li key={i}><b>{l.label}</b>: <span class="fp-mono fp-small">{l.value}</span>{l.links > 1 ? <span class="fp-muted fp-small"> ×{l.links}</span> : ""}</li>)
              : <li class="fp-muted">One session: a campaign on its own because its kill chain has {c.kill_chain.stages.length} stages.</li>}
            {c.links_more > 0 && <li class="fp-muted fp-small">+{fmtNum(c.links_more)} more reasons</li>}
          </ul>
        </div>
        <div>
          <h3>IPs ({fmtNum(c.ips_total)})</h3>
          <table class="fp-table fp-small" data-testid="campaign-ips">
            <thead><tr><th>IP</th><th>Network</th><th class="num">Sessions</th><th>Compromised from it</th><th /></tr></thead>
            <tbody>{c.ips.map((x) => (
              <tr key={x.ip}>
                <td class="fp-mono">{x.ip}</td>
                <td>{`AS${x.asn}`}{x.asn_name ? ` ${x.asn_name}` : ""}{x.hosting ? <span class="fp-tag" style={{ marginLeft: "4px" }}>hosting</span> : ""}</td>
                <td class="num">{fmtNum(x.sessions)}</td>
                <td>{(x.compromised || []).length ? x.compromised.map((e, i) => <span key={i} title={typeof e === "string" ? e : e.entity}>{i ? ", " : ""}{typeof e === "string" ? e : (e.display || e.entity)}</span>) : <span class="fp-muted">–</span>}</td>
                <td class="fp-nowrap">{ipRow(run, x.ip) ? <button class="fp-btn sm" type="button" onClick={() => openIp(x.ip)}>Threat IPs</button> : null}{" "}
                  <button class="fp-btn sm" type="button" onClick={() => scanIp(x.ip)}>Scan</button></td>
              </tr>))}
            </tbody>
          </table>
          {c.ips_more > 0 && <p class="fp-small fp-muted">+{fmtNum(c.ips_more)} more IPs</p>}
          <h3>Identities</h3>
          <dl class="fp-kv">
            <dt>Compromised</dt><dd data-testid="campaign-compromised">{id.compromised.length ? id.compromised.map((x) => <div key={x.entity}><b title={x.entity}>{x.display || x.entity}</b> <span class="fp-muted fp-small">signed in from {x.ip} at {fmtTime(x.at).slice(11, 19)}</span></div>)
              : <span class="fp-muted">none: no successful sign-in from the campaign's IPs</span>}{id.compromised_more ? <div class="fp-muted">+{id.compromised_more} more</div> : null}</dd>
            {id.credentials_confirmed.length > 0 && <><dt>Password confirmed</dt><dd>{id.credentials_confirmed.join(", ")}{id.credentials_confirmed_more ? ` +${id.credentials_confirmed_more}` : ""}
              <div class="fp-small fp-muted">the password was right; MFA, Conditional Access or the client id stopped the sign-in</div></dd></>}
            <dt>Targeted</dt><dd>{id.targeted.join(", ") || "–"}{id.targeted_more ? ` +${id.targeted_more} more` : ""}</dd>
            {c.user_agents.length > 0 && <><dt>Clients</dt><dd class="fp-mono fp-small">{c.user_agents.join(", ")}</dd></>}
            {c.patterns.length > 0 && <><dt>Known patterns</dt><dd>{c.patterns.map(([, n, k]) => `${n} (${k})`).join(", ")}</dd></>}
            <dt>ATT&CK</dt><dd class="fp-small">{c.attack.join("; ") || "–"}{c.attack_more ? ` +${c.attack_more}` : ""}</dd>
            {c.keyvault && <><dt>Key Vault</dt><dd data-testid="campaign-keyvault">{kvCampaignText(c.keyvault)}
              {c.keyvault.vaults.length > 0 && <div class="fp-small">{c.keyvault.vaults.map((v, i) => <span key={v}>{i ? ", " : ""}<button class="fp-link" type="button" title="Open the vault on the Key Vault tab" onClick={() => openVault(v)}>{v}</button></span>)}{c.keyvault.vaults_more ? ` +${c.keyvault.vaults_more}` : ""}</div>}
              {c.keyvault.stages?.length > 0 && <div class="fp-small fp-muted">stages reached through Key Vault or the Activity Log: {c.keyvault.stages.join(", ")}</div>}</dd></>}
            {c.storage && <><dt>Azure Storage</dt><dd data-testid="campaign-storage">{stCampaignText(c.storage)}
              {c.storage.accounts?.length > 0 && <div class="fp-small">{c.storage.accounts.map((a, i) => <span key={a}>{i ? ", " : ""}<button class="fp-link" type="button" title="Open the account on the Storage tab" onClick={() => openAccount(a)}>{a}</button></span>)}{c.storage.accounts_more ? ` +${c.storage.accounts_more}` : ""}</div>}
              {c.storage.stages?.length > 0 && <div class="fp-small fp-muted">stages reached through Storage or the Activity Log: {c.storage.stages.join(", ")}</div>}</dd></>}
          </dl>
        </div>
      </div>
    </section>
  );
}

/** The worst class of a campaign's member sessions (classify.py): the first by intent, then the furthest outcome. */
function WorstClass({ run, c, inline = false }) {
  const k = campaignClasses(run, c);
  if (!k.worst) return null;
  const chip = <ClassChip cls={k.worst} compact title={`Worst class of the members: ${classText(k.worst)}\n${k.cells.map(([x, n]) => `${x} ${n}`).join("\n")}`} />;
  return inline ? chip : <div class="fp-class-line" data-testid="campaign-worst-class">{chip}</div>;
}

/** The session panel's line about the session's campaign (Anomalies and Search tabs). */
export function SessionCampaign({ sessionId }) {
  const { run, setFocus, setTab } = useContext(Ctx);
  const c = campaignOf(run, sessionId);
  if (!c) return null;
  return (
    <div class="fp-session-campaign" data-testid="session-campaign">
      <h3>Campaign</h3>
      <div class="fp-row" style={{ gap: "8px" }}>
        <button class="fp-link" type="button" onClick={() => { setFocus((f) => ({ ...f, campaign: c.id })); setTab("campaigns"); }}>
          <b class="fp-mono">{c.id}</b> · {c.label}
        </button>
        <StatusTag c={c} />
      </div>
      <div class="fp-small" style={{ margin: "4px 0" }}><StageChips campaign={c} /> <span class="fp-muted">{progressionText(c)}</span></div>
      <div class="fp-small fp-muted">{fmtNum(c.sessions)} sessions, {fmtNum(c.identities.targeted_total)} identities, worst verdict {c.worst_verdict.replace("_", " ")}, risk {c.max_risk}/10</div>
    </div>
  );
}
