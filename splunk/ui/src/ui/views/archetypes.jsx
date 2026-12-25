// Archetypes: the Patterns tab's sections Emerging, Vanished and Drift (entraprint/archetypes.py).
// Each section is a table of archetypes; selecting one shows its features (baseline vs this run),
// its sessions (which open the session panel) and "Show in graph".
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, FamilyTag, Risk, SessionPanel, TypeBadges, Verdict } from "../components.jsx";
import { fmtNum, fmtScore, fmtTime } from "../format.js";
import { campaignsOfArchetype } from "../../app/crosslinks.js";
import { STATUS_LABELS, archetypeBlock, featureRows, membersOf, pct, sectionRows, summaryText } from "../../app/archetypes.js";

export function StatusTag({ status, drifting }) {
  const s = drifting ? "drift" : status;
  return <span class={`fp-tag arch-${s}`} data-status={s}>{STATUS_LABELS[s] || s}</span>;
}

const SECTION = {
  emerging: {
    sub: "Behaviour this run has and the baseline does not: groups of similar sessions from several identities that fit no baseline archetype (new), and baseline archetypes with far more sessions than the baseline has at these hours (grown). Emerging is reported, not flagged: a member is an anomaly only if detection flagged it.",
    empty: "No emerging archetypes in this run.",
  },
  vanished: {
    sub: "Baseline archetypes that should have had sessions in this run (from their baseline sessions at the same hours of the day or week) and had none or few: a job that stopped, a connector or backup identity that went quiet.",
    empty: "No vanished archetypes: every archetype with enough expected sessions was seen.",
  },
  drift: {
    sub: "Baseline archetypes with enough sessions in this run to compare centres: the similarity between the baseline centre and this run's, and the readable features whose share moved. Below the drift threshold the archetype is marked drift.",
    empty: "No archetype had enough sessions in this run to measure drift.",
  },
};

function shareCell(a) {
  return <span class="fp-mono fp-small">{pct(a.share_base, 1)} → {pct(a.share_live, 1)}</span>;
}

function columnsFor(which) {
  const label = { key: "label", label: "Archetype", sort: (a) => a.label, render: (a) => <span title={a.label}><span class="fp-mono fp-small">{a.id}</span> {a.label}</span> };
  const status = { key: "status", label: "Status", sort: (a) => a.status, render: (a) => <StatusTag status={a.status} drifting={a.drifting} /> };
  const sessions = { key: "sessions", label: "Sessions", num: true, render: (a) => fmtNum(a.sessions) };
  const expected = { key: "expected", label: "Expected", num: true, render: (a) => (a.status === "new" ? <span class="fp-muted">–</span> : fmtNum(a.expected, 1)) };
  const ids = { key: "identities", label: "Identities", num: true, render: (a) => fmtNum(a.identities) };
  const share = { key: "share", label: "Share baseline → run", sort: (a) => (a.share_live ?? 0) - (a.share_base ?? 0), render: shareCell };
  const pattern = { key: "pattern", label: "Nearest pattern", sort: (a) => a.pattern?.name || "", render: (a) => (a.pattern ? <span title={`${pct(a.pattern.share)} of ${a.pattern.source === "baseline" ? "its baseline exemplars" : "its sessions"}, mean score ${Number(a.pattern.score).toFixed(2)}`}>{a.pattern.name}</span> : <span class="fp-muted">–</span>) };
  const anom = { key: "anomaly_share", label: "Anomalies", num: true, sort: (a) => a.anomaly_share ?? -1, render: (a) => (a.sessions ? `${fmtNum(a.anomalies)} (${pct(a.anomaly_share)})` : "–") };
  const sim = { key: "similarity", label: "Centre similarity", num: true, render: (a) => fmtScore(a.similarity) };
  const moved = { key: "moved", label: "Features that moved", sort: (a) => a.moved?.length || 0, render: (a) => <span class="fp-small">{(a.moved || []).slice(0, 3).map((m) => `${m.label} ${m.delta > 0 ? "+" : ""}${pct(m.delta)}`).join(", ") || "–"}</span> };
  if (which === "vanished") return [label, { ...expected }, sessions, share, { key: "baseline_sessions", label: "Baseline sessions", num: true, render: (a) => fmtNum(a.baseline_sessions) }, pattern];
  if (which === "drift") return [label, status, sim, sessions, share, moved, anom];
  return [label, status, sessions, ids, expected, share, pattern, anom];
}

function ArchetypeDetail({ a, which, block, onSession, selectedSid }) {
  const { run, setFocus, setTab, openPattern } = useContext(Ctx);
  const members = useMemo(() => membersOf(run, a.id, block), [run, a.id, block]);
  const feats = featureRows(a);
  const camps = useMemo(() => campaignsOfArchetype(run, a.id), [run, a.id]);
  const openCampaign = (id) => { setFocus((f) => ({ ...f, campaign: id })); setTab("campaigns"); };
  const showInGraph = () => { setFocus((f) => ({ ...f, graphFilter: { archetype: a.id }, graphScope: "all" })); setTab("graph"); };
  const sessionCols = [
    { key: "risk", label: "Risk", num: true, sort: (r) => r.analysis?.risk_score ?? r.risk ?? -1, render: (r) => (r.analysis || r.risk != null ? <Risk score={r.analysis?.risk_score ?? r.risk} /> : <span class="fp-muted">–</span>) },
    { key: "verdict", label: "Verdict", sort: (r) => r.analysis?.risk_score ?? -1, render: (r) => (r.analysis ? <Verdict verdict={r.analysis.verdict} /> : <span class="fp-muted">not flagged</span>) },
    { key: "types", label: "Type", sort: (r) => (r.types || []).join(","), render: (r) => <TypeBadges types={r.types} /> },
    { key: "entity", label: "Identity", sort: (r) => r.display || r.entity, render: (r) => <span title={r.entity}>{r.display || r.entity}</span> },
    { key: "sim", label: "Similarity to centre", num: true, sort: (r) => r.archetype?.sim ?? -1, render: (r) => fmtScore(r.archetype?.sim) },
    { key: "start", label: "Start (UTC)", render: (r) => fmtTime(r.start) },
  ];
  const exCols = [
    { key: "entity", label: "Identity", sort: (r) => r.display || r.entity, render: (r) => <span title={r.entity}>{r.display || r.entity}</span> },
    { key: "sim", label: "Similarity to centre", num: true, render: (r) => fmtScore(r.sim) },
    { key: "start", label: "Start (UTC)", render: (r) => fmtTime(r.start) },
  ];
  return (
    <Card title={<span><span class="fp-mono">{a.id}</span> {a.label}</span>} sub={a.status === "new" ? "A new group of similar sessions in this run, like no baseline archetype." : `Baseline archetype: ${fmtNum(a.baseline_sessions)} baseline sessions.`}
          actions={<>
            <StatusTag status={a.status} drifting={a.drifting} />
            <button class="fp-btn sm" type="button" disabled={!a.sessions} onClick={showInGraph} data-testid="archetype-graph">Show in graph</button>
          </>}>
      <dl class="fp-kv" data-testid="archetype-detail">
        <dt>Sessions in this run</dt><dd>{fmtNum(a.sessions)} from {fmtNum(a.identities)} identities{a.status !== "new" ? ` (expected ${fmtNum(a.expected, 1)} from the baseline at these hours${a.active_hours != null ? `; ${fmtNum(a.active_hours, 1)} of its active hours in the window` : ""})` : ""}</dd>
        <dt>Share baseline → this run</dt><dd>{pct(a.share_base, 1)} → {pct(a.share_live, 1)}</dd>
        <dt>Anomalies</dt><dd>{a.sessions ? `${fmtNum(a.anomalies)} of ${fmtNum(a.sessions)} (${pct(a.anomaly_share)})` : "–"}</dd>
        <dt>Identity kinds</dt><dd>{Object.entries(a.sessions ? a.kinds : a.baseline_kinds || {}).map(([k, n]) => `${k} ${fmtNum(n)}`).join(", ") || "–"}</dd>
        <dt>Nearest pattern</dt><dd>{a.pattern
          ? <><button class="fp-link" type="button" onClick={() => openPattern(a.pattern.id)}>{a.pattern.name}</button> <FamilyTag family={a.pattern.family} /> <span class="fp-muted fp-small">best match of {pct(a.pattern.share)} of {a.pattern.source === "baseline" ? "its baseline exemplars" : "its sessions"}, mean score {Number(a.pattern.score).toFixed(2)}</span></>
          : <span class="fp-muted">none scored well</span>}</dd>
        {camps.length > 0 && <><dt>Campaigns</dt><dd data-testid="archetype-campaigns">{camps.map((c, i) => <span key={c.id}>{i ? ", " : ""}
          <button class="fp-link" type="button" onClick={() => openCampaign(c.id)} title={c.label}><span class="fp-mono">{c.id}</span></button>
          <span class="fp-muted fp-small"> ({fmtNum(c.sessions)} shared)</span></span>)}</dd></>}
        {a.nearest && <><dt>Nearest baseline archetype</dt><dd><span class="fp-mono">{a.nearest.id}</span> {a.nearest.label} <span class="fp-muted">(similarity {fmtScore(a.nearest.sim)})</span></dd></>}
        {a.similarity !== null && a.similarity !== undefined && <><dt>Centre similarity</dt><dd>{fmtScore(a.similarity)} (drift below {fmtScore(block.thresholds?.drift_max_cos)})</dd></>}
        {a.z !== null && a.z !== undefined && a.status !== "new" && <><dt>Volume z</dt><dd>{Number(a.z).toFixed(1)}</dd></>}
      </dl>
      {which === "drift" && a.moved?.length > 0 && <>
        <h3>Features that moved</h3>
        <div data-testid="archetype-moved">
          <DataTable rows={a.moved} rowKey={(m) => m.key} maxHeight={240} initialSort={null} columns={[
            { key: "label", label: "Feature" },
            { key: "base", label: "Baseline", num: true, render: (m) => pct(m.base) },
            { key: "live", label: "This run", num: true, render: (m) => pct(m.live) },
            { key: "delta", label: "Change", num: true, render: (m) => <span class={m.delta > 0 ? "fp-up" : "fp-down"}>{m.delta > 0 ? "+" : ""}{pct(m.delta)}</span> },
          ]} />
        </div>
      </>}
      <h3>Top features</h3>
      <div data-testid="archetype-features">
        <DataTable rows={feats} rowKey={(f) => f.key} maxHeight={260} initialSort={null} columns={[
          { key: "label", label: "Feature", render: (f) => <span title={f.key}>{f.label}</span> },
          { key: "base", label: "Baseline", num: true, render: (f) => pct(f.base) },
          { key: "live", label: "This run", num: true, render: (f) => pct(f.live) },
        ]} />
      </div>
      <p class="fp-small fp-muted">Share of the archetype's sessions with the feature.</p>
      {a.sessions > 0 ? <>
        <h3>Sessions ({fmtNum(members.rows.length + members.more)})</h3>
        <div data-testid="archetype-sessions">
          <DataTable rows={members.rows} columns={sessionCols} selectedKey={selectedSid} maxHeight={360} initialSort={null} onRowClick={(r) => onSession(r.session_id)} />
        </div>
        {members.more > 0 && <p class="fp-small fp-muted">{fmtNum(members.more)} more sessions; the report lists {fmtNum(members.rows.length)}.</p>}
      </> : <>
        <h3>Baseline sessions nearest its centre</h3>
        <div data-testid="archetype-exemplars">
          <DataTable rows={a.exemplars || []} columns={exCols} selectedKey={selectedSid} maxHeight={260} initialSort={null} onRowClick={(r) => onSession(r.session_id)} />
        </div>
      </>}
    </Card>
  );
}

export function ArchetypeSection({ which }) {
  const { engine, env, run, toast, showGraph, focus, setFocus, setTab, openPattern, openArchetype } = useContext(Ctx);
  const block = archetypeBlock(run);
  const rows = useMemo(() => sectionRows(block, which), [block, which]);
  const sel = focus.archetype?.section === which ? focus.archetype.id : null;
  const setSel = (id) => { setFocus((f) => ({ ...f, archetype: id ? { id, section: which } : null })); setSid(null); };
  const [sid, setSid] = useState(null);
  const [detail, setDetail] = useState(null);
  // opened from elsewhere (a session panel's archetype): scroll this section into view, once
  const wantScroll = !!(sel && focus.archetype?.scroll);
  useEffect(() => {
    if (!wantScroll) return;
    // after the tab change has scrolled the page to its top (app.jsx)
    setTimeout(() => document.querySelector(`[data-section='${which}']`)?.scrollIntoView?.({ block: "start" }), 80);
    setFocus((f) => (f.archetype?.scroll ? { ...f, archetype: { id: f.archetype.id, section: f.archetype.section } } : f));
  }, [wantScroll]);
  useEffect(() => {
    if (!sid) { setDetail(null); return; }
    let alive = true;
    engine.call("sessionDetail", { sessionId: sid }).then((d) => alive && setDetail(d), (e) => { if (alive) { setDetail(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [sid, run?.at]);
  if (!run) return <Card><div class="fp-muted fp-small">No detection run yet: analyse a time range on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</div></Card>;
  const a = rows.find((r) => r.id === sel) || null;
  const s = SECTION[which];
  const title = which === "emerging" ? "Emerging archetypes" : which === "vanished" ? "Vanished archetypes" : "Drift";
  return (
    <>
      <Card title={!block?.available ? title : which === "drift" ? `${title} (${fmtNum(rows.filter((r) => r.drifting).length)} of ${fmtNum(rows.length)} measured)` : `${title} (${fmtNum(rows.length)})`}
            sub={which === "emerging" ? `${s.sub} ${summaryText(block)}` : s.sub}>
        {!block?.available ? <p class="fp-small fp-muted" data-testid={`archetypes-${which}-note`}>{block?.note || "This run has no archetypes: it was made before archetypes, or by a baseline without them."}</p>
          : rows.length ? <div data-testid={`archetypes-${which}`}>
            <DataTable rows={rows} columns={columnsFor(which)} rowKey={(r) => r.id} selectedKey={sel} maxHeight={360} initialSort={null} onRowClick={(r) => setSel(r.id)} />
          </div>
            : <p class="fp-muted fp-small" data-testid={`archetypes-${which}-empty`}>{s.empty}</p>}
        {block?.available && which === "emerging" && block.caps?.emerging_more > 0 && <p class="fp-small fp-muted">{fmtNum(block.caps.emerging_more)} more emerging groups were left out (at most {fmtNum(block.thresholds?.archetype_max)}).</p>}
        {block?.available && which === "emerging" && block.live?.candidates_more > 0 && <p class="fp-small fp-muted">{fmtNum(block.live.candidates_more)} sessions unlike every archetype were not linked (at most {fmtNum(block.caps.candidates_cap)}).</p>}
        {block?.available && block.note && <p class="fp-small fp-muted">{block.note}</p>}
      </Card>
      {a && (
        <div class="fp-grid split" style={{ marginTop: "14px" }}>
          <ArchetypeDetail a={a} which={which} block={block} selectedSid={sid} onSession={setSid} />
          <Card style={{ position: "sticky", top: "calc(var(--fp-header-h, 49px) + var(--fp-tabs-h, 41px) + 10px)", maxHeight: "calc(100vh - var(--fp-header-h, 49px) - var(--fp-tabs-h, 41px) - 26px)", overflow: "auto" }}>
            {sid && !detail ? <div class="fp-muted">Loading…</div>
              : detail ? <SessionPanel onArchetype={openArchetype} detail={detail} env={env} toast={toast} engine={engine} onShowGraph={showGraph}
                                       onOpen={(x) => setSid(x)} onPattern={openPattern} />
                : <Empty title="Select a session">Pick a session to see its archetype, triage and key signals.</Empty>}
          </Card>
        </div>
      )}
    </>
  );
}
