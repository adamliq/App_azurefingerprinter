// Patterns: what each session *is*, from entraprint's known-pattern library (patternrun.py).
// The tab is built from sections: the library, then the archetypes (views/archetypes.jsx:
// emerging, vanished, drift; entraprint/archetypes.py).
import { Fragment } from "preact";
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, FamilyTag, Risk, Seg, SessionPanel, TypeBadges, Verdict } from "../components.jsx";
import { SessionCampaign } from "./campaigns.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { describe, libraryRows, sessionsOf } from "../../app/patterns.js";
import { ArchetypeSection } from "./archetypes.jsx";

function Definition({ p }) {
  const parts = describe(p);
  return (
    <dl class="fp-defn" data-testid="pattern-definition">
      <dt>Identity kinds</dt><dd>{(p.kinds || []).join(", ")}</dd>
      {parts.map((g) => (
        <Fragment key={g.key}><dt>{g.label}</dt>
          <dd><ul>{g.items.map((it, i) => <li key={i}>{it.text ? <>{it.text} <span class="fp-muted fp-mono">({it.rule})</span></> : <span class="fp-mono">{it.rule}</span>}</li>)}</ul></dd></Fragment>
      ))}
      {p.mitre?.length > 0 && <><dt>ATT&CK</dt><dd>{p.mitre.join("; ")}</dd></>}
      {p.catalogue?.length > 0 && <><dt>Catalogue</dt><dd>{p.catalogue.join(", ")}</dd></>}
      <dt>Confidence</dt><dd>at most {p.max_confidence}</dd>
    </dl>
  );
}

function LibrarySection() {
  const { engine, env, run, toast, showGraph, focus, setFocus, setTab, openArchetype } = useContext(Ctx);
  const [block, setBlock] = useState(null);
  const [fam, setFam] = useState("all");
  const [matchedOnly, setMatchedOnly] = useState(false);
  const [q, setQ] = useState("");
  const [sid, setSid] = useState(null);
  const [detail, setDetail] = useState(null);
  const sel = focus.pattern || null;
  const setSel = (id) => { setFocus((f) => ({ ...f, pattern: id })); setSid(null); };

  useEffect(() => {
    let alive = true;
    engine.call("patterns").then((b) => alive && setBlock(b), (e) => { if (alive) { setBlock({ patterns: [], error: e.message }); } });
    return () => { alive = false; };
  }, [run?.at]);
  useEffect(() => {
    if (!sid) { setDetail(null); return; }
    let alive = true;
    engine.call("sessionDetail", { sessionId: sid }).then((d) => alive && setDetail(d), (e) => { if (alive) { setDetail(null); toast(e.message, "error"); } });
    return () => { alive = false; };
  }, [sid, run?.at]);

  const lib = useMemo(() => libraryRows(block), [block]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return lib.filter((p) => (fam === "all" || p.family === fam) && (!matchedOnly || p.sessions > 0)
      && (!needle || `${p.id} ${p.name} ${p.note} ${(p.mitre || []).join(" ")} ${(p.catalogue || []).join(" ")}`.toLowerCase().includes(needle)));
  }, [lib, fam, matchedOnly, q]);
  const pat = lib.find((p) => p.id === sel) || null;
  const matched = useMemo(() => sessionsOf(run, sel), [run, sel]);
  if (!block) return <div class="fp-muted">Loading the pattern library…</div>;
  const counted = block.scope != null;

  const columns = [
    { key: "name", label: "Pattern", sort: (p) => p.name, render: (p) => <span title={p.note}>{p.name} <span class="fp-muted fp-mono fp-small">{p.id}</span></span> },
    { key: "family", label: "Family", sort: (p) => p.family, render: (p) => <FamilyTag family={p.family} /> },
    ...(counted ? [
      { key: "sessions", label: "Sessions", num: true, render: (p) => fmtNum(p.sessions) },
      { key: "identities", label: "Identities", num: true, render: (p) => fmtNum(p.identities) },
      { key: "anomalies", label: "Anomalies", num: true, render: (p) => fmtNum(p.anomalies) },
      { key: "top", label: "Best match", num: true, render: (p) => fmtNum(p.top) },
    ] : []),
    { key: "mitre", label: "ATT&CK", sort: (p) => p.mitreIds.join(","), render: (p) => <span class="fp-small" title={(p.mitre || []).join("\n")}>{p.mitreIds.join(", ") || "–"}</span> },
    { key: "catalogue", label: "Catalogue", sort: (p) => (p.catalogue || []).join(","), render: (p) => <span class="fp-small">{(p.catalogue || []).join(", ") || "–"}</span> },
  ];
  const sessionCols = [
    { key: "score", label: "Score", num: true, sort: (r) => r.match.score, render: (r) => Number(r.match.score).toFixed(2) },
    { key: "confidence", label: "Confidence", sort: (r) => r.match.confidence, render: (r) => r.match.confidence },
    { key: "risk", label: "Risk", num: true, sort: (r) => r.analysis?.risk_score ?? -1, render: (r) => (r.analysis ? <Risk score={r.analysis.risk_score} /> : <span class="fp-muted">–</span>) },
    { key: "verdict", label: "Verdict", sort: (r) => r.analysis?.risk_score ?? -1, render: (r) => (r.analysis ? <Verdict verdict={r.analysis.verdict} /> : <span class="fp-muted">not flagged</span>) },
    { key: "types", label: "Type", sort: (r) => (r.types || []).join(","), render: (r) => <TypeBadges types={r.types} /> },
    { key: "entity", label: "Identity", sort: (r) => r.display || r.entity, render: (r) => <span title={r.entity}>{r.display || r.entity}</span> },
    { key: "start", label: "Start (UTC)", render: (r) => fmtTime(r.start) },
  ];

  return (
    <>
      <Card title={`Pattern library (${fmtNum(lib.length)})`}
            sub={"Named Entra ID behaviours, as data: each one's required and supporting evidence (signals and session features), ATT&CK techniques and detection-catalogue ids. "
              + (counted ? `${block.scope === "sessions" ? "Every session of this run was scored" : "Only this run's anomalies were scored"}: the counts are sessions with the pattern among their top ${block.top_k} matches at score ≥ ${block.min_score}.`
                : block.unscored ? "" : "Analyse a time range to see how often each one matches.")
              + " Select a pattern to list its sessions."}>
        {block.unscored && <p class="fp-small fp-warntext" data-testid="patterns-unscored">
          This run has no known-pattern scores: it was made before the pattern library (or is a report written without it). The library is listed
          without counts; analyse the range again to score its sessions.</p>}
        <div class="fp-row" style={{ marginBottom: "10px" }}>
          <Seg value={fam} options={[["all", "All"], ["attack", "Attack"], ["abuse", "Abuse"], ["benign", "Benign"]]} onChange={setFam} />
          {counted && <label class="fp-check"><input type="checkbox" checked={matchedOnly} onChange={(e) => setMatchedOnly(e.target.checked)} /> matched in this run</label>}
          <input class="fp-input" type="search" placeholder="Filter pattern, technique or catalogue id" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 180px" }} aria-label="Filter patterns" />
        </div>
        <div data-testid="pattern-library">
          <DataTable rows={rows} columns={columns} rowKey={(p) => p.id} selectedKey={sel} maxHeight={460} onRowClick={(p) => setSel(p.id)} />
        </div>
        <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
          Library version <span class="fp-mono">{block.version || "–"}</span>
          {block.custom ? ` · ${fmtNum(block.custom)} from ${block.source || "the pattern file"}` : ""}
          {counted ? ` · ${fmtNum(block.matched)} of ${fmtNum(block.scored)} sessions matched at least one pattern` : ""}
          {counted && block.audit === false ? " · no AuditLogs in this run: patterns on directory changes could not match" : ""}
          . Pattern names describe behaviour; a match is evidence to weigh, not a verdict.
        </p>
        {block.error && <p class="fp-small fp-warntext">{block.error}</p>}
      </Card>
      {pat && (
        <div class="fp-grid split" style={{ marginTop: "14px" }}>
          <Card title={pat.name} sub={pat.note} actions={<FamilyTag family={pat.family} />}>
            <Definition p={pat} />
            <h3>{counted ? `Sessions (${fmtNum(matched.rows.length + matched.more)})` : "Sessions"}</h3>
            {!run ? <div class="fp-muted fp-small">No detection run yet: analyse a time range on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</div>
              : <div data-testid="pattern-sessions">
                <DataTable rows={matched.rows} columns={sessionCols} selectedKey={sid} maxHeight={420} initialSort={null} onRowClick={(r) => setSid(r.session_id)} />
                {matched.more > 0 && <p class="fp-small fp-muted">{fmtNum(matched.more)} more sessions matched; the report lists the best {fmtNum(matched.rows.length)}.</p>}
              </div>}
          </Card>
          <Card style={{ position: "sticky", top: "calc(var(--fp-header-h, 49px) + var(--fp-tabs-h, 41px) + 10px)", maxHeight: "calc(100vh - var(--fp-header-h, 49px) - var(--fp-tabs-h, 41px) - 26px)", overflow: "auto" }}>
            {sid && !detail ? <div class="fp-muted">Loading…</div>
              : detail ? <SessionPanel onArchetype={openArchetype} detail={detail} env={env} toast={toast} engine={engine} onShowGraph={showGraph}
                                       onOpen={(s) => setSid(s)} onPattern={(id) => setSel(id)}>
                  {detail.collection === "live" && <SessionCampaign sessionId={detail.doc.session_id} />}
                </SessionPanel>
                : <Empty title="Select a session">Pick a session to see its patterns' evidence, triage and key signals.</Empty>}
          </Card>
        </div>
      )}
    </>
  );
}

// The tab's sections, in order.
const SECTIONS = [
  { key: "library", title: "Known patterns", Body: LibrarySection },
  // archetypes (archetypes.py): unsupervised behaviour kinds and how this run's population changed
  { key: "emerging", title: "Emerging", Body: () => <ArchetypeSection which="emerging" /> },
  { key: "vanished", title: "Vanished", Body: () => <ArchetypeSection which="vanished" /> },
  { key: "drift", title: "Drift", Body: () => <ArchetypeSection which="drift" /> },
];

export function PatternsView() {
  return (
    <div class="fp-sections">
      {SECTIONS.map(({ key, title, Body }) => (
        <section key={key} data-section={key}>
          <div class="fp-section-title">{title}</div>
          <Body />
        </section>
      ))}
    </div>
  );
}
