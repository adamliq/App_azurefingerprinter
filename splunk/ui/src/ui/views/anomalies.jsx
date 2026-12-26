import { useContext, useMemo, useState, useEffect } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, DataTable, Seg, TypeBadges, Verdict, Risk, SessionPanel, FamilyIcon } from "../components.jsx";
import { SessionCampaign } from "./campaigns.jsx";
import { fmtScore, fmtTime, fmtNum, download } from "../format.js";
import { sigLabel } from "../signals.js";
import { CisaBadge, cisaMatch, cisaRunText } from "../cisa.jsx";
import { ContextPanel, EsCell, FeedLine, esSortKey, sessionValues } from "../escontext.jsx";
import { ClassChip } from "../classify.jsx";
import { KvLine } from "../keyvault.jsx";
import { KV_FILTERS, kvFilterMatch } from "../../app/keyvault.js";
import { StLine } from "../storage.jsx";
import { ST_FILTERS, stFilterMatch } from "../../app/storage.js";
import { INTENTS, OUTCOMES, NO_CLASS, classMatch, classSortKey, classFilterActive, intentLabel, outcomeLabel } from "../../app/classify.js";

export function AnomaliesView() {
  const { engine, env, run, status, focus, setFocus, toast, showGraph, openPattern, openArchetype, setTab, openVault, openAccount } = useContext(Ctx);
  // the scope and the class filter live in the app's focus, so the URL keeps them (#anomalies?class=…&scope=…)
  const scope = focus.anScope || "anomalies";
  const setScope = (v) => setFocus((f) => ({ ...f, anScope: v }));
  const cls = focus.cls || NO_CLASS;
  const setCls = (patch) => setFocus((f) => ({ ...f, cls: { ...NO_CLASS, ...(f.cls || {}), ...patch } }));
  const [type, setType] = useState("all");
  const [cisa, setCisa] = useState("any");
  // Azure Key Vault: "" any, "activity" sessions with Key Vault requests or changes, "signals" with a Key Vault signal
  const [kv, setKv] = useState(() => focus.anKv || "");
  useEffect(() => { if (focus.anKv) { setKv(focus.anKv); setFocus((f) => ({ ...f, anKv: null })); } }, [focus.anKv]);
  // Azure Storage: the same three choices (focus.anSt presets it once, from the Storage tab)
  const [st, setSt] = useState(() => focus.anSt || "");
  useEffect(() => { if (focus.anSt) { setSt(focus.anSt); setFocus((f) => ({ ...f, anSt: null })); } }, [focus.anSt]);
  const [q, setQ] = useState("");
  const [minRisk, setMinRisk] = useState(0);
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const selected = focus.session;
  // Splunk ES context of the run's scope (off by default): the "ES context" column
  const [esCtx, setEsCtx] = useState(null);
  useEffect(() => {
    let alive = true;
    setEsCtx(null);
    if (run) engine.call("runContext").then((c) => alive && setEsCtx(c), (e) => { if (alive) { setEsCtx(null); toast(`ES context: ${e.message}`, "warn"); } });
    return () => { alive = false; };
  }, [run?.at]);

  useEffect(() => {
    if (!selected) { setDetail(null); return; }
    let alive = true;
    setLoading(true);
    engine.call("sessionDetail", { sessionId: selected })
      .then((d) => alive && setDetail(d), (e) => { if (alive) { setDetail(null); toast(e.message, "error"); } })
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [selected, run?.at]);

  const rows = useMemo(() => {
    if (!run) return [];
    const anomalyById = new Map(run.anomalies.map((a) => [a.session_id, a]));
    const base = scope === "anomalies" ? run.anomalies : run.results.map((r) => anomalyById.get(r.session_id) || r);
    const needle = q.trim().toLowerCase();
    return base.filter((r) => (type === "all" || r.types.includes(type)) && cisaMatch(r, cisa) && classMatch(r, cls) && kvFilterMatch(r, kv) && stFilterMatch(r, st)
      && ((r.analysis?.risk_score ?? r.risk ?? 0) >= minRisk)
      && (!needle || r.entity.toLowerCase().includes(needle) || r.session_id.toLowerCase().includes(needle)
          || (r.display || "").toLowerCase().includes(needle) || (r.signals || []).some((sg) => (typeof sg === "string" ? sg : `${sg.kind} ${sg.text}`).toLowerCase().includes(needle))));
  }, [run, scope, type, cisa, q, minRisk, cls.intent, cls.outcome, kv, st]);

  if (!run) return <Empty title="No detection run yet">Analyse recent sign-ins on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;

  // the same files as Data > Export (transfer.js): the CSV holds the rows the table shows (scope, type,
  // search and risk filters applied); the Report JSON is always the whole run
  const exportRun = async (format) => {
    const r = await engine.call("exportRun", format === "csv" ? { format, scope, ids: rows.map((x) => x.session_id) } : { format });
    download(r.name, r.text, r.mime);
  };

  const columns = [
    { key: "risk", label: "Risk", num: true, sort: (r) => r.analysis?.risk_score ?? r.risk ?? 0, render: (r) => <Risk score={r.analysis?.risk_score ?? r.risk ?? 0} /> },
    { key: "verdict", label: "Verdict", sort: (r) => r.analysis?.risk_score ?? -1, render: (r) => (r.analysis ? <Verdict verdict={r.analysis.verdict} /> : <span class="fp-muted">–</span>) },
    // the CISA strength sits in the Type cell (its own column pushed "Top signal · pattern" out of the card)
    // the two-axis class (classify.py) is a last line in the Type cell too: a column of its own pushed the table out of its card
    { key: "types", label: "Type · class", sort: (r) => r.types.join(",") + (({ strong: 3, medium: 2, weak: 1 })[r.cisa?.strength] || 0) + (r.class ? `|${classSortKey(r.class)}` : ""),
      render: (r) => <><TypeBadges types={r.types} />{r.cisa?.strength && <div><CisaBadge cisa={r.cisa} /></div>}{r.class && <div class="fp-class-line"><ClassChip cls={r.class} compact /></div>}</> },
    { key: "entity", label: "Identity", sort: (r) => r.display || r.entity, render: (r) => <span title={r.entity}>{r.display || r.entity}</span> },
    { key: "start", label: "Start (UTC)", render: (r) => fmtTime(r.start) },
    { key: "nn_score", label: "NN sim.", num: true, render: (r) => fmtScore(r.nn_score) },
    { key: "signals", label: "Top signal · pattern", sort: (r) => (r.signals || []).length, render: (r) => {
      const sg = (r.signals || []).map((x) => (typeof x === "string" ? { kind: x } : x)).filter((x) => x.kind !== "new_identity")
        .sort((a, b) => (b.severity || 0) - (a.severity || 0));
      // known-pattern library (patternrun.py): the session's best match, as a second line (no extra column)
      const m = r.patterns?.[0];
      return (
        <>
          {sg.length ? <span title={sg.map((x) => x.text || sigLabel(x.kind)).join("\n")}>{sigLabel(sg[0].kind)}{sg.length > 1 ? <span class="fp-muted"> +{sg.length - 1}</span> : ""}</span> : <span class="fp-muted">–</span>}
          {m && (
            <div class="fp-pat-line" data-testid="anomaly-pattern"
                 title={(r.patterns || []).map((x) => `${x.name} (${x.family}, ${Number(x.score).toFixed(2)}, ${x.confidence})`).join("\n")}>
              <FamilyIcon family={m.family} /> {m.name}
            </div>
          )}
          <KvLine r={r} />
          <StLine r={r} />
        </>
      );
    } },
    ...(esCtx?.enabled ? [{ key: "es", label: "ES context", sort: (r) => esSortKey(esCtx, r), render: (r) => <EsCell ctx={esCtx} row={r} /> }] : []),
  ];

  return (
    <div class="fp-grid split">
      <Card title={scope === "anomalies" ? `Anomalies (${fmtNum(rows.length)})` : `Sessions (${fmtNum(rows.length)})`}
            sub="Sorted by heuristic risk. The verdict is entraprint's heuristic triage of the key signals, computed on the search head; copy the LLM prompt from a session for a second opinion."
            actions={<>
              <button class="fp-btn sm" type="button" title="The rows this table shows, with its filters, as CSV" onClick={() => exportRun("csv")}>Export CSV</button>
              <button class="fp-btn sm" type="button" title="The whole run as Report JSON: it opens again, read-only, on the Data tab" onClick={() => exportRun("json")}>Export JSON</button>
            </>}>
        <div class="fp-row" style={{ marginBottom: "10px" }}>
          <Seg value={scope} options={[["anomalies", "Anomalies"], ["all", "All sessions"]]} onChange={setScope} />
          <Seg value={type} options={[["all", "Any type"], ["OUTLIER", "OUTLIER"], ["CLUSTER", "CLUSTER"], ["CISA", "CISA"], ...(run.x?.keyvault ? [["KEYVAULT", "KEYVAULT"]] : []), ...(run.x?.storage ? [["STORAGE", "STORAGE"]] : [])]} onChange={setType} />
          <label class="fp-check">CISA <select class="fp-input" value={cisa} onChange={(e) => setCisa(e.target.value)} aria-label="CISA indicators">
            <option value="any">any</option><option value="hit">any hit</option><option value="strong">strong</option><option value="medium">medium</option><option value="weak">weak (context)</option>
          </select></label>
          {run.x?.keyvault && <label class="fp-check">Key Vault <select class="fp-input" value={kv} onChange={(e) => setKv(e.target.value)} aria-label="Key Vault" data-testid="kv-filter">
            {KV_FILTERS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select></label>}
          {run.x?.storage && <label class="fp-check">Storage <select class="fp-input" value={st} onChange={(e) => setSt(e.target.value)} aria-label="Storage" data-testid="st-filter">
            {ST_FILTERS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select></label>}
          <span class="fp-class-filter" data-testid="class-filter">
            <label class="fp-check">Intent <select class="fp-input" value={cls.intent} onChange={(e) => setCls({ intent: e.target.value })} aria-label="Class intent">
              <option value="">any</option>{INTENTS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select></label>
            <label class="fp-check">Outcome <select class="fp-input" value={cls.outcome} onChange={(e) => setCls({ outcome: e.target.value })} aria-label="Class outcome">
              <option value="">any</option>{OUTCOMES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select></label>
            {classFilterActive(cls) && <button class="fp-btn sm" type="button" title="Clear the class filter" onClick={() => setFocus((f) => ({ ...f, cls: null }))}>✕ {cls.intent ? intentLabel(cls.intent) : "any intent"} · {cls.outcome ? outcomeLabel(cls.outcome) : "any outcome"}</button>}
          </span>
          <input class="fp-input" type="search" placeholder="Filter identity, session or signal" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 160px" }} aria-label="Filter" />
          <label class="fp-check">risk ≥ <input class="fp-input" type="number" min="0" max="10" value={minRisk} style={{ width: "56px" }} onInput={(e) => setMinRisk(Number(e.target.value) || 0)} /></label>
        </div>
        <DataTable rows={rows} columns={columns} selectedKey={selected} maxHeight={640}
                   onRowClick={(r) => setFocus((f) => ({ ...f, session: r.session_id }))} />
        <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
          {run.x?.cisa && <span data-cisa-run>{cisaRunText(run.x.cisa)}. </span>}
          Thresholds for this run: OUTLIER &lt; {run.thresholds.outlier}, CLUSTER ≥ {run.thresholds.cluster}
          {status.cfg && (run.thresholds.outlier !== status.cfg.outlier_threshold || run.thresholds.cluster !== status.cfg.cluster_threshold) && ` - the baseline's thresholds are ${status.cfg.outlier_threshold} / ${status.cfg.cluster_threshold}; run detection again on Data & baseline to use them.`}
          <FeedLine feed={run.esFeed} block={run.x?.escontext} />
          {esCtx?.cut?.invalid_users ? <span class="fp-small fp-muted" data-testid="es-invalid-users"> ES context: {esCtx.cut.invalid_users} user{esCtx.cut.invalid_users === 1 ? "" : "s"} not looked up (not a user principal name the page can search for).</span> : null}
        </p>
      </Card>
      <Card style={{ position: "sticky", top: "calc(var(--fp-header-h, 49px) + var(--fp-tabs-h, 41px) + 10px)", maxHeight: "calc(100vh - var(--fp-header-h, 49px) - var(--fp-tabs-h, 41px) - 26px)", overflow: "auto" }}>
        {loading && !detail ? <div class="fp-muted">Loading…</div> : (
          <SessionPanel onArchetype={openArchetype} onVault={openVault} onAccount={openAccount} detail={detail} cisaTable={run.x?.cisa?.table} env={env} toast={toast} engine={engine} onShowGraph={showGraph}
                        onOpen={(sid) => setFocus((f) => ({ ...f, session: sid }))} onPattern={openPattern}>
            {detail?.collection === "live" && <SessionCampaign sessionId={detail.doc.session_id} />}
            {detail?.collection === "live" && <ContextPanel {...sessionValues(detail.doc)} esTi={detail.doc.es_ti || []} runScoped />}
          </SessionPanel>
        )}
      </Card>
    </div>
  );
}
