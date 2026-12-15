// Inspector for the baseline's vector store on the search head: what is stored, how
// sparse it is, query-by-example with metadata filters and threshold tuning.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Tile, DataTable, Seg, useAsync } from "../components.jsx";
import { Chart, histogramOption, simpleBarsOption, themeVars } from "../charts.jsx";
import { fmtNum, fmtBytes, fmtScore, fmtTime, fmtWhen } from "../format.js";

function nnzHist(pairs) {
  if (!pairs?.length) return { lo: 0, hi: 1, counts: [] };
  const lo = pairs[0][0], hi = pairs[pairs.length - 1][0] + 1;
  const counts = new Array(hi - lo).fill(0);
  for (const [n, c] of pairs) counts[n - lo] = c;
  return { lo, hi, counts };
}

function QueryConsole() {
  const { engine, run, toast, openSession } = useContext(Ctx);
  const suggestions = useMemo(() => (run ? run.anomalies.slice(0, 50).map((a) => a.session_id) : []), [run]);
  const [form, setForm] = useState({ sessionId: suggestions[0] || "", collection: "baseline", k: 10, filter: "none", entity: "", minScore: "", after: "", before: "" });
  const [res, setRes] = useState(null);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));
  const go = async (e) => {
    e?.preventDefault();
    if (!form.sessionId) { toast("Enter a session id (identity@YYYYMMDDTHHMMSSZ)", "warn"); return; }
    const sid = form.sessionId.trim();
    const entity = form.entity || sid.slice(0, sid.lastIndexOf("@"));
    const toEpoch = (v) => (v ? Date.parse(`${v}Z`) / 1000 : undefined);
    try {
      setRes(await engine.call("query", {
        sessionId: sid, collection: form.collection, k: Number(form.k) || 10,
        scope: form.filter === "none" ? "any" : form.filter, entity: form.filter === "none" ? undefined : entity,
        minScore: form.minScore === "" ? undefined : Number(form.minScore), after: toEpoch(form.after), before: toEpoch(form.before),
      }));
    } catch (err) { toast(err.message, "error"); }
  };
  return (
    <Card title="Query by example" sub="Take a session's vector (from the last run or the baseline) and search for its nearest neighbours, optionally filtered by identity and time. Exact cosine search over the sparse inverted index - no approximation. Baseline searches run on the search head.">
      <form onSubmit={go}>
        <div class="fp-row">
          <label class="fp-field" style={{ flex: "2 1 260px" }}>Session id
            <input class="fp-mono" list="fp-sid-list" value={form.sessionId} onInput={set("sessionId")} placeholder="user@contoso.com@20250101T101500Z" />
            <datalist id="fp-sid-list">{suggestions.map((s) => <option key={s} value={s} />)}</datalist>
          </label>
          <label class="fp-field">Search in<select value={form.collection} onChange={set("collection")}><option value="baseline">baseline</option><option value="live">last run</option></select></label>
          <label class="fp-field">k<input type="number" min="1" max="500" value={form.k} onInput={set("k")} style={{ width: "70px" }} /></label>
          <label class="fp-field">Identity filter<select value={form.filter} onChange={set("filter")}><option value="none">any identity</option><option value="only">only identity</option><option value="exclude">other identities</option></select></label>
          {form.filter !== "none" && <label class="fp-field">Identity<input value={form.entity} onInput={set("entity")} placeholder="(session's identity)" style={{ width: "200px" }} /></label>}
        </div>
        <div class="fp-row">
          <label class="fp-field">Min similarity<input type="number" step="0.01" min="-1" max="1" value={form.minScore} onInput={set("minScore")} style={{ width: "90px" }} /></label>
          <label class="fp-field">After (UTC)<input type="datetime-local" value={form.after} onInput={set("after")} /></label>
          <label class="fp-field">Before (UTC)<input type="datetime-local" value={form.before} onInput={set("before")} /></label>
          <button class="fp-btn primary" type="submit" style={{ alignSelf: "flex-end" }}>Search</button>
        </div>
      </form>
      {res && (
        <div style={{ marginTop: "10px" }}>
          <div class="fp-small fp-muted" style={{ marginBottom: "6px" }}>{res.hits.length} hits from {fmtNum(res.searched)} vectors in {res.ms < 0.1 ? "< 0.1" : res.ms.toFixed(1)} ms · query vector has {res.query.nnz} non-zero dimensions</div>
          <DataTable rows={res.hits} rowKey={(h) => h.meta.session_id} maxHeight={360} onRowClick={(h) => form.collection === "live" && openSession(h.meta.session_id)} columns={[
            { key: "score", label: "Similarity", num: true, render: (h) => <><span class="fp-scorebar" style={{ width: `${Math.max(2, h.score * 50)}px` }} />{fmtScore(h.score)}</> },
            { key: "session", label: "Session", sort: (h) => h.meta.session_id, render: (h) => <span class="fp-mono">{h.meta.session_id}</span> },
            { key: "start", label: "Start", sort: (h) => h.meta.start, render: (h) => fmtTime(h.meta.start) },
            { key: "text", label: "Fingerprint", sort: (h) => h.text || "", render: (h) => <span class="fp-small fp-muted" style={{ display: "block", maxWidth: "520px", maxHeight: "3em", overflow: "hidden" }}>{h.text}</span> },
          ]} />
        </div>
      )}
    </Card>
  );
}

function TuneCard() {
  const { status, runOp, engine, refresh, toast, theme } = useContext(Ctx);
  const t = status.tune;
  const cfg = status.cfg || {};
  const [params, setParams] = useState({ outlierPct: t?.params?.outlierPct ?? 0.5, margin: t?.params?.margin ?? 0.02 });
  const set = (k) => (e) => setParams((p) => ({ ...p, [k]: Number(e.target.value) }));
  const opts = useMemo(() => (t ? {
    loo: histogramOption({ hist: t.loo_hist, thresholds: { outlier: cfg.outlier_threshold }, logY: true, xName: "Leave-one-out NN similarity (baseline vs rest of baseline)" }),
    cross: histogramOption({ hist: t.cross_hist, thresholds: { cluster: cfg.cluster_threshold }, logY: true, xName: "Best similarity to another identity's session", color: themeVars().s3 }),
  } : null), [t, cfg.outlier_threshold, cfg.cluster_threshold, theme]);
  return (
    <Card title="Threshold tuning" sub="Each baseline session is removed in turn and searched against the rest. OUTLIER threshold = a low percentile of those scores minus a margin. Cross-identity similarity is shown for reference: every tenant has near-identical sessions on different identities (service principals on a schedule, users of the same apps), so it cannot set the CLUSTER threshold (clusters also need key signals and no near-exact baseline match). Runs on the search head.">
      <div class="fp-row">
        <label class="fp-field">Outlier percentile<input type="number" step="0.1" min="0" max="50" value={params.outlierPct} onInput={set("outlierPct")} /></label>
        <label class="fp-field">Margin<input type="number" step="0.01" min="0" max="0.5" value={params.margin} onInput={set("margin")} /></label>
        <button class="fp-btn" type="button" style={{ alignSelf: "flex-end" }} disabled={status.baseline.sessions < 10} onClick={() => runOp("tune", params).catch(() => {})}>Run tuning</button>
        {t && <button class="fp-btn primary" type="button" style={{ alignSelf: "flex-end" }} onClick={async () => {
          try { await runOp("setConfig", { cfg: { outlier_threshold: t.suggested_outlier_threshold } }); toast("Saved to the baseline: the scheduled alert and the next run use it"); } catch { /* toast shown */ }
        }} title="Writes the threshold into the baseline on the search head (needs admin_all_objects)">Apply to the baseline</button>}
      </div>
      {t ? <>
        <p class="fp-small" style={{ margin: "10px 0 0" }}>
          Tuned {fmtWhen(t.at)} on {fmtNum(t.sampled ?? t.baseline_sessions)} of {fmtNum(t.baseline_sessions)} sessions. Suggested OUTLIER <b>{t.suggested_outlier_threshold}</b> (current {cfg.outlier_threshold});
          CLUSTER stays at {cfg.cluster_threshold}.
        </p>
        <div class="fp-grid cols-2" style={{ marginTop: "8px" }}>
          <Chart height={240} option={opts.loo} label="Histogram of leave-one-out similarity" />
          <Chart height={240} option={opts.cross} label="Histogram of cross-identity similarity" />
        </div>
      </> : <p class="fp-muted fp-small" style={{ marginTop: "10px" }}>Not tuned yet.</p>}
    </Card>
  );
}

export function VectorDbView() {
  const { engine, status, run, theme } = useContext(Ctx);
  const [coll, setColl] = useState("baseline");
  const st = useAsync(() => engine.call("vdbStats"), [status.baseline.built_at, run?.at]);
  const s = st.data?.[coll];
  const charts = useMemo(() => (s ? {
    nnz: simpleBarsOption({ hist: nnzHist(s.nnz_histogram), xName: "non-zero dimensions per vector", yName: "vectors" }),
    post: simpleBarsOption({ hist: s.posting_hist, xName: "posting-list length (vectors per dimension)", yName: "dimensions", logX: true }),
  } : null), [s, theme]);
  const b = status.baseline;

  return (
    <div class="fp-steps">
      <Card title="Vector store" sub="entraprint's sparse vector store: one hashed fingerprint vector per baseline session, an inverted index, exact cosine search with identity and time filters. It is saved on the search head with the identity profiles and thresholds, and the scheduled alert reads the same files. Nothing is stored in this browser."
            actions={<Seg value={coll} options={[["baseline", "Baseline"], ["live", "Last run"]]} onChange={setColl} />}>
        {st.data && s ? <>
          <div class="fp-tiles">
            <Tile label="Vectors" value={fmtNum(s.rows)} note={`${fmtNum(s.entities)} identities`} />
            <Tile label="Dimensions" value={fmtNum(s.dim)} note={`${fmtNum(s.dims_used)} in use`} />
            <Tile label="Non-zeros / vector" value={fmtNum(s.avg_nnz, 1)} note={`min ${s.min_nnz} · max ${s.max_nnz} · density ${(100 * s.density).toFixed(2)}%`} />
            <Tile label="Vector bytes" value={fmtBytes(s.vector_bytes)} note={`dense would be ${fmtBytes(s.dense_equivalent_bytes)}`} />
            <Tile label="Longest posting list" value={fmtNum(s.longest_posting)} note="vectors sharing one dimension" />
            <Tile label="Saved" value={coll === "baseline" ? fmtWhen(b.built_at) : "page memory"} note={coll === "baseline" ? `embedder ${b.embedder || "–"}` : "the last run"} />
          </div>
          {s.rows > 0 && <div class="fp-grid cols-2">
            <Chart height={220} option={charts.nnz} label="Histogram of non-zeros per vector" />
            <Chart height={220} option={charts.post} label="Histogram of posting-list lengths" />
          </div>}
          {coll === "baseline" && st.data.files && <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
            On the search head in <span class="fp-mono">{st.data.path}</span>: {Object.entries(st.data.files).map(([f, n]) => `${f} ${fmtBytes(n)}`).join(" · ")}</p>}
        </> : <div class="fp-muted">{st.error ? st.error.message : st.data ? (coll === "live" ? "No detection run yet." : "No baseline yet.") : "Loading…"}</div>}
      </Card>

      <QueryConsole />
      <TuneCard />

      <Card title="Baselines on the search head" sub="Each named baseline is a folder under $SPLUNK_HOME/var/lib/entraprint/. The page reads the one chosen in Settings; the scheduled searches use baseline=default.">
        <DataTable rowKey={(r) => r.name} rows={status.baselines || []} maxHeight={240} columns={[
          { key: "name", label: "Baseline", render: (r) => <span class="fp-mono">{r.name}{r.name === b.name ? " (in use)" : ""}</span> },
          { key: "sessions", label: "Sessions", num: true, render: (r) => fmtNum(r.sessions) },
          { key: "identities", label: "Identities", num: true, render: (r) => fmtNum(r.identities) },
          { key: "saved", label: "Saved", render: (r) => fmtWhen(r.saved * 1000) },
        ]} />
      </Card>
    </div>
  );
}
