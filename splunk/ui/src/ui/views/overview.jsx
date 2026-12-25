import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Tile, Empty, DataTable, Seg, TypeBadges } from "../components.jsx";
import { Chart, timelineOption, histogramOption, rankedBarsOption, heatmapOption } from "../charts.jsx";
import { fmtNum, fmtScore, fmtTime, fmtWhen } from "../format.js";
import { sigLabel } from "../signals.js";
import { ClassMatrixCard } from "../classify.jsx";
export { sigLabel };

export function OverviewView() {
  const { status, run, openSession, showGraph, setTab, openClass } = useContext(Ctx);
  const [idMetric, setIdMetric] = useState("anomalies");
  const [showTable, setShowTable] = useState(false);

  const derived = useMemo(() => {
    if (!run) return null;
    const byId = new Map();
    for (const r of run.results) {
      let h = byId.get(r.entity);
      // users are named by their UPN; service principals, managed identities and probes by name
      if (!h) { h = { entity: r.entity, name: r.kind === "user" ? r.entity : r.display || r.entity, sessions: 0, anomalies: 0, risk: 0, minNn: 1 }; byId.set(r.entity, h); }
      h.sessions++;
      if (r.types.length) { h.anomalies++; h.risk = Math.max(h.risk, r.risk || 0); }
      h.minNn = Math.min(h.minNn, r.nn_score);
    }
    const hosts = [...byId.values()];
    // host x signal heatmap over hosts with anomalies (top 15 by risk)
    const hot = hosts.filter((h) => h.anomalies).sort((a, b) => b.risk - a.risk || b.anomalies - a.anomalies).slice(0, 15);
    const hotSet = new Set(hot.map((h) => h.entity));
    const kindCount = new Map();
    const cellMap = new Map();
    for (const r of run.results) {
      if (!hotSet.has(r.entity) || !r.types.length) continue;
      for (const k of new Set(r.signal_kinds)) {
        if (k === "new_identity") continue;
        kindCount.set(k, (kindCount.get(k) || 0) + 1);
        const key = `${r.entity}|${k}`;
        cellMap.set(key, (cellMap.get(key) || 0) + 1);
      }
    }
    const kinds = [...kindCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k]) => k);
    const idNames = hot.map((h) => h.entity);
    const cells = [];
    idNames.forEach((h, x) => kinds.forEach((k, y) => { const c = cellMap.get(`${h}|${k}`); if (c) cells.push([x, y, c]); }));
    const clusters = new Map();
    for (const a of run.anomalies) if (a.cluster) {
      if (!clusters.has(a.cluster.id)) clusters.set(a.cluster.id, { ...a.cluster, sessions: [] });
      clusters.get(a.cluster.id).sessions.push(a.session_id);
    }
    return { ids: hosts, heat: { hosts: idNames, labels: hot.map((h) => h.name), kinds: kinds.map(sigLabel), cells }, clusters: [...clusters.values()] };
  }, [run]);

  if (!status.baseline.sessions) {
    return <Empty title="No baseline yet">Start on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>: build a baseline from 30 days of Entra sign-in and audit logs in Splunk. The engine runs on the search head, as entraprint's search commands.</Empty>;
  }
  if (!run) {
    return <Empty title="No detection run yet">The baseline holds {fmtNum(status.baseline.sessions)} sessions. Go to <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button> and analyse recent sign-ins.</Empty>;
  }
  const s = status.run;
  const topIds = [...derived.ids].filter((h) => (idMetric === "anomalies" ? h.anomalies : h.risk))
    .sort((a, b) => (idMetric === "anomalies" ? b.anomalies - a.anomalies || b.risk - a.risk : b.risk - a.risk || b.anomalies - a.anomalies)).slice(0, 12);

  return (
    <div>
      <div class="fp-tiles">
        <Tile label="Sessions analysed" value={fmtNum(s.sessions)} note={`${fmtWhen(s.at)} · ${fmtNum(s.records)} log records`} />
        <Tile label="Anomalous sessions" value={fmtNum(s.anomalies)} note={`${s.sessions ? ((100 * s.anomalies) / s.sessions).toFixed(1) : 0}% of sessions`} />
        <Tile label="OUTLIER" value={fmtNum(s.outliers)} note={`NN similarity < ${s.thresholds.outlier}`} />
        <Tile label="CLUSTER groups" value={fmtNum(s.clusters)} note={`≥ ${status.cfg?.cluster_min_identities ?? 3} identities at ≥ ${s.thresholds.cluster}`} />
        <Tile label="Identities affected" value={fmtNum(s.identities)} note={`of ${fmtNum(derived.ids.length)} active`} />
        <Tile label="Baseline" value={fmtNum(status.baseline.sessions)} note={`${fmtNum(status.baseline.identities)} identity profiles · ${status.baseline.name}`} />
      </div>

      <div class="fp-grid cols-2">
        <Card title="Sessions over time" sub="Each mark is one identity session (sign-ins until 2 hours of quiet), placed by how similar it is to its nearest baseline session. Click a mark to open it."
              actions={<><Seg value={showTable ? "table" : "chart"} options={[["chart", "Chart"], ["table", "Table"]]} onChange={(v) => setShowTable(v === "table")} /></>}>
          {showTable ? (
            <DataTable maxHeight={300} rows={run.results} onRowClick={(r) => openSession(r.session_id)} initialSort={{ key: "nn_score", dir: "asc" }} columns={[
              { key: "start", label: "Start", render: (r) => fmtTime(r.start) },
              { key: "entity", label: "Identity", render: (r) => <span class="fp-mono">{r.display || r.entity}</span> },
              { key: "nn_score", label: "NN sim.", num: true, render: (r) => fmtScore(r.nn_score) },
              { key: "types", label: "Result", render: (r) => <TypeBadges types={r.types} />, sort: (r) => r.types.length },
            ]} />
          ) : (
            <Chart height={300} label="Scatter of session similarity over time" option={timelineOption({ results: run.results, thresholds: s.thresholds })}
                   onClick={(p) => p.data?.session_id && openSession(p.data.session_id)} />
          )}
        </Card>
        <Card title="Similarity to the baseline" sub="Nearest-neighbour cosine similarity of every analysed session. The long left tail is what OUTLIER detection looks at.">
          <Chart height={300} label="Histogram of nearest-neighbour similarity" option={histogramOption({ hist: run.score_hist, thresholds: { outlier: s.thresholds.outlier }, logY: true })} />
        </Card>
      </div>

      <div class="fp-grid cols-2" style={{ marginTop: "14px" }}>
        <Card title="Identities to look at" sub="Click a bar to open the identity in the graph."
              actions={<Seg value={idMetric} options={[["anomalies", "By anomalies"], ["risk", "By max risk"]]} onChange={setIdMetric} />}>
          {topIds.length ? (
            <Chart height={Math.max(160, 26 * topIds.length + 40)} label="Identities ranked"
                   option={rankedBarsOption({ items: topIds.map((h) => ({ label: h.name, id: h.entity, value: idMetric === "anomalies" ? h.anomalies : h.risk })),
                                              valueName: idMetric === "anomalies" ? "anomalous sessions" : "max risk score" })}
                   onClick={(p) => p.data?.id && showGraph(p.data.id)} />
          ) : <div class="fp-muted">No anomalous identities in this run.</div>}
        </Card>
        <Card title="What made them stand out" sub="Key signals in anomalous sessions, per identity (sessions with the signal).">
          {derived.heat.cells.length ? (
            <Chart height={Math.max(220, 26 * derived.heat.kinds.length + 120)} label="Heatmap of key signals by identity" option={heatmapOption(derived.heat)}
                   onClick={(p) => p.value && showGraph(derived.heat.hosts[p.value[0]])} />
          ) : <div class="fp-muted">No key signals among anomalies.</div>}
        </Card>
      </div>

      {(run.x?.classes || run.results.some((r) => r.class)) && <ClassMatrixCard run={run} onPick={openClass} style={{ marginTop: "14px" }} />}

      {derived.clusters.length > 0 && (
        <Card title="CLUSTER groups" sub="Near-identical sessions from different identities - typical of a password spray, a phishing kit or one operator replaying the same playbook." style={{ marginTop: "14px" }}>
          <DataTable rowKey={(c) => c.id} rows={derived.clusters} maxHeight={260} onRowClick={(c) => openSession(c.sessions[0])} columns={[
            { key: "id", label: "Cluster" },
            { key: "identities", label: "Identities", render: (c) => <span class="fp-mono">{c.identities.join(", ")}</span>, sort: (c) => c.identities.length },
            { key: "size", label: "Sessions", num: true },
            { key: "min_similarity", label: "Similarity", num: true, render: (c) => `${c.min_similarity} – ${c.max_similarity}` },
          ]} />
        </Card>
      )}
    </div>
  );
}
