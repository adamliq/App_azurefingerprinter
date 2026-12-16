// Identity -> session -> IP / application graph (sigma.js 4 / WebGL2), from fortiprint's
// network graph. Layout is computed on the page from the last detection run.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import Graph from "graphology";
import Sigma from "sigma";
import { sdfCircle, sdfDiamond, sdfTriangle, sdfSquare } from "sigma/rendering";
import { Ctx } from "../app.jsx";
import { Card, Empty, Seg, TypeBadges } from "../components.jsx";
import { themeVars, kindOf } from "../charts.jsx";
import { fmtNum, fmtScore } from "../format.js";
import { sigLabel } from "../signals.js";

const SHAPE = { normal: "circle", OUTLIER: "diamond", CLUSTER: "triangle" };

function toGraphology(data, t) {
  const g = new Graph({ type: "undirected", multi: false });
  const seriesColor = { normal: t.s1, OUTLIER: t.s2, CLUSTER: t.s3 };
  for (const n of data.nodes) {
    const [x, y] = data.pos[n.key] || [0, 0];
    let attrs;
    if (n.kind === "identity") {
      attrs = { size: n.anomalous ? 8 : 7, color: t.host, shape: "square", label: n.label, forceLabel: true, z: 3 };
    } else if (n.kind === "session") {
      const k = kindOf(n.types);
      attrs = { size: k === "normal" ? 4 : 7, color: seriesColor[k], shape: SHAPE[k], label: k === "normal" ? n.label : `${k} ${n.label}`, forceLabel: false, z: k === "normal" ? 1 : 4 }; // shown on hover, pin or zoom: forced, they pile up
    } else {
      attrs = { size: Math.min(6, 2 + Math.log2(1 + n.fanIn)), color: n.kind === "app" ? t.peerInt : t.peerExt, shape: n.kind === "app" ? "square" : "circle", label: n.label, forceLabel: false, z: 0 };
    }
    g.addNode(n.key, { ...attrs, x, y, data: n });
  }
  const edgeColor = { owns: t.axis, flow: t.grid, similar: t.s3 };
  for (const e of data.edges) {
    if (!g.hasNode(e.source) || !g.hasNode(e.target) || g.hasEdge(e.source, e.target)) continue;
    const size = e.kind === "similar" ? 1.6 : e.kind === "owns" ? 0.8 : Math.min(3, 0.4 + (e.weight || 1) * 0.5);
    g.addEdge(e.source, e.target, { size, color: e.kind === "flow" && e.data?.failed ? t.serious : edgeColor[e.kind], kind: e.kind, data: e });
  }
  return g;
}

function NodeInfo({ graph, node, onOpen, onEntity, onClose }) {
  if (!node || !graph.hasNode(node)) return null;
  const a = graph.getNodeAttributes(node).data;
  const links = graph.edges(node).map((e) => ({ e: graph.getEdgeAttributes(e), other: graph.opposite(node, e) }))
    .filter((x) => x.e.kind !== "owns" || a.kind !== "session")
    .sort((x, y) => (y.e.data.signIns || 0) - (x.e.data.signIns || 0)).slice(0, 25);
  return (
    <div class="fp-graph-info" role="dialog" aria-label="Node details">
      <div class="fp-card-head"><b class="fp-mono" style={{ wordBreak: "break-all" }}>{a.kind === "session" ? a.session_id : a.label}</b><button class="fp-iconbtn" type="button" onClick={onClose} aria-label="Close">✕</button></div>
      <dl class="fp-kv" style={{ marginTop: "6px" }}>
        <dt>Kind</dt><dd>{a.kind === "ip" ? "IP address" : a.kind === "app" ? "application / resource" : a.kind}</dd>
        {a.kind === "identity" && <><dt>Identity</dt><dd class="fp-mono">{a.entity}</dd><dt>Sessions shown</dt><dd>{a.sessions}</dd><dt>Anomalous</dt><dd>{a.anomalous ? "yes" : "no"}</dd></>}
        {a.kind === "session" && <>
          <dt>Identity</dt><dd>{a.display || a.entity}</dd>
          <dt>Result</dt><dd><TypeBadges types={a.types} /></dd>
          <dt>NN similarity</dt><dd>{fmtScore(a.nn_score)}</dd>
          <dt>Sign-ins</dt><dd>{fmtNum(a.signIns)}</dd>
          {a.cluster && <><dt>Cluster</dt><dd>{a.cluster}</dd></>}
          {a.signals?.length > 0 && <><dt>Signals</dt><dd>{a.signals.filter((s) => s !== "new_identity").map(sigLabel).join(", ") || "–"}</dd></>}
        </>}
        {a.kind === "ip" && <>
          {a.location && <><dt>Location</dt><dd>{a.location}</dd></>}
          {a.asn ? <><dt>Network</dt><dd>AS{a.asn}</dd></> : null}
          <dt>Sessions here</dt><dd>{a.fanIn} from {a.identities} identit{a.identities === 1 ? "y" : "ies"}</dd>
        </>}
        {a.kind === "app" && <><dt>Sessions here</dt><dd>{a.fanIn} from {a.identities} identit{a.identities === 1 ? "y" : "ies"}</dd></>}
      </dl>
      <div class="fp-row" style={{ margin: "8px 0" }}>
        {a.kind === "session" && <button class="fp-btn sm primary" type="button" onClick={() => onOpen(a.session_id)}>Open session</button>}
        {(a.kind === "identity" || a.kind === "session") && <button class="fp-btn sm" type="button" onClick={() => onEntity(a.entity)}>Only this identity</button>}
      </div>
      {links.length > 0 && <>
        <div class="fp-small" style={{ fontWeight: 600 }}>Connections ({graph.degree(node)})</div>
        <table class="fp-table" style={{ marginTop: "4px" }}>
          <tbody>{links.map(({ e, other }) => {
            const o = graph.getNodeAttributes(other).data;
            return (
              <tr key={other}>
                <td class="fp-mono" style={{ wordBreak: "break-all" }}>{o.kind === "session" ? o.session_id : o.label}</td>
                <td class="num">{e.kind === "flow" ? `${fmtNum(e.data.signIns)} sign-ins${e.data.failed ? `, ${e.data.failed} failed` : ""}` : e.kind === "similar" ? "similar" : ""}</td>
                <td class="fp-small fp-muted">{e.kind === "flow" ? e.data.via.slice(0, 3).join(", ") : ""}</td>
              </tr>
            );
          })}</tbody>
        </table>
      </>}
    </div>
  );
}

export function GraphView() {
  const { run, runOp, focus, setFocus, openSession, toast, setTab, theme } = useContext(Ctx);
  const [scope, setScope] = useState(focus.graphEntity ? "entity" : "anomalies");
  const [entity, setEntity] = useState(focus.graphEntity || "");
  const [layout, setLayout] = useState("force");
  const [maxSessions, setMaxSessions] = useState(1500);
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(null);
  const [search, setSearch] = useState("");
  const [glError, setGlError] = useState(null);
  const container = useRef(null);
  const sigma = useRef(null);
  const graphRef = useRef(null);
  const selectedRef = useRef(null);
  const highlightRef = useRef(null);

  const identities = useMemo(() => {
    if (!run) return [];
    const m = new Map();
    for (const r of run.results) { const h = m.get(r.entity) || { entity: r.entity, display: r.display, anomalies: 0 }; if (r.types.length) h.anomalies++; m.set(r.entity, h); }
    return [...m.values()].sort((a, b) => b.anomalies - a.anomalies || (a.entity < b.entity ? -1 : 1));
  }, [run]);

  const draw = async (opts = {}) => {
    const sc = opts.scope ?? scope, en = opts.entity ?? entity;
    if (sc === "entity" && !en) { toast("Pick an identity first", "warn"); return; }
    try {
      const d = await runOp("graph", { scope: sc, entity: en, layout: opts.layout ?? layout, maxSessions }, { refreshAfter: false });
      setSelected(null);
      setData(d);
      if (d.dropped) toast(`Showing ${fmtNum(d.sessions)} sessions; ${fmtNum(d.dropped)} more were left out (raise the limit or narrow the scope)`, "warn");
    } catch { /* toast already shown */ }
  };

  // follow "show host in graph" requests from other views
  useEffect(() => {
    if (!run) return;
    if (focus.graphEntity) { setScope("entity"); setEntity(focus.graphEntity); draw({ scope: "entity", entity: focus.graphEntity }); setFocus((f) => ({ ...f, graphEntity: null })); }
    else if (!data) draw();
  }, [run?.at, focus.graphEntity]);

  // (re)build the sigma renderer whenever the data or the theme changes
  useEffect(() => {
    if (!data || !container.current) return;
    const t = themeVars();
    const g = toGraphology(data, t);
    graphRef.current = g;
    let s;
    try {
      s = new Sigma(g, container.current, {
        primitives: { nodes: { shapes: [sdfCircle(), sdfSquare(), sdfDiamond(), sdfTriangle()] } },
        styles: {
          nodes: {
            x: { attribute: "x" }, y: { attribute: "y" },
            shape: { attribute: "shape", defaultValue: "circle" },
            size: (a, st) => (st.isHovered ? a.size * 1.35 : a.size),
            color: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.grid : a.color),
            zIndex: { attribute: "z", defaultValue: 0 },
            label: { attribute: "label" },
            labelColor: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.text2 : t.text),
            labelSize: 11,
            labelVisibility: (a, st, gs) => (st.isHovered || st.isHighlighted ? "visible" : gs.hasHighlighted ? "hidden" : a.forceLabel ? "visible" : "auto"),
            backdropVisibility: (a, st) => (st.isHovered ? "visible" : "hidden"),
            backdropColor: t.surface,
            visibility: (a, st) => (st.isHidden ? "hidden" : "visible"),
            depth: (a, st) => (st.isHovered || st.isHighlighted ? "topNodes" : "nodes"),
            cursor: "pointer",
          },
          edges: {
            size: { attribute: "size", defaultValue: 1 },
            color: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.grid : a.color),
            opacity: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? 0.25 : a.kind === "flow" ? 0.8 : 1),
            depth: (a, st) => (st.isHighlighted ? "topEdges" : "edges"),
          },
        },
        settings: { gestureTarget: "graph", itemSizesReference: "screen", labelRenderedSizeThreshold: 7, labelDensity: 0.6, hideEdgesOnMove: g.size > 8000, zIndex: true, stagePadding: 24 },
      });
    } catch (e) {
      setGlError(e.message || String(e));
      return;
    }
    setGlError(null);
    sigma.current = s;
    const highlight = (node) => {
      s.setNodesState(g.nodes(), { isHighlighted: false });
      s.setEdgesState(g.edges(), { isHighlighted: false });
      if (node) {
        s.setNodesState([node, ...g.neighbors(node)], { isHighlighted: true });
        s.setEdgesState(g.edges(node), { isHighlighted: true });
      }
      s.setGraphState({ hasHighlighted: !!node });
    };
    s.on("enterNode", ({ node }) => { if (!selectedRef.current) highlight(node); });
    s.on("leaveNode", () => { if (!selectedRef.current) highlight(null); });
    s.on("clickNode", ({ node }) => { selectedRef.current = node; setSelected(node); highlight(node); });
    s.on("doubleClickNode", ({ node }) => { const d = g.getNodeAttribute(node, "data"); if (d.kind === "session") openSession(d.session_id); });
    s.on("clickStage", () => { selectedRef.current = null; setSelected(null); highlight(null); });
    highlightRef.current = highlight;
    return () => { s.kill(); sigma.current = null; };
  }, [data, theme]);

  const findNode = (text) => {
    const g = graphRef.current, s = sigma.current;
    if (!g || !s || !text) return;
    const needle = text.trim().toLowerCase();
    const hit = g.findNode((k, a) => a.label?.toLowerCase() === needle || k.toLowerCase().endsWith(needle))
      || g.findNode((k, a) => a.label?.toLowerCase().includes(needle) || k.toLowerCase().includes(needle));
    if (!hit) { toast(`No node matches "${text}"`, "warn"); return; }
    selectedRef.current = hit; setSelected(hit); highlightRef.current?.(hit);
    const d = s.getNodeDisplayData(hit);
    if (d) s.getCamera().animate({ x: d.x, y: d.y, ratio: 0.25 }, { duration: 500 });
  };

  if (!run) return <Empty title="No detection run yet">The graph shows the last detection run. Analyse sign-ins on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;

  const counts = data ? data.nodes.reduce((m, n) => { m[n.kind] = (m[n.kind] || 0) + 1; return m; }, {}) : {};
  return (
    <Card title="Identity graph" sub="Identities (dark squares) own sessions; sessions connect to the IP addresses they signed in from (circles) and the applications and resources they used (light squares); red links carry failed sign-ins. OUTLIER sessions are diamonds, CLUSTER sessions triangles, joined to their look-alikes on other identities. Hover to trace, click to pin, double-click a session to open it. Scroll zooms inside the graph.">
      <div class="fp-row" style={{ marginBottom: "10px" }}>
        <Seg value={scope} options={[["anomalies", "Anomalous identities"], ["all", "All identities"], ["entity", "One identity"]]} onChange={(v) => { setScope(v); if (v !== "entity") draw({ scope: v }); else if (entity) draw({ scope: v }); }} />
        {scope === "entity" && (
          <select class="fp-input" value={entity} aria-label="Identity" onChange={(e) => { setEntity(e.target.value); draw({ scope: "entity", entity: e.target.value }); }}>
            <option value="">Pick an identity…</option>
            {identities.map((h) => <option key={h.entity} value={h.entity}>{h.display && h.display !== h.entity ? `${h.display} (${h.entity})` : h.entity}{h.anomalies ? ` (${h.anomalies} anomalous)` : ""}</option>)}
          </select>
        )}
        <Seg value={layout} options={[["force", "Force"], ["columns", "Columns"]]} onChange={(v) => { setLayout(v); draw({ layout: v }); }} />
        <label class="fp-check">max sessions <input class="fp-input" type="number" min="50" max="20000" step="50" value={maxSessions} style={{ width: "80px" }} onChange={(e) => setMaxSessions(Number(e.target.value) || 1500)} /></label>
        <button class="fp-btn sm" type="button" onClick={() => draw()}>Redraw</button>
        <span style={{ flex: 1 }} />
        <form onSubmit={(e) => { e.preventDefault(); findNode(search); }} class="fp-row">
          <input class="fp-input" type="search" placeholder="Find IP, app, identity or session" value={search} onInput={(e) => setSearch(e.target.value)} aria-label="Find node" />
          <button class="fp-btn sm" type="submit">Find</button>
        </form>
        <button class="fp-btn sm" type="button" onClick={() => sigma.current?.getCamera().animatedReset()}>Fit</button>
      </div>
      <div class="fp-graph" ref={container}>
        {glError && <div class="fp-empty"><h2>The graph needs WebGL2</h2>{glError}</div>}
        {!data && !glError && <div class="fp-empty">Laying out…</div>}
        {graphRef.current && selected && <NodeInfo graph={graphRef.current} node={selected} onOpen={openSession}
          onClose={() => { selectedRef.current = null; setSelected(null); highlightRef.current?.(null); }}
          onEntity={(h) => { setScope("entity"); setEntity(h); draw({ scope: "entity", entity: h }); }} />}
      </div>
      <div class="fp-row" style={{ justifyContent: "space-between", marginTop: "8px" }}>
        <div class="fp-legend">
          <span class="k"><span class="sw sq" style={{ background: "var(--host-node)" }} />Identity</span>
          <span class="k"><span class="sw" style={{ background: "var(--series-1)" }} />Normal session</span>
          <span class="k"><span class="sw diamond" style={{ background: "var(--series-2)" }} />OUTLIER session</span>
          <span class="k"><span class="sw" style={{ background: "var(--series-3)", borderRadius: 0, clipPath: "polygon(50% 0, 100% 100%, 0 100%)" }} />CLUSTER session</span>
          <span class="k"><span class="sw sq" style={{ background: "var(--peer-int)", width: "8px", height: "8px" }} />Application / resource</span>
          <span class="k"><span class="sw" style={{ background: "var(--peer-ext)", width: "8px", height: "8px" }} />IP address</span>
          <span class="k"><span class="sw line" style={{ background: "var(--serious)" }} />Failed sign-ins</span>
          <span class="k"><span class="sw line" style={{ background: "var(--series-3)" }} />Same cluster</span>
        </div>
        {data && <span class="fp-small fp-muted">{fmtNum(counts.identity || 0)} identities · {fmtNum(counts.session || 0)} sessions · {fmtNum(counts.ip || 0)} IPs · {fmtNum(counts.app || 0)} apps · {fmtNum(data.edges.length)} edges</span>}
      </div>
    </Card>
  );
}
