// Identity -> session -> IP / application graph (sigma.js 4 / WebGL2), from fortiprint's
// network graph. Layout is computed on the page from the last detection run.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import Graph from "graphology";
import Sigma from "sigma";
import { sdfCircle, sdfDiamond, sdfTriangle, sdfSquare } from "sigma/rendering";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, Seg, TypeBadges, Verdict } from "../components.jsx";
import { themeVars, kindOf } from "../charts.jsx";
import { fmtNum, fmtScore, fmtWhen, download } from "../format.js";
import { graphCanvas, canvasBlob, maxScale } from "../graphExport.js";
import { sigLabel } from "../signals.js";
import { ANY_CAMPAIGN, NO_FILTER, filterIsEmpty, structFilter, activeCount, PRESETS, presetActive, applyPreset, filterCounts, scopeSessions,
  graphMatch, hideCounts, statusText, nodeRows, linkRows, NODE_COLS, LINK_COLS, toCsv, sortRows, dimsSomething } from "../../app/graph.js";
import { toLocalInput, fromLocalInput } from "./data.jsx";
import { INTENTS, intentLabel } from "../../app/classify.js";

const BASE_KINDS = [["user", "users"], ["sp", "service principals"], ["mi", "managed identities"], ["probe", "probes"]];
// Azure Storage callers without an Entra identity (storage.py): offered only when the scope has some
const ST_KINDS = [["cred", "storage credentials"], ["anon", "anonymous storage"]];

const VERDICTS = [["likely_malicious", "likely malicious"], ["suspicious", "suspicious"], ["benign", "benign"]];
const cnt = (n) => ` (${fmtNum(n || 0)})`;

/** Is WebGL2 there (the graph canvas needs it; the Table view does not)? Probed once: browsers cap live WebGL contexts, so the probe's is released. */
let gl2 = null;
export function hasWebGL2() {
  if (gl2 === null) {
    try {
      const gl = document.createElement("canvas").getContext("webgl2");
      gl2 = !!gl;
      gl?.getExtension("WEBGL_lose_context")?.loseContext();
    } catch { gl2 = false; }
  }
  return gl2;
}
/** Forced colours (Windows high contrast): the canvas cannot follow them, so the Table view opens first. */
export const forcedColors = () => { try { return matchMedia("(forced-colors: active)").matches; } catch { return false; } };

/** The graph's filters: which sessions to draw (or highlight), and which IP / app nodes. c: per-option counts over the scope. */
function GraphFilters({ f, set, c, onClear, kv = true, st = false }) {
  const KINDS = [...BASE_KINDS, ...ST_KINDS.filter(([k]) => c.kinds[k] || (f.kinds || []).includes(k))];
  const kinds = new Set(f.kinds);
  // no kind ticked off means all kinds; ticking all back on is "all" again
  const shown = (k) => !kinds.size || kinds.has(k);
  const toggleKind = (k) => {
    const next = KINDS.map(([x]) => x).filter((x) => (x === k ? !shown(x) : shown(x)));
    set({ kinds: next.length === KINDS.length || !next.length ? [] : next });
  };
  const verdicts = new Set(f.verdicts);
  const vShown = (v) => !verdicts.size || verdicts.has(v);
  const toggleVerdict = (v) => {
    const next = VERDICTS.map(([x]) => x).filter((x) => (x === v ? !vShown(x) : vShown(x)));
    set({ verdicts: next.length === VERDICTS.length || !next.length ? [] : next });
  };
  const [text, setText] = useState(f.text);
  useEffect(() => setText(f.text), [f.text]);
  return (
    <div class="fp-graph-filters" id="fp-graph-filters" role="group" aria-label="Graph filters">
      {f.campaign && <div class="fp-row" data-testid="graph-campaign-filter">
        <span class="fp-small">{f.campaign === ANY_CAMPAIGN ? <>Members of any campaign only{cnt(c.campaigns || 0)}</> : <>Members of campaign <b class="fp-mono">{f.campaign}</b> only</>}</span>
        <button class="fp-btn sm" type="button" onClick={() => set({ campaign: "" })}>Clear campaign</button>
      </div>}
      <div class="fp-row">
        <label class="fp-field">Sessions
          <select class="fp-input" aria-label="Sessions" value={f.type} onChange={(e) => set({ type: e.target.value })}>
            <option value="any">all in scope{cnt(c.type.any)}</option><option value="anomalous">anomalous only{cnt(c.type.anomalous)}</option>
            <option value="OUTLIER">OUTLIER{cnt(c.type.OUTLIER)}</option><option value="CLUSTER">CLUSTER{cnt(c.type.CLUSTER)}</option><option value="normal">normal only{cnt(c.type.normal)}</option>
          </select>
        </label>
        <label class="fp-field">Min risk
          <input class="fp-input" type="number" min="0" max="10" step="1" value={f.minRisk} style={{ width: "64px" }} onInput={(e) => set({ minRisk: Math.max(0, Math.min(10, Number(e.target.value) || 0)) })} />
        </label>
        <label class="fp-field">Intent
          <select class="fp-input" aria-label="Intent" data-testid="graph-intent" value={f.intent || ""} onChange={(e) => set({ intent: e.target.value })}>
            <option value="">any</option>
            {INTENTS.map(([k, l]) => <option key={k} value={k}>{l}{cnt(c.intents?.[k])}</option>)}
          </select>
        </label>
        <label class="fp-field">Signal
          <select class="fp-input" value={f.signal} onChange={(e) => set({ signal: e.target.value })} style={{ maxWidth: "220px" }}>
            <option value="">any</option>
            {c.signals.map(([k, n]) => <option key={k} value={k}>{sigLabel(k)} ({fmtNum(n)})</option>)}
          </select>
        </label>
        <label class="fp-field" title="A whole IP address matches that address only; anything else (192.0.2., Graph, AS64500) matches as part of an IP, app, identity, location or network">Contains (IP, app, identity, location, AS…)
          <input class="fp-input" type="search" value={text} placeholder="e.g. 192.0.2. or Graph" style={{ width: "220px" }}
            onInput={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") set({ text }); }} onBlur={() => set({ text })} />
        </label>
        {(c.archetypes?.length > 0 || f.archetype) && <label class="fp-field">Archetype
          <select class="fp-input" aria-label="Archetype" value={f.archetype || ""} onChange={(e) => set({ archetype: e.target.value })} style={{ maxWidth: "220px" }}>
            <option value="">any</option>
            {f.archetype && !(c.archetypes || []).some((x) => x[0] === f.archetype) && <option value={f.archetype}>{f.archetype}</option>}
            {(c.archetypes || []).map(([id, label, n, em]) => <option key={id} value={id}>{id}{em ? " (emerging)" : ""} {label} ({fmtNum(n)})</option>)}
          </select>
        </label>}
        <label class="fp-field">Started from
          <input class="fp-input" type="datetime-local" value={f.from != null ? toLocalInput(f.from) : ""} onInput={(e) => set({ from: e.target.value ? Number(fromLocalInput(e.target.value)) : null })} />
        </label>
        <label class="fp-field">to
          <input class="fp-input" type="datetime-local" value={f.to != null ? toLocalInput(f.to) : ""} onInput={(e) => set({ to: e.target.value ? Number(fromLocalInput(e.target.value)) : null })} />
        </label>
      </div>
      <div class="fp-row">
        <span class="fp-small fp-muted">Identities:</span>
        {KINDS.map(([k, l]) => <label key={k} class="fp-check"><input type="checkbox" checked={shown(k)} onChange={() => toggleKind(k)} /> {l}{cnt(c.kinds[k])}</label>)}
        <span class="fp-small fp-muted" style={{ marginLeft: "8px" }}>Verdict:</span>
        {VERDICTS.map(([v, l]) => <label key={v} class="fp-check"><input type="checkbox" checked={vShown(v)} onChange={() => toggleVerdict(v)} /> {l}{cnt(c.verdicts[v])}</label>)}
        <label class="fp-check" style={{ marginLeft: "8px" }}><input type="checkbox" checked={f.failedOnly} onChange={(e) => set({ failedOnly: e.target.checked })} /> with failed sign-ins{cnt(c.failed)}</label>
        <label class="fp-check" title="the session's known-pattern matches include an attack or abuse pattern"><input type="checkbox" checked={!!f.patternMatched} onChange={(e) => set({ patternMatched: e.target.checked })} /> known attack pattern{cnt(c.patternMatched || 0)}</label>
        {kv && <label class="fp-check" style={{ marginLeft: "8px" }}>Key Vault
          <select class="fp-input" aria-label="Key Vault" data-testid="graph-kv-filter" value={f.keyvault || ""} onChange={(e) => set({ keyvault: e.target.value })}>
            <option value="">any session</option>
            <option value="activity">with Key Vault activity{cnt(c.kvActivity || 0)}</option>
            <option value="signals">with Key Vault signals{cnt(c.kvSignals || 0)}</option>
          </select>
        </label>}
        {st && <label class="fp-check" style={{ marginLeft: "8px" }}>Storage
          <select class="fp-input" aria-label="Storage" data-testid="graph-st-filter" value={f.storage || ""} onChange={(e) => set({ storage: e.target.value })}>
            <option value="">any session</option>
            <option value="activity">with Storage activity{cnt(c.stActivity || 0)}</option>
            <option value="signals">with Storage signals{cnt(c.stSignals || 0)}</option>
          </select>
        </label>}
        {f.stAccount && <span class="fp-check" data-testid="graph-st-account">account <b class="fp-mono">{f.stAccount}</b> <button class="fp-btn sm" type="button" onClick={() => set({ stAccount: "" })}>✕</button></span>}
      </div>
      <div class="fp-row">
        <span class="fp-small fp-muted">Show:</span>
        <label class="fp-check"><input type="checkbox" checked={f.showIps} onChange={(e) => set({ showIps: e.target.checked })} /> IP addresses</label>
        <label class="fp-check"><input type="checkbox" checked={f.showApps} onChange={(e) => set({ showApps: e.target.checked })} /> apps and resources</label>
        {kv && <label class="fp-check" title="the key vaults the sessions called or changed (Key Vault AuditEvent and Activity Log)"><input type="checkbox" data-testid="graph-show-vaults" checked={!!f.showVaults} onChange={(e) => set({ showVaults: e.target.checked })} /> vaults</label>}
        {st && <label class="fp-check" title="the storage accounts the sessions called or changed (Storage resource logs and Activity Log)"><input type="checkbox" data-testid="graph-show-storage" checked={!!f.showAccounts} onChange={(e) => set({ showAccounts: e.target.checked })} /> storage</label>}
        <label class="fp-check">shared by ≥ <input class="fp-input" type="number" min="1" max="100" value={f.minShared} style={{ width: "56px" }} onInput={(e) => set({ minShared: Math.max(1, Number(e.target.value) || 1) })} /> identities</label>
        <span style={{ flex: 1 }} />
        <span class="fp-small fp-muted">Counts are sessions in scope before filtering.</span>
        <button class="fp-btn sm" type="button" disabled={filterIsEmpty(f)} onClick={onClear}>Clear filters</button>
      </div>
    </div>
  );
}

/** The Table view: the shown nodes or links, CSV download. Always available; the default without WebGL2 or under forced colours. */
const TABLE_CAP = 2000;
function GraphTable({ data, match, mode, onOpen, toast, fileBase }) {
  const [tab, setTab] = useState("nodes");
  const [all, setAll] = useState(false);
  const [sort, setSort] = useState(null);
  // sorted here, over every row, before the cap: DataTable would sort only the rows it is given
  const rows = useMemo(() => {
    const r = tab === "nodes" ? nodeRows(data, match, { all }) : linkRows(data, match, { all });
    return sort ? sortRows(r, sort.key, sort.dir) : r;
  }, [data, match, tab, all, sort]);
  const total = tab === "nodes" ? data.nodes.length : data.edges.length;
  const shownN = match ? (tab === "nodes" ? match.counts.nodes : match.counts.edges) : total;
  const csv = () => {
    const name = `${fileBase}-${tab}.csv`;
    download(name, toCsv(tab === "nodes" ? NODE_COLS : LINK_COLS, rows), "text/csv");
    toast(`Saved ${name}: ${fmtNum(rows.length)} ${tab === "nodes" ? "nodes" : "links"}`);
  };
  const cols = tab === "nodes" ? [
    { key: "kind", label: "Kind" },
    { key: "label", label: "Label", render: (r) => <span class="fp-mono" style={{ wordBreak: "break-all" }}>{r.label}</span> },
    { key: "identityKind", label: "Identity kind" },
    { key: "type", label: "Session type", render: (r) => (r.type ? <TypeBadges types={r.type === "normal" ? [] : r.type.split("+")} /> : "") },
    { key: "verdict", label: "Verdict", render: (r) => (r.verdictKey ? <Verdict verdict={r.verdictKey} /> : "") },
    { key: "risk", label: "Risk", num: true }, { key: "start", label: "Start (UTC)" }, { key: "links", label: "Links", num: true },
    ...(all && mode === "dim" ? [{ key: "shown", label: "Shown" }] : []),
  ] : [
    { key: "a", label: "From", render: (r) => <span class="fp-mono" style={{ wordBreak: "break-all" }}>{r.a}</span> }, { key: "ak", label: "Kind" },
    { key: "kind", label: "Link" }, { key: "b", label: "To", render: (r) => <span class="fp-mono" style={{ wordBreak: "break-all" }}>{r.b}</span> }, { key: "bk", label: "Kind" },
    { key: "signIns", label: "Sign-ins", num: true }, { key: "failed", label: "Failed", num: true },
    ...(all && mode === "dim" ? [{ key: "shown", label: "Shown" }] : []),
  ];
  const what = tab === "nodes" ? "nodes" : "links";
  return (
    <div class="fp-graph-table" data-testid="graph-table">
      <div class="fp-row" style={{ margin: "0 0 8px" }}>
        <Seg label="Table rows" value={tab} options={[["nodes", "Nodes"], ["links", "Links"]]} onChange={(v) => { setTab(v); setSort(null); }} />
        {mode === "dim" && <label class="fp-check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> list dimmed {what} too</label>}
        <span class="fp-small fp-muted" data-table-rows={rows.length}>Showing {fmtNum(shownN)} of {fmtNum(total)} {what}{all && mode === "dim" ? ` (${fmtNum(rows.length)} listed with the dimmed ones)` : ""}
          {rows.length > TABLE_CAP ? ` · the first ${fmtNum(TABLE_CAP)} rows${sort ? " in this sort order" : ""} here (sorting covers every row), every row in the CSV` : ""}</span>
        <span style={{ flex: 1 }} />
        <button class="fp-btn sm" type="button" onClick={csv}>Download CSV</button>
      </div>
      <DataTable columns={cols} rows={rows.length > TABLE_CAP ? rows.slice(0, TABLE_CAP) : rows} rowKey={(r) => r.key} maxHeight={600}
        sort={sort} onSort={setSort} onRowClick={(r) => onOpen(r.session_id)} isClickable={(r) => !!r.session_id} />
    </div>
  );
}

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
    } else if (n.kind === "vault") {
      attrs = { size: Math.min(9, 4 + Math.log2(1 + n.fanIn)), color: t.vault, shape: "square", label: n.label, forceLabel: true, z: 2 };
    } else if (n.kind === "account") {
      attrs = { size: Math.min(9, 4 + Math.log2(1 + n.fanIn)), color: t.store, shape: "square", label: n.label, forceLabel: true, z: 2 };
    } else {
      attrs = { size: Math.min(6, 2 + Math.log2(1 + n.fanIn)), color: n.kind === "app" ? t.peerInt : t.peerExt, shape: n.kind === "app" ? "square" : "circle", label: n.label, forceLabel: false, z: 0 };
    }
    g.addNode(n.key, { ...attrs, z0: attrs.z, dimmed: false, x, y, data: n });
  }
  const edgeColor = { owns: t.axis, flow: t.grid, similar: t.s3, kv: t.vault, st: t.store };
  data.edges.forEach((e, i) => {
    if (!g.hasNode(e.source) || !g.hasNode(e.target) || g.hasEdge(e.source, e.target)) return;
    const size = e.kind === "similar" ? 1.6 : e.kind === "owns" ? 0.8 : Math.min(3, 0.4 + (e.weight || 1) * 0.5);
    g.addEdge(e.source, e.target, { size, color: (e.kind === "flow" || e.kind === "kv" || e.kind === "st") && e.failed ? t.serious : edgeColor[e.kind], kind: e.kind, data: e, i, dimmed: false });
  });
  return g;
}

/** Dim mode: grey what the filter does not match (graphology attributes, so the image export carries them too). */
function applyDim(g, match) {
  g.updateEachNodeAttributes((k, a) => { const d = !!match && !match.nodes.has(k); return d === a.dimmed ? a : { ...a, dimmed: d, z: d ? -1 : a.z0 }; });
  g.updateEachEdgeAttributes((k, a) => { const d = !!match && !match.edges.has(a.i); return d === a.dimmed ? a : { ...a, dimmed: d }; });
}

function NodeInfo({ graph, node, onOpen, onEntity, onClose, onVault, onAccount }) {
  if (!node || !graph.hasNode(node)) return null;
  const a = graph.getNodeAttributes(node).data;
  const links = graph.edges(node).map((e) => ({ e: graph.getEdgeAttributes(e), other: graph.opposite(node, e) }))
    .filter((x) => x.e.kind !== "owns" || a.kind !== "session")
    .sort((x, y) => (y.e.data.signIns || y.e.data.requests || 0) - (x.e.data.signIns || x.e.data.requests || 0)).slice(0, 25);
  return (
    <div class="fp-graph-info" role="dialog" aria-label="Node details">
      <div class="fp-card-head"><b class="fp-mono" style={{ wordBreak: "break-all" }}>{a.kind === "session" ? a.session_id : a.label}</b><button class="fp-iconbtn" type="button" onClick={onClose} aria-label="Close">✕</button></div>
      <dl class="fp-kv" style={{ marginTop: "6px" }}>
        <dt>Kind</dt><dd>{a.kind === "ip" ? "IP address" : a.kind === "app" ? "application / resource" : a.kind === "vault" ? "key vault" : a.kind === "account" ? "storage account" : a.kind}</dd>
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
        {(a.kind === "vault" || a.kind === "account") && <><dt>Sessions here</dt><dd>{a.fanIn} from {a.identities} caller{a.identities === 1 ? "" : "s"}, {fmtNum(a.requests)} requests</dd></>}
      </dl>
      <div class="fp-row" style={{ margin: "8px 0" }}>
        {a.kind === "session" && <button class="fp-btn sm primary" type="button" onClick={() => onOpen(a.session_id)}>Open session</button>}
        {a.kind === "vault" && onVault && <button class="fp-btn sm primary" type="button" onClick={() => onVault(a.vault)}>Open vault</button>}
        {a.kind === "account" && onAccount && <button class="fp-btn sm primary" type="button" data-testid="graph-open-account" onClick={() => onAccount(a.account)}>Open storage account</button>}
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
                <td class="num">{e.kind === "flow" ? `${fmtNum(e.data.signIns)} sign-ins${e.data.failed ? `, ${e.data.failed} failed` : ""}`
                  : e.kind === "kv" || e.kind === "st" ? `${fmtNum(e.data.requests)} requests${e.data.failed ? `, ${e.data.failed} failed` : ""}${e.data.changes ? `, ${e.data.changes} changes` : ""}` : e.kind === "similar" ? "similar" : ""}</td>
                <td class="fp-small fp-muted">{e.kind === "flow" ? e.data.via.slice(0, 3).join(", ") : ""}</td>
              </tr>
            );
          })}</tbody>
        </table>
      </>}
    </div>
  );
}

const SCOPE_TEXT = { anomalies: "anomalous identities", all: "all identities", entity: "one identity" };

/** What the filters narrow, in words, for the image's caption: the session part, then the structural part (which IPs / apps are drawn). */
function sessionFilterText(f) {
  const out = [];
  if (f.type !== "any") out.push(f.type === "anomalous" ? "anomalous sessions" : f.type === "normal" ? "normal sessions" : `${f.type} sessions`);
  if (f.kinds.length) out.push(f.kinds.join("/"));
  if (f.verdicts?.length) out.push(f.verdicts.map((v) => v.replace("_", " ")).join("/"));
  if (f.minRisk) out.push(`risk ≥ ${f.minRisk}`);
  if (f.intent) out.push(`intent ${intentLabel(f.intent)}`);
  if (f.signal) out.push(`signal ${sigLabel(f.signal)}`);
  if (f.text) out.push(`"${f.text}"`);
  if (f.archetype) out.push(`archetype ${f.archetype}`);
  if (f.failedOnly) out.push("failed sign-ins");
  if (f.from != null || f.to != null) out.push("start window");
  if (f.campaign) out.push(f.campaign === ANY_CAMPAIGN ? "campaign members" : `campaign ${f.campaign}`);
  if (f.patternMatched) out.push("known attack pattern");
  if (f.keyvault) out.push(f.keyvault === "signals" ? "Key Vault signals" : "Key Vault activity");
  if (f.vault) out.push(`vault ${f.vault}`);
  if (f.storage) out.push(f.storage === "signals" ? "Storage signals" : "Storage activity");
  if (f.stAccount) out.push(`storage account ${f.stAccount}`);
  return out.join(", ");
}
function structFilterText(f) {
  const out = [];
  if (!f.showIps) out.push("no IPs");
  if (!f.showApps) out.push("no apps");
  if (f.minShared > 1) out.push(`shared by ≥ ${f.minShared}`);
  if (f.showVaults) out.push("vaults");
  if (f.showAccounts) out.push("storage accounts");
  return out.join(", ");
}

/** Download the graph as a high-definition PNG or JPEG (graphExport.js). */
function ExportImage({ sigma, run, scope, entity, filter, counts, dimmed, dropped = 0, onClose, toast }) {
  // dimmed: the Dim mode counts, only when something is greyed
  const [o, setO] = useState({ scale: 4, format: "png", view: "current", labels: "screen", background: "theme", caption: true });
  const [busy, setBusy] = useState(false);
  const set = (patch) => setO((x) => ({ ...x, ...patch }));
  const dim = sigma?.getDimensions() || { width: 0, height: 0 };
  const cap = maxScale(dim.width, dim.height + 80);
  const scale = Math.min(o.scale, cap);
  const go = async () => {
    if (!sigma) return;
    setBusy(true);
    try {
      const t = themeVars();
      // Dim greys what the session part of the filter leaves out; the structural part removes nodes in both modes
      const fs = sessionFilterText(filter), ft = structFilterText(filter);
      const parts = [fs && (dimmed ? `dimmed outside ${fs}` : fs), ft].filter(Boolean).join(", ");
      const caption = o.caption ? [
        `entraprint identity graph · ${SCOPE_TEXT[scope]}${scope === "entity" && entity ? ` ${entity}` : ""}${parts ? ` · ${parts}` : ""}`,
        `${fmtNum(counts.identity || 0)} identities · ${fmtNum(counts.session || 0)} sessions · ${fmtNum(counts.ip || 0)} IPs · ${fmtNum(counts.app || 0)} apps${counts.vault ? ` · ${fmtNum(counts.vault)} vaults` : ""}${counts.account ? ` · ${fmtNum(counts.account)} storage accounts` : ""} · baseline ${run.baseline} · run ${fmtWhen(run.at)}${run.summary?.ip ? ` · sessions from IP ${run.summary.ip}` : ""}`,
        ...(dimmed ? [statusText(dimmed, { mode: "dim", dropped, fmt: fmtNum })] : []),
      ] : [];
      const legend = o.caption ? [
        { label: "Identity", color: t.host, shape: "square" }, { label: "Normal session", color: t.s1 },
        { label: "OUTLIER session", color: t.s2, shape: "diamond" }, { label: "CLUSTER session", color: t.s3, shape: "triangle" },
        { label: "Application / resource", color: t.peerInt, shape: "square" }, { label: "IP address", color: t.peerExt },
        ...(counts.vault ? [{ label: "Key vault", color: t.vault, shape: "square" }, { label: "Key Vault requests", color: t.vault, shape: "line" }] : []),
        ...(counts.account ? [{ label: "Storage account", color: t.store, shape: "square" }, { label: "Storage requests", color: t.store, shape: "line" }] : []),
        { label: "Failed sign-ins", color: t.serious, shape: "line" }, { label: "Same cluster", color: t.s3, shape: "line" },
        ...(dimmed ? [{ label: "Filtered out (dimmed)", color: t.grid }] : []),
      ] : [];
      const bg = o.background === "transparent" && o.format === "png" ? "transparent" : t.surface;
      const img = await graphCanvas(sigma, { scale, view: o.view, labels: o.labels, background: bg, caption, legend, text: t.text, muted: t.text2 });
      const blob = await canvasBlob(img.canvas, o.format);
      const stamp = new Date(run.at).toISOString().slice(0, 16).replace(/[-:]/g, "");
      const name = `entraprint-graph-${run.baseline}-${stamp}${scope === "entity" && entity ? `-${entity.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 60)}` : ""}.${o.format === "jpeg" ? "jpg" : "png"}`;
      download(name, blob, blob.type);
      toast(`Saved ${name}: ${fmtNum(img.width)} × ${fmtNum(img.height)} px (${img.scale}×), ${(blob.size / 1048576).toFixed(1)} MB`);
      onClose();
    } catch (e) {
      toast(`Could not export the graph: ${e.message || e}`, "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div class="fp-graph-export" role="dialog" aria-label="Export image">
      <div class="fp-card-head"><b>Export image</b><button class="fp-iconbtn" type="button" onClick={onClose} aria-label="Close">✕</button></div>
      <div class="fp-field">Resolution
        <Seg label="Resolution" value={String(scale)} options={[...new Set([1, 2, 4, 8].filter((x) => x <= cap).concat(cap < 8 ? [cap] : []))].sort((a, b) => a - b).map((x) => [String(x), `${x}×`])} onChange={(v) => set({ scale: Number(v) })} />
        <span class="fp-small fp-muted" data-export-size>about {fmtNum(dim.width * scale)} × {fmtNum(Math.round((dim.height + (o.caption ? 82 : 0)) * scale))} px{cap < 8 ? ` (this GPU draws up to ${cap}×)` : ""}</span>
      </div>
      <div class="fp-field">Format<Seg label="Format" value={o.format} options={[["png", "PNG"], ["jpeg", "JPEG"]]} onChange={(v) => set({ format: v })} /></div>
      <div class="fp-field">View<Seg label="Image view" value={o.view} options={[["current", "As on screen"], ["whole", "Whole graph"]]} onChange={(v) => set({ view: v })} /></div>
      <div class="fp-field">Labels<Seg label="Labels" value={o.labels} options={[["screen", "As on screen"], ["all", "Every label"]]} onChange={(v) => set({ labels: v })} /></div>
      {o.format === "png" && <div class="fp-field">Background<Seg label="Background" value={o.background} options={[["theme", "Page colour"], ["transparent", "Transparent"]]} onChange={(v) => set({ background: v })} /></div>}
      <label class="fp-check"><input type="checkbox" checked={o.caption} onChange={(e) => set({ caption: e.target.checked })} /> caption and legend below the graph</label>
      <div class="fp-row" style={{ marginTop: "10px" }}>
        <button class="fp-btn primary" type="button" disabled={busy || !sigma} onClick={go}>{busy ? "Rendering…" : "Download"}</button>
      </div>
    </div>
  );
}

export function GraphView() {
  const { run, runOp, focus, setFocus, openSession, toast, setTab, theme, openVault, openAccount } = useContext(Ctx);
  const [scope, setScope] = useState(focus.graphEntity ? "entity" : focus.graphScope || "anomalies");
  const [entity, setEntity] = useState(focus.graphEntity || "");
  const [layout, setLayout] = useState("force");
  const [maxSessions, setMaxSessions] = useState(1500);
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(null);
  const [search, setSearch] = useState("");
  const [glError, setGlError] = useState(() => (hasWebGL2() ? null : "This browser has no WebGL2 (often a virtual desktop without a GPU)."));
  const forced = useMemo(() => forcedColors(), []);
  // the Table view is always there; it opens first when the canvas cannot be drawn or cannot follow forced colours
  const [view, setView] = useState(() => (forced || !hasWebGL2() ? "table" : "graph"));
  const [mode, setMode] = useState("hide");
  // a filter from another tab (Search, Threat IPs: focus.graphFilter) opens the panel, so it shows what narrows the graph
  const [panel, setPanel] = useState(() => !!focus.graphFilter);
  const [exporting, setExporting] = useState(false);
  const [filter, setFilter] = useState(() => ({ ...NO_FILTER, ...(focus.graphFilter || {}) }));
  const setF = (patch) => setFilter((f) => ({ ...f, ...patch }));
  const container = useRef(null);
  const sigma = useRef(null);
  const graphRef = useRef(null);
  const selectedRef = useRef(null);
  const highlightRef = useRef(null);
  const showCanvas = view === "graph" && !glError;

  const identities = useMemo(() => {
    if (!run) return [];
    const m = new Map();
    for (const r of run.results) { const h = m.get(r.entity) || { entity: r.entity, display: r.display, anomalies: 0 }; if (r.types.length) h.anomalies++; m.set(r.entity, h); }
    return [...m.values()].sort((a, b) => b.anomalies - a.anomalies || (a.entity < b.entity ? -1 : 1));
  }, [run]);

  // Hide draws (and lays out) only the matching sessions; Dim draws the whole scope and greys the rest
  const drawFilter = (f, m) => (m === "dim" ? structFilter(f) : f);
  const draw = async (opts = {}) => {
    const sc = opts.scope ?? scope, en = opts.entity ?? entity;
    if (sc === "entity" && !en) { toast("Pick an identity first", "warn"); return; }
    try {
      const ff = opts.filter ?? filter, m = opts.mode ?? mode;
      // Dim: when max sessions cuts the scope, the matching sessions are drawn first
      const d = await runOp("graph", { scope: sc, entity: en, layout: opts.layout ?? layout, maxSessions, filter: drawFilter(ff, m), prefer: m === "dim" ? ff : null }, { refreshAfter: false });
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
    // a request from the Search tab (graphFilter, graphScope) is read once, when the view opens
    if (focus.graphFilter || focus.graphScope) setFocus((f) => ({ ...f, graphFilter: null, graphScope: null }));
  }, [run?.at, focus.graphEntity]);

  // a change of what is drawn redraws (after a pause, so typing a number does not lay out each digit);
  // in Dim mode a change of the session filter only re-greys the drawn graph
  const fkey = JSON.stringify(filter);
  // (Dim with the cap cutting the scope: the filter decides which sessions are drawn, so it redraws too)
  const dkey = JSON.stringify(drawFilter(filter, mode)) + (mode === "dim" && data?.dropped ? fkey : "");
  const firstFilter = useRef(true);
  useEffect(() => {
    if (firstFilter.current) { firstFilter.current = false; return; }
    if (!run) return;
    const t = setTimeout(() => draw({ filter }), 350);
    return () => clearTimeout(t);
  }, [dkey]);

  const counts0 = useMemo(() => (run ? filterCounts(scopeSessions(run, scope, entity)) : null), [run, scope, entity]);
  const match = useMemo(() => (data && mode === "dim" ? graphMatch(data, run.results, filter, scopeSessions(run, scope, entity)) : null), [data, mode, fkey]);
  const dimmedCounts = match && dimsSomething(match.counts) ? match.counts : null;
  const status = data ? (match ? match.counts : hideCounts(data)) : null;

  // (re)build the sigma renderer whenever the data, the theme or the view changes
  useEffect(() => {
    if (!data || !container.current || view !== "graph" || !hasWebGL2()) return;
    const t = themeVars();
    const g = toGraphology(data, t);
    applyDim(g, match);
    graphRef.current = g;
    let s;
    try {
      s = new Sigma(g, container.current, {
        primitives: { nodes: { shapes: [sdfCircle(), sdfSquare(), sdfDiamond(), sdfTriangle()] } },
        styles: {
          nodes: {
            x: { attribute: "x" }, y: { attribute: "y" },
            shape: { attribute: "shape", defaultValue: "circle" },
            size: (a, st) => (st.isHovered ? a.size * 1.35 : a.dimmed ? a.size * 0.8 : a.size),
            color: (a, st, gs) => (a.dimmed || (gs.hasHighlighted && !st.isHighlighted) ? t.grid : a.color),
            zIndex: { attribute: "z", defaultValue: 0 },
            label: { attribute: "label" },
            labelColor: (a, st, gs) => (a.dimmed || (gs.hasHighlighted && !st.isHighlighted) ? t.text2 : t.text),
            labelSize: 11,
            labelVisibility: (a, st, gs) => (st.isHovered || st.isHighlighted ? "visible" : gs.hasHighlighted || a.dimmed ? "hidden" : a.forceLabel ? "visible" : "auto"),
            backdropVisibility: (a, st) => (st.isHovered ? "visible" : "hidden"),
            backdropColor: t.surface,
            visibility: (a, st) => (st.isHidden ? "hidden" : "visible"),
            depth: (a, st) => (st.isHovered || st.isHighlighted ? "topNodes" : "nodes"),
            cursor: "pointer",
          },
          edges: {
            size: { attribute: "size", defaultValue: 1 },
            color: (a, st, gs) => (a.dimmed || (gs.hasHighlighted && !st.isHighlighted) ? t.grid : a.color),
            opacity: (a, st, gs) => (st.isHighlighted ? 1 : a.dimmed ? 0.18 : gs.hasHighlighted ? 0.25 : a.kind === "flow" ? 0.8 : 1),
            depth: (a, st) => (st.isHighlighted ? "topEdges" : "edges"),
          },
        },
        settings: { gestureTarget: "graph", itemSizesReference: "screen", labelRenderedSizeThreshold: 7, labelDensity: 0.6, hideEdgesOnMove: g.size > 8000, zIndex: true, stagePadding: 24 },
      });
    } catch (e) {
      setGlError(e.message || String(e));
      setView("table");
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
    return () => { s.kill(); sigma.current = null; graphRef.current = null; };
  }, [data, theme, view]);

  // Dim: re-grey the drawn graph in place (no new layout)
  useEffect(() => { if (graphRef.current) applyDim(graphRef.current, match); }, [match]);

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

  const hasKvRun = !!run?.x?.keyvault;
  const hasStRun = !!run?.x?.storage;
  if (!run) return <Empty title="No detection run yet">The graph shows the last detection run. Analyse sign-ins on <button class="fp-link" type="button" onClick={() => setTab("data")}>Data &amp; baseline</button>.</Empty>;

  const counts = data ? data.nodes.reduce((m, n) => { m[n.kind] = (m[n.kind] || 0) + 1; return m; }, {}) : {};
  const nActive = activeCount(filter);
  const statusLine = status ? statusText(status, { mode: match ? "dim" : "hide", dropped: data.dropped, fmt: fmtNum }) : "";
  const fileBase = `entraprint-graph-${run.baseline}-${new Date(run.at).toISOString().slice(0, 16).replace(/[-:]/g, "")}`;
  return (
    <Card title="Identity graph" sub="Identities (dark squares) own sessions; sessions connect to the IP addresses they signed in from (circles) and the applications and resources they used (light squares); red links carry failed sign-ins. With Show: vaults, the key vaults the sessions called or changed are purple squares; with Show: storage, the storage accounts are amber squares (see the legend). OUTLIER sessions are diamonds, CLUSTER sessions triangles, joined to their look-alikes on other identities. Hover to trace, click to pin, double-click a session to open it. Scroll zooms inside the graph. The Table view lists the same nodes and links.">
      <div class="fp-row" style={{ marginBottom: "10px" }}>
        <Seg label="Scope" value={scope} options={[["anomalies", "Anomalous identities"], ["all", "All identities"], ["entity", "One identity"]]} onChange={(v) => { setScope(v); if (v !== "entity") draw({ scope: v }); else if (entity) draw({ scope: v }); }} />
        {scope === "entity" && (
          <select class="fp-input" value={entity} aria-label="Identity" onChange={(e) => { setEntity(e.target.value); draw({ scope: "entity", entity: e.target.value }); }}>
            <option value="">Pick an identity…</option>
            {identities.map((h) => <option key={h.entity} value={h.entity}>{h.display && h.display !== h.entity ? `${h.display} (${h.entity})` : h.entity}{h.anomalies ? ` (${h.anomalies} anomalous)` : ""}</option>)}
          </select>
        )}
        <Seg label="Layout" value={layout} options={[["force", "Force"], ["columns", "Columns"]]} onChange={(v) => { setLayout(v); draw({ layout: v }); }} />
        <label class="fp-check">max sessions <input class="fp-input" type="number" min="50" max="20000" step="50" value={maxSessions} style={{ width: "80px" }} onChange={(e) => setMaxSessions(Number(e.target.value) || 1500)} /></label>
        <button class="fp-btn sm" type="button" onClick={() => draw()}>Redraw</button>
        <span style={{ flex: 1 }} />
        {showCanvas && <form onSubmit={(e) => { e.preventDefault(); findNode(search); }} class="fp-row">
          <input class="fp-input" type="search" placeholder="Find IP, app, identity or session" value={search} onInput={(e) => setSearch(e.target.value)} aria-label="Find node" />
          <button class="fp-btn sm" type="submit">Find</button>
        </form>}
        {showCanvas && <button class="fp-btn sm" type="button" onClick={() => sigma.current?.getCamera().animatedReset()}>Fit</button>}
        {showCanvas && <button class="fp-btn sm" type="button" disabled={!data} onClick={() => setExporting((x) => !x)} aria-expanded={exporting ? "true" : "false"}>Export image</button>}
        <span class="fp-small fp-muted" aria-hidden="true">View</span>
        <Seg label="View" value={view} options={glError ? [["table", "Table"]] : [["graph", "Graph"], ["table", "Table"]]} onChange={(v) => { setView(v); setExporting(false); }} />
      </div>
      <div class="fp-row fp-gf-bar">
        <span class="fp-row fp-gf-presets" role="group" aria-label="Filter presets">
          {/* the Key Vault preset only on a run with Key Vault records (run.x.keyvault), as the Anomalies filter */}
          {PRESETS.filter(([k]) => (k !== "keyvault" || hasKvRun) && (k !== "storage" || hasStRun)).map(([k, l]) => <button key={k} class="fp-btn sm" type="button" data-preset={k} aria-pressed={k !== "clear" && presetActive(filter, k) ? "true" : "false"}
            disabled={k === "clear" && filterIsEmpty(filter)} onClick={() => setFilter((f) => applyPreset(f, k))}>{l}</button>)}
        </span>
        <span style={{ flex: 1 }} />
        <span class="fp-small fp-muted" aria-hidden="true">Filtered-out nodes</span>
        <Seg label="Filtered-out nodes" value={mode} options={[["hide", "Hide"], ["dim", "Dim"]]} onChange={setMode} />
        <button class="fp-btn sm" type="button" aria-expanded={panel ? "true" : "false"} aria-controls="fp-graph-filters" onClick={() => setPanel((x) => !x)}>
          {panel ? "▾" : "▸"} Filters ({nActive} active)</button>
      </div>
      {panel && counts0 && <GraphFilters f={filter} set={setF} c={counts0} kv={hasKvRun || !!filter.keyvault || !!filter.showVaults} st={hasStRun || !!filter.storage || !!filter.showAccounts || !!filter.stAccount} onClear={() => setFilter({ ...NO_FILTER })} />}
      <p class="fp-small fp-gf-status" role="status" aria-live="polite" data-matched={status ? status.matched : undefined} data-mode={match ? "dim" : "hide"}>{statusLine}</p>
      {glError && <div class="fp-warntext fp-small fp-gf-note">The graph needs WebGL2: {glError} It is shown as a table instead.</div>}
      {forced && view === "table" && !glError && <div class="fp-warntext fp-small fp-gf-note" data-testid="graph-forced">Forced colours are on, so the graph opens as a table. Choose Graph above to see the canvas.</div>}
      {view === "table" || glError ? (data ? <GraphTable data={data} match={match} mode={match ? "dim" : "hide"} onOpen={openSession} toast={toast} fileBase={fileBase} />
        : <div class="fp-empty">Laying out…</div>) : (
      <div class="fp-graph" ref={container} role="img" aria-label={data ? `Graph of ${fmtNum(data.nodes.length)} nodes and ${fmtNum(data.edges.length)} links. The Table view lists them.` : "Graph (laying out)"}>
        {!data && <div class="fp-empty">Laying out…</div>}
        {data && !data.sessions && <div class="fp-empty">No session matches the filters.</div>}
        {exporting && sigma.current && <ExportImage sigma={sigma.current} run={run} scope={scope} entity={entity} filter={filter} counts={counts} dimmed={dimmedCounts} dropped={data.dropped}
          onClose={() => setExporting(false)} toast={toast} />}
        {graphRef.current && selected && <NodeInfo graph={graphRef.current} node={selected} onOpen={openSession}
          onClose={() => { selectedRef.current = null; setSelected(null); highlightRef.current?.(null); }} onVault={openVault} onAccount={openAccount}
          onEntity={(h) => { setScope("entity"); setEntity(h); draw({ scope: "entity", entity: h }); }} />}
      </div>)}
      <div class="fp-row" style={{ justifyContent: "space-between", marginTop: "8px" }}>
        {showCanvas ? <div class="fp-legend">
          <span class="k"><span class="sw sq" style={{ background: "var(--host-node)" }} />Identity</span>
          <span class="k"><span class="sw" style={{ background: "var(--series-1)" }} />Normal session</span>
          <span class="k"><span class="sw diamond" style={{ background: "var(--series-2)" }} />OUTLIER session</span>
          <span class="k"><span class="sw" style={{ background: "var(--series-3)", borderRadius: 0, clipPath: "polygon(50% 0, 100% 100%, 0 100%)" }} />CLUSTER session</span>
          <span class="k"><span class="sw sq" style={{ background: "var(--peer-int)", width: "8px", height: "8px" }} />Application / resource</span>
          <span class="k"><span class="sw" style={{ background: "var(--peer-ext)", width: "8px", height: "8px" }} />IP address</span>
          {counts.vault > 0 && <span class="k" data-testid="graph-legend-vault"><span class="sw sq" style={{ background: "var(--vault-node)" }} />Key vault</span>}
          {counts.account > 0 && <span class="k" data-testid="graph-legend-storage"><span class="sw sq" style={{ background: "var(--st-node)", borderRadius: "3px" }} />Storage account</span>}
          <span class="k"><span class="sw line" style={{ background: "var(--serious)" }} />Failed sign-ins</span>
          <span class="k"><span class="sw line" style={{ background: "var(--series-3)" }} />Same cluster</span>
          {dimmedCounts && <span class="k"><span class="sw" style={{ background: "var(--grid)" }} />Filtered out (dimmed)</span>}
        </div> : <span />}
        {data && <span class="fp-small fp-muted">{fmtNum(counts.identity || 0)} identities · {fmtNum(counts.session || 0)} sessions · {fmtNum(counts.ip || 0)} IPs · {fmtNum(counts.app || 0)} apps{counts.vault ? ` · ${fmtNum(counts.vault)} vaults` : ""}{counts.account ? ` · ${fmtNum(counts.account)} storage accounts` : ""} · {fmtNum(data.edges.length)} edges</span>}
      </div>
    </Card>
  );
}
