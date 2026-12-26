import { useState, useMemo, useEffect } from "preact/hooks";
import { fmtNum, fmtScore, fmtTime, fmtDur, copyText } from "./format.js";
import { sigLabel, SIGNAL_HELP } from "./signals.js";
import { CisaSection } from "./cisa.jsx";
import { ClassSection } from "./classify.jsx";
import { KvSection } from "./keyvault.jsx";
import { StSection } from "./storage.jsx";

export const Card = ({ title, sub, actions, children, style }) => (
  <section class="fp-card" style={style}>
    {(title || actions) && <div class="fp-card-head"><h2>{title}</h2>{actions && <div class="fp-row">{actions}</div>}</div>}
    {sub && <p class="sub">{sub}</p>}
    {children}
  </section>
);

export const Tile = ({ label, value, note }) => (
  <div class="fp-tile"><div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}</div>
);

export const TypeBadge = ({ type }) => <span class={`fp-badge type-${type}`}><span class="dot" />{type}</span>;
export const TypeBadges = ({ types }) => (types?.length ? <span class="fp-row" style={{ gap: "4px", display: "inline-flex" }}>{types.map((t) => <TypeBadge type={t} key={t} />)}</span> : <span class="fp-muted">normal</span>);

const VERDICT = {
  likely_malicious: { label: "Likely malicious", color: "var(--critical)", icon: "M8 1l7 13H1z M8 6v4 M8 11.5v.5" },
  suspicious: { label: "Suspicious", color: "var(--serious)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M8 4.5v4.5 M8 11v.5" },
  benign: { label: "Benign", color: "var(--good)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M4.8 8.2l2.2 2.2 4.2-4.6" },
};
/** Status = icon + label + colour, never colour alone. */
export function Verdict({ verdict }) {
  const v = VERDICT[verdict] || { label: verdict || "–", color: "var(--text-secondary)", icon: "" };
  return (
    <span class="fp-verdict" style={{ color: "var(--text-primary)" }}>
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke={v.color} stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={v.icon} /></svg>
      {v.label}
    </span>
  );
}

export function Risk({ score }) {
  const c = score >= 7 ? "var(--critical)" : score >= 3 ? "var(--serious)" : "var(--good)";
  return <span class="fp-risk"><b style={{ minWidth: "18px", textAlign: "right" }}>{score ?? "–"}</b><span class="bar"><i style={{ width: `${(score || 0) * 10}%`, background: c }} /></span></span>;
}

/**
 * Sortable table. columns: [{key, label, num, render(row), sort(row)}]. sort + onSort: the caller sorts the rows
 * itself (e.g. all of them before it caps them) and DataTable only shows the header state. isClickable(row):
 * which rows onRowClick applies to (the others get no focus stop and no pointer).
 */
export function DataTable({ columns, rows, onRowClick, selectedKey, rowKey = (r) => r.session_id, maxHeight = 520, initialSort, sort: sortIn, onSort, isClickable }) {
  const [sortOwn, setSortOwn] = useState(initialSort || null);
  const controlled = !!onSort;
  const sort = controlled ? sortIn || null : sortOwn;
  const setSort = (fn) => (controlled ? onSort(fn(sort)) : setSortOwn(fn));
  const sorted = useMemo(() => {
    if (!sort || controlled) return rows;
    const col = columns.find((c) => c.key === sort.key);
    const val = col?.sort || ((r) => r[sort.key]);
    return [...rows].sort((a, b) => {
      const x = val(a), y = val(b);
      const r = x === y ? 0 : x === null || x === undefined ? 1 : y === null || y === undefined ? -1 : x < y ? -1 : 1;
      return sort.dir === "asc" ? r : -r;
    });
  }, [rows, sort, columns, controlled]);
  return (
    <div class="fp-table-wrap" style={{ maxHeight: `${maxHeight}px` }}>
      <table class="fp-table">
        <thead><tr>{columns.map((c) => (
          <th key={c.key} class={c.num ? "num" : ""} style={{ cursor: "pointer" }} aria-sort={sort?.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
              onClick={() => setSort((s) => ({ key: c.key, dir: s?.key === c.key && s.dir === "desc" ? "asc" : "desc" }))}>
            {c.label}{sort?.key === c.key ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
          </th>))}</tr></thead>
        <tbody>
          {sorted.map((r) => {
            const click = onRowClick && (!isClickable || isClickable(r));
            return (
            <tr key={rowKey(r)} class={click ? "clickable" : ""} aria-selected={selectedKey && rowKey(r) === selectedKey ? "true" : "false"}
                onClick={click ? () => onRowClick(r) : undefined} tabIndex={click ? 0 : undefined}
                onKeyDown={click ? (e) => { if (e.key === "Enter") onRowClick(r); } : undefined}>
              {columns.map((c) => <td key={c.key} class={c.num ? "num" : ""}>{c.render ? c.render(r) : r[c.key]}</td>)}
            </tr>
            );
          })}
          {!sorted.length && <tr><td colSpan={columns.length} class="fp-muted" style={{ textAlign: "center", padding: "16px" }}>No rows</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

export const fmtSecs = (s) => (s == null ? "–" : s < 10 ? `${Number(s).toFixed(1)} s` : s < 90 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`);

/** How long an engine run took, and each of its steps (the timing the Splunk commands return). */
export function Timing({ timing }) {
  if (!timing || timing.seconds == null) return null;
  return (
    <details class="fp-timing">
      <summary>took {fmtSecs(timing.seconds)}</summary>
      <ul class="fp-steplist">{(timing.steps || []).map((s) => <li key={s.step}><span>{s.label}</span><span>{fmtSecs(s.seconds)}</span></li>)}</ul>
    </details>
  );
}

export const Empty = ({ title, children }) => <div class="fp-empty"><h2>{title}</h2><div>{children}</div></div>;

export function Seg({ value, options, onChange, label }) {
  return <span class="fp-seg" role="group" aria-label={label}>{options.map(([v, label]) => (
    <button type="button" key={v} aria-pressed={value === v ? "true" : "false"} onClick={() => onChange(v)}>{label}</button>))}</span>;
}

export function CopyButton({ text, label = "Copy", toast }) {
  return <button class="fp-btn sm" type="button" onClick={async () => { const ok = await copyText(typeof text === "function" ? await text() : text); toast?.(ok ? "Copied to clipboard" : "Copy failed - select and copy manually", ok ? "info" : "warn"); }}>{label}</button>;
}

function Neighbours({ title, hits, onOpen }) {
  if (!hits?.length) return <div class="fp-small fp-muted">{title}: none</div>;
  return (
    <div>
      <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>{title}</div>
      {hits.map((h) => {
        const m = h.meta || h;
        return (
          <div class="fp-nb" key={m.session_id}>
            <span class="fp-scorebar" style={{ width: `${Math.max(2, h.score * 60)}px` }} />
            <span class="score">{fmtScore(h.score)}</span>{" "}
            <button class="fp-link fp-mono" type="button" onClick={() => onOpen?.(m.session_id)}>{m.session_id}</button>
            {h.text && <div class="txt">{h.text}</div>}
          </div>
        );
      })}
    </div>
  );
}

const KIND = { user: "user", sp: "service principal", mi: "managed identity", probe: "unknown account (probe)", source: "source network",
  cred: "storage credential (account key, SAS or local user)", anon: "anonymous storage access" };

/** Everything about one session: verdict, signals, fingerprint, vector-store neighbours, sign-in edges. */
export function SessionPanel({ detail, onOpen, env, toast, engine, onShowGraph, onPattern, onArchetype, onVault, onAccount, cisaTable, children }) {
  if (!detail) return <Empty title="Select a session">Pick a row to see its fingerprint, key signals and nearest baseline sessions.</Empty>;
  const { doc, anomaly, neighbours, spl, collection } = detail;
  const a = anomaly?.analysis || doc?.analysis;
  const sid = doc?.session_id;
  const signals = (doc.signals || []).map((s) => (typeof s === "string" ? { kind: s } : s));
  return (
    <div>
      <div class="fp-card-head">
        <h2 class="fp-mono" style={{ fontSize: "13.5px", wordBreak: "break-all" }}>{sid}</h2>
        <div class="fp-row">
          {env?.inSplunk && <a class="fp-btn sm" href={env.searchUrl(spl, Math.floor(doc.start) - 300, Math.ceil(doc.end || doc.start) + 300)} target="_blank" rel="noopener">Raw events in Search</a>}
          {anomaly && <CopyButton label="Copy LLM prompt" toast={toast} text={async () => (await engine.call("prompt", { sessionId: sid })).prompt} />}
          {onShowGraph && collection === "live" && <button class="fp-btn sm" type="button" onClick={() => onShowGraph(doc.entity)}>Show identity in graph</button>}
        </div>
      </div>
      <dl class="fp-kv" style={{ margin: "8px 0" }}>
        <dt>Identity</dt><dd>{doc.display && doc.display !== doc.entity ? <>{doc.display} <span class="fp-muted fp-mono">{doc.entity}</span></> : <span class="fp-mono">{doc.entity}</span>}</dd>
        {doc.kind && <><dt>Kind</dt><dd>{KIND[doc.kind] || doc.kind}{anomaly?.privileged ? " · privileged" : ""}</dd></>}
        <dt>Window</dt><dd>{fmtTime(doc.start)}{doc.end ? <> → {fmtTime(doc.end)} ({fmtDur(Math.max(0, doc.end - doc.start))})</> : null}</dd>
        <dt>Collection</dt><dd>{collection === "live" ? "last detection run" : "baseline (search head)"}</dd>
        {doc.types !== undefined && <><dt>Result</dt><dd><TypeBadges types={doc.types} /></dd></>}
        {doc.nn_score !== undefined && <><dt>NN similarity</dt><dd>{fmtScore(doc.nn_score)} (own history {fmtScore(doc.own_history_score)})</dd></>}
        {anomaly?.cluster && <><dt>Cluster</dt><dd>{anomaly.cluster.id}: {anomaly.cluster.identities.length} identities, similarity {anomaly.cluster.min_similarity}–{anomaly.cluster.max_similarity}</dd></>}
        {doc.archetype && <><dt>Archetype</dt><dd data-testid="session-archetype">{doc.archetype.id
          ? <>{onArchetype
              ? <button class="fp-link" type="button" data-testid="session-archetype-link" title="Open this archetype in the Patterns tab"
                  onClick={() => onArchetype(doc.archetype.id)}><span class="fp-mono">{doc.archetype.id}</span> {doc.archetype.label}</button>
              : <><span class="fp-mono">{doc.archetype.id}</span> {doc.archetype.label}</>}{doc.archetype.emerging ? <> <span class={`fp-tag arch-${doc.archetype.status}`}>emerging ({doc.archetype.status === "new" ? "new behaviour" : doc.archetype.status})</span></> : ""}</>
          : <span class="fp-muted">none: unlike every baseline archetype</span>}</dd></>}
      </dl>
      {a && (
        <>
          <h3>Triage ({a.backend})</h3>
          <div class="fp-row"><Verdict verdict={a.verdict} /><Risk score={a.risk_score} /></div>
          <p style={{ margin: "6px 0" }}>{a.summary}</p>
          {a.risk_factors?.length > 0 && <ul style={{ margin: "4px 0 6px 18px", padding: 0 }}>{a.risk_factors.map((f, i) => <li key={i}><b>+{f.score_modifier}</b> {f.explanation}</li>)}</ul>}
          {a.attack_techniques?.length > 0 && <div class="fp-small"><span class="fp-muted">ATT&CK:</span> {a.attack_techniques.join("; ")}</div>}
          {a.catalogue?.length > 0 && <div class="fp-small"><span class="fp-muted">Detection catalogue:</span> {a.catalogue.join(", ")}</div>}
          {a.recommended_actions?.length > 0 && <details class="fp-details"><summary>Recommended actions</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{a.recommended_actions.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
        </>
      )}
      {doc.class && <ClassSection cls={doc.class} />}
      {doc.patterns !== undefined && <>
        <h3>Known patterns</h3>
        <PatternMatches matches={doc.patterns} onPattern={onPattern} />
      </>}
      {doc.cisa && <CisaSection cisa={doc.cisa} table={cisaTable} />}
      {/* Azure Key Vault (kvreport.compact): the session's own activity, before the context of its campaign and Splunk ES */}
      <KvSection doc={doc} onVault={onVault} history={detail.kvHistory} />
      {/* Azure Storage (streport.compact): after Key Vault */}
      <StSection doc={doc} onAccount={onAccount} history={detail.stHistory} />
      {children}
      <h3>Key signals</h3>
      {signals.length ? signals.map((s, i) => (
        <div class="fp-sig" key={i} title={SIGNAL_HELP[s.kind] || ""}>
          <span class="sev">{s.pillar ? `${s.pillar} · sev ${s.severity ?? "?"}` : "signal"}</span>
          <span>{s.text || sigLabel(s.kind)}{s.catalogue?.length ? <span class="fp-muted"> ({s.catalogue.join(", ")})</span> : null}</span>
        </div>
      )) : <div class="fp-muted fp-small">None - the session matched this identity's history.</div>}
      <h3>Fingerprint (what was embedded)</h3>
      <pre class="fp-pre">{doc.text || doc.fingerprint || "–"}</pre>
      <h3>Nearest baseline sessions (vector store)</h3>
      {neighbours ? <>
        <Neighbours title="Any identity" hits={neighbours.any} onOpen={onOpen} />
        <Neighbours title="Same identity (own history)" hits={neighbours.same_identity} onOpen={onOpen} />
        <Neighbours title="Other identities" hits={neighbours.other_identities} onOpen={onOpen} />
      </> : <div class="fp-muted fp-small">Search the vector store for this session's neighbours on the Vector DB tab.</div>}
      {doc.edges?.length > 0 && <>
        <h3>Sign-ins (top {doc.edges.length})</h3>
        <DataTable rowKey={(r) => `${r.ip}|${r.app}|${r.resource}|${r.client}|${r.offset_s}`} maxHeight={300}
          rows={doc.edges} columns={[
            { key: "ip", label: "IP", render: (r) => <span class="fp-mono" title={r.asn ? `AS${r.asn}` : ""}>{r.ip}</span> },
            { key: "location", label: "Location" },
            { key: "app", label: "Application" },
            { key: "resource", label: "Resource" },
            { key: "client", label: "Client" },
            { key: "sign_ins", label: "Sign-ins", num: true },
            { key: "failed", label: "Failed", num: true },
            { key: "errors", label: "Errors", sort: (r) => Object.keys(r.errors || {}).join(","), render: (r) => Object.entries(r.errors || {}).map(([c, n]) => `${c}×${n}`).join(" ") || "" },
            { key: "offset_s", label: "+s", num: true, render: (r) => fmtNum(r.offset_s, 0) },
          ]} />
      </>}
    </div>
  );
}

export function useAsync(fn, deps) {
  const [state, set] = useState({ loading: true, data: null, error: null });
  useEffect(() => {
    let alive = true;
    set((s) => ({ ...s, loading: true, error: null }));
    Promise.resolve().then(fn).then((data) => alive && set({ loading: false, data, error: null }),
      (error) => alive && set({ loading: false, data: null, error }));
    return () => { alive = false; };
  }, deps);
  return state;
}

// ---- known-pattern library (entraprint/patternrun.py)
const FAMILY = {
  attack: { label: "attack", color: "var(--critical)", icon: "M8 2l6 11H2z" },
  abuse: { label: "abuse", color: "var(--serious)", icon: "M3 3h10v10H3z" },
  benign: { label: "benign", color: "var(--good)", icon: "M8 2a6 6 0 100 12A6 6 0 008 2z" },
};
/** A pattern family: shape + label, never colour alone. */
export function FamilyTag({ family }) {
  const f = FAMILY[family] || { label: family || "–", color: "var(--text-secondary)", icon: "" };
  return (
    <span class={`fp-badge fp-family fam-${family}`}>
      <svg width="10" height="10" viewBox="0 0 16 16" aria-hidden="true"><path d={f.icon} fill={f.color} /></svg>{f.label}
    </span>
  );
}

/** Just the family's shape (for compact cells), with the family as its title. */
export function FamilyIcon({ family }) {
  const f = FAMILY[family] || { color: "var(--text-secondary)", icon: "" };
  return (
    <svg class="fp-family-icon" width="9" height="9" viewBox="0 0 16 16" role="img" aria-label={family}>
      <title>{family}</title><path d={f.icon} fill={f.color} />
    </svg>
  );
}

/** A session's pattern matches (best first): score, confidence and the evidence lines. */
export function PatternMatches({ matches, onPattern }) {
  if (!matches?.length) return <div class="fp-muted fp-small">No pattern of the library matched this session.</div>;
  return (
    <div class="fp-patterns" data-testid="session-patterns">
      {matches.map((m) => (
        <div class="fp-pattern" key={m.id} data-pattern={m.id}>
          <div class="fp-row" style={{ gap: "8px" }}>
            <FamilyTag family={m.family} />
            {onPattern ? <button class="fp-link" type="button" onClick={() => onPattern(m.id)}><b>{m.name}</b></button> : <b>{m.name}</b>}
            <span class="fp-scorebar" style={{ width: `${Math.max(2, m.score * 60)}px` }} />
            <span class="fp-small"><b>{Number(m.score).toFixed(2)}</b> · {m.confidence} confidence</span>
          </div>
          <ul class="fp-evidence">
            {(m.because || []).map((b, i) => <li key={`b${i}`} class="for">{b}</li>)}
            {(m.against || []).map((b, i) => <li key={`a${i}`} class="against">{b}</li>)}
            {(m.missing || []).map((b, i) => <li key={`m${i}`} class="missing">{b}</li>)}
          </ul>
          {(m.mitre?.length > 0 || m.catalogue?.length > 0) && (
            <div class="fp-small fp-muted">
              {m.mitre?.length > 0 && <span title={m.mitre.join("\n")}>ATT&CK {m.mitre.map((x) => x.split(" ")[0]).join(", ")}</span>}
              {m.mitre?.length > 0 && m.catalogue?.length > 0 && " · "}
              {m.catalogue?.length > 0 && <span>catalogue {m.catalogue.join(", ")}</span>}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
