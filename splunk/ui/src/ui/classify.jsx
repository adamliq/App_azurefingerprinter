// Two-axis classification (entraprint/classify.py) on the page: the two-part chip, the session
// panel's section and the Overview's matrix card. Helpers in ../app/classify.js.
import { useState } from "preact/hooks";
import { Card, Seg } from "./components.jsx";
import { fmtNum } from "./format.js";
import { INTENT_SHORT, OUTCOME_SHORT, intentLabel, outcomeLabel, matrixRows, classText } from "../app/classify.js";

// shape + colour per intent, never colour alone
const INTENT_ICON = {
  attack: { color: "var(--critical)", d: "M8 2l6 11H2z" },
  abuse: { color: "var(--serious)", d: "M3 3h10v10H3z" },
  automation: { color: "var(--accent)", d: "M8 1.5l6.5 6.5L8 14.5 1.5 8z" },
  benign_unusual: { color: "var(--warning)", d: "M8 2a6 6 0 100 12A6 6 0 008 2zm0 3a3 3 0 110 6 3 3 0 010-6z" },
  benign: { color: "var(--good)", d: "M8 2a6 6 0 100 12A6 6 0 008 2z" },
};
// how far it got: filled steps out of 5
const OUTCOME_STEP = { attempted: 1, blocked: 2, partial: 3, succeeded: 4, acted: 5 };

export function IntentIcon({ intent, size = 9 }) {
  const f = INTENT_ICON[intent] || { color: "var(--text-secondary)", d: "" };
  return <svg class="fp-class-icon" width={size} height={size} viewBox="0 0 16 16" aria-hidden="true"><path d={f.d} fill={f.color} fill-rule="evenodd" /></svg>;
}

function Steps({ outcome }) {
  const n = OUTCOME_STEP[outcome] || 0;
  return <span class="fp-class-steps" aria-hidden="true">{[1, 2, 3, 4, 5].map((i) => <i key={i} class={i <= n ? "on" : ""} />)}</span>;
}

/** The two-part class chip: intent | outcome. compact: the short labels (table cells); stacked: the
 * outcome under the intent (narrow columns, e.g. the IP scan's sessions, where side by side widens the table). */
export function ClassChip({ cls, compact = false, stacked = false, title: own = null }) {
  if (!cls) return <span class="fp-muted">–</span>;
  const title = own || `${classText(cls)} (${cls.confidence} confidence)\n${(cls.why || []).join("\n")}\nrules: ${cls.rule}`;
  return (
    <span class={stacked ? "fp-class stack" : "fp-class"} data-intent={cls.intent} data-outcome={cls.outcome} data-testid="class-chip" title={title}>
      <span class="ci">{!compact && <IntentIcon intent={cls.intent} />}{compact ? INTENT_SHORT[cls.intent] || cls.intent : intentLabel(cls.intent)}</span>
      <span class="co">{!compact && <Steps outcome={cls.outcome} />}{compact ? OUTCOME_SHORT[cls.outcome] || cls.outcome : outcomeLabel(cls.outcome)}</span>
    </span>
  );
}

/** The session panel's Classification section: the chip, then which rule decided each axis and why. */
export function ClassSection({ cls }) {
  if (!cls) return null;
  return (
    <div class="fp-class-section" data-testid="session-class">
      <h3>Classification</h3>
      <div class="fp-row" style={{ gap: "8px" }}>
        <ClassChip cls={cls} />
        <span class="fp-small fp-muted">{cls.confidence} confidence</span>
      </div>
      <dl class="fp-kv fp-class-why">
        <dt>Intent</dt><dd>{cls.why?.[0]} <span class="fp-muted fp-small">({cls.rules?.intent}, {cls.conf?.intent})</span></dd>
        <dt>Outcome</dt><dd>{cls.why?.[1]} <span class="fp-muted fp-small">({cls.rules?.outcome}, {cls.conf?.outcome})</span></dd>
      </dl>
      <div class="fp-small fp-muted">An extra lens: the class never changes the verdict or the risk score.</div>
    </div>
  );
}

/**
 * The Overview's matrix card: intent rows x outcome columns, the anomalies or every session. A cell
 * (or a row / column header) opens Anomalies filtered to that class: onPick({intent, outcome}, scope).
 */
export function ClassMatrixCard({ run, onPick, style }) {
  const [which, setWhich] = useState("anomalies");
  const b = run?.x?.classes;
  const m = matrixRows(run, which);
  const scope = which === "all" ? "all" : "anomalies";
  const shade = (n) => (n && m.max ? Math.round(8 + (40 * n) / m.max) : 0);
  return (
    <Card title="Classification: intent × outcome" style={style}
          sub="Who or what was behind each session (rows) and how far it got (columns), from the classification rules. Click a cell, a row or a column to list those sessions on Anomalies."
          actions={<Seg value={which} label="Sessions counted" options={[["anomalies", "Anomalies"], ["all", "All sessions"]]} onChange={setWhich} />}>
      <div class="fp-table-wrap" style={{ maxHeight: "none" }}>
        <table class="fp-table fp-class-matrix" data-testid="class-matrix" data-which={which}>
          <thead><tr>
            <th>Intent \ outcome</th>
            {m.cols.map((c) => (
              <th key={c.outcome} class="num">
                <button class="fp-link" type="button" disabled={!c.total} onClick={() => onPick({ intent: "", outcome: c.outcome }, scope)}><span class="fp-class-steps-h"><Steps outcome={c.outcome} /></span>{c.label}</button>
              </th>))}
            <th class="num">Total</th>
          </tr></thead>
          <tbody>
            {m.rows.map((r) => (
              <tr key={r.intent} data-intent={r.intent}>
                <th scope="row"><button class="fp-link" type="button" disabled={!r.total} onClick={() => onPick({ intent: r.intent, outcome: "" }, scope)}><IntentIcon intent={r.intent} size={10} /> {r.label}</button></th>
                {r.cells.map((c) => (
                  <td key={c.outcome} class="num">
                    {c.n ? (
                      <button type="button" class="fp-class-cell" data-cell={`${r.intent}/${c.outcome}`} title={`${r.label} · ${outcomeLabel(c.outcome)}: ${fmtNum(c.n)} session${c.n === 1 ? "" : "s"}`}
                              style={{ background: `color-mix(in srgb, var(--accent) ${shade(c.n)}%, transparent)` }}
                              onClick={() => onPick({ intent: r.intent, outcome: c.outcome }, scope)}>{fmtNum(c.n)}</button>
                    ) : <span class="fp-muted">·</span>}
                  </td>))}
                <td class="num"><b>{fmtNum(r.total)}</b></td>
              </tr>
            ))}
          </tbody>
          <tfoot><tr><th>Total</th>{m.cols.map((c) => <td key={c.outcome} class="num">{fmtNum(c.total)}</td>)}<td class="num"><b>{fmtNum(m.total)}</b></td></tr></tfoot>
        </table>
      </div>
      <p class="fp-small fp-muted" style={{ marginTop: "8px" }}>
        {b ? <>Rules {b.version} ({fmtNum(b.rules)} rules; per axis the first that holds decides) · confidence over all {fmtNum(b.classified)} sessions: {["high", "medium", "low"].map((k) => `${fmtNum(b.confidence?.[k] || 0)} ${k}`).join(", ")}. </>
          : "This run has no classification block (an older engine); the counts come from the sessions' classes. "}
        Blocked: lockout, disabled account, Conditional Access or MFA denied. Partial: the password was right, but no token. Acted: changes in AuditLogs that succeeded, after the sign-in. The class never changes a verdict.
      </p>
    </Card>
  );
}
