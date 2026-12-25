// Two-axis classification (entraprint/classify.py): intent x outcome. The rules run in the engine;
// the page shows the class of each session (run.results[].class), the run's matrix (run.x.classes)
// and filters the Anomalies table by class. Pure helpers, tested in test/app.test.mjs.

export const INTENTS = [["attack", "Attack"], ["abuse", "Abuse"], ["automation", "Automation"], ["benign_unusual", "Benign, unusual"], ["benign", "Benign"]];
export const OUTCOMES = [["attempted", "Attempted"], ["blocked", "Blocked"], ["partial", "Partial"], ["succeeded", "Succeeded"], ["acted", "Succeeded and acted"]];
// short labels for the two-part chip in a table cell
export const INTENT_SHORT = { attack: "Attack", abuse: "Abuse", automation: "Auto", benign_unusual: "Unusual", benign: "Benign" };
export const OUTCOME_SHORT = { attempted: "Tried", blocked: "Blocked", partial: "Partial", succeeded: "Got in", acted: "Acted" };
const label = (list, k) => list.find(([x]) => x === k)?.[1] || k || "–";
export const intentLabel = (k) => label(INTENTS, k);
export const outcomeLabel = (k) => label(OUTCOMES, k);

/** "Attack · Blocked" (the long labels), "" without a class */
export const classText = (c) => (c ? `${intentLabel(c.intent)} · ${outcomeLabel(c.outcome)}` : "");
/** the CSV cell: "attack/blocked" */
export const classCell = (c) => (c ? `${c.intent}/${c.outcome}` : "");

/** a class filter: {intent, outcome}, each "" for any */
export const NO_CLASS = { intent: "", outcome: "" };
export const classFilterActive = (f) => !!(f && (f.intent || f.outcome));
export function classMatch(row, f) {
  if (!classFilterActive(f)) return true;
  const c = row?.class;
  if (!c) return false;
  return (!f.intent || c.intent === f.intent) && (!f.outcome || c.outcome === f.outcome);
}

const INTENT_IDS = new Set(INTENTS.map(([k]) => k));
const OUTCOME_IDS = new Set(OUTCOMES.map(([k]) => k));
/** "attack/blocked", "attack/*", "* /acted" -> {intent, outcome}; anything unknown is "any" */
export function parseClass(text) {
  const [i = "", o = ""] = String(text || "").split("/");
  return { intent: INTENT_IDS.has(i) ? i : "", outcome: OUTCOME_IDS.has(o) ? o : "" };
}
export const formatClass = (f) => (classFilterActive(f) ? `${f.intent || "*"}/${f.outcome || "*"}` : "");

/**
 * The Anomalies tab's state in the location hash: "#anomalies?class=attack/blocked&scope=all".
 * parseAnomaliesHash(hash) -> {cls: {intent, outcome}, scope: "anomalies" | "all"} (or null: not that tab)
 */
export function parseAnomaliesHash(hash) {
  const m = /^#anomalies(?:\?(.*))?$/.exec(hash || "");
  if (!m) return null;
  const p = new URLSearchParams(m[1] || "");
  return { cls: parseClass(p.get("class")), scope: p.get("scope") === "all" ? "all" : "anomalies" };
}
export function anomaliesHash({ cls, scope } = {}) {
  const p = [];
  if (classFilterActive(cls)) p.push(`class=${formatClass(cls)}`);
  if (scope === "all") p.push("scope=all");
  return p.length ? `#anomalies?${p.join("&")}` : "#anomalies";
}

/**
 * The matrix card's rows from the run's block (or, for a report without it, counted from the
 * sessions): [{intent, label, cells: [{outcome, n, anomalies}], total}], with the column totals.
 * which: "all" (every classified session) | "anomalies".
 */
export function matrixRows(run, which = "anomalies") {
  const b = run?.x?.classes;
  const intents = b?.intents || INTENTS, outcomes = b?.outcomes || OUTCOMES;
  let m = which === "all" ? b?.matrix : b?.anomaly_matrix;
  if (!m) {
    m = intents.map(() => outcomes.map(() => 0));
    const ii = new Map(intents.map(([k], i) => [k, i])), oi = new Map(outcomes.map(([k], i) => [k, i]));
    for (const r of (which === "all" ? run?.results : run?.anomalies) || []) {
      if (r.class && ii.has(r.class.intent) && oi.has(r.class.outcome)) m[ii.get(r.class.intent)][oi.get(r.class.outcome)]++;
    }
  }
  const rows = intents.map(([k, l], i) => ({ intent: k, label: l, cells: outcomes.map(([o], j) => ({ outcome: o, n: m[i]?.[j] || 0 })), total: (m[i] || []).reduce((a, n) => a + n, 0) }));
  const cols = outcomes.map(([o, l], j) => ({ outcome: o, label: l, total: rows.reduce((a, r) => a + r.cells[j].n, 0) }));
  return { rows, cols, total: rows.reduce((a, r) => a + r.total, 0), max: Math.max(0, ...rows.flatMap((r) => r.cells.map((c) => c.n))) };
}

/** The focus after opening one session on Anomalies (Overview, Search, Graph …): the class filter
 * stays only when the session passes it, and the scope widens to all sessions when it is no anomaly,
 * so the selected session's row is always in the table. */
export function focusForSession(focus, run, sid) {
  const anomaly = (run?.anomalies || []).find((a) => a.session_id === sid);
  const row = anomaly || (run?.results || []).find((r) => r.session_id === sid);
  const cls = focus.cls && row && classMatch(row, focus.cls) ? focus.cls : null;
  const anScope = row && !anomaly ? "all" : focus.anScope || "anomalies";
  return { ...focus, session: sid, cls, anScope };
}

/** Sort key of a class: intent in INTENTS order (attack first), then outcome in OUTCOMES order. */
export function classSortKey(c) {
  if (!c) return "9/9";
  const i = INTENTS.findIndex(([k]) => k === c.intent), o = OUTCOMES.findIndex(([k]) => k === c.outcome);
  return `${i < 0 ? 9 : i}/${o < 0 ? 9 : 4 - o}`;
}
