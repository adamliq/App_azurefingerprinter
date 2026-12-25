// The known-pattern library on the page (entraprint/patternrun.py writes the block
// run.x.patterns; every session of the run carries its top matches as `patterns`).
// Pure functions, so node --test can check them without a browser.

export const FAMILIES = ["attack", "abuse", "benign"];

/** The library rows with this run's counts, in library order. `block` is run.x.patterns. */
export function libraryRows(block) {
  if (!block || !Array.isArray(block.patterns)) return [];
  return block.patterns.map((p) => ({
    ...p,
    sessions: p.sessions || 0, identities: p.identities || 0, anomalies: p.anomalies || 0, top: p.top || 0,
    mitreIds: (p.mitre || []).map((m) => String(m).split(" ")[0]),
  }));
}

/**
 * The sessions of the run that matched pattern `id`, best score first. Every session of a page run
 * carries `patterns`; when a run has only its anomalies, the block's (bounded) match list is used.
 * Returns { rows, more } where `more` counts sessions the block left out.
 */
export function sessionsOf(run, id) {
  if (!run || !id) return { rows: [], more: 0 };
  const rows = [];
  for (const r of run.results || []) {
    const m = (r.patterns || []).find((x) => x.id === id);
    if (m) rows.push({ ...r, match: m, rank: r.patterns.indexOf(m) });
  }
  if (rows.length || (run.results || []).some((r) => r.patterns)) {
    rows.sort((a, b) => b.match.score - a.match.score || (b.analysis?.risk_score ?? -1) - (a.analysis?.risk_score ?? -1) || a.start - b.start);
    return { rows, more: 0 };
  }
  const p = (run.x?.patterns?.patterns || []).find((x) => x.id === id);
  return {
    rows: (p?.matches || []).map((m) => ({ session_id: m.session_id, entity: m.entity, display: m.display, kind: m.kind, start: m.start, types: m.types || (m.anomaly ? ["OUTLIER"] : []),
      match: { id, score: m.score, confidence: m.confidence }, rank: 0 })),
    more: p?.matches_more || 0,
  };
}

/** One line per predicate of a definition, for the pattern's detail ("require", "any of", ...). */
export function describe(def) {
  const op = { ">=": "≥", "<=": "≤", "==": "=" };
  const one = (p) => {
    const w = p.weight !== undefined && p.weight !== 1 ? ` ×${p.weight}` : "";
    if (p.what === "kind") return `identity kind ${p.arg}${w}`;
    if (p.what === "sig") {
      const v = p.value ?? 1;
      if ((p.op || ">=") === "<=" && v === 0) return `no ${p.arg} signal${w}`;
      return `signal ${p.arg}${v > 1 ? ` (severity ${op[p.op || ">="]} ${v})` : ""}${w}`;
    }
    return `${p.arg} ${op[p.op || ">="]} ${p.value ?? 1}${w}`;
  };
  return [["require", "All of"], ["any_of", "Any of"], ["support", "Supported by"], ["against", "Against"]]
    .filter(([k]) => (def?.[k] || []).length)
    .map(([k, label]) => ({ key: k, label, items: def[k].map((p) => ({ rule: one(p), text: (p.text || "").replace(/\{v[^}]*\}/g, "n") })) }));
}
