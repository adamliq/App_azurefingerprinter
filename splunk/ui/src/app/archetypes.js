// Archetypes on the page (entraprint/archetypes.py writes the block run.x.archetypes; every session
// of the run carries its archetype as `archetype`: {id, label, status, emerging, sim}).
// Pure functions, so node --test can check them without a browser.

export const STATUS_LABELS = {
  new: "new behaviour", grown: "grown", vanished: "vanished", drift: "drift", stable: "stable", absent: "absent",
};

/** The block, or null when the run has none (an old run, a run from a baseline saved before archetypes). */
export function archetypeBlock(run) {
  const b = run?.x?.archetypes;
  return b && typeof b === "object" ? b : null;
}

/**
 * The rows of one section: "emerging" (new groups, then grown archetypes), "vanished", or "drift".
 * Drift lists every archetype whose live centre was measured (enough live sessions), lowest
 * similarity first, so the feature changes can be read even when none crossed the threshold;
 * `drifting` marks the ones that did.
 */
export function sectionRows(block, which) {
  if (!block?.available) return [];
  if (which === "drift") {
    const measured = (block.archetypes || []).filter((a) => a.similarity !== null && a.similarity !== undefined);
    return measured.map((a) => ({ ...a, drifting: a.status === "drift" }))
      .sort((a, b) => a.similarity - b.similarity || (a.id < b.id ? -1 : 1));
  }
  return (block[which] || []).map((a) => ({ ...a }));
}

/** Every archetype of the block by id (baseline ones and this run's new groups). */
export function archetypeIndex(block) {
  const m = new Map();
  for (const a of block?.archetypes || []) m.set(a.id, a);
  for (const a of block?.emerging || []) m.set(a.id, a);
  return m;
}

/**
 * The run's sessions in archetype `id`: anomalies first (riskiest first), then by similarity to it.
 * A run without per-session archetypes (an imported report with anomalies only) falls back to the
 * block's bounded member list; `more` counts the ones it left out.
 */
export function membersOf(run, id, block = archetypeBlock(run)) {
  if (!run || !id) return { rows: [], more: 0 };
  const rows = (run.results || []).filter((r) => r.archetype?.id === id);
  if (rows.length || (run.results || []).some((r) => r.archetype)) {
    rows.sort((a, b) => (b.types.length > 0) - (a.types.length > 0) || (b.analysis?.risk_score ?? -1) - (a.analysis?.risk_score ?? -1)
      || (b.archetype.sim ?? 0) - (a.archetype.sim ?? 0) || a.start - b.start);
    return { rows, more: 0 };
  }
  const a = archetypeIndex(block).get(id);
  return {
    rows: (a?.members || []).map((m) => ({ ...m, types: m.types || [], archetype: { id, sim: m.sim } })),
    more: a?.members_more || 0,
  };
}

/** "12%" for a share in [0, 1]; "–" for none. */
export const pct = (x, digits = 0) => (x === null || x === undefined || Number.isNaN(x) ? "–" : `${(100 * x).toFixed(digits)}%`);

/** The one-line summary of the block for the section headers. */
export function summaryText(block) {
  if (!block) return "This run has no archetypes block.";
  if (!block.available) return block.note || "Archetypes are not available for this run.";
  const s = block.summary || {};
  const b = block.baseline || {};
  return `${b.archetypes} archetypes in the baseline (${b.sessions} sessions, ${b.unassigned} in none); this run: `
    + `${s.emerging} emerging (${s.new} new, ${s.grown} grown), ${s.vanished} vanished, ${s.drift} drifting.`;
}

/** The feature rows of an archetype for its detail table, with the change in share. */
export function featureRows(a) {
  return (a?.features || []).map((f) => ({ ...f, delta: f.base === null || f.live === null || f.base === undefined || f.live === undefined ? null : f.live - f.base }));
}
