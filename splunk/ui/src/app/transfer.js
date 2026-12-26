// Export and import (DESIGN.md "Export and import"): the files the page writes and reads.
// Pure functions, no DOM: engine.js calls them, test/app.test.mjs tests them, and the Python twin
// is entraprint/transfer.py (the CLI's `detect --ui-report FILE` writes the same Report JSON).
//
//   entraprint-run v1       {format, version, engine, exported_at, exported_by, label?,
//                            run: {meta: <the "_run" row>, blocks: {name: block}, results: [session]}}
//   entraprint-config v1    {..., baseline, cfg: <Config.to_dict()>, page: <page preferences>}
//   entraprint-baseline v1  {..., baseline, info: <entraprintstate action=info>, sessions: [action=sessions]}

export const RUN_FORMAT = "entraprint-run";
export const CONFIG_FORMAT = "entraprint-config";
export const BASELINE_FORMAT = "entraprint-baseline";
export const VERSION = 1;
export const MAX_BYTES = 64 * 1024 * 1024; // checked on the File before it is read
const MAX_CONFIG_BYTES = 1024 * 1024;

const isNum = (v) => typeof v === "number" && Number.isFinite(v);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

export function envelope(format, version, body, now = Date.now()) {
  return { format, version: VERSION, engine: version || "", exported_at: new Date(now).toISOString().replace(/\.\d+Z$/, "Z"), exported_by: "page", ...body };
}

/** fields buildRun adds to each session; dropped on export so a file holds what the engine returned */
const DERIVED = new Set(["risk", "signal_kinds"]);
const plain = (r) => { const o = {}; for (const k of Object.keys(r)) if (!DERIVED.has(k)) o[k] = r[k]; return o; };

/**
 * the "_run" row of a run the page holds: the one buildRun parsed (run.meta, kept for every run, so
 * engine, score_distribution and any key a later feature adds pass through unchanged), plus what the
 * page added after it (the source and range, an IP scan's IP). Rebuilt from the summary only for a
 * run object that has no meta.
 */
export function runMeta(run) {
  const s = run.summary || {};
  if (run.meta) {
    const m = { ...run.meta };
    if (m.source == null && s.source) m.source = s.source;
    if (m.ip == null && s.ip) m.ip = s.ip;
    return m;
  }
  const m = { baseline: run.baseline, records: s.records, skipped: s.skipped, sessions: s.sessions, anomalies: s.anomalies,
    thresholds: run.thresholds, at: run.at / 1000, learned: s.learned || 0, timing: s.timing || null, source: s.source || null };
  if (s.ip) m.ip = s.ip;
  return m;
}

/** the open run as a Report JSON object */
export function reportFromRun(run, { version, label, now } = {}) {
  if (!run) throw new Error("No run to export: analyse a window or open a report first");
  const doc = envelope(RUN_FORMAT, version, { run: { meta: runMeta(run), blocks: run.x || {}, results: run.results.map(plain) } }, now);
  if (label) doc.label = label;
  return doc;
}

/** a file name for the run: entraprint-run-<baseline>-<yyyymmddhhmm>.<ext> */
export function runFileName(run, ext) {
  const at = Number.isFinite(run?.at) ? new Date(run.at).toISOString().slice(0, 16).replace(/[-:T]/g, "") : "run";
  const b = String(run?.baseline || "baseline").replace(/[^A-Za-z0-9_.-]/g, "_");
  return `entraprint-run-${b}-${at}.${ext}`;
}

/** one session per line, as the engine returned it */
export const resultsJsonl = (run) => run.results.map((r) => JSON.stringify(plain(r))).join("\n") + (run.results.length ? "\n" : "");

export const CSV_COLUMNS = ["start", "end", "identity", "display", "kind", "types", "verdict", "risk", "nn_score", "own_history_score",
  "cluster", "summary", "signals", "catalogue", "attack_techniques", "ips", "session_id", "top_pattern", "cisa",
  "class"];
// the session's archetype (archetypes.py): id, readable label and whether it is emerging (1 / 0)
CSV_COLUMNS.push("archetype", "archetype_label", "archetype_emerging");
// Azure Key Vault (kvreport.compact, the session's "keyvault"): requests by operation class, vaults,
// distinct objects touched and the Key Vault signals; empty for a session without Key Vault requests
CSV_COLUMNS.push("kv_ops", "kv_vaults", "kv_distinct_objects", "kv_signals");
const kvOps = (k) => Object.entries(k?.ops || {}).map(([c, n]) => `${c} x${n}`);
// Azure Storage (streport.compact, the session's "storage"): requests by operation class, accounts,
// distinct objects read / written / deleted, bytes read and the storage signals; empty without storage
CSV_COLUMNS.push("st_ops", "st_accounts", "st_objects", "st_bytes_out", "st_signals");
const iso = (t) => (isNum(t) ? new Date(t * 1000).toISOString().replace(/\.\d+Z$/, "Z") : "");
/** a CSV cell; text that a spreadsheet would run as a formula (= + - @) is prefixed with ' */
export function csvCell(v) {
  if (v === null || v === undefined) return "";
  let s = Array.isArray(v) ? v.join("; ") : String(v);
  if (typeof v !== "number" && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
/** one row per session given (all sessions, the anomalies, or the rows a table shows): the key columns */
export function resultsCsv(rows) {
  const lines = [CSV_COLUMNS.join(",")];
  for (const r of rows) {
    const ips = [...new Set((r.edges || []).map((e) => e.ip).filter(Boolean))];
    const an = r.analysis || {};
    const v = {
      start: iso(r.start), end: iso(r.end), identity: r.entity, display: r.display, kind: r.kind, types: (r.types || []).join("+"),
      verdict: an.verdict || (r.types?.length ? "" : "normal"), risk: an.risk_score ?? 0, nn_score: r.nn_score, own_history_score: r.own_history_score,
      cluster: typeof r.cluster === "object" && r.cluster ? r.cluster.id : r.cluster, summary: an.summary, signals: (r.signals || []).map((s) => s.text),
      attack_techniques: an.attack_techniques, catalogue: an.catalogue || [...new Set((r.signals || []).flatMap((s) => s.catalogue || []))], ips, session_id: r.session_id,
      // the best known-pattern match (patternrun.py) and the CISA ARTEX strength (cisa_report.py)
      top_pattern: r.patterns?.[0] ? `${r.patterns[0].name} (${Number(r.patterns[0].score).toFixed(2)}, ${r.patterns[0].confidence})` : "",
      cisa: r.cisa?.strength || "",
      // the two-axis class (classify.py): "intent/outcome"
      class: r.class ? `${r.class.intent}/${r.class.outcome}` : "",
    };
    const ar = r.archetype || {};
    Object.assign(v, { archetype: ar.id || "", archetype_label: ar.id ? ar.label : "", archetype_emerging: ar.id ? (ar.emerging ? 1 : 0) : "" });
    const kv = r.keyvault;
    Object.assign(v, kv ? {
      kv_ops: kvOps(kv), kv_vaults: Object.keys(kv.vaults || {}).filter(Boolean),
      kv_distinct_objects: (kv.objects || []).length + (kv.objects_more || 0),
      kv_signals: (r.signals || []).filter((s) => String(s.kind || "").startsWith("kv_")).map((s) => s.kind),
    } : { kv_ops: "", kv_vaults: "", kv_distinct_objects: "", kv_signals: "" });
    const st = r.storage;
    Object.assign(v, st ? {
      st_ops: kvOps(st), st_accounts: Object.keys(st.accounts || {}).filter(Boolean),
      st_objects: (st.objects_read || 0) + (st.objects_written || 0) + (st.objects_deleted || 0),
      st_bytes_out: st.bytes_out || 0,
      st_signals: (r.signals || []).filter((s) => String(s.kind || "").startsWith("st_")).map((s) => s.kind),
    } : { st_ops: "", st_accounts: "", st_objects: "", st_bytes_out: "", st_signals: "" });
    lines.push(CSV_COLUMNS.map((c) => csvCell(v[c])).join(","));
  }
  return lines.join("\r\n") + "\r\n";
}

class ImportError extends Error {}
const need = (ok, msg) => { if (!ok) throw new ImportError(msg); };

/** what a parsed file is: "run", "config", "baseline" or null */
export const kindOf = (doc) => (!isObj(doc) ? null : doc.format === RUN_FORMAT ? "run" : doc.format === CONFIG_FORMAT ? "config" : doc.format === BASELINE_FORMAT ? "baseline" : null);

/** JSON text -> object, with the file's name in the error */
export function parseJson(text, name = "the file") {
  try { return JSON.parse(text); } catch (e) { throw new ImportError(`${name}: not JSON (${e.message})`); }
}

function checkVersion(doc, name) {
  need(Number.isInteger(doc.version) && doc.version >= 1, `${name}: no format version`);
  need(doc.version <= VERSION, `${name}: written by a newer entraprint (format version ${doc.version}); this page reads version ${VERSION}`);
}

/** Check a Report JSON (the same rules as transfer.py validate_report); returns it, or throws with the reason. */
export function validateReport(doc, name = "the file") {
  need(isObj(doc), `${name}: not a JSON object`);
  if (doc.format === CONFIG_FORMAT) throw new ImportError(`${name}: a config JSON, not a report (drop it on the Data tab to compare and apply it)`);
  need(doc.format === RUN_FORMAT, `${name}: not an entraprint report (format is ${JSON.stringify(doc.format ?? null)}, expected "${RUN_FORMAT}")`);
  checkVersion(doc, name);
  const run = doc.run;
  need(isObj(run), `${name}: no run`);
  need(isObj(run.meta), `${name}: the run has no meta`);
  need(typeof run.meta.baseline === "string", `${name}: the run names no baseline`);
  need(isNum(run.meta.at), `${name}: the run has no analysis time`);
  need(run.blocks === undefined || isObj(run.blocks), `${name}: blocks is not an object`);
  need(Array.isArray(run.results), `${name}: the run has no results list`);
  run.results.forEach((r, i) => {
    const where = `${name}: session ${i + 1}`;
    need(isObj(r), `${where} is not an object`);
    need(typeof r.session_id === "string" && typeof r.entity === "string", `${where} has no session_id or entity`);
    need(isNum(r.start), `${where} has no start time`);
    need(Array.isArray(r.types) && Array.isArray(r.signals), `${where} has no types or signals`);
    need(r.types.every((t) => typeof t === "string"), `${where}: a type is not a string`);
    r.signals.forEach((sg, j) => need(isObj(sg) && typeof sg.kind === "string", `${where}: signal ${j + 1} is not an object with a kind`));
    need(isNum(r.nn_score), `${where} has no nn_score`);
    need(r.edges == null || Array.isArray(r.edges), `${where}: edges is not a list`);
    need(r.edges == null || r.edges.every(isObj), `${where}: an edge is not an object`);
    need(r.cluster == null || isObj(r.cluster), `${where}: cluster is not an object`);
    if (r.types.length) need(isObj(r.analysis) && isNum(r.analysis.risk_score), `${where} is an anomaly without its analysis`);
  });
  return doc;
}

/** a Report JSON's text -> the validated object */
export function parseReport(text, name = "the file", size = text.length) {
  need(size <= MAX_BYTES, `${name}: ${size.toLocaleString("en")} bytes; the limit is ${MAX_BYTES.toLocaleString("en")} (64 MB)`);
  return validateReport(parseJson(text, name), name);
}

/** a Report JSON -> the rows of entraprintdetect output=ui, for EngineClient.buildRun; sessions get the fields the page reads */
export function rowsFromReport(doc) {
  const { meta, blocks = {}, results } = doc.run;
  const rows = [{ session_id: "_run", json: JSON.stringify(meta) }];
  for (const [k, b] of Object.entries(blocks)) rows.push({ session_id: `_x:${k}`, json: JSON.stringify({ session_id: `_x:${k}`, block: b }) });
  for (const r of results) {
    const s = { ...r, edges: r.edges ?? [], vector: r.vector ?? [], neighbours: r.neighbours ?? null, end: r.end ?? r.start };
    rows.push({ session_id: r.session_id, json: JSON.stringify(s) });
  }
  return rows;
}

// ---- configuration

/** page preferences a config JSON carries (engine.js DEFAULT_SETTINGS) */
export const PAGE_KEYS = ["baseline", "baseSearch", "baselineEarliest", "baselineLatest", "detectEarliest", "detectLatest"];
const SPLUNK_TIME = /^[A-Za-z0-9@+\-.: ]{0,40}$/;
const THRESHOLDS = ["outlier_threshold", "cluster_threshold"];
const BUILD_KEYS = new Set(["idle_gap", "window", "max_session", "min_events", "kinds", "hosting_asns", "min_history"]);
const WATCH_KEYS = new Set(["break_glass", "privileged", "threat_ips"]);

export function configDoc({ baseline, cfg, settings, version, now }) {
  const page = {};
  for (const k of PAGE_KEYS) if (settings && settings[k] !== undefined) page[k] = settings[k];
  return envelope(CONFIG_FORMAT, version, { baseline, cfg: cfg || {}, page }, now);
}

export function parseConfig(text, name = "the file", size = text.length) {
  need(size <= MAX_CONFIG_BYTES, `${name}: ${size.toLocaleString("en")} bytes is too large for a config JSON (1 MB)`);
  const doc = parseJson(text, name);
  need(isObj(doc), `${name}: not a JSON object`);
  if (doc.format === RUN_FORMAT) throw new ImportError(`${name}: a report, not a config JSON`);
  need(doc.format === CONFIG_FORMAT, `${name}: not an entraprint config (format is ${JSON.stringify(doc.format ?? null)}, expected "${CONFIG_FORMAT}")`);
  checkVersion(doc, name);
  need(doc.cfg === undefined || isObj(doc.cfg), `${name}: cfg is not an object`);
  need(doc.page === undefined || isObj(doc.page), `${name}: page is not an object`);
  return doc;
}

const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

/**
 * Compare a config JSON with what is in use: one row per key that differs (or is the same), with
 * whether the page applies it and, if not, why. Applied: the two thresholds (entraprintstate
 * action=set, admin_all_objects; not in the static demo or while a report is open) and the
 * time ranges of the page. Everything else is listed with the reason it is not applied.
 * -> [{scope: "cfg"|"page", key, current, imported, action: "apply"|"same"|"skip", reason}]
 */
export function configDiff({ cfg, settings }, doc, { canSetThresholds = true, thresholdsWhy = "" } = {}) {
  const rows = [];
  for (const [key, val] of Object.entries(doc.cfg || {})) {
    const current = cfg ? cfg[key] : undefined;
    const row = { scope: "cfg", key, current, imported: val };
    if (cfg && same(current, val)) row.action = "same";
    else if (THRESHOLDS.includes(key)) {
      if (!isNum(val) || Math.abs(val) > 1) Object.assign(row, { action: "skip", reason: "not a number from -1 to 1" });
      else if (!cfg) Object.assign(row, { action: "skip", reason: "no baseline yet: build one first" });
      else if (!canSetThresholds) Object.assign(row, { action: "skip", reason: thresholdsWhy || "cannot be saved here" });
      else Object.assign(row, { action: "apply", reason: "saved in the baseline (admin_all_objects)" });
    } else if (cfg && !(key in cfg)) Object.assign(row, { action: "skip", reason: "not a setting of this entraprint version" });
    else if (WATCH_KEYS.has(key)) Object.assign(row, { action: "skip", reason: "a watch list: set it with the CLI options (--break-glass, --privileged, --threat-ips) when the baseline is built" });
    else if (BUILD_KEYS.has(key)) Object.assign(row, { action: "skip", reason: "fixed when the baseline is built: rebuild it with this value (CLI option or a new baseline)" });
    else Object.assign(row, { action: "skip", reason: "part of the baseline's build: change it by rebuilding the baseline" });
    rows.push(row);
  }
  for (const [key, val] of Object.entries(doc.page || {})) {
    const current = settings ? settings[key] : undefined;
    const row = { scope: "page", key, current, imported: val };
    if (same(current, val)) row.action = "same";
    else if (!PAGE_KEYS.includes(key)) Object.assign(row, { action: "skip", reason: "not a page preference" });
    else if (key === "baseSearch") Object.assign(row, { action: "skip", reason: "SPL from a file is never saved automatically: paste it in Settings if you trust it" });
    else if (key === "baseline") Object.assign(row, { action: "skip", reason: "choose the baseline in Settings; thresholds go to the baseline open now" });
    else if (typeof val !== "string" || !SPLUNK_TIME.test(val)) Object.assign(row, { action: "skip", reason: "not a Splunk time (-7d@d, now, an epoch)" });
    else Object.assign(row, { action: "apply", reason: "a page preference (this browser)" });
    rows.push(row);
  }
  return rows;
}

/** the rows to apply -> {cfg, settings} for EngineClient.setConfig */
export function configPatch(rows) {
  const cfg = {}, settings = {};
  for (const r of rows) if (r.action === "apply") (r.scope === "cfg" ? cfg : settings)[r.key] = r.imported;
  return { cfg: Object.keys(cfg).length ? cfg : null, settings: Object.keys(settings).length ? settings : null };
}

export function baselineDoc({ baseline, info, sessions, version, now }) {
  return envelope(BASELINE_FORMAT, version, { baseline, info, sessions }, now);
}
