// Threat IPs on the page: the pure part (no DOM). The engine's "ips" block (entraprint/ipstats.py)
// arrives as run.x.ips; the IP scan's result carries the same time lapse for its IP.

export const VERDICT_RANK = { benign: 0, suspicious: 1, likely_malicious: 2 };
export const BASELINE_LABEL = { returning: "returning", new_in_known_net: "new in known net", new: "new", not_compared: "not compared" };
export const AGGR_LABEL = { spray: "spray", shared: "shared", focused: "focused" };
export const ERROR_LABEL = { password: "wrong password or secret", mfa: "MFA denied or failed", ca: "Conditional Access",
  lockout: "smart lockout", unknown_account: "unknown account", unknown_app: "unknown app (password right)", other: "other" };

/** The run's Threat IPs block, or null (a run from before the feature). */
export const ipsBlock = (run) => run?.x?.ips || null;

/**
 * The top-IP table's rows: filter "all" | "anomalous" | "new" | "blocked" | "after_block",
 * verdict "any" | a threat verdict, q a case-free part of the IP, network, location, identity or attack.
 */
export function filterIpRows(rows, { filter = "all", verdict = "any", q = "" } = {}) {
  const needle = q.trim().toLowerCase();
  return (rows || []).filter((r) => {
    if (filter === "anomalous" && !r.anomalous_sessions) return false;
    if (filter === "new" && r.baseline !== "new" && r.baseline !== "new_in_known_net") return false;
    if (filter === "blocked" && !r.blocked) return false;
    if (filter === "after_block" && !r.success_after_block) return false;
    if (verdict !== "any" && r.threat_verdict !== verdict) return false;
    if (!needle) return true;
    const hay = [r.ip, r.net, ...(r.asns || []).map((a) => `AS${a}`), ...(r.hosting || []), ...(r.locations || []).map((l) => l[0]),
      ...(r.identity_list || []).flatMap((i) => [i[0], i[1]]), ...(r.attack_types || []).map((a) => a[0]), r.aggressiveness, r.baseline,
      ...(r.patterns || []).map((p) => p[0]), r.cisa?.strength ? `cisa ${r.cisa.strength}` : ""];
    return hay.some((x) => x && String(x).toLowerCase().includes(needle));
  });
}

/** {diff, pct, dir} of b against a ("up" | "down" | "flat"). */
export function delta(a, b) {
  const diff = (b || 0) - (a || 0);
  return { diff, pct: a ? Math.round((100 * diff) / a) : null, dir: diff > 0 ? "up" : diff < 0 ? "down" : "flat" };
}

/** A duration in seconds, short. */
export function fmtSpan(s) {
  if (s === null || s === undefined) return "–";
  if (s < 1) return "0 s";
  if (s < 120) return `${Math.round(s)} s`;
  if (s < 7200) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${(s / 3600).toFixed(1)} h`;
  return `${(s / 86400).toFixed(1)} d`;
}

export function stepLabel(s) {
  return s % 86400 === 0 ? `${s / 86400} day${s === 86400 ? "" : "s"}` : s % 3600 === 0 ? `${s / 3600} h` : `${s / 60} min`;
}

const STEPS = [60, 300, 900, 1800, 3600, 10800, 21600, 86400, 172800, 604800];

/** The bucket sizes a time lapse can be shown at: its own step and coarser ones it divides, while there are 2+ buckets. */
export function allowedSteps(tl) {
  if (!tl) return [];
  const span = tl.nb * tl.step;
  const out = [tl.step];
  for (const s of STEPS) if (s > tl.step && s % tl.step === 0 && span > s) out.push(s);
  return out;
}

const MAXED = new Set(["max_risk"]);
const PEAK = new Set(["sessions_active"]);

/**
 * Dense buckets of a time lapse at `step` (a multiple of its own): sums, except max_risk (the
 * maximum) and sessions_active (the peak). Returns {step, t0, nb, cols, rows: [{i, t, <col>: n}], active}.
 */
export function rebin(tl, cols, step) {
  if (!tl) return null;
  step = step && step % tl.step === 0 ? step : tl.step;
  const k0 = Math.floor(tl.t0 / step);
  const nb = Math.floor((tl.t0 + (tl.nb - 1) * tl.step) / step) - k0 + 1;
  const names = cols.slice(1);
  const rows = Array.from({ length: nb }, (_, i) => {
    const o = { i, t: (k0 + i) * step };
    for (const n of names) o[n] = 0;
    return o;
  });
  for (const r of tl.rows) {
    const j = Math.floor((tl.t0 + r[0] * tl.step) / step) - k0;
    const o = rows[j];
    names.forEach((n, c) => {
      const v = r[c + 1];
      o[n] = MAXED.has(n) || PEAK.has(n) ? Math.max(o[n], v) : o[n] + v;
    });
  }
  const active = rows.filter((o) => o.sign_ins || o.sessions_active).length;
  return { step, t0: k0 * step, nb, cols: names, rows, active };
}

const iso = (t) => new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16);
export const bucketText = (t, step) => `${iso(t)}–${step >= 86400 ? iso(t + step).slice(0, 10) : iso(t + step).slice(11)} UTC`;

/** One sentence about a bucket, for the cursor's read-out and the scrubber's value text. */
export function bucketSummary(o, step) {
  if (!o) return "";
  const bits = [`${o.sign_ins} sign-in${o.sign_ins === 1 ? "" : "s"}`];
  const out = [];
  if (o.succeeded) out.push(`${o.succeeded} succeeded`);
  if (o.failed) out.push(`${o.failed} failed`);
  if (o.interrupted) out.push(`${o.interrupted} interrupted`);
  if (o.blocked) out.push(`${o.blocked} blocked`);
  if (out.length) bits[0] += ` (${out.join(", ")})`;
  bits.push(`${o.sessions_active} session${o.sessions_active === 1 ? "" : "s"} active`);
  if (o.anomalous_started) bits.push(`${o.anomalous_started} anomalous session${o.anomalous_started === 1 ? "" : "s"} started (risk ${o.max_risk})`);
  return `${bucketText(o.t, step)}: ${bits.join(", ")}`;
}

/** CSV cell: quoted when needed, and a leading = + - @ made inert for spreadsheets. */
export function csvCell(v) {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n']/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** The time lapse's buckets as CSV: the bucket start (UTC ISO) and every column. */
export function timelineCsv(binned) {
  const head = ["bucket_start_utc", "bucket_seconds", ...binned.cols];
  const lines = [head.join(",")];
  for (const o of binned.rows) lines.push([new Date(o.t * 1000).toISOString(), binned.step, ...binned.cols.map((c) => o[c])].map(csvCell).join(","));
  return lines.join("\n");
}

/** The Threat IPs rows as CSV (the table's columns). */
export function ipRowsCsv(rows) {
  const cols = ["ip", "threat_verdict", "threat_risk", "verdict", "risk_score", "sign_ins", "successes", "failures", "interrupts", "blocked",
    "identities", "account_names_tried", "baseline", "aggressiveness", "sessions", "anomalous_sessions", "attack_types", "asns", "hosting",
    "first", "last", "active_days", "time_to_detect", "time_to_block", "success_after_block", "ip_success_after_block", "cisa", "patterns"];
  const v = (r, c) => (c === "attack_types" ? r.attack_types.map((a) => a[0]).join("; ") : c === "asns" ? r.asns.map((a) => `AS${a}`).join("; ")
    : c === "cisa" ? r.cisa?.strength || "" : c === "patterns" ? (r.patterns || []).map((p) => p[0]).join("; ")
    : c === "hosting" ? r.hosting.join("; ") : c === "first" || c === "last" ? new Date(r[c] * 1000).toISOString() : r[c]);
  return [cols.join(","), ...rows.map((r) => cols.map((c) => csvCell(v(r, c))).join(","))].join("\n");
}
