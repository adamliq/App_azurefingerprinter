// Campaigns on the page: the pure part (no DOM). The engine's "campaigns" block
// (entraprint/campaigns.py) arrives as run.x.campaigns; every member session carries `campaign`.

/** The eight kill-chain stages, in canonical order (the block repeats them as block.stages). */
export const STAGES = [
  ["recon", "Reconnaissance", "Recon"],
  ["initial_access", "Initial access", "Access"],
  ["credential_access", "Credential access", "Creds"],
  ["persistence", "Persistence", "Persist"],
  ["privilege_escalation", "Privilege escalation", "PrivEsc"],
  ["defense_evasion", "Defense evasion", "Evasion"],
  ["lateral_movement", "Lateral movement / collection", "Lateral"],
  ["impact", "Impact", "Impact"],
];
export const STAGE_LABEL = Object.fromEntries(STAGES.map(([k, l]) => [k, l]));
export const STAGE_SHORT = Object.fromEntries(STAGES.map(([k, , s]) => [k, s]));
export const STAGE_INDEX = Object.fromEntries(STAGES.map(([k], i) => [k, i]));
export const VERDICT_RANK = { benign: 0, suspicious: 1, likely_malicious: 2 };
export const LINK_KIND_LABEL = { ip: "IP", cluster: "CLUSTER", spray: "spray", consent: "consent", change: "change" };

/** The run's campaigns block, or null (a run from before the feature). */
export const campaignsBlock = (run) => run?.x?.campaigns || null;

/** The campaign with this id in the run, or null. */
export const campaignById = (run, id) => (id && campaignsBlock(run)?.campaigns?.find((c) => c.id === id)) || null;

/** The campaign of one session (its `campaign` key), or null. */
export function campaignOf(run, sessionId) {
  const r = run?.results?.find((x) => x.session_id === sessionId);
  return campaignById(run, r?.campaign);
}

/** The stages a campaign reached, in canonical order (set of stage ids). */
export const stagesOf = (c) => new Set((c?.kill_chain?.stages || []).map((s) => s.stage));

/**
 * The list's rows: status "all" | "new" | "continuing", verdict "any" | a verdict, stage "" | a
 * stage id the campaign must have reached, q a case-free part of the id, label, an IP, network,
 * identity, pattern, ATT&CK technique or link reason.
 */
export function filterCampaigns(rows, { status = "all", verdict = "any", stage = "", q = "" } = {}) {
  const needle = q.trim().toLowerCase();
  return (rows || []).filter((c) => {
    if (status !== "all" && c.status !== status) return false;
    if (verdict !== "any" && c.worst_verdict !== verdict) return false;
    if (stage && !stagesOf(c).has(stage)) return false;
    if (!needle) return true;
    const hay = [c.id, c.label, ...(c.ips || []).flatMap((x) => [x.ip, x.network, `AS${x.asn}`, x.asn_name]),
      ...(c.identities?.targeted || []), ...(c.identities?.compromised || []).flatMap((x) => [x.entity, x.display]),
      ...(c.members || []).flatMap((m) => [m.entity, m.display, m.session_id]), ...(c.patterns || []).map((p) => p[1]),
      ...(c.attack || []), ...(c.links || []).map((l) => `${l.label} ${l.value}`), ...(c.user_agents || [])];
    return hay.some((x) => x && String(x).toLowerCase().includes(needle));
  });
}

/** Every session of the run in the campaign (the block lists at most caps.members). */
export function membersOf(run, c) {
  if (!run || !c) return [];
  const rows = (run.results || []).filter((r) => r.campaign === c.id);
  return rows.length ? rows : (c.members || []);
}

/** The run's Threat IPs row of an IP, or null (the drawer opens only for a listed IP). */
export const ipRow = (run, ip) => run?.x?.ips?.rows?.find((r) => r.ip === ip) || null;

/** "Initial access → Persistence → Defense evasion": the campaign's progression. */
export const progressionText = (c, short = false) =>
  (c?.kill_chain?.progression || []).map((s) => (short ? STAGE_SHORT[s] : STAGE_LABEL[s]) || s).join(" → ");

/** A duration in seconds, short ("3 h 20 min", "45 s"). */
export function fmtElapsed(s) {
  if (s === null || s === undefined) return "–";
  if (s < 90) return `${Math.round(s)} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) { const h = Math.floor(s / 3600); const m = Math.round((s % 3600) / 60); return m ? `${h} h ${m} min` : `${h} h`; }
  return `${(s / 86400).toFixed(1)} d`;
}

const csvCell = (v) => {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

/** The list as CSV: one row per campaign. */
export function campaignsCsv(rows) {
  const head = ["id", "status", "label", "worst_verdict", "max_risk", "sessions", "identities_targeted", "identities_compromised",
    "first_seen", "last_seen", "stages", "ips", "patterns", "attack", "link_reasons"];
  const iso = (t) => (t ? new Date(t * 1000).toISOString() : "");
  const lines = [head.join(",")];
  for (const c of rows || []) {
    lines.push([c.id, c.status, c.label, c.worst_verdict, c.max_risk, c.sessions, c.identities?.targeted_total,
      (c.identities?.compromised || []).map((x) => x.entity).join(" "), iso(c.first_seen), iso(c.last_seen),
      (c.kill_chain?.progression || []).join(" "), (c.ips || []).map((x) => x.ip).join(" "),
      (c.patterns || []).map((p) => p[1]).join("; "), (c.attack || []).map((t) => t.split(" ")[0]).join(" "),
      (c.links || []).map((l) => `${l.label}: ${l.value}`).join("; ")].map(csvCell).join(","));
  }
  return lines.join("\n") + "\n";
}
