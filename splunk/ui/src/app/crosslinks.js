// Where the wave-2 features meet: campaigns (campaigns.py), the two-axis class (classify.py) and
// archetypes (archetypes.py). Pure functions over the open run, so node --test can check them.
//
//   campaignClasses(run, c)      the class of the campaign's member sessions: counts per intent/outcome and the worst
//   campaignsOfArchetype(run, id) the campaigns that share sessions with an archetype: [{id, label, sessions}]
//   campaignsByIp(run)           Map ip -> [campaign id] from the campaigns block's IP lists
//   findCampaigns(run, check)    the campaigns a header search finds (an id, label, identity... or an address / range)
//   findArchetypes(run, check)   the archetypes a header search finds (an id or a word of the label)
import { campaignsBlock, filterCampaigns, membersOf } from "./campaigns.js";
import { archetypeBlock, archetypeIndex } from "./archetypes.js";
import { classSortKey } from "./classify.js";
import { inCidr } from "./target.js";

export const MAX_FOUND = 20;

/**
 * The member sessions' classes: {cells: [[ "intent/outcome", n ]] most first, worst: class | null, classified, members}.
 * The worst class is the first by classSortKey: attack before abuse ... before benign, and within an intent the
 * furthest outcome (acted before succeeded ... before attempted).
 */
export function campaignClasses(run, c) {
  const members = membersOf(run, c);
  const byId = new Map((run?.results || []).map((r) => [r.session_id, r]));
  const counts = new Map();
  let worst = null, classified = 0;
  for (const m of members) {
    const cls = m.class || byId.get(m.session_id)?.class;
    if (!cls?.intent) continue;
    classified++;
    const k = `${cls.intent}/${cls.outcome}`;
    counts.set(k, (counts.get(k) || 0) + 1);
    if (!worst || classSortKey(cls) < classSortKey(worst)) worst = { intent: cls.intent, outcome: cls.outcome };
  }
  const cells = [...counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  return { cells, worst, classified, members: members.length };
}

/** The campaigns whose member sessions are in archetype `id` (the run's per-session keys), most shared sessions first. */
export function campaignsOfArchetype(run, id) {
  const block = campaignsBlock(run);
  if (!block || !id) return [];
  const n = new Map();
  for (const r of run.results || []) if (r.campaign && r.archetype?.id === id) n.set(r.campaign, (n.get(r.campaign) || 0) + 1);
  const byId = new Map((block.campaigns || []).map((c) => [c.id, c]));
  return [...n.entries()].filter(([k]) => byId.has(k)).map(([k, sessions]) => ({ id: k, label: byId.get(k).label, sessions }))
    .sort((a, b) => b.sessions - a.sessions || (a.id < b.id ? -1 : 1));
}

/** ip -> [campaign ids] (the block lists each campaign's IPs, at most caps.ips of them). */
export function campaignsByIp(run) {
  const m = new Map();
  for (const c of campaignsBlock(run)?.campaigns || []) {
    for (const x of c.ips || []) { if (!m.has(x.ip)) m.set(x.ip, []); m.get(x.ip).push(c.id); }
  }
  return m;
}

/** check: lookup.checkSearch's result. Text: filterCampaigns' match; an address or range: the campaigns with an IP in it. */
export function findCampaigns(run, check) {
  const all = campaignsBlock(run)?.campaigns || [];
  if (!check?.ok || !all.length) return { rows: [], more: 0 };
  const rows = check.kind === "text" ? filterCampaigns(all, { q: check.query })
    : all.filter((c) => (c.ips || []).some((x) => inCidr(check.net, x.ip)));
  rows.sort((a, b) => b.max_risk - a.max_risk || (a.id < b.id ? -1 : 1));
  return { rows: rows.slice(0, MAX_FOUND), more: Math.max(0, rows.length - MAX_FOUND) };
}

/** Text only: an archetype whose id is the query, or whose label contains it. */
export function findArchetypes(run, check) {
  const block = archetypeBlock(run);
  if (!check?.ok || check.kind !== "text" || !block?.available) return { rows: [], more: 0 };
  const q = check.query.toLowerCase();
  const rows = [...archetypeIndex(block).values()].filter((a) => a.id.toLowerCase() === q || (q.length >= 3 && (a.label || "").toLowerCase().includes(q)));
  return { rows: rows.slice(0, MAX_FOUND), more: Math.max(0, rows.length - MAX_FOUND) };
}

/** The Patterns tab section that lists an archetype (focus.archetype.section), or null when no section lists it. */
export function archetypeSection(a) {
  if (!a) return null;
  if (a.status === "new" || a.status === "grown") return "emerging";
  if (a.status === "vanished") return "vanished";
  return a.similarity !== null && a.similarity !== undefined ? "drift" : null;
}
