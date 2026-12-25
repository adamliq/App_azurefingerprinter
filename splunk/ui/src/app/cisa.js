// CISA ARTEX indicators: the page's pure helpers (entraprint/cisa.py makes the data; the
// components are in src/ui/cisa.jsx). Tested in test/app.test.mjs.
import { fmtNum } from "../ui/format.js";

export const STRENGTH = {
  strong: "a high-confidence indicator, or the rule's strong clause",
  medium: "a medium-confidence indicator, or the rule's medium clause",
  weak: "low-confidence indicators only (a listed address, a generic string): context, never an anomaly alone",
};
export const IP_ROLE = { attributed: "the sign-in address is listed", shared: "the sign-in address is a listed shared egress (VPN, WARP …)" };

/** "c261455:280@a" -> "c261455:280" */
export const baseId = (id) => String(id).split("@")[0];

/** Whether a row matches the Anomalies filter: "any", "hit" (any strength) or one strength. */
export function cisaMatch(row, f) {
  if (!f || f === "any") return true;
  const s = row?.cisa?.strength;
  return f === "hit" ? !!s : s === f;
}

/** Categories as "ua 4 · ip 4 · account 1", most records first. */
export const catsText = (cats) => Object.entries(cats || {}).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
  .map(([c, n]) => `${c} ${fmtNum(n)}`).join(" · ");

/** Overview/Anomalies: the run's hits (run.x.cisa.hits), one line. */
export function cisaRunText(block) {
  const h = block?.hits;
  if (!block?.enabled) return "CISA matching is off";
  if (!h || !h.records) return "no CISA ARTEX indicator hits";
  return `CISA ARTEX: ${fmtNum(h.records)} records in ${fmtNum(h.sessions)} sessions (${fmtNum(h.by_strength.strong)} strong, ${fmtNum(h.by_strength.medium)} medium, ${fmtNum(h.by_strength.weak)} weak), ${fmtNum(h.ips)} IP${h.ips === 1 ? "" : "s"}, ${fmtNum(h.identities)} identit${h.identities === 1 ? "y" : "ies"}`;
}
