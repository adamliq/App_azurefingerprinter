// The kill chain of a campaign (entraprint/campaigns.py): the eight stages left to right, each
// with its first time and how long after the campaign's first stage, then the evidence of each
// stage reached, in the order the campaign reached them. A stage is shape + label + colour.
import { fmtTime } from "./format.js";
import { STAGES, STAGE_LABEL, STAGE_SHORT, fmtElapsed } from "../app/campaigns.js";

const SOURCE = { "sign-in": "sign-in", pattern: "known pattern", audit: "AuditLogs", keyvault: "Key Vault", activity: "Activity Log" };

/** Compact chips of the stages a campaign reached (in canonical order); the others are hollow. */
export function StageChips({ campaign, all = false }) {
  const seen = new Set((campaign?.kill_chain?.stages || []).map((s) => s.stage));
  const shown = all ? STAGES : STAGES.filter(([k]) => seen.has(k));
  return (
    <span class="fp-stagechips" role="list" aria-label={`Kill-chain stages: ${STAGES.filter(([k]) => seen.has(k)).map(([, l]) => l).join(", ") || "none"}`}>
      {shown.map(([k, label, short], i) => (
        <span key={k} role="listitem" class={`fp-stagechip st-${STAGES.findIndex((s) => s[0] === k)}${seen.has(k) ? " on" : ""}`} title={`${label}${seen.has(k) ? "" : ": not seen"}`} data-stage={k}>
          {short}
        </span>
      ))}
    </span>
  );
}

export function KillChain({ campaign }) {
  const kc = campaign?.kill_chain;
  if (!kc || !kc.stages?.length) return <div class="fp-muted fp-small">No kill-chain evidence for this campaign.</div>;
  const by = Object.fromEntries(kc.stages.map((s) => [s.stage, s]));
  const t0 = kc.first;
  const ordered = kc.progression.map((k) => by[k]).filter(Boolean);
  return (
    <div class="fp-killchain" data-testid="killchain">
      <div class="fp-small fp-muted" style={{ marginBottom: "6px" }}>
        {kc.stages.length} of {STAGES.length} stages, each first reached within {fmtElapsed(kc.elapsed_s)} of the first; evidence until {fmtTime(kc.last)}
        {kc.audits_tied ? ` · ${kc.audits_tied} AuditLogs event${kc.audits_tied === 1 ? "" : "s"} tied` : " · no AuditLogs event tied"}
        {kc.in_order === false ? " · reached out of the usual order" : ""}
      </div>
      <ol class="fp-kc-steps" aria-label="Kill-chain stages, left to right">
        {STAGES.map(([k, label], i) => {
          const s = by[k];
          return (
            <li key={k} class={`fp-kc-step st-${i}${s ? " on" : ""}`} data-stage={k} aria-label={`${label}: ${s ? fmtTime(s.ts) : "not seen"}`}>
              <span class="mark" aria-hidden="true">{s ? kc.progression.indexOf(k) + 1 : ""}</span>
              <span class="n">{label}</span>
              <span class="t">{s ? fmtTime(s.ts).slice(5, 16) : "not seen"}</span>
              {s && <span class="t">{s.ts === t0 ? "first" : `+${fmtElapsed(s.ts - t0)}`}</span>}
              {s?.sources?.includes("audit") && <span class="t src">AuditLogs</span>}
            </li>
          );
        })}
      </ol>
      <div class="fp-kc-evidence">
        {ordered.map((s) => {
          const i = STAGES.findIndex((x) => x[0] === s.stage);
          return (
            <div class={`fp-kc-stage st-${i}`} key={s.stage} data-stage={s.stage}>
              <div class="fp-row" style={{ gap: "8px" }}>
                <span class={`fp-stagechip st-${i} on`}>{STAGE_SHORT[s.stage]}</span>
                <b>{STAGE_LABEL[s.stage]}</b>
                <span class="fp-small fp-muted">{fmtTime(s.ts)}{s.tactic ? ` · ATT&CK ${s.tactic}` : ""}</span>
              </div>
              <ul class="fp-kc-ev">
                {s.evidence.map((e, j) => (
                  <li key={j}>
                    <span class="fp-small fp-muted fp-mono">{fmtTime(e.ts).slice(11, 19)}</span>{" "}
                    <span class={`fp-tag src-${e.source}`}>{SOURCE[e.source] || e.source}</span>{" "}
                    {e.text}
                    {e.join && <span class="fp-small fp-muted"> · tied {e.join}</span>}
                    {e.technique && <span class="fp-small fp-muted" title={e.technique}> · {e.technique.split(" ")[0]}</span>}
                  </li>
                ))}
                {s.evidence_more > 0 && <li class="fp-muted fp-small">+{s.evidence_more} more</li>}
              </ul>
              {s.attack?.length > 0 && <div class="fp-small fp-muted">ATT&CK: {s.attack.join("; ")}{s.attack_more ? ` +${s.attack_more}` : ""}</div>}
            </div>
          );
        })}
      </div>
    </div>
  );
}
