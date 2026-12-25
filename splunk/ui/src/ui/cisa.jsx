// CISA ARTEX indicators (rule 261455): the engine matches the compiled table against every
// sign-in and audit record (entraprint/cisa.py) and reports ids only. The page shows the
// per-session block (anomaly.cisa), the report block (run.x.cisa) and the table's provenance.
import { Fragment } from "preact";
import { fmtNum } from "./format.js";
import { STRENGTH, IP_ROLE, catsText } from "../app/cisa.js";

export { STRENGTH, baseId, cisaMatch, catsText, cisaRunText } from "../app/cisa.js";

/** A small badge: CISA + strength, colour + text (never colour alone). */
export function CisaBadge({ cisa }) {
  if (!cisa?.strength) return null;
  return <span class={`fp-badge cisa-${cisa.strength}`} title={`CISA ARTEX indicators (rule 261455): ${cisa.strength} - ${STRENGTH[cisa.strength] || ""}`}>
    <span class="dot" />CISA {cisa.strength}</span>;
}

/** The session panel's block: strength, categories (records per category), ids and the rule. */
export function CisaSection({ cisa, table, url }) {
  if (!cisa) return null;
  const href = url || table?.url;
  return (
    <div class="fp-cisa" data-cisa={cisa.strength}>
      <h3>CISA ARTEX indicators</h3>
      <div class="fp-row"><CisaBadge cisa={cisa} /><span class="fp-small fp-muted">{STRENGTH[cisa.strength]}</span></div>
      <dl class="fp-kv" style={{ margin: "6px 0" }}>
        <dt>Categories</dt><dd>{catsText(cisa.categories) || "–"} <span class="fp-small fp-muted">(records per category)</span></dd>
        <dt>Records</dt><dd>{fmtNum(cisa.signins)} sign-ins{cisa.audits ? `, ${fmtNum(cisa.audits)} audit events` : ""}{cisa.ip ? ` · ${IP_ROLE[cisa.ip] || cisa.ip}` : ""}{cisa.clause ? ` · rule clause ${cisa.clause}` : ""}</dd>
        {cisa.ips?.length > 0 && <><dt>Addresses</dt><dd class="fp-mono">{cisa.ips.join(", ")}{cisa.ips_more ? ` +${fmtNum(cisa.ips_more)}` : ""}</dd></>}
        <dt>Indicator ids</dt><dd class="fp-mono fp-cisa-ids">{cisa.ids.join(" ")}{cisa.ids_more ? <span class="fp-muted"> +{fmtNum(cisa.ids_more)} more</span> : null}</dd>
        <dt>Table</dt><dd><span class="fp-mono">{cisa.table}</span>{href && <> · <a class="fp-link" href={href} target="_blank" rel="noopener noreferrer">CISA rule 261455 source</a></>}</dd>
      </dl>
      <p class="fp-small fp-muted" style={{ margin: 0 }}>Only ids are kept: "@a" marks a listed sign-in address, "@c" a listed caller address. The matched log text is never stored.</p>
    </div>
  );
}

/** The IP scan's CISA entry (profile.cisa), or nothing without hits. */
export function CisaIp({ cisa, table }) {
  if (!cisa) return null;
  return <><dt>CISA ARTEX</dt><dd data-ipcisa={cisa.strength}><CisaBadge cisa={cisa} /> {cisa.listed ? "address listed · " : ""}{catsText(cisa.categories)} · {fmtNum(cisa.signins)} sign-ins{cisa.audits ? `, ${fmtNum(cisa.audits)} audit events` : ""}, {fmtNum(cisa.identities)} identities
    <div class="fp-mono fp-small">{cisa.ids.join(" ")}{cisa.ids_more ? ` +${fmtNum(cisa.ids_more)}` : ""}{table ? ` · ${table}` : ""}</div></dd></>;
}

/** Settings: the compiled table, its provenance, and whether matching is on. */
export function CisaRulesCard({ info, Card }) {
  if (!info?.table) return null;
  const t = info.table;
  const p = t.provenance || {};
  const counts = (o) => Object.entries(o || {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} ${fmtNum(n)}`).join(", ");
  return (
    <Card title="CISA ARTEX indicators" sub="CISA Sigma rule 261455 (ARTEX framework IOCs), compiled into a table the engine matches against the raw sign-in and audit records before parsing. Only indicator ids are kept; a strong or medium hit adds the CISA anomaly type, a weak one is context only.">
      <dl class="fp-kv fp-cisa-card">
        <dt>Matching</dt><dd data-cisa-enabled={info.enabled ? "on" : "off"}>{info.enabled ? "on" : "off"} <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>the baseline's cisa setting (entraprintstate action=set cisa=f turns it off)</span></dd>
        <dt>Rule</dt><dd>{t.rule?.title} · {t.rule?.incident} · {t.rule?.author} · level {t.rule?.level} · <b>TLP:{t.rule?.tlp}</b></dd>
        <dt>Source</dt><dd>{t.url ? <a class="fp-link" href={t.url} target="_blank" rel="noopener noreferrer">{t.url.replace(/^https:\/\//, "")}</a> : "–"}</dd>
        <dt>Retrieved</dt><dd>{p.retrieved || "–"} · rule dated {t.rule?.date}, modified {t.rule?.modified} · {p.modified === false ? "vendored unmodified" : "modified"}</dd>
        <dt>Rule sha256</dt><dd class="fp-mono" style={{ wordBreak: "break-all" }}>{p.sha256}</dd>
        <dt>Table</dt><dd><span class="fp-mono">{t.tag}</span> <span class="fp-small fp-muted">digest</span> <span class="fp-mono" style={{ wordBreak: "break-all" }}>{t.digest}</span></dd>
        <dt>Indicators</dt><dd>{fmtNum(t.indicators)} · {fmtNum(t.shared_egress)} shared-egress addresses</dd>
        <dt>By kind</dt><dd>{counts(t.by_category)}</dd>
        <dt>By match</dt><dd>{counts(t.by_mode)}</dd>
        <dt>Log sources</dt><dd>{(t.sources || []).join(", ")}</dd>
        <dt>Licence</dt><dd class="fp-small">{p.licence}</dd>
      </dl>
      {t.coverage && <details class="fp-details"><summary>Where each kind is looked for (Entra fields)</summary>
        <dl class="fp-kv">{Object.entries(t.coverage).map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd class="fp-small">{Object.entries(v).map(([src, f]) => `${src}: ${f}`).join(" · ")}</dd></Fragment>)}</dl>
      </details>}
      {t.not_observable?.length > 0 && <details class="fp-details"><summary>What Entra logs cannot show</summary>
        <ul class="fp-small" style={{ margin: "0 0 0 18px", padding: 0 }}>{t.not_observable.map((x) => <li key={x}>{x}</li>)}</ul>
      </details>}
    </Card>
  );
}
