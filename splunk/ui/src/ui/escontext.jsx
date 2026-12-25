// Splunk ES context on the page (DESIGN.md "Splunk ES context"): the reusable ContextPanel (the
// session panel, the IP scan), the Anomalies table's "ES context" cell and the Settings card.
// Engine calls: context / runContext / contextSettings / setContextSettings / contextProbe
// (src/app/engine.js; the static demo answers "not available in the demo").
//
// Every Splunk string is rendered as a text node; a source the role cannot read, a failed
// lookup or a value that was not looked up shows "–" or says so, never 0. Notables, risk and
// threat matches are context only; only ip_intel entries fed to the detect run are scored.
import { useContext, useEffect, useState } from "preact/hooks";
import { Ctx } from "./app.jsx";
import { Card, Seg, useAsync } from "./components.jsx";
import { fmtNum, fmtTime } from "./format.js";
import { REASONS, LIMITS, canonIp, incidentReviewUrl, summarize } from "../app/escontext.js";

export { summarize };

export const SOURCES = [
  ["notables", "ES notables"], ["risk", "ES risk index"], ["threat_activity", "ES threat matches (threat_activity)"], ["ip_intel", "ES threat intel (ip_intel)"],
];
const URG = ["–", "informational", "low", "medium", "high", "critical"];
const OWNER = { unassigned: "unassigned", you: "you", assigned: "assigned to someone" };
export const reasonText = (r) => REASONS[r] || r || "unknown reason";
const usable = (s) => s && (s.status === "ok" || s.status === "partial");

/** The words of a summary ("2 notables (1 open) · risk 140 · TI scored"), and why a part is missing */
export function summaryText(sm, ctx) {
  if (!sm) return { text: "–", title: "Splunk ES context is off" };
  if (!sm.looked) return { text: "not looked up", title: "Outside the run's lookup scope (Settings: max IPs / users), or no global IP and no user principal name" };
  const S = ctx?.sources || {};
  const parts = [], why = [];
  if (sm.nb !== null && sm.nb_incomplete) {
    // a search cut at its row limit: what was counted is a lower bound, never "no notables"
    parts.push(sm.nb ? `${fmtNum(sm.nb)}+ notable${sm.nb === 1 ? "" : "s"}${sm.open ? ` · ${fmtNum(sm.open)}+ open` : ""}` : "notables: incomplete");
    why.push("notables: too many rows for one search, not every notable was counted");
  } else if (sm.nb !== null) parts.push(sm.nb ? `${fmtNum(sm.nb)} notable${sm.nb === 1 ? "" : "s"}${sm.open ? ` · ${fmtNum(sm.open)} open` : sm.unknown ? "" : " · closed"}` : "no notables");
  else why.push(`notables: ${reasonText(S.notables?.reason)}`);
  if (sm.risk !== null) { if (sm.risk) parts.push(`risk ${fmtNum(sm.risk, sm.risk < 10 ? 1 : 0)}`); } else if (S.risk?.status !== "off") why.push(`risk: ${reasonText(S.risk?.reason)}`);
  if (sm.ta) parts.push(`${fmtNum(sm.ta)} threat match${sm.ta === 1 ? "" : "es"}`);
  if (sm.scored) parts.push("TI scored");
  else if (sm.ti) parts.push("TI");
  return { text: parts.join(" · ") || "–", title: why.join("\n") };
}

/** The IPs and the user of one session (a run row or a session detail doc) */
export function sessionValues(row) {
  // canonical, as the engine and the report block key their results
  return { ips: [...new Set((row?.edges || []).map((e) => canonIp(e.ip) || e.ip))],
           users: row?.kind === "user" && String(row.entity || "").includes("@") ? [row.entity] : [] };
}

/** A sort key of a session's ES context (open notables, notables, risk, TI); -1 when not looked up */
export function esSortKey(ctx, row) {
  const { ips, users } = sessionValues(row);
  const sm = summarize(ctx, ips, users, row.es_ti || []);
  return sm?.looked ? (sm.open || 0) * 1e9 + (sm.nb || 0) * 1e6 + (sm.risk || 0) + (sm.scored || sm.ti ? 0.5 : 0) : -1;
}

/** The Anomalies table's "ES context" cell of one session */
export function EsCell({ ctx, row }) {
  const { ips, users } = sessionValues(row);
  const sm = summarize(ctx, ips, users, row.es_ti || []);
  const { text, title } = summaryText(sm, ctx);
  // stacked, one fact per line, so the column stays narrow; the words are also the title
  return (
    <span class={`fp-es-cell${sm?.open ? " open" : ""}`} title={[text, title].filter(Boolean).join("\n")} data-es={text} aria-label={`ES context: ${text}`}>
      {text.split(" · ").map((t, i) => <span key={i}>{i === 0 && sm?.open ? <b aria-hidden="true">● </b> : null}{t}</span>)}
    </span>
  );
}

function SourceLine({ name, label, s, short = false }) {
  const txt = !s ? "–" : short && s.status === "not_available" ? "not available" : s.status === "ok" ? "searched" : s.status === "partial" ? `searched, incomplete${s.cut ? " (rows cut at the limit)" : ""}${s.warnings ? " (Splunk warnings)" : ""}`
    : s.status === "off" ? "off" : s.status === "not_available" ? `not available: ${reasonText(s.reason)}` : `failed: ${reasonText(s.reason)}`;
  return <li data-es-source={name} data-status={s?.status || "none"}><span>{label}</span><span class={s && !usable(s) && s.status !== "off" ? "fp-es-na" : "fp-muted"}>{txt}</span></li>;
}

/**
 * The ES context of some IPs and users (reusable: the session panel, the IP scan, and the
 * Threat IPs tab later). Renders nothing while ES context is off (except in the static demo,
 * which says it is not available there).
 * scored: the IPs whose ip_intel entries the shown scoring used (a session of the last run:
 * its es_ti; runScoped adds the last run's feed hits). Elsewhere (the IP scan, which has no
 * feed) every TI entry reads "context only".
 */
export function ContextPanel({ ips = [], users = [], esTi = [], scored = null, runScoped = false, title = "Splunk ES context" }) {
  const { engine, env } = useContext(Ctx);
  const key = `${ips.join(",")}|${users.join(",")}`;
  const res = useAsync(() => engine.call("context", { ips, users }), [key]);
  const d = res.data;
  if (res.error) return <div class="fp-es" data-testid="es-ctx"><h3>{title}</h3><div class="fp-es-na fp-small">The lookup failed: {res.error.message}</div></div>;
  if (!d || (!d.enabled && !d.demo)) return res.loading ? null : null;
  if (d.demo) {
    return (
      <div class="fp-es" data-testid="es-ctx-demo">
        <h3>{title}</h3>
        <p class="fp-small fp-es-na" style={{ margin: "2px 0 6px" }}>{REASONS.demo}. Inside Splunk, with ES context turned on in Settings, this shows the notables, ES risk and threat intelligence of the session's IPs and user.</p>
        <ul class="fp-es-sources">{SOURCES.map(([n, l]) => <SourceLine key={n} name={n} label={l} s={d.sources?.[n]} short />)}</ul>
      </div>
    );
  }
  const scoredSet = new Set([...(scored || esTi), ...(runScoped ? d.scored || [] : [])].map((v) => canonIp(v) || v));
  const vals = [...[...new Set(ips.map((v) => canonIp(v) || v))].filter((v) => d.ips[v]).map((v) => ["ip", v, d.ips[v]]), ...users.filter((v) => d.users[v]).map((v) => ["user", v, d.users[v]])];
  const has = (e) => e.nb?.n || e.nb?.incomplete || e.risk?.n || e.ta?.n || e.ti?.length;
  const quiet = vals.filter(([, , e]) => !has(e)).map(([, v]) => v);
  const irOk = !!(env?.inSplunk && d.es?.present);
  return (
    <div class="fp-es" data-testid="es-ctx">
      <h3>{title}</h3>
      <p class="fp-small fp-muted" style={{ margin: "2px 0 6px" }}>
        The last {fmtNum(d.lookback_days)} days, as your Splunk user{d.at ? `, looked up ${fmtTime(d.at)}` : ""}. Notables, risk and threat matches never change a verdict; only ip_intel entries fed to the detect run are scored.
        {d.cut?.ips || d.cut?.users ? ` ${fmtNum(d.cut.ips)} IPs and ${fmtNum(d.cut.users)} users over the limits were not looked up.` : ""}
        {d.cut?.invalid_users ? ` ${fmtNum(d.cut.invalid_users)} user${d.cut.invalid_users === 1 ? "" : "s"} not looked up: not a user principal name the page can search for.` : ""}
      </p>
      <ul class="fp-es-sources">{SOURCES.map(([n, l]) => <SourceLine key={n} name={n} label={l} s={d.sources?.[n]} />)}</ul>
      {vals.filter(([, , e]) => has(e)).map(([kind, v, e]) => (
        <div class="fp-es-val" key={v} data-es-value={v}>
          <div class="fp-row" style={{ gap: "8px" }}>
            <b class="fp-mono">{v}</b><span class="fp-muted fp-small">{kind === "ip" ? "IP" : "user"}</span>
            {e.nb?.n ? <span class="fp-badge">{fmtNum(e.nb.n)}{e.nb.incomplete ? "+" : ""} notable{e.nb.n === 1 ? "" : "s"}{e.nb.open ? ` · ${fmtNum(e.nb.open)} open` : ""}</span>
              : e.nb?.incomplete ? <span class="fp-badge" title="The notable search was cut at its row limit by other values: not counted">notables: incomplete</span> : null}
            {e.risk?.n ? <span class="fp-badge">ES risk {fmtNum(e.risk.score, e.risk.score < 10 ? 1 : 0)}</span> : null}
            {e.ti?.length ? <span class="fp-badge fp-es-ti">TI {scoredSet.has(v) ? "· scored" : "· context only"}</span> : null}
          </div>
          {e.nb?.items?.length > 0 && (
            <table class="fp-table fp-small fp-es-nb">
              <thead><tr><th>Time</th><th>Notable</th><th>Urgency</th><th>Status</th><th>Owner</th><th>Link</th></tr></thead>
              <tbody>{e.nb.items.map((x, i) => {
                const href = irOk ? incidentReviewUrl({ eventId: x.event_id, time: x.time, root: env.root, locale: env.locale }) : null;
                return (
                  <tr key={i}>
                    <td class="nw">{fmtTime(x.time)}</td><td>{x.rule}</td><td>{URG[x.urgency] || "–"}</td>
                    <td>{x.open === null ? <span class="fp-muted" title="The notable macro is not used: the review status is unknown">unknown</span> : x.open ? <b>open</b> : "closed"}{x.status ? <span class="fp-muted"> ({x.status})</span> : null}</td>
                    <td>{x.owner ? OWNER[x.owner] : "–"}</td>
                    <td>{href ? <a class="fp-link" href={href} target="_blank" rel="noopener noreferrer" aria-label="Open in Incident Review (a new tab)">Review</a>
                      : <span class="fp-muted" title={x.event_id ? "Incident Review needs Enterprise Security on this search head" : "No usable event id"}>–</span>}</td>
                  </tr>
                );
              })}</tbody>
            </table>
          )}
          {e.nb?.n > (e.nb?.items?.length || 0) && <div class="fp-small fp-muted">… and {fmtNum(e.nb.n - e.nb.items.length)} more notables</div>}
          {e.risk?.n > 0 && <div class="fp-small">ES risk: {fmtNum(e.risk.score, e.risk.score < 10 ? 1 : 0)} from {fmtNum(e.risk.n)} risk events{e.risk.last ? `, last ${fmtTime(e.risk.last)}` : ""}{e.risk.rules?.length ? ` · ${e.risk.rules.join(", ")}${e.risk.rules_n > e.risk.rules.length ? ` +${fmtNum(e.risk.rules_n - e.risk.rules.length)}` : ""}` : ""}</div>}
          {e.ta?.n > 0 && <div class="fp-small">ES threat matches: {fmtNum(e.ta.n)}{e.ta.collections?.length ? ` (${e.ta.collections.join(", ")})` : ""}{e.ta.last ? `, last ${fmtTime(e.ta.last)}` : ""}</div>}
          {e.ti?.length > 0 && <ul class="fp-small fp-es-tilist">{e.ti.map((t) => (
            <li key={t.entry}><span class="fp-mono">{t.entry}</span>{t.description ? ` – ${t.description}` : ""}{t.threat_key ? <span class="fp-muted"> ({t.threat_key})</span> : null}<span class="fp-muted"> · weight {fmtNum(t.weight)}{t.disabled ? " · disabled" : ""}</span></li>
          ))}</ul>}
        </div>
      ))}
      {quiet.length > 0 && <div class="fp-small fp-muted" data-testid="es-ctx-quiet">Nothing in the searched sources for {quiet.join(", ")}.</div>}
    </div>
  );
}

const PLAN = {
  prefix_pipe: "resolves to index=notable: the review status (open or closed) and the owner class are shown",
  prefix_search: "resolves to search index=notable: the review status (open or closed) and the owner class are shown",
  raw: "not used (missing, unreadable or not index=notable): index=notable is searched directly and the review status is unknown",
};

function Avail({ ok, yes, no, testid }) {
  return <dd data-testid={testid} data-ok={ok ? "1" : "0"}>{ok ? yes : <span class="fp-es-na">not available: {no}</span>}</dd>;
}

/** The Settings card: what is available and why not, on/off, TI mode, look-back and limits */
export function EsContextSettings() {
  const { engine, toast, refresh } = useContext(Ctx);
  const [cfg, setCfg] = useState(null);
  const [form, setForm] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { engine.call("contextSettings").then((c) => { setCfg(c); setForm(c.settings); }, (e) => toast(e.message, "error")); }, []);
  if (!cfg || !form) return null;
  const p = cfg.probe;
  const set = (k, v) => setForm((f) => ({ ...f, [k]: v }));
  const check = async () => {
    setBusy(true);
    try { const probe = await engine.call("contextProbe", { force: true }); setCfg((c) => ({ ...c, probe })); } catch (e) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  const save = async () => {
    try { const c = await engine.call("setContextSettings", { settings: form }); setCfg(c); setForm(c.settings); toast("Saved (in this browser)"); await refresh?.(); } catch (e) { toast(e.message, "error"); }
  };
  const src = (n) => p?.sources?.[n];
  const num = (k, label, help) => (
    <label class="fp-field">{label}
      <input type="number" min={LIMITS[k][0]} max={LIMITS[k][1]} value={form[k]} onInput={(e) => set(k, e.target.value)} disabled={cfg.demo} />
      <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>{help}</span>
    </label>
  );
  return (
    <Card title="Splunk ES context" sub="What Enterprise Security already knows about the run's IPs and identities: notables, the risk index, threat matches and the ip_intel threat intelligence lookup. Off by default; the searches run as your Splunk user and are kept in this browser's memory only. Only ip_intel can change a verdict, for one detect run; the rest is context.">
      <div data-testid="es-settings">
        <h3 style={{ marginTop: 0 }}>What your role can read</h3>
        {cfg.demo ? <p class="fp-es-na fp-small" data-testid="es-settings-demo">{REASONS.demo}.</p>
          : !p ? <p class="fp-muted fp-small">Not checked yet.</p> : (
          <dl class="fp-kv">
            <dt>Enterprise Security</dt><Avail testid="es-probe-es" ok={p.es.present} yes={`installed${p.es.version ? ` (${p.es.version})` : ""}`} no={REASONS.no_es} />
            <dt>Notable macro</dt><dd data-testid="es-probe-macro">{PLAN[p.plan] || p.plan}</dd>
            <dt>index=notable</dt><Avail testid="es-probe-notables" ok={src("notables")?.available} yes="readable" no={reasonText(src("notables")?.reason)} />
            <dt>index=risk</dt><Avail testid="es-probe-risk" ok={src("risk")?.available} yes="readable" no={reasonText(src("risk")?.reason)} />
            <dt>index=threat_activity</dt><Avail testid="es-probe-ta" ok={src("threat_activity")?.available} yes="readable" no={reasonText(src("threat_activity")?.reason)} />
            <dt>ip_intel lookup</dt><Avail testid="es-probe-intel" ok={src("ip_intel")?.available} yes={`readable${p.intel?.match_type ? ` (match_type ${p.intel.match_type}: ranges are matched on the page)` : ""}`} no={reasonText(src("ip_intel")?.reason)} />
            <dt>Checked</dt><dd>{fmtTime(p.at)}</dd>
          </dl>
        )}
        {!cfg.demo && <button class="fp-btn sm" type="button" disabled={busy || !cfg.inSplunk} onClick={check}>{busy ? "Checking…" : "Check now"}</button>}
        <h3>Settings</h3>
        <div class="fp-row" style={{ gap: "16px", flexWrap: "wrap" }}>
          <label class="fp-check"><input type="checkbox" checked={form.enabled} disabled={cfg.demo} onChange={(e) => set("enabled", e.target.checked)} data-testid="es-enabled" /> Look up ES context</label>
          <label class="fp-check"><input type="checkbox" checked={form.notables} disabled={cfg.demo} onChange={(e) => set("notables", e.target.checked)} /> notables</label>
          <label class="fp-check"><input type="checkbox" checked={form.risk} disabled={cfg.demo} onChange={(e) => set("risk", e.target.checked)} /> risk index</label>
          <label class="fp-check"><input type="checkbox" checked={form.threat_activity} disabled={cfg.demo} onChange={(e) => set("threat_activity", e.target.checked)} /> threat_activity</label>
        </div>
        <div class="fp-row" style={{ margin: "8px 0", alignItems: "center" }}>
          <span class="fp-small fp-muted">Threat intel (ip_intel):</span>
          {cfg.demo ? <span class="fp-small">{form.ti_mode}</span> : <Seg value={form.ti_mode} onChange={(v) => set("ti_mode", v)}
            options={[["feed", "Feed to detection"], ["display", "Show only"], ["off", "Off"]]} />}
        </div>
        <p class="fp-small fp-muted" style={{ margin: "0 0 8px" }}>
          Feed: before Analyse, the collected window's IPs are looked up in ip_intel; exact listings and ranges of at least /16 (IPv6 /32) that are global, enabled and weigh at least the minimum join the run's threat-intelligence list for that run only (the threat_intel_ip signal). A range that covers more than max(16, 5 %) of the window's IPs is dropped, and no range is fed if they would cover more than max(64, 10 %). Never fed to a run that learns.
        </p>
        <div class="fp-grid cols-2">
          {num("lookback_days", "Look-back (days)", "Notables, risk and threat matches of the last N days (1-365).")}
          {num("max_ips", "Max IPs per run", "The run's IPs looked up, the anomalous ones first (1-500).")}
          {num("max_users", "Max users per run", "The run's user identities looked up (0-250).")}
          {num("ti_min_weight", "Minimum TI weight", "ip_intel entries with a lower weight are not fed.")}
        </div>
        {!cfg.demo && <div class="fp-row" style={{ marginTop: "10px" }}><button class="fp-btn primary" type="button" onClick={save} data-testid="es-save">Save</button></div>}
      </div>
    </Card>
  );
}

/** One line on the run's ip_intel feed (the Anomalies footer) */
export function FeedLine({ feed, block }) {
  if (!feed && !block?.feed?.entries) return null;
  const f = block?.feed;
  const dropped = Object.entries(feed?.dropped || {}).map(([k, n]) => `${fmtNum(n)} ${k.replace(/_/g, " ")}`).join(", ");
  if (feed && !feed.entries?.length && feed.status !== "ok" && feed.status !== "partial") {
    return <span class="fp-small fp-muted" data-testid="es-feed"> ES threat intel not fed: {reasonText(feed.reason)}.</span>;
  }
  return (
    <span class="fp-small fp-muted" data-testid="es-feed">
      {" "}ES threat intel fed to this run: {fmtNum(f?.entries ?? feed?.entries?.length ?? 0)} entries{feed ? ` (${fmtNum(feed.exact)} exact, ${fmtNum(feed.ranges)} ranges)` : ""}, {fmtNum(f?.hit_sessions || 0)} sessions hit{dropped ? `; not fed: ${dropped}` : ""}{feed?.cut ? `; ${fmtNum(feed.cut)} over the ${fmtNum(1000)} limit` : ""}.
    </span>
  );
}
