// Azure Key Vault pieces shared by several tabs: the compact row indicator (Anomalies, Search), the
// session panel's section, and the Key Vault calls of an IP (Threat IPs drawer, IP scan). The model
// is src/app/keyvault.js; the tab is views/keyvault.jsx.
import { fmtNum, fmtTime } from "./format.js";
import { sigLabel } from "./signals.js";
import { changeLabel, classLabel, defenderMatchText, kvNoSignalText, kvForIp, kvForScan, kvIndicator, noHistoryIn, NO_HISTORY, opsText, outcomeLabel, sessionDefender, sessionKvView } from "../app/keyvault.js";

const MAX_OBJECTS = 12;

/** The square of the vault colour (the graph's vault node), as a marker: shape + text, never colour alone. */
export const VaultMark = () => <span class="fp-kv-mark" aria-hidden="true" />;

/** One line under a row's top signal: "KV 152 req · 2 vaults", with the Key Vault signals in its title. */
export function KvLine({ r }) {
  const k = kvIndicator(r);
  if (!k) return null;
  return (
    <div class={`fp-kv-line${k.worst >= 3 ? " hot" : ""}`} data-testid="kv-indicator" title={k.text}>
      <VaultMark /> KV {k.signals ? <b>{k.signals} sig · </b> : ""}{fmtNum(k.events)} req{k.activity ? ` +${fmtNum(k.activity)} chg` : ""}
    </div>
  );
}

const sevText = (s) => (s >= 3 ? "high" : s === 2 ? "medium" : "low");

/** A Key Vault signal: severity word + pillar, its text, its catalogue rows. */
export function KvSignal({ s }) {
  return (
    <li class={`sev-${s.severity}`} data-kv-signal={s.kind}>
      <span class="fp-badge">{sevText(s.severity)}</span> {String(s.text || "").toLowerCase().startsWith(String(sigLabel(s.kind)).toLowerCase())
        ? s.text : <><b>{sigLabel(s.kind)}</b>: {s.text}</>}
      {s.catalogue?.length ? <span class="fp-muted fp-small"> ({s.catalogue.join(", ")})</span> : null}
    </li>
  );
}

/**
 * The session panel's Key Vault section (after the triage, class, patterns and CISA sections): what the
 * session did per class and outcome, its vaults, its objects (critical first), its sequences (list then
 * read, denied then success), the grants it used, its Activity Log changes and its Key Vault signals.
 */
/** Microsoft Defender alerts that name the session's principal or address (kvreport ``kv_defender``): context only. */
function KvDefender({ alerts, onVault }) {
  if (!alerts.length) return null;
  return (
    <div data-testid="kv-session-defender">
      <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>Microsoft Defender alert{alerts.length === 1 ? "" : "s"} naming this session</div>
      <ul class="fp-kv-changes">{alerts.map((d, i) => (
        <li key={i}><span class="fp-muted">{fmtTime(d.ts).slice(5, 16)}</span> <b>{d.title || d.alert_type}</b>
          {d.vault ? <> on {onVault ? <button class="fp-link" type="button" onClick={() => onVault(d.vault)}>{d.vault}</button> : d.vault}</> : null}
          <span class="fp-muted fp-small">{[d.title ? d.alert_type : "", d.severity ? String(d.severity).toLowerCase() : "",
            defenderMatchText(d.match) ? `matches ${defenderMatchText(d.match)}` : ""].filter(Boolean).map((x) => ` · ${x}`).join("")}</span></li>))}</ul>
      <p class="fp-small fp-muted">Context from Defender for Key Vault: it does not change this session's verdict.</p>
    </div>
  );
}

export function KvSection({ doc, onVault, history = null }) {
  const v = sessionKvView(doc);
  const defender = sessionDefender(doc);
  if (!v && defender.length) {
    // a session without Key Vault activity that a Defender alert names (its address or its principal)
    return <section class="fp-kv-section" data-testid="session-keyvault"><h3><VaultMark /> Key Vault</h3><KvDefender alerts={defender} onVault={onVault} /></section>;
  }
  if (!v) return null;
  // the run's block decides (history: false); a session's own notes only when there is no block
  const noHist = history === false || noHistoryIn(v.notes);
  return (
    <section class="fp-kv-section" data-testid="session-keyvault">
      <h3><VaultMark /> Key Vault</h3>
      <p class="fp-small" style={{ margin: "2px 0 6px" }}>
        {fmtNum(v.events)} request{v.events === 1 ? "" : "s"}{v.activity ? `, ${fmtNum(v.activity)} Activity Log change${v.activity === 1 ? "" : "s"}` : ""}
        {v.first ? <span class="fp-muted"> · {fmtTime(v.first)} → {fmtTime(v.last)}</span> : null}
        {v.clients.length > 0 && <span class="fp-muted"> · {v.clients.slice(0, 3).join(", ")}</span>}
      </p>
      {noHist && <p class="fp-small fp-warntext" data-testid="kv-no-history">{NO_HISTORY}</p>}
      <KvDefender alerts={defender} onVault={onVault} />
      {v.notes.filter((n) => !/no Key Vault history/i.test(n)).map((n) => <p key={n} class="fp-small fp-muted">{n}</p>)}
      <dl class="fp-kv">
        {v.ops.length > 0 && <><dt>By class</dt><dd>{v.ops.map(([c, n]) => <span key={c} class={`fp-tag kv-cls kv-${c}`}>{classLabel(c)} {fmtNum(n)}</span>)}</dd></>}
        {v.outcomes.length > 0 && <><dt>Outcomes</dt><dd>{v.outcomes.map(([o, n]) => <span key={o} class={`fp-tag kv-out kv-out-${o}`}>{outcomeLabel(o)} {fmtNum(n)}</span>)}</dd></>}
        {v.secretsRead > 0 && <><dt>Secrets read</dt><dd>{fmtNum(v.secretsRead)} distinct{v.readBurst ? ` · at most ${fmtNum(v.readBurst)} within the bulk window` : ""}</dd></>}
        {v.listThenRead > 0 && <><dt>List, then read</dt><dd data-testid="kv-list-read">{fmtNum(v.listThenRead)} distinct secrets read after a list</dd></>}
        {v.vaultBurst > 1 && <><dt>Vaults together</dt><dd>{fmtNum(v.vaultBurst)} vaults within the cross-vault window</dd></>}
        {v.deniedThenOk.length > 0 && <><dt>Denied, then success</dt><dd data-testid="kv-denied-ok">{v.deniedThenOk.map((d) => `${d.obj} (${d.denied} denied, then ${d.op} at ${fmtTime(d.at).slice(11, 19)})`).join("; ")}</dd></>}
        {v.crypto.length > 0 && <><dt>Crypto</dt><dd>{v.crypto.slice(0, 6).map(([k, ops]) => `${k.split("/").pop()}: ${Object.entries(ops).map(([o, n]) => `${o} ${n}`).join(", ")}`).join("; ")}</dd></>}
        {v.writes.length > 0 && <><dt>Written</dt><dd>{v.writes.slice(0, 6).map((w) => `${w.op} ${w.obj}`).join(", ")}{v.writes.length > 6 ? ` +${v.writes.length - 6}` : ""}</dd></>}
        {v.backups.length > 0 && <><dt>Backups</dt><dd>{v.backups.slice(0, 6).map((w) => `${w.op} ${w.obj}`).join(", ")} <span class="fp-muted fp-small">(protected blobs: movement, not plaintext)</span></dd></>}
        {v.deletes.length > 0 && <><dt>Deleted</dt><dd>{v.deletes.length} object{v.deletes.length === 1 ? "" : "s"}</dd></>}
        {v.purges.length > 0 && <><dt>Purges</dt><dd>{v.purges.map((p) => `${p.obj} (${outcomeLabel(p.outcome)})`).join(", ")}</dd></>}
        {v.ips.length > 0 && <><dt>From</dt><dd class="fp-mono fp-small">{v.ips.slice(0, 4).join(", ")}{v.ips.length > 4 ? ` +${v.ips.length - 4}` : ""}</dd></>}
      </dl>
      {v.vaults.length > 0 && (
        <table class="fp-table fp-small" data-testid="kv-session-vaults">
          <thead><tr><th>Vault</th><th class="num">Requests</th><th class="num">OK</th><th>By class</th></tr></thead>
          <tbody>{v.vaults.map((x) => (
            <tr key={x.vault}>
              <td>{onVault ? <button class="fp-link" type="button" title="Open the vault on the Key Vault tab" onClick={() => onVault(x.vault)}>{x.vault}</button> : x.vault}
                {x.rg ? <div class="fp-muted">{x.rg}</div> : null}</td>
              <td class="num">{fmtNum(x.n)}</td><td class="num">{fmtNum(x.ok)}</td><td>{x.ops.map(([c, n]) => `${classLabel(c)} ${n}`).join(", ")}</td>
            </tr>))}</tbody>
        </table>
      )}
      {v.objects.length > 0 && (
        <details class="fp-details" open={v.critical > 0 || v.objects.length <= 6}>
          <summary>Objects ({fmtNum(v.objects.length + v.objectsMore)}{v.critical ? `, ${v.critical} critical` : ""})</summary>
          <table class="fp-table fp-small" data-testid="kv-session-objects">
            <thead><tr><th>Object</th><th>Vault</th><th>Operations</th><th class="num">OK</th><th class="num">Failed</th></tr></thead>
            <tbody>{v.objects.slice(0, MAX_OBJECTS).map((o) => (
              <tr key={`${o.vault}/${o.kind}/${o.name}`}>
                <td><span class="fp-mono">{o.name}</span> <span class="fp-muted">{o.kind}</span>{o.crit ? <> <span class="fp-tag kv-crit" title="matches Config.kv_critical">critical</span></> : null}</td>
                <td>{o.vault}</td><td>{opsText(o.ops)}</td><td class="num">{fmtNum(o.ok)}</td><td class="num">{o.bad ? fmtNum(o.bad) : ""}</td>
              </tr>))}</tbody>
          </table>
          {v.objects.length + v.objectsMore > MAX_OBJECTS && <p class="fp-small fp-muted">+{fmtNum(v.objects.length + v.objectsMore - MAX_OBJECTS)} more (the session lists at most 50).</p>}
        </details>
      )}
      {v.granted.length > 0 && (
        <div data-testid="kv-grants-used">
          <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>Grants used</div>
          <ul class="fp-findings">{v.granted.map((g, i) => (
            <li key={i} class={`sev-${g.prior ? 1 : 3}`}><span class="fp-badge">{g.prior ? "re-grant" : "grant"}</span> {changeLabel(g.kind)} on {g.vault || g.scope} by {g.by}{g.self ? " (self-grant)" : ""} at {fmtTime(g.ts).slice(11, 19)},
              first use {g.use_op} at {fmtTime(g.first_use).slice(11, 19)}{g.detail?.length ? <span class="fp-muted fp-small"> · {g.detail.join(", ")}</span> : null}</li>))}</ul>
        </div>
      )}
      {v.changes.length > 0 && (
        <div data-testid="kv-session-changes">
          <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>Activity Log changes it made</div>
          <ul class="fp-kv-changes">{v.changes.map((c, i) => (
            <li key={i}><span class="fp-muted">{fmtTime(c.ts).slice(11, 19)}</span> {changeLabel(c.kind)} on {c.vault || c.scope || "?"} ({outcomeLabel(c.outcome)})
              {c.targets?.length ? <span class="fp-muted"> → {c.targets.map((t) => t[1] || t[0]).join(", ")}</span> : null}
              {c.detail?.length ? <div class="fp-small fp-muted">{c.detail.slice(0, 3).join(" · ")}</div> : null}</li>))}</ul>
        </div>
      )}
      {v.signals.length > 0 && <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>Key Vault signals</div>}
      {v.signals.length > 0 ? <ul class="fp-findings" data-testid="kv-session-signals">{v.signals.map((s, i) => <KvSignal key={i} s={s} />)}</ul>
        : <p class="fp-small fp-muted" data-testid="kv-no-signal">{kvNoSignalText(noHist)}</p>}
    </section>
  );
}

/** Key Vault calls from an IP in the Threat IPs drawer: the row's own field (ipstats) or what the sessions show. */
export function IpKeyVault({ run, ip, row, onOpen, onVault }) {
  const k = kvForIp(run, ip, row);
  if (!k) return null;
  const vaults = Object.entries(k.vaults || {}).sort((a, b) => b[1] - a[1]);
  return (
    <div data-testid="ip-keyvault">
      <h3><VaultMark /> Key Vault calls from it</h3>
      <p class="fp-small">
        {fmtNum(k.events)} authenticated request{k.events === 1 ? "" : "s"} by {fmtNum(k.identities)} identit{k.identities === 1 ? "y" : "ies"}
        {k.unauth ? <>, <b>{fmtNum(k.unauth)} unauthenticated</b></> : ""}
        {vaults.length ? <> to {vaults.slice(0, 5).map(([v], i) => <span key={v}>{i ? ", " : ""}{onVault ? <button class="fp-link" type="button" onClick={() => onVault(v)}>{v}</button> : v}</span>)}{vaults.length > 5 ? ` +${vaults.length - 5}` : ""}</> : ""}
        {k.source === "sessions" && <span class="fp-muted"> · from the sessions' Key Vault entries{vaults.length ? " (the vaults of sessions that called from this IP)" : ""}</span>}
      </p>
      {k.flag && <p class="fp-small fp-warntext" data-testid="ip-keyvault-flag"><b>{k.flag}</b></p>}
      {k.ops && <p class="fp-small fp-muted">{opsText(k.ops)}</p>}
      {(k.outcomes && Object.keys(k.outcomes).length > 0) || k.secretsRead || k.changes ? <p class="fp-small fp-muted" data-testid="ip-keyvault-outcomes">
        {[k.outcomes ? Object.entries(k.outcomes).map(([o, n]) => `${outcomeLabel(o)} ${fmtNum(n)}`).join(", ") : "",
          k.secretsRead ? `${fmtNum(k.secretsRead)} distinct secret${k.secretsRead === 1 ? "" : "s"} read` : "",
          k.changes ? `${fmtNum(k.changes)} Activity Log change${k.changes === 1 ? "" : "s"}` : ""].filter(Boolean).join(" · ")}</p> : null}
      {k.probing && <p class="fp-small fp-warntext">Unauthenticated probing: {fmtNum(k.probing.events)} requests with no identity to {Object.keys(k.probing.vaults || {}).join(", ")}, {fmtNum(k.probing.objects)} object names tried, {fmtTime(k.probing.first)} → {fmtTime(k.probing.last).slice(11)}.</p>}
      {k.sessions.length > 0 && <ul class="fp-kv-changes">{k.sessions.slice(0, 8).map((r) => (
        <li key={r.session_id}><button class="fp-link" type="button" onClick={() => onOpen(r.session_id)}>{r.display || r.entity}</button>
          <span class="fp-muted fp-small"> · {fmtTime(r.start).slice(5, 16)} · {fmtNum(r.keyvault?.ips?.[ip] || 0)} requests from it{r.types.length ? ` · ${r.types.join("+")}` : ""}</span></li>))}
        {k.sessions.length > 8 && <li class="fp-muted fp-small">+{k.sessions.length - 8} more sessions</li>}
      </ul>}
    </div>
  );
}

/** The IP scan's Key Vault line: the scan's own field or its sessions' entries (when the scan carries them). */
export function ScanKeyVault({ scan }) {
  const k = kvForScan(scan);
  if (!k) return null;
  const vaults = Object.keys(k.vaults || {});
  return <><dt>Key Vault</dt><dd data-testid="ipscan-keyvault">{fmtNum(k.events || 0)} requests{k.sessions ? ` in ${fmtNum(k.sessions)} sessions` : ""}{vaults.length ? ` · ${vaults.slice(0, 5).join(", ")}${vaults.length > 5 ? ` +${vaults.length - 5}` : ""}` : ""}{k.unauthenticated ? ` · ${fmtNum(k.unauthenticated)} unauthenticated` : ""}</dd></>;
}
