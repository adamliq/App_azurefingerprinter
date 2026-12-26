// Azure Storage pieces shared by several tabs: the compact row indicator (Anomalies, Search), the session
// panel's section, and the Storage requests of an IP (Threat IPs drawer, IP scan). The model is
// src/app/storage.js; the tab is views/storage.jsx.
import { fmtNum, fmtTime } from "./format.js";
import { sigLabel } from "./signals.js";
import { changeLabel, authLabel, callerType, classLabel, fmtBytes, noHistoryIn, NO_HISTORY, outcomeLabel, sessionStDefender, sessionStView,
  opsText, stDefenderWhy, stForIp, stForScan, stIndicator, stNoSignalText } from "../app/storage.js";

const MAX_CONTAINERS = 10;

/** The storage account marker (the graph's account node): shape + text, never colour alone. */
export const StoreMark = () => <span class="fp-st-mark" aria-hidden="true" />;

/** One line under a row's top signal: "ST 2 sig · 221 req · 651 MB", with the Storage signals in its title. */
export function StLine({ r }) {
  const k = stIndicator(r);
  if (!k) return null;
  return (
    <div class={`fp-kv-line fp-st-line${k.worst >= 3 ? " hot" : ""}`} data-testid="st-indicator" title={k.text}>
      <StoreMark /> ST {k.signals ? <b>{k.signals} sig · </b> : ""}{fmtNum(k.requests)} req{k.activity ? ` +${fmtNum(k.activity)} chg` : ""}{k.bytesOut >= 1048576 ? ` · ${fmtBytes(k.bytesOut)}` : ""}
    </div>
  );
}

const sevText = (s) => (s >= 3 ? "high" : s === 2 ? "medium" : "low");

/** A Storage signal: severity word, its label and text, its catalogue rows. */
export function StSignal({ s }) {
  return (
    <li class={`sev-${s.severity}`} data-st-signal={s.kind}>
      <span class="fp-badge">{sevText(s.severity)}</span> {String(s.text || "").toLowerCase().startsWith(String(sigLabel(s.kind)).toLowerCase())
        ? s.text : <><b>{sigLabel(s.kind)}</b>: {s.text}</>}
      {s.catalogue?.length ? <span class="fp-muted fp-small"> ({s.catalogue.join(", ")})</span> : null}
    </li>
  );
}

/** An account name: a link to its drawer on the Storage tab when onAccount is given. */
const AcctLink = ({ a, onAccount }) => (onAccount ? <button class="fp-link" type="button" title="Open the account on the Storage tab" onClick={() => onAccount(a)}>{a}</button> : <span>{a}</span>);

/** Defender for Storage alerts and malware results that name the session (streport ``st_defender``): context only. */
function StDefender({ alerts, onAccount }) {
  if (!alerts.length) return null;
  return (
    <div data-testid="st-session-defender">
      <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>Defender for Storage context naming this session</div>
      <ul class="fp-kv-changes">{alerts.map((d, i) => (
        <li key={i}><span class="fp-muted">{fmtTime(d.ts).slice(5, 16)}</span> <b>{d.title || d.alert_type}</b>
          {d.account ? <> on <AcctLink a={d.account} onAccount={onAccount} /></> : null}
          <span class="fp-muted fp-small">{[d.severity ? String(d.severity).toLowerCase() : "", d.why ? `matches ${stDefenderWhy(d.why)}` : ""].filter(Boolean).map((x) => ` · ${x}`).join("")}</span></li>))}</ul>
      <p class="fp-small fp-muted">Context from Microsoft Defender for Storage: it does not change this session's verdict.</p>
    </div>
  );
}

const CALLER_TEXT = { credential: "a storage credential (no Entra identity): an account key, SAS or local user, followed by the hash of its signing key",
  anonymous: "anonymous requests to the account (no credential at all)" };

/**
 * The session panel's Storage section (after the Key Vault section): what the session did per class, outcome and
 * authentication type, its accounts and containers, bytes and objects, bursts and sequences, its addresses and
 * clients, its Activity Log changes and its Storage signals.
 */
export function StSection({ doc, onAccount, history = null }) {
  const v = sessionStView(doc);
  const defender = sessionStDefender(doc);
  if (!v && defender.length) {
    return <section class="fp-kv-section fp-st-section" data-testid="session-storage"><h3><StoreMark /> Azure Storage</h3><StDefender alerts={defender} onAccount={onAccount} /></section>;
  }
  if (!v) return null;
  const noHist = history === false || noHistoryIn(v.notes);
  const who = callerType(doc.entity, doc.kind);
  return (
    <section class="fp-kv-section fp-st-section" data-testid="session-storage">
      <h3><StoreMark /> Azure Storage</h3>
      <p class="fp-small" style={{ margin: "2px 0 6px" }}>
        {fmtNum(v.requests)} request{v.requests === 1 ? "" : "s"}{v.activity ? `, ${fmtNum(v.activity)} Activity Log change${v.activity === 1 ? "" : "s"}` : ""}
        {v.first ? <span class="fp-muted"> · {fmtTime(v.first)} → {fmtTime(v.last)}</span> : null}
        {v.clients.length > 0 && <span class="fp-muted"> · {v.clients.slice(0, 3).join(", ")}</span>}
      </p>
      {CALLER_TEXT[who] && <p class="fp-small fp-muted" data-testid="st-caller-type">The caller is {CALLER_TEXT[who]}.</p>}
      {noHist && <p class="fp-small fp-warntext" data-testid="st-no-history">{NO_HISTORY}</p>}
      <StDefender alerts={defender} onAccount={onAccount} />
      {v.notes.filter((n) => !/no Azure Storage history/i.test(n)).map((n) => <p key={n} class="fp-small fp-muted">{n}</p>)}
      <dl class="fp-kv">
        {v.accounts.length > 0 && <><dt>Accounts</dt><dd data-testid="st-session-accounts">{v.accounts.map(([a, n], i) => <span key={a}>{i ? ", " : ""}<AcctLink a={a} onAccount={onAccount} />{n ? <span class="fp-muted"> ({fmtNum(n)})</span> : ""}</span>)}
          {v.services.length ? <span class="fp-muted fp-small"> · {v.services.join(", ")}</span> : null}</dd></>}
        {v.auth.length > 0 && <><dt>Authenticated by</dt><dd>{v.auth.map(([a, n]) => `${authLabel(a)} ${fmtNum(n)}`).join(" · ")}</dd></>}
        {v.ops.length > 0 && <><dt>By class</dt><dd>{v.ops.map(([c, n]) => <span key={c} class={`fp-tag st-cls st-${c}`}>{classLabel(c)} {fmtNum(n)}</span>)}</dd></>}
        {v.outcomes.length > 0 && <><dt>Outcomes</dt><dd>{v.outcomes.map(([o, n]) => <span key={o} class={`fp-tag st-out st-out-${o}`}>{outcomeLabel(o)} {fmtNum(n)}</span>)}</dd></>}
        {(v.bytesOut > 0 || v.bytesIn > 0) && <><dt>Bytes</dt><dd data-testid="st-session-bytes">{fmtBytes(v.bytesOut)} read · {fmtBytes(v.bytesIn)} written{v.bytesBurst ? <span class="fp-muted"> · at most {fmtBytes(v.bytesBurst)} within the bulk window</span> : ""}</dd></>}
        {(v.objectsRead || v.objectsWritten || v.objectsDeleted) > 0 && <><dt>Objects</dt><dd>{fmtNum(v.objectsRead)} read · {fmtNum(v.objectsWritten)} written · {fmtNum(v.objectsDeleted)} deleted{v.exact ? "" : <span class="fp-muted"> (estimates: over the session's object cap or the run's budget)</span>}
          {v.readBurst ? <span class="fp-muted"> · at most {fmtNum(v.readBurst)} read within the bulk window</span> : ""}</dd></>}
        {v.listThenRead > 0 && <><dt>List, then read</dt><dd data-testid="st-list-read">{fmtNum(v.listThenRead)} objects read after a listing burst</dd></>}
        {v.acctBurst > 1 && <><dt>Accounts together</dt><dd>{fmtNum(v.acctBurst)} accounts within the cross-account window</dd></>}
        {v.deleteBurst > 0 && <><dt>Deleted together</dt><dd>{fmtNum(v.deleteBurst)} objects within the delete window{v.snapshotDeletes ? `, ${fmtNum(v.snapshotDeletes)} snapshot or version deletes` : ""}</dd></>}
        {!v.deleteBurst && v.snapshotDeletes > 0 && <><dt>Snapshots deleted</dt><dd>{fmtNum(v.snapshotDeletes)}</dd></>}
        {v.overwriteBurst > 0 && <><dt>Overwritten</dt><dd data-testid="st-overwrite">{fmtNum(v.overwriteBurst)} objects read, then rewritten in place within the window</dd></>}
        {v.deniedThenOk > 0 && <><dt>Denied, then success</dt><dd>{fmtNum(v.denied)} denied, then {fmtNum(v.deniedThenOk)} succeeded</dd></>}
        {v.exeUploads > 0 && <><dt>Executable uploads</dt><dd>{fmtNum(v.exeUploads)}{v.samples.write?.length ? <span class="fp-muted fp-small"> · {v.samples.write.slice(0, 3).join(", ")}</span> : ""}</dd></>}
        {v.copies.length > 0 && <><dt>Server-side copies</dt><dd data-testid="st-copies">{v.copies.map(([k, n]) => `${k.startsWith("in:") ? "from" : "to"} ${k.replace(/^(in|out):/, "")} (${fmtNum(n)})`).join(", ")}</dd></>}
        {v.hunt.length > 0 && <><dt>Blob hunting</dt><dd>{v.hunt.map(([ip, h]) => `${ip}: ${Array.isArray(h) ? `${fmtNum(h[0])} paths, ${fmtNum(h[1])} failed` : h}`).join("; ")}</dd></>}
        {v.ips.length > 0 && <><dt>From</dt><dd class="fp-mono fp-small">{v.ips.slice(0, 4).map((x) => `${x.ip}${x.requests ? ` (${fmtNum(x.requests)})` : ""}`).join(", ")}{v.ipCount > 4 ? ` +${fmtNum(v.ipCount - 4)}` : ""}</dd></>}
      </dl>
      {v.containers.length > 0 && (
        <details class="fp-details" open={v.containers.length <= 6}>
          <summary>Containers ({fmtNum(v.containers.length + v.containersMore)})</summary>
          <table class="fp-table fp-small" data-testid="st-session-containers">
            <thead><tr><th>Account / container</th><th class="num">Requests</th><th class="num">Read</th><th class="num">Written</th><th class="num">Deleted</th><th class="num">Listed</th></tr></thead>
            <tbody>{v.containers.slice(0, MAX_CONTAINERS).map((c) => (
              <tr key={c.container}><td class="fp-mono">{c.container}</td><td class="num">{c.requests === undefined ? "" : fmtNum(c.requests)}</td><td class="num">{c.read ? fmtNum(c.read) : ""}</td>
                <td class="num">{c.write ? fmtNum(c.write) : ""}</td><td class="num">{c.delete ? fmtNum(c.delete) : ""}</td><td class="num">{c.list ? fmtNum(c.list) : ""}</td></tr>))}</tbody>
          </table>
          {v.containers.length + v.containersMore > MAX_CONTAINERS && <p class="fp-small fp-muted">+{fmtNum(v.containers.length + v.containersMore - MAX_CONTAINERS)} more (the session lists its 20 busiest).</p>}
        </details>
      )}
      {v.samples.read?.length > 0 && <p class="fp-small fp-muted" data-testid="st-samples">Objects read, for example: <span class="fp-mono">{v.samples.read.slice(0, 4).join(", ")}</span>{v.samples.read.length > 4 ? ` +${v.samples.read.length - 4}` : ""}</p>}
      {v.changes.length > 0 && (
        <div data-testid="st-session-changes">
          <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>Activity Log changes it made</div>
          <ul class="fp-kv-changes">{v.changes.map((c, i) => (
            <li key={i}><span class="fp-muted">{fmtTime(c.ts).slice(11, 19)}</span> {changeLabel(c.kind)} on {c.account ? <AcctLink a={c.account} onAccount={onAccount} /> : (c.scope || "?")}{c.container ? `/${c.container}` : ""}
              {c.outcome && c.outcome !== "ok" ? <span class="fp-muted"> ({outcomeLabel(c.outcome)})</span> : null}
              {c.detail?.length ? <div class="fp-small fp-muted">{c.detail.slice(0, 3).join(" · ")}</div> : null}</li>))}</ul>
        </div>
      )}
      {v.linked.length > 0 && <ul class="fp-findings" data-testid="st-linked">{v.linked.map((x, i) => <li key={i} class={`sev-${x.severity}`}><span class="fp-badge">{sevText(x.severity)}</span> {x.text}</li>)}</ul>}
      {v.signals.length > 0 && <div class="fp-small" style={{ fontWeight: 600, marginTop: "6px" }}>Storage signals</div>}
      {v.signals.length > 0 ? <ul class="fp-findings" data-testid="st-session-signals">{v.signals.map((s, i) => <StSignal key={i} s={s} />)}</ul>
        : <p class="fp-small fp-muted" data-testid="st-no-signal">{stNoSignalText(noHist)}</p>}
    </section>
  );
}

/** Storage requests from an IP in the Threat IPs drawer: the row's own field when it has one, or what the sessions show. */
export function IpStorage({ run, ip, row, onOpen, onAccount }) {
  const k = stForIp(run, ip, row);
  if (!k) return null;
  const accounts = Object.entries(k.accounts || {}).sort((a, b) => b[1] - a[1]);
  return (
    <div data-testid="ip-storage">
      <h3><StoreMark /> Azure Storage requests from it</h3>
      <p class="fp-small">
        {fmtNum(k.requests)} request{k.requests === 1 ? "" : "s"} by {fmtNum(k.callers)} caller{k.callers === 1 ? "" : "s"}
        {k.anonymous ? <>, <b>{fmtNum(k.anonymous)} anonymous</b></> : ""}
        {accounts.length ? <> to {accounts.slice(0, 5).map(([a], i) => <span key={a}>{i ? ", " : ""}<AcctLink a={a} onAccount={onAccount} /></span>)}{accounts.length > 5 ? ` +${accounts.length - 5}` : ""}</> : ""}
        {k.source === "sessions" && <span class="fp-muted"> · from the sessions' Storage entries (each lists its 16 busiest addresses)</span>}
      </p>
      {k.flag && <p class="fp-small fp-warntext"><b>{k.flag}</b></p>}
      {(k.outcomes && Object.keys(k.outcomes).length > 0) || k.bytesOut ? <p class="fp-small fp-muted" data-testid="ip-storage-outcomes">
        {[k.outcomes ? Object.entries(k.outcomes).map(([o, n]) => `${outcomeLabel(o)} ${fmtNum(n)}`).join(", ") : "", k.bytesOut ? `${fmtBytes(k.bytesOut)} read` : "",
          k.bytesIn ? `${fmtBytes(k.bytesIn)} written` : ""].filter(Boolean).join(" · ")}</p> : null}
      {k.ops && Object.keys(k.ops).length > 0 && <p class="fp-small fp-muted" data-testid="ip-storage-ops">{opsText(k.ops)}
        {k.estimated && <span title="Storage requests are folded into 5-minute caller buckets; an address that shared a bucket with others gets its share of the bucket's operations, bytes and refusals"> · shared out from the callers' 5-minute buckets (estimated)</span>}</p>}
      {k.hunting.length > 0 && <p class="fp-small fp-warntext" data-testid="ip-storage-hunting">Anonymous blob hunting: {k.hunting.map((h) => `${fmtNum(h.paths)} paths tried on ${h.account}${h.failed !== null ? ` (${fmtNum(h.failed)} failed)` : ""}`).join("; ")}.</p>}
      {k.sessions.length > 0 && <ul class="fp-kv-changes">{k.sessions.slice(0, 8).map(({ r, n }) => (
        <li key={r.session_id}><button class="fp-link" type="button" onClick={() => onOpen(r.session_id)}>{r.display || r.entity}</button>
          <span class="fp-muted fp-small"> · {fmtTime(r.start).slice(5, 16)} · {fmtNum(n)} requests from it{r.types?.length ? ` · ${r.types.join("+")}` : ""}</span></li>))}
        {k.sessions.length > 8 && <li class="fp-muted fp-small">+{k.sessions.length - 8} more sessions</li>}
      </ul>}
    </div>
  );
}

/** The IP scan's Storage line: the scan's own field or its sessions' entries. */
export function ScanStorage({ scan }) {
  const k = stForScan(scan);
  if (!k) return null;
  const accounts = Array.isArray(k.accounts) ? k.accounts : Object.keys(k.accounts || {});
  return <><dt>Azure Storage</dt><dd data-testid="ipscan-storage">{fmtNum(k.requests || 0)} requests{k.sessions ? ` in ${fmtNum(k.sessions)} sessions` : ""}{k.bytes_out ? ` · ${fmtBytes(k.bytes_out)} read` : ""}{accounts.length ? ` · ${accounts.slice(0, 5).join(", ")}${accounts.length > 5 ? ` +${accounts.length - 5}` : ""}` : ""}{k.anonymous ? ` · ${fmtNum(k.anonymous)} anonymous` : ""}</dd></>;
}
