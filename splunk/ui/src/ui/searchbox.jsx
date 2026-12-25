// The header search box and the targeted-scan banner.
//
// SearchBox: "/" focuses it from anywhere but a field or an open dialog, Enter searches (the Search tab), Escape
// clears it. A bad address or range gets an inline message under the box (src/app/lookup.js).
// TargetBanner: on an IP scan's result, and on every view while a scan's sessions are open as
// the run: what was targeted, and what a targeted scan does not evaluate. Not dismissible: it
// changes how every number on the page reads.
import { useEffect, useRef, useState } from "preact/hooks";
import { checkSearch } from "../app/lookup.js";
import { fmtNum } from "./format.js";

const isField = (el) => !!el && (el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName));

export function SearchBox({ onSearch, value = "" }) {
  const box = useRef(null);
  const [text, setText] = useState(value);
  const [error, setError] = useState("");
  useEffect(() => { setText(value || ""); }, [value]);
  useEffect(() => {
    const onKey = (e) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || isField(e.target) || isField(document.activeElement)) return;
      // an open dialog (the Threat IPs drawer) keeps the focus: the box is behind its backdrop
      if (document.querySelector("[aria-modal='true']")) return;
      e.preventDefault();
      box.current?.focus();
      box.current?.select();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  const submit = () => {
    const c = checkSearch(text);
    if (!c.ok) { setError(c.message); return; }
    setError("");
    onSearch(text.trim());
  };
  return (
    <form class="fp-search" role="search" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      <svg class="icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="7" cy="7" r="4.6" /><path d="M10.5 10.5L14 14" /></svg>
      <input ref={box} type="search" value={text} placeholder="Search IP, range, identity, app or session" data-testid="search-box"
        aria-label="Search the open run: an IP address, a CIDR range, an identity, an object or app id, a session id or an application"
        aria-invalid={error ? "true" : "false"} aria-describedby={error ? "search-box-err" : undefined} aria-keyshortcuts="/"
        spellcheck={false} autocomplete="off"
        onInput={(e) => { setText(e.currentTarget.value); if (error) setError(""); }}
        onKeyDown={(e) => { if (e.key === "Escape") { e.preventDefault(); setText(""); setError(""); e.currentTarget.blur(); } }} />
      <kbd class="key" aria-hidden="true" title="Press / to search">/</kbd>
      {error && <div class="err" id="search-box-err" role="alert" data-testid="search-box-error">{error}</div>}
    </form>
  );
}

const PARTIAL = {
  cluster: "CLUSTER (only among the scanned sessions)",
  distributed_spray: "the spray spread over many networks (only the networks in the scanned records)",
  related: "related sessions",
};
const WITHOUT = { outlier: "OUTLIER scores", nearest_baseline: "nearest baseline sessions", novelty: "novelty (new country, network, app, client …)" };

/** target: the scan's `target` block (entraprint/ipscan.py); sessions: how many it kept */
export function TargetBanner({ target, sessions, compare = true, onOpenScan }) {
  if (!target) return null;
  const many = !target.single;
  const without = compare ? [] : (target.without_baseline || []);
  return (
    <div class="fp-banner target" role="status" data-testid="target-banner">
      <div class="line">
        <span>
          <b>Targeted scan: <span class="fp-mono">{target.label}</span></b>
          {many ? ` (${fmtNum(target.cidrs.length)} ${target.cidrs.length === 1 ? "range" : "addresses and ranges"})` : ""}
          {sessions != null ? <> · {fmtNum(sessions)} {sessions === 1 ? "session" : "sessions"} with a sign-in from {many ? "them" : "it"}</> : null}
          {" · "}Only the records of the target's addresses and identities were read: clusters and sprays across the rest of the tenant are not evaluated, and a scan never learns.
        </span>
        {onOpenScan && <button class="fp-btn sm" type="button" onClick={onOpenScan}>IP scan</button>}
      </div>
      {without.length > 0 && <div class="line" data-testid="target-banner-nobaseline">
        <span><b>No baseline:</b> nothing was compared with past behaviour. Not available: {without.map((k) => WITHOUT[k] || k).join(", ")}.</span>
      </div>}
      <details class="fp-details">
        <summary>What a targeted scan leaves out</summary>
        <div class="fp-small">
          {(target.not_evaluated || []).length > 0 && <div><b>Not evaluated:</b> {target.not_evaluated.map((k) => (k === "learn" ? "learning (the baseline never changes)" : k)).join(", ")}.</div>}
          {(target.partial || []).length > 0 && <div><b>Partial</b> (computed from the scanned records only): {target.partial.map((k) => PARTIAL[k] || k).join(", ")}.</div>}
          <div>Each session with a sign-in from the target is kept whole and triaged; its other addresses are the context of what came from the target.
            {compare ? " Per-session results (signals, fingerprints, OUTLIER, nearest baseline sessions) are complete." : " Only the signals that need no history count."}</div>
        </div>
      </details>
    </div>
  );
}
