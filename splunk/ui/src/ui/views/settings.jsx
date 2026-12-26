import { useContext, useState, useEffect, useRef } from "preact/hooks";
import { Fragment } from "preact";
import { Ctx } from "../app.jsx";
import { Card } from "../components.jsx";
import { CisaRulesCard } from "../cisa.jsx";
import { EsContextSettings } from "../escontext.jsx";

// [key, label, help] - the baseline's configuration (entraprint/config.py), shown read-only:
// the baseline is built with it, and a change means rebuilding with the CLI or a new release.
const GROUPS = [
  ["Sessions", "What a session is. Changing these needs a rebuilt baseline.", [
    ["idle_gap", "Idle gap (s)", "Time without sign-ins that ends an identity session."],
    ["window", "Window (s)", "Analyse only the first N seconds of a session (0 = whole session)."],
    ["max_session", "Max session (s)", "Always-on identities (service principals) start a new session this often."],
    ["min_events", "Minimum events", "Shorter sessions are skipped."],
    ["kinds", "Identities", "Which identities are fingerprinted: all, user or sp."],
  ]],
  ["Key signals", "The signals named in the fingerprint text, which also drive the heuristic verdict.", [
    ["min_history", "Minimum history", "Sessions an identity needs before novelty signals fire."],
    ["rare_asn_max_identities", "Rare network: max identities", "An ASN used by at most this many other baseline identities is rare."],
    ["failure_burst", "Failure burst", "Failed sign-ins in one session (brute force)."],
    ["failure_ratio", "Failure ratio", "Failed / total sign-ins (with at least 5)."],
    ["mfa_failures", "MFA failures", "MFA denials in one session (MFA fatigue)."],
    ["travel_kmh", "Travel speed (km/h)", "Faster than this between successful sign-ins is impossible travel..."],
    ["travel_min_km", "Travel distance (km)", "...over more than this distance."],
    ["resource_burst", "Resource burst", "Distinct resources within the burst window (token enumeration)."],
    ["tempo_events", "Tempo events", "Interactive or failed sign-ins within the tempo window (machine speed)."],
    ["validation_accounts", "Validation accounts", "Accounts tested from one network (credential validation)."],
    ["spray_sources", "Spray sources", "Stray wrong-password sources inside the spray window (distributed spray)."],
    ["dormant_days", "Dormant days", "An identity not seen for this long is dormant."],
    ["break_glass", "Break-glass accounts", "Emergency-access UPNs: every sign-in is flagged."],
    ["privileged", "Privileged identities", "UPNs / sp:<id> whose signals weigh more."],
    ["threat_ips", "Threat-intel IPs", "IPs or CIDRs from threat intelligence."],
  ]],
  ["Detection", "The thresholds can be changed from this page (admin_all_objects) or overridden for one run.", [
    ["outlier_threshold", "OUTLIER threshold", "Nearest baseline similarity below this = OUTLIER."],
    ["cluster_threshold", "CLUSTER threshold", "Cross-identity similarity at or above this links sessions."],
    ["cluster_min_identities", "CLUSTER min identities", "Distinct identities a cluster needs."],
    ["cluster_require_signals", "CLUSTER needs signals", "Only sessions with key signals can cluster."],
    ["cluster_max_nn", "CLUSTER max NN", "A member's best baseline match must be below this."],
  ]],
];

const show = (v) => (Array.isArray(v) ? (v.length ? v.join(", ") : "–") : typeof v === "boolean" ? (v ? "yes" : "no") : v ?? "–");

export function SettingsView() {
  const { engine, env, status, run, refresh, runOp, toast } = useContext(Ctx);
  const s = status.settings;
  const [baseline, setBaseline] = useState(s.baseline);
  const [baseSearch, setBaseSearch] = useState(s.baseSearch);
  const [th, setTh] = useState({ outlier: status.cfg?.outlier_threshold ?? "", cluster: status.cfg?.cluster_threshold ?? "" });
  // Follow the stored values when they change, not on mount: effects run after the first
  // paint, and resetting then would undo what was typed in between.
  const seen = useRef({ baseline: s.baseline, baseSearch: s.baseSearch, cfg: status.cfg });
  useEffect(() => {
    const o = seen.current;
    if (o.baseline !== s.baseline || o.baseSearch !== s.baseSearch) { setBaseline(s.baseline); setBaseSearch(s.baseSearch); }
    if (o.cfg !== status.cfg) setTh({ outlier: status.cfg?.outlier_threshold ?? "", cluster: status.cfg?.cluster_threshold ?? "" });
    seen.current = { baseline: s.baseline, baseSearch: s.baseSearch, cfg: status.cfg };
  }, [s.baseline, s.baseSearch, status.cfg]);
  const cfg = status.cfg;

  const save = async () => {
    try {
      await engine.call("setConfig", { settings: { baseline: baseline.trim(), baseSearch: baseSearch.trim() || "`entraprint_data`" } });
    } catch (e) { toast(e.message, "error"); return; }
    try { await refresh(); toast("Saved (in this browser)"); } catch (e) { toast(e.message, "error"); }
  };

  return (
    <div class="fp-steps">
      <Card title="Data source and baseline" sub="Page preferences, kept in this browser. The default base search is the entraprint_data macro (entraprint_base, the Entra ID records, OR entraprint_kv, the Azure Key Vault records), which you can redefine for every user in Settings → Advanced search → Search macros.">
        <div class="fp-grid cols-2">
          <label class="fp-field">Baseline name
            <input list="ep-baselines" value={baseline} onInput={(e) => setBaseline(e.target.value)} spellcheck={false} />
            <datalist id="ep-baselines">{(status.baselines || []).map((b) => <option key={b.name} value={b.name} />)}</datalist>
            <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>A folder under $SPLUNK_HOME/var/lib/entraprint/ on the search head. The scheduled searches use "default"; a new name starts an empty baseline.</span>
          </label>
          <label class="fp-field">Base search
            <textarea rows="2" value={baseSearch} onInput={(e) => setBaseSearch(e.target.value)} spellcheck={false} />
            <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>Returns the Event Hub records (SignInLogs, ServicePrincipalSignInLogs, ManagedIdentitySignInLogs, AuditLogs, and Key Vault AuditEvent and Activity Log Administrative records) as JSON _raw.</span>
          </label>
        </div>
        <div class="fp-row" style={{ marginTop: "10px" }}>
          <button class="fp-btn primary" type="button" onClick={save}>Save</button>
          <button class="fp-btn" type="button" onClick={async () => { if (confirm("Reset the page preferences to the defaults?")) { await engine.call("resetConfig"); await refresh(); toast("Defaults restored"); } }}>Reset preferences</button>
        </div>
      </Card>

      <Card title="Thresholds of this baseline" sub="Written into the baseline on the search head, so the scheduled alert uses them too. Needs the admin_all_objects capability.">
        {cfg ? <div class="fp-row">
          <label class="fp-field">OUTLIER threshold<input type="number" step="0.005" min="-1" max="1" value={th.outlier} onInput={(e) => setTh((t) => ({ ...t, outlier: e.target.value }))} style={{ width: "110px" }} /></label>
          <label class="fp-field">CLUSTER threshold<input type="number" step="0.001" min="-1" max="1" value={th.cluster} onInput={(e) => setTh((t) => ({ ...t, cluster: e.target.value }))} style={{ width: "110px" }} /></label>
          <button class="fp-btn" type="button" style={{ alignSelf: "flex-end" }} disabled={!!status.imported} title={status.imported ? "An imported report is open (read-only)" : undefined} onClick={() => {
            const o = Number(th.outlier), c = Number(th.cluster);
            if (th.outlier === "" || th.cluster === "" || !Number.isFinite(o) || !Number.isFinite(c) || Math.abs(o) > 1 || Math.abs(c) > 1) { toast("Thresholds are numbers from -1 to 1", "error"); return; }
            runOp("setConfig", { cfg: { outlier_threshold: o, cluster_threshold: c } }).then(() => toast("Thresholds saved to the baseline")).catch(() => {});
          }}>Save to the baseline</button>
        </div> : <p class="fp-muted fp-small">No baseline yet.</p>}
      </Card>

      <EsContextSettings />

      {cfg && GROUPS.map(([title, sub, fields]) => (
        <Card key={title} title={title} sub={sub}>
          <dl class="fp-kv">
            {fields.map(([k, label, help]) => <Fragment key={k}><dt title={help}>{label}</dt><dd>{show(cfg[k])} <span class="fp-small" style={{ color: "var(--text-tertiary)" }}>{help}</span></dd></Fragment>)}
          </dl>
        </Card>
      ))}
      {cfg && <details class="fp-details"><summary>Every setting of the baseline (JSON)</summary><pre class="fp-pre">{JSON.stringify(cfg, null, 2)}</pre></details>}

      <CisaRulesCard Card={Card} info={status.cisa || (run?.x?.cisa ? { enabled: run.x.cisa.enabled, table: run.x.cisa.table } : null)} />

      <Card title="About this page" sub="The page is fortiprint's UI on entraprint's Python engine: every analysis runs in Splunk.">
        <dl class="fp-kv">
          <dt>Splunk</dt><dd>{env.inSplunk ? `${env.version || "Splunk Web"} · user ${env.user} · app ${env.app}` : "not running inside Splunk Web"}</dd>
          <dt>Engine</dt><dd>entraprintbaseline, entraprintdetect and entraprintstate search commands (Python, on the search head)</dd>
          <dt>Baseline</dt><dd class="fp-mono">{status.baseline.path || "–"}</dd>
          <dt>In this browser</dt><dd>the last detection run (in page memory) and these preferences; no baseline data</dd>
          <dt>Libraries</dt><dd>Preact, ECharts, sigma.js + graphology (ForceAtlas2, noverlap), umap-js - all bundled with the app</dd>
        </dl>
      </Card>
    </div>
  );
}
