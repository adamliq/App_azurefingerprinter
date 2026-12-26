import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable, Empty, FamilyIcon, Risk, SessionPanel, Tile, TypeBadges, Verdict } from "../components.jsx";
import { ClassChip } from "../classify.jsx";
import { classSortKey } from "../../app/classify.js";
import { SessionCampaign } from "./campaigns.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { lookup, rawSearch, scannable } from "../../app/lookup.js";
import { CisaBadge } from "../cisa.jsx";
import { StageChips } from "../killchain.jsx";
import { ContextPanel, sessionValues } from "../escontext.jsx";
import { KvLine, VaultMark } from "../keyvault.jsx";
import { opsText } from "../../app/keyvault.js";
import { StLine, StoreMark } from "../storage.jsx";
import { fmtBytes, opsText as stOpsText } from "../../app/storage.js";

const KIND = { user: "user", sp: "service principal", mi: "managed identity", probe: "probe", source: "source network", cred: "storage credential", anon: "anonymous storage" };
const KIND_LABEL = { ip: "IP address", cidr: "CIDR range", text: "text" };

/** the graph's text filter for a query: an address itself; a range, its octet-aligned prefix */
function graphText(found) {
  const c = found.check;
  if (c.kind !== "cidr") return { text: c.query, exact: true };
  if (c.net.version === 4) {
    const keep = c.net.prefix >= 24 ? 3 : c.net.prefix >= 16 ? 2 : 1;
    return { text: `${c.net.text.split("/")[0].split(".").slice(0, keep).join(".")}.`, exact: c.net.prefix % 8 === 0 };
  }
  const groups = Math.floor(c.net.prefix / 16);
  const full = c.net.text.split("/")[0];
  return { text: full.includes("::") && full.split("::")[0].split(":").length >= groups ? `${full.split("::")[0].split(":").slice(0, groups).join(":")}:` : full.replace(/::$/, ":"), exact: false };
}

/**
 * The header search box's results: the open run's sessions that match an address, a range or a
 * text (identity, display name, object or app id, session id, application), most risky first;
 * for an address, the other sessions of its /24 (/64). Nothing is computed: it reads the run.
 */
export function SearchView() {
  const { engine, env, run, status, toast, setFocus, setTab, searchQuery, search, openPattern, openArchetype, openVault, openAccount } = useContext(Ctx);
  const found = useMemo(() => (searchQuery ? lookup(run, searchQuery) : null), [run, searchQuery]);
  const [sel, setSel] = useState(null);
  const [detail, setDetail] = useState(null);
  useEffect(() => { setSel(found?.rows?.[0]?.r.session_id || null); }, [found]);
  useEffect(() => {
    if (!sel) { setDetail(null); return; }
    let alive = true;
    engine.call("sessionDetail", { sessionId: sel }).then((d) => alive && setDetail(d), (e) => toast(e.message, "error"));
    return () => { alive = false; };
  }, [sel]);

  if (!run) return <Empty title="No run open">The search box looks through the run that is open: analyse a range on the Data tab first (or open an IP scan's sessions as the run).</Empty>;
  if (!found) {
    return (
      <Empty title="Search the open run">
        Type into the search box in the header (press <kbd class="key">/</kbd>) and press Enter: an IPv4 or IPv6 address, a CIDR range
        (<span class="fp-mono">192.0.2.0/24</span>, <span class="fp-mono">2001:db8::/48</span>), a UPN or display name, a user's object id, a service
        principal or app id, a session id, or an application name. The search reads the {fmtNum(run.results.length)} sessions of the open run; it computes nothing new.
      </Empty>
    );
  }
  if (found.error) return <Empty title="Not a search">{found.error}</Empty>;

  const raw = env.inSplunk ? rawSearch(found, status.settings.baseSearch) : null;
  const showGraph = () => {
    const g = graphText(found);
    setFocus((f) => ({ ...f, graphFilter: { text: g.text }, graphScope: "all" }));
    setTab("graph");
    if (!g.exact) toast(`The graph's text filter matches by prefix: "${g.text}" may also show addresses outside ${found.query}`, "warn");
  };
  const scan = () => { setFocus((f) => ({ ...f, ipscan: found.query })); setTab("ipscan"); };
  const v = found.verdicts;
  const columns = [
    { key: "display", label: "Identity", sort: (x) => x.r.display || x.r.entity,
      render: (x) => <span title={x.r.entity}>{x.r.display || x.r.entity}<span class="fp-muted"> · {KIND[x.r.kind] || x.r.kind}</span></span> },
    { key: "start", label: "Session start", sort: (x) => x.r.start, render: (x) => fmtTime(x.r.start) },
    { key: "why", label: "Matched", sort: (x) => x.why.join(","), render: (x) => <span class="fp-small">{x.why.join(", ")}</span> },
    ...(found.kind !== "text" ? [{ key: "ips", label: "Addresses", sort: (x) => x.ips[0], render: (x) => <span class="fp-mono fp-small">{x.ips.slice(0, 3).join(", ")}{x.ips.length > 3 ? ` +${x.ips.length - 3}` : ""}</span> },
      { key: "signIns", label: "Sign-ins from them", num: true, sort: (x) => x.signIns, render: (x) => (x.signIns ? `${fmtNum(x.signIns)}${x.failed ? ` (${fmtNum(x.failed)} failed)` : ""}` : "–") }] : []),
    // as on Anomalies: the CISA strength and the two-axis class in the Type cell, the best known pattern under the verdict
    { key: "types", label: "Type · class", sort: (x) => x.r.types.join(",") + (x.r.class ? `|${classSortKey(x.r.class)}` : ""),
      render: (x) => <><TypeBadges types={x.r.types} />{x.r.cisa?.strength && <div><CisaBadge cisa={x.r.cisa} /></div>}{x.r.class && <div class="fp-class-line"><ClassChip cls={x.r.class} compact /></div>}</> },
    { key: "risk", label: "Risk", sort: (x) => x.r.analysis?.risk_score ?? -1, render: (x) => (x.r.analysis ? <Risk score={x.r.analysis.risk_score} /> : <span class="fp-muted">not triaged</span>) },
    { key: "verdict", label: "Verdict · pattern", sort: (x) => x.r.analysis?.risk_score ?? -1, render: (x) => {
      const m = x.r.patterns?.[0];
      return <>{x.r.analysis ? <Verdict verdict={x.r.analysis.verdict} /> : <span class="fp-muted">normal</span>}
        {m && <div class="fp-pat-line" data-testid="search-pattern" title={(x.r.patterns || []).map((p) => `${p.name} (${p.family}, ${Number(p.score).toFixed(2)}, ${p.confidence})`).join("\n")}><FamilyIcon family={m.family} /> {m.name}</div>}
        <KvLine r={x.r} /><StLine r={x.r} /></>;
    } },
  ];
  const rowKey = (x) => x.r.session_id;
  return (
    <div class="fp-steps" data-testid="search-view">
      <Card title={<>Search: <span class="fp-mono">{found.query}</span></>}
        sub={`${KIND_LABEL[found.kind]} · in the open run (${fmtNum(run.results.length)} sessions${run.summary?.ip ? `, the IP scan of ${run.summary.ip}` : ""}). Nothing is computed: these are the run's own results.`}
        actions={<>
          {found.total > 0 && <button class="fp-btn sm" type="button" onClick={showGraph}>Show in graph</button>}
          {raw && <a class="fp-btn sm" href={env.searchUrl(raw.spl, raw.earliest, raw.latest)} target="_blank" rel="noopener">Raw events in Search</a>}
          {scannable(found.check) && <button class="fp-btn sm primary" type="button" onClick={scan}>{found.kind === "ip" ? "Scan this IP" : "Scan this range"}</button>}
        </>}>
        <div class="fp-tiles" data-search-total={found.total}>
          <Tile label="Matching sessions" value={fmtNum(found.total)} note={found.total > found.rows.length ? `the ${fmtNum(found.rows.length)} riskiest listed` : `${fmtNum(found.anomalies)} anomalous`} />
          <Tile label="Identities" value={fmtNum(found.identities)} note={found.probes ? `+ ${fmtNum(found.probes)} probe${found.probes === 1 ? "" : "s"} (unknown names tried)` : ""} />
          <Tile label="Likely malicious" value={fmtNum(v.likely_malicious || 0)} note={`${fmtNum(v.suspicious || 0)} suspicious · ${fmtNum(v.benign || 0)} benign${v.unscored ? ` · ${fmtNum(v.unscored)} normal (not triaged)` : ""}`} />
          {found.kind !== "text" && <Tile label="Addresses seen" value={fmtNum(found.addresses.length)} note={found.neighbours ? `${fmtNum(found.neighbours.total)} more sessions in ${found.neighbours.cidr}` : ""} />}
        </div>
        {found.incomplete > 0 && (
          <p class="fp-small fp-muted" data-testid="search-incomplete">
            {fmtNum(found.incomplete)} other session{found.incomplete === 1 ? " has" : "s have"} more {found.kind === "text" ? "applications" : "addresses"} than
            the run's index holds: the result can be incomplete (open those sessions, or run an IP scan, to be sure).
          </p>
        )}
        {found.kind !== "text" && found.addresses.length > 1 && (
          <details class="fp-details" open={found.addresses.length <= 8}>
            <summary>Addresses of the range in the run ({fmtNum(found.addresses.length)})</summary>
            <DataTable rows={found.addresses} rowKey={(a) => a.ip} maxHeight={240} onRowClick={(a) => search(a.ip)} columns={[
              { key: "ip", label: "Address", render: (a) => <span class="fp-mono">{a.ip}</span> },
              { key: "sessions", label: "Sessions", num: true },
              { key: "identities", label: "Identities", num: true },
              { key: "signIns", label: "Sign-ins (top edges)", num: true, render: (a) => `${fmtNum(a.signIns)}${a.failed ? ` (${fmtNum(a.failed)} failed)` : ""}` },
              { key: "risk", label: "Highest risk", render: (a) => <Risk score={a.risk} /> },
            ]} />
          </details>
        )}
      </Card>
      {found.threatIps?.rows.length > 0 && (
        <Card title="Threat IPs" sub={found.kind === "text" ? "The run's client IPs these identities signed in from, riskiest first." : "The run's client IPs in the query, riskiest first: open one in the Threat IPs tab."}>
          <div data-testid="search-threat-ips"><DataTable rows={found.threatIps.rows} rowKey={(r) => r.ip} maxHeight={240}
            onRowClick={(r) => { setFocus((f) => ({ ...f, ipsOpen: r.ip })); setTab("ips"); }} columns={[
              { key: "ip", label: "IP", render: (r) => <span class="fp-mono">{r.ip}</span> },
              { key: "threat_risk", label: "Risk", num: true, render: (r) => <Risk score={r.threat_risk} /> },
              { key: "threat_verdict", label: "Verdict", render: (r) => <Verdict verdict={r.threat_verdict} /> },
              { key: "sign_ins", label: "Sign-ins", num: true, render: (r) => `${fmtNum(r.sign_ins)}${r.failures ? ` (${fmtNum(r.failures)} failed)` : ""}` },
              { key: "anomalous_sessions", label: "Anomalous", num: true },
              { key: "cisa", label: "CISA", sort: (r) => r.cisa?.strength || "", render: (r) => (r.cisa ? <CisaBadge cisa={r.cisa} /> : <span class="fp-muted">–</span>) },
              { key: "patterns", label: "Known patterns", sort: (r) => r.patterns?.[0]?.[0] || "", render: (r) => <span class="fp-small">{(r.patterns || []).map((p) => p[0]).join(", ") || "–"}</span> },
            ]} /></div>
          {found.threatIps.more > 0 && <p class="fp-small fp-muted">{fmtNum(found.threatIps.more)} more not listed.</p>}
        </Card>
      )}
      {(found.campaigns?.rows.length > 0 || found.archetypes?.rows.length > 0) && (
        <Card title="Campaigns and archetypes" sub="The run's campaigns and archetypes the query names (an id, a label, an identity, an IP or range in a campaign). Click one to open it.">
          {found.campaigns.rows.length > 0 && <div data-testid="search-campaigns"><DataTable rows={found.campaigns.rows} rowKey={(c) => c.id} maxHeight={240}
            onRowClick={(c) => { setFocus((f) => ({ ...f, campaign: c.id })); setTab("campaigns"); }} columns={[
              { key: "id", label: "Campaign", sort: (c) => c.id, render: (c) => <><span class="fp-mono fp-small">{c.id}</span> {c.label}</> },
              { key: "max_risk", label: "Risk", num: true, render: (c) => <Risk score={c.max_risk} /> },
              { key: "worst_verdict", label: "Worst verdict", render: (c) => <Verdict verdict={c.worst_verdict} /> },
              { key: "stages", label: "Kill chain", sort: (c) => c.kill_chain.stages.length, render: (c) => <StageChips campaign={c} /> },
              { key: "sessions", label: "Sessions", num: true, render: (c) => fmtNum(c.sessions) },
            ]} />{found.campaigns.more > 0 && <p class="fp-small fp-muted">{fmtNum(found.campaigns.more)} more not listed.</p>}</div>}
          {found.archetypes.rows.length > 0 && <div data-testid="search-archetypes" style={{ marginTop: found.campaigns.rows.length ? "10px" : 0 }}><DataTable rows={found.archetypes.rows} rowKey={(a) => a.id} maxHeight={240}
            onRowClick={(a) => openArchetype(a.id)} columns={[
              { key: "id", label: "Archetype", sort: (a) => a.id, render: (a) => <><span class="fp-mono fp-small">{a.id}</span> {a.label}</> },
              { key: "status", label: "Status", render: (a) => <span class={`fp-tag arch-${a.status}`}>{a.status}</span> },
              { key: "sessions", label: "Sessions in this run", num: true, render: (a) => fmtNum(a.sessions ?? 0) },
            ]} />{found.archetypes.more > 0 && <p class="fp-small fp-muted">{fmtNum(found.archetypes.more)} more not listed.</p>}</div>}
        </Card>
      )}
      {found.vaults?.rows.length > 0 && (
        <Card title={<><VaultMark /> Key vaults</>} sub={found.kind === "text" ? "The run's key vaults the query names (vault, subscription or resource group). Click one to open it on the Key Vault tab." : "The key vaults called from the query's addresses (requests and unauthenticated probing). Click one to open it."}>
          <div data-testid="search-vaults"><DataTable rows={found.vaults.rows} rowKey={(v) => v.vault} maxHeight={240} onRowClick={(v) => openVault(v.vault)} columns={[
            { key: "vault", label: "Vault", render: (v) => <b>{v.vault}</b> },
            { key: "resource_group", label: "Resource group" },
            { key: "callers", label: "Callers", num: true },
            { key: "events", label: "Requests", num: true, render: (v) => fmtNum(v.events) },
            { key: "ops", label: "By class", sort: (v) => v.ops?.read || 0, render: (v) => <span class="fp-small">{opsText(v.ops)}</span> },
            { key: "anomalous", label: "Anomalous sessions", num: true, sort: (v) => (v.anomalous_sessions || []).length, render: (v) => fmtNum((v.anomalous_sessions || []).length) },
          ]} /></div>
          {found.vaults.more > 0 && <p class="fp-small fp-muted">{fmtNum(found.vaults.more)} more not listed.</p>}
        </Card>
      )}
      {found.accounts?.rows.length > 0 && (
        <Card title={<><StoreMark /> Storage accounts</>} sub={found.kind === "text" ? "The run's storage accounts the query names (account, subscription, resource group, or one of its containers). Click one to open it on the Storage tab." : "The storage accounts called from the query's addresses (the sessions' busiest addresses and anonymous hunting sources). Click one to open it."}>
          <div data-testid="search-accounts"><DataTable rows={found.accounts.rows} rowKey={(a) => a.account} maxHeight={240} onRowClick={(a) => openAccount(a.account)} columns={[
            { key: "account", label: "Account", render: (a) => <><b>{a.account}</b>{a.containers_hit?.length ? <div class="fp-small fp-muted" data-testid="search-containers">containers: <span class="fp-mono">{a.containers_hit.slice(0, 4).join(", ")}</span>{a.containers_hit.length > 4 ? ` +${a.containers_hit.length - 4}` : ""}</div> : null}</> },
            { key: "resource_group", label: "Resource group" },
            { key: "requests", label: "Requests", num: true, render: (a) => fmtNum(a.requests) },
            { key: "bytes_out", label: "Bytes out", num: true, render: (a) => fmtBytes(a.bytes_out) },
            { key: "ops", label: "By class", sort: (a) => a.ops?.read || 0, render: (a) => <span class="fp-small">{stOpsText(a.ops)}</span> },
            { key: "anomalous", label: "Anomalous sessions", num: true, sort: (a) => (a.anomalous_sessions || []).length, render: (a) => fmtNum((a.anomalous_sessions || []).length) },
          ]} /></div>
          {found.accounts.more > 0 && <p class="fp-small fp-muted">{fmtNum(found.accounts.more)} more not listed.</p>}
        </Card>
      )}
      <div class="fp-grid cols-2" style={{ gridTemplateColumns: "minmax(0, 3fr) minmax(0, 2fr)" }}>
        <div class="fp-steps">
          <Card title="Matching sessions" sub="Most risky first. Click a session to open it.">
            <DataTable rows={found.rows} columns={columns} rowKey={rowKey} selectedKey={sel} maxHeight={480} onRowClick={(x) => setSel(x.r.session_id)} />
          </Card>
          {found.neighbours && (
            <Card title={<>Same {found.neighbours.cidr.includes(":") ? "/64" : "/24"}: <span class="fp-mono">{found.neighbours.cidr}</span></>}
              sub={`Sessions from other addresses of the same ${found.neighbours.cidr.includes(":") ? "/64" : "/24"}: an attacker's neighbours often belong to it.`}>
              <DataTable rows={found.neighbours.rows} columns={columns} rowKey={rowKey} selectedKey={sel} maxHeight={320} onRowClick={(x) => setSel(x.r.session_id)} />
              {found.neighbours.total > found.neighbours.rows.length && <p class="fp-small fp-muted">{fmtNum(found.neighbours.total - found.neighbours.rows.length)} more not listed.</p>}
            </Card>
          )}
        </div>
        <Card style={{ position: "sticky", top: "calc(var(--fp-header-h, 49px) + var(--fp-tabs-h, 41px) + 10px)", maxHeight: "calc(100vh - var(--fp-header-h, 49px) - var(--fp-tabs-h, 41px) - 26px)", overflow: "auto" }}>
          <SessionPanel onArchetype={openArchetype} onVault={openVault} onAccount={openAccount} detail={detail} env={env} toast={toast} engine={engine} onOpen={setSel} onPattern={openPattern} cisaTable={run.x?.cisa?.table}
            onShowGraph={(entity) => { setFocus((f) => ({ ...f, graphEntity: entity })); setTab("graph"); }}>
            {detail?.collection === "live" && <SessionCampaign sessionId={detail.doc.session_id} />}
            {detail?.collection === "live" && <ContextPanel {...sessionValues(detail.doc)} esTi={detail.doc.es_ti || []} runScoped />}
          </SessionPanel>
        </Card>
      </div>
    </div>
  );
}
