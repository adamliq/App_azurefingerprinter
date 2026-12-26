# entraprint Splunk app

`entraprint-<version>.spl` is an installable Splunk app. It holds the 120 detection-catalogue searches from
`entraprint spl` as scheduled alerts, entraprint's own anomaly detection (the PLoB engine) as
custom search commands, and fortiprint's page on top of them. `entraprint/` is the same app
unpacked. Both are generated:

```
entraprint splunk-app --out splunk/app        # options as for `entraprint spl`: --state, --break-glass, ...
```

| What | Where |
|---|---|
| 120 alerts, 28 Azure Key Vault alerts (`KV-0NN`, severities up to critical) and 35 Azure Storage alerts (`ST-0NN`), named `entraprint - <ID> <title>` | `default/savedsearches.conf` |
| The data the searches read | macro `entraprint_base`, by default `index=azure sourcetype="mscs:azure:eventhub"` (`--index`, `--sourcetype`) |
| The Azure Key Vault records (AuditEvent, Key Vault relevant Activity Log) | macro `entraprint_kv`: `entraprint_base`'s index and sourcetype by default (`--kv-index`, `--kv-sourcetype`), and the raw terms `(AuditEvent OR Administrative) (keyvault OR roleassignments)` |
| The Azure Storage records (StorageRead, StorageWrite, StorageDelete, Storage relevant Activity Log and context) | macro `entraprint_storage`: `entraprint_base`'s index and sourcetype by default (`--st-index`, `--st-sourcetype`; give Storage an index of its own, it is 10 to 1000 times the sign-in volume), and raw terms (`spl_st.ST_TERMS`): the three categories by name, `Administrative` with `storageaccounts` or `roleassignments`, the Storage context |
| What the engine and the page read | macro `entraprint_data` = `` (`entraprint_base`) OR (`entraprint_kv`) OR (`entraprint_storage`) ``; with everything in one index and sourcetype `entraprint_base` already returns the Key Vault and Storage records, so the off switches are `\| entraprintstate action=set kv=f` and `st=f`; with Key Vault in an index of its own, drop `` (`entraprint_kv`) ``; to stop searching Storage, `` (`entraprint_base` NOT (StorageRead OR StorageWrite OR StorageDelete)) OR (`entraprint_kv`) `` (`--no-st-data`) |
| The entraprint page (the app's home page): fortiprint's UI on the engine's commands | `default/data/ui/views/entraprint.xml`, `appserver/static/pages/entraprint.js` (built from [`../ui/`](../ui/README.md)); `entraprint_classic.xml` and `appserver/static/classic_boot.js` for Splunk before 10.4; `THIRD-PARTY-NOTICES.txt` |
| Overview dashboard: detections enabled, alerts fired over time and by detection, the engine's anomalous sessions, the detection list | `default/data/ui/views/entraprint_overview.xml` |
| The anomaly detection engine: `entraprintbaseline`, `entraprintdetect`, `entraprintcollect`, `entraprintstate` and `entraprintipscan` | `bin/`, `default/commands.conf`, `default/searchbnf.conf`; the engine's modules and the Splunk SDK's search command library in `bin/lib/` |
| Two engine searches: a nightly baseline and an hourly anomaly alert | `default/savedsearches.conf`, named `entraprint engine - ...` |

![entraprint overview dashboard after the test run](entraprint_overview.png)

Alert settings:

* The alerts **ship disabled**. Enable the ones you want under *entraprint → Detections → All detections*.
* Each runs hourly. The minutes are spread over the hour, and each search looks back from its own run time.
* Each triggers when it returns rows (one alert per run) and is recorded under *Activity → Triggered Alerts*, with severity low, medium or high from the catalogue.
* No alert actions are configured. Add email, webhook or SOAR actions per alert.
* Each alert's description carries its catalogue id, MITRE technique, entraprint equivalent, false positives and investigation steps.

The app has no lookups, no index definitions and no `limits.conf`. The `.spl` is reproducible:
the same version builds to the same bytes (see the `.sha256`).

## Anomaly detection (the entraprint engine)

The catalogue alerts are rules. The engine is entraprint itself, the same code as the CLI,
running in Splunk's own Python:

1. It groups each identity's sign-ins and audit events into sessions.
2. It fingerprints each session against the identity's history and embeds it with the hashing embedder.
3. It scores each session by its nearest neighbour in the baseline. A session below the tuned
   threshold is an **OUTLIER**. Near-identical sessions from three or more identities are a
   **CLUSTER**.
4. The heuristic analyst rates each one from 0 to 10, with a verdict, signals, catalogue ids,
   ATT&CK techniques and recommended actions.

| Search | What it does |
|---|---|
| `entraprint engine - Baseline` (nightly, 01:41) | `` `entraprint_data` earliest=-30d@d latest=@d \| fields _raw \| entraprintbaseline baseline=default `` builds the baseline, tunes the outlier threshold (as `entraprint tune --apply`) and saves it on the search head in `$SPLUNK_HOME/var/lib/entraprint/default/` |
| `entraprint engine - Anomaly detection` (hourly, minute 9) | `` `entraprint_data` earliest=-25h@h latest=@h \| fields _raw \| entraprintdetect baseline=default recent=3600 min_risk=3 `` rebuilds the last 25 hours of sessions, so each has its context, and reports those that ended in the last hour with risk 3 or more. It alerts once per result, suppressed for 24 hours per `session_id`, so a session that runs across the hour is reported once |

Both ship disabled. Enable the baseline (or open it in Search and run it once) before the alert;
without a baseline, `entraprintdetect` stops with an error that says so. By hand:

```
`entraprint_data` earliest=-30d@d latest=@d | fields _raw | entraprintbaseline
`entraprint_data` earliest=-24h | fields _raw | entraprintdetect | table start entity types risk_score verdict summary
```

`entraprintdetect` takes `baseline=`, `recent=<seconds>` (0, the default, keeps every session;
with `output=ips` it keeps the IPs that signed in then, with `output=campaigns` the campaigns last
seen then), `min_risk=`, `outlier_threshold=`, `cluster_threshold=`, `output=alert|ui|ips|campaigns`
(the default `alert` gives the rows below; the others are described after the page's tabs) and
`threat_ips="a,b,c/24"` (threat-intelligence IPs or CIDRs for this run only, as Splunk ES context
passes them). Each row has `session_id`,
`entity`, `display`, `kind`, `types`, `nn_score`, `own_history_score`, `cluster`,
`cluster_identities`, `risk_score`, `verdict`, `summary`, `signals`, `catalogue`,
`attack_techniques`, `recommended_actions`, `privileged`, `cisa_strength` (strong, medium or weak
when the session matched CISA ARTEX indicators, rule 261455; a strong or medium one also has the
type `CISA`), `cisa_ids`, `start`, `end`, `top_pattern` (the id of the
session's best known-pattern match, empty if none) and `patterns` (its matches as `name (score,
confidence)`), `class_intent` (attack, abuse, automation, benign_unusual, benign), `class_outcome`
(attempted, blocked, partial, succeeded, acted), `class_rule` (the rule of each axis),
`class_confidence`, `class_why`, `archetype` (the session's archetype id, `A01` ... for a baseline archetype, `N1`
... for an emerging new group, empty when unassigned), `archetype_label` (its readable label) and
`archetype_emerging` (1 when the archetype is emerging, new or grown; `| search
archetype_emerging=1`). Lists are multivalue fields.
`entraprintbaseline`'s row also has `archetypes`: how many archetypes (behaviour kinds) it found
and saved with the baseline for the page's Patterns tab (Emerging, Vanished, Drift).

Notes:
* **NumPy.** Splunk's Python 3.13 has none. The engine then runs its pure-Python vector code
  (`vectors.py`): exact cosine search over sparse rows, at float32 precision. It gives the CLI's
  scores to the last digit and reads and writes the same `vectors.npy`. A baseline built by
  `entraprint baseline` can be copied into `$SPLUNK_HOME/var/lib/entraprint/<name>/`, and a
  baseline built in Splunk can be read by the CLI.
* **Where it runs.** Both commands are reporting commands without a map phase: every record goes
  to the search head, which needs the baseline directory. In a search head cluster, the baseline
  is local to the member that built it. Run the baseline on each member, or copy the directory.
* **Memory.** Records are parsed as they arrive, and only the parsed sign-ins and audit events
  are kept. In testing that took about 9 KB per record (130 MB at the peak for the demo's 9,185
  records), so a month of a million sign-ins needs about 9 GB on the search head. Shorten the
  baseline window if that is too much.
* **Python.** `commands.conf` asks for Python 3.13 (`python.required = 3.13`), which the
  vendored Splunk SDK for Python (3.0.2, Apache 2.0, in `splunk/vendor/`) requires. That is Splunk 10 or later.
* **Analyst.** The commands use the offline heuristic analyst. The Claude analyst stays in the CLI.

## The entraprint page

The app opens on a full page with the same tabs, charts and graph as fortiprint's. fortiprint
runs its engine in the browser; here the engine stays in Python on the search head, and the page
runs it through Splunk searches as the logged-in user:

| Tab | What it shows | Search behind it |
|---|---|---|
| Data & baseline | as on fortiprint's page, two steps each. A range is a preset, **Date and time…** (two pickers, in the browser's time zone, to the second) or Splunk time modifiers. Baseline: pick a range, **Search Splunk** (what was found: sessions, identities, span, warnings), then **Build baseline** or **Append to baseline**. Detect: pick a range, **Search Splunk**, then **Analyse**, with per-run threshold overrides, optionally folding the clean sessions into the baseline; **Re-score last run** after a threshold change. Auto-tune; the SPL | `entraprintcollect`, then `entraprintstate action=build` / `action=detect`; `action=tune` |
| Overview | sessions, anomalies, OUTLIER and CLUSTER counts; sessions over time against the threshold; the similarity histogram; the identities to look at; key signals per identity; the CLUSTER groups | (the last run) |
| Anomalies | every anomaly (or every session) by risk, with filters and CSV/JSON export; for one session: the triage, ATT&CK and catalogue ids, recommended actions, key signals, the fingerprint, the nearest baseline sessions (any identity, own history, other identities), the sign-ins, the LLM prompt and a link to the raw events | `entraprintstate action=session` for a baseline neighbour |
| Patterns | the known-pattern library (28 named Entra behaviours: attack, abuse, benign) with, for the last run, the sessions, identities and anomalies each matched, its family, ATT&CK and catalogue ids; family, matched-only and text filters. Selecting a pattern shows its definition and its sessions by score; opening one shows the session panel, whose Known patterns list (also on Anomalies) gives each match's score, confidence and evidence. Built from sections, so archetypes can join it | the run's `_x:patterns` row (`entraprintdetect output=ui`, `entraprintstate action=detect`); without a run `entraprintstate action=patterns` |
| Identity graph | identity → session → IP address and application, with failed sign-ins in red and CLUSTER members linked (sigma.js, ForceAtlas2 or columns). Filters: session type (anomalous, OUTLIER, CLUSTER, normal), identity kind, verdict, minimum risk, intent, a signal, an archetype, a campaign, text in an IP, app, identity, location or network (an IP prefix such as `192.0.2.` works; a whole address matches that address only), failed sign-ins only, a session start window; hide the IP or app nodes, or keep only those shared by at least N identities. **Hide** draws only what matches, **Dim** keeps the whole scope and greys the rest. Presets: Likely malicious, Suspicious or worse, Anomalous, CLUSTER members, Failed sign-ins, Workload identities, Campaign members, Intent: attack, Known pattern matched, Clear. **Table view**: the shown nodes or links as a table, with CSV (it opens first without WebGL2 or with forced colours). **Export image**: a high-definition PNG or JPEG of the graph, 1× to 8× the pixels on screen (as far as the GPU allows), of the current view or the whole graph, with the labels as on screen or every label, on the page colour or a transparent background, with a caption (scope, filters, counts, baseline, run) and the legend below | (the last run) |
| IP scan | one IP address, or up to 16 addresses and CIDR ranges (`192.0.2.140, 192.0.2.160/30`; IPv4 /16 or narrower, IPv6 /48 or narrower), over a time range: every session with a sign-in from them, kept whole, a combined verdict and a row per range and per address seen when there are several, a banner saying what a targeted scan does not evaluate, the IP's time lapse, and what the IP itself did (sign-ins, identities, unknown account names tried, outcomes, error codes, apps, clients, networks, locations), with findings and a verdict for the IP. **With the baseline** the sessions are scored as Analyse scores them (OUTLIER, CLUSTER, nearest baseline) and open as a run in Overview and Anomalies; **without** it only the signals that need no history count, so it works before any baseline exists | `entraprintipscan ip= compare=t\|f` |
| Embedding map | baseline and last-run session vectors in 2-D, by PCA or UMAP on exact nearest neighbours, with box and lasso selection | `entraprintstate action=sessions` (once per baseline) |
| Vector DB | the store's statistics (vectors, dimensions, non-zeros, posting lists), query by example with identity and time filters, threshold tuning with the leave-one-out and cross-identity histograms, the baselines on the search head | `entraprintstate action=info`, `action=query`, `action=tune`, `action=list` |
| Settings | the baseline name and base search (this browser's preferences), the baseline's thresholds (saved into the baseline, admin only) and its configuration; the CISA table's card; the **Splunk ES context** card | `entraprintstate action=set` |
| Threat IPs | every client IP of the last run (every anomalous IP, up to 2,000, and the 200 busiest others): tiles (client IPs, likely malicious, blocked sign-ins and those after a right password, malicious blocked, success after block, time to detect and to block) with the change between the window's halves, per-hour series, a sortable, filterable table (verdict, baseline class new / new in a known network / returning, spray / shared / focused, sign-ins, identities, anomalous sessions, CISA, known patterns). A row opens a drawer: the IP's metrics, its Splunk ES context, its time lapse (chart with a cursor, Play, Step, a scrubber, bucket size, table, CSV), its anomalous sessions, **Scan this IP** and **Show in graph** (the graph on all identities, filtered to the address) | the run's `_x:ips` row; `entraprintdetect output=ips` |
| Search (the header's search box) | `/` focuses the box; an IPv4 or IPv6 address, a CIDR range, a UPN or display name, an object or app id, a session id or an application, looked up in the open run (nothing is computed): the matching sessions (type, CISA, class, verdict, best known pattern), for an address the rest of its /24 (/64), the addresses of a range, the Threat IPs, campaigns and archetypes it names, a session panel, **Show in graph**, **Raw events in Search** and **Scan this IP**. The query is kept in the URL (`#search?q=…`) | the run's `_x:lookup` row (each session's capped index of IPs, apps and ids) |
| Splunk ES context (off by default; Settings) | for the run's IPs and users what Enterprise Security knows, as the logged-in user: notables (rule, urgency, status, owner as unassigned / you / assigned, a link to Incident Review), ES risk, threat matches, `ip_intel` entries. An *ES context* column on Anomalies, a panel in the session detail, the IP scan and the Threat IPs drawer. A source the role cannot read shows "not available", never 0; a cut notable search reads "N+ notables" or "notables: incomplete". Only `ip_intel` changes a verdict: before Analyse the window's IPs are looked up and the guarded entries passed as `threat_ips=` for that run only | `entraprintstate action=ips`, searches of `notable`, `risk`, `threat_activity` and `inputlookup ip_intel`; `entraprintstate action=detect threat_ips=` |
| Data & baseline: Export and import | the open run as Report JSON, Results JSONL or CSV; the baseline (`action=info` and the session list) and the configuration as JSON. A Report JSON (from this page, another Splunk, or `entraprint detect --ui-report FILE`) reopens read-only on every tab, with a banner; a config JSON shows a diff and applies only the thresholds (admin only) and the page's time ranges. A report made before a feature says so on that tab | `entraprintstate action=info`, `action=sessions`; `action=set` |
| Overview, Anomalies, IP scan: two-axis classification | the Overview's intent × outcome matrix (Anomalies or All sessions; a cell, row or column opens Anomalies filtered to it, kept in the URL); on Anomalies an intent and an outcome filter and the class chip under the types; in the session panel the class, the rule that decided each axis, why and its confidence; the class of each IP scan session; an intent filter in the graph's panel; a `class` column in the CSV export | the run's `_x:classes` row and each session's `class` (`entraprintstate action=detect`, `entraprintdetect output=ui`); the IP scan's sessions (`entraprintipscan`) |
| Anomalies, IP scan, Settings: CISA ARTEX indicators | a **CISA** type filter, a CISA strength filter and badge column; in the session panel the session's CISA block (strength, categories with records per category, indicator ids, the table, a link to CISA rule 261455's source); in an IP scan the address's CISA hits and a CISA finding; in Settings the compiled table's provenance, rule sha256, TLP, digest, counts by kind and match mode, and whether matching is on | `entraprintstate action=info` (`cisa`), the `_x:cisa` row of `action=detect` |
| Campaigns | the run's suspicious and likely-malicious sessions grouped into campaigns by shared evidence (the same IP, a CLUSTER, one spray, an AuditLogs change one member made to another, or two weaker traits together), each with its kill chain: eight stages from Reconnaissance to Impact, from the sign-ins and the AuditLogs (persistence, privileged roles, defense evasion, impact), with times, evidence and ATT&CK. Tiles, filters (new or continuing, verdict, reached stage, text), CSV; a campaign shows its kill chain, member sessions (open the session panel), IPs (Threat IPs drawer, IP scan), identities, link reasons and **Show in graph** (the graph filtered to its members); the session panel names a session's campaign. **Remembered by the baseline** lists the campaigns learning runs saved | the run's `_x:campaigns` row (`entraprintdetect output=ui`, `entraprintstate action=detect`); `entraprintstate action=campaigns` |
| Patterns: Emerging, Vanished, Drift (archetypes) | the run's archetypes: behaviour kinds found in the baseline without labels, each named from its features. **Emerging**: new groups of similar sessions from several identities (and archetypes far above their baseline rate); **Vanished**: archetypes with enough expected sessions and none or few; **Drift**: archetypes whose centre moved, with the features that moved. Tables of label, status, sessions, expected, share baseline → run, nearest known pattern and anomaly share; selecting one shows its top features baseline vs run and its sessions (each opens the session panel, which shows its archetype; in any tab's session panel the archetype is a link to it here), and **Show in graph** (the graph's Archetype filter). A baseline saved before archetypes shows a note | the run's `_x:archetypes` row (`entraprintstate action=detect`, `entraprintdetect output=ui`); the archetypes are fitted by `entraprintbaseline` / `action=build` |
| Storage (Azure Storage) | the run's Azure Storage activity: tiles (accounts, principals, credentials, reads, bytes out, writes, deletes, denied, anonymous, config changes, silent accounts), the run findings, Defender for Storage alerts and malware scanning results (context, never a verdict), the accounts table and its drawer (callers by authentication type, containers, timeline, changes), principals and credentials (an account key, SAS or local user is a credential entity, `stcred:...`; anonymous requests are `stanon:<account>`), Activity Log changes, anonymous access and the ST catalogue coverage. Elsewhere: the Anomalies Storage filter and row indicator, the session panel's Storage section, the graph's account nodes and *Storage activity* preset, the Threat IPs drawer's Storage requests and the *Azure Storage callers not in the table* card, a campaign's Storage line, the search box (accounts, containers, sample objects, key or SAS hashes, addresses), the CSV's `st_*` columns; the known patterns, classes, campaigns and archetypes read storage too | the run's `_x:storage` row and each result row's `storage` entry (`entraprintstate action=detect`, `entraprintdetect output=ui`) |

`entraprintdetect output=ui` returns a `_run` summary row and then one row per session, anomalous
or not, as JSON (fingerprint, signals, top 25 sign-in edges, neighbours, sparse vector; anomalies add
the triage and the LLM prompt), then one `_x:<name>` row per report block (`_x:patterns`: the
known-pattern library with this run's counts; `_x:cisa`: the CISA ARTEX hits; `_x:classes`: the
intent × outcome matrix; `_x:campaigns`: the campaigns and their kill chains; `_x:archetypes`:
the emerging, vanished and drifting archetypes; `_x:ips`: the Threat IPs; `_x:escontext`: the
IPs and users in the run's ES context scope; `_x:lookup`: what the search box needs; and
`_x:step_errors` when an enrich step failed: it names the step and the error, and only that
step's block is missing). A long block comes as several rows of `{"part", "parts", "text"}`.
`output=campaigns` returns one row per campaign instead (id,
status, worst verdict, risk, sessions, stages, IPs, ASNs, patterns, ATT&CK, link reasons, the
campaign as `json`; `min_risk=` filters them), and the alert rows carry `campaign`.
`output=ips` returns one row per client IP (flat fields such as `ip`, `threat_verdict`,
`threat_risk`, `sign_ins`, `failures`, `blocked`, `baseline`, `aggressiveness`,
`anomalous_sessions`, plus the whole row as `json`; `min_risk=` filters them by threat risk). For
the demo's 129 sessions `output=ui` is about 2.2 MB, in under a second.
`| entraprintstate` is a generating command that reads a saved baseline:

| `action=` | Returns |
|---|---|
| `list` | one row per saved baseline: name, sessions, identities, path |
| `info` (default) | one row: sessions, identities, kinds, time span, configuration, store statistics, files |
| `sessions` | one row per baseline session with its sparse vector (`text=t` adds the fingerprint) |
| `session` | one baseline session (`session_id=`) with its fingerprint |
| `tune` | the suggested outlier threshold (`outlier_pct=`, `margin=`) and the leave-one-out and cross-identity histograms |
| `query` | the `k=` nearest baseline sessions to `session_id=` or `vector=<col:value,...>`; `entity=` with `scope=only\|exclude`, `min_score=`, `after=`, `before=` |
| `set` | writes `outlier_threshold=` and/or `cluster_threshold=` into the baseline; needs `admin_all_objects`. The scheduled alert then uses them. `cisa=t\|f` turns CISA matching on or off; `kv=t\|f` reading Azure Key Vault records, `st=t\|f` Azure Storage records (off: detect, ipscan, collect and Build skip them unparsed; a Build keeps it) |
| `set cisa=t\|f` | turns CISA ARTEX indicator matching (rule 261455) on or off for the baseline; `info` returns `cisa`: whether it is on and the compiled table (tag, digest, provenance, counts) |
| `dataset` | one row per purpose (`baseline`, `live`) the user has collected with `entraprintcollect`: records, sessions, identities, Key Vault counts, span, warnings |
| `build` | builds the baseline from the user's collected `baseline` set: `mode=replace` (tuned, unless `autotune=f`) or `mode=append` |
| `detect` | analyses the user's collected `live` set, as `entraprintdetect output=ui`; `outlier_threshold=` and `cluster_threshold=` for this run only; `learn=t` adds the clean sessions to the baseline |
| `patterns` | one row per pattern of the library the baseline uses (its `pattern_file` merged over the built-in one): id, name, family, kinds, ATT&CK, catalogue ids, `version`, `builtin`, `source`, the definition as `json`; `error` on every row when the baseline's pattern file cannot be read (the built-in library is listed then) |
| `ips` | one row whose `json` lists the distinct client IPs of the user's collected `live` set with their sign-ins, busiest first (at most 5,000; `total` and `cut` count the rest): what Splunk ES context looks up in `ip_intel` before Analyse |
| `campaigns` | one row per campaign the baseline remembers (saved by `action=detect learn=t`, newest first): id, first and last seen, runs, sessions, label, stages, the record as `json` |
| `build`, `detect` (archetypes) | `build` fits the baseline's archetypes (a progress phase "archetypes"; `archetypes`: how many) and saves them in `ext/archetypes.json`; `mode=append` and `detect learn=t` fold the new clean sessions in after the run is compared. `detect` returns the `_x:archetypes` block and each session's `archetype` (id, label, status, emerging) |

**Collected data.** Search Splunk runs `` `entraprint_data` | fields _raw | entraprintcollect
purpose=baseline|live ``. The command parses the records and keeps the parsed sign-ins, audit
events and Azure Key Vault events (its row and progress lines count them: `kv_events` Key Vault
requests, `kv_changes` Activity Log changes, `kv_dropped` requests over `kv_max_events` (200,000 per
run) counted but not kept; the summary also `kv_vaults` and the parse counters) and Azure Storage
events (`st_requests` requests folded, `st_changes` Activity Log changes, `st_dropped` requests over
the caps; the summary also `st_accounts`)
on the search head for the Splunk user who ran it, in
`$SPLUNK_HOME/var/lib/entraprint/.datasets/<user>/`, one set per purpose; a new search replaces the
user's previous one. Build baseline, Append, Analyse and Re-score read that set, so they do not
search Splunk again, and two analysts do not overwrite each other's. Live sessions are cut with
the baseline's own settings. Appending adds only sessions the baseline does not hold yet, keeps
its thresholds, and fingerprints each new session against the identity history before it, as a
build does. Learning (the checkbox under Analyse) adds the run's clean sessions the same way;
a threshold override decides what is clean for that run but is not saved. Event Hub files go
through the CLI instead (`entraprint baseline LOG... --state DIR`); copy the state directory to
`$SPLUNK_HOME/var/lib/entraprint/<baseline>/` to use it here.

**IP scan.** `entraprintipscan ip="<address>[, <address or CIDR range> ...]" [compare=t|f]
[baseline=<name>] [output=summary]` (up to 16 targets; IPv4 /16 or narrower, IPv6 /48 or
narrower; an IPv4-mapped IPv6 address is the IPv4 address) cuts the search's
records into sessions as detection does and keeps those with a sign-in from the IP, whole: the
rest of a session is the context of what came from the IP. The page searches in two steps
inside one search: a subsearch finds the identities that signed in from the IP (their user or
service principal ids), then their records in the range and the IP's own records are read, so a
scan reads a small part of the index. A range is prefiltered by raw-term prefix before
`cidrmatch`: one `TERM(a.b.c.*)` per /24 for a /17 to /23 (at most 256 terms a scan), the /16 for
a wider range. The IP gets its own verdict from its own sign-ins: on the
threat list, enumeration (unknown account names; a few from an address many people use are
typos), a password-spraying pattern (identities that only failed), a hosting network (expected for
workload identities), mostly failures, legacy clients; an address many identities sign in from
successfully is noted as an office, VPN or proxy. Each session also has its own triage, which
can come from its other IPs. Without a baseline, signals that compare with the tenant's history
(new identity, rare network, rare app, dormant identity) are left out. The CLI does the same on
files: `entraprint ipscan LOG... --ip <address> [--ip <range> ...] [--state DIR]`.

The scan returns a row `session_id=_ipscan` whose `json` is the whole scan. Past 60,000
characters (a /24 of a busy tenant) it comes as several `_ipscan` rows, each with
`json = {"part": i, "parts": n, "text": "..."}`: join the `text` values in `part` order, then
parse. `output=summary` returns one `_ipscan` row without the per-session list (`sessions` is a
count) for dashboards and `| spath input=json`.

![The IP scan tab: the spraying IP 192.0.2.140 against the baseline, its findings and its sessions](entraprint_ipscan.png)

![The identity graph filtered to the OUTLIER sessions from one IP, apps hidden](entraprint_graph_filters.png)

![The Threat IPs tab: an IP's drawer with its metrics, known patterns and the time lapse](entraprint_threat_ips.png)

![The Campaigns tab: kill-chain stages per campaign, AuditLogs changes in no campaign, and the campaigns remembered by the baseline](entraprint_campaigns.png)

![The Patterns tab: a known pattern (device-code phishing), its predicates, ATT&CK and catalogue ids, and the session it matched](entraprint_patterns.png)

![The identity graph: presets, Hide / Dim, the filters panel and one campaign's members](entraprint_graph_presets.png)

![The Key Vault tab: tiles, the run's findings (probing, silence, logging disabled, a recovery policy, a silence explained by Resource Health), Defender alerts and Azure Policy findings](entraprint_keyvault.png)

![A vault drawer: a silent vault whose silence Resource Health explains, its requests per hour, callers, objects and sessions](entraprint_keyvault_vault.png)

![The identity graph with the Key Vault activity preset: vaults as purple squares joined to the sessions that called them](entraprint_graph_keyvault.png)

![The Storage tab: tiles, the run's findings (malware scanning, logging deleted, public access), Defender for Storage alerts and malware scanning results](entraprint_storage.png)

![A storage account drawer: its requests, callers by authentication, Defender context and requests per hour by class](entraprint_storage_account.png)

![The identity graph with the Storage activity preset: storage accounts as amber squares joined to the sessions and credentials that called them](entraprint_graph_storage.png)

**Progress.** While Search Splunk, Build baseline, Append, Analyse, Re-score or Auto-tune run,
the panel at the bottom right (also for an IP scan) shows the engine's own step (reading records, cutting sessions,
fingerprinting, embedding, nearest neighbours, clusters, tuning, triage, saving), how far it is
(done / total, the rate, about how long is left), what it has found so far (records, sign-ins,
sessions, identities) and the steps done with their seconds, with the Splunk job's own state
below. The commands write these lines to stderr, which Splunk copies into the job's search.log
while it runs; the page reads that log as it waits. Afterwards each result shows *took N s*, which
opens to the time of each step.

![The progress panel while a baseline builds: the engine's step, its count, what it found and the steps done](entraprint_progress.png)

The browser keeps only the last run, in page memory (gone on reload), and its preferences
(baseline name, base search, time ranges, theme) in `localStorage`. The page is the
`pages/splunk_ui_app.html` view type of Splunk 10.4 and later. On older Splunk, open
*entraprint (classic)*, a Simple XML dashboard that loads the same page.

![The entraprint page: overview of a detection run](entraprint_page.png)

![The Data & baseline tab: Search Splunk, then Build baseline or Append; Search Splunk, then Analyse](entraprint_data.png)

## Install

1. In Splunk Web, open *Apps → Manage Apps → Install app from file* and upload `entraprint-<version>.spl`.
2. Point the `entraprint_base` macro at your Entra ID diagnostic records. These are Event Hub
   records indexed one per event, as the Splunk Add-on for Microsoft Cloud Services writes them.
   Set the macro under *Settings → Advanced search → Search macros*.
3. Enable the alerts you want, and the engine's baseline and anomaly alert (below).

**Field extraction.** The searches read the records' JSON paths, such as
`'properties.status.errorCode'`, through Splunk's automatic extraction. That is either the default
`KV_MODE = auto` or the add-on's `KV_MODE = json`; the app needs no props of its own. By default,
Splunk extracts only from the first 10,240 characters of an event (`[kv] maxchars` in
`limits.conf`). A sign-in that lists many conditional access policies is longer than that.

This was tested in Splunk 10.6.2 with a 10.5 KB sign-in (40 policies), with `properties.status`
placed after them:
* With default limits, `errorCode` came back empty, while the user and the policies were still
  extracted.
* With raised limits, it came back as `50126`.

Every sign-in search filters on that error code, so such a record is silently misjudged. The
overview dashboard's *Records over 10 KB* panel counts these records. If it is not 0, raise the
limits on the search head:

```
# $SPLUNK_HOME/etc/apps/<your config app>/local/limits.conf
[kv]
maxchars = 1000000
limit = 2000
maxcols = 4000
```

The demo tenant's records stay under every default (at most 3.6 KB and 86 fields). The app test
therefore passes with default limits; it does not show that your data will.

## Tests

`splunk/docker/test_app.sh` installs the package in a fresh Splunk container (Splunk's default
limits, only the `azure` index created) and loads the demo tenant. It then checks:

* the app, its 120 alerts (disabled, hourly, alert when rows > 0), the macro, the dashboard and the nav;
* every regex in every alert compiles in Splunk;
* each alert, dispatched once an hour over the demo's 25 hours as the scheduler would run it, runs
  without errors and returns exactly the rows of the plain `.spl` search;
* every run that returned rows fired a triggered alert;
* the engine:
  * the Baseline search, run over the demo's baseline days, saves a baseline that is byte for byte
    the one the CLI builds from the same records (copied out of the container);
  * `entraprintdetect` over the live day returns exactly the CLI's anomalous sessions, with the same
    scores, risk, verdicts and catalogue ids;
  * the Anomaly detection alert, dispatched once an hour over the same 25 hours, returns in every run
    exactly what the engine finds in that run's 25-hour window. Each run with anomalies fires an
    alert, and running the same hour again is suppressed;
* Splunk's own scheduler runs the alerts, the engine's alert included;
* the overview dashboard renders with data in headless Chromium, the engine's panel included;
* the page (`splunk/docker/page.cjs`, headless Chromium): it opens as the app's default view and
  reads the default baseline; it switches to a new baseline, builds it over the baseline days and
  auto-tunes it; detection over the live day finds exactly the engine's anomalies; every tab
  renders (charts, anomaly detail and a baseline neighbour, the identity graph, the PCA and UMAP
  maps, store statistics, query by example, tuning); thresholds save to the baseline; dark mode;
  the classic dashboard mounts the same page; no page errors.

`tests/test_entraprint.py::test_splunk_commands_match_cli` runs the packaged commands outside
Splunk, under the chunked search command protocol, in a Python where NumPy cannot be imported.
It checks them against the CLI.

AppInspect (`splunk-appinspect inspect entraprint-<version>.spl --mode precert`, with and without
`--included-tags cloud`) reports no errors or failures, with the page's bundle (now about 1.7 MB) included. It gives three warnings, all about the
vendored SDK and all informational: Python files are present, the SDK version is 3.0.2, and the
SDK's `external_search_command.py` uses `subprocess`. The app does not use that module.
A fourth is expected since the CISA ARTEX indicators: `check_hostnames_and_ips` finds the
addresses of the compiled table `bin/lib/entraprint/cisa_c261455.py` (CISA rule 261455). They
are detection data the engine matches against log fields and never contacts. No other file holds a
literal address: the `searchbnf.conf` examples use dashboard tokens.

Results of the last run are in [`../docker/APP_RESULTS.md`](../docker/APP_RESULTS.md).
