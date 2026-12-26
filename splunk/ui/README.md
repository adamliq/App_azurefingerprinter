# entraprint page (splunk/ui)

The source of the entraprint Splunk app's home page. It is fortiprint's page
([App_fingerprinter `splunk_app/`](https://github.com/adamliq/App_fingerprinter)), with its
Preact components, ECharts charts, sigma.js graph, UMAP map, styles and light/dark themes,
moved from FortiGate hosts to Entra ID identities. fortiprint runs its engine in the browser.
Here the engine stays in Python on the search head, and `src/app/engine.js` answers the same
`engine.call(name, args)` calls by running the app's search commands. As on fortiprint's page,
collecting data (Search Splunk) and using it (Build baseline, Append, Analyse, Re-score) are
separate steps; the collected records stay on the search head, per Splunk user. While a long
call runs, `EngineClient.search(…, {follow: true})` also reads the job's `search.log` each poll
(`rest.js` `jobLog`) and sends the newest `ENTRAPRINT_PROGRESS` line the engine wrote with each
progress event; `app.jsx` shows its step, count, rate, time left and finished steps. The default
base search is the `entraprint_data` macro, `` (`entraprint_base`) OR (`entraprint_kv`) OR (`entraprint_storage`) ``:
the Entra ID records, the Azure Key Vault records and the Azure Storage records (a page that saved the old default, `entraprint_base`, moves to it:
`migratePrefs`); the progress lines and `entraprintcollect`'s row carry `kv_events` and `kv_changes` (and `st_requests`, `st_changes`):

| Call | Search |
|---|---|
| `status`, `vdbStats` | `\| entraprintstate action=list`, `action=info`, `action=dataset` |
| `loadSplunk` (Search Splunk) | `` search `entraprint_data` \| fields _raw \| entraprintcollect purpose=baseline\|live baseline=<name> `` |
| `buildBaseline` | `\| entraprintstate action=build mode=replace\|append`, on what `loadSplunk` collected |
| `detect` | `\| entraprintstate action=detect [learn=t] [outlier_threshold=…]`, on what `loadSplunk` collected (also for Re-score) |
| `sessionDetail` | the last run, or `\| entraprintstate action=session` for a baseline session |
| `query`, `tune`, `setConfig` (thresholds) | `\| entraprintstate action=query`, `action=tune`, `action=set` |
| `ipScan`, `openIpScanRun` | `` search `entraprint_data` [the identities that signed in from the IP] \| fields _raw \| entraprintipscan ip=<ip> compare=t\|f `` (`ipScanSpl`); with the baseline, its rows open as the run |
| `patterns` | the last run's block `run.x.patterns` (the `_x:patterns` row of `entraprintdetect output=ui` / `entraprintstate action=detect`); without a run, `\| entraprintstate action=patterns` (the library, no counts). `src/app/patterns.js` derives the library rows, a pattern's sessions (`run.results[].patterns`) and its definition's lines; `views/patterns.jsx` is the tab, `PatternMatches` in `components.jsx` the session panel's list |
| two-axis classification | no search of its own: each session's `class` and the run's `_x:classes` row (`run.x.classes`: the matrix and per-cell ids), from `action=detect`; IP scan sessions carry `class` too. `src/app/classify.js` (labels, filter, the `#anomalies?class=` hash, matrix rows), `src/ui/classify.jsx` (chip, session section, Overview matrix card) |
| CISA ARTEX indicators | no search of its own: `entraprintstate action=info` (`status().cisa`: the table and whether matching is on), the run's `_x:cisa` row (`run.x.cisa`: the report block) and each session's `cisa`, from `action=detect`; `src/ui/cisa.jsx` (badge, session block, IP scan entry, Settings card), `src/app/cisa.js` (filter and text helpers) |
| Threat IPs (`run.x.ips`) | no call: the `ips` block of the last run (`_x:ips` rows, joined from parts by `buildRun`); the table's filters, re-binning and CSV are `src/app/ips.js`, the charts `src/ui/ipcharts.js`, the metrics and time lapse `src/ui/iptl.jsx` (also in the IP scan result) |
| `campaigns`, Campaigns tab (`run.x.campaigns`) | no search: the `campaigns` block of the last run (`_x:campaigns` rows, joined from parts by `buildRun`); `src/app/campaigns.js` (filters, members, a session's campaign, CSV), `src/ui/views/campaigns.jsx` (the tab, the detail, `SessionCampaign` in the session panel), `src/ui/killchain.jsx` (`KillChain`, `StageChips`); Show in graph sets the graph filter key `campaign` |
| `campaignHistory` | `\| entraprintstate action=campaigns` (the campaigns learning runs saved with the baseline); the demo answers with a note |
| `ipScan` with several targets or a range | `ipScanTargetsSpl`: the subsearch starts from raw terms (`prefilterTerms` in `src/app/target.js`: `"a.b.c.d"`, `TERM(a.b.c.*)`, `TERM(a.b.*)`; none for an IPv6 range), `spath`s the sign-in IP and keeps it with `cidrmatch`, then `entraprintipscan ip="<cidrs>"`; `parseTargets` validates first (the grammar of `entraprint/target.py`); the demo answers the scans `data.json` holds (`DemoEngine.m_ipScan`) |
| (search box) | no call: `src/app/lookup.js` looks the query up in the open run (`engine.run`), `src/ui/views/search.jsx` shows it; the raw-events link is `rawSearch` (a Splunk Search URL) |
| `exportRun`, `importReport`, `leaveImport` | on the page (`src/app/transfer.js`): the run as Report JSON (`entraprint-run` v1), JSONL or CSV (`ids`: only those sessions, as a filtered table shows them); a Report JSON reopened read-only (`LIVE_CALLS` refused until `leaveImport`) |
| `exportBaseline`, `exportConfig`, `previewConfig`, `applyConfig` | `\| entraprintstate action=info` and `action=sessions` as one JSON; the baseline's `cfg` and the page preferences as JSON; a config JSON compared (`configDiff`) and its safe keys applied, all or nothing (`action=set` for the thresholds first, then the page preferences; returns `{applied, failed: [{key, reason}]}`) |
| `graph`, `embeddingMap` | on the page, from the last run and `\| entraprintstate action=sessions`; the graph's filters are `filterSessions` and `buildGraph`'s `filter` (`src/app/graph.js`); its image export is `src/ui/graphExport.js` (`@sigma/export-image`, drawn with `devicePixelRatio` raised to the chosen scale) |
| `context`, `runContext` (Splunk ES context, off by default) | as the user: `` search index=notable (<IPs, UPNs>) [\| search `notable`] ``, `search index=risk (risk_object=…)`, `search index=threat_activity`, `\| inputlookup ip_intel where (ip=…)` and its CIDR rows, in chunks (`src/app/escontext.js`, `EsContextFetcher`); `runContext` looks up the run's scope (`run.x.escontext.scope`). Rendered by `src/ui/escontext.jsx` (`ContextPanel`, `EsCell`) |
| `contextSettings`, `setContextSettings`, `contextProbe` | `localStorage` `entraprint:escontext`; probes: `apps/local/SplunkEnterpriseSecuritySuite`, `configs/conf-macros/notable` (and the macro it calls), `data/transforms/lookups/ip_intel`, `\| eventcount … index=notable index=risk index=threat_activity`, `\| inputlookup ip_intel max=1` |
| `detect` with ES context in feed mode | first `\| entraprintstate action=ips`, the `ip_intel` lookups and the guard (`guardFeed`), then `\| entraprintstate action=detect threat_ips="<entries>"` (this run only; not with learn) |
| `graph` in Dim mode, presets, Table view | `graph` with `structFilter(filter)` (only the IP / app / shared-by options), then on the page `graphMatch` (which nodes and links to highlight), `statusText`, `PRESETS` / `applyPreset` / `presetActive`, `filterCounts` (the panel's counts), `nodeRows` / `linkRows` / `toCsv` (the Table view), all in `src/app/graph.js`; no new search |
| Archetypes (`run.x.archetypes`) | no call: the `archetypes` block of the last run (`_x:archetypes` rows, `entraprintstate action=detect` / `entraprintdetect output=ui`) and each session's `archetype`; `src/app/archetypes.js` (section rows, an archetype's sessions from `run.results`, summary), `views/archetypes.jsx` (the Patterns tab's Emerging, Vanished and Drift sections); *Show in graph* is the graph filter `archetype` (`filterSessions`, `filterCounts().archetypes`) |
| Key Vault tab (`run.x.keyvault`) | no call: the `keyvault` block of the last run (`_x:keyvault` rows, `entraprintstate action=detect` / `entraprintdetect output=ui`) and each result row's `keyvault` entry; `src/app/keyvault.js` (tiles, vaults, drawer data, principals, filters), `views/keyvault.jsx` (the tab and the vault drawer), `src/ui/keyvault.jsx` (`KvSection` in the session panel, `KvLine` in Anomalies and Search, `IpKeyVault` in the Threat IPs drawer, from the row's ipstats `keyvault` field, `ScanKeyVault` in the IP scan); the Threat IPs tab's *Key Vault callers not in the table* card is `blocks.ips.keyvault.kv_only`, and the campaign detail's *Key Vault* line the campaign's `keyvault` summary (`kvCampaignText`); the graph's vault nodes are `showVaults` / `keyvault` in `src/app/graph.js` (preset *Key Vault activity*); the search box's vaults are `findVaults` (`lookup` result `vaults`) |
| Storage tab (`run.x.storage`) | no call: the `storage` block of the last run (`_x:storage` rows, as for Key Vault) and each result row's `storage` entry (`streport.compact`), `features.storage` on anomalous sessions and `st_defender` on the sessions a Defender for Storage alert or malware result names; `src/app/storage.js` (tiles, account flags and filters, an account's sessions, containers and hourly timeline, caller volume against the baseline (bursts against the baseline's bursts, the run's totals beside them), the session section's view, the Anomalies filter and row indicator, an IP's Storage requests, the search's accounts and containers), `views/storage.jsx` (the tab and the account drawer), `src/ui/storage.jsx` (`StSection` in the session panel after the Key Vault section, `StLine` in Anomalies and Search, `IpStorage` in the Threat IPs drawer (the row's own `storage` from `ipstats.st_ip_rows` when present), `ScanStorage` in the IP scan); `StOnlyCard` in `views/ips.jsx` lists `blocks.ips.storage.st_only` (Storage callers with no row); `stCampaignText` is a campaign's Storage line in `views/campaigns.jsx`; the graph's storage account nodes are `showAccounts` / `storage` / `stAccount` in `src/app/graph.js` (*Show: storage*, preset *Storage activity*); the search box's accounts are `findAccounts` (`lookup` result `accounts`) |

| Path | What |
|---|---|
| `src/ui/` | the page: `main.jsx` (mounts on the page template or the classic dashboard), `app.jsx` (header, tabs, progress, toasts), `components.jsx` (tables, verdicts, the session panel), `charts.jsx`, `views/*.jsx` (one per tab), `signals.js` (labels of entraprint's signal kinds), `style.css` |
| `src/app/engine.js` | the engine calls, as Splunk searches |
| `src/app/target.js`, `src/app/lookup.js` | the IP scan's target grammar and SPL terms; the header search box's lookup over the open run |
| `src/app/demo.js` | the engine of the static demo (`window.ENTRAPRINT_DEMO`): the same calls, answered from the `data.json` that `entraprint demo-site` writes |
| `src/app/graph.js` | identity → session → IP / application graph, ForceAtlas2 and column layouts |
| `src/app/patterns.js` | the known-pattern library's rows, sessions and definitions for the Patterns tab |
| `src/app/classify.js` | two-axis classification: labels, the class filter and its URL hash, the matrix rows |
| `src/app/archetypes.js` | archetypes (emerging, vanished, drift) for the Patterns tab's sections |
| `src/app/keyvault.js` | Azure Key Vault: tiles, vault flags and filters, a vault's sessions, objects and timeline, principal breadth, the session section's view, the Anomalies filter and row indicator, an IP's Key Vault calls, the search's vaults, coverage counts; `src/ui/views/keyvault.jsx` is the tab, `src/ui/keyvault.jsx` the shared pieces |
| `src/app/storage.js` | Azure Storage: tiles, account rows (`blockAccounts`: the block's, plus one per silent account a block from before 0.8.0 left without a row), account flags (public, shared key, recovery off, silent, Defender, malware) and filters, an account's sessions, containers, timeline and context, caller volume, credentials (`stcred:`) and anonymous callers (`stanon:`), the session section's view, the Anomalies filter and row indicator, an IP's Storage requests, a campaign's Storage line (`stCampaignText`), the search's accounts; `src/ui/views/storage.jsx` is the tab, `src/ui/storage.jsx` the shared pieces |
| `src/app/crosslinks.js` | where campaigns, classes and archetypes meet: a campaign's member classes and worst class, an archetype's campaigns, the campaigns of an IP, what the header search finds among campaigns and archetypes |
| `src/app/project.js` | PCA, exact cosine kNN and UMAP for the embedding map; store statistics |
| `src/app/transfer.js` | export and import formats: Report JSON (`entraprint-run` v1, the Python twin is `entraprint/transfer.py`), JSONL, CSV, config JSON and its diff, baseline JSON; `src/ui/views/transfer.jsx` is the Data tab's card and the read-only banner |
| `src/splunk/rest.js` | Splunk REST search client (fortiprint's, unchanged) |
| `build.mjs` | esbuild: `dist/entraprint.js` (one ASCII IIFE) and `dist/THIRD-PARTY-NOTICES.txt` |
| `test/` | `node --test` tests of the graph, kNN, PCA, store statistics, Key Vault (`keyvault.test.mjs`) and Azure Storage (`storage.test.mjs`); `demo_site.cjs` drives the demo in `docs/` in headless Chromium |
| `licenses/` | upstream licence texts for packages that ship none (as in fortiprint) |

```bash
cd splunk/ui
npm ci            # preact, echarts, graphology (+ ForceAtlas2, noverlap), sigma, umap-js; esbuild
npm run build     # dist/entraprint.js, dist/THIRD-PARTY-NOTICES.txt
npm test
cd ../.. && python -m entraprint splunk-app   # copies dist/ into the app
python -m entraprint demo-site --out docs     # and into the GitHub Pages demo
```

`dist/` is committed, so the app builds without Node. `tests/test_entraprint.py` checks that
`splunk/app` and `docs/` match what `entraprint splunk-app` and `entraprint demo-site` write.
`splunk/docker/page.cjs` drives the page in a real Splunk (see [`../app/README.md`](../app/README.md)).
