# entraprint Splunk app: test results

App version 0.6.0, 120 alerts, 25 hourly runs each.

| check | result | detail |
|---|---|---|
| app installed and visible | pass | version 0.6.0, label entraprint |
| 120 saved searches | pass | 120 found |
| all shipped disabled | pass |  |
| all scheduled hourly | pass |  |
| all alert when rows > 0 | pass |  |
| searches use the entraprint_base macro | pass |  |
| entraprint_base macro | pass | index=azure sourcetype="mscs:azure:eventhub" |
| views: the page, its classic fallback, the overview dashboard | pass | entraprint, entraprint_classic, entraprint_overview |
| nav defaults to the page | pass |  |
| engine searches: baseline and anomaly alert, shipped disabled | pass | entraprint engine - Anomaly detection, entraprint engine - Baseline |
| custom search commands | pass | entraprintbaseline, entraprintcollect, entraprintdetect, entraprintipscan, entraprintstate |
| every regex compiles in Splunk | pass | 200 regexes |
| all enabled | pass |  |
| every alert runs without errors or warnings | pass | 120 alerts x 25 runs in 196 s |
| same rows as the plain .spl searches | pass | 250 rows from 34 alerts |
| one triggered alert per run that returned rows | pass | 150 of 150 runs with rows fired an alert |
| Triggered Alerts lists every alert that fired | pass | 34 listed, 34 expected; 0 deleted by Splunk |
| engine baseline saved search | pass | 9185 records, 710 sessions of 52 identities, outlier threshold tuned to 0.8198 (CLI: 710 sessions, 0.8198), 3.7 s |
| the baseline Splunk saved is the CLI's, byte for byte | pass | config.json, profiles.json, vectors.npy, vectors_meta.json identical; 710 vectors in /opt/splunk/var/lib/entraprint/default |
| entraprintdetect rows carry the archetype (archetype_emerging=1 finds the emerging groups) | pass | 40 sessions in 4 emerging archetypes |
| entraprintdetect finds what the CLI finds | pass | 72 anomalous sessions in Splunk, 72 from the CLI engine (54 likely malicious, 17 suspicious, 1 benign) |
| hourly anomaly alert = the engine on each 25-hour window | pass | 25 runs, 18 with anomalies, 133 rows |
| the anomaly alert fires for every run with anomalies | pass | 18 of 18 |
| the anomaly alert is suppressed per session | pass | 20 sessions fired, the same run again: 0 |
| the scheduler runs the alerts on their schedules | pass | 8 alerts run by the scheduler, status success: AUD-024, AUD-032, AUD-040, AUD-048, COR-003, SIN-009, SIN-017, SPI-005 |
| the scheduler runs the engine's alert | pass | status success |

| alert | rows | runs that fired |
|---|---|---|
| entraprint - AUD-001 Unauthorised user creation | 1 | 1 |
| entraprint - AUD-006 Unauthorised account deletion | 1 | 1 |
| entraprint - AUD-007 Mass account deletion | 1 | 1 |
| entraprint - AUD-013 Unauthorised MFA registration | 1 | 1 |
| entraprint - AUD-018 Temporary Access Pass creation | 2 | 2 |
| entraprint - AUD-026 User exclusion added | 1 | 1 |
| entraprint - AUD-045 Suspicious OAuth consent | 1 | 1 |
| entraprint - AUD-069 Suspicious device registration | 2 | 2 |
| entraprint - COR-001 Suspicious login followed by MFA registration | 1 | 1 |
| entraprint - COR-002 Password reset followed by unfamiliar authentication | 1 | 14 |
| entraprint - COR-003 Account creation followed by immediate authentication | 1 | 20 |
| entraprint - COR-007 Suspicious login followed by Conditional Access changes | 1 | 1 |
| entraprint - COR-017 Service principal authentication followed by directory changes | 2 | 1 |
| entraprint - COR-018 Suspicious user and service principal using the same IP | 1 | 20 |
| entraprint - SIN-001 Password spraying | 15 | 22 |
| entraprint - SIN-003 Credential stuffing | 1 | 1 |
| entraprint - SIN-006 Compromised guest account | 1 | 1 |
| entraprint - SIN-008 Disabled account authentication attempts | 1 | 1 |
| entraprint - SIN-011 Impossible travel | 2 | 2 |
| entraprint - SIN-012 Authentication from a new country | 3 | 3 |
| entraprint - SIN-013 Authentication from an anonymous proxy | 73 | 8 |
| entraprint - SIN-014 Authentication from an unexpected ASN | 4 | 4 |
| entraprint - SIN-015 Authentication from an unfamiliar device | 6 | 6 |
| entraprint - SIN-016 Authentication from an unmanaged device | 1 | 1 |
| entraprint - SIN-017 Authentication from a non-compliant device | 4 | 2 |
| entraprint - SIN-018 Suspicious legacy authentication | 69 | 6 |
| entraprint - SIN-020 Suspicious session or token use | 32 | 8 |
| entraprint - SPI-001 Compromised client secret | 2 | 2 |
| entraprint - SPI-003 Service principal authentication brute force | 1 | 1 |
| entraprint - SPI-004 Authentication from a new IP | 5 | 5 |
| entraprint - SPI-005 Authentication from a new country | 3 | 3 |
| entraprint - SPI-006 Authentication from an unexpected ASN | 3 | 3 |
| entraprint - SPI-008 Service principal accessing a new resource | 6 | 3 |
| entraprint - SPI-009 Newly added application credential used | 1 | 1 |

Engine: anomalous sessions (risk 3 or more) reported by each hourly run of "entraprint engine - Anomaly detection", and by the engine run on the same 25-hour window.

| run (dispatch.now, UTC) | Splunk | engine | verdicts |
|---|---|---|---|
| 2026-12-24 18:00 | 4 | 4 | 4 likely malicious |
| 2026-12-24 19:00 | 20 | 20 | 20 likely malicious |
| 2026-12-24 20:00 | 14 | 14 | 14 likely malicious |
| 2026-12-24 21:00 | 4 | 4 | 4 likely malicious |
| 2026-12-24 22:00 | 2 | 2 | 2 likely malicious |
| 2026-12-24 23:00 | 1 | 1 | 1 likely malicious |
| 2026-12-25 00:00 | 3 | 3 | 2 suspicious, 1 likely malicious |
| 2026-12-25 01:00 | 4 | 4 | 3 suspicious, 1 likely malicious |
| 2026-12-25 02:00 | 6 | 6 | 5 suspicious, 1 likely malicious |
| 2026-12-25 03:00 | 12 | 12 | 7 likely malicious, 5 suspicious |
| 2026-12-25 04:00 | 10 | 10 | 6 likely malicious, 4 suspicious |
| 2026-12-25 05:00 | 8 | 8 | 6 likely malicious, 2 suspicious |
| 2026-12-25 06:00 | 10 | 10 | 7 likely malicious, 3 suspicious |
| 2026-12-25 07:00 | 11 | 11 | 8 likely malicious, 3 suspicious |
| 2026-12-25 08:00 | 8 | 8 | 6 likely malicious, 2 suspicious |
| 2026-12-25 09:00 | 10 | 10 | 7 likely malicious, 3 suspicious |
| 2026-12-25 10:00 | 5 | 5 | 5 likely malicious |
| 2026-12-25 16:00 | 1 | 1 | 1 likely malicious |

## The page (page.cjs)

As on fortiprint's page: Search Splunk, then Build baseline (and Append); Search Splunk, then
Analyse (and Re-score, and learn); then every tab.

| check | result | detail |
|---|---|---|
| page opens as the app's default view | pass | engine Splunk search headbaseline default · 710 sessions · 52 identities☾Dashboard ↗Search ↗Splunk ↗ |
| reads the scheduled searches' baseline | pass | default: 710 sessions |
| Patterns tab with no run: the library, and Analyse to count it | pass | 28 patterns |
| settings switch the baseline | pass |  |
| Search Splunk collects the baseline range (entraprintcollect) | pass | Loaded710 sessions from 52 identities (1 mi, 2 probe, 5 sp, 44 user) |
| the progress panel follows the engine's steps while it builds (search.log) | pass | aggregate → tune |
| Search Splunk and Build show how long they took | pass | took 2.0 s, took 1.6 s |
| Build baseline from what was collected (entraprintstate action=build) | pass | engine Splunk search headbaseline ui1798214754160 · 710 sessions · 52 identities☾Dashboard ↗Search ↗Splunk ↗ / Baseline built: 710 sessions |
| Append to baseline skips sessions it holds (mode=append) | pass | 0 sessions added (710 → 710) |
| auto-tune (entraprintstate action=tune) | pass |  |
| date and time pickers set the range to analyse | pass | 2026-12-24 14:09:02Z → 2036-12-21 14:09:02Z (picked in UTC, UTC+00:00; an empty To is now) |
| Search Splunk collects the range to analyse | pass | Loaded129 sessions from 73 identities |
| the progress panel follows the engine's steps on Search Splunk and Analyse too | pass | collect-baseline: read→aggregate; build: aggregate→tune; collect-live: –; detect: neighbours |
| Analyse what was collected (entraprintstate action=detect) | pass | {"Sessions analysed":"129","Anomalous sessions":"72","OUTLIER":"72","CLUSTER groups":"3","Identities affected":"68","Baseline":"710"} |
| overview charts render | pass | 6 canvases |
| anomaly detail: triage, signals, fingerprint, neighbours, sign-ins | pass | probe:AS20473@20261224T191820ZRaw events in SearchCopy LLM promptShow identity in graphIdentitySign-in attempts from AS2 |
| baseline neighbour opens (entraprintstate action=session) | pass | sp:4e3d2c1b-0a9f-48e7-b6d5-c4b3a2918f7e@20261215T011555Z |
| anomaly panel shows its known patterns (patternrun.py) | pass |  |
| anomalies table names the best pattern and fits | pass | 69 lines, fits true |
| missing evidence states the threshold, not a contradiction | pass | accounts tested: at least 10 needed, observed 8 / no client_id_spoofing signal |
| Patterns tab: the library with this run's counts | pass | 28 patterns; spray 32/32/32/29 |
| a pattern lists its sessions | pass |  |
| a matched session opens with the pattern's evidence and the analyst names it | pass |  |
| Patterns tab: emerging archetypes from Splunk, with label, sessions, share and nearest pattern | pass | ["N1 user, novel app, novel platform, AS13335 Cloudflare, every sign-in failed","new behaviour","14","14","–","0.0% → 10.8%","Password spray","14 (100%)"] |
| Patterns tab: vanished and drift sections | pass |  |
| an emerging archetype lists its sessions; the session panel shows the archetype | pass | N1 user, novel app, novel platform, AS13335 Cloudflare, every sign-in failed emerging (new behaviour) |
| Show in graph narrows the graph to the archetype's sessions | pass |  |
| CISA filter and badge (the planted ARTEX sessions) | pass | 2 rows |
| CISA session block (strength, categories, ids, rule link) | pass | CISA ARTEX indicatorsCISA stronga high-confidence indicator, or the rule's strong clauseCategoriesip 4 · string 4 · ua 4 |
| Settings: CISA table card from entraprintstate action=info (TLP, sha256, digest, matching on) | pass | CISA ARTEX indicatorsCISA Sigma rule 261455 (ARTEX framework IOCs), compiled into a table the engine matches against the |
| Overview: class matrix from the classes block (intent × outcome) | pass | attack/acted 7 |
| a matrix cell filters Anomalies to that class, in the URL | pass | 7 rows, anomalies?class=attack/acted |
| session panel: the class and why (rule ids) | pass | ClassificationAttackSucceeded and actedhigh confidenceIntentTriaged likely malicious (risk 10) and matches the attack pa |
| the Anomalies table with the class chip still fits | pass |  |
| a session opened from the Overview is shown even with a class filter set | pass | anomalies?scope=all |
| Threat IPs: tiles (client IPs, likely malicious, new vs the page's baseline) | pass | {"Client IPs":"66","Likely malicious":"22","New vs baseline":"40","Failed sign-ins":"101","Blocked sign-ins":"9","Malicious blocked":"4/22","Time to block":"2 s","Time to detect":"0 s","Success after block":"20"} |
| Threat IPs: series and attack-type charts | pass |  |
| Threat IPs: success after block is per blocked identity; time to detect says how many on the first sign-in | pass |  |
| Threat IPs: the enumeration agent is the riskiest IP | pass | 192.0.2.140 |
| Threat IPs: the likely-malicious tile filters the table | pass | 22 of 66 IPs shown |
| Threat IPs drawer: metrics and the time lapse | pass |  |
| time lapse: Step moves the cursor | pass |  |
| time lapse: Table view and CSV download | pass | entraprint-run-2026-12-251606.192.0.2.150.timelapse.csv 34 buckets |
| Threat IPs drawer: Esc closes it | pass |  |
| Scan this IP: pre-fills the IP scan tab | pass |  |
| Show in graph: sets the graph's text filter | pass |  |
| Campaigns: the run's campaigns listed with stage chips | pass | 18 campaigns |
| Campaigns: the AiTM kill chain has AuditLogs persistence and evasion | pass | 5 of 8 stages, each first reached within 85 s of the first; evidence until 2026-12-25 06:38:20Z · 2 AuditLogs events tied · reached out of the usual orderReconn |
| Campaigns: collection names the most specific technique (mail first) | pass |  |
| Campaigns: the IPs and identities name compromised identities by display name | pass | IPNetworkSessionsCompromised from it192.0.2.200AS14061 DigitalOceanhosting1svc-payroll-syncThreat IPs Scan192.0.2.77AS9009 M247hosting1Jane CitizenThreat IPs Sc |
| Campaigns: a member opens in the session panel, which names its campaign | pass | K-1CAB2B33 |
| Campaigns: Show in graph filters the graph to the campaign | pass | K-1CAB2B33 |
| identity graph renders (sigma) | pass | 68 identities · 121 sessions · 63 IPs · 34 apps · 702 edges |
| graph exports as a high-definition PNG (2×, caption and legend) | pass | entraprint-graph-ui1798214754160-20261225T1606.png 2732 × 1444 px, 1.1 MB |
| graph filters: OUTLIER sessions, then those from one IP | pass | 121 → OUTLIER 72 → 192.0.2.140 7 / 7 identities · 7 sessions · 1 IPs · 1 apps · 36 edges |
| graph filters: hide apps and resources | pass | 7 identities · 7 sessions · 1 IPs · 0 apps · 29 edges |
| graph filters clear | pass | 121 |
| graph preset Likely malicious (Hide) | pass | Showing 162 nodes and 367 links · 54 of 121 sessions match |
| graph Dim: Highlighting N of M nodes and K of L links · X of Y sessions match | pass | Highlighting 162 of 286 nodes and 367 of 702 links · 54 of 121 sessions match |
| graph Filters (n active) | pass | ▸ Filters (1 active) |
| graph Table view lists the highlighted nodes | pass | 162 rows, 162 highlighted |
| graph Table sorts by risk; only session rows are focusable | pass | first session risk 10 (max 10), 54 focusable, 54 sessions |
| graph Table Links CSV download | pass | 368 lines, 367 links |
| graph presets clear | pass | 121 |
| embedding map PCA (baseline vectors from the search head) | pass | baseline 710 of 710 · live 129 of 129 |
| embedding map UMAP | pass |  |
| vector store statistics (entraprintstate action=info) | pass | Vectors=710, Dimensions=2,048, Non-zeros / vector=20.7, Vector bytes=5.5 MB, Longest posting list=710, Saved=12/25/2026, 4:06:12 PM |
| query by example (entraprintstate action=query) | pass | 10 hits from 710 vectors in 7.1 ms · query vector has 34 non-zero dimensions |
| tuning charts | pass |  |
| thresholds saved to the baseline (entraprintstate action=set) | pass | Thresholds saved to the baseline |
| Re-score last run (same collected data, new thresholds) | pass |  |
| Analyse with learn folds clean sessions into the baseline | pass | 72 anomalies in 129 sessions · 57 clean sessions learned / baseline 767 |
| Campaigns: the baseline remembers the learning run's campaigns | pass | 18 remembered, Remembered by the baselineReloadCampaigns saved by learning runs (Analyse with Learn): a campaign seen again keeps its i |
| IP scan without a baseline (entraprintipscan compare=f) | pass | likely_malicious, 7 sessions, steps |
| IP scan with the baseline (OUTLIER / CLUSTER, nearest baseline) | pass | likely_malicious, 7 sessions, {"Sign-ins from it":"40","Identities":"6","Succeeded for":"0","Anomalous sessions":"7","First seen":"12-24 18:38","Last seen":"12-24 18:40"} |
| IP scan session detail | pass |  |
| IP scan: the time lapse of the scanned IP | pass |  |
| IP scan: CISA ARTEX hits of the address (entraprintipscan) | pass | strong |
| the IP's sessions open as the current run | pass | {"Sessions analysed":"7","Anomalous sessions":"7","OUTLIER":"7","CLUSTER groups":"1","Identities affected":"7","Baseline":"767"} |
| IP scan: a too-broad range is refused before searching | pass |  |
| IP scan of several targets (combined verdict, banner, per target, per address) | pass | likely_malicious, 2 targets |
| IP scan of several targets: session detail lists the sign-ins from the target ranges | pass |  |
| IP scan of a /24: the result in parts arrives whole | pass | likely_malicious 48 sessions with a sign-in from 192.0.2.0/24 |
| search box: an address in the open run, its /24 and the raw events link | pass | 7 sessions, /en-US/app/entraprint/search?q=%60entraprint_base%60+%22192.0.2.140%22&earliest=1798137200&latest=1798137902 |
| search box: a CIDR range finds the sessions from it | pass | 7 sessions |
| search box: an identity | pass | 6 sessions |
| search box: a session id | pass | chloe.harris@contoso.com.au@20261224T183846Z: 1 |
| search box: Scan this IP fills the IP scan tab | pass |  |
| ES probes without ES: every source not available, with its reason | pass | {"es":"0","macro":"not used (missing, unreadable or not index=notable): index=notable is searched directly and the review status is unknown","notables":"0","risk":"0","ta":"0","intel":"0"} |
| Analyse without ip_intel: nothing fed, and it says why | pass | ES threat intel not fed: the ip_intel lookup does not exist or your role cannot read it. |
| the ES context column | pass | – |
| ES context in the session panel | pass | notables:not_available, risk:not_available, threat_activity:not_available, ip_intel:not_available |
| ES context of the scanned IP | pass | Splunk ES context of these addressesThe last 90 days, as your Splunk user, looked up 2026-12-25 16:07:40Z. Notables, risk and threat matches never change a verd |
| export the run as Report JSON | pass | entraprint-run-ui1798214754160-202612251607.json, 129 sessions, blocks [cisa,lookup,escontext,classes,archetypes,patterns,ips,campaigns] |
| export Results JSONL (one session per line) | pass | 129 lines |
| export CSV (one row per session) | pass | 129 rows |
| export CSV carries the archetype columns (archetypes.py) | pass | 40 rows of emerging archetypes |
| export the baseline (entraprintstate action=info, action=sessions) | pass | 767 sessions |
| export the configuration | pass | outlier 0.81 |
| a malformed report is refused (not JSON) | pass |  |
| a report of a newer format is refused with the reason | pass |  |
| import a Report JSON: read-only, with a banner | pass | Imported report (read-only): entraprint-run-ui1798214754160-202612251607.json, analysed 12/25/2026, 4:07:37 PM, baseline ui1798214754160 · entraprint 0.6.0. Sea |
| while it is open, actions that need Splunk are off | pass | scan true, search true, true,true,true |
| a CLI report (detect --ui-report) opens read-only | pass | {"Sessions analysed":"129","Anomalous sessions":"73","OUTLIER":"73","CLUSTER groups":"3","Identities affected":"69","Baseline":"767"} |
| import a config JSON shows the diff | pass | Config file config-import.json (exported from baseline ui1798214754160, entraprint 0.6.0)2 keys differ from what is in use, 67 are the same. Only the two thresholds (saved in the baseline, admin_all_o |
| apply the config's threshold (entraprintstate action=set) | pass | Left the imported report / Applied outlier_threshold |
| dark mode | pass |  |
| classic dashboard mounts the page | pass |  |
| overview dashboard still served | pass |  |
| no page errors | pass |  |
