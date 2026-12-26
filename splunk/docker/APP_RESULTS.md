# entraprint Splunk app: test results

App version 0.7.1, 148 alerts, 25 hourly runs each.

| check | result | detail |
|---|---|---|
| app installed and visible | pass | version 0.7.1, label entraprint |
| 148 saved searches | pass | 148 found (28 Key Vault) |
| all shipped disabled | pass |  |
| all scheduled hourly | pass |  |
| all alert when rows > 0 | pass |  |
| searches use the entraprint_base or (Key Vault) entraprint_kv macro | pass |  |
| entraprint_base macro | pass | index=azure sourcetype="mscs:azure:eventhub" |
| entraprint_kv macro (Key Vault, raw-term selection) | pass | index=azure sourcetype="mscs:azure:eventhub" (((AuditEvent OR Administrative) (keyvault OR roleassignments)) OR ((Policy OR ResourceHealth) keyvault) OR ((Security OR SystemAlertId) (keyvault OR keyvaults OR azurekeyvault OR KV_* OR "key vault" OR "key vaults" OR "vault.azure.net" OR "managedhsm.azure.net")) OR (Security alerts (dismiss OR resolve)) OR (ServiceHealth ("Key Vault" OR "key vaults" OR keyvault OR keyvaults))) |
| entraprint_data macro (what the engine reads) | pass | (`entraprint_base`) OR (`entraprint_kv`) |
| views: the page, its classic fallback, the overview dashboard | pass | entraprint, entraprint_classic, entraprint_overview |
| nav defaults to the page | pass |  |
| engine searches: baseline and anomaly alert, shipped disabled | pass | entraprint engine - Anomaly detection, entraprint engine - Baseline |
| custom search commands | pass | entraprintbaseline, entraprintcollect, entraprintdetect, entraprintipscan, entraprintstate |
| every regex compiles in Splunk | pass | 850 regexes |
| all enabled | pass |  |
| every alert runs without errors or warnings | pass | 148 alerts x 25 runs in 250 s |
| same rows as the plain .spl searches | pass | 283 rows from 50 alerts |
| one triggered alert per run that returned rows | pass | 196 of 196 runs with rows fired an alert |
| Triggered Alerts lists every alert that fired | pass | 50 listed, 50 expected; 0 deleted by Splunk |
| engine baseline saved search | pass | 13781 records, 845 sessions of 67 identities, outlier threshold tuned to 0.819 (CLI: 845 sessions, 0.819), 5.4 s |
| the baseline Splunk saved is the CLI's, byte for byte | pass | config.json, profiles.json, vectors.npy, vectors_meta.json identical; 845 vectors in /opt/splunk/var/lib/entraprint/default |
| entraprintdetect rows carry the archetype (archetype_emerging=1 finds the emerging groups) | pass | 40 sessions in 4 emerging archetypes |
| entraprintdetect finds what the CLI finds | pass | 80 anomalous sessions in Splunk, 80 from the CLI engine (57 likely malicious, 22 suspicious, 1 benign) |
| hourly anomaly alert = the engine on each 25-hour window | pass | 25 runs, 19 with anomalies, 151 rows |
| the anomaly alert fires for every run with anomalies | pass | 19 of 19 |
| the anomaly alert is suppressed per session | pass | 21 sessions fired, the same run again: 0 |
| KV-001 finds what the demo tenant planted | pass | expected 6513270e-269e-4d37-b2a7-4de452e6b438, d7e8f9a0-b1c2-4d34-e5f6-0718293a4b5c; 2 rows |
| KV-004 finds what the demo tenant planted | pass | expected 6513270e-269e-4d37-b2a7-4de452e6b438; 1 rows |
| KV-008 finds what the demo tenant planted | pass | expected b5c6d7e8-f9a0-4b12-c3d4-e5f60718293a, ip:192.0.2.150; 2 rows |
| KV-011 finds what the demo tenant planted | pass | expected e8f9a0b1-c2d3-4e45-f607-18293a4b5c6d; 1 rows |
| KV-015 finds what the demo tenant planted | pass | expected kv-legacy, kv-payroll; 2 rows |
| KV-024 finds what the demo tenant planted | pass | expected d7e8f9a0-b1c2-4d34-e5f6-0718293a4b5c; 1 rows |
| KV-025 finds what the demo tenant planted | pass | expected kv-payroll; 1 rows |
| KV-001 reports no routine workload (Azure-hosted sign-ins are not suspicious by themselves) | pass | 2 identities |
| entraprintcollect counts the Key Vault records (kv_events, kv_changes) | pass | 4697 Key Vault requests (demo: 4709 AuditEvent records), 28 Activity Log changes |
| the scheduler runs the alerts on their schedules | pass | 4 alerts run by the scheduler, status success: AUD-040, AUD-048, COR-003, SPI-005 |
| the scheduler runs the engine's alert | pass | status success |

| alert | rows | runs that fired |
|---|---|---|
| entraprint - AUD-001 Unauthorised user creation | 1 | 1 |
| entraprint - AUD-006 Unauthorised account deletion | 1 | 1 |
| entraprint - AUD-007 Mass account deletion | 1 | 1 |
| entraprint - AUD-013 Unauthorised MFA registration | 1 | 1 |
| entraprint - AUD-018 Temporary Access Pass creation | 2 | 3 |
| entraprint - AUD-026 User exclusion added | 1 | 1 |
| entraprint - AUD-036 Unauthorised service principal creation | 1 | 1 |
| entraprint - AUD-045 Suspicious OAuth consent | 1 | 2 |
| entraprint - AUD-069 Suspicious device registration | 2 | 2 |
| entraprint - COR-001 Suspicious login followed by MFA registration | 1 | 1 |
| entraprint - COR-002 Password reset followed by unfamiliar authentication | 1 | 14 |
| entraprint - COR-003 Account creation followed by immediate authentication | 1 | 20 |
| entraprint - COR-007 Suspicious login followed by Conditional Access changes | 1 | 1 |
| entraprint - COR-011 New service principal followed by authentication | 1 | 10 |
| entraprint - COR-017 Service principal authentication followed by directory changes | 2 | 1 |
| entraprint - COR-018 Suspicious user and service principal using the same IP | 1 | 20 |
| entraprint - KV-001 Stolen credentials used to access a vault | 2 | 2 |
| entraprint - KV-002 Compromised managed identity | 1 | 2 |
| entraprint - KV-003 Secret enumeration | 2 | 2 |
| entraprint - KV-004 Bulk secret extraction | 1 | 1 |
| entraprint - KV-005 Targeted credential theft | 1 | 1 |
| entraprint - KV-006 Low-and-slow extraction | 1 | 1 |
| entraprint - KV-008 Access probing / permission discovery | 2 | 2 |
| entraprint - KV-011 Abuse of vault access policies | 1 | 1 |
| entraprint - KV-015 Logging disabled or redirected | 2 | 2 |
| entraprint - KV-018 Cryptographic key misuse | 1 | 1 |
| entraprint - KV-019 Signing service abuse | 1 | 1 |
| entraprint - KV-024 Destructive deletion | 1 | 1 |
| entraprint - KV-025 Permanent destruction / purge attempts | 1 | 1 |
| entraprint - KV-028 New identity granted vault access | 1 | 1 |
| entraprint - SIN-001 Password spraying | 16 | 23 |
| entraprint - SIN-003 Credential stuffing | 1 | 1 |
| entraprint - SIN-006 Compromised guest account | 1 | 1 |
| entraprint - SIN-008 Disabled account authentication attempts | 1 | 1 |
| entraprint - SIN-011 Impossible travel | 2 | 3 |
| entraprint - SIN-012 Authentication from a new country | 3 | 4 |
| entraprint - SIN-013 Authentication from an anonymous proxy | 73 | 8 |
| entraprint - SIN-014 Authentication from an unexpected ASN | 4 | 4 |
| entraprint - SIN-015 Authentication from an unfamiliar device | 5 | 5 |
| entraprint - SIN-016 Authentication from an unmanaged device | 1 | 1 |
| entraprint - SIN-017 Authentication from a non-compliant device | 4 | 2 |
| entraprint - SIN-018 Suspicious legacy authentication | 69 | 6 |
| entraprint - SIN-020 Suspicious session or token use | 32 | 8 |
| entraprint - SPI-001 Compromised client secret | 4 | 4 |
| entraprint - SPI-003 Service principal authentication brute force | 1 | 2 |
| entraprint - SPI-004 Authentication from a new IP | 9 | 8 |
| entraprint - SPI-005 Authentication from a new country | 5 | 5 |
| entraprint - SPI-006 Authentication from an unexpected ASN | 5 | 5 |
| entraprint - SPI-008 Service principal accessing a new resource | 9 | 5 |
| entraprint - SPI-009 Newly added application credential used | 1 | 1 |

Engine: anomalous sessions (risk 3 or more) reported by each hourly run of "entraprint engine - Anomaly detection", and by the engine run on the same 25-hour window.

| run (dispatch.now, UTC) | Splunk | engine | verdicts |
|---|---|---|---|
| 2026-12-25 13:00 | 8 | 8 | 8 likely malicious |
| 2026-12-25 14:00 | 21 | 21 | 21 likely malicious |
| 2026-12-25 15:00 | 11 | 11 | 11 likely malicious |
| 2026-12-25 16:00 | 3 | 3 | 3 likely malicious |
| 2026-12-25 17:00 | 3 | 3 | 2 likely malicious, 1 suspicious |
| 2026-12-25 18:00 | 2 | 2 | 2 suspicious |
| 2026-12-25 19:00 | 2 | 2 | 2 suspicious |
| 2026-12-25 20:00 | 5 | 5 | 5 suspicious |
| 2026-12-25 21:00 | 7 | 7 | 6 suspicious, 1 likely malicious |
| 2026-12-25 22:00 | 13 | 13 | 7 likely malicious, 6 suspicious |
| 2026-12-25 23:00 | 10 | 10 | 5 likely malicious, 5 suspicious |
| 2026-12-26 00:00 | 12 | 12 | 6 likely malicious, 6 suspicious |
| 2026-12-26 01:00 | 11 | 11 | 7 likely malicious, 4 suspicious |
| 2026-12-26 02:00 | 14 | 14 | 8 likely malicious, 6 suspicious |
| 2026-12-26 03:00 | 11 | 11 | 9 likely malicious, 2 suspicious |
| 2026-12-26 04:00 | 11 | 11 | 9 likely malicious, 2 suspicious |
| 2026-12-26 05:00 | 5 | 5 | 5 likely malicious |
| 2026-12-26 07:00 | 1 | 1 | 1 suspicious |
| 2026-12-26 11:00 | 1 | 1 | 1 likely malicious |

## The page (page.cjs)

As on fortiprint's page: Search Splunk, then Build baseline (and Append); Search Splunk, then
Analyse (and Re-score, and learn); then every tab.

| check | result | detail |
|---|---|---|
| page opens as the app's default view | pass | engine Splunk search headbaseline default · 845 sessions · 67 identities☾Dashboard ↗Search ↗Splunk ↗ |
| reads the scheduled searches' baseline | pass | default: 845 sessions |
| Patterns tab with no run: the library, and Analyse to count it | pass | 44 patterns |
| settings switch the baseline | pass |  |
| Search Splunk collects the baseline range (entraprintcollect) | pass | Loaded845 sessions from 67 identities (4 mi, 2 probe, 15 sp, 46 user) |
| the progress panel follows the engine's steps while it builds (search.log) | pass | aggregate → tune |
| Search Splunk and Build show how long they took | pass | took 2.5 s, took 3.3 s |
| Build baseline from what was collected (entraprintstate action=build) | pass | engine Splunk search headbaseline ui1798283073435 · 845 sessions · 67 identities☾Dashboard ↗Search ↗Splunk ↗ / Baseline built: 845 sessions |
| Append to baseline skips sessions it holds (mode=append) | pass | 0 sessions added (845 → 845) |
| auto-tune (entraprintstate action=tune) | pass |  |
| date and time pickers set the range to analyse | pass | 2026-12-25 10:52:40Z → 2036-12-22 10:52:40Z (picked in UTC, UTC+00:00; an empty To is now) |
| Search Splunk collects the range to analyse | pass | Loaded150 sessions from 88 identities |
| the progress panel follows the engine's steps on Search Splunk and Analyse too | pass | collect-baseline: read→aggregate; build: aggregate→tune; collect-live: read; detect: neighbours |
| Analyse what was collected (entraprintstate action=detect) | pass | {"Sessions analysed":"150","Anomalous sessions":"80","OUTLIER":"80","CLUSTER groups":"3","Identities affected":"76","Baseline":"845"} |
| overview charts render | pass | 6 canvases |
| anomaly detail: triage, signals, fingerprint, neighbours, sign-ins | pass | probe:AS20473@20261225T140352ZRaw events in SearchCopy LLM promptShow identity in graphIdentitySign-in attempts from AS2 |
| baseline neighbour opens (entraprintstate action=session) | pass | sp:4e3d2c1b-0a9f-48e7-b6d5-c4b3a2918f7e@20261215T200127Z |
| anomaly panel shows its known patterns (patternrun.py) | pass |  |
| anomalies table names the best pattern and fits | pass | 77 lines, fits true |
| missing evidence states the threshold, not a contradiction | pass | accounts tested: at least 10 needed, observed 8 / no client_id_spoofing signal |
| Patterns tab: the library with this run's counts | pass | 44 patterns; spray 32/32/32/29 |
| a pattern lists its sessions | pass |  |
| a matched session opens with the pattern's evidence and the analyst names it | pass |  |
| Patterns tab: emerging archetypes from Splunk, with label, sessions, share and nearest pattern | pass | ["N1 user, novel app, novel platform, AS13335 Cloudflare, every sign-in failed","new behaviour","14","14","–","0.0% → 9.3%","Password spray","14 (100%)"] |
| Patterns tab: vanished and drift sections | pass |  |
| an emerging archetype lists its sessions; the session panel shows the archetype | pass | N1 user, novel app, novel platform, AS13335 Cloudflare, every sign-in failed emerging (new behaviour) |
| Show in graph narrows the graph to the archetype's sessions | pass |  |
| CISA filter and badge (the planted ARTEX sessions) | pass | 2 rows |
| CISA session block (strength, categories, ids, rule link) | pass | CISA ARTEX indicatorsCISA stronga high-confidence indicator, or the rule's strong clauseCategoriesip 4 · string 4 · ua 4 |
| Settings: CISA table card from entraprintstate action=info (TLP, sha256, digest, matching on) | pass | CISA ARTEX indicatorsCISA Sigma rule 261455 (ARTEX framework IOCs), compiled into a table the engine matches against the |
| Overview: class matrix from the classes block (intent × outcome) | pass | attack/acted 15 |
| a matrix cell filters Anomalies to that class, in the URL | pass | 15 rows, anomalies?class=attack/acted |
| session panel: the class and why (rule ids) | pass | ClassificationAttackSucceeded and actedhigh confidenceIntentTriaged likely malicious (risk 10) and matches the attack pa |
| the Anomalies table with the class chip still fits | pass |  |
| a session opened from the Overview is shown even with a class filter set | pass | anomalies?scope=all |
| Threat IPs: tiles (client IPs, likely malicious, new vs the page's baseline) | pass | {"Client IPs":"80","Likely malicious":"23","New vs baseline":"43","Failed sign-ins":"101","Blocked sign-ins":"9","Malicious blocked":"4/23","Time to block":"2 s","Time to detect":"0 s","Success after block":"20"} |
| Threat IPs: series and attack-type charts | pass |  |
| Threat IPs: success after block is per blocked identity; time to detect says how many on the first sign-in | pass |  |
| Threat IPs: the enumeration agent is the riskiest IP | pass | 192.0.2.140 |
| Threat IPs: the likely-malicious tile filters the table | pass | 23 of 80 IPs shown |
| Threat IPs drawer: metrics and the time lapse | pass |  |
| time lapse: Step moves the cursor | pass |  |
| time lapse: Table view and CSV download | pass | entraprint-run-2026-12-261105.192.0.2.150.timelapse.csv 34 buckets |
| Threat IPs drawer: Esc closes it | pass |  |
| Scan this IP: pre-fills the IP scan tab | pass |  |
| Show in graph: sets the graph's text filter | pass |  |
| Campaigns: the run's campaigns listed with stage chips | pass | 20 campaigns |
| Campaigns: the AiTM kill chain has AuditLogs persistence and evasion | pass | 5 of 8 stages, each first reached within 85 s of the first; evidence until 2026-12-26 01:23:52Z · 2 AuditLogs events tied · reached out of the usual orderReconn |
| Campaigns: collection names the most specific technique (mail first) | pass |  |
| Campaigns: the IPs and identities name compromised identities by display name | pass | IPNetworkSessionsCompromised from it192.0.2.200AS14061 DigitalOceanhosting1svc-payroll-syncThreat IPs Scan192.0.2.77AS9009 M247hosting1Jane CitizenThreat IPs Sc |
| Campaigns: a member opens in the session panel, which names its campaign | pass | K-1CAB2B33 |
| Campaigns: Show in graph filters the graph to the campaign | pass | K-1CAB2B33 |
| identity graph renders (sigma) | pass | 76 identities · 132 sessions · 70 IPs · 40 apps · 741 edges |
| graph exports as a high-definition PNG (2×, caption and legend) | pass | entraprint-graph-ui1798283073435-20261226T1105.png 2732 × 1444 px, 1.1 MB |
| graph filters: OUTLIER sessions, then those from one IP | pass | 132 → OUTLIER 80 → 192.0.2.140 7 / 7 identities · 7 sessions · 1 IPs · 1 apps · 36 edges |
| graph filters: hide apps and resources | pass | 7 identities · 7 sessions · 1 IPs · 0 apps · 29 edges |
| graph filters clear | pass | 132 |
| graph preset Likely malicious (Hide) | pass | Showing 172 nodes and 378 links · 57 of 132 sessions match |
| graph Dim: Highlighting N of M nodes and K of L links · X of Y sessions match | pass | Highlighting 172 of 318 nodes and 378 of 741 links · 57 of 132 sessions match |
| graph Filters (n active) | pass | ▸ Filters (1 active) |
| graph Table view lists the highlighted nodes | pass | 172 rows, 172 highlighted |
| graph Table sorts by risk; only session rows are focusable | pass | first session risk 10 (max 10), 57 focusable, 57 sessions |
| graph Table Links CSV download | pass | 379 lines, 378 links |
| graph presets clear | pass | 132 |
| embedding map PCA (baseline vectors from the search head) | pass | baseline 845 of 845 · live 150 of 150 |
| embedding map UMAP | pass |  |
| vector store statistics (entraprintstate action=info) | pass | Vectors=845, Dimensions=2,048, Non-zeros / vector=20.7, Vector bytes=6.6 MB, Longest posting list=842, Saved=12/26/2026, 11:04:54 AM |
| query by example (entraprintstate action=query) | pass | 10 hits from 845 vectors in 6.6 ms · query vector has 34 non-zero dimensions |
| tuning charts | pass |  |
| thresholds saved to the baseline (entraprintstate action=set) | pass | Thresholds saved to the baseline |
| Re-score last run (same collected data, new thresholds) | pass |  |
| Analyse with learn folds clean sessions into the baseline | pass | 80 anomalies in 150 sessions · 70 clean sessions learned / baseline 915 |
| Campaigns: the baseline remembers the learning run's campaigns | pass | 20 remembered, Remembered by the baselineReloadCampaigns saved by learning runs (Analyse with Learn): a campaign seen again keeps its i |
| Key Vault tab: tiles, vaults, principals and coverage | pass | 11 tiles, 9 vaults |
| Key Vault tab: the vault drawer opens | pass |  |
| Anomalies: the Key Vault filter, each row with its indicator | pass | 9 rows |
| session panel: the Key Vault section | pass |  |
| graph: the Key Vault activity preset | pass |  |
| IP scan without a baseline (entraprintipscan compare=f) | pass | likely_malicious, 7 sessions, steps aggregate |
| IP scan with the baseline (OUTLIER / CLUSTER, nearest baseline) | pass | likely_malicious, 7 sessions, {"Sign-ins from it":"40","Identities":"6","Succeeded for":"0","Anomalous sessions":"7","First seen":"12-25 13:23","Last seen":"12-25 13:25"} |
| IP scan session detail | pass |  |
| IP scan: the time lapse of the scanned IP | pass |  |
| IP scan: CISA ARTEX hits of the address (entraprintipscan) | pass | strong |
| the IP's sessions open as the current run | pass | {"Sessions analysed":"7","Anomalous sessions":"7","OUTLIER":"7","CLUSTER groups":"1","Identities affected":"7","Baseline":"915"} |
| IP scan: a too-broad range is refused before searching | pass |  |
| IP scan of several targets (combined verdict, banner, per target, per address) | pass | likely_malicious, 2 targets |
| IP scan of several targets: session detail lists the sign-ins from the target ranges | pass |  |
| IP scan of a /24: the result in parts arrives whole | pass | likely_malicious 49 sessions with a sign-in from 192.0.2.0/24 |
| search box: an address in the open run, its /24 and the raw events link | pass | 7 sessions, /en-US/app/entraprint/search?q=%60entraprint_data%60+%22192.0.2.140%22&earliest=1798204732&latest=1798205434 |
| search box: a CIDR range finds the sessions from it | pass | 7 sessions |
| search box: an identity | pass | 6 sessions |
| search box: a session id | pass | chloe.harris@contoso.com.au@20261225T132418Z: 1 |
| search box: Scan this IP fills the IP scan tab | pass |  |
| ES probes without ES: every source not available, with its reason | pass | {"es":"0","macro":"not used (missing, unreadable or not index=notable): index=notable is searched directly and the review status is unknown","notables":"0","risk":"0","ta":"0","intel":"0"} |
| Analyse without ip_intel: nothing fed, and it says why | pass | ES threat intel not fed: the ip_intel lookup does not exist or your role cannot read it. |
| the ES context column | pass | – |
| ES context in the session panel | pass | notables:not_available, risk:not_available, threat_activity:not_available, ip_intel:not_available |
| ES context of the scanned IP | pass | Splunk ES context of these addressesThe last 90 days, as your Splunk user, looked up 2026-12-26 11:06:29Z. Notables, risk and threat matches never change a verd |
| export the run as Report JSON | pass | entraprint-run-ui1798283073435-202612261106.json, 150 sessions, blocks [cisa,keyvault,lookup,escontext,classes,patterns,ips,campaigns,archetypes] |
| export Results JSONL (one session per line) | pass | 150 lines |
| export CSV (one row per session) | pass | 150 rows |
| export CSV carries the archetype columns (archetypes.py) | pass | 40 rows of emerging archetypes |
| export CSV carries the Key Vault columns (kvreport) | pass | 19 rows with Key Vault use |
| export the baseline (entraprintstate action=info, action=sessions) | pass | 915 sessions |
| export the configuration | pass | outlier 0.81 |
| a malformed report is refused (not JSON) | pass |  |
| a report of a newer format is refused with the reason | pass |  |
| import a Report JSON: read-only, with a banner | pass | Imported report (read-only): entraprint-run-ui1798283073435-202612261106.json, analysed 12/26/2026, 11:06:26 AM, baseline ui1798283073435 · entraprint 0.7.1. Se |
| while it is open, actions that need Splunk are off | pass | scan true, search true, true,true,true |
| a CLI report (detect --ui-report) opens read-only | pass | {"Sessions analysed":"150","Anomalous sessions":"81","OUTLIER":"81","CLUSTER groups":"3","Identities affected":"77","Baseline":"915"} |
| import a config JSON shows the diff | pass | Config file config-import.json (exported from baseline ui1798283073435, entraprint 0.7.1)2 keys differ from what is in use, 95 are the same. Only the two thresholds (saved in the baseline, admin_all_o |
| apply the config's threshold (entraprintstate action=set) | pass | Left the imported report / Applied outlier_threshold |
| dark mode | pass |  |
| classic dashboard mounts the page | pass |  |
| overview dashboard still served | pass |  |
| no page errors | pass |  |
