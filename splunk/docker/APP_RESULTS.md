# entraprint Splunk app: test results

App version 0.8.0, 183 alerts, 25 hourly runs each.

| check | result | detail |
|---|---|---|
| app installed and visible | pass | version 0.8.0, label entraprint |
| 183 saved searches | pass | 183 found (28 Key Vault, 35 Storage) |
| all shipped disabled | pass |  |
| all scheduled hourly | pass |  |
| all alert when rows > 0 | pass |  |
| searches use the entraprint_base, (Key Vault) entraprint_kv or (Storage) entraprint_storage macro | pass |  |
| entraprint_base macro | pass | index=azure sourcetype="mscs:azure:eventhub" |
| entraprint_kv macro (Key Vault, raw-term selection) | pass | index=azure sourcetype="mscs:azure:eventhub" (((AuditEvent OR Administrative) (keyvault OR roleassignments)) OR ((Policy OR ResourceHealth) keyvault) OR ((Security OR SystemAlertId) (keyvault OR keyvaults OR azurekeyvault OR KV_* OR "key vault" OR "key vaults" OR "vault.azure.net" OR "managedhsm.azure.net")) OR (Security alerts (dismiss OR resolve)) OR (ServiceHealth ("Key Vault" OR "key vaults" OR keyvault OR keyvaults))) |
| entraprint_storage macro (Azure Storage, raw-term selection) | pass | index=azure sourcetype="mscs:azure:eventhub" ((StorageRead OR StorageWrite OR StorageDelete) OR (Administrative (storageaccounts OR roleassignments)) OR ((Policy OR ResourceHealth) storageaccounts) OR ((Security OR SystemAlertId) (storage OR storageaccount OR storageaccounts OR azurestorage OR blobstorage OR "azure files")) OR (Security alerts (dismiss OR resolve)) OR (ServiceHealth (storage OR "azure files")) OR malwarescanningresult) |
| entraprint_data macro (what the engine reads) | pass | (`entraprint_base`) OR (`entraprint_kv`) OR (`entraprint_storage`) |
| views: the page, its classic fallback, the overview dashboard | pass | entraprint, entraprint_classic, entraprint_overview |
| nav defaults to the page | pass |  |
| engine searches: baseline and anomaly alert, shipped disabled | pass | entraprint engine - Anomaly detection, entraprint engine - Baseline |
| custom search commands | pass | entraprintbaseline, entraprintcollect, entraprintdetect, entraprintipscan, entraprintstate |
| every regex compiles in Splunk | pass | 3934 regexes |
| all enabled | pass |  |
| every alert runs without errors or warnings | pass | 183 alerts x 25 runs in 314 s |
| same rows as the plain .spl searches | pass | 317 rows from 71 alerts |
| one triggered alert per run that returned rows | pass | 228 of 228 runs with rows fired an alert |
| Triggered Alerts lists every alert that fired | pass | 71 listed, 71 expected; 0 deleted by Splunk |
| engine baseline saved search | pass | 19447 records, 936 sessions of 76 identities, outlier threshold tuned to 0.8195 (CLI: 936 sessions, 0.8195), 6.0 s |
| the baseline Splunk saved is the CLI's, byte for byte | pass | config.json, profiles.json, vectors.npy, vectors_meta.json identical; 936 vectors in /opt/splunk/var/lib/entraprint/default |
| entraprintdetect rows carry the archetype (archetype_emerging=1 finds the emerging groups) | pass | 40 sessions in 4 emerging archetypes |
| entraprintdetect finds what the CLI finds | pass | 91 anomalous sessions in Splunk, 91 from the CLI engine (63 likely malicious, 26 suspicious, 2 benign) |
| hourly anomaly alert = the engine on each 25-hour window | pass | 25 runs, 23 with anomalies, 188 rows |
| the anomaly alert fires for every run with anomalies | pass | 23 of 23 |
| the anomaly alert is suppressed per session | pass | 24 sessions fired, the same run again: 0 |
| KV-001 finds what the demo tenant planted | pass | expected 6513270e-269e-4d37-b2a7-4de452e6b438, d7e8f9a0-b1c2-4d34-e5f6-0718293a4b5c; 3 rows |
| KV-004 finds what the demo tenant planted | pass | expected 6513270e-269e-4d37-b2a7-4de452e6b438; 1 rows |
| KV-008 finds what the demo tenant planted | pass | expected b5c6d7e8-f9a0-4b12-c3d4-e5f60718293a, ip:192.0.2.150; 2 rows |
| KV-011 finds what the demo tenant planted | pass | expected e8f9a0b1-c2d3-4e45-f607-18293a4b5c6d; 1 rows |
| KV-015 finds what the demo tenant planted | pass | expected kv-legacy, kv-payroll; 2 rows |
| KV-024 finds what the demo tenant planted | pass | expected d7e8f9a0-b1c2-4d34-e5f6-0718293a4b5c; 1 rows |
| KV-025 finds what the demo tenant planted | pass | expected kv-payroll; 1 rows |
| KV-001 reports no routine workload (Azure-hosted sign-ins are not suspicious by themselves) | pass | 2 identities |
| entraprintcollect counts the Key Vault records (kv_events, kv_changes) | pass | 4697 Key Vault requests (demo: 4709 AuditEvent records), 28 Activity Log changes |
| ST-001 finds what the demo tenant planted | pass | expected 5a6b7c8d-9e0f-4bc4-8d5e-6f7a8b9c0dc4; 1 rows |
| ST-002 finds what the demo tenant planted | pass | expected stcred:stbackup01:accountkey:7c1e4a9b; 1 rows |
| ST-007 finds what the demo tenant planted | pass | expected 192.0.2.140; 1 rows |
| ST-008 finds what the demo tenant planted | pass | expected stappdata01; 1 rows |
| ST-009 finds what the demo tenant planted | pass | expected stappdata01; 2 rows |
| ST-012 finds what the demo tenant planted | pass | expected 6513270e-269e-4d37-b2a7-4de452e6b438; 1 rows |
| ST-013 finds what the demo tenant planted | pass | expected 2a3b4c5d-6e7f-4a81-9b2c-3d4e5f6a7b81, 6513270e-269e-4d37-b2a7-4de452e6b438, stcred:stbackup01:accountkey:7c1e4a9b, stcred:stdatalake01:sas:5a5a3c3c; 5 rows |
| ST-016 finds what the demo tenant planted | pass | expected exfilstore88; 1 rows |
| ST-017 finds what the demo tenant planted | pass | expected stdatalake01; 1 rows |
| ST-018 finds what the demo tenant planted | pass | expected 2a3b4c5d-6e7f-4a81-9b2c-3d4e5f6a7b81; 1 rows |
| ST-020 finds what the demo tenant planted | pass | expected stappdata01; 1 rows |
| ST-023 finds what the demo tenant planted | pass | expected 2a3b4c5d-6e7f-4a81-9b2c-3d4e5f6a7b81; 1 rows |
| ST-027 finds what the demo tenant planted | pass | expected stappdata01; 1 rows |
| ST-032 finds what the demo tenant planted | pass | expected backupsvc2; 3 rows |
| ST-033 finds what the demo tenant planted | pass | expected 4a5b6c7d-8e9f-4ab3-9c4d-5e6f7a8b9cb3; 2 rows |
| ST-034 finds what the demo tenant planted | pass | expected 2a3b4c5d-6e7f-4a81-9b2c-3d4e5f6a7b81, stcred:stdatalake01:sas:5a5a3c3c; 2 rows |
| ST-013 leaves a credential's usual bulk read alone (the daily analytics read) | pass | 5 credentials |
| overview: the Storage panel's search counts the Storage records | pass | 8065 (demo: 7986 resource-log records) |
| entraprintcollect counts the Storage records (st_requests, st_changes) | pass | 7776 Storage requests (demo: 7986 resource-log records), 16 Activity Log changes |
| the scheduler runs the alerts on their schedules | pass | 15 alerts run by the scheduler, status success: AUD-001, AUD-009, AUD-017, AUD-048, AUD-056, AUD-064, COR-003, COR-011, COR-019, KV-007, SIN-002, ST-010, ST-018, ST-026, ST-035 |
| the scheduler runs the engine's alert | pass | status success |

| alert | rows | runs that fired |
|---|---|---|
| entraprint - AUD-001 Unauthorised user creation | 1 | 1 |
| entraprint - AUD-006 Unauthorised account deletion | 1 | 1 |
| entraprint - AUD-007 Mass account deletion | 1 | 1 |
| entraprint - AUD-013 Unauthorised MFA registration | 1 | 1 |
| entraprint - AUD-018 Temporary Access Pass creation | 2 | 2 |
| entraprint - AUD-026 User exclusion added | 1 | 2 |
| entraprint - AUD-036 Unauthorised service principal creation | 1 | 2 |
| entraprint - AUD-045 Suspicious OAuth consent | 1 | 1 |
| entraprint - AUD-069 Suspicious device registration | 2 | 2 |
| entraprint - COR-001 Suspicious login followed by MFA registration | 1 | 1 |
| entraprint - COR-002 Password reset followed by unfamiliar authentication | 1 | 14 |
| entraprint - COR-003 Account creation followed by immediate authentication | 1 | 20 |
| entraprint - COR-007 Suspicious login followed by Conditional Access changes | 1 | 2 |
| entraprint - COR-011 New service principal followed by authentication | 1 | 10 |
| entraprint - COR-017 Service principal authentication followed by directory changes | 2 | 1 |
| entraprint - COR-018 Suspicious user and service principal using the same IP | 1 | 20 |
| entraprint - KV-001 Stolen credentials used to access a vault | 3 | 4 |
| entraprint - KV-002 Compromised managed identity | 1 | 1 |
| entraprint - KV-003 Secret enumeration | 3 | 3 |
| entraprint - KV-004 Bulk secret extraction | 1 | 1 |
| entraprint - KV-005 Targeted credential theft | 1 | 1 |
| entraprint - KV-006 Low-and-slow extraction | 1 | 1 |
| entraprint - KV-008 Access probing / permission discovery | 2 | 2 |
| entraprint - KV-011 Abuse of vault access policies | 1 | 1 |
| entraprint - KV-015 Logging disabled or redirected | 2 | 2 |
| entraprint - KV-018 Cryptographic key misuse | 1 | 1 |
| entraprint - KV-019 Signing service abuse | 1 | 1 |
| entraprint - KV-024 Destructive deletion | 1 | 2 |
| entraprint - KV-025 Permanent destruction / purge attempts | 1 | 1 |
| entraprint - KV-028 New identity granted vault access | 1 | 1 |
| entraprint - SIN-001 Password spraying | 15 | 23 |
| entraprint - SIN-003 Credential stuffing | 1 | 1 |
| entraprint - SIN-006 Compromised guest account | 1 | 1 |
| entraprint - SIN-008 Disabled account authentication attempts | 1 | 1 |
| entraprint - SIN-011 Impossible travel | 2 | 2 |
| entraprint - SIN-012 Authentication from a new country | 3 | 3 |
| entraprint - SIN-013 Authentication from an anonymous proxy | 73 | 7 |
| entraprint - SIN-014 Authentication from an unexpected ASN | 4 | 3 |
| entraprint - SIN-015 Authentication from an unfamiliar device | 5 | 4 |
| entraprint - SIN-016 Authentication from an unmanaged device | 1 | 1 |
| entraprint - SIN-017 Authentication from a non-compliant device | 4 | 3 |
| entraprint - SIN-018 Suspicious legacy authentication | 69 | 6 |
| entraprint - SIN-020 Suspicious session or token use | 33 | 7 |
| entraprint - SPI-001 Compromised client secret | 5 | 4 |
| entraprint - SPI-003 Service principal authentication brute force | 1 | 1 |
| entraprint - SPI-004 Authentication from a new IP | 9 | 9 |
| entraprint - SPI-005 Authentication from a new country | 6 | 5 |
| entraprint - SPI-006 Authentication from an unexpected ASN | 6 | 5 |
| entraprint - SPI-008 Service principal accessing a new resource | 8 | 6 |
| entraprint - SPI-009 Newly added application credential used | 1 | 1 |
| entraprint - ST-001 Account key listed (credential access) | 1 | 1 |
| entraprint - ST-002 Listed key then used from a new place | 1 | 1 |
| entraprint - ST-006 SAS first used from a public IP / used for unusual operations | 1 | 1 |
| entraprint - ST-007 Public container enumeration / blob hunting | 1 | 1 |
| entraprint - ST-008 Anonymous read of data | 1 | 1 |
| entraprint - ST-009 Account opened to public blob access | 2 | 2 |
| entraprint - ST-010 Container access level changed to public | 1 | 1 |
| entraprint - ST-012 Authenticated discovery burst | 1 | 1 |
| entraprint - ST-013 Bulk read / exfiltration | 5 | 5 |
| entraprint - ST-014 Low-and-slow read coverage | 1 | 1 |
| entraprint - ST-015 AzCopy / bulk tool from a new identity | 1 | 1 |
| entraprint - ST-016 Server-side copy to another account | 1 | 1 |
| entraprint - ST-017 Cross-tenant object replication | 1 | 1 |
| entraprint - ST-018 Mass deletion | 1 | 1 |
| entraprint - ST-020 Data protection removed before impact | 1 | 2 |
| entraprint - ST-023 Mass overwrite / encrypt in place | 1 | 1 |
| entraprint - ST-024 Malware upload / hosting | 1 | 2 |
| entraprint - ST-027 Storage logging or Defender disabled | 1 | 2 |
| entraprint - ST-032 SFTP / local-user persistence | 3 | 2 |
| entraprint - ST-033 Denied then successful access (probing) | 2 | 2 |
| entraprint - ST-034 New country / ASN / app / Tor for a credential | 2 | 2 |

Engine: anomalous sessions (risk 3 or more) reported by each hourly run of "entraprint engine - Anomaly detection", and by the engine run on the same 25-hour window.

| run (dispatch.now, UTC) | Splunk | engine | verdicts |
|---|---|---|---|
| 2026-12-25 22:00 | 9 | 9 | 9 likely malicious |
| 2026-12-25 23:00 | 24 | 24 | 24 likely malicious |
| 2026-12-26 00:00 | 10 | 10 | 10 likely malicious |
| 2026-12-26 01:00 | 5 | 5 | 5 likely malicious |
| 2026-12-26 02:00 | 1 | 1 | 1 suspicious |
| 2026-12-26 03:00 | 2 | 2 | 2 suspicious |
| 2026-12-26 04:00 | 2 | 2 | 2 suspicious |
| 2026-12-26 05:00 | 5 | 5 | 5 suspicious |
| 2026-12-26 06:00 | 7 | 7 | 6 suspicious, 1 likely malicious |
| 2026-12-26 07:00 | 13 | 13 | 7 likely malicious, 6 suspicious |
| 2026-12-26 08:00 | 11 | 11 | 6 suspicious, 5 likely malicious |
| 2026-12-26 09:00 | 14 | 14 | 8 suspicious, 6 likely malicious |
| 2026-12-26 10:00 | 17 | 17 | 9 likely malicious, 8 suspicious |
| 2026-12-26 11:00 | 16 | 16 | 8 likely malicious, 8 suspicious |
| 2026-12-26 12:00 | 16 | 16 | 10 likely malicious, 6 suspicious |
| 2026-12-26 13:00 | 13 | 13 | 9 likely malicious, 4 suspicious |
| 2026-12-26 14:00 | 8 | 8 | 6 likely malicious, 2 suspicious |
| 2026-12-26 15:00 | 2 | 2 | 2 suspicious |
| 2026-12-26 16:00 | 3 | 3 | 3 suspicious |
| 2026-12-26 17:00 | 3 | 3 | 3 suspicious |
| 2026-12-26 18:00 | 3 | 3 | 3 suspicious |
| 2026-12-26 19:00 | 2 | 2 | 2 suspicious |
| 2026-12-26 20:00 | 2 | 2 | 1 likely malicious, 1 suspicious |

## The page (page.cjs)

As on fortiprint's page: Search Splunk, then Build baseline (and Append); Search Splunk, then
Analyse (and Re-score, and learn); then every tab.

| check | result | detail |
|---|---|---|
| page opens as the app's default view | pass | engine Splunk search headbaseline default · 936 sessions · 76 identities☾Dashboard ↗Search ↗Splunk ↗ |
| reads the scheduled searches' baseline | pass | default: 936 sessions |
| Patterns tab with no run: the library, and Analyse to count it | pass | 62 patterns |
| settings switch the baseline | pass |  |
| Search Splunk collects the baseline range (entraprintcollect) | pass | Loaded936 sessions from 76 identities (1 anon, 2 cred, 5 mi, 2 probe, 19 sp, 47 user) |
| the progress panel follows the engine's steps while it builds (search.log) | pass | aggregate → archetypes → tune |
| Search Splunk and Build show how long they took | pass | took 3.2 s, took 2.3 s |
| Build baseline from what was collected (entraprintstate action=build) | pass | engine Splunk search headbaseline ui1798315690694 · 936 sessions · 76 identities☾Dashboard ↗Search ↗Splunk ↗ / Baseline built: 936 sessions |
| Append to baseline skips sessions it holds (mode=append) | pass | 0 sessions added (936 → 936) |
| auto-tune (entraprintstate action=tune) | pass |  |
| date and time pickers set the range to analyse | pass | 2026-12-25 19:48:00Z → 2036-12-22 19:48:00Z (picked in UTC, UTC+00:00; an empty To is now) |
| Search Splunk collects the range to analyse | pass | Loaded168 sessions from 99 identities |
| the progress panel follows the engine's steps on Search Splunk and Analyse too | pass | collect-baseline: read→aggregate; build: aggregate→archetypes→tune; collect-live: read; detect: neighbours |
| Analyse what was collected (entraprintstate action=detect) | pass | {"Sessions analysed":"168","Anomalous sessions":"91","OUTLIER":"91","CLUSTER groups":"3","Identities affected":"86","Baseline":"936"} |
| overview charts render | pass | 6 canvases |
| anomaly detail: triage, signals, fingerprint, neighbours, sign-ins | pass | probe:AS20473@20261225T225911ZRaw events in SearchCopy LLM promptShow identity in graphIdentitySign-in attempts from AS2 |
| baseline neighbour opens (entraprintstate action=session) | pass | sp:1f2e3d4c-5b6a-4798-8a1b-2c3d4e5f6a70@20261215T194925Z |
| anomaly panel shows its known patterns (patternrun.py) | pass |  |
| anomalies table names the best pattern and fits | pass | 88 lines, fits true |
| missing evidence states the threshold, not a contradiction | pass | no st_list_keys signal / no hosting_network signal |
| Patterns tab: the library with this run's counts | pass | 62 patterns; spray 32/32/32/29 |
| a pattern lists its sessions | pass |  |
| a matched session opens with the pattern's evidence and the analyst names it | pass |  |
| Patterns tab: emerging archetypes from Splunk, with label, sessions, share and nearest pattern | pass | ["N1 user, novel app, novel platform, AS13335 Cloudflare, every sign-in failed","new behaviour","14","14","–","0.0% → 8.3%","Password spray","14 (100%)"] |
| Patterns tab: vanished and drift sections | pass |  |
| an emerging archetype lists its sessions; the session panel shows the archetype | pass | N1 user, novel app, novel platform, AS13335 Cloudflare, every sign-in failed emerging (new behaviour) |
| Show in graph narrows the graph to the archetype's sessions | pass |  |
| CISA filter and badge (the planted ARTEX sessions) | pass | 2 rows |
| CISA session block (strength, categories, ids, rule link) | pass | CISA ARTEX indicatorsCISA stronga high-confidence indicator, or the rule's strong clauseCategoriesip 4 · string 4 · ua 4 |
| Settings: CISA table card from entraprintstate action=info (TLP, sha256, digest, matching on) | pass | CISA ARTEX indicatorsCISA Sigma rule 261455 (ARTEX framework IOCs), compiled into a table the engine matches against the |
| Overview: class matrix from the classes block (intent × outcome) | pass | attack/acted 25 |
| a matrix cell filters Anomalies to that class, in the URL | pass | 25 rows, anomalies?class=attack/acted |
| session panel: the class and why (rule ids) | pass | ClassificationAttackSucceeded and actedhigh confidenceIntentTriaged likely malicious (risk 10) and matches the attack pa |
| the Anomalies table with the class chip still fits | pass |  |
| a session opened from the Overview is shown even with a class filter set | pass | anomalies?scope=all |
| Threat IPs: tiles (client IPs, likely malicious, new vs the page's baseline) | pass | {"Client IPs":"86","Likely malicious":"24","New vs baseline":"44","Failed sign-ins":"101","Blocked sign-ins":"9","Malicious blocked":"4/24","Time to block":"2 s","Time to detect":"0 s","Success after block":"20"} |
| Threat IPs: series and attack-type charts | pass |  |
| Threat IPs: success after block is per blocked identity; time to detect says how many on the first sign-in | pass |  |
| Threat IPs: the enumeration agent is the riskiest IP | pass | 192.0.2.140 |
| Threat IPs: the likely-malicious tile filters the table | pass | 24 of 86 IPs shown |
| Threat IPs drawer: metrics and the time lapse | pass |  |
| time lapse: Step moves the cursor | pass |  |
| time lapse: Table view and CSV download | pass | entraprint-run-2026-12-262008.192.0.2.150.timelapse.csv 33 buckets |
| Threat IPs drawer: Esc closes it | pass |  |
| Scan this IP: pre-fills the IP scan tab | pass |  |
| Show in graph: sets the graph's text filter | pass |  |
| Campaigns: the run's campaigns listed with stage chips | pass | 24 campaigns |
| Campaigns: the AiTM kill chain has AuditLogs persistence and evasion | pass | 5 of 8 stages, each first reached within 85 s of the first; evidence until 2026-12-26 10:19:11Z · 2 AuditLogs events tied · reached out of the usual orderReconn |
| Campaigns: collection names the most specific technique (mail first) | pass |  |
| Campaigns: the IPs and identities name compromised identities by display name | pass | IPNetworkSessionsCompromised from it192.0.2.200AS14061 DigitalOceanhosting1svc-payroll-syncThreat IPs Scan192.0.2.77AS9009 M247hosting1Jane CitizenThreat IPs Sc |
| Campaigns: a member opens in the session panel, which names its campaign | pass | K-1CAB2B33 |
| Campaigns: Show in graph filters the graph to the campaign | pass | K-1CAB2B33 |
| identity graph renders (sigma) | pass | 86 identities · 149 sessions · 75 IPs · 44 apps · 774 edges |
| graph exports as a high-definition PNG (2×, caption and legend) | pass | entraprint-graph-ui1798315690694-20261226T2008.png 2732 × 1444 px, 1.2 MB |
| graph filters: OUTLIER sessions, then those from one IP | pass | 149 → OUTLIER 91 → 192.0.2.140 7 / 7 identities · 7 sessions · 1 IPs · 1 apps · 36 edges |
| graph filters: hide apps and resources | pass | 7 identities · 7 sessions · 1 IPs · 0 apps · 29 edges |
| graph filters clear | pass | 149 |
| graph preset Likely malicious (Hide) | pass | Showing 188 nodes and 390 links · 63 of 149 sessions match |
| graph Dim: Highlighting N of M nodes and K of L links · X of Y sessions match | pass | Highlighting 188 of 354 nodes and 390 of 774 links · 63 of 149 sessions match |
| graph Filters (n active) | pass | ▸ Filters (1 active) |
| graph Table view lists the highlighted nodes | pass | 188 rows, 188 highlighted |
| graph Table sorts by risk; only session rows are focusable | pass | first session risk 10 (max 10), 63 focusable, 63 sessions |
| graph Table Links CSV download | pass | 391 lines, 390 links |
| graph presets clear | pass | 149 |
| embedding map PCA (baseline vectors from the search head) | pass | baseline 936 of 936 · live 168 of 168 |
| embedding map UMAP | pass |  |
| vector store statistics (entraprintstate action=info) | pass | Vectors=936, Dimensions=2,048, Non-zeros / vector=20.7, Vector bytes=7.3 MB, Longest posting list=913, Saved=12/26/2026, 8:08:31 PM |
| query by example (entraprintstate action=query) | pass | 10 hits from 936 vectors in 7.5 ms · query vector has 22 non-zero dimensions |
| tuning charts | pass |  |
| thresholds saved to the baseline (entraprintstate action=set) | pass | Thresholds saved to the baseline |
| Re-score last run (same collected data, new thresholds) | pass |  |
| Analyse with learn folds clean sessions into the baseline | pass | 91 anomalies in 168 sessions · 77 clean sessions learned / baseline 1013 |
| Campaigns: the baseline remembers the learning run's campaigns | pass | 24 remembered, Remembered by the baselineReloadCampaigns saved by learning runs (Analyse with Learn): a campaign seen again keeps its i |
| Key Vault tab: tiles, vaults, principals and coverage | pass | 11 tiles, 9 vaults |
| Key Vault tab: the vault drawer opens | pass |  |
| Anomalies: the Key Vault filter, each row with its indicator | pass | 9 rows |
| session panel: the Key Vault section | pass |  |
| graph: the Key Vault activity preset | pass |  |
| Storage tab: tiles, accounts, principals and coverage | pass | 11 tiles, 4 accounts |
| Storage tab: the account drawer opens | pass |  |
| Anomalies: the Storage filter lists the run's Storage sessions, each row with its indicator | pass | 19 rows, Storage sessions true |
| session panel: the Storage section | pass |  |
| graph: the Storage activity preset, accounts drawn | pass |  |
| IP scan without a baseline (entraprintipscan compare=f) | pass | likely_malicious, 7 sessions, steps |
| IP scan with the baseline (OUTLIER / CLUSTER, nearest baseline) | pass | likely_malicious, 7 sessions, {"Sign-ins from it":"40","Identities":"6","Succeeded for":"0","Anomalous sessions":"7","First seen":"12-25 22:19","Last seen":"12-25 22:20"} |
| IP scan session detail | pass |  |
| IP scan: the time lapse of the scanned IP | pass |  |
| IP scan: CISA ARTEX hits of the address (entraprintipscan) | pass | strong |
| the IP's sessions open as the current run | pass | {"Sessions analysed":"7","Anomalous sessions":"7","OUTLIER":"7","CLUSTER groups":"1","Identities affected":"7","Baseline":"1,013"} |
| IP scan: a too-broad range is refused before searching | pass |  |
| IP scan of several targets (combined verdict, banner, per target, per address) | pass | likely_malicious, 2 targets |
| IP scan of several targets: session detail lists the sign-ins from the target ranges | pass |  |
| IP scan of a /24: the result in parts arrives whole | pass | likely_malicious 51 sessions with a sign-in from 192.0.2.0/24 |
| search box: an address in the open run, its /24 and the raw events link | pass | 7 sessions, /en-US/app/entraprint/search?q=%60entraprint_data%60+%22192.0.2.140%22&earliest=1798236851&latest=1798237553 |
| search box: a CIDR range finds the sessions from it | pass | 7 sessions |
| search box: an identity | pass | 6 sessions |
| search box: a session id | pass | chloe.harris@contoso.com.au@20261225T221938Z: 1 |
| search box: Scan this IP fills the IP scan tab | pass |  |
| ES probes without ES: every source not available, with its reason | pass | {"es":"0","macro":"not used (missing, unreadable or not index=notable): index=notable is searched directly and the review status is unknown","notables":"0","risk":"0","ta":"0","intel":"0"} |
| Analyse without ip_intel: nothing fed, and it says why | pass | ES threat intel not fed: the ip_intel lookup does not exist or your role cannot read it. |
| the ES context column | pass | not looked up / – |
| ES context in the session panel | pass | notables:not_available, risk:not_available, threat_activity:not_available, ip_intel:not_available |
| ES context of the scanned IP | pass | Splunk ES context of these addressesThe last 90 days, as your Splunk user, looked up 2026-12-26 20:10:13Z. Notables, risk and threat matches never change a verd |
| export the run as Report JSON | pass | entraprint-run-ui1798315690694-202612262010.json, 168 sessions, blocks [cisa,keyvault,storage,lookup,escontext,classes,patterns,ips,campaigns,archetypes] |
| export Results JSONL (one session per line) | pass | 168 lines |
| export CSV (one row per session) | pass | 168 rows |
| export CSV carries the archetype columns (archetypes.py) | pass | 40 rows of emerging archetypes |
| export CSV carries the Key Vault columns (kvreport) | pass | 19 rows with Key Vault use |
| export the baseline (entraprintstate action=info, action=sessions) | pass | 1013 sessions |
| export the configuration | pass | outlier 0.81 |
| a malformed report is refused (not JSON) | pass |  |
| a report of a newer format is refused with the reason | pass |  |
| import a Report JSON: read-only, with a banner | pass | Imported report (read-only): entraprint-run-ui1798315690694-202612262010.json, analysed 12/26/2026, 8:10:09 PM, baseline ui1798315690694 · entraprint 0.8.0. Sea |
| while it is open, actions that need Splunk are off | pass | scan true, search true, true,true,true |
| a CLI report (detect --ui-report) opens read-only | pass | {"Sessions analysed":"168","Anomalous sessions":"92","OUTLIER":"92","CLUSTER groups":"3","Identities affected":"87","Baseline":"1,013"} |
| import a config JSON shows the diff | pass | Config file config-import.json (exported from baseline ui1798315690694, entraprint 0.8.0)2 keys differ from what is in use, 142 are the same. Only the two thresholds (saved in the baseline, admin_all_ |
| apply the config's threshold (entraprintstate action=set) | pass | Left the imported report / Applied outlier_threshold |
| dark mode | pass |  |
| classic dashboard mounts the page | pass |  |
| overview dashboard still served | pass |  |
| no page errors | pass |  |
