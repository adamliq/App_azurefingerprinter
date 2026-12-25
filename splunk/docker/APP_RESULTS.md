# entraprint Splunk app: test results

App version 0.5.1, 120 alerts, 25 hourly runs each.

| check | result | detail |
|---|---|---|
| app installed and visible | pass | version 0.5.1, label entraprint |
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
| every alert runs without errors or warnings | pass | 120 alerts x 25 runs in 193 s |
| same rows as the plain .spl searches | pass | 240 rows from 34 alerts |
| one triggered alert per run that returned rows | pass | 148 of 148 runs with rows fired an alert |
| Triggered Alerts lists every alert that fired | pass | 34 listed, 34 expected; 0 deleted by Splunk |
| engine baseline saved search | pass | 9185 records, 710 sessions of 52 identities, outlier threshold tuned to 0.8198 (CLI: 710 sessions, 0.8198), 3.1 s |
| the baseline Splunk saved is the CLI's, byte for byte | pass | config.json, profiles.json, vectors.npy, vectors_meta.json identical; 710 vectors in /opt/splunk/var/lib/entraprint/default |
| entraprintdetect finds what the CLI finds | pass | 70 anomalous sessions in Splunk, 70 from the CLI engine (51 likely malicious, 18 suspicious, 1 benign) |
| hourly anomaly alert = the engine on each 25-hour window | pass | 25 runs, 17 with anomalies, 132 rows |
| the anomaly alert fires for every run with anomalies | pass | 17 of 17 |
| the anomaly alert is suppressed per session | pass | 17 sessions fired, the same run again: 0 |
| the scheduler runs the alerts on their schedules | pass | 13 alerts run by the scheduler, status success: AUD-007, AUD-015, AUD-023, AUD-031, AUD-046, AUD-054, AUD-062, AUD-070, COR-001, COR-009, COR-017, SIN-008, SIN-016 |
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
| entraprint - SIN-001 Password spraying | 15 | 23 |
| entraprint - SIN-003 Credential stuffing | 1 | 1 |
| entraprint - SIN-006 Compromised guest account | 1 | 1 |
| entraprint - SIN-008 Disabled account authentication attempts | 1 | 1 |
| entraprint - SIN-011 Impossible travel | 2 | 2 |
| entraprint - SIN-012 Authentication from a new country | 3 | 3 |
| entraprint - SIN-013 Authentication from an anonymous proxy | 69 | 7 |
| entraprint - SIN-014 Authentication from an unexpected ASN | 4 | 4 |
| entraprint - SIN-015 Authentication from an unfamiliar device | 5 | 5 |
| entraprint - SIN-016 Authentication from an unmanaged device | 1 | 1 |
| entraprint - SIN-017 Authentication from a non-compliant device | 4 | 2 |
| entraprint - SIN-018 Suspicious legacy authentication | 65 | 5 |
| entraprint - SIN-020 Suspicious session or token use | 31 | 8 |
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
| 2026-12-24 13:00 | 7 | 7 | 7 likely malicious |
| 2026-12-24 14:00 | 17 | 17 | 17 likely malicious |
| 2026-12-24 15:00 | 14 | 14 | 14 likely malicious |
| 2026-12-24 16:00 | 3 | 3 | 3 likely malicious |
| 2026-12-24 18:00 | 2 | 2 | 2 suspicious |
| 2026-12-24 19:00 | 2 | 2 | 2 suspicious |
| 2026-12-24 20:00 | 5 | 5 | 5 suspicious |
| 2026-12-24 21:00 | 6 | 6 | 6 suspicious |
| 2026-12-24 22:00 | 12 | 12 | 6 likely malicious, 6 suspicious |
| 2026-12-24 23:00 | 10 | 10 | 5 likely malicious, 5 suspicious |
| 2026-12-25 00:00 | 10 | 10 | 5 likely malicious, 5 suspicious |
| 2026-12-25 01:00 | 10 | 10 | 6 likely malicious, 4 suspicious |
| 2026-12-25 02:00 | 11 | 11 | 7 likely malicious, 4 suspicious |
| 2026-12-25 03:00 | 8 | 8 | 6 likely malicious, 2 suspicious |
| 2026-12-25 04:00 | 10 | 10 | 7 likely malicious, 3 suspicious |
| 2026-12-25 05:00 | 4 | 4 | 4 likely malicious |
| 2026-12-25 11:00 | 1 | 1 | 1 likely malicious |

## The page (page.cjs)

As on fortiprint's page: Search Splunk, then Build baseline (and Append); Search Splunk, then
Analyse (and Re-score, and learn); then every tab.

| check | result | detail |
|---|---|---|
| page opens as the app's default view | pass | engine Splunk search headbaseline default · 710 sessions · 52 identities☾Dashboard ↗Search ↗Splunk ↗ |
| reads the scheduled searches' baseline | pass | default: 710 sessions |
| settings switch the baseline | pass |  |
| Search Splunk collects the baseline range (entraprintcollect) | pass | Loaded710 sessions from 52 identities (1 mi, 2 probe, 5 sp, 44 user) |
| the progress panel follows the engine's steps while it builds (search.log) | pass | aggregate → tune |
| Search Splunk and Build show how long they took | pass | took 1.8 s, took 1.8 s |
| Build baseline from what was collected (entraprintstate action=build) | pass | engine Splunk search headbaseline ui1798195822933 · 710 sessions · 52 identities☾Dashboard ↗Search ↗Splunk ↗ / Baseline built: 710 sessions |
| Append to baseline skips sessions it holds (mode=append) | pass | 0 sessions added (710 → 710) |
| auto-tune (entraprintstate action=tune) | pass |  |
| date and time pickers set the range to analyse | pass | 2026-12-24 08:58:05Z → 2036-12-21 08:58:05Z (picked in UTC, UTC+00:00; an empty To is now) |
| Search Splunk collects the range to analyse | pass | Loaded127 sessions from 72 identities |
| the progress panel follows the engine's steps on Search Splunk and Analyse too | pass | collect-baseline: read→aggregate; build: aggregate→tune; collect-live: –; detect: neighbours |
| Analyse what was collected (entraprintstate action=detect) | pass | {"Sessions analysed":"127","Anomalous sessions":"70","OUTLIER":"70","CLUSTER groups":"3","Identities affected":"67","Baseline":"710"} |
| overview charts render | pass | 6 canvases |
| anomaly detail: triage, signals, fingerprint, neighbours, sign-ins | pass | probe:AS20473@20261224T140723ZRaw events in SearchCopy LLM promptShow identity in graphIdentitySign-in attempts from AS2 |
| baseline neighbour opens (entraprintstate action=session) | pass | sp:4e3d2c1b-0a9f-48e7-b6d5-c4b3a2918f7e@20261214T200458Z |
| identity graph renders (sigma) | pass | 67 identities · 119 sessions · 62 IPs · 34 apps · 696 edges |
| graph exports as a high-definition PNG (2×, caption and legend) | pass | entraprint-graph-ui1798195822933-20261225T1050.png 2732 × 1444 px, 1.0 MB |
| graph filters: OUTLIER sessions, then those from one IP | pass | 119 → OUTLIER 70 → 192.0.2.140 7 / 7 identities · 7 sessions · 1 IPs · 1 apps · 36 edges |
| graph filters: hide apps and resources | pass | 7 identities · 7 sessions · 1 IPs · 0 apps · 29 edges |
| graph filters clear | pass | 119 |
| embedding map PCA (baseline vectors from the search head) | pass | baseline 710 of 710 · live 127 of 127 |
| embedding map UMAP | pass |  |
| vector store statistics (entraprintstate action=info) | pass | Vectors=710, Dimensions=2,048, Non-zeros / vector=20.7, Vector bytes=5.5 MB, Longest posting list=710, Saved=12/25/2026, 10:50:39 AM |
| query by example (entraprintstate action=query) | pass | 10 hits from 710 vectors in 9.8 ms · query vector has 34 non-zero dimensions |
| tuning charts | pass |  |
| thresholds saved to the baseline (entraprintstate action=set) | pass | Thresholds saved to the baseline |
| Re-score last run (same collected data, new thresholds) | pass |  |
| Analyse with learn folds clean sessions into the baseline | pass | 70 anomalies in 127 sessions · 57 clean sessions learned / baseline 767 |
| IP scan without a baseline (entraprintipscan compare=f) | pass | likely_malicious, 7 sessions, steps |
| IP scan with the baseline (OUTLIER / CLUSTER, nearest baseline) | pass | likely_malicious, 7 sessions, {"Sign-ins from it":"40","Identities":"6","Succeeded for":"0","Anomalous sessions":"7","First seen":"12-24 13:27","Last seen":"12-24 13:29"} |
| IP scan session detail | pass |  |
| the IP's sessions open as the current run | pass | {"Sessions analysed":"7","Anomalous sessions":"7","OUTLIER":"7","CLUSTER groups":"1","Identities affected":"7","Baseline":"767"} |
| dark mode | pass |  |
| classic dashboard mounts the page | pass |  |
| overview dashboard still served | pass |  |
| no page errors | pass |  |
