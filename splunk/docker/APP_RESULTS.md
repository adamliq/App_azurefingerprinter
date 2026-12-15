# entraprint Splunk app: test results

App version 0.1.0, 120 alerts, 25 hourly runs each.

| check | result | detail |
|---|---|---|
| app installed and visible | pass | version 0.1.0, label entraprint |
| 120 saved searches | pass | 120 found |
| all shipped disabled | pass |  |
| all scheduled hourly | pass |  |
| all alert when rows > 0 | pass |  |
| searches use the entraprint_base macro | pass |  |
| entraprint_base macro | pass | index=azure sourcetype="mscs:azure:eventhub" |
| views: the page, its classic fallback, the overview dashboard | pass | entraprint, entraprint_classic, entraprint_overview |
| nav defaults to the page | pass |  |
| engine searches: baseline and anomaly alert, shipped disabled | pass | entraprint engine - Anomaly detection, entraprint engine - Baseline |
| custom search commands | pass | entraprintbaseline, entraprintdetect, entraprintstate |
| every regex compiles in Splunk | pass | 200 regexes |
| all enabled | pass |  |
| every alert runs without errors or warnings | pass | 120 alerts x 25 runs in 182 s |
| same rows as the plain .spl searches | pass | 242 rows from 34 alerts |
| one triggered alert per run that returned rows | pass | 152 of 152 runs with rows fired an alert |
| Triggered Alerts lists every alert that fired | pass | 34 listed, 34 expected; 0 deleted by Splunk |
| engine baseline saved search | pass | 9185 records, 710 sessions of 52 identities, outlier threshold tuned to 0.8198 (CLI: 710 sessions, 0.8198), 2.6 s |
| the baseline Splunk saved is the CLI's, byte for byte | pass | config.json, profiles.json, vectors.npy, vectors_meta.json identical; 710 vectors in /opt/splunk/var/lib/entraprint/default |
| entraprintdetect finds what the CLI finds | pass | 70 anomalous sessions in Splunk, 70 from the CLI engine (51 likely malicious, 18 suspicious, 1 benign) |
| hourly anomaly alert = the engine on each 25-hour window | pass | 25 runs, 16 with anomalies, 138 rows |
| the anomaly alert fires for every run with anomalies | pass | 16 of 16 |
| the anomaly alert is suppressed per session | pass | 25 sessions fired, the same run again: 0 |
| the scheduler runs the alerts on their schedules | pass | 13 alerts run by the scheduler, status success: AUD-004, AUD-012, AUD-027, AUD-035, AUD-043, AUD-051, AUD-059, AUD-067, COR-006, COR-014, SIN-012, SIN-020, SPI-008 |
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
| entraprint - COR-002 Password reset followed by unfamiliar authentication | 1 | 15 |
| entraprint - COR-003 Account creation followed by immediate authentication | 1 | 21 |
| entraprint - COR-007 Suspicious login followed by Conditional Access changes | 1 | 1 |
| entraprint - COR-017 Service principal authentication followed by directory changes | 2 | 1 |
| entraprint - COR-018 Suspicious user and service principal using the same IP | 1 | 21 |
| entraprint - SIN-001 Password spraying | 14 | 23 |
| entraprint - SIN-003 Credential stuffing | 1 | 1 |
| entraprint - SIN-006 Compromised guest account | 1 | 1 |
| entraprint - SIN-008 Disabled account authentication attempts | 2 | 2 |
| entraprint - SIN-011 Impossible travel | 2 | 2 |
| entraprint - SIN-012 Authentication from a new country | 3 | 3 |
| entraprint - SIN-013 Authentication from an anonymous proxy | 70 | 7 |
| entraprint - SIN-014 Authentication from an unexpected ASN | 4 | 4 |
| entraprint - SIN-015 Authentication from an unfamiliar device | 5 | 5 |
| entraprint - SIN-016 Authentication from an unmanaged device | 1 | 1 |
| entraprint - SIN-017 Authentication from a non-compliant device | 4 | 2 |
| entraprint - SIN-018 Suspicious legacy authentication | 66 | 5 |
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
| 2026-12-14 23:00 | 13 | 13 | 13 likely malicious |
| 2026-12-15 00:00 | 25 | 25 | 25 likely malicious |
| 2026-12-15 01:00 | 4 | 4 | 4 likely malicious |
| 2026-12-15 04:00 | 2 | 2 | 2 suspicious |
| 2026-12-15 05:00 | 5 | 5 | 5 suspicious |
| 2026-12-15 06:00 | 6 | 6 | 6 suspicious |
| 2026-12-15 07:00 | 11 | 11 | 6 suspicious, 5 likely malicious |
| 2026-12-15 08:00 | 11 | 11 | 6 likely malicious, 5 suspicious |
| 2026-12-15 09:00 | 9 | 9 | 5 likely malicious, 4 suspicious |
| 2026-12-15 10:00 | 10 | 10 | 6 likely malicious, 4 suspicious |
| 2026-12-15 11:00 | 11 | 11 | 6 likely malicious, 5 suspicious |
| 2026-12-15 12:00 | 10 | 10 | 7 likely malicious, 3 suspicious |
| 2026-12-15 13:00 | 10 | 10 | 7 likely malicious, 3 suspicious |
| 2026-12-15 14:00 | 8 | 8 | 6 likely malicious, 2 suspicious |
| 2026-12-15 15:00 | 2 | 2 | 2 likely malicious |
| 2026-12-15 21:00 | 1 | 1 | 1 likely malicious |

## The page (page.cjs)

| check | result | detail |
|---|---|---|
| page opens as the app's default view | pass | engine Splunk search headbaseline default · 710 sessions · 52 identities☾Dashboard ↗Search ↗Splunk ↗ |
| reads the scheduled searches' baseline | pass | default: 710 sessions |
| settings switch the baseline | pass |  |
| builds a baseline in Splunk (entraprintbaseline) | pass | engine Splunk search headbaseline ui1797366489279 · 710 sessions · 52 identities☾Dashboard ↗Search ↗Splunk ↗ / Baseline built: 710 sessions |
| auto-tune (entraprintstate action=tune) | pass |  |
| detects in Splunk (entraprintdetect output=ui) | pass | {"Sessions analysed":"127","Anomalous sessions":"70","OUTLIER":"70","CLUSTER groups":"3","Identities affected":"67","Baseline":"710"} |
| overview charts render | pass | 6 canvases |
| anomaly detail: triage, signals, fingerprint, neighbours, sign-ins | pass | probe:AS20473@20261214T234351ZRaw events in SearchCopy LLM promptShow identity in graphIdentitySign-in attempts from AS2 |
| baseline neighbour opens (entraprintstate action=session) | pass | sp:4e3d2c1b-0a9f-48e7-b6d5-c4b3a2918f7e@20261205T054126Z |
| identity graph renders (sigma) | pass | 67 identities · 119 sessions · 62 IPs · 34 apps · 696 edges |
| embedding map PCA (baseline vectors from the search head) | pass | baseline 710 of 710 · live 127 of 127 |
| embedding map UMAP | pass |  |
| vector store statistics (entraprintstate action=info) | pass | Vectors=710, Dimensions=2,048, Non-zeros / vector=20.7, Vector bytes=5.5 MB, Longest posting list=710, Saved=12/15/2026, 8:28:16 PM |
| query by example (entraprintstate action=query) | pass | 10 hits from 710 vectors in 5.6 ms · query vector has 34 non-zero dimensions |
| tuning charts | pass |  |
| thresholds saved to the baseline (entraprintstate action=set) | pass | Thresholds saved to the baseline |
| dark mode | pass |  |
| classic dashboard mounts the page | pass |  |
| overview dashboard still served | pass |  |
| no page errors | pass |  |
