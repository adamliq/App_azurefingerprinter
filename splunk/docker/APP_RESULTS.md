# entraprint Splunk app: test results

App version 0.1.0, 120 alerts, 25 hourly runs each; Splunk 10.6.2, default limits. The overview dashboard check (dashboard.cjs) passed: 8 panels render with data, the engine's anomalies panel with 20 rows.

| check | result | detail |
|---|---|---|
| app installed and visible | pass | version 0.1.0, label entraprint |
| 120 saved searches | pass | 120 found |
| all shipped disabled | pass |  |
| all scheduled hourly | pass |  |
| all alert when rows > 0 | pass |  |
| searches use the entraprint_base macro | pass |  |
| entraprint_base macro | pass | index=azure sourcetype="mscs:azure:eventhub" |
| overview dashboard | pass | entraprint_overview |
| nav defaults to the dashboard | pass |  |
| engine searches: baseline and anomaly alert, shipped disabled | **FAIL** (test bug) | entraprint engine - Anomaly detection, entraprint engine - Baseline. The check compared a sorted list with an unsorted one. Fixed in test_app.py; the fixed check passes against the same container, and its default/savedsearches.conf ships both with disabled = 1 |
| custom search commands | pass | entraprintbaseline, entraprintdetect |
| every regex compiles in Splunk | pass | 200 regexes |
| all enabled | pass |  |
| every alert runs without errors or warnings | pass | 120 alerts x 25 runs in 177 s |
| same rows as the plain .spl searches | pass | 242 rows from 34 alerts |
| one triggered alert per run that returned rows | pass | 152 of 152 runs with rows fired an alert |
| Triggered Alerts lists every alert that fired | pass | 34 listed, 34 expected; 0 deleted by Splunk |
| engine baseline saved search | pass | 9185 records, 710 sessions of 52 identities, outlier threshold tuned to 0.8198 (CLI: 710 sessions, 0.8198), 2.6 s |
| the baseline Splunk saved is the CLI's, byte for byte | pass | config.json, profiles.json, vectors.npy, vectors_meta.json identical; 710 vectors in /opt/splunk/var/lib/entraprint/default |
| entraprintdetect finds what the CLI finds | pass | 70 anomalous sessions in Splunk, 70 from the CLI engine (51 likely malicious, 18 suspicious, 1 benign) |
| hourly anomaly alert = the engine on each 25-hour window | pass | 25 runs, 16 with anomalies, 138 rows |
| the anomaly alert fires for every run with anomalies | pass | 16 of 16 |
| the anomaly alert is suppressed per session | pass | 25 sessions fired, the same run again: 0 |
| the scheduler runs the alerts on their schedules | pass | 8 alerts run by the scheduler, status success: AUD-027, AUD-035, AUD-043, AUD-051, COR-006, SIN-012, SIN-020, SPI-008 |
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
| 2026-12-14 16:00 | 13 | 13 | 13 likely malicious |
| 2026-12-14 17:00 | 25 | 25 | 25 likely malicious |
| 2026-12-14 18:00 | 4 | 4 | 4 likely malicious |
| 2026-12-14 21:00 | 2 | 2 | 2 suspicious |
| 2026-12-14 22:00 | 5 | 5 | 5 suspicious |
| 2026-12-14 23:00 | 6 | 6 | 6 suspicious |
| 2026-12-15 00:00 | 11 | 11 | 6 suspicious, 5 likely malicious |
| 2026-12-15 01:00 | 11 | 11 | 6 likely malicious, 5 suspicious |
| 2026-12-15 02:00 | 9 | 9 | 5 likely malicious, 4 suspicious |
| 2026-12-15 03:00 | 10 | 10 | 6 likely malicious, 4 suspicious |
| 2026-12-15 04:00 | 11 | 11 | 6 likely malicious, 5 suspicious |
| 2026-12-15 05:00 | 10 | 10 | 7 likely malicious, 3 suspicious |
| 2026-12-15 06:00 | 10 | 10 | 7 likely malicious, 3 suspicious |
| 2026-12-15 07:00 | 8 | 8 | 6 likely malicious, 2 suspicious |
| 2026-12-15 08:00 | 2 | 2 | 2 likely malicious |
| 2026-12-15 14:00 | 1 | 1 | 1 likely malicious |
