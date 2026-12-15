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
| overview dashboard | pass | entraprint_overview |
| nav defaults to the dashboard | pass |  |
| every regex compiles in Splunk | pass | 200 regexes |
| all enabled | pass |  |
| every alert runs without errors or warnings | pass | 120 alerts x 25 runs in 176 s |
| same rows as the plain .spl searches | pass | 239 rows from 34 alerts |
| one triggered alert per run that returned rows | pass | 152 of 152 runs with rows fired an alert |
| Triggered Alerts lists every alert that fired | pass | 34 listed, 34 expected; 0 deleted by Splunk |
| the scheduler runs the alerts on their schedules | pass | 10 alerts run by the scheduler, status success: AUD-002, AUD-010, AUD-041, AUD-049, AUD-057, AUD-065, COR-004, COR-012, COR-020, SPI-006 |

Also in this run:
* `dashboard.cjs`: the overview dashboard renders all 7 panels with data in headless Chromium, with no page errors.
* `splunk-appinspect inspect --mode precert`, with and without `--included-tags cloud`: 0 errors, 0 failures, 0 warnings.

Splunk Enterprise 10.6.2 (Docker), default limits, demo tenant seed 7.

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
| entraprint - SIN-008 Disabled account authentication attempts | 1 | 1 |
| entraprint - SIN-011 Impossible travel | 2 | 2 |
| entraprint - SIN-012 Authentication from a new country | 3 | 4 |
| entraprint - SIN-013 Authentication from an anonymous proxy | 69 | 6 |
| entraprint - SIN-014 Authentication from an unexpected ASN | 4 | 5 |
| entraprint - SIN-015 Authentication from an unfamiliar device | 5 | 5 |
| entraprint - SIN-016 Authentication from an unmanaged device | 1 | 1 |
| entraprint - SIN-017 Authentication from a non-compliant device | 4 | 2 |
| entraprint - SIN-018 Suspicious legacy authentication | 65 | 4 |
| entraprint - SIN-020 Suspicious session or token use | 30 | 8 |
| entraprint - SPI-001 Compromised client secret | 2 | 2 |
| entraprint - SPI-003 Service principal authentication brute force | 1 | 1 |
| entraprint - SPI-004 Authentication from a new IP | 5 | 5 |
| entraprint - SPI-005 Authentication from a new country | 3 | 3 |
| entraprint - SPI-006 Authentication from an unexpected ASN | 3 | 3 |
| entraprint - SPI-008 Service principal accessing a new resource | 7 | 4 |
| entraprint - SPI-009 Newly added application credential used | 1 | 1 |
