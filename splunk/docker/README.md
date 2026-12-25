# Running the generated searches in Splunk (Docker)

`run.sh` checks the generated searches in a real Splunk. It does five things:
1. starts a throwaway Splunk Enterprise container (`splunk/splunk`);
2. generates the demo tenant with `entraprint synth`;
3. loads the demo into `index=azure sourcetype="mscs:azure:eventhub"`, one record per event, as the Microsoft Cloud Services add-on writes it;
4. replays all 120 searches in `splunk/spl/` the way the scheduler would run them;
5. writes a summary.

```
splunk/docker/run.sh                 # about 5 minutes; removes the container at the end
KEEP=1 splunk/docker/run.sh          # keep it: http://localhost:8000, admin / $SPLUNK_PASSWORD
```

It needs `docker` and `python3` (standard library only), and ports 8000, 8088 and 8089 must be free. The container runs Splunk's trial licence. Its password and HEC token are local test values, and you can override them with `SPLUNK_PASSWORD` and `SPLUNK_HEC_TOKEN`.

| file | what it does |
|---|---|
| `entraprint_test/` | Config only, installed when the container starts. It sets up three things: the `azure` index, JSON search-time extraction (`KV_MODE = json`) for `mscs:azure:eventhub`, and higher `[kv]`/`[spath]` limits. The demo's records fit Splunk's defaults, but real sign-ins over 10,240 characters lose their later fields under the default `[kv] maxchars` (see [`../app/README.md`](../app/README.md)). |
| `load.py` | Sends Event Hub bodies or records to HEC. By default it shifts timestamps so the newest record lands five minutes ago, because the searches look back from *now*. `--no-shift` keeps the original times, e.g. when loading real logs. |
| `replay.py` | Runs every search hourly over the last 25 hours by setting the search job's `now`, which moves both `earliest=` and `now()`. It then de-duplicates the rows and writes `results.json` and `RESULTS.md`. It exits 1 if Splunk reports an error in any search. It uses oneshot jobs: the `/export` endpoint answers a search that failed fatally with an empty 200, which reads as "no results". |
| `test_app.sh`, `test_app.py`, `dashboard.cjs` | Install the packaged [entraprint Splunk app](../app/README.md) in a fresh container with Splunk's default limits, then test it: its objects, every regex, each alert replayed hourly against the plain searches, triggered alerts, the anomaly detection engine (baseline, detect and the hourly alert, each against the CLI's engine on the same records), the scheduler, and the dashboard in Chromium. Results: [APP_RESULTS.md](APP_RESULTS.md). |
| `page.cjs` | Drives the app's page in Chromium (run by `test_app.sh` when Playwright is installed): builds a baseline, analyses, and checks every tab, including the Patterns tab before any run, Campaigns (kill chain, Show in graph, the campaigns a learning run remembered), the search box (an address, a CIDR range, an identity, a session id), a /24 IP scan whose result arrives in parts, the exports (Report JSON, Results JSONL, CSV, baseline, config), and the import of a page report, a CLI report (`UI_REPORT`, which `test_app.sh` writes with `entraprint detect --ui-report`), a malformed file and a newer format. Screenshots and `page.json` go to `app-results/page`. |
| `entraprint_es_stub/` | A stand-in for Splunk Enterprise Security, for the page's ES context checks: the `notable`, `risk` and `threat_activity` indexes with sample events, an `ip_intel` lookup and the notable macro chain. `ES_STUB=1 splunk/docker/test_app.sh` installs it and restarts Splunk, and `page.cjs` then expects every ES source readable. Without it `page.cjs` checks that each source reads "not available" with its reason, never 0. |

## Results (Splunk 10.6.2, demo tenant seed 7)

The demo tenant had 10,369 records: 10 days of baseline and one live day. The live day contains every planted attack plus the benign lookalikes.

* **All 120 searches parse and run with no errors and no warnings**, and all 200 regexes in them compile in Splunk. 34 return rows (about 240 de-duplicated rows; [RESULTS.md](RESULTS.md) lists each search). The slowest took 14 s for its 25 runs.
* **50 of 52 planted identities are named by at least one search.** "Named" means as the row's user, actor, service principal or source network; victim lists don't count. The two that aren't named:
  * The Linode source of the leaked-secret replay. Conditional access blocked it (53003), and the same service principal is named when it gets in from Azure (SPI-004, SPI-008).
  * The "MeetingMind AI Notetaker" service principal. AUD-045 does name it, as the target of mia's consent, with the scopes Mail.Read and offline_access. But no sign-in search flags its use: it is a new multi-tenant app with no history to deviate from.
* **Benign lookalikes:** the single-rule searches flag two of the four.
  * sienna.baker's new laptop: AUD-069 device registration, SIN-015 new device.
  * liam.jones's café Wi-Fi: SIN-020 session on several networks.

  entraprint reports both as well, but triages them as *suspicious* (risk 6 and 4) rather than *likely malicious*. Their signals are all
  novelty or churn, with no attack context, so the churn cap holds them down. A Splunk search
  alerts on its one rule alone. Treat AUD-069, SIN-015 and SIN-020 as context for triage rather than pages.

The run found and fixed three problems:

| problem | fix |
|---|---|
| SIN-003 (credential stuffing) flagged the office NAT: 6 accounts, 18 successes, one wrong password. | It now counts *failing* accounts (`failed_accounts>=5`). |
| Six correlation searches warned "Field 'done' does not exist" in hours with no audit change. | They drop those rows before `mvexpand`. |
| The demo's consent event had no `ConsentAction.Permissions`, so AUD-045 couldn't see the scopes. | The synthetic event now carries the modified properties a real Entra consent record has. |

Testing the [Splunk app](../app/README.md) found three more:

| problem | fix |
|---|---|
| AUD-042 (redirect URI modification): its URL regex was broken once SPL unescaped it, and the class never closed. Splunk compiles a `rex` pattern only when an event reaches it, and the demo has no redirect-URI change, so the plain replay never showed the error. | The pattern now survives unescaping. A unit test compiles every regex after SPL unescaping, and the app test compiles each one in Splunk on a `makeresults` event. |
| `replay.py` used `/search/jobs/export`, which answers a fatally failed search with an empty 200 that reads as "no results". | It uses oneshot jobs, which return the error. A rerun found no other failing search. |
| Sign-ins over 10,240 characters lose their later fields under the default `[kv] maxchars`, including `properties.status.errorCode`. Tested with a 10.5 KB record. | This is a documented setting rather than part of the app, because limits are global. The overview dashboard counts records over 10 KB. |

