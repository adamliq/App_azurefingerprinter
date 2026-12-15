# entraprint Splunk app

`entraprint-<version>.spl` is an installable Splunk app. It holds the 120 detection-catalogue searches from
`entraprint spl` as scheduled alerts. `entraprint/` is the same app unpacked. Both are generated:

```
entraprint splunk-app --out splunk/app        # options as for `entraprint spl`: --state, --break-glass, ...
```

| What | Where |
|---|---|
| 120 alerts, named `entraprint - <ID> <title>` | `default/savedsearches.conf` |
| The data the searches read | macro `entraprint_base`, by default `index=azure sourcetype="mscs:azure:eventhub"` (`--index`, `--sourcetype`) |
| Overview dashboard: detections enabled, alerts fired over time and by detection, the detection list | `default/data/ui/views/entraprint_overview.xml` (the app's home page) |

![entraprint overview dashboard after the test run](entraprint_overview.png)

Alert settings:

* The alerts **ship disabled**. Enable the ones you want under *entraprint → Detections → All detections*.
* Each runs hourly. The minutes are spread over the hour, and each search looks back from its own run time.
* Each triggers when it returns rows (one alert per run) and is recorded under *Activity → Triggered Alerts*, with severity low, medium or high from the catalogue.
* No alert actions are configured. Add email, webhook or SOAR actions per alert.
* Each alert's description carries its catalogue id, MITRE technique, entraprint equivalent, false positives and investigation steps.

The app has no code, no lookups, no index definitions and no `limits.conf`. The `.spl` is
reproducible: the same version builds to the same bytes (see the `.sha256`).

## Install

1. In Splunk Web, open *Apps → Manage Apps → Install app from file* and upload `entraprint-<version>.spl`.
2. Point the `entraprint_base` macro at your Entra ID diagnostic records. These are Event Hub
   records indexed one per event, as the Splunk Add-on for Microsoft Cloud Services writes them.
   Set the macro under *Settings → Advanced search → Search macros*.
3. Enable the alerts you want.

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
* Splunk's own scheduler runs the alerts;
* the overview dashboard renders with data in headless Chromium.

AppInspect (`splunk-appinspect inspect entraprint-<version>.spl --mode precert`, with and without
`--included-tags cloud`) reports no errors, failures or warnings.

Results of the last run are in [`../docker/APP_RESULTS.md`](../docker/APP_RESULTS.md).
