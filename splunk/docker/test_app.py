#!/usr/bin/env python3
"""Test the installed entraprint Splunk app against the demo tenant.

    python3 splunk/docker/test_app.py --plain results/results.json --out app-results

Assumes the app is installed and the demo tenant is loaded (test_app.sh does both).

1. Objects: the app, its version, the 120 saved searches (shipped disabled, hourly,
   alerting on rows), the entraprint_base macro, the dashboard and the nav.
2. Enables every alert. Then it dispatches each saved search once per hour over the
   last --hours hours, with dispatch.now and trigger_actions=1, as the scheduler would.
3. Compares each alert's rows with replay.py's results for the plain .spl files (--plain).
4. Checks that every run that returned rows fired an alert (index=_audit action=alert_fired).
5. Checks that Splunk's scheduler runs the alerts on their own hourly schedules meanwhile.

Writes results.json and APP_RESULTS.md. Exits 1 if any check fails. Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from entraprint.spl import regex_literals  # noqa: E402

APP = "entraprint"


class Splunk:
    def __init__(self, url: str, user: str, password: str):
        self.url = url
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.ctx = ssl._create_unverified_context() if "localhost" in url or "127.0.0.1" in url else None

    def call(self, method: str, path: str, params: dict | None = None, timeout: int = 600):
        params = dict(params or {}, output_mode="json")
        q = urllib.parse.urlencode(params, doseq=True)
        url = f"{self.url}{path}" + (f"?{q}" if method == "GET" else "")
        data = q.encode() if method != "GET" else None
        req = urllib.request.Request(url, data, {"Authorization": self.auth}, method=method)
        with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as r:
            body = r.read()
        return json.loads(body) if body.strip() else {}

    def search(self, spl: str, **kw) -> list[dict]:
        """Rows of a oneshot search; raises RuntimeError on an ERROR or FATAL message. (Not /export,
        which answers a fatally failed search with an empty 200.)"""
        query = spl if spl.lstrip().startswith("|") else "search " + spl
        d = self.call("POST", "/services/search/jobs", {"search": query, "exec_mode": "oneshot", "count": 0, **kw})
        bad = [m["text"] for m in d.get("messages") or [] if m.get("type") in ("ERROR", "FATAL")]
        if bad:
            raise RuntimeError("; ".join(bad))
        return d.get("results", [])


def ss_path(name: str) -> str:
    return f"/servicesNS/nobody/{APP}/saved/searches/" + urllib.parse.quote(name, safe="")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--plain", help="replay.py's results.json for the plain .spl files, to compare with")
    ap.add_argument("--out", default="app-results")
    ap.add_argument("--hours", type=int, default=25)
    ap.add_argument("--url", default="https://localhost:8089")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=os.environ.get("SPLUNK_PASSWORD", "Entraprint-test-1"))
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--scheduler-wait", type=int, default=420, help="seconds to wait for the real scheduler")
    a = ap.parse_args()
    sp = Splunk(a.url, a.user, a.password)
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))
        print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""), flush=True)

    # ---------------------------------------------------------------- 1. objects
    app = sp.call("GET", f"/services/apps/local/{APP}")["entry"][0]["content"]
    check("app installed and visible", app.get("visible") in (True, "1", 1) and not app.get("disabled"),
          f"version {app.get('version')}, label {app.get('label')}")
    ss = sp.call("GET", f"/servicesNS/-/{APP}/saved/searches",
                 {"count": 0, "search": f"eai:acl.app={APP}"})["entry"]
    ss = [e for e in ss if e["name"].startswith(f"{APP} - ")]
    names = sorted(e["name"] for e in ss)
    check("120 saved searches", len(ss) == 120, f"{len(ss)} found")
    c = [e["content"] for e in ss]
    check("all shipped disabled", all(x.get("disabled") in (True, "1", 1) for x in c))
    check("all scheduled hourly", all(x.get("is_scheduled") in (True, "1", 1)
                                      and str(x.get("cron_schedule", "")).endswith(" * * * *") for x in c))
    check("all alert when rows > 0", all(x.get("alert_type") == "number of events" and x.get("alert_comparator")
                                         == "greater than" and str(x.get("alert_threshold")) == "0"
                                         and x.get("alert.track") in (True, "1", 1) for x in c))
    check("searches use the entraprint_base macro", all("`entraprint_base`" in x["search"] for x in c))
    m = sp.call("GET", f"/servicesNS/-/{APP}/admin/macros/entraprint_base")["entry"][0]["content"]
    check("entraprint_base macro", "index=" in m.get("definition", ""), m.get("definition", ""))
    views = [e["name"] for e in sp.call("GET", f"/servicesNS/-/{APP}/data/ui/views",
                                        {"count": 0, "search": f"eai:acl.app={APP}"})["entry"]]
    check("overview dashboard", f"{APP}_overview" in views, ", ".join(views))
    nav = sp.call("GET", f"/servicesNS/-/{APP}/data/ui/nav/default")["entry"][0]["content"]["eai:data"]
    check("nav defaults to the dashboard", f'name="{APP}_overview" default="true"' in nav)

    # every regex compiles in Splunk: rex only compiles its pattern when an event reaches it, so
    # run each one over a single made-up event
    bad = []
    for e in ss:
        for kind, raw in regex_literals(e["content"]["search"]):
            probe = (f'| makeresults | eval x="probe" | rex field=x "{raw}"' if kind in ("rex", "regex")
                     else f'| makeresults | eval x="probe", y=if(match(x, "{raw}"), 1, 0)' if kind == "match"
                     else f'| makeresults | eval x="probe", y={kind}(x, "{raw}"' + (', "z")' if kind == "replace" else ")"))
            try:
                sp.search(probe)
            except (RuntimeError, urllib.error.HTTPError) as err:
                bad.append(f"{e['name'].split(' ')[2]} {kind}: {str(err)[:200]}")
    check("every regex compiles in Splunk", not bad, "; ".join(bad) or
          f"{sum(len(regex_literals(e['content']['search'])) for e in ss)} regexes")

    # ---------------------------------------------------------------- 2. enable and replay as alerts
    for n in names:
        sp.call("POST", ss_path(n) + "/enable")
    enabled = sp.call("GET", f"/servicesNS/-/{APP}/saved/searches", {"count": 0, "search": f"eai:acl.app={APP}"})
    check("all enabled", sum(1 for e in enabled["entry"] if e["name"].startswith(f"{APP} - ")
                             and not e["content"].get("disabled")) == 120)
    # let the scheduler pick up the newly enabled alerts before firing them: in one run, three alerts
    # that fired within seconds of enabling all 120 were dropped from Triggered Alerts at the
    # scheduler's next minute (the audit log kept them), which a single alert did not reproduce
    time.sleep(60 - time.time() % 60 + 10)
    fired_before = int(sp.search(f"index=_audit action=alert_fired ss_app={APP} earliest=-1d | stats count")
                       [0]["count"])
    end = int(time.time()) // 3600 * 3600 + 3600
    nows = [end - 3600 * h for h in range(a.hours - 1, -1, -1)]

    def dispatch(name: str, now: int):
        sid = sp.call("POST", ss_path(name) + "/dispatch",
                      {"dispatch.now": now, "trigger_actions": 1})["sid"]
        while True:
            job = sp.call("GET", f"/services/search/jobs/{sid}")["entry"][0]["content"]
            if job.get("isDone") or job.get("dispatchState") in ("DONE", "FAILED"):
                break
            time.sleep(0.3)
        msgs = [f"{m['type']}: {m['text']}" for m in job.get("messages", [])
                if m.get("type") in ("ERROR", "FATAL", "WARN")] if isinstance(job.get("messages"), list) else []
        try:
            rows = sp.call("GET", f"/services/search/jobs/{sid}/results", {"count": 0}).get("results", [])
        except urllib.error.HTTPError as e:
            rows = []
            msgs.append(f"ERROR: results HTTP {e.code} {e.read().decode(errors='replace')[:300]}")
        return rows, msgs, job.get("isFailed"), sid

    def alert(name: str):
        did = name.split(" ")[2]
        rows, errs, runs_with_rows, fired_sids = {}, set(), 0, []
        for now in nows:
            got, msgs, failed, sid = dispatch(name, now)
            errs.update(msgs + (["ERROR: job failed"] if failed else []))
            runs_with_rows += bool(got)
            if got:
                fired_sids.append(sid)
            for row in got:
                rows.setdefault(json.dumps({k: v for k, v in row.items() if not k.startswith("_")},
                                           sort_keys=True), None)
        return did, {"name": name, "rows": [json.loads(r) for r in rows], "errors": sorted(errs),
                     "runs_with_rows": runs_with_rows, "fired_sids": fired_sids}

    t0 = time.time()
    with ThreadPoolExecutor(a.workers) as ex:
        results = dict(ex.map(alert, names))
    errored = sorted(d for d, r in results.items() if r["errors"])
    fired_runs = sum(r["runs_with_rows"] for r in results.values())
    check("every alert runs without errors or warnings", not errored, ", ".join(errored) or
          f"{len(names)} alerts x {a.hours} runs in {time.time() - t0:.0f} s")

    # ---------------------------------------------------------------- 3. same rows as the plain searches
    if a.plain:
        plain = json.loads(Path(a.plain).read_text())["results"]
        key = lambda rows: sorted(json.dumps(r, sort_keys=True) for r in rows)  # noqa: E731
        diff = sorted(d for d in results if key(results[d]["rows"]) != key(plain.get(d, {}).get("rows", [])))
        check("same rows as the plain .spl searches", not diff, ", ".join(diff) or
              f"{sum(len(r['rows']) for r in results.values())} rows from "
              f"{sum(1 for r in results.values() if r['rows'])} alerts")

    # ---------------------------------------------------------------- 4. alerts fired
    # count only the replay's own jobs: the real scheduler is running the enabled alerts meanwhile
    replay_sids = {sid for r in results.values() for sid in r["fired_sids"]}
    deadline = time.time() + 120
    while True:
        audited = {r["sid"] for r in sp.search(f"index=_audit action=alert_fired ss_app={APP} earliest={int(t0) - 60} "
                                               "| fields sid | table sid")}
        if replay_sids <= audited or time.time() > deadline:
            break
        time.sleep(5)
    check("one triggered alert per run that returned rows", replay_sids <= audited,
          f"{len(replay_sids & audited)} of {len(replay_sids)} runs with rows fired an alert")
    listed = sp.call("GET", "/servicesNS/-/-/alerts/fired_alerts", {"count": 0})["entry"]
    listed = {e["name"] for e in listed if e["name"].startswith(f"{APP} - ")}
    want = {r["name"] for r in results.values() if r["runs_with_rows"]}
    dropped = sp.search(f"index=_audit action=alert_deleted earliest={int(t0)} | stats count")[0]["count"]
    check("Triggered Alerts lists every alert that fired", want <= listed,
          f"{len(listed)} listed, {len(want)} expected; {dropped} deleted by Splunk"
          + (f"; missing {', '.join(sorted(n.split(' ')[2] for n in want - listed))}" if want - listed else ""))

    # ---------------------------------------------------------------- 5. the real scheduler
    # the alerts' own hourly schedules (minutes spread over the hour) run while the test does
    deadline = time.time() + a.scheduler_wait
    while True:
        runs = sp.search(f"index=_internal sourcetype=scheduler app={APP} sid=scheduler__* earliest={int(t0) - 90} "
                         "| stats count by savedsearch_name status")
        names_run = {r["savedsearch_name"] for r in runs}
        if len(names_run) >= 2 or time.time() > deadline:
            break
        time.sleep(15)
    statuses = sorted({r["status"] for r in runs})
    # schedule_window = auto lets the scheduler defer runs, so how many fall inside the test varies
    check("the scheduler runs the alerts on their schedules", len(names_run) >= 2 and statuses == ["success"],
          f"{len(names_run)} alerts run by the scheduler, status {', '.join(statuses) or 'none'}: "
          + ", ".join(sorted(n.split(' ')[2] for n in names_run)))

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps({"checks": checks, "results": results}, indent=1))
    lines = ["# entraprint Splunk app: test results", "", f"App version {app.get('version')}, "
             f"{len(names)} alerts, {a.hours} hourly runs each.", "", "| check | result | detail |", "|---|---|---|"]
    lines += [f"| {n} | {'pass' if ok else '**FAIL**'} | {d} |" for n, ok, d in checks]
    lines += ["", "| alert | rows | runs that fired |", "|---|---|---|"]
    lines += [f"| {r['name']} | {len(r['rows'])} | {r['runs_with_rows']} |"
              for d, r in sorted(results.items()) if r["rows"]]
    (out / "APP_RESULTS.md").write_text("\n".join(lines) + "\n")
    failed = [n for n, ok, _ in checks if not ok]
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed -> {out}/APP_RESULTS.md")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
