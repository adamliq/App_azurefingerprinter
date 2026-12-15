#!/usr/bin/env python3
"""Replay every generated search the way Splunk's scheduler would run it.

    python3 splunk/docker/replay.py --spl splunk/spl --hours 25 --out results

Each search runs once per hour over the last --hours hours. The search job's `now`
is set to that hour, which moves both `earliest=`/`latest=` and eval's now(), so a
day of data is searched exactly as 25 hourly runs would have searched it. Rows are
de-duplicated across runs. Splunk errors and warnings are collected per search.

Writes results.json (every row) and RESULTS.md (a summary). Exits 1 if any search
returns an error. Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import glob
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# fields whose values name who or what a row is about (not its victims)
NAME_FIELDS = ("user", "actor", "sp", "src_ip", "key")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--spl", default="splunk/spl", help="directory of generated .spl files")
    ap.add_argument("--out", default="results")
    ap.add_argument("--hours", type=int, default=25)
    ap.add_argument("--id", action="append", help="only these detection ids")
    ap.add_argument("--url", default="https://localhost:8089")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=os.environ.get("SPLUNK_PASSWORD", "Entraprint-test-1"))
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()

    auth = "Basic " + base64.b64encode(f"{a.user}:{a.password}".encode()).decode()
    ctx = ssl._create_unverified_context() if "localhost" in a.url or "127.0.0.1" in a.url else None
    end = int(time.time()) // 3600 * 3600 + 3600
    nows = [end - 3600 * h for h in range(a.hours - 1, -1, -1)]

    def run(spl: str, now: int):
        query = spl if spl.lstrip().startswith("|") else "search " + spl
        # a oneshot job, not /export: export answers a fatally failed search with an empty 200
        data = urllib.parse.urlencode({"search": query, "output_mode": "json", "now": now,
                                       "exec_mode": "oneshot", "count": 0}).encode()
        req = urllib.request.Request(a.url + "/services/search/jobs", data, {"Authorization": auth})
        rows, msgs = [], []
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=600) as resp:
                body = resp.read()
            d = json.loads(body) if body.strip() else {}
            rows = d.get("results", [])
            msgs = [f"{m['type']}: {m['text']}" for m in d.get("messages") or []
                    if m.get("type") in ("ERROR", "FATAL", "WARN")]
        except urllib.error.HTTPError as e:
            msgs.append(f"ERROR: HTTP {e.code} {e.read().decode(errors='replace')[:500]}")
        return rows, msgs

    def detection(path: str):
        did = Path(path).stem
        spl = Path(path).read_text()
        rows, errors, t0 = {}, set(), time.time()
        for now in nows:
            got, msgs = run(spl, now)
            errors.update(msgs)
            for row in got:
                row = {k: v for k, v in row.items() if not k.startswith("_")}
                rows.setdefault(json.dumps(row, sort_keys=True), None)
        title = spl.splitlines()[0].strip("` ").split(" | ")[0]
        return did, {"title": title, "rows": [json.loads(k) for k in rows], "errors": sorted(errors),
                     "seconds": round(time.time() - t0, 1)}

    paths = sorted(glob.glob(os.path.join(a.spl, "*.spl")))
    if a.id:
        paths = [p for p in paths if Path(p).stem in set(a.id)]
    with ThreadPoolExecutor(a.workers) as ex:
        results = dict(ex.map(detection, paths))

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps({"hours": a.hours, "results": results}, indent=1))
    (out / "RESULTS.md").write_text(summary(results, a.hours))
    errored = [d for d, r in results.items() if any(e.startswith(("ERROR", "FATAL")) for e in r["errors"])]
    warned = [d for d, r in results.items() if r["errors"] and d not in errored]
    fired = [d for d, r in results.items() if r["rows"]]
    print(f"{len(results)} searches x {a.hours} hourly runs: {len(fired)} returned rows, "
          f"{len(errored)} errors, {len(warned)} warnings -> {out}/RESULTS.md")
    raise SystemExit(1 if errored else 0)


def names(row: dict) -> list[str]:
    out = []
    for k in NAME_FIELDS:
        v = row.get(k)
        for x in v if isinstance(v, list) else [v] if v else []:
            if k == "key" and re.fullmatch(r"AS\d+", x) is None and not x.startswith("distributed"):
                continue
            out.append(x)
    return out


def summary(results: dict, hours: int) -> str:
    lines = [f"# Replay results ({hours} hourly runs per search)", "",
             "| id | detection | rows | names (first five) | errors / warnings |", "|---|---|---|---|---|"]
    for did, r in sorted(results.items()):
        who = sorted({n for row in r["rows"] for n in names(row)})
        lines.append(f"| {did} | {r['title'].removeprefix(did).strip()} | {len(r['rows'])} | "
                     f"{', '.join(who[:5])}{' …' if len(who) > 5 else ''} | {'; '.join(r['errors'])[:200]} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
