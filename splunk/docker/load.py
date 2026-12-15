#!/usr/bin/env python3
"""Send Entra ID records to Splunk's HTTP Event Collector, one record per event.

    python3 splunk/docker/load.py demo/baseline.jsonl demo/live.jsonl

Input lines are Event Hub message bodies ({"records": [...]}) or single records, as
`entraprint synth` and `entraprint consume` write them. By default every timestamp is
shifted so the newest record lands five minutes ago: the generated searches look back
from "now", so a demo tenant generated on another day still falls inside their windows.
Pass --no-shift to keep the original times.

Standard library only. The container's HEC certificate is self-signed, so TLS
verification is off for localhost only.
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import time
import urllib.request
from datetime import datetime, timezone


def _ts(value: str) -> float:
    t = value.rstrip("Z").replace("+00:00", "")
    if "." in t:
        head, frac = t.split(".", 1)
        t = head + "." + frac[:6]
    return datetime.fromisoformat(t).replace(tzinfo=timezone.utc).timestamp()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


def records(paths):
    for path in paths:
        with open(path) as fh:
            for line in fh:
                if line.strip():
                    body = json.loads(line)
                    yield from body.get("records", [body])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--hec", default="https://localhost:8088/services/collector/event")
    ap.add_argument("--token", default=os.environ.get("SPLUNK_HEC_TOKEN", "00000000-0000-0000-0000-000000000001"))
    ap.add_argument("--index", default="azure")
    ap.add_argument("--sourcetype", default="mscs:azure:eventhub")
    ap.add_argument("--no-shift", action="store_true", help="keep the records' own timestamps")
    a = ap.parse_args()

    recs = list(records(a.logs))
    shift = 0.0 if a.no_shift else (time.time() - 300) - max(_ts(r["time"]) for r in recs)
    ctx = ssl._create_unverified_context() if "localhost" in a.hec or "127.0.0.1" in a.hec else None
    batch: list[str] = []
    sent = 0

    def flush() -> None:
        nonlocal batch, sent
        if batch:
            req = urllib.request.Request(a.hec, "\n".join(batch).encode(), {"Authorization": "Splunk " + a.token})
            with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
                if resp.status != 200:
                    raise SystemExit(f"HEC refused the batch: {resp.status} {resp.read()[:300]!r}")
            sent += len(batch)
            batch = []

    for r in recs:
        ts = _ts(r["time"]) + shift
        if shift:
            r["time"] = _iso(ts)
            props = r.get("properties") or {}
            for key in ("createdDateTime", "activityDateTime"):
                if isinstance(props.get(key), str):
                    try:
                        props[key] = _iso(_ts(props[key]) + shift)
                    except ValueError:
                        pass
        batch.append(json.dumps({"time": round(ts, 3), "index": a.index, "sourcetype": a.sourcetype,
                                 "source": "entraprint", "host": "eventhub", "event": r}))
        if len(batch) >= 500:
            flush()
    flush()
    print(f"sent {sent} records to index={a.index} sourcetype={a.sourcetype} (times shifted {shift / 3600:+.2f} h)")


if __name__ == "__main__":
    main()
