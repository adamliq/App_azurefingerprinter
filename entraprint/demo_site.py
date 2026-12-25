"""A static demo of the entraprint page, for GitHub Pages: `entraprint demo-site --out docs`.

The page is the Splunk app's (splunk/ui/dist/entraprint.js). In Splunk it runs the engine through
search commands; here there is no Splunk, so the engine runs once, now, on the synthetic tenant
(`entraprint synth`), and its answers are written to demo/data.json in the shape the commands
return. The page reads that file and answers the rest itself (session detail, query by example,
graph, embedding map). Nothing is built or detected in the browser.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from .enrich import Context, finish
from .config import Config
from .engine import Records, State, build_baseline, detect, tune
from .ipscan import scan as ip_scan
from .parser import iter_records
from .synth import generate
from .uidata import state_info, state_sessions, state_tune, ui_rows

DEMO_SCANS = 6  # IP scans precomputed for the demo (the riskiest Threat IPs rows)
UI_DIST = Path(__file__).resolve().parents[1] / "splunk" / "ui" / "dist"

INDEX = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>entraprint demo: behaviour fingerprinting for Microsoft Entra ID</title>
<meta name="description" content="The entraprint Splunk app's page on a synthetic Entra ID tenant: anomalous sign-in sessions, their triage, an identity graph and an embedding map.">
<style>html,body{margin:0;background:#f7f7f7}@media (prefers-color-scheme:dark){html,body{background:#141414}}</style>
<script>window.ENTRAPRINT_DEMO = "demo/data.json";</script>
</head>
<body>
<div id="entraprint-root"></div>
<noscript>The entraprint demo needs JavaScript.</noscript>
<script src="demo/entraprint.js"></script>
</body>
</html>
"""


def demo_data(seed: int = 7) -> dict:
    """Build a baseline from the synthetic tenant's first days and detect on its last day."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        base_file, live_file = generate(tmp / "logs", seed=seed)
        cfg = Config()
        base = Records()
        base.add(iter_records([base_file]))
        state = build_baseline(base.aggs(cfg), cfg)
        state.cfg.outlier_threshold = tune(state)["suggested_outlier_threshold"]
        d = tmp / "state" / "default"
        state.save(d)
        state = State.load(d)

        live = Records()
        live.add(iter_records([live_file]))
        aggs = live.aggs(state.cfg)
        report = finish(detect(aggs, state, detail=True), Context(state.cfg, state, aggs, live.signins, live.audits))
        rows = [json.loads(r["json"]) for r in ui_rows(report, live, 0, "default")]
        # the IP scans of the riskiest Threat IPs rows, so "Scan this IP" works in the demo
        scans = {}
        for r in report["blocks"]["ips"]["rows"][:DEMO_SCANS]:
            sc = ip_scan(aggs, live.signins, r["ip"], state)["scan"]
            scans[r["ip"]] = {**sc, "baseline": "default", "records": live.records, "skipped": 0,
                              "source": {"kind": "demo"}}
        info = state_info("default", d, state)
        sessions = list(state_sessions(state, text=True))
        tuned = state_tune(state)

    # fixed times, so the same seed gives the same file
    end = max(a.end for a in aggs)
    rows[0]["at"] = end
    info.update({"path": "$SPLUNK_HOME/var/lib/entraprint/default", "built": info["to"]})
    tuned["at"] = end
    return {
        "about": {"seed": seed, "tenant": "synthetic (entraprint synth)", "records": {"baseline": base.records, "live": live.records}},
        "run": rows, "ipscans": scans, "info": info, "sessions": sessions, "tune": tuned,
        "list": [{"baseline": "default", "sessions": info["sessions"], "identities": info["identities"], "_time": info["built"]}],
    }


def write_demo_site(out_dir, seed: int = 7) -> Path:
    """Write index.html, demo/entraprint.js, demo/data.json and the notices into out_dir."""
    js = UI_DIST / "entraprint.js"
    if not js.is_file():
        raise FileNotFoundError(f"{js} is missing: build the page with `npm ci && npm run build` in splunk/ui")
    out = Path(out_dir)
    (out / "demo").mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(INDEX, encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")  # serve the files as they are
    shutil.copyfile(js, out / "demo" / "entraprint.js")
    shutil.copyfile(UI_DIST / "THIRD-PARTY-NOTICES.txt", out / "demo" / "THIRD-PARTY-NOTICES.txt")
    data = demo_data(seed)
    (out / "demo" / "data.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    return out / "index.html"
