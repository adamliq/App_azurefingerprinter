"""Report steps that run after detection, in one place for every path that makes a report.

``finish(report, ctx)`` replaces a bare ``analyse_all(report, ...)``: it runs the PRE steps (they
may add signals, patterns or anomaly fields the analyst reads), the analyst, then the POST steps
(they read the verdicts). The CLI's detect, ``entraprintdetect``, ``entraprintstate
action=detect``, the IP scan and ``entraprint demo-site`` all call it, so a step registered here
reaches every one of them.

A step is ``fn(report, ctx) -> None``. It changes ``report`` in place:

* report-level results go in ``report["blocks"][<name>]`` (JSON-ready). ``uidata.ui_rows`` sends
  each block to the page as a row ``session_id="_x:<name>"``; the page's run has them as
  ``run.x[<name>]``;
* per-session results go on the entries of ``report["results"]`` (when the report has them,
  i.e. ``detect(detail=True)``), or on ``report["anomalies"]`` entries with the key added to
  ``uidata.ANOMALY_UI_KEYS`` so the page receives it.

Register a step with ``@step("pre"|"post", "<name>")`` in its own module and add the module to
``STEP_MODULES`` below (the order there is the order the steps run in).
"""
from __future__ import annotations

import importlib
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Callable

from .analyst import analyse_all
from .config import Config

PRE: list[tuple[str, Callable]] = []
POST: list[tuple[str, Callable]] = []

# Modules whose @step functions run, in this order. One module per line.
STEP_MODULES: tuple[str, ...] = (
    "patternrun",      # known-pattern library (PRE: the analyst reads the top attack pattern)
    "cisa_report",
    "ipstats",
    "kvreport",        # Azure Key Vault: per vault / principal, silence, probing, Activity Log changes (POST)
    "streport",        # Azure Storage: per account / credential, silence, anonymous access, changes (POST)
    "lookup",
    "escontext",
    "campaigns",       # campaigns and the audit-log kill chain (POST: reads the verdicts)
    "classify",        # two-axis classification (POST: reads the verdicts)
    "archetypes",      # emerging / vanished / drifting behaviour kinds (POST: reads anomalies and patterns)
)


@dataclass
class Context:
    """What a step may read. Fields a path does not have are empty / None."""
    cfg: Config
    state: Any = None              # engine.State, or None (an IP scan without a baseline)
    aggs: list = field(default_factory=list)      # the SessionAggs that were detected
    signins: list = field(default_factory=list)   # parser.SignIn of the analysed records
    audits: list = field(default_factory=list)    # parser.AuditEvent of the analysed records
    prog: Any = None               # progress.Progress or None
    mode: str = "full"             # "full" (a whole window) | "ipscan" (sessions from one IP)
    target: dict | None = None     # mode "ipscan": {"ip": label, "cidrs": [...]} (target.Target)
    learn: bool = False            # the run folds clean sessions into the baseline
    data: dict = field(default_factory=dict)      # scratch space shared between steps
    kv: list = field(default_factory=list)        # parser.KvEvent of the analysed records (callers resolved)
    kv_stats: dict = field(default_factory=dict)  # Key Vault parse counters (engine.Records.kv_stats)
    st: Any = None                 # storage.StRun of the analysed records (engine.Records.st), or None

    @property
    def kv_context(self) -> list:
        """Key Vault context records (parser.KvContext: Defender alerts, Service Health, Resource Health,
        Policy) of the analysed records, kept in kv_stats: context only, never a session's activity."""
        from .parser import kv_context
        return kv_context(self.kv_stats)


def step(stage: str, name: str):
    if stage not in ("pre", "post"):
        raise ValueError(stage)

    def deco(fn):
        (PRE if stage == "pre" else POST).append((name, fn))
        return fn
    return deco


_loaded = False


def _load() -> None:
    global _loaded
    if not _loaded:
        _loaded = True
        for m in STEP_MODULES:
            importlib.import_module(f"{__package__}.{m}")
        # run in STEP_MODULES order, not import order: a module imported early (by a caller or a
        # test) registers its step first, which must not change what the steps see
        rank = {f"{__package__}.{m}": i for i, m in enumerate(STEP_MODULES)}
        for lst in (PRE, POST):
            lst.sort(key=lambda t: rank.get(t[1].__module__, len(rank)))


def finish(report: dict, ctx: Context, analyst: str = "heuristic", model: str | None = None) -> dict:
    _load()
    report.setdefault("blocks", {})
    for name, fn in PRE:
        _run(name, fn, report, ctx)
    report = analyse_all(report, analyst, model)
    report.setdefault("blocks", {})
    for name, fn in POST:
        _run(name, fn, report, ctx)
    return report


def _run(name: str, fn: Callable, report: dict, ctx: Context) -> None:
    """One step, isolated: a step that fails (a malformed record it did not expect) loses its own
    block, recorded in ``blocks["step_errors"]`` and on stderr (Splunk's search.log), and the run,
    the alert or the page's Analyse goes on without it. ENTRAPRINT_STRICT_STEPS=1 re-raises (the
    tests)."""
    try:
        fn(report, ctx)
    except Exception as e:  # noqa: BLE001 - any step bug must not fail the whole run
        if os.environ.get("ENTRAPRINT_STRICT_STEPS") == "1":
            raise
        report["blocks"].pop(name, None)
        err = {"step": name, "error": f"{type(e).__name__}: {e}"[:500]}
        report["blocks"].setdefault("step_errors", []).append(err)
        try:
            sys.stderr.write(f"entraprint: the {name} step failed and was skipped: {err['error']}\n")
        except (OSError, ValueError):
            pass
