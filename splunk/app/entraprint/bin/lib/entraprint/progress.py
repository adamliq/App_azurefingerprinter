"""Progress of a long engine run, as lines a reader can follow while it works.

The Splunk commands write them to stderr, which Splunk copies into the job's search.log as
the command runs; the page reads that log while it waits for the job (GET
search/jobs/<sid>/search.log) and shows the step, the count, the rate and the time left. One line:

    ENTRAPRINT_PROGRESS {"op": "build", "step": "fingerprint", "label": "Fingerprinting sessions",
                         "done": 300, "total": 710, "elapsed": 1.9, "steps": [["load", "Loading ...", 0.12], ...]}

``steps`` lists the steps finished so far with their seconds. The CLI and the tests use the
default (``silent(None)``), which writes nothing.
"""
from __future__ import annotations

import json
import sys
import time

TAG = "ENTRAPRINT_PROGRESS"


class Progress:
    """step(name, label, total) starts a step; tick(done) reports within it (at most every
    ``every`` seconds); finish() closes the last step. ``summary()`` is the timing of every step,
    for the command's result row."""

    def __init__(self, op: str, stream=None, every: float = 0.5):
        self.op, self.stream, self.every = op, stream, every
        self.t0 = time.time()
        self.steps: list[list] = []  # [name, label, seconds]
        self.cur: list | None = None  # [name, label, started, total]
        self.last = 0.0
        self.extra: dict = {}

    def _emit(self, done=None, force: bool = False) -> None:
        if self.stream is None or self.cur is None:
            return
        now = time.time()
        if not force and now - self.last < self.every:
            return
        self.last = now
        name, label, _, total = self.cur
        msg = {"op": self.op, "step": name, "label": label, "done": done, "total": total,
               "elapsed": round(now - self.t0, 2), "steps": self.steps, **self.extra}
        try:
            self.stream.write(f"{TAG} {json.dumps(msg, separators=(',', ':'))}\n")
            self.stream.flush()
        except (OSError, ValueError):  # a closed stderr must never stop the analysis
            self.stream = None

    def step(self, name: str, label: str, total: int | None = None) -> None:
        self._close()
        self.cur = [name, label, time.time(), total]
        self._emit(0 if total else None, force=True)

    def tick(self, done: int, total: int | None = None) -> None:
        if self.cur is not None and total is not None:
            self.cur[3] = total
        self._emit(done)

    def note(self, **kw) -> None:
        """Facts the reader may show next to the step (records read, sessions found)."""
        self.extra.update(kw)

    def _close(self) -> None:
        if self.cur is not None:
            self.steps.append([self.cur[0], self.cur[1], round(time.time() - self.cur[2], 3)])
            self.cur = None

    def finish(self) -> None:
        self._close()
        if self.stream is not None:
            self.cur = ["done", "Done", time.time(), None]
            self._emit(force=True)
            self.cur = None

    def summary(self) -> dict:
        """Seconds in all and per step, the step still open counted up to now."""
        now = time.time()
        steps = self.steps + ([[self.cur[0], self.cur[1], round(now - self.cur[2], 3)]] if self.cur else [])
        return {"seconds": round(now - self.t0, 2),
                "steps": [{"step": n, "label": lab, "seconds": s} for n, lab, s in steps]}


def silent(prog: "Progress | None") -> "Progress":
    """The progress to report to: the one given, or one that writes nothing."""
    return prog if prog is not None else Progress("none")


def stderr(op: str) -> Progress:
    return Progress(op, sys.stderr)
