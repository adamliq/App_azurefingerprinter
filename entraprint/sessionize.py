"""Turn a flat sign-in stream into per-identity activity sessions.

A session starts when an identity (user, service principal or managed
identity) signs in after ``idle_gap`` seconds without sign-ins, or when the
current session is older than ``max_session`` (always-on service principals
would otherwise form one endless session).

Unlike fortiprint, the whole session is analysed by default (``window=0``).
Sign-ins are about a hundred times sparser than firewall flows, and a stolen
token or session cookie is usually replayed *during* the victim's working
day, not at its start: cutting the session after its first minutes would
throw the attacker's sign-ins away. ``--window`` restores the PLoB behaviour.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

from .config import Config
from .parser import SignIn


@dataclass
class Session:
    entity: str
    start: float
    events: list[SignIn] = field(default_factory=list)
    truncated_events: int = 0  # sign-ins after the analysis window (counted, not analysed)

    @property
    def end(self) -> float:
        return self.events[-1].ts if self.events else self.start

    @property
    def session_id(self) -> str:
        t = datetime.fromtimestamp(self.start, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"{self.entity}@{t}"


def _wanted(kind: str, kinds: str) -> bool:
    if kinds == "all":
        return True
    if kinds == "sp":
        return kind in ("sp", "mi")
    return kind in ("user", "probe")  # kinds == "user"


def sessionize(signins: Iterable[SignIn], cfg: Config) -> list[Session]:
    by_entity: dict[str, list[SignIn]] = defaultdict(list)
    for s in signins:
        if _wanted(s.kind, cfg.kinds):
            by_entity[s.entity].append(s)

    sessions: list[Session] = []
    for entity, evs in by_entity.items():
        evs.sort(key=lambda e: (e.ts, e.id))
        cur: Session | None = None
        last_ts = 0.0
        for e in evs:
            if (cur is None or e.ts - last_ts > cfg.idle_gap
                    or (cfg.max_session and e.ts - cur.start > cfg.max_session)):
                if cur is not None:
                    sessions.append(cur)
                cur = Session(entity=entity, start=e.ts)
            last_ts = e.ts
            if cfg.window and e.ts - cur.start > cfg.window:
                cur.truncated_events += 1
            else:
                cur.events.append(e)
        if cur is not None:
            sessions.append(cur)

    sessions = [s for s in sessions if len(s.events) >= cfg.min_events]
    sessions.sort(key=lambda s: (s.start, s.entity))
    return sessions
