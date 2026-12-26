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

Sources. Credential validation is spread thin on purpose: one attempt per account,
so no identity's session ever looks like an attack. Every sign-in that tells its
sender something about a credential (wrong password, password correct but blocked by
Conditional Access, MFA or an unknown client id, a bad client secret) is therefore
also put in a ``probe:AS<n>`` session for its source network, next to the sign-ins
for account names that don't exist. The identity keeps its own copy.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace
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
    kv: list = field(default_factory=list)  # parser.KvEvent of the session (Key Vault, Activity Log)
    # Azure Storage of the session: storage.StBucket (requests folded per caller and window) and
    # parser.StEvent (Activity Log changes)
    st: list = field(default_factory=list)

    @property
    def end(self) -> float:
        if self.st:
            return max(self.events[-1].ts if self.events else self.start, self.kv[-1].ts if self.kv else self.start,
                       max(getattr(x, "last", x.ts) for x in self.st))
        if self.kv:
            return max(self.events[-1].ts if self.events else self.start, self.kv[-1].ts)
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


def source_copy(s: SignIn) -> SignIn | None:
    """The copy of a credential-validating failure that goes into its source network's probe session."""
    if s.kind == "probe" or not s.validation:
        return None
    src = f"probe:AS{s.asn}" if s.asn else f"probe:{s.ip or '?'}"
    return replace(s, kind="probe", entity=src, display=f"Sign-in attempts from {src[6:]}",
                   target=s.entity if s.kind == "user" else s.display)


def sessionize(signins: Iterable[SignIn], cfg: Config, kv: Iterable | None = None,
               st: Iterable | None = None) -> list[Session]:
    """``kv``: resolved parser.KvEvents (keyvault.resolve_all); those without an entity are skipped.
    ``st``: resolved storage buckets and changes (storage.resolve_all), the same way."""
    by_entity: dict[str, list[SignIn]] = defaultdict(list)
    for s in signins:
        if _wanted(s.kind, cfg.kinds):
            by_entity[s.entity].append(s)
        c = source_copy(s) if cfg.sources else None
        if c is not None and _wanted("probe", cfg.kinds):
            by_entity[c.entity].append(c)
    kv_by: dict[str, list] = defaultdict(list)
    if kv is not None and getattr(cfg, "kv", True):
        for k in kv:
            if k.entity and _wanted(k.kind, cfg.kinds):
                kv_by[k.entity].append(k)

    st_by: dict[str, list] = defaultdict(list)
    if st is not None and getattr(cfg, "st", True):
        for x in st:
            if x.entity and _wanted("user" if x.kind in ("cred", "anon") else x.kind, cfg.kinds):
                st_by[x.entity].append(x)

    sessions: list[Session] = []
    order = list(by_entity) + [e for e in kv_by if e not in by_entity]
    if st_by:
        seen = set(order)
        order += [e for e in st_by if e not in seen]
    for entity in order:
        evs = by_entity.get(entity, [])
        evs.sort(key=lambda e: (e.ts, e.id))
        kvs = kv_by.get(entity)
        sts = st_by.get(entity)
        if sts:   # one timeline: sign-ins, then Key Vault events, then storage at equal times
            sts.sort(key=lambda e: (e.ts, e.id))
            kvs = sorted(kvs or [], key=lambda e: (e.ts, e.id))
            evs = sorted([(e.ts, 0, i, e) for i, e in enumerate(evs)] + [(e.ts, 1, i, e) for i, e in enumerate(kvs)]
                         + [(e.ts, 2, i, e) for i, e in enumerate(sts)], key=lambda x: x[:3])
            evs = [(x[3], x[1]) for x in evs]
        elif kvs:   # one timeline: sign-ins first at equal times, then Key Vault events
            kvs.sort(key=lambda e: (e.ts, e.id))
            evs = sorted([(e.ts, 0, i, e) for i, e in enumerate(evs)] + [(e.ts, 1, i, e) for i, e in enumerate(kvs)])
            evs = [(x[3], x[1] == 1) for x in evs]
        else:
            evs = [(e, False) for e in evs]
        cur: Session | None = None
        last_ts = 0.0
        for e, is_kv in evs:
            if (cur is None or e.ts - last_ts > cfg.idle_gap
                    or (cfg.max_session and e.ts - cur.start > cfg.max_session)):
                if cur is not None:
                    sessions.append(cur)
                cur = Session(entity=entity, start=e.ts)
            last_ts = e.ts
            if is_kv == 2:   # storage: a bucket's later requests keep the session alive
                last_ts = max(last_ts, getattr(e, "last", e.ts))
            if cfg.window and e.ts - cur.start > cfg.window:
                cur.truncated_events += 1
            elif is_kv == 2:
                cur.st.append(e)
            elif is_kv:
                cur.kv.append(e)
            else:
                cur.events.append(e)
        if cur is not None:
            sessions.append(cur)

    sessions = [s for s in sessions if len(s.events) + len(s.kv) + len(s.st) >= cfg.min_events]
    sessions.sort(key=lambda s: (s.start, s.entity))
    return sessions
