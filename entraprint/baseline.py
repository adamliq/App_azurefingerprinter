"""Historical identity profiles used for the *Novelty* pillar.

Per identity we remember the IPs, networks (ASNs), countries, applications,
resources, clients, platforms, credentials and protocols it has signed in
with, the UTC hours it usually starts, and where it last signed in. Globally we
remember how many identities use each ASN, so that "the first identity in the
tenant to ever sign in from network X" can be detected.

Only *successful* sign-ins become history: failed attempts (a password spray,
a brute force) never make an attacker's network "normal" for the victim.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .aggregate import SessionAgg

_SETS = ("ips", "asns", "countries", "apps", "resources", "clients", "platforms", "cred_keys",
         "protocols", "hours", "access_paths", "ca_statuses", "report_only", "devices", "audits")
_MAX_SIDS = 200  # sign-in sessions remembered per identity (newest kept)


@dataclass
class IdentityProfile:
    sessions: int = 0
    ips: set[str] = field(default_factory=set)
    asns: set[str] = field(default_factory=set)
    countries: set[str] = field(default_factory=set)
    apps: set[str] = field(default_factory=set)          # app ids
    resources: set[str] = field(default_factory=set)     # resource ids
    clients: set[str] = field(default_factory=set)
    platforms: set[str] = field(default_factory=set)
    cred_keys: set[str] = field(default_factory=set)
    protocols: set[str] = field(default_factory=set)
    hours: set[str] = field(default_factory=set)         # UTC hour of session start, "00".."23"
    access_paths: set[str] = field(default_factory=set)  # crossTenantAccessType values used
    ca_statuses: set[str] = field(default_factory=set)   # conditionalAccessStatus of successful sign-ins
    report_only: set[str] = field(default_factory=set)   # report-only policies that hit this identity
    devices: set[str] = field(default_factory=set)       # device ids of successful sign-ins
    audits: set[str] = field(default_factory=set)        # AuditLogs activities (lower case) it performed
    sids: dict[str, list[str]] = field(default_factory=dict)  # sessionId -> ASNs it was used from
    first_seen: float = 0.0
    last_seen: float = 0.0
    max_events: int = 0                                  # most sign-ins in one session
    last_loc: dict | None = None


def start_hour(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H")


class ProfileStore:
    def __init__(self) -> None:
        self.identities: dict[str, IdentityProfile] = defaultdict(IdentityProfile)
        self.asn_identities: dict[str, set[str]] = defaultdict(set)  # asn -> identities
        self.app_identities: dict[str, set[str]] = defaultdict(set)  # app id -> identities (successful)
        self.window_start: float | None = None  # first session the store has seen
        from .keyvault import KvStore
        self.kv = KvStore()   # Key Vault history and the app id map (keyvault.py)
        # Key Vault tokens in the session vectors (fingerprint.py): on while a baseline is built;
        # off for a built or loaded baseline with no Key Vault history (its vectors have none)
        self.kv_vectors = True
        from .storage import StStore
        self.st = StStore()   # Azure Storage history (storage.py)
        self.st_vectors = True   # as kv_vectors, for Azure Storage tokens

    def established(self, ts: float, warmup_days: float) -> bool:
        """True once the store has `warmup_days` of history before `ts`. Until then, an identity or
        app that is new to the store most likely existed before the baseline window began."""
        return self.window_start is not None and ts - self.window_start >= warmup_days * 86400

    def update(self, agg: SessionAgg) -> None:
        if self.window_start is None or agg.start < self.window_start:
            self.window_start = agg.start
        if agg.kind in ("sp", "mi"):
            self.kv.learn_ids(agg)
        if getattr(agg, "kv", None):
            self.kv.update(agg)
        if getattr(agg, "st", None):
            self.st.update(agg)
        h = self.identities[agg.entity]
        h.sessions += 1
        h.first_seen = h.first_seen or agg.start
        h.last_seen = max(h.last_seen, agg.end)
        h.max_events = max(h.max_events, agg.events)
        h.audits.update(a["activity"].lower() for a in agg.audits)
        ok_edges = [e for e in agg.edges if e.successes]
        if not ok_edges:
            return
        h.hours.add(start_hour(min(e.first for e in ok_edges)))
        for e in ok_edges:
            h.ips.add(e.ip)
            if e.asn:
                h.asns.add(str(e.asn))
                self.asn_identities[str(e.asn)].add(agg.entity)
            if e.country:
                h.countries.add(e.country)
            h.apps.add(e.app_id)
            self.app_identities[e.app_id].add(agg.entity)
            h.resources.add(e.resource_id)
            h.clients.add(e.client)
        h.platforms.update(agg.ok_platforms)
        h.cred_keys.update(agg.ok_cred_keys)
        h.protocols.update(agg.ok_protocols)
        h.access_paths.update(agg.cross_tenant)
        h.ca_statuses.update(agg.ok_ca_status)
        h.report_only.update(agg.report_only)
        h.devices.update(agg.ok_devices)
        for sid, d in agg.sids.items():
            h.sids[sid] = sorted(set(h.sids.get(sid, [])) | set(d["asns"]))
            h.sids[sid] = h.sids.pop(sid)  # newest last
        while len(h.sids) > _MAX_SIDS:
            h.sids.pop(next(iter(h.sids)))
        if agg.last_loc and (h.last_loc is None or agg.last_loc["ts"] >= h.last_loc["ts"]):
            h.last_loc = agg.last_loc

    def get(self, entity: str) -> IdentityProfile | None:
        return self.identities.get(entity)

    def asn_popularity(self, asn: int | str, exclude: str | None = None) -> int:
        ids = self.asn_identities.get(str(asn))
        if not ids:
            return 0
        return len(ids) - (1 if exclude in ids else 0)

    def app_popularity(self, app_id: str, exclude: str | None = None) -> int:
        ids = self.app_identities.get(app_id)
        if not ids:
            return 0
        return len(ids) - (1 if exclude in ids else 0)

    # --- persistence ----------------------------------------------------------
    def save(self, path: Path) -> None:
        data = {
            "identities": {
                k: {**{f: sorted(getattr(v, f)) for f in _SETS},
                    "sessions": v.sessions, "first_seen": v.first_seen, "last_seen": v.last_seen, "max_events": v.max_events,
                    "last_loc": v.last_loc, "sids": v.sids}
                for k, v in self.identities.items()
            },
            "asn_identities": {k: sorted(v) for k, v in self.asn_identities.items()},
            "app_identities": {k: sorted(v) for k, v in self.app_identities.items()},
            "window_start": self.window_start,
        }
        if not self.kv.empty():
            data["kv"] = self.kv.to_dict()
        # set by build_baseline only (never by learning): a baseline built without Key Vault records
        # keeps vectors without Key Vault, and no usable Key Vault history, until it is rebuilt,
        # however many Key Vault sessions --learn folds into it (keyvault.history)
        data["kv_vectors"] = bool(self.kv_vectors)
        if not self.st.empty():   # a baseline without storage records saves exactly as before
            data["st"] = self.st.to_dict()
            data["st_vectors"] = bool(self.st_vectors)
        path.write_text(json.dumps(data))

    @classmethod
    def load(cls, path: Path) -> "ProfileStore":
        ps = cls()
        data = json.loads(path.read_text())
        for k, v in data["identities"].items():
            ps.identities[k] = IdentityProfile(
                sessions=v["sessions"], first_seen=v["first_seen"], last_seen=v["last_seen"], max_events=v.get("max_events", 0),
                last_loc=v.get("last_loc"), sids=v.get("sids", {}), **{f: set(v.get(f, [])) for f in _SETS})
        for k, v in data["asn_identities"].items():
            ps.asn_identities[k] = set(v)
        for k, v in data.get("app_identities", {}).items():
            ps.app_identities[k] = set(v)
        ps.window_start = data.get("window_start")
        from .keyvault import KvStore
        ps.kv = KvStore.from_dict(data.get("kv"))  # a baseline from before Key Vault support has none
        ps.kv_vectors = bool(data.get("kv_vectors", ps.kv.history))
        from .storage import StStore
        ps.st = StStore.from_dict(data.get("st"))  # a baseline from before Storage support has none
        ps.st_vectors = bool(data.get("st_vectors", ps.st.history))
        return ps
