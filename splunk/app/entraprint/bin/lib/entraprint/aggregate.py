"""Session -> aggregates: the portable intermediate representation.

A session is reduced to one row per (IP, application, resource, client)
"edge" plus session-level context (platforms, credentials, protocols, risk,
travel). Everything the fingerprint needs is computed from this, so it can be
exported (``entraprint export``), reloaded, or produced by another system
(for example a KQL query in Log Analytics or Sentinel) without the raw logs.
"""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .config import (CA_BLOCK_CODES, CA_GAP_CLIENTS, DEV_TOOL_CLIENTS, DEVICE_REGISTRATION_RESOURCES,
                     MFA_FAILURE_CODES, MICROSOFT_TENANTS, Config, haversine_km)
from .cisa import add as cisa_add
from .parser import SignIn
from .sessionize import Session

SCHEMA_VERSION = 5
_RISK_ORDER = {"none": 0, "hidden": 0, "unknownFutureValue": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Edge:
    ip: str
    app_id: str
    app: str
    resource_id: str
    resource: str
    client: str
    asn: int = 0
    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    events: int = 0
    successes: int = 0
    failures: int = 0
    interrupts: int = 0
    interactive: int = 0
    first: float = 0.0
    last: float = 0.0
    iv_mean: float = 0.0
    iv_cv: float | None = None
    errors: dict[str, int] = field(default_factory=dict)  # error code -> count (non-zero codes)


@dataclass
class SessionAgg:
    session_id: str
    entity: str
    display: str
    kind: str
    start: float
    end: float
    events: int
    truncated: int
    edges: list[Edge] = field(default_factory=list)
    categories: dict[str, int] = field(default_factory=dict)
    platforms: dict[str, int] = field(default_factory=dict)       # os/client family (all sign-ins)
    devices: dict[str, int] = field(default_factory=dict)         # registered device ids
    unmanaged: int = 0         # successful user sign-ins from devices neither compliant nor managed
    cred_keys: dict[str, int] = field(default_factory=dict)       # SP credential key ids
    protocols: dict[str, int] = field(default_factory=dict)       # authenticationProtocol
    auth_requirements: dict[str, int] = field(default_factory=dict)  # successful sign-ins only
    mfa_methods: dict[str, int] = field(default_factory=dict)
    incoming_tokens: dict[str, int] = field(default_factory=dict)
    risk_level: str = "none"   # highest riskLevelDuringSignIn
    risk_events: list[str] = field(default_factory=list)
    ca_failures: int = 0       # conditionalAccessStatus=failure or a CA block code
    mfa_failures: int = 0
    resource_burst: int = 0    # max distinct resources within cfg.burst_window
    travel: dict | None = None  # fastest hop between two successful, geolocated sign-ins
    first_loc: dict | None = None
    last_loc: dict | None = None
    # what successful sign-ins used: only these become identity history
    ok_platforms: list[str] = field(default_factory=list)
    ok_asns: list[int] = field(default_factory=list)             # networks with a successful sign-in
    ok_cred_keys: list[str] = field(default_factory=list)
    ok_protocols: list[str] = field(default_factory=list)
    # per source IP, in order of first appearance: what an adaptive agent changes between attempts
    #   platforms: os/client families seen from this IP (users only)
    #   methods:   "client|protocol" sign-in methods tried, with "failed" ones listed separately
    #   success_after_failure: a sign-in succeeded after one from this IP had failed or been interrupted
    ip_detail: dict[str, dict] = field(default_factory=dict)
    # outside the tenant
    targets: dict[str, int] = field(default_factory=dict)        # probe: account names tried
    external_owner: str = ""   # workload identity whose app is registered in another (non-Microsoft) tenant
    guest_home: str = ""       # B2B guest: the home tenant
    cross_tenant: dict[str, int] = field(default_factory=dict)   # crossTenantAccessType other than none
    # Conditional Access
    ca_policies: dict[str, int] = field(default_factory=dict)    # enforced policies that failed
    report_only: dict[str, int] = field(default_factory=dict)    # report-only policies that would have hit
    ca_blocks: list[dict] = field(default_factory=list)          # distinct attempts CA refused: ip, try
    ca_evasions: list[dict] = field(default_factory=list)        # later successes that looked different
    ok_ca_status: list[str] = field(default_factory=list)        # conditionalAccessStatus of successes
    unenforced_apps: dict[str, int] = field(default_factory=dict)  # successes CA did not evaluate
    trusted_single_factor: list[str] = field(default_factory=list)  # IPs: password-only thanks to location
    gap_clients: list[str] = field(default_factory=list)         # CA_GAP_CLIENTS used from unmanaged devices
    mfa_skip_apps: dict[str, int] = field(default_factory=dict)  # password-only successes an MFA policy skipped
    # sources (probe sessions): what each account tried taught the sender
    outcomes: dict[str, str] = field(default_factory=dict)       # target -> correct | wrong | unknown
    app_targets: list[str] = field(default_factory=list)         # targets that are apps (client secrets)
    spoofed_apps: list[str] = field(default_factory=list)        # unknown client ids (700016 / no app name)
    tempo: int = 0                                                # most sign-ins within cfg.tempo_window
    # session and token lineage
    sids: dict[str, dict] = field(default_factory=dict)          # sessionId -> {"asns": [...], "uas": [...]}
    devcode_ips: list[str] = field(default_factory=list)         # IPs redeeming tokens from a device-code flow
    prt_devices: dict[str, list[str]] = field(default_factory=dict)  # device presenting a PRT -> its IPs
    ok_devices: list[str] = field(default_factory=list)
    devreg: list[str] = field(default_factory=list)              # "<resource> from <ip>": device registration
    dev_tools: dict[str, list[str]] = field(default_factory=dict)  # dev-tool client id -> protocols used
    agent_types: list[str] = field(default_factory=list)
    audits: list[dict] = field(default_factory=list)             # AuditLogs changes made by/after this session
    spray: dict = field(default_factory=dict)  # probe: one of many networks spraying a few accounts each
    changed_before: list[dict] = field(default_factory=list)     # changes made *to* this identity before it
    disabled_attempts: int = 0                                    # sign-ins refused: account disabled (50057)
    cisa: dict = field(default_factory=dict)  # CISA indicator ids of its sign-ins and audit events (cisa.add)
    # Key Vault requests and Activity Log changes of the session (keyvault.aggregate_kv); {} when none
    kv: dict = field(default_factory=dict)
    # Azure Storage requests (folded per caller and window) and changes of the session (storage.aggregate_st)
    st: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        if not d["kv"]:
            del d["kv"]   # a session without Key Vault events exports exactly as before
        if not d["st"]:
            del d["st"]   # ... and without storage events
        else:
            d["st"].pop("_rh", None)   # object hashes for cross-session coverage: working state only
        d["v"] = SCHEMA_VERSION
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "SessionAgg":
        d = dict(d)
        d.pop("v", None)
        d["edges"] = [Edge(**e) for e in d["edges"]]
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)


def max_distinct_in_window(times_keys: list[tuple[float, str]], window: float) -> int:
    """Sliding window: the largest number of distinct keys seen within `window` seconds."""
    best, lo = 0, 0
    counts: Counter[str] = Counter()
    for t, k in times_keys:
        counts[k] += 1
        while t - times_keys[lo][0] > window:
            ok = times_keys[lo][1]
            counts[ok] -= 1
            if counts[ok] == 0:
                del counts[ok]
            lo += 1
        best = max(best, len(counts))
    return best


def max_count_in_window(times: list[float], window: float) -> int:
    """The largest number of events within any `window` seconds (times sorted)."""
    best, lo = 0, 0
    for hi, t in enumerate(times):
        while t - times[lo] > window:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


def attach_audits(aggs: list[SessionAgg], audits, cfg: Config) -> None:
    """Give each AuditLogs change to the session of the identity that made it: the latest session
    that started before the change and ended at most cfg.audit_after before it."""
    by_entity: dict[str, list[SessionAgg]] = defaultdict(list)
    for a in aggs:
        by_entity[a.entity].append(a)
    for lst in by_entity.values():
        lst.sort(key=lambda a: a.start)
    for ev in audits:
        best = None
        for a in by_entity.get(ev.actor, ()):
            if a.start <= ev.ts <= a.end + cfg.audit_after:
                best = a
        if best is not None:
            best.audits.append(ev.to_dict())
            if getattr(ev, "cisa", "") and getattr(cfg, "cisa", True):
                cisa_add(best.cisa, ev.cisa, ev.ip, "audit")


def link_targets(aggs: list[SessionAgg], audits, cfg: Config) -> None:
    """Changes made *to* an identity (a password reset, a new secret, a role) join that identity's
    sessions that were running or began up to cfg.link_window after the change
    (catalogue.LINK_ACTIVITIES; the COR rows of the detection catalogue)."""
    from .catalogue import link_rule
    by_key: dict[str, list[SessionAgg]] = defaultdict(list)
    for a in aggs:
        if a.kind == "probe":
            continue
        by_key[a.entity].append(a)
        if a.kind == "sp" and a.display:
            by_key[f"app:{a.display.lower()}"].append(a)
    for ev in audits:
        ids = link_rule(ev.activity)
        if not ids or (ev.result and ev.result.lower() not in ("success", "0")):
            continue
        seen = set()
        for key in ev.target_keys:
            for a in by_key.get(key, ()):
                if a.entity == ev.actor or a.session_id in seen or not (a.end >= ev.ts and
                                                                        a.start <= ev.ts + cfg.link_window):
                    continue
                seen.add(a.session_id)
                a.changed_before.append({"ts": ev.ts, "activity": ev.activity, "actor": ev.actor_display or ev.actor,
                                         "ids": list(ids)})


def _probe_asn(entity: str) -> int | None:
    return int(entity[8:]) if entity.startswith("probe:AS") and entity[8:].isdigit() else None


def _ok_pairs(aggs: list[SessionAgg]) -> set[tuple[str, int]]:
    return {(a.entity, asn) for a in aggs if a.kind == "user" for asn in a.ok_asns}


def drop_typos(aggs: list[SessionAgg], cfg: Config) -> list[SessionAgg]:
    """Source sessions that hold nothing but users' own typos: wrong passwords for at most
    cfg.spray_max_accounts accounts, each of which then signed in from that same network. The
    user's session already has the failure; as a source of attack it is noise."""
    ok = _ok_pairs(aggs)
    out = []
    for a in aggs:
        asn = _probe_asn(a.entity)
        if (asn is not None and a.outcomes and len(a.outcomes) <= cfg.spray_max_accounts
                and all(v == "wrong" and (t, asn) in ok for t, v in a.outcomes.items())):
            continue
        out.append(a)
    return out


def mark_spray(aggs: list[SessionAgg], cfg: Config) -> None:
    """Low-and-slow spraying through residential proxies (CovertNetwork-1658, "7777"): every network
    tries a wrong password for one or two accounts, so nothing stands out per network. Across the
    tenant it does: a stray source tries only wrong passwords, for at most cfg.spray_max_accounts
    real accounts, none of which then signs in from that network (a user's own typo is followed by
    their success from the same network). cfg.spray_sources stray sources with different accounts
    within cfg.spray_window are a distributed spray; each source session is marked."""
    if not cfg.spray_sources:
        return
    ok = _ok_pairs(aggs)
    stray = []
    for a in aggs:
        asn = _probe_asn(a.entity)
        if asn is None or not a.outcomes or len(a.outcomes) > cfg.spray_max_accounts:
            continue
        if all(v == "wrong" for v in a.outcomes.values()) and not any((t, asn) in ok for t in a.outcomes):
            stray.append(a)
    stray.sort(key=lambda a: a.start)
    for i, a in enumerate(stray):
        near = [b for b in stray if abs(b.start - a.start) <= cfg.spray_window]
        accounts = {t for b in near for t in b.outcomes}
        if len(near) >= cfg.spray_sources and len(accounts) >= cfg.spray_sources:
            a.spray = {"sources": len(near), "accounts": len(accounts),
                       "networks": sorted(b.entity[6:] for b in near)}


def _loc(e: SignIn) -> dict:
    return {"ts": e.ts, "lat": e.lat, "lon": e.lon, "country": e.country, "city": e.city, "ip": e.ip}


def fastest_hop(locs: list[dict], min_km: float) -> dict | None:
    """The fastest move between consecutive geolocated sign-ins that are >= min_km apart.

    Time differences are floored at 60 s so that two near-simultaneous sign-ins
    (IPv4 and IPv6 of one device, say) don't produce infinite speeds."""
    best = None
    for a, b in zip(locs, locs[1:]):
        km = haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
        if km < min_km:
            continue
        minutes = max(b["ts"] - a["ts"], 60.0) / 60.0
        kmh = km / (minutes / 60.0)
        if best is None or kmh > best["kmh"]:
            best = {"km": round(km), "kmh": round(kmh), "minutes": round(minutes, 1),
                    "from": f"{a['city'] or '?'}, {a['country'] or '?'} ({a['ip']})",
                    "to": f"{b['city'] or '?'}, {b['country'] or '?'} ({b['ip']})",
                    "at": datetime.fromtimestamp(b["ts"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    return best


def aggregate(s: Session, cfg: Config) -> SessionAgg:
    edges: dict[tuple[str, str, str, str], Edge] = {}
    times: dict[tuple[str, str, str, str], list[float]] = defaultdict(list)
    cats, plats, devs, creds, protos, reqs, mfas, toks = (Counter() for _ in range(8))
    risk, risk_events, ca_fail, mfa_fail, unmanaged, disabled = "none", set(), 0, 0, 0, 0
    locs: list[dict] = []
    ok_plats, ok_creds, ok_protos, ok_asns = set(), set(), set(), set()
    ip_detail: dict[str, dict] = {}
    targets, xt = Counter(), Counter()
    external_owner = guest_home = ""
    ca_pols, ro_pols, unenforced = Counter(), Counter(), Counter()
    ca_blocks: list[dict] = []
    ca_evasions: list[dict] = []
    ok_ca, trusted_sf, gap = set(), [], set()
    mfa_skip = Counter()
    outcomes: dict[str, str] = {}
    app_targets: list[str] = []
    spoofed: list[str] = []
    sids: dict[str, dict] = {}
    devcode, okdev, devreg = [], set(), []
    prts: dict[str, list[str]] = {}
    dev_tools: dict[str, set] = {}
    agents = set()
    rank = {"correct": 3, "wrong": 2, "unknown": 1, "": 0}
    # a session of Key Vault events only (a cached token, no sign-in in the window) takes its
    # identity's name and kind from them
    first = s.events[0] if s.events else s.kv[0] if s.kv else s.st[0]
    for e in s.events:
        k = (e.ip, e.app_id, e.resource_id, e.client)
        ed = edges.get(k)
        if ed is None:
            ed = edges[k] = Edge(e.ip, e.app_id, e.app, e.resource_id, e.resource, e.client, e.asn,
                                 e.country, e.city, e.lat, e.lon, first=e.ts, last=e.ts)
        ed.events += 1
        ed.successes += e.success
        ed.failures += e.failed
        ed.interrupts += e.interrupted
        ed.interactive += e.interactive
        ed.first, ed.last = min(ed.first, e.ts), max(ed.last, e.ts)
        if e.error_code:
            ed.errors[str(e.error_code)] = ed.errors.get(str(e.error_code), 0) + 1
        times[k].append(e.ts)

        cats[e.category] += 1
        if e.target:
            targets[e.target] += 1
        if e.app_owner_tenant and e.tenant and e.app_owner_tenant != e.tenant \
                and e.app_owner_tenant not in MICROSOFT_TENANTS:
            external_owner = e.app_owner_tenant
        if e.kind == "user" and (e.user_type == "Guest" or (e.home_tenant and e.tenant and e.home_tenant != e.tenant)):
            guest_home = e.home_tenant or "?"
        if e.cross_tenant and e.cross_tenant != "none":
            xt[e.cross_tenant] += 1
        d = ip_detail.setdefault(e.ip, {"platforms": [], "methods": [], "failed": [],
                                        "success_after_failure": False, "_bad": False})
        if e.kind in ("user", "probe") and e.platform not in d["platforms"]:
            d["platforms"].append(e.platform)
        method = f"{e.client or '?'}|{e.protocol if e.protocol and e.protocol != 'none' else 'standard'}"
        if method not in d["methods"]:
            d["methods"].append(method)
        if not e.success:
            if method not in d["failed"]:
                d["failed"].append(method)
            d["_bad"] = True
        elif d["_bad"]:
            d["success_after_failure"] = True
        if e.kind in ("user", "probe"):
            plats[e.platform] += 1
            if e.device_id:
                devs[e.device_id] += 1
            if e.success and not e.compliant and not e.managed:
                unmanaged += 1
        if e.cred_key:
            creds[e.cred_key] += 1
        if e.protocol and e.protocol != "none":
            protos[e.protocol] += 1
        if e.success:
            if e.kind == "user":
                ok_plats.add(e.platform)
                if e.asn:
                    ok_asns.add(e.asn)
            if e.cred_key:
                ok_creds.add(e.cred_key)
            if e.protocol and e.protocol != "none":
                ok_protos.add(e.protocol)
            if e.auth_requirement:
                reqs[e.auth_requirement] += 1
            if e.mfa_method:
                mfas[e.mfa_method] += 1
        if e.incoming_token and e.incoming_token != "none":
            toks[e.incoming_token] += 1
        if _RISK_ORDER.get(e.risk_level, 0) > _RISK_ORDER.get(risk, 0):
            risk = e.risk_level
        risk_events.update(e.risk_events)
        person_like = e.kind in ("user", "probe")
        # users: app and platform (what CA conditions on); workload identities: resource and credential
        attempt = (f"{e.app or e.app_id} on {e.platform}" if person_like
                   else f"{e.resource or e.resource_id} via {e.client or '?'}")
        if e.ca_status == "failure" or e.error_code in CA_BLOCK_CODES:
            ca_fail += 1
            ca_pols.update(e.ca_failed or (f"error {e.error_code}",))
            if not any(b["ip"] == e.ip and b["try"] == attempt for b in ca_blocks):
                ca_blocks.append({"ip": e.ip, "asn": e.asn, "try": attempt, "ts": e.ts})
        elif e.success and ca_blocks:
            # Got in after Conditional Access refused this identity: what changed?
            if (not any(b["try"] == attempt and b["ip"] == e.ip for b in ca_blocks)
                    and not any(v["try"] == attempt and v["ip"] == e.ip for v in ca_evasions)):
                ca_evasions.append({"ip": e.ip, "asn": e.asn, "try": attempt, "ts": e.ts,
                                    "same_ip": any(b["ip"] == e.ip for b in ca_blocks)})
        if e.kind == "probe" and e.target:
            if e.client in ("clientSecret", "clientAssertion", "federatedIdentityCredential") \
                    and e.target not in app_targets:
                app_targets.append(e.target)
            v = e.validation
            if rank[v] > rank[outcomes.get(e.target, "")]:
                outcomes[e.target] = v
        # client ids the tenant doesn't know: 700016, or an app id Entra couldn't name
        if (e.error_code == 700016 or (e.app_id and e.app == e.app_id)) and e.failed and e.app_id not in spoofed:
            spoofed.append(e.app_id)
        if e.agent_type:
            agents.add(e.agent_type)
        if e.kind == "user":
            if e.app_id in DEV_TOOL_CLIENTS:
                dev_tools.setdefault(e.app_id, set()).add(e.protocol if e.protocol not in ("", "none") else "standard")
            if not e.failed:
                if e.sid:
                    d2 = sids.setdefault(e.sid, {"asns": [], "uas": []})
                    if e.asn and str(e.asn) not in d2["asns"]:
                        d2["asns"].append(str(e.asn))
                    if e.platform not in d2["uas"]:
                        d2["uas"].append(e.platform)
                if e.transfer == "deviceCodeFlow" and not e.interactive and e.ip not in devcode:
                    devcode.append(e.ip)
                if e.incoming_token == "primaryRefreshToken" and e.device_id:
                    ips = prts.setdefault(e.device_id, [])
                    if e.ip not in ips:
                        ips.append(e.ip)
        if e.success:
            if e.device_id:
                okdev.add(e.device_id)
            if e.resource_id in DEVICE_REGISTRATION_RESOURCES:
                x = f"{DEVICE_REGISTRATION_RESOURCES[e.resource_id]} from {e.ip}"
                if x not in devreg:
                    devreg.append(x)
            if (e.kind == "user" and e.mfa_skipped and e.interactive
                    and e.auth_requirement == "singleFactorAuthentication"):
                mfa_skip[e.app or e.app_id] += 1
                ok_ca.add("mfaSkipped")
            ro_pols.update(e.ca_report_only)
            if e.kind == "user":
                if e.ca_status:
                    ok_ca.add(e.ca_status)
                if e.ca_status == "notApplied":
                    unenforced[e.app or e.app_id] += 1
                if (e.trusted_location and e.interactive and e.auth_requirement == "singleFactorAuthentication"
                        and e.ip not in trusted_sf):
                    trusted_sf.append(e.ip)
                if e.app_id in CA_GAP_CLIENTS and ((not e.compliant and not e.managed)
                                                   or e.protocol in ("ropc", "deviceCode")):
                    gap.add(e.app_id)
        if e.error_code == 50057:
            disabled += 1
        if e.error_code in MFA_FAILURE_CODES:
            mfa_fail += 1
        if e.success and e.lat is not None and e.lon is not None:
            locs.append(_loc(e))

    for k, ed in edges.items():
        ts = times[k]
        if len(ts) >= 2:
            iv = [b - a for a, b in zip(ts, ts[1:])]
            ed.iv_mean = statistics.fmean(iv)
            ed.iv_cv = statistics.pstdev(iv) / ed.iv_mean if ed.iv_mean > 0 else None

    # Office clients burst silent token refreshes at start-up; people don't submit credentials at that pace.
    tempo = max_count_in_window([e.ts for e in s.events if e.interactive or e.failed], cfg.tempo_window)
    burst = max_distinct_in_window([(e.ts, e.resource_id or e.resource) for e in s.events if not e.failed],
                                   cfg.burst_window)
    ordered = sorted(edges.values(), key=lambda x: (x.first, x.ip, x.app_id, x.resource_id, x.client))
    return SessionAgg(
        session_id=s.session_id, entity=s.entity, display=first.display, kind=first.kind,
        start=s.start, end=s.end, events=len(s.events), truncated=s.truncated_events, edges=ordered,
        categories=dict(sorted(cats.items())), platforms=dict(sorted(plats.items())),
        devices=dict(sorted(devs.items())), unmanaged=unmanaged, cred_keys=dict(sorted(creds.items())),
        protocols=dict(sorted(protos.items())), auth_requirements=dict(sorted(reqs.items())),
        mfa_methods=dict(sorted(mfas.items())), incoming_tokens=dict(sorted(toks.items())),
        risk_level=risk, risk_events=sorted(risk_events), ca_failures=ca_fail, mfa_failures=mfa_fail,
        disabled_attempts=disabled,
        resource_burst=burst, travel=fastest_hop(locs, cfg.travel_min_km),
        first_loc=locs[0] if locs else None, last_loc=locs[-1] if locs else None,
        ok_platforms=sorted(ok_plats), ok_asns=sorted(ok_asns), ok_cred_keys=sorted(ok_creds), ok_protocols=sorted(ok_protos),
        ip_detail={ip: {k: v for k, v in d.items() if k != "_bad"} for ip, d in sorted(ip_detail.items())},
        targets=dict(sorted(targets.items())), external_owner=external_owner, guest_home=guest_home,
        cross_tenant=dict(sorted(xt.items())),
        ca_policies=dict(sorted(ca_pols.items())), report_only=dict(sorted(ro_pols.items())),
        ca_blocks=ca_blocks, ca_evasions=ca_evasions, ok_ca_status=sorted(ok_ca),
        unenforced_apps=dict(sorted(unenforced.items())), trusted_single_factor=trusted_sf,
        gap_clients=sorted(gap), mfa_skip_apps=dict(sorted(mfa_skip.items())),
        outcomes=dict(sorted(outcomes.items())), app_targets=sorted(app_targets), spoofed_apps=spoofed, tempo=tempo,
        sids=dict(sorted(sids.items())), devcode_ips=devcode, prt_devices=prts, ok_devices=sorted(okdev),
        devreg=devreg, dev_tools={k: sorted(v) for k, v in sorted(dev_tools.items())},
        agent_types=sorted(agents), cisa=_cisa_raw(s.events, cfg),
        kv=_kv_agg(s, cfg),
        st=_st_agg(s, cfg),
    )


def _st_agg(s: Session, cfg: Config) -> dict:
    if not getattr(s, "st", None) or not getattr(cfg, "st", True):
        return {}
    from .storage import aggregate_st
    return aggregate_st(s.st, cfg)


def _kv_agg(s: Session, cfg: Config) -> dict:
    if not getattr(s, "kv", None) or not getattr(cfg, "kv", True):
        return {}
    from .keyvault import aggregate_kv
    return aggregate_kv(s.kv, cfg)


def _cisa_raw(events, cfg: Config) -> dict:
    """The session's CISA summary from its sign-ins' indicator ids (cisa.add); {} when matching
    is off (Config.cisa) or nothing matched."""
    raw: dict = {}
    if getattr(cfg, "cisa", True):
        for e in events:
            c = getattr(e, "cisa", "")    # sign-ins parsed before the field existed have none
            if c:
                cisa_add(raw, c, e.ip, "signin")
    return raw
