"""Signal-amplified identity-session fingerprints.

The lesson from PLoB: a plain summary of activity makes a malicious session
look like any other session that uses the same common apps. So we first
compute *Key Signals* along three pillars and put them at the front of the
fingerprint (and give them heavy weight in the token vector):

* Novelty   - countries, networks (ASNs), IPs, apps, resources, clients,
              platforms and credentials this identity has never used;
              networks no other identity in the tenant uses; hosting networks.
* Pace      - impossible travel; token bursts across many resources;
              brute-force failure bursts; MFA fatigue; cycling through sign-in
              methods after a refusal (adaptive agents).
* Structure - legacy authentication, device-code / ROPC flows, Entra ID
              Protection risk, scripted clients,
              a client switching mid-session (user-agent spoofing), high
              failure ratios, IP churn.
* Conditional Access - refusals; getting in after a refusal by changing the
              platform, client or network (policy gap hunting); sign-ins no
              policy evaluated; compliance-gap clients; report-only policies
              that would have hit; MFA skipped thanks to a trusted location.
* Sources   - credential checks from one network across many accounts (one
              attempt each), spoofed client ids, machine tempo.
* Lineage   - one sign-in session used from two networks; device-code tokens
              redeemed elsewhere; device registration; a new device's PRT;
              Microsoft developer clients a user never used; AuditLogs changes
              the identity never made before.

Fingerprints are computed from ``SessionAgg`` aggregates only, and every
ordering is explicit, so they are reproducible from exported aggregates.
"""
from __future__ import annotations

import math
from collections import defaultdict
import ipaddress
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .aggregate import SessionAgg, aggregate, fastest_hop
from .baseline import ProfileStore, start_hour
from .cisa import signal_args as cisa_signal_args, view as cisa_view
from .catalogue import BULK_ACTIVITIES, CREDENTIAL_LINKS, audit_rule, is_pim_activation, role_ids
from .config import (CA_GAP_CLIENTS, DEV_TOOL_CLIENTS, ERROR_NAMES, SELF_SERVICE_AUDIT, HOSTING_ASNS, LEGACY_CLIENTS, RISKY_PROTOCOLS, SENSITIVE_RESOURCES,
                     Config, is_scripted)
from .sessionize import Session

SEVERITY_WEIGHT = {1: 2.0, 2: 4.0, 3: 6.0}
_RISK_SEV = {"low": 1, "medium": 2, "high": 3}
KIND_NAMES = {"user": "User", "sp": "Service principal", "mi": "Managed identity", "probe": "Probe",
              "cred": "Storage credential", "anon": "Anonymous storage access"}


@dataclass
class Signal:
    pillar: str     # novelty | pace | structure
    kind: str       # machine-readable, e.g. impossible_travel
    severity: int   # 1 (weak) .. 3 (strong)
    text: str       # human-readable, goes into the fingerprint
    details: list[str] = field(default_factory=list)  # display only
    tags: list[str] = field(default_factory=list)     # become embedding tokens
    refs: list[str] = field(default_factory=list)     # detection-catalogue ids beyond catalogue.SIGNAL_IDS


@dataclass
class Fingerprint:
    session_id: str
    entity: str
    display: str
    kind: str
    start: float
    end: float
    features: dict
    signals: list[Signal]
    text: str
    tokens: dict[str, float]   # weighted tokens for the local hashing embedder

    def to_dict(self) -> dict:
        return asdict(self)


def _bucket(x: float) -> str:
    """log2 bucket so counts compare loosely (12 and 14 match, 12 and 200 do not)."""
    if x <= 0:
        return "0"
    return str(int(math.log2(x + 1)))


def _threat_hits(ips, entries) -> list[str]:
    nets = []
    for x in entries:
        try:
            nets.append(ipaddress.ip_network(x.strip(), strict=False))
        except ValueError:
            continue
    out = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if any(a.version == nt.version and a in nt for nt in nets):
            out.append(ip)
    return sorted(out)


def _short_list(items, n=5) -> str:
    items = list(items)
    s = ", ".join(items[:n])
    return s + (f" (+{len(items) - n} more)" if len(items) > n else "")


def _asn_name(asn: int | str, hosting: dict[int, str]) -> str:
    a = int(asn) if str(asn).isdigit() else 0
    if not a:
        return "AS?"
    return f"AS{a} {hosting[a]}" if a in hosting else f"AS{a}"


def _hour_is_new(hour: str, known: set[str]) -> bool:
    h = int(hour)
    return not any(f"{(h + d) % 24:02d}" in known for d in (-1, 0, 1))


def build_fingerprint(s: Session, profiles: ProfileStore, cfg: Config) -> Fingerprint:
    return fingerprint_agg(aggregate(s, cfg), profiles, cfg)


def _weak_cisa(sig) -> bool:
    """A weak cisa_ioc signal: shown to the analyst, kept out of the fingerprint (text and tokens)."""
    return sig.kind == "cisa_ioc" and sig.severity < 2


def fingerprint_agg(agg: SessionAgg, profiles: ProfileStore, cfg: Config) -> Fingerprint:
    edges = agg.edges
    n = agg.events
    prof = profiles.get(agg.entity)
    has_history = prof is not None and prof.sessions >= cfg.min_history
    is_user = agg.kind == "user"
    person = agg.kind in ("user", "probe")  # signs in as a person would (or pretends to)
    established = profiles.established(agg.start, cfg.warmup_days)
    hosting = {**HOSTING_ASNS, **{int(a): "hosting (configured)" for a in cfg.hosting_asns}}

    # --------------------------------------------------------------- features
    app_count: dict[str, int] = defaultdict(int)
    res_count: dict[str, int] = defaultdict(int)
    client_count: dict[str, int] = defaultdict(int)
    country_ok: dict[str, bool] = defaultdict(bool)
    asn_ok: dict[str, bool] = defaultdict(bool)
    ip_ok: dict[str, bool] = defaultdict(bool)
    app_name: dict[str, str] = {}
    res_name: dict[str, str] = {}
    errors: dict[str, int] = defaultdict(int)
    for e in edges:
        app_count[e.app_id] += e.events
        res_count[e.resource_id] += e.events
        client_count[e.client] += e.events
        app_name[e.app_id] = e.app or e.app_id
        res_name[e.resource_id] = e.resource or e.resource_id
        for code, c in e.errors.items():
            errors[code] += c
    for e in edges:
        ok = e.successes > 0
        if e.country:
            country_ok[e.country] |= ok
        asn_ok[str(e.asn)] |= ok
        ip_ok[e.ip] |= ok
    successes = sum(e.successes for e in edges)
    failures = sum(e.failures for e in edges)
    interrupts = sum(e.interrupts for e in edges)
    interactive = sum(e.interactive for e in edges)
    ok_ips = sorted(ip for ip, ok in ip_ok.items() if ok)
    top_apps = sorted(app_count.items(), key=lambda kv: (-kv[1], kv[0]))
    top_res = sorted(res_count.items(), key=lambda kv: (-kv[1], kv[0]))
    top_clients = sorted(client_count.items(), key=lambda kv: (-kv[1], kv[0]))
    countries = sorted(country_ok)
    asns = sorted(asn_ok, key=lambda a: int(a) if a.isdigit() else 0)

    features = {
        "sign_ins": n,
        "sign_ins_after_window": agg.truncated,
        "successes": successes,
        "failures": failures,
        "interrupts": interrupts,
        "interactive": interactive,
        "failure_ratio": round(failures / n, 3) if n else 0.0,
        "distinct_ips": len(ip_ok),
        "distinct_asns": len(asn_ok),
        "countries": countries,
        "distinct_apps": len(app_count),
        "distinct_resources": len(res_count),
        "max_resources_per_burst": agg.resource_burst,
        "duration_s": round(agg.end - agg.start, 1),
        "top_apps": [[app_name[a], c] for a, c in top_apps[:8]],
        "top_resources": [[res_name[r], c] for r, c in top_res[:8]],
        "clients": [list(kv) for kv in top_clients],
        "platforms": agg.platforms,
        "auth_requirements": agg.auth_requirements,
        "risk_level": agg.risk_level,
        "error_codes": dict(sorted(errors.items())),
        "identity_history_sessions": prof.sessions if prof else 0,
        "guest_home": agg.guest_home,
        "external_owner": agg.external_owner,
        "account_names_tried": len(agg.targets),
        "unknown_account_names": sum(v == "unknown" for v in agg.outcomes.values()),
        "accounts_tested": sum(v in ("correct", "wrong") for v in agg.outcomes.values()),
        "passwords_confirmed": sum(v == "correct" for v in agg.outcomes.values()),
        "max_sign_ins_per_window": agg.tempo,
        "agent_types": agg.agent_types,
        "changes": [a["activity"] for a in agg.audits],
    }

    signals: list[Signal] = []

    # ------------------------------------------------------------ NOVELTY
    if agg.kind == "probe":
        pass  # not an account: it has no history of its own (failed attempts are never learned)
    elif not has_history:
        signals.append(Signal("novelty", "new_identity", 1,
                              f"Identity has little or no history ({features['identity_history_sessions']} prior sessions)"))
    else:
        new_c = [c for c in countries if c not in prof.countries]
        if new_c:
            ok = any(country_ok[c] for c in new_c)
            signals.append(Signal("novelty", "novel_country", 3 if ok else 2,
                                  f"First sign-in{'' if ok else ' attempt'} from countries: {_short_list(new_c)}"
                                  + ("" if ok else " (failed attempts only)"), new_c, new_c))
        new_a = [a for a in asns if a != "0" and a not in prof.asns]  # 0: ASN not in the log
        if new_a:
            names = [_asn_name(a, hosting) for a in new_a]
            signals.append(Signal("novelty", "novel_network", 2,
                                  f"Networks new for this identity: {_short_list(names, 4)}", names,
                                  [f"AS{a}" for a in new_a]))
        new_ips = [ip for ip in sorted(ip_ok) if ip not in prof.ips]
        if new_ips and not is_user:
            signals.append(Signal("novelty", "novel_ip", 2,
                                  f"Service principal used from new IPs: {_short_list(new_ips, 4)}", new_ips))
        elif new_ips and is_user and not new_a:
            signals.append(Signal("novelty", "novel_ip", 1,
                                  f"New IPs on known networks: {len(new_ips)}", new_ips))
        new_apps = [a for a, _ in top_apps if a not in prof.apps]
        if new_apps:
            names = sorted(app_name[a] for a in new_apps)
            signals.append(Signal("novelty", "novel_app", 2,
                                  f"Applications new for this identity: {_short_list(names, 4)}", names, names))
        new_res = [r for r, _ in top_res if r not in prof.resources]
        if new_res:
            names = sorted(res_name[r] for r in new_res)
            sev = 3 if any(r in SENSITIVE_RESOURCES for r in new_res) else 2
            signals.append(Signal("novelty", "novel_resource", sev,
                                  f"Resources new for this identity: {_short_list(names, 4)}", names, names))
        new_cl = [c for c, _ in top_clients if c and c not in prof.clients]
        if new_cl:
            signals.append(Signal("novelty", "novel_client", 2,
                                  f"Client types new for this identity: {_short_list(new_cl)}", new_cl, new_cl))
        if is_user:
            new_p = [p for p in agg.platforms if p not in prof.platforms]
            if new_p:
                signals.append(Signal("novelty", "novel_platform", 1,
                                      f"New device platform/client: {_short_list(new_p, 3)}", new_p))
        new_k = [k for k in agg.cred_keys if k not in prof.cred_keys]
        if new_k:
            signals.append(Signal("novelty", "novel_credential", 3,
                                  f"Credential never used before by this identity: {_short_list(new_k, 2)}", new_k))
        hour = start_hour(agg.start)
        if prof.hours and _hour_is_new(hour, prof.hours):
            signals.append(Signal("novelty", "unusual_hour", 1,
                                  f"Activity started at {hour}:00 UTC, outside this identity's usual hours"))

    rare = [a for a in asns if a != "0"
            and profiles.asn_popularity(a, exclude=agg.entity) < cfg.rare_asn_max_identities
            and not (prof is not None and a in prof.asns)]
    if rare:
        # A user's home ISP is often unique in the tenant: weak on its own unless it is a hosting network.
        names = [_asn_name(a, hosting) for a in rare]
        sev = 2 if not is_user or any(int(a) in hosting for a in rare if a.isdigit()) else 1
        signals.append(Signal("novelty", "rare_network", sev,
                              f"Networks no other identity in the baseline uses: {_short_list(names, 4)}",
                              names, [f"AS{a}" for a in rare]))
    if has_history and is_user and agg.cross_tenant:
        new_xt = [x for x in agg.cross_tenant if x not in prof.access_paths]
        if new_xt:
            signals.append(Signal("novelty", "novel_access_path", 2,
                                  f"Cross-tenant access type new for this identity: {_short_list(new_xt)}",
                                  new_xt, new_xt))
    if is_user and established:
        # An app nobody in the tenant has used before: consent phishing ("AI notetaker", "PDF
        # assistant") starts with one user signing in to an app registered in the attacker's tenant.
        tenant_new = sorted(app_name[a] for a, _ in top_apps
                            if profiles.app_popularity(a, exclude=agg.entity) == 0
                            and not (prof is not None and a in prof.apps))
        if tenant_new:
            signals.append(Signal("novelty", "rare_app", 2,
                                  f"Applications no other identity in the tenant has used: {_short_list(tenant_new, 3)}",
                                  tenant_new))
    if agg.external_owner and prof is None and established:
        res_names = [res_name[r] for r, _ in top_res]
        signals.append(Signal("structure", "external_app", 3,
                              f"First sign-in of an application registered in another tenant "
                              f"({agg.external_owner}), to {_short_list(res_names, 3)}: a new consent?",
                              [agg.external_owner], ["external_app"]))
    if person:
        hosted = [a for a in asns if a.isdigit() and int(a) in hosting
                  and not (prof is not None and a in prof.asns)]
        if hosted:
            names = sorted({hosting[int(a)] for a in hosted})
            signals.append(Signal("novelty", "hosting_network", 2,
                                  f"{'Sign-in attempts' if agg.kind == 'probe' else 'User sign-ins'} from "
                                  f"hosting/VPS networks: {_short_list(names, 4)}", names, names))

    # --------------------------------------------------------------- PACE
    hop = agg.travel
    if prof is not None and prof.last_loc and agg.first_loc and agg.first_loc["ts"] > prof.last_loc["ts"]:
        prior = fastest_hop([prof.last_loc, agg.first_loc], cfg.travel_min_km)
        if prior and (hop is None or prior["kmh"] > hop["kmh"]):
            hop = prior
    if hop and hop["kmh"] >= cfg.travel_kmh:
        signals.append(Signal("pace", "impossible_travel", 3,
                              f"Impossible travel: {hop['from']} to {hop['to']}, {hop['km']} km in "
                              f"{hop['minutes']:.0f} min ({hop['kmh']} km/h)", [hop["from"], hop["to"]]))
    if agg.resource_burst >= cfg.resource_burst:
        signals.append(Signal("pace", "resource_burst", 2,
                              f"Token burst: {agg.resource_burst} distinct resources within "
                              f"{cfg.burst_window:.0f}s"))
    if failures >= cfg.failure_burst:
        f_ips = sorted({e.ip for e in edges if e.failures})
        signals.append(Signal("pace", "failure_burst", 3,
                              f"Failed sign-in burst: {failures} failures from {len(f_ips)} IPs", f_ips))
    unknown = [t for t, v in agg.outcomes.items() if v == "unknown"]
    if agg.kind == "probe" and len(unknown) >= cfg.enum_names:
        signals.append(Signal("pace", "user_enumeration", 3 if len(unknown) >= 4 * cfg.enum_names else 2,
                              f"Sign-in attempts for {len(unknown)} account names that don't exist in the tenant "
                              f"(e.g. {_short_list(unknown, 3)})", unknown))
    tested = [t for t, v in agg.outcomes.items() if v in ("correct", "wrong")]
    confirmed = [t for t, v in agg.outcomes.items() if v == "correct"]
    apps_tested = [t for t in tested if t in agg.app_targets]
    if agg.kind == "probe" and (len(tested) >= cfg.validation_accounts or (confirmed and len(tested) >= 2)
                                or len(apps_tested) >= cfg.validation_apps):
        # Spread thin on purpose (one attempt per account), invisible per identity: one network, many
        # accounts. A refusal by CA, MFA or an unknown client id comes *after* the password check.
        signals.append(Signal("pace", "credential_validation",
                              3 if confirmed or len(tested) >= 4 * cfg.validation_accounts else 2,
                              f"Credentials tested against {len(tested)} accounts from one network"
                              + (f" ({len(apps_tested)} of them apps, with client secrets: "
                                 f"{_short_list(apps_tested, 3)})" if apps_tested else "")
                              + (f"; the password was right for {len(confirmed)} ({_short_list(confirmed, 3)}), "
                                 f"stopped only by MFA, Conditional Access or the client id" if confirmed else ""),
                              tested, ["confirmed"] if confirmed else []))
    if agg.kind == "probe" and agg.spray:
        sp = agg.spray
        signals.append(Signal("pace", "distributed_spray", 3,
                              f"One of {sp['sources']} networks that each tried a wrong password for one or two "
                              f"accounts within {cfg.spray_window / 3600:.0f}h ({sp['accounts']} accounts in all, "
                              f"none signing in from that network): a spray spread over residential proxies",
                              sp["networks"], ["distributed"]))
    if len(agg.spoofed_apps) >= cfg.spoofed_client_ids:
        signals.append(Signal("structure", "client_id_spoofing", 3,
                              f"{len(agg.spoofed_apps)} client ids the tenant doesn't know (unnamed, or 700016): random "
                              f"app ids to test passwords past app-scoped Conditional Access", agg.spoofed_apps))
    if person and agg.tempo >= cfg.tempo_events:
        signals.append(Signal("pace", "machine_tempo", 2,
                              f"{agg.tempo} sign-ins within {cfg.tempo_window:.0f}s: machine speed"))
    if agg.mfa_failures >= cfg.mfa_failures:
        signals.append(Signal("pace", "mfa_fatigue", 3,
                              f"Repeated MFA denials/failures: {agg.mfa_failures}"))
    # Adaptive agents (ARTEX and similar) retry a refused sign-in with another method from the same
    # place: ROPC, then legacy protocols, then device code or a stolen refresh token. People retry
    # the same method. Only IPs new for this identity count.
    known_ips = prof.ips if prof is not None else set()
    cycling = [(ip, d) for ip, d in agg.ip_detail.items()
               if ip not in known_ips and d["failed"] and len(d["methods"]) >= cfg.cycling_methods]
    if cycling:
        ip, d = max(cycling, key=lambda x: (len(x[1]["methods"]), x[0]))
        won = any(d2["success_after_failure"] for _, d2 in cycling)
        tried = [m.replace("|standard", "").replace("|", " via ") + (" (refused)" if m in d["failed"] else "")
                 for m in d["methods"]]
        signals.append(Signal("pace", "auth_cycling", 3 if won else 2,
                              f"Sign-in method cycling from {ip}: {len(d['methods'])} methods tried "
                              f"({_short_list(tried, 4)})" + (", then one succeeded" if won else ""),
                              [x[0] for x in cycling], sorted({m.split("|")[1] for _, d2 in cycling
                                                               for m in d2["methods"]})))

    # ---------------------------------------------------------- STRUCTURE
    legacy = sorted({e.client for e in edges if e.client in LEGACY_CLIENTS})
    if legacy:
        ok = any(e.successes for e in edges if e.client in LEGACY_CLIENTS)
        signals.append(Signal("structure", "legacy_auth", 3 if ok else 2,
                              f"Legacy authentication{'' if ok else ' attempts'}: {_short_list(legacy)}",
                              legacy, legacy))
    risky = sorted(p for p in agg.protocols if p in RISKY_PROTOCOLS)
    if risky:
        signals.append(Signal("structure", "risky_protocol", max(RISKY_PROTOCOLS[p] for p in risky),
                              f"Phishable/legacy token flows: {', '.join(f'{p} x{agg.protocols[p]}' for p in risky)}",
                              risky, risky))
    rsev = _RISK_SEV.get(agg.risk_level, 1 if agg.risk_events else 0)
    if rsev:
        signals.append(Signal("structure", "risky_sign_in", rsev,
                              f"Entra ID Protection risk {agg.risk_level}"
                              + (f": {_short_list(agg.risk_events, 4)}" if agg.risk_events else ""),
                              agg.risk_events, agg.risk_events))
    # ---------------------------------------------------- CONDITIONAL ACCESS
    if agg.ca_failures:
        pols = list(agg.ca_policies)
        signals.append(Signal("structure", "ca_failure", 2,
                              f"Conditional Access blocked {agg.ca_failures} sign-ins"
                              + (f" ({_short_list(pols, 3)})" if pols else ""), pols, pols))
    # Gap hunting: after a refusal, an attacker (or an agent) changes the platform, user agent,
    # client app, resource or network until a combination no policy covers gets through.
    # People retry from where they are; only successes from places new to the identity count.
    evasions = [v for v in agg.ca_evasions if v["ip"] not in known_ips]
    if evasions:
        v = evasions[0]
        b = next((b for b in agg.ca_blocks if b["ip"] == v["ip"]), agg.ca_blocks[-1])
        how = (f"{b['try']} refused, then {v['try']} got in from the same IP {v['ip']}" if v["same_ip"]
               else f"{b['try']} refused from {b['ip']}, then {v['try']} got in from {v['ip']}")
        signals.append(Signal("structure", "ca_evasion", 3,
                              f"Got past Conditional Access by changing the sign-in: {how}"
                              + (f" (+{len(evasions) - 1} more)" if len(evasions) > 1 else ""),
                              [f"{x['ip']}: {x['try']}" for x in evasions],
                              ["same_ip" if v["same_ip"] else "new_ip"]))
    elif len(agg.ca_blocks) >= cfg.ca_probe_attempts:
        tries = [b["try"] for b in agg.ca_blocks]
        signals.append(Signal("structure", "ca_probing", 2,
                              f"Conditional Access refused {len(tries)} different sign-in combinations "
                              f"(policy gap hunting?): {_short_list(tries, 3)}", tries))
    skipped = []
    if has_history and is_user and "success" in prof.ca_statuses:
        if "notApplied" not in prof.ca_statuses:
            skipped += list(agg.unenforced_apps)
        if "mfaSkipped" not in prof.ca_statuses:  # Elastic's rule: password only, an MFA policy notApplied
            skipped += [a for a in agg.mfa_skip_apps if a not in skipped]
    if skipped:
        apps = skipped
        signals.append(Signal("structure", "ca_not_applied", 2,
                              f"Signed in without any Conditional Access policy applying, which this identity "
                              f"never did before: {_short_list(apps, 3)}", apps, apps))
    if is_user and agg.gap_clients:
        new_gap = [g for g in agg.gap_clients if prof is None or g not in prof.apps]
        if new_gap:
            names = [CA_GAP_CLIENTS[g] for g in new_gap]
            signals.append(Signal("structure", "ca_gap_client", 3,
                                  f"First sign-in to {_short_list(names)} from an unmanaged device "
                                  f"(device-compliance bypass / device registration for a PRT)", names, names))
    new_ro = [r for r in agg.report_only if prof is None or r not in prof.report_only]
    if new_ro and (prof is not None and prof.sessions >= cfg.min_history):
        # Corroboration, not evidence of its own: a report-only location or MFA policy mostly restates
        # what novel_country or trusted_location_mfa_skip already say. Weak, so a traveller stays benign-ish.
        signals.append(Signal("structure", "ca_report_only", 1,
                              f"Report-only Conditional Access policies would have stopped this: "
                              f"{_short_list(new_ro, 3)}", new_ro, new_ro))
    # ------------------------------------------------- SESSION AND TOKEN LINEAGE
    if is_user and prof is not None:
        # One sign-in session (sessionId) used from a network this identity never used, next to the
        # networks it normally comes from: a stolen session cookie or refresh token being replayed.
        multi = []
        for sid, d in agg.sids.items():
            nets = set(d["asns"]) | set(prof.sids.get(sid, []))
            new = [a for a in d["asns"] if a not in prof.asns]
            if len(nets) >= 2 and new:
                multi.append((sid, sorted(nets, key=int), new, d["uas"]))
        if multi:
            sid, nets, new, uas = multi[0]
            hosted = any(int(a) in hosting for a in new)
            fams = {u.split("/", 1)[1] for u in uas}
            signals.append(Signal("structure", "session_multi_network", 3 if hosted or len(fams) > 1 or
                                  any(is_scripted(f) for f in fams) else 2,
                                  f"One sign-in session used from {len(nets)} networks "
                                  f"({', '.join(_asn_name(a, hosting) for a in nets)}), "
                                  f"{_short_list([_asn_name(a, hosting) for a in new], 2)} new for this identity: "
                                  f"session or token replay", [m[0] for m in multi]))
    if is_user:
        dc_new = [ip for ip in agg.devcode_ips if ip not in known_ips]
        if dc_new:
            signals.append(Signal("structure", "device_code_lineage", 3,
                                  f"Tokens from a device-code sign-in redeemed from {_short_list(dc_new, 3)}, "
                                  f"an IP this identity never used (device-code phishing)", dc_new))
        if agg.devreg and (prof is None or any(x.rsplit(" from ", 1)[1] not in prof.ips for x in agg.devreg)):
            signals.append(Signal("structure", "device_registration", 3,
                                  f"Token for device registration: {_short_list(agg.devreg, 2)}. A registered "
                                  f"device gets a Primary Refresh Token that survives session revocation",
                                  agg.devreg))
        # A new laptop's PRT from the office is a new laptop; from a network the user never used it is not.
        new_prt = [d for d, ips in agg.prt_devices.items() if (prof is None or d not in prof.devices)
                   and any(ip not in known_ips for ip in ips)]
        if new_prt:
            signals.append(Signal("structure", "new_device_prt", 3,
                                  f"Primary Refresh Token presented by a device never seen for this identity: "
                                  f"{_short_list(new_prt, 2)}", new_prt))
        tools = [t for t in agg.dev_tools if prof is None or t not in prof.apps]
        if tools and (has_history or any(p in ("ropc", "deviceCode") for t in tools for p in agg.dev_tools[t])):
            names = [DEV_TOOL_CLIENTS[t] for t in tools]
            flows = sorted({p for t in tools for p in agg.dev_tools[t]} - {"standard"})
            signals.append(Signal("novelty", "dev_tool_client", 3 if flows else 2,
                                  f"Admin/developer tools this user never used: {_short_list(names, 3)}"
                                  + (f" (via {', '.join(flows)})" if flows else ""), names, names))
    if agg.audits:
        new_acts, weaker, by_act = [], [], defaultdict(set)
        for a in agg.audits:
            act = a["activity"].lower()
            routine = prof is not None and act in prof.audits
            rule = audit_rule(act)
            sev, ids = rule if rule else (0, ())
            if act.startswith("add member to role") and not is_pim_activation(act):
                ids = role_ids(a["targets"]) or ids
            if sev and act.startswith(SELF_SERVICE_AUDIT) and a.get("ip") in known_ips:
                sev = 1  # a new device or authenticator, set up from where this person always works
            if sev and not routine:
                new_acts.append((sev, a["activity"], act, ids, a["targets"]))
            # what modifiedProperties show got weaker: reported even for an actor who makes this kind
            # of change routinely (one step weaker then), because the change itself is the risk
            for f in a.get("findings", ()):
                weaker.append((max(1, f["sev"] - (1 if routine else 0)), f["text"], tuple(f["ids"])))
            for k in BULK_ACTIVITIES:
                if act.startswith(k):
                    by_act[k].update(a["targets"])
        if new_acts:
            grouped: dict[str, list] = {}
            for sev, name, act, ids, tg in new_acts:  # one entry per activity, its targets merged
                g = grouped.setdefault(name, [0, set(), []])
                g[0] = max(g[0], sev)
                g[1].update(ids)
                g[2] += [x for x in tg if x not in g[2]]
            texts = [f"{k} ({_short_list(v[2], 2)})" if v[2] else k for k, v in grouped.items()]
            signals.append(Signal("structure", "risky_change", max(v[0] for v in grouped.values()),
                                  f"Changes this identity never made before: {_short_list(texts, 3)}",
                                  texts, sorted({x[2] for x in new_acts}),
                                  sorted({i for v in grouped.values() for i in v[1]})))
        if weaker:
            signals.append(Signal("structure", "config_weakening", max(x[0] for x in weaker),
                                  f"Security settings weakened: {_short_list([x[1] for x in weaker], 3)}",
                                  [x[1] for x in weaker], ["weakened"], sorted({i for x in weaker for i in x[2]})))
        for k, tg in by_act.items():
            if len(tg) >= cfg.bulk_changes:
                signals.append(Signal("pace", "bulk_change", 3,
                                      f"{k.capitalize()}: {len(tg)} accounts in one session ({_short_list(sorted(tg), 3)})",
                                      sorted(tg), [k.replace(" ", "_")], [BULK_ACTIVITIES[k]]))
    if is_user and has_history:
        t_new = [ip for ip in agg.trusted_single_factor if ip not in prof.ips]
        if t_new:
            signals.append(Signal("structure", "trusted_location_mfa_skip", 2,
                                  f"Password-only sign-in allowed because the IP is in a trusted location, from "
                                  f"an IP this identity never used: {_short_list(t_new, 3)}", t_new))
    if person:
        scripted = sorted(p for p in agg.platforms if is_scripted(p.split("/", 1)[1]))
        if scripted:
            signals.append(Signal("structure", "scripted_client", 2,
                                  f"User sign-ins from scripted HTTP clients: {_short_list(scripted, 3)}",
                                  scripted, [p.split("/", 1)[1] for p in scripted]))
        # Faking a browser user agent after scripted recon leaves both clients on one new IP.
        switches = []
        for ip, d in agg.ip_detail.items():
            plats = d["platforms"]
            fams = [p.split("/", 1)[1] for p in plats]
            if (ip not in known_ips and any(is_scripted(f) for f in fams)
                    and any(not is_scripted(f) and f != "none" for f in fams)):
                switches.append(f"{ip}: {' -> '.join(plats)}")
        if switches:
            signals.append(Signal("structure", "client_switch", 3,
                                  f"Client changed mid-session on a new IP (user-agent spoofing): "
                                  f"{_short_list(switches, 2)}", switches))
        if len(ok_ips) >= cfg.max_ips_user:
            signals.append(Signal("structure", "ip_churn", 2,
                                  f"Successful sign-ins from {len(ok_ips)} IPs in one session", ok_ips))
    if failures < cfg.failure_burst and n >= 5 and failures / n >= cfg.failure_ratio:
        signals.append(Signal("structure", "high_failure_ratio", 2,
                              f"High failure ratio: {failures}/{n} ({100 * failures / n:.0f}%)"))

    # ---- detection-catalogue rules (catalogue.py): sign-in facts that need no history
    if agg.disabled_attempts:
        signals.append(Signal("pace", "disabled_account", 2,
                              f"{agg.disabled_attempts} sign-in attempts to a disabled account (50057)"))
    if agg.entity in {x.lower() for x in cfg.break_glass} or agg.display.lower() in {x.lower() for x in cfg.break_glass}:
        signals.append(Signal("structure", "break_glass_use", 3,
                              "Emergency-access (break-glass) account signed in: confirm it was an emergency"))
    if cfg.threat_ips:
        bad = _threat_hits({e.ip for e in edges}, cfg.threat_ips)
        if bad:
            signals.append(Signal("novelty", "threat_intel_ip", 3,
                                  f"Sign-ins from IPs on the threat-intelligence list: {_short_list(bad, 3)}", bad))
    if agg.cisa and getattr(cfg, "cisa", True):
        cv = cisa_view(agg.cisa)
        if cv:
            signals.append(Signal(*cisa_signal_args(cv)))
    if prof is not None and prof.last_seen and agg.start - prof.last_seen > cfg.dormant_days * 86400:
        days = (agg.start - prof.last_seen) / 86400
        signals.append(Signal("novelty", "dormant_identity", 2,
                              f"First activity in {days:.0f} days (dormant identity)"))
    if (agg.kind == "sp" and has_history and prof.max_events
            and n >= max(cfg.volume_factor * prof.max_events, cfg.volume_min)):
        signals.append(Signal("pace", "volume_spike", 2,
                              f"{n} sign-ins in one session, {n / prof.max_events:.0f}x this identity's largest "
                              f"baseline session ({prof.max_events})"))
    # ---- a change made *to* this identity, then an unusual sign-in (catalogue COR rows)
    if agg.changed_before:
        strong = [x for x in signals if x.severity >= 2 and x.kind != "new_identity"]
        kinds_now = {x.kind for x in signals}
        hits = []
        for c in agg.changed_before:
            cred = set(c["ids"]) & set(CREDENTIAL_LINKS)
            if (cred and "novel_credential" in kinds_now) or (not cred and strong):
                mins = max(0, (agg.start - c["ts"]) / 60)
                hits.append((f"{c['activity']} by {c['actor']} "
                             + (f"{mins:.0f} min before" if agg.start >= c["ts"] else "during the session"), c["ids"]))
        if hits:
            signals.append(Signal("structure", "changed_then_used", 3,
                                  f"Unusual sign-in right after a change made to this identity: "
                                  f"{_short_list([h[0] for h in hits], 2)}",
                                  [h[0] for h in hits], [], sorted({i for h in hits for i in h[1]})))
    # ---- Azure Key Vault (keyvault.py): only a session with Key Vault events gets any of this, so
    # every other session's fingerprint, vector and verdict are what they were without it
    kv_notes: list[str] = []
    if agg.kv:
        from . import keyvault
        kv_sigs, kv_notes = keyvault.signals(agg, profiles, cfg, prof)
        signals.extend(Signal(*x) for x in kv_sigs)
        features["keyvault"] = keyvault.features(agg, kv_notes)
    # ---- Azure Storage (storage.py): the same way, only for a session with storage events
    st_notes: list[str] = []
    if agg.st:
        from . import storage
        st_sigs, st_notes = storage.signals(agg, profiles, cfg, prof)
        signals.extend(Signal(*x) for x in st_sigs)
        features["storage"] = storage.features(agg, st_notes)
    signals.sort(key=lambda x: -x.severity)  # stable: ties keep pillar order

    # ------------------------------------------------------------ text
    when = datetime.fromtimestamp(agg.start, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    # a weak CISA match (a listed address alone) stays out of the text too: the text-based
    # embedders (sentence-transformers, OpenAI) embed it, so it must not move a session either
    key = " | ".join(sig.text for sig in signals
                     if sig.kind != "new_identity" and not _weak_cisa(sig)) or "None"
    err_txt = ", ".join(f"{c} {ERROR_NAMES.get(int(c), '')} x{v}".replace("  ", " ")
                        for c, v in sorted(errors.items(), key=lambda kv: (-kv[1], kv[0]))[:4]) or "none"
    who = agg.display if agg.display == agg.entity else f"{agg.display} ({agg.entity})"
    if agg.guest_home:
        who += f", guest from tenant {agg.guest_home}"
    if agg.external_owner:
        who += f", app registered in tenant {agg.external_owner}"
    if agg.kind == "probe":
        who += f", {len(agg.targets)} account names tried"
    if agg.agent_types:
        who += f", AI agent ({', '.join(agg.agent_types)})"
    summary = (
        f"{KIND_NAMES.get(agg.kind, agg.kind)} {who} active from {when} for {agg.end - agg.start:.0f}s. "
        f"{n} sign-ins ({interactive} interactive, {successes} succeeded, {failures} failed, "
        f"{interrupts} interrupted) from {len(ip_ok)} IPs in {len(asn_ok)} networks "
        f"({', '.join(_asn_name(a, hosting) for a in asns[:4])}), countries {', '.join(countries) or '?'}. "
        f"Apps: {', '.join(f'{app_name[a]} x{c}' for a, c in top_apps[:5])}. "
        f"Resources: {', '.join(f'{res_name[r]} x{c}' for r, c in top_res[:5])}. "
        f"Clients: {', '.join(f'{c} x{v}' for c, v in top_clients[:4])}. "
        + (f"Platforms: {', '.join(agg.platforms)}. " if agg.platforms else "")
        + (f"Auth: {', '.join(f'{k} x{v}' for k, v in agg.auth_requirements.items())}. "
           if agg.auth_requirements else "")
        + f"Errors: {err_txt}. Risk {agg.risk_level}."
    )
    if agg.kv:
        from . import keyvault
        if not n:
            summary = (f"{KIND_NAMES.get(agg.kind, agg.kind)} {who} active from {when} for "
                       f"{agg.end - agg.start:.0f}s with no sign-in in the session (Key Vault activity on a "
                       f"token issued earlier).")
        summary += keyvault.text(agg, kv_notes)
    if agg.st:
        from . import storage
        if not n and not agg.kv:
            dur = f"{agg.end - agg.start:.0f}s"
            if agg.kind == "anon":
                summary = f"{agg.display} from {when} for {dur}."
            elif agg.kind == "cred":
                summary = (f"{KIND_NAMES['cred']} {who} active from {when} for {dur} (a key, SAS or local user: "
                           f"no identity, no sign-in).")
            else:
                summary = (f"{KIND_NAMES.get(agg.kind, agg.kind)} {who} active from {when} for {dur} with no "
                           f"sign-in in the session (Azure Storage activity on a token issued earlier).")
        summary += storage.text(agg, st_notes)
    text = f"Key Signals: {key}. Session Summary: {summary}"

    # ---------------------------------------------------------- tokens
    # Weighted bag of generalised tokens. Signal tokens dominate - this is the
    # token-space equivalent of PLoB's "front-loading".
    tokens: dict[str, float] = defaultdict(float)
    kv_vec = bool(agg.kv) and getattr(profiles, "kv_vectors", True)
    st_vec = bool(agg.st) and getattr(profiles, "st_vectors", True)
    for sig in signals:
        if _weak_cisa(sig):
            continue  # a weak CISA match (a listed address alone) never moves a session on its own
        if agg.kv and not kv_vec and sig.kind.startswith("kv_"):
            continue  # an old baseline has no Key Vault history: Key Vault stays out of the vector
        if agg.st and not st_vec and sig.kind.startswith("st_"):
            continue  # ... nor Storage history
        w = SEVERITY_WEIGHT[sig.severity]
        tokens[f"sig:{sig.kind}"] += w
        if not sig.kind.startswith(("kv_", "st_")):
            # a Key Vault signal adds no pillar weight: every Key Vault token is then "sig:kv_*" or
            # "kv*" (keyvault.is_kv_token), so the vector without them is known (engine.kv_ratio)
            tokens[f"pillar:{sig.pillar}"] += w / 2
        for tag in sig.tags[:10]:
            tokens[f"sig:{sig.kind}:{tag}"] += w / 2
    tokens[f"kind:{agg.kind}"] += 2.0
    if agg.guest_home:
        tokens["guest"] += 1.5
    if agg.external_owner:
        tokens["owner:external"] += 1.5
    for x in agg.cross_tenant:
        tokens[f"xtenant:{x}"] += 0.5
    if agg.kind == "probe":
        tokens[f"b:targets:{_bucket(len(agg.targets))}"] += 1
        tokens[f"b:confirmed:{_bucket(features['passwords_confirmed'])}"] += 1
    for t in agg.agent_types:
        tokens[f"agent:{t}"] += 1.5
    for a, c in top_apps:
        tokens[f"app:{a}"] += 1 + math.log1p(c)
    for r, c in top_res:
        tokens[f"res:{r}"] += 1 + math.log1p(c)
    for cl, c in top_clients:
        tokens[f"client:{cl}"] += 0.5 + 0.5 * math.log1p(c)
    for p in agg.platforms:
        tokens[f"platform:{p}"] += 0.8
    for c in countries:
        tokens[f"country:{c}"] += 1.0
    for a in asns:
        tokens[f"asn:{a}"] += 0.5
    for ip in sorted(ip_ok):
        tokens[f"ip:{ip}"] += 0.15
    for p in agg.protocols:
        tokens[f"proto:{p}"] += 0.5
    for k in agg.auth_requirements:
        tokens[f"authreq:{k}"] += 0.5
    for code, c in sorted(errors.items()):
        tokens[f"err:{code}"] += 0.5 + 0.5 * math.log1p(c)
    tokens[f"b:events:{_bucket(n)}"] += 1
    tokens[f"b:fail:{_bucket(failures)}"] += 1
    tokens[f"b:ips:{_bucket(len(ip_ok))}"] += 1
    tokens[f"b:res:{_bucket(len(res_count))}"] += 1
    tokens[f"b:interactive:{_bucket(interactive)}"] += 0.5
    if kv_vec:
        # an old baseline (no Key Vault history) has no session with these tokens: they would make
        # every Key Vault session an outlier, so they are left out until the baseline is rebuilt
        keyvault.tokens(agg, tokens)
    if st_vec:
        from . import storage
        storage.tokens(agg, tokens)

    return Fingerprint(
        session_id=agg.session_id, entity=agg.entity, display=agg.display, kind=agg.kind,
        start=agg.start, end=agg.end, features=features, signals=signals, text=text, tokens=dict(tokens),
    )
