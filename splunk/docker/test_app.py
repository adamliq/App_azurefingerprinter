#!/usr/bin/env python3
"""Test the installed entraprint Splunk app against the demo tenant.

    python3 splunk/docker/test_app.py --plain results/results.json --out app-results

Assumes the app is installed and the demo tenant is loaded (test_app.sh does both).

1. Objects: the app, its version, the saved searches (the 120 Entra ID ones, the Key Vault and
   the Azure Storage ones; shipped disabled, hourly, alerting on rows), the entraprint_base,
   entraprint_kv, entraprint_storage and entraprint_data macros, the dashboard and the nav.
2. Enables every alert. Then it dispatches each saved search once per hour over the
   last --hours hours, with dispatch.now and trigger_actions=1, as the scheduler would.
3. Compares each alert's rows with replay.py's results for the plain .spl files (--plain).
4. Checks that every run that returned rows fired an alert (index=_audit action=alert_fired).
5. entraprint's own anomaly detection: runs the "entraprint engine - Baseline" search over
   the demo's baseline days, checks that `entraprintdetect` over the live day finds exactly
   what the CLI finds in the same records, replays the hourly "Anomaly detection" alert over
   the same hours and compares every run with the engine run on that run's 25-hour window
   (with the state Splunk saved, copied out of the container), and checks its suppression.
6. Checks that Splunk's scheduler runs the alerts, the engine's included, on their schedules.
7. Azure Key Vault: the KV alerts find what the demo tenant planted (kv_expected: computed from the
   demo's own records with the same thresholds), and the engine's collection search counts the
   Key Vault records (entraprintcollect's kv_events and kv_changes).
8. Azure Storage: the ST alerts find what the demo tenant planted (st_expected, computed the same way),
   ST-013 leaves the daily analytics read alone, and entraprintcollect counts the Storage records
   (st_requests, st_changes).

Writes results.json and APP_RESULTS.md. Exits 1 if any check fails. Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from entraprint.spl import build as build_spl, regex_literals  # noqa: E402

APP = "entraprint"
N_SEARCHES = len(build_spl())   # the 120 Entra ID searches, the Key Vault and the Storage ones


def kv_expected(records, cfg=None) -> dict[str, set[str]]:
    """What the Key Vault alerts must report on these records (the demo tenant's), computed with the
    same thresholds from the engine's own parse of the records: {detection id: values that must
    appear in its rows (principal object or application ids, "ip:<address>", vault names)}.
    Independent of the SPL, so a search that parses or counts wrongly fails the check."""
    from entraprint.config import Config
    from entraprint.parser import kv_from_records
    cfg = cfg or Config()
    ev = kv_from_records(records)
    who = lambda e: (e.oid or e.appid).lower()  # noqa: E731
    out: dict[str, set[str]] = {k: set() for k in ("KV-001", "KV-004", "KV-008", "KV-011", "KV-015", "KV-024",
                                                   "KV-025")}
    # KV-001: suspicious sign-in then Key Vault use (people on hosting networks; workloads by risk or a new one)
    out["KV-001"] = {w for w, _ in kv001_expected(records)}
    kv = [e for e in ev if e.source == "kv"]
    # KV-004: distinct secrets read by one principal (across vaults, as the engine) within kv_bulk_window
    reads: dict = {}
    for e in kv:
        if e.cls == "read" and e.obj_kind == "secrets" and e.outcome == "ok" and who(e):
            reads.setdefault(who(e), []).append((e.ts, e.objkey))
    for p, xs in reads.items():
        for i, (t, _) in enumerate(xs):
            if len({o for t2, o in xs if t <= t2 <= t + cfg.kv_bulk_window}) >= cfg.kv_bulk_distinct:
                out["KV-004"].add(p)
    # KV-008: kv_denied_min denials then success on what was denied (the object, else the vault and
    # operation) within kv_denied_window; unauthenticated probing per IP
    target = lambda e: e.objkey or f"{e.vault}/{e.op.lower()}"  # noqa: E731
    for e in kv:
        if e.outcome == "ok" and who(e):
            n = sum(1 for d in kv if d.outcome == "denied" and who(d) == who(e) and target(d) == target(e)
                    and e.ts - cfg.kv_denied_window <= d.ts <= e.ts)
            if n >= cfg.kv_denied_min:
                out["KV-008"].add(who(e))
    authed = {e.ip for e in kv if who(e)}
    unauth: dict = {}
    for e in kv:
        if e.outcome == "unauth" and not who(e) and e.ip and e.ip not in authed:
            unauth.setdefault(e.ip, []).append(e.vault)
    for ip, vs in unauth.items():
        if len(vs) >= cfg.kv_unauth_min or (len(set(vs)) >= 2 and len(vs) >= cfg.kv_unauth_min // 2):
            out["KV-008"].add(f"ip:{ip}")
    # KV-011: an access policy names a principal that then uses Key Vault for the first time
    first_use: dict = {}
    for e in kv:
        if e.outcome == "ok" and e.cls in ("read", "backup", "crypto") and who(e):
            first_use.setdefault(who(e), e.ts)
    for e in ev:
        if e.source == "activity" and e.cls == "access_policy" and e.outcome == "ok":
            for d in e.detail:
                if d.startswith("policy "):
                    p = d[7:].split("=", 1)[0]
                    if p in first_use and e.ts <= first_use[p] <= e.ts + cfg.kv_grant_window:
                        out["KV-011"].add(p)
    # KV-015: a vault's diagnostic setting deleted, or a setting whose AuditEvent export goes off:
    # exported before (the same setting's previous write), or turned off explicitly in its first write
    out["KV-015"] = kv_diag_expected(records)
    # KV-024: kv_delete_min distinct objects deleted within kv_delete_window
    dels: dict = {}
    for e in kv:
        if e.cls == "delete" and e.outcome == "ok" and who(e):
            dels.setdefault(who(e), []).append((e.ts, e.objkey))
    for p, xs in dels.items():
        if any(len({o for t2, o in xs if t <= t2 <= t + cfg.kv_delete_window}) >= cfg.kv_delete_min for t, _ in xs):
            out["KV-024"].add(p)
    # KV-025: any purge attempt
    out["KV-025"] = {e.vault for e in kv if e.cls == "purge"}
    return out


def spl_credential(e) -> str:
    """The credential the Storage searches name (spl_st: StBuilder.fields): the requester, else the signing key's
    hash, the key slot, a user delegation SAS's principal, the local user, the client family."""
    if e.oid or e.upn or e.appid:
        return e.oid or e.upn or e.appid
    a = e.auth or "other"
    if a == "anonymous":
        return f"stanon:{e.account}"
    if e.token and a not in ("localuser", "kerberos"):
        return f"stcred:{e.account}:{a}:{e.token}"
    if a == "accountkey":
        return f"stcred:{e.account}:accountkey:{e.key}"
    if e.skoid:
        return f"stcred:{e.account}:{a}:{e.skoid}"
    # (an SFTP local user: the searches name it, "stcred:<account>:localuser:<user name>"; the parse keeps only its
    # hash, so the oracle names it by client family and expects it nowhere)
    fam = (e.ua or "").lower()
    for c in "/ (;\t":
        fam = fam.split(c, 1)[0]
    return f"stcred:{e.account}:{a}:{fam or '-'}"


def st_expected(records, cfg=None) -> dict[str, set[str]]:
    """What the Azure Storage alerts must report on these records (the demo tenant's), from the engine's own
    parse with the same thresholds: {detection id: values that must appear in its rows (credentials,
    principal object ids, storage accounts, addresses, local users)}. The live day is the records' last
    25 hours, as the hourly replay covers; anything before it is history. Independent of the SPL."""
    from entraprint.config import Config
    from entraprint.parser import record_to_st
    from entraprint.storage import internal
    cfg = cfg or Config()
    evs = []
    for r in records:
        if str(r.get("category", "")) in ("StorageRead", "StorageWrite", "StorageDelete"):
            e = record_to_st(r)
            if e is not None and not internal(e, cfg.st_internal_agents):
                evs.append(e)
    evs.sort(key=lambda e: e.ts)
    if not evs:
        return {}
    live = evs[-1].ts - 25 * 3600
    cred = {id(e): spl_credential(e) for e in evs}
    c = lambda e: cred[id(e)]  # noqa: E731
    objkey = lambda e: f"{e.account}/{e.container}/{e.obj}" if e.container else ""  # noqa: E731
    out: dict[str, set[str]] = {k: set() for k in ("ST-001", "ST-002", "ST-007", "ST-008", "ST-009", "ST-012",
                                                   "ST-013", "ST-016", "ST-017", "ST-018", "ST-020", "ST-023",
                                                   "ST-027", "ST-032", "ST-033", "ST-034")}

    def per(xs, key):
        d: dict = {}
        for e in xs:
            d.setdefault(key(e), []).append(e)
        return d

    def burst(xs, window, value):
        """The most distinct ``value`` of the events within ``window`` seconds ending at any event."""
        best, j = 0, 0
        for i, e in enumerate(xs):
            while xs[j].ts < e.ts - window:
                j += 1
            best = max(best, len({value(x) for x in xs[j:i + 1]} - {""}))
        return best
    # ST-007: blob hunting: st_hunt_paths anonymous paths from one address, most failing (80 minutes)
    for ip, xs in per([e for e in evs if e.auth == "anonymous" and e.ts >= live], lambda e: e.ip).items():
        for i, e in enumerate(xs):
            w = [x for x in xs if e.ts <= x.ts <= e.ts + 4800]
            if (len({objkey(x) for x in w}) >= cfg.st_hunt_paths
                    and 2 * sum(1 for x in w if x.outcome != "ok") > len(w)):
                out["ST-007"].add(ip)
    # ST-008: an account's first anonymous success in the look-back
    first_anon = {}
    for e in evs:
        if e.auth == "anonymous" and e.outcome == "ok":
            first_anon.setdefault(e.account, e.ts)
    out["ST-008"] = {a for a, t in first_anon.items() if t >= live}
    # ST-012: st_enum_lists lists or st_enum_containers containers listed within st_enum_window
    ok = [e for e in evs if e.outcome == "ok"]
    for k, xs in per([e for e in ok if e.cls == "list" and e.ts >= live], c).items():
        if (burst(xs, cfg.st_enum_window, lambda e: e.container or e.account + "/") >= cfg.st_enum_containers
                or burst(xs, cfg.st_enum_window, lambda e: f"{e.ts}{e.id}") >= cfg.st_enum_lists):
            out["ST-012"].add(k)
    # ST-013: bulk read: a credential with history above st_bulk_factor x its most in a slot; a new one over
    # the first-seen thresholds
    reads = per([e for e in ok if e.cls == "read"], c)
    for k, xs in reads.items():
        old, new = [e for e in xs if e.ts < live], [e for e in xs if e.ts >= live]
        if not new:
            continue
        objs = burst(new, cfg.st_bulk_window, objkey)
        if not old:
            if objs >= cfg.st_bulk_new_objects:
                out["ST-013"].add(k)
            continue
        slots = per(old, lambda e: int(e.ts // cfg.st_bulk_window))
        usual = max(len({objkey(x) for x in v}) for v in slots.values())
        if objs >= cfg.st_bulk_objects and objs >= cfg.st_bulk_factor * usual:
            out["ST-013"].add(k)
    # ST-016: st_copy_min server-side copies to an account never a copy destination before
    peers_before = {e.peer for e in evs if e.cls == "copy" and e.peer and e.ts < live}
    for k, xs in per([e for e in ok if e.cls == "copy" and e.peer and e.peer_dir == "out" and e.ts >= live
                      and e.peer not in peers_before], lambda e: (c(e), e.peer)).items():
        if burst(xs, cfg.st_copy_window, lambda e: f"{e.ts}{e.id}") >= cfg.st_copy_min:
            out["ST-016"].add(k[1])
    # ST-018: st_delete_min objects (or st_delete_containers containers) deleted within st_delete_window
    for k, xs in per([e for e in ok if e.cls == "delete" and e.ts >= live], c).items():
        if (burst(xs, cfg.st_delete_window, objkey) >= cfg.st_delete_min
                or burst(xs, cfg.st_delete_window, lambda e: e.container) >= cfg.st_delete_containers):
            out["ST-018"].add(k)
    # ST-023: st_overwrite_min objects read, then rewritten by the same credential within st_overwrite_window
    for k, xs in per([e for e in ok if e.cls in ("read", "write") and e.obj and e.ts >= live], c).items():
        last_read: dict = {}
        rewritten = []
        for e in xs:
            if e.cls == "read":
                last_read[objkey(e)] = e.ts
            elif objkey(e) in last_read and e.ts - last_read[objkey(e)] <= cfg.st_overwrite_window:
                rewritten.append(e)
        if burst(rewritten, cfg.st_overwrite_window, objkey) >= cfg.st_overwrite_min:
            out["ST-023"].add(k)
    # ST-033: st_denied_min refusals (authorization or firewall), then a success, by the same credential within
    # st_denied_window (the engine's rule, storage.py: refusals counted per credential, whatever the object)
    for k, xs in per([e for e in evs if e.ts >= live - cfg.st_denied_window], c).items():
        for e in xs:
            if e.outcome == "ok" and e.ts >= live and sum(
                    1 for d in xs if d.outcome in ("denied", "network") and e.ts - cfg.st_denied_window < d.ts <= e.ts) \
                    >= cfg.st_denied_min:
                out["ST-033"].add(k)
    # ST-034: a credential with a success more than a day (and the search's hour) earlier uses a client family new to
    # it, or a /24 or /48 network no credential used, in the live day (countries need Splunk's iplocation)
    from entraprint.storage import is_private, network
    first_c: dict = {}
    seen_fam: set = set()
    seen_net: set = set()
    for e in ok:
        if e.auth == "anonymous" or not e.ip or is_private(e.ip):
            continue
        k, net = c(e), network(e.ip)
        fam = (e.ua or "").lower()
        for ch in "/ (;\t":
            fam = fam.split(ch, 1)[0]
        t0 = first_c.setdefault(k, e.ts)
        if e.ts >= live and e.ts - t0 > 86400 + 3900 and ((fam and (k, fam) not in seen_fam)
                                                          or (net and net not in seen_net)):
            out["ST-034"].add(k)
        seen_fam.add((k, fam))
        seen_net.add(net)
    # ST-002: listKeys, then the account key from an address it never used, within st_listkeys_window
    acts = [r for r in records if str(r.get("category", "")).lower() == "administrative"]
    op = lambda r: str(r.get("operationName", "")).lower()  # noqa: E731
    rid = lambda r: str(r.get("resourceId", "")).lower()  # noqa: E731
    acct = lambda r: (rid(r).split("/storageaccounts/", 1) + [""])[1].split("/")[0]  # noqa: E731
    rt = lambda r: str(r.get("resultType", "")).lower()  # noqa: E731
    from entraprint.parser import parse_time
    ts = lambda r: parse_time(r.get("time"))  # noqa: E731
    claims = lambda r: ((r.get("identity") or {}).get("claims") or {})  # noqa: E731
    oid = lambda r: str(claims(r).get("http://schemas.microsoft.com/identity/claims/objectidentifier", "")).lower()  # noqa: E731
    listk = [r for r in acts if op(r) == "microsoft.storage/storageaccounts/listkeys/action" and rt(r) != "failure"]
    seen_ip: dict = {}
    for e in ok:
        if e.auth == "accountkey":
            seen_ip.setdefault((c(e), e.ip), e.ts)
    for r in listk:
        t = ts(r)
        for (k, ip), first in seen_ip.items():
            if k.startswith(f"stcred:{acct(r)}:") and t <= first <= t + cfg.st_listkeys_window and first >= live \
                    and ip != r.get("callerIpAddress"):
                out["ST-002"].add(k)
    # ST-001: an account's first listKeys by the caller in the look-back
    first_list: dict = {}
    for r in sorted(listk, key=ts):
        first_list.setdefault((oid(r), acct(r)), ts(r))
    out["ST-001"] = {w for (w, _), t in first_list.items() if t >= live and w}
    body = {str(r.get("correlationId", "")).lower(): (r.get("properties") or {}).get("requestbody")
            for r in acts if (r.get("properties") or {}).get("requestbody")}
    b = lambda r: str(body.get(str(r.get("correlationId", "")).lower()) or "")  # noqa: E731
    res = sorted([r for r in acts if rt(r) in ("success", "succeeded") and "/storageaccounts/" in rid(r)], key=ts)
    import re
    for r in res:
        if ts(r) < live:
            continue
        o = op(r)
        # ST-009: allowBlobPublicAccess turned on, then anonymous reads within st_public_window
        if o == "microsoft.storage/storageaccounts/write" and re.search(r'(?i)"allowBlobPublicAccess"\s*:\s*true', b(r)):
            if any(e.account == acct(r) and e.auth == "anonymous" and 0 <= e.ts - ts(r) <= cfg.st_public_window
                   for e in ok):
                out["ST-009"].add(acct(r))
        # ST-017: an object replication policy to an account new in the look-back
        if o.endswith("/objectreplicationpolicies/write"):
            out["ST-017"].add(acct(r))
        # ST-020: soft delete or versioning turned off
        if o == "microsoft.storage/storageaccounts/blobservices/write" and re.search(
                r'(?i)"(deleteRetentionPolicy|containerDeleteRetentionPolicy)"\s*:\s*\{[^{}]*"enabled"\s*:\s*false|'
                r'"isVersioningEnabled"\s*:\s*false', b(r)):
            out["ST-020"].add(acct(r))
        # ST-027: a storage account's diagnostic setting deleted
        if o == "microsoft.insights/diagnosticsettings/delete":
            out["ST-027"].add(acct(r))
        # ST-032: a local user written
        if "/localusers/" in o and o.endswith("/write"):
            out["ST-032"].add(rid(r).split("/localusers/", 1)[1].split("/")[0])
    return out


USER_CATS = ("SignInLogs", "NonInteractiveUserSignInLogs")
WL_CATS = ("ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs")


def kv001_expected(records, nows=None, workload_rule=True) -> set[tuple[str, str]]:
    """KV-001's rule (a suspicious sign-in, then Key Vault use by the same object id from the same
    address), run at each hour of the records' last day (``nows``): {(object id, address)}. Hosting
    networks and legacy clients flag people only; a workload is flagged by risk, or by a hosting
    network new for it in the look-back (``workload_rule=False``: the rule before that, for tests)."""
    from entraprint.config import HOSTING_ASNS, LEGACY_CLIENTS
    from entraprint.parser import kv_from_records, parse_time
    from entraprint.spl import HIGH_RISK_RISKS
    import re
    hosting = {str(a) for a in HOSTING_ASNS}
    sis = []
    for r in records:
        c = r.get("category")
        if c not in USER_CATS + WL_CATS:
            continue
        p = r.get("properties") or {}
        who = (p.get("userId") or p.get("servicePrincipalId") or "").lower()
        if not who or not p.get("ipAddress"):
            continue
        sis.append((parse_time(r.get("time") or p.get("createdDateTime")), c, who, p.get("ipAddress"),
                    str(p.get("autonomousSystemNumber")), p))
    kv = [e for e in kv_from_records(records) if e.source == "kv" and e.oid and e.outcome == "ok"]
    if nows is None:
        last = max(s[0] for s in sis)
        nows = [last - 3600 * i for i in range(26)]
    out = set()
    for now in nows:
        win = [s for s in sis if now - 26 * 3600 <= s[0] <= now]
        wl_first, asn_first = {}, {}
        for t, c, who, ip, asn, p in win:
            if c in WL_CATS:
                wl_first[who] = min(wl_first.get(who, t), t)
                asn_first[(who, asn)] = min(asn_first.get((who, asn), t), t)
        bad = {}
        for t, c, who, ip, asn, p in win:
            risky = p.get("riskLevelDuringSignIn") in ("medium", "high") or p.get("riskLevelAggregated") in ("medium", "high")
            if c in WL_CATS and workload_rule:
                s = risky or (asn in hosting and asn_first[(who, asn)] > wl_first[who] + 3600)
            else:
                s = (risky or asn in hosting or p.get("clientAppUsed") in LEGACY_CLIENTS
                     or p.get("authenticationProtocol") in ("deviceCode", "ropc")
                     or bool(re.search(f"(?i){HIGH_RISK_RISKS}", ",".join(p.get("riskEventTypes_v2") or []))))
            if s:
                bad[(who, ip)] = min(bad.get((who, ip), t), t)
        for e in kv:
            if now - 3900 <= e.ts <= now and (e.oid.lower(), e.ip) in bad and bad[(e.oid.lower(), e.ip)] <= e.ts:
                out.add((e.oid.lower(), e.ip))
    return out


def kv_diag_expected(records) -> set[str]:
    """KV-015's vaults, from the raw Activity Log records (request bodies are on the Start records
    [unverified]), each diagnostic setting against its own previous write."""
    import re
    from datetime import datetime

    def audit(body, enabled):
        try:
            logs = {k.lower(): v for k, v in (json.loads(body).get("properties") or {}).items()}.get("logs") or []
        except (TypeError, ValueError, AttributeError):
            return False
        return any(isinstance(x, dict) and str(x.get("category") or x.get("categoryGroup") or "").lower()
                   in ("auditevent", "audit", "alllogs") and (not enabled or x.get("enabled") in (True, "true"))
                   for x in logs)
    adm = [r for r in records if str(r.get("category", "")).lower() == "administrative"
           and "diagnosticsettings" in str(r.get("operationName", "")).lower()]
    bodies = {str(r.get("correlationId", "")).lower(): str((r.get("properties") or {}).get("requestbody"))
              for r in adm if (r.get("properties") or {}).get("requestbody")}
    t = lambda r: datetime.fromisoformat(str(r.get("time")).replace("Z", "+00:00")).timestamp()  # noqa: E731
    prev: dict = {}
    out = set()
    for r in sorted(adm, key=t):
        rid = str(r.get("resourceId", "")).lower()
        m = re.search(r"/vaults/([^/]+)/", rid)
        if not m or str(r.get("resultType", "")).lower() not in ("success", "succeeded"):
            continue
        if str(r.get("operationName", "")).lower().endswith("/delete"):
            out.add(m.group(1))
            prev[rid] = 0
            continue
        body = bodies.get(str(r.get("correlationId", "")).lower())
        if body is None:
            out.add(m.group(1))   # changed, request body not logged
            continue
        on = 1 if audit(body, True) else 0
        if on == 0 and (prev.get(rid) == 1 or (rid not in prev and audit(body, False))):
            out.add(m.group(1))
        prev[rid] = on
    return out


def row_values(rows: list[dict]) -> set[str]:
    out: set[str] = set()
    for r in rows:
        for v in r.values():
            out.update(str(x).lower() for x in (v if isinstance(v, list) else [v]))
    return out


class Splunk:
    def __init__(self, url: str, user: str, password: str):
        self.url = url
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.ctx = ssl._create_unverified_context() if "localhost" in url or "127.0.0.1" in url else None

    def call(self, method: str, path: str, params: dict | None = None, timeout: int = 600):
        params = dict(params or {}, output_mode="json")
        q = urllib.parse.urlencode(params, doseq=True)
        url = f"{self.url}{path}" + (f"?{q}" if method == "GET" else "")
        data = q.encode() if method != "GET" else None
        req = urllib.request.Request(url, data, {"Authorization": self.auth}, method=method)
        with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as r:
            body = r.read()
        return json.loads(body) if body.strip() else {}

    def search(self, spl: str, **kw) -> list[dict]:
        """Rows of a oneshot search; raises RuntimeError on an ERROR or FATAL message. (Not /export,
        which answers a fatally failed search with an empty 200.)"""
        query = spl if spl.lstrip().startswith("|") else "search " + spl
        d = self.call("POST", "/services/search/jobs", {"search": query, "exec_mode": "oneshot", "count": 0, **kw})
        bad = [m["text"] for m in d.get("messages") or [] if m.get("type") in ("ERROR", "FATAL")]
        if bad:
            raise RuntimeError("; ".join(bad))
        return d.get("results", [])


ENGINE = f"{APP} engine"
BASELINE_SS, ALERT_SS = f"{ENGINE} - Baseline", f"{ENGINE} - Anomaly detection"


def ss_path(name: str) -> str:
    return f"/servicesNS/nobody/{APP}/saved/searches/" + urllib.parse.quote(name, safe="")


def _wait(sp: Splunk, sid: str) -> dict:
    while True:
        job = sp.call("GET", f"/services/search/jobs/{sid}")["entry"][0]["content"]
        if job.get("isDone") or job.get("dispatchState") in ("DONE", "FAILED"):
            return job
        time.sleep(0.3)


def engine_checks(sp: Splunk, a, check, dispatch, nows: list[int]) -> dict:
    """entraprintbaseline and entraprintdetect in Splunk against the engine run directly."""
    import subprocess
    import tempfile
    from collections import Counter
    from datetime import datetime, timezone

    from entraprint.analyst import analyse_all
    from entraprint.config import Config
    from entraprint.engine import State, aggs_from_records, build_baseline, detect, tune
    from entraprint.parser import iter_records, parse_time

    def in_app(spl: str) -> list[dict]:
        d = sp.call("POST", f"/servicesNS/{a.user}/{APP}/search/jobs",
                    {"search": "search " + spl, "exec_mode": "oneshot", "count": 0})
        bad = [m["text"] for m in d.get("messages") or [] if m.get("type") in ("ERROR", "FATAL")]
        if bad:
            raise RuntimeError("; ".join(bad))
        return d.get("results", [])

    # load.py shifted the demo's times by one offset: find it, and with it the end of the baseline days
    demo = Path(a.demo)
    bmax = max(parse_time(r["time"]) for r in iter_records([demo / "baseline.jsonl"]))
    lmax = max(parse_time(r["time"]) for r in iter_records([demo / "live.jsonl"]))
    events = [(float(r["t"]), json.loads(r["_raw"])) for r in
              in_app("`entraprint_data` earliest=0 latest=+10y | eval t=_time | fields t _raw")]
    cut = int(bmax + max(t for t, _ in events) - lmax) + 1
    base_recs = [r for t, r in events if t < cut]
    live_recs = [r for t, r in events if t >= cut]

    # the Baseline saved search, over the baseline days
    sp.call("POST", ss_path(BASELINE_SS) + "/enable")
    sid = sp.call("POST", ss_path(BASELINE_SS) + "/dispatch",
                  {"dispatch.earliest_time": 0, "dispatch.latest_time": cut})["sid"]
    job = _wait(sp, sid)
    row = (sp.call("GET", f"/services/search/jobs/{sid}/results", {"count": 0}).get("results") or [{}])[0]
    cli = build_baseline(aggs_from_records(base_recs, Config()), Config())
    cli.cfg.outlier_threshold = tune(cli)["suggested_outlier_threshold"]
    check("engine baseline saved search", not job.get("isFailed") and row.get("sessions") == str(len(cli.store))
          and float(row.get("outlier_threshold", 0)) == cli.cfg.outlier_threshold,
          f"{row.get('records')} records, {row.get('sessions')} sessions of {row.get('identities')} identities, "
          f"outlier threshold tuned to {row.get('outlier_threshold')} (CLI: {len(cli.store)} sessions, "
          f"{cli.cfg.outlier_threshold}), {float(job.get('runDuration', 0)):.1f} s")

    # the state Splunk saved (pure Python, no NumPy) is byte for byte the CLI's
    tmp = Path(tempfile.mkdtemp())
    subprocess.run(["docker", "cp", f"{a.container}:/opt/splunk/var/lib/entraprint/default", str(tmp / "splunk")],
                   check=True)
    cli.save(tmp / "cli")
    same = [f for f in ("config.json", "profiles.json", "vectors.npy", "vectors_meta.json")
            if (tmp / "splunk" / f).read_bytes() == (tmp / "cli" / f).read_bytes()]
    check("the baseline Splunk saved is the CLI's, byte for byte", len(same) == 4,
          f"{', '.join(same)} identical; {len(cli.store)} vectors in {row.get('path')}")
    state = lambda: State.load(tmp / "splunk")  # noqa: E731

    # entraprintdetect over the live day, against the engine on the same records
    rows = in_app(f"`entraprint_data` earliest={cut} latest=+10y | fields _raw | entraprintdetect")
    st0 = state()
    rep = analyse_all(detect(aggs_from_records(live_recs, st0.cfg, st0), st0), "heuristic")
    mv = lambda v: tuple(v) if isinstance(v, list) else (v,) if v else ()  # noqa: E731
    got = sorted((r["session_id"], mv(r["types"]), float(r["nn_score"]), int(r["risk_score"]), r["verdict"],
                  mv(r.get("catalogue"))) for r in rows)
    want = sorted((x["session_id"], tuple(x["types"]), x["nn_score"], x["analysis"]["risk_score"],
                   x["analysis"]["verdict"], tuple(x["analysis"]["catalogue"])) for x in rep["anomalies"])
    v = Counter(r["verdict"] for r in rows)
    # each row's archetype (archetypes.py): "| search archetype_emerging=1" lists the planted sprays
    emerging = in_app(f"`entraprint_data` earliest={cut} latest=+10y | fields _raw | entraprintdetect "
                      "| search archetype_emerging=1 | stats dc(archetype) AS groups count")
    check("entraprintdetect rows carry the archetype (archetype_emerging=1 finds the emerging groups)",
          emerging and int(emerging[0]["groups"]) >= 3 and int(emerging[0]["count"]) >= 14,
          f"{emerging[0]['count'] if emerging else 0} sessions in {emerging[0]['groups'] if emerging else 0} emerging archetypes")
    # for the page check (page.cjs): where the baseline days end, and what the engine finds after
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "page_env.json").write_text(json.dumps({"cut": cut, "anomalies": len(rep["anomalies"])}))
    check("entraprintdetect finds what the CLI finds", got == want and len(got) > 0,
          f"{len(got)} anomalous sessions in Splunk, {len(want)} from the CLI engine "
          f"({v['likely_malicious']} likely malicious, {v['suspicious']} suspicious, {v['benign']} benign)")

    # the hourly alert, replayed without suppression: every run against the engine on its window
    sp.call("POST", ss_path(ALERT_SS), {"alert.suppress": 0})
    sp.call("POST", ss_path(ALERT_SS) + "/enable")
    hours, diff, errs, fired, counts = [], [], set(), [], {}
    st = state()
    for now in nows:
        got_rows, msgs, failed, sid = dispatch(ALERT_SS, now)
        errs.update(msgs + (["ERROR: job failed"] if failed else []))
        recs = [r for t_, r in events if now - 25 * 3600 <= t_ < now]
        exp = [x for x in analyse_all(detect(aggs_from_records(recs, st.cfg, st), st), "heuristic")["anomalies"]
               if x["end"] > now - 3600 and x["analysis"]["risk_score"] >= 3]
        g = sorted((r["session_id"], int(r["risk_score"])) for r in got_rows)
        e = sorted((x["session_id"], x["analysis"]["risk_score"]) for x in exp)
        counts[now] = len(g)
        if g != e:
            diff.append(datetime.fromtimestamp(now, timezone.utc).strftime("%H:%M"))
        if got_rows:
            fired.append(sid)
            vv = Counter(r["verdict"] for r in got_rows)
            hours.append({"now": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d %H:%M"),
                          "splunk": len(g), "engine": len(e),
                          "verdicts": ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in vv.most_common())})
    check("hourly anomaly alert = the engine on each 25-hour window", not diff and not errs and fired,
          f"{len(nows)} runs, {len(fired)} with anomalies, {sum(h['splunk'] for h in hours)} rows"
          + (f"; differ at {', '.join(diff)}" if diff else "") + (f"; {'; '.join(sorted(errs))}" if errs else ""))
    deadline = time.time() + 120
    while True:
        audited = {r["sid"] for r in sp.search(f'index=_audit action=alert_fired ss_name="{ALERT_SS}" earliest=-1h '
                                               "| fields sid | table sid")}
        if set(fired) <= audited or time.time() > deadline:
            break
        time.sleep(5)
    check("the anomaly alert fires for every run with anomalies", set(fired) <= audited,
          f"{len(set(fired) & audited)} of {len(fired)}")

    # suppression: once per session for 24 hours
    sp.call("POST", ss_path(ALERT_SS), {"alert.suppress": 1})
    busiest = max(counts, key=counts.get)
    first, _, _, s1 = dispatch(ALERT_SS, busiest)
    again, _, _, s2 = dispatch(ALERT_SS, busiest)
    time.sleep(15)
    aud = {r["sid"] for r in sp.search(f'index=_audit action=alert_fired ss_name="{ALERT_SS}" earliest=-10m '
                                       "| fields sid | table sid")}
    check("the anomaly alert is suppressed per session", first and not again and s1 in aud and s2 not in aud,
          f"{len(first)} sessions fired, the same run again: {len(again)}")
    return {"cut": cut, "hours": hours}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--plain", help="replay.py's results.json for the plain .spl files, to compare with")
    ap.add_argument("--out", default="app-results")
    ap.add_argument("--hours", type=int, default=25)
    ap.add_argument("--url", default="https://localhost:8089")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=os.environ.get("SPLUNK_PASSWORD", "Entraprint-test-1"))
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--scheduler-wait", type=int, default=420, help="seconds to wait for the real scheduler")
    ap.add_argument("--demo", help="the demo tenant load.py loaded (baseline.jsonl, live.jsonl): enables the "
                                   "engine checks")
    ap.add_argument("--container", default=os.environ.get("NAME", "entraprint-app-test"),
                    help="the Splunk container, to copy the engine's saved baseline out of")
    a = ap.parse_args()
    sp = Splunk(a.url, a.user, a.password)
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))
        print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""), flush=True)

    # ---------------------------------------------------------------- 1. objects
    app = sp.call("GET", f"/services/apps/local/{APP}")["entry"][0]["content"]
    check("app installed and visible", app.get("visible") in (True, "1", 1) and not app.get("disabled"),
          f"version {app.get('version')}, label {app.get('label')}")
    ss = sp.call("GET", f"/servicesNS/-/{APP}/saved/searches",
                 {"count": 0, "search": f"eai:acl.app={APP}"})["entry"]
    ss = [e for e in ss if e["name"].startswith(f"{APP} - ")]
    names = sorted(e["name"] for e in ss)
    check(f"{N_SEARCHES} saved searches", len(ss) == N_SEARCHES,
          f"{len(ss)} found ({sum(1 for n in names if n.split(' ')[2].startswith('KV-'))} Key Vault, "
          f"{sum(1 for n in names if n.split(' ')[2].startswith('ST-'))} Storage)")
    c = [e["content"] for e in ss]
    check("all shipped disabled", all(x.get("disabled") in (True, "1", 1) for x in c))
    check("all scheduled hourly", all(x.get("is_scheduled") in (True, "1", 1)
                                      and str(x.get("cron_schedule", "")).endswith(" * * * *") for x in c))
    check("all alert when rows > 0", all(x.get("alert_type") == "number of events" and x.get("alert_comparator")
                                         == "greater than" and str(x.get("alert_threshold")) == "0"
                                         and x.get("alert.track") in (True, "1", 1) for x in c))
    check("searches use the entraprint_base, (Key Vault) entraprint_kv or (Storage) entraprint_storage macro",
          all("`entraprint_base`" in e["content"]["search"]
              or (" KV-" in e["name"] and "`entraprint_kv`" in e["content"]["search"])
              or (" ST-" in e["name"] and "`entraprint_storage`" in e["content"]["search"]) for e in ss))
    m = sp.call("GET", f"/servicesNS/-/{APP}/admin/macros/entraprint_base")["entry"][0]["content"]
    check("entraprint_base macro", "index=" in m.get("definition", ""), m.get("definition", ""))
    m = sp.call("GET", f"/servicesNS/-/{APP}/admin/macros/entraprint_kv")["entry"][0]["content"]
    check("entraprint_kv macro (Key Vault, raw-term selection)",
          "index=" in m.get("definition", "") and "keyvault" in m.get("definition", ""), m.get("definition", ""))
    m = sp.call("GET", f"/servicesNS/-/{APP}/admin/macros/entraprint_storage")["entry"][0]["content"]
    check("entraprint_storage macro (Azure Storage, raw-term selection)",
          "index=" in m.get("definition", "") and "StorageRead" in m.get("definition", ""), m.get("definition", ""))
    m = sp.call("GET", f"/servicesNS/-/{APP}/admin/macros/entraprint_data")["entry"][0]["content"]
    check("entraprint_data macro (what the engine reads)",
          m.get("definition", "") == "(`entraprint_base`) OR (`entraprint_kv`) OR (`entraprint_storage`)",
          m.get("definition", ""))
    views = [e["name"] for e in sp.call("GET", f"/servicesNS/-/{APP}/data/ui/views",
                                        {"count": 0, "search": f"eai:acl.app={APP}"})["entry"]]
    check("views: the page, its classic fallback, the overview dashboard",
          {APP, f"{APP}_classic", f"{APP}_overview"} <= set(views), ", ".join(views))
    nav = sp.call("GET", f"/servicesNS/-/{APP}/data/ui/nav/default")["entry"][0]["content"]["eai:data"]
    check("nav defaults to the page", f'name="{APP}" default="true"' in nav)
    eng = {e["name"]: e["content"] for e in sp.call("GET", f"/servicesNS/-/{APP}/saved/searches",
                                                     {"count": 0, "search": f"eai:acl.app={APP}"})["entry"]
           if e["name"].startswith(f"{ENGINE} - ")}
    check("engine searches: baseline and anomaly alert, shipped disabled",
          sorted(eng) == sorted([BASELINE_SS, ALERT_SS]) and all(x.get("disabled") in (True, "1", 1) for x in eng.values()),
          ", ".join(sorted(eng)))
    cmds = {e["name"] for e in sp.call("GET", f"/servicesNS/-/{APP}/configs/conf-commands",
                                       {"count": 0, "search": f"eai:acl.app={APP}"})["entry"]}
    check("custom search commands", {"entraprintbaseline", "entraprintdetect"} <= cmds, ", ".join(sorted(cmds)))

    # every regex compiles in Splunk: rex only compiles its pattern when an event reaches it, so
    # run each one over a single made-up event
    bad = []
    for e in ss:
        for kind, raw in regex_literals(e["content"]["search"]):
            probe = (f'| makeresults | eval x="probe" | rex field=x "{raw}"' if kind in ("rex", "regex")
                     else f'| makeresults | eval x="probe", y=if(match(x, "{raw}"), 1, 0)' if kind == "match"
                     else f'| makeresults | eval x="probe", y={kind}(x, "{raw}"' + (', "z")' if kind == "replace" else ")"))
            try:
                sp.search(probe)
            except (RuntimeError, urllib.error.HTTPError) as err:
                bad.append(f"{e['name'].split(' ')[2]} {kind}: {str(err)[:200]}")
    check("every regex compiles in Splunk", not bad, "; ".join(bad) or
          f"{sum(len(regex_literals(e['content']['search'])) for e in ss)} regexes")

    # ---------------------------------------------------------------- 2. enable and replay as alerts
    for n in names:
        sp.call("POST", ss_path(n) + "/enable")
    enabled = sp.call("GET", f"/servicesNS/-/{APP}/saved/searches", {"count": 0, "search": f"eai:acl.app={APP}"})
    check("all enabled", sum(1 for e in enabled["entry"] if e["name"].startswith(f"{APP} - ")
                             and not e["content"].get("disabled")) == N_SEARCHES)
    # let the scheduler pick up the newly enabled alerts before firing them: in one run, three alerts
    # that fired within seconds of enabling all 120 were dropped from Triggered Alerts at the
    # scheduler's next minute (the audit log kept them), which a single alert did not reproduce
    time.sleep(60 - time.time() % 60 + 10)
    fired_before = int(sp.search(f"index=_audit action=alert_fired ss_app={APP} earliest=-1d | stats count")
                       [0]["count"])
    end = int(time.time()) // 3600 * 3600 + 3600
    nows = [end - 3600 * h for h in range(a.hours - 1, -1, -1)]

    def dispatch(name: str, now: int):
        sid = sp.call("POST", ss_path(name) + "/dispatch",
                      {"dispatch.now": now, "trigger_actions": 1})["sid"]
        while True:
            job = sp.call("GET", f"/services/search/jobs/{sid}")["entry"][0]["content"]
            if job.get("isDone") or job.get("dispatchState") in ("DONE", "FAILED"):
                break
            time.sleep(0.3)
        msgs = [f"{m['type']}: {m['text']}" for m in job.get("messages", [])
                if m.get("type") in ("ERROR", "FATAL", "WARN")] if isinstance(job.get("messages"), list) else []
        try:
            rows = sp.call("GET", f"/services/search/jobs/{sid}/results", {"count": 0}).get("results", [])
        except urllib.error.HTTPError as e:
            rows = []
            msgs.append(f"ERROR: results HTTP {e.code} {e.read().decode(errors='replace')[:300]}")
        return rows, msgs, job.get("isFailed"), sid

    def alert(name: str):
        did = name.split(" ")[2]
        rows, errs, runs_with_rows, fired_sids = {}, set(), 0, []
        for now in nows:
            got, msgs, failed, sid = dispatch(name, now)
            errs.update(msgs + (["ERROR: job failed"] if failed else []))
            runs_with_rows += bool(got)
            if got:
                fired_sids.append(sid)
            for row in got:
                rows.setdefault(json.dumps({k: v for k, v in row.items() if not k.startswith("_")},
                                           sort_keys=True), None)
        return did, {"name": name, "rows": [json.loads(r) for r in rows], "errors": sorted(errs),
                     "runs_with_rows": runs_with_rows, "fired_sids": fired_sids}

    t0 = time.time()
    with ThreadPoolExecutor(a.workers) as ex:
        results = dict(ex.map(alert, names))
    errored = sorted(d for d, r in results.items() if r["errors"])
    fired_runs = sum(r["runs_with_rows"] for r in results.values())
    check("every alert runs without errors or warnings", not errored, ", ".join(errored) or
          f"{len(names)} alerts x {a.hours} runs in {time.time() - t0:.0f} s")

    # ---------------------------------------------------------------- 3. same rows as the plain searches
    if a.plain:
        plain = json.loads(Path(a.plain).read_text())["results"]
        key = lambda rows: sorted(json.dumps(r, sort_keys=True) for r in rows)  # noqa: E731
        diff = sorted(d for d in results if key(results[d]["rows"]) != key(plain.get(d, {}).get("rows", [])))
        check("same rows as the plain .spl searches", not diff, ", ".join(diff) or
              f"{sum(len(r['rows']) for r in results.values())} rows from "
              f"{sum(1 for r in results.values() if r['rows'])} alerts")

    # ---------------------------------------------------------------- 4. alerts fired
    # count only the replay's own jobs: the real scheduler is running the enabled alerts meanwhile
    replay_sids = {sid for r in results.values() for sid in r["fired_sids"]}
    deadline = time.time() + 120
    while True:
        audited = {r["sid"] for r in sp.search(f"index=_audit action=alert_fired ss_app={APP} earliest={int(t0) - 60} "
                                               "| fields sid | table sid")}
        if replay_sids <= audited or time.time() > deadline:
            break
        time.sleep(5)
    check("one triggered alert per run that returned rows", replay_sids <= audited,
          f"{len(replay_sids & audited)} of {len(replay_sids)} runs with rows fired an alert")
    listed = sp.call("GET", "/servicesNS/-/-/alerts/fired_alerts", {"count": 0})["entry"]
    listed = {e["name"] for e in listed if e["name"].startswith(f"{APP} - ")}
    want = {r["name"] for r in results.values() if r["runs_with_rows"]}
    dropped = sp.search(f"index=_audit action=alert_deleted earliest={int(t0)} | stats count")[0]["count"]
    check("Triggered Alerts lists every alert that fired", want <= listed,
          f"{len(listed)} listed, {len(want)} expected; {dropped} deleted by Splunk"
          + (f"; missing {', '.join(sorted(n.split(' ')[2] for n in want - listed))}" if want - listed else ""))

    # ---------------------------------------------------------------- 5. the anomaly detection engine
    engine = engine_checks(sp, a, check, dispatch, nows) if a.demo else {}

    # ---------------------------------------------------------------- 7. Azure Key Vault
    if a.demo:
        from entraprint.parser import iter_records
        demo_recs = list(iter_records([Path(a.demo) / "baseline.jsonl", Path(a.demo) / "live.jsonl"]))
        want_kv = kv_expected(demo_recs)
        for did, want in sorted(want_kv.items()):
            got = row_values(results.get(did, {}).get("rows", []))
            check(f"{did} finds what the demo tenant planted", want and want <= got,
                  f"expected {', '.join(sorted(want)) or 'nothing (the demo plants nothing: check kv_expected)'}; "
                  f"{len(results.get(did, {}).get('rows', []))} rows" + (f", missing {', '.join(sorted(want - got))}"
                                                                         if want - got else ""))
        k1 = {w for w, _ in kv001_expected(demo_recs)}
        got1 = {str(r.get("who", "")).lower() for r in results.get("KV-001", {}).get("rows", [])}
        check("KV-001 reports no routine workload (Azure-hosted sign-ins are not suspicious by themselves)",
              got1 <= k1, f"{len(got1)} identities" + (f", unexpected {', '.join(sorted(got1 - k1))}" if got1 - k1 else ""))
        coll = sp.call("POST", f"/servicesNS/{a.user}/{APP}/search/jobs",
                       {"search": "search `entraprint_data` earliest=0 latest=+10y | fields _raw | "
                                  "entraprintcollect purpose=live", "exec_mode": "oneshot", "count": 0}).get("results") or [{}]
        n_kv = sum(1 for r in demo_recs if str(r.get("category", "")).lower() == "auditevent")
        check("entraprintcollect counts the Key Vault records (kv_events, kv_changes)",
              int(coll[0].get("kv_events") or 0) > 0 and int(coll[0].get("kv_changes") or 0) > 0,
              f"{coll[0].get('kv_events')} Key Vault requests (demo: {n_kv} AuditEvent records), "
              f"{coll[0].get('kv_changes')} Activity Log changes")

    # ---------------------------------------------------------------- 8. Azure Storage
    if a.demo:
        for did, want in sorted(st_expected(demo_recs).items()):
            got = row_values(results.get(did, {}).get("rows", []))
            check(f"{did} finds what the demo tenant planted", want and want <= got,
                  f"expected {', '.join(sorted(want)) or 'nothing (the demo plants nothing: check st_expected)'}; "
                  f"{len(results.get(did, {}).get('rows', []))} rows" + (f", missing {', '.join(sorted(want - got))}"
                                                                         if want - got else ""))
        lake = "3a4b5c6d-7e8f-4a92-8b3c-4d5e6f7a8b92"   # svc-lake-analytics: 250 reads every morning
        got13 = {str(r.get("credential", "")).lower() for r in results.get("ST-013", {}).get("rows", [])}
        check("ST-013 leaves a credential's usual bulk read alone (the daily analytics read)", lake not in got13,
              f"{len(got13)} credentials")
        n_st = sum(1 for r in demo_recs if str(r.get("category", "")) in ("StorageRead", "StorageWrite", "StorageDelete"))
        # the overview dashboard's Storage panel, as shipped (a plain search: tstats cannot apply raw terms), over
        # the replayed demo instead of the last hour
        view = sp.call("GET", f"/servicesNS/-/{APP}/data/ui/views/{APP}_overview")["entry"][0]["content"]["eai:data"]
        panel = re.search(r"<title>Storage records in the last hour</title>\s*<search><query>(.*?)</query>", view, re.S)
        try:   # in the app's namespace: its macros are not exported
            d = sp.call("POST", f"/servicesNS/admin/{APP}/search/jobs", {
                "search": "search " + html.unescape(panel.group(1)).replace("earliest=-1h", "earliest=0"),
                "exec_mode": "oneshot", "count": 0}) if panel else {}
            bad = [m["text"] for m in d.get("messages") or [] if m.get("type") in ("ERROR", "FATAL")]
            n_panel = f"error {'; '.join(bad)[:200]}" if bad else int(d["results"][0]["count"]) if panel else -1
        except (RuntimeError, urllib.error.HTTPError, IndexError, KeyError, ValueError) as err:
            n_panel = f"error {str(err)[:200]}"
        check("overview: the Storage panel's search counts the Storage records",
              isinstance(n_panel, int) and n_panel >= n_st, f"{n_panel} (demo: {n_st} resource-log records)")
        check("entraprintcollect counts the Storage records (st_requests, st_changes)",
              int(coll[0].get("st_requests") or 0) > 0 and int(coll[0].get("st_changes") or 0) > 0,
              f"{coll[0].get('st_requests')} Storage requests (demo: {n_st} resource-log records), "
              f"{coll[0].get('st_changes')} Activity Log changes")

    # ---------------------------------------------------------------- 6. the real scheduler
    # the alerts' own hourly schedules (minutes spread over the hour) run while the test does;
    # the engine's alert is put on a one-minute schedule for the wait, then restored
    t6 = time.time()
    if a.demo:
        sp.call("POST", ss_path(ALERT_SS), {"cron_schedule": "* * * * *"})
    deadline = time.time() + a.scheduler_wait
    while True:
        runs = sp.search(f"index=_internal sourcetype=scheduler app={APP} sid=scheduler__* earliest={int(t0) - 90} "
                         "| stats count by savedsearch_name status")
        names_run = {r["savedsearch_name"] for r in runs if not r["savedsearch_name"].startswith(ENGINE)}
        engine_run = sp.search(f'index=_internal sourcetype=scheduler app={APP} savedsearch_name="{ALERT_SS}" '
                               f"earliest={int(t6) - 5} | stats count by status") if a.demo else [{"status": "success"}]
        if (len(names_run) >= 2 and engine_run) or time.time() > deadline:
            break
        time.sleep(15)
    if a.demo:
        sp.call("POST", ss_path(ALERT_SS), {"cron_schedule": "9 * * * *"})
    statuses = sorted({r["status"] for r in runs})
    # schedule_window = auto lets the scheduler defer runs, so how many fall inside the test varies
    check("the scheduler runs the alerts on their schedules", len(names_run) >= 2 and statuses == ["success"],
          f"{len(names_run)} alerts run by the scheduler, status {', '.join(statuses) or 'none'}: "
          + ", ".join(sorted(n.split(' ')[2] for n in names_run)))
    if a.demo:
        st = sorted({r["status"] for r in engine_run})
        check("the scheduler runs the engine's alert", st == ["success"], f"status {', '.join(st) or 'none'}")

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps({"checks": checks, "results": results, "engine": engine}, indent=1))
    lines = ["# entraprint Splunk app: test results", "", f"App version {app.get('version')}, "
             f"{len(names)} alerts, {a.hours} hourly runs each.", "", "| check | result | detail |", "|---|---|---|"]
    lines += [f"| {n} | {'pass' if ok else '**FAIL**'} | {d} |" for n, ok, d in checks]
    lines += ["", "| alert | rows | runs that fired |", "|---|---|---|"]
    lines += [f"| {r['name']} | {len(r['rows'])} | {r['runs_with_rows']} |"
              for d, r in sorted(results.items()) if r["rows"]]
    if engine.get("hours"):
        lines += ["", "Engine: anomalous sessions (risk 3 or more) reported by each hourly run of "
                  f"\"{ALERT_SS}\", and by the engine run on the same 25-hour window.", "",
                  "| run (dispatch.now, UTC) | Splunk | engine | verdicts |", "|---|---|---|---|"]
        lines += [f"| {h['now']} | {h['splunk']} | {h['engine']} | {h['verdicts']} |" for h in engine["hours"]]
    (out / "APP_RESULTS.md").write_text("\n".join(lines) + "\n")
    failed = [n for n, ok, _ in checks if not ok]
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed -> {out}/APP_RESULTS.md")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
