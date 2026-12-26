"""Threat IPs: one row of metrics per client IP of the analysed window, and its time lapse.

A POST step of ``enrich.finish`` (it reads the analyst's verdicts) writes ``report["blocks"]["ips"]``:
window totals with the change between the window's halves (or the last two UTC days), per-hour
or per-day series, attack types, and one row per IP: every anomalous IP plus the
``Config.ips_top`` busiest others, the rest summed in ``other``. Each row carries a bounded
time lapse (``timeline``). The page's Threat IPs tab reads it as ``run.x.ips``.

The IP's own verdict is the IP scan's (``ipscan.profile_of``, ``findings``, ``verdict_of``): the
same functions, so a row and a scan of the same window agree. The sessions add what the IP scan
cannot judge from the IP alone: the anomalous sessions with a sign-in from it, their worst
verdict and risk, and their ATT&CK techniques.

"Seen before" needs IP history, which ``ProfileStore`` keeps only per identity and only for
successful sign-ins. ``remember`` keeps a bounded set of every IP and /24 (IPv4) or /48 (IPv6)
the baseline saw, with exact first and last sign-in, in ``state.ext["ipseen"]``.
``engine.build_baseline`` and ``engine.extend_baseline`` (Append, and the clean sessions a learning
run folds in) call it, so it is saved whenever the baseline is; an older baseline is ``seed``ed
from its identities' IPs first. An IP is *returning* when the set saw it before its first sign-in
in the window, and in a *known network* when the set saw its network before the window started,
so the sessions a learning run has just folded in make neither their own IP nor each other's
known: a learning run, a run without learning and a re-score of the window give the same classes.

**Azure Key Vault** (DESIGN.md, "How the features use Key Vault"). Each row whose IP made Key Vault
requests gets ``keyvault`` (``kv_ip_rows``): requests by operation class, refused (403), firewall
refusals, unauthenticated (401) and throttled (429) requests, distinct secrets read (a count, never
names), vaults, callers, the sessions with Key Vault requests from it and their worst verdict, and
``malicious_reads``: successful secret reads from the IP inside likely-malicious sessions, with
``flag`` saying so. IPs that made Key Vault requests but have no row in the output are listed in
the block's ``keyvault.kv_only`` (bounded, those with malicious reads first): IPs with no sign-in
(a token replayed elsewhere, unauthenticated probing; ``sign_ins`` false) and IPs whose sign-in row
was not kept (beyond ``ips_top``; ``sign_ins`` true), so no Key Vault IP disappears. A row is about
sign-ins: Key Vault requests never change a row's verdict or what rows are kept. The tallies are
bounded (``KV_IPS_MAX`` IPs, ``KV_CALLERS_MAX`` callers and ``KV_VAULTS_MAX`` vaults per IP), and
what they drop is counted in ``keyvault.dropped``.

**Azure Storage** (DESIGN.md, "Azure Storage"). The same for storage requests (``st_ip_rows``): each row
whose IP made storage requests gets ``storage``: requests by operation class, successes, refusals (403),
throttled, anonymous requests (and how many failed), bytes out (read) and in (written), accounts, callers
(identities, credentials -- account keys, SAS, local users -- and anonymous callers), the sessions with
storage requests from it and their worst verdict, and ``malicious_bytes_out`` / ``malicious_reads``:
what was read from the IP inside likely-malicious sessions, with ``flag`` saying so. Storage records are
never kept (storage.StRun folds them into 5-minute caller buckets), so the per-IP figures come from the
buckets: exact for an IP alone in its bucket, else shared out by the IP's request and success counts
(``estimated`` true; anonymous requests are exact). A bucket keeps at most ``storage.IPS_KEEP`` addresses
(the smallest hashes, plus those new for the caller): the addresses beyond, and their requests, are in no
row and are counted in ``storage.dropped`` (``bucket_ips``, ``bucket_requests``), and the block's
``totals`` then say ``estimated``. IPs with storage requests but no row are listed in
``storage.st_only`` (no sign-in: a key, SAS or anonymous caller, or a token used elsewhere). A run on
session aggregates alone has the requests per IP only. Bounded (``ST_IPS_MAX`` IPs, ``ST_CALLERS_MAX``
callers and ``ST_ACCOUNTS_MAX`` accounts per IP), drops counted in ``storage.dropped``; storage requests
never change a row's verdict or which rows are kept.

Everything is pure Python, bounded and JSON-ready: every cap has a counter.
"""
from __future__ import annotations

import ipaddress
from bisect import bisect_left, bisect_right
import math
from collections import Counter, defaultdict

from .config import CA_BLOCK_CODES, INTERRUPT_CODES, LEGACY_CLIENTS, MFA_FAILURE_CODES, UNKNOWN_ACCOUNT_CODES
from .enrich import step
from .ipscan import VERDICT_RANK, findings, normalise_ip, profile_of, verdict_of

IPS_VERSION = 1
IPS_ANOMALOUS_MAX = 2000      # anomalous IPs kept as rows, by (verdict, risk, sign-ins)
LIST_CAP = 8                  # names per list in a row (with a *_more counter)
SESSIONS_CAP = 20             # anomalous sessions listed per row
TL_BUCKETS_MAX = 400          # time-lapse buckets per row
TL_POINTS_MAX = 40_000        # time-lapse rows stored over the whole block
IPSEEN_MAX = 50_000           # IPs remembered by the baseline (oldest last sign-in evicted first)
NETSEEN_MAX = 20_000          # /24 and /48 networks remembered by the baseline
SPRAY_MIN_TARGETS = 5         # failed-only identities + unknown names that make an IP a spray
SHARED_MIN_IDENTITIES = 5     # identities succeeding from one IP: an office, VPN or proxy
KV_ONLY_MAX = 200             # Key Vault IPs without a row in the output listed in the block
KV_IPS_MAX = 50_000           # IPs whose Key Vault requests are tallied (more are counted, not kept)
KV_CALLERS_MAX = 1_000        # callers tallied per IP (more are counted, not kept)
KV_VAULTS_MAX = 1_000         # vaults tallied per IP (more are counted, not kept)
KV_SECRETS_MAX = 10_000       # distinct secrets tallied per IP
ST_ONLY_MAX = 200             # storage IPs without a row in the output listed in the block
ST_IPS_MAX = 50_000           # IPs whose storage requests are tallied (more are counted, not kept)
ST_CALLERS_MAX = 1_000        # callers tallied per IP
ST_ACCOUNTS_MAX = 1_000       # storage accounts tallied per IP

# The Entra analogue of a WAF block: the tenant refused a sign-in from the IP. Smart lockout
# (50053), a disabled account (50057), and Conditional Access or security defaults blocking it.
BLOCK_CODES = frozenset({50053, 50057} | set(CA_BLOCK_CODES))
# Of those, the ones Entra returns only after the password was accepted (Conditional Access): the
# sign-in was stopped, but the password is known to whoever sent it, so a block here is no win:
# rows and totals count them apart (``blocked_after_password``). MFA denied (500121, 500122, 50088)
# is an "mfa" failure here, not a block; classify_rules.BLOCK_CODES counts it as a block of the
# session's outcome.
CONFIRMED_BLOCK_CODES = frozenset(CA_BLOCK_CODES)
PASSWORD_CODES = frozenset({50126, 7000215, 7000222})
ERROR_CLASSES = ("password", "mfa", "ca", "lockout", "unknown_account", "unknown_app", "other")

# columns of a time-lapse row (the first is the bucket index)
TL_COLS = ("i", "sign_ins", "succeeded", "failed", "interrupted", "blocked", "err_password", "err_mfa", "err_ca",
           "err_lockout", "err_unknown_account", "err_unknown_app", "err_other", "sessions_started",
           "sessions_active", "anomalous_started", "max_risk")
_C = {c: i for i, c in enumerate(TL_COLS)}
TL_STEPS = (60, 300, 900, 3600, 86400)


def error_class(code: int) -> str:
    """The class of a failed sign-in's error code (interrupts are not failures)."""
    if code in PASSWORD_CODES:
        return "password"
    if code in MFA_FAILURE_CODES:
        return "mfa"
    if code in CA_BLOCK_CODES:
        return "ca"
    if code == 50053:
        return "lockout"
    if code in UNKNOWN_ACCOUNT_CODES:
        return "unknown_account"
    if code == 700016:  # the application was not found: app probing, and the password was right
        return "unknown_app"
    return "other"


_norm_cache: dict[str, str] = {}


def norm(ip: str) -> str:
    """The IP as ipscan keeps it; text that is not an address is kept as it is ("" stays "")."""
    v = _norm_cache.get(ip)
    if v is None:
        try:
            v = normalise_ip(ip) if ip else ""
        except ValueError:
            v = str(ip)
        if len(_norm_cache) < 200_000:
            _norm_cache[ip] = v
    return v


def net_of(ip: str) -> str:
    """The IP's /24 (IPv4, also for an IPv4-mapped IPv6 address) or /48 (IPv6), or "" for text that
    is not an address and for the unspecified and loopback addresses."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    if a.is_unspecified or a.is_loopback:
        return ""
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


# ---- baseline IP history (state.ext["ipseen"]) -------------------------------------------------

def _evict(d: dict, cap: int) -> int:
    if len(d) <= cap:
        return 0
    drop = sorted(d, key=lambda k: (d[k][1], k))[:len(d) - cap]
    for k in drop:
        del d[k]
    return len(drop)


IPSEEN_VERSION = 2


def _new_ipseen() -> dict:
    return {"version": IPSEEN_VERSION, "ips": {}, "nets": {}, "evicted": {"ips": 0, "nets": 0},
            "caps": {"ips": IPSEEN_MAX, "nets": NETSEEN_MAX}, "seeded": None}


def _fold(d: dict, k: str, first: float, last: float, ok: float | None) -> None:
    v = d.get(k)
    if v is None:
        d[k] = [first, last, ok]
        return
    v[0], v[1] = min(v[0], first), max(v[1], last)
    if ok is not None and (v[2] is None or ok < v[2]):
        v[2] = ok


def seed(state) -> bool:
    """Give a baseline that predates its IP history (no ``ext["ipseen"]``) one, seeded from what it
    already knows: every identity's successful IPs and their networks, at time 0 (no times are
    kept). ``engine.extend_baseline`` calls it *before* folding new sessions into the profiles, so
    the seed is the baseline's own history only. ``seeded`` records it and Seen reports the source
    "profiles+ext", so the page still says the history is partial. An ``ipseen`` of another
    IPSEEN_VERSION counts as missing (``remember`` would otherwise start it again from nothing and
    the baseline's IP history would be lost). False if nothing was done."""
    ext = getattr(state, "ext", None)
    if ext is None or (ext.get("ipseen") or {}).get("version") == IPSEEN_VERSION:
        return False
    d = ext["ipseen"] = _new_ipseen()
    n = 0
    for p in state.profiles.identities.values():
        for ip in p.ips:
            k = norm(ip)
            if not k:
                continue
            n += 1
            _fold(d["ips"], k, 0.0, float(p.last_seen or 0), 0.0)
            if net_of(k):
                _fold(d["nets"], net_of(k), 0.0, float(p.last_seen or 0), 0.0)
    d["seeded"] = {"from": "profiles", "ips": len(d["ips"]), "nets": len(d["nets"])}
    for key in ("ips", "nets"):
        d["evicted"][key] += _evict(d[key], d["caps"][key])
    return True


def remember(state, aggs) -> None:
    """Fold the IPs and networks of ``aggs`` (baseline sessions) into ``state.ext["ipseen"]``:
    ``ips`` and ``nets`` map to ``[first, last, first_ok]``: the first and last sign-in from it and
    the first sign-in of a session from it that succeeded there (None if none did), as exact epoch
    seconds, so that ``Seen.classify`` can tell the window's own sessions, which a learning run has
    just folded in, from history. Capped at IPSEEN_MAX / NETSEEN_MAX by evicting the oldest last
    sign-in; ``evicted`` counts them."""
    ext = state.ext.get("ipseen")
    if ext is None or ext.get("version") != IPSEEN_VERSION:
        ext = state.ext["ipseen"] = _new_ipseen()
    for key, f in (("ips", norm), ("nets", lambda x: net_of(norm(x)))):
        d = ext[key]
        for a in aggs:
            for e in a.edges:
                k = f(e.ip)
                if k:
                    _fold(d, k, float(e.first), float(e.last), float(e.first) if e.successes else None)
        ext["evicted"][key] += _evict(d, ext["caps"][key])


class Seen:
    """Was an IP, or its network, seen by the baseline before a time? ``source`` says from what:
    "ext" (``remember``), "profiles+ext" (``seed``: an older baseline's identities' IPs, then
    ``remember``), "profiles" (an older baseline never extended: the identities' successful IPs and
    their networks, without times), or None (no baseline: "not_compared")."""

    def __init__(self, state) -> None:
        self.source, self.ips, self.nets = None, {}, {}
        if state is None:
            return
        ext = (getattr(state, "ext", None) or {}).get("ipseen")
        if ext and ext.get("version") == IPSEEN_VERSION:
            self.source = "profiles+ext" if ext.get("seeded") else "ext"
            self.ips, self.nets = ext.get("ips", {}), ext.get("nets", {})
            return
        self.source = "profiles"
        for p in state.profiles.identities.values():
            for ip in p.ips:
                k = norm(ip)
                self.ips[k] = [0.0, 0.0, 0.0]
                if net_of(k):
                    self.nets[net_of(k)] = [0.0, 0.0, 0.0]

    def classify(self, ip: str, first: float, start: float) -> tuple[str, bool | None]:
        """("returning" | "new_in_known_net" | "new" | "not_compared", a session from the IP
        succeeded before). ``first``: the IP's first sign-in in the window; ``start``: the window's.

        Returning: the history saw the IP before its first sign-in here. A known network: the
        history saw a sign-in from it before the window started (not merely before this IP's: the
        window's own sessions, folded in by a learning run, must not make each other known). Both
        compare exact times, so a learning run and a re-score of the same window agree."""
        if self.source is None:
            return "not_compared", None
        v = self.ips.get(ip)
        if v is not None and v[0] < first:
            return "returning", v[2] is not None and v[2] < first
        n = self.nets.get(net_of(ip))
        if n is not None and n[0] < min(first, start):
            return "new_in_known_net", False
        return "new", False


# ---- the time lapse ----------------------------------------------------------------------------

def timeline_step(first: float, last: float) -> int:
    """Bucket seconds for a span: 1 min up to 2 h, 5 min up to 8 h, 15 min up to 48 h, 1 h up to
    14 days, else 1 day, doubled until there are at most TL_BUCKETS_MAX buckets. Each step divides
    the larger ones, so the page can re-bin exactly."""
    span = max(0.0, last - first)
    g = 60 if span <= 7200 else 300 if span <= 28800 else 900 if span <= 172800 else 3600 if span <= 14 * 86400 else 86400
    while math.floor(last / g) - math.floor(first / g) + 1 > TL_BUCKETS_MAX:
        g *= 2
    return g


def ip_timeline(signins: list, spans: list[tuple]) -> dict | None:
    """The time lapse of one IP from its own sign-ins and the sessions with a sign-in from it.

    ``spans``: (first, last, anomalous, risk) per session: its first and last sign-in from the IP,
    whether it was flagged and its risk (None if not triaged). A session counts as started in the
    bucket of its first sign-in from the IP and active in every bucket up to its last. Only buckets
    with a sign-in or an active session are stored (sparse rows in TL_COLS order)."""
    times = [x.ts for x in signins] + [s[0] for s in spans] + [s[1] for s in spans]
    if not times:
        return None
    first, last = min(times), max(times)
    g = timeline_step(first, last)
    k0 = math.floor(first / g)
    nb = math.floor(last / g) - k0 + 1
    rows: dict[int, list] = {}

    def row(i: int) -> list:
        r = rows.get(i)
        if r is None:
            r = rows[i] = [i] + [0] * (len(TL_COLS) - 1)
        return r
    for x in signins:
        r = row(math.floor(x.ts / g) - k0)
        r[_C["sign_ins"]] += 1
        if x.success:
            r[_C["succeeded"]] += 1
        elif x.error_code in INTERRUPT_CODES:
            r[_C["interrupted"]] += 1
        else:
            r[_C["failed"]] += 1
            r[_C["err_" + error_class(x.error_code)]] += 1
        if x.error_code in BLOCK_CODES:
            r[_C["blocked"]] += 1
    for a, b, anomalous, risk in spans:
        i, j = math.floor(a / g) - k0, math.floor(b / g) - k0
        r = row(i)
        r[_C["sessions_started"]] += 1
        if anomalous:
            r[_C["anomalous_started"]] += 1
        if risk is not None:
            r[_C["max_risk"]] = max(r[_C["max_risk"]], int(risk))
        for m in range(i, j + 1):
            row(m)[_C["sessions_active"]] += 1
    return {"step": g, "t0": k0 * g, "nb": nb, "first": first, "last": last,
            "rows": [rows[i] for i in sorted(rows)]}


# ---- the block ---------------------------------------------------------------------------------

def _median(xs: list[float]) -> float | None:
    xs = sorted(xs)
    if not xs:
        return None
    m = len(xs) // 2
    return float(xs[m]) if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2


def _worse(a: tuple[str, int], b: tuple[str, int]) -> tuple[str, int]:
    return max(a, b, key=lambda v: (VERDICT_RANK.get(v[0], -1), v[1]))


def _capped(c: Counter, k: int = LIST_CAP) -> tuple[list, int]:
    return [[x, n] for x, n in c.most_common(k)], max(0, len(c) - k)


def _window_unit(lo: float, hi: float) -> tuple[str, int, int, int]:
    """(unit, seconds, first bucket key, buckets): per hour for windows of up to 2 days, else per day."""
    sec = 3600 if hi - lo <= 2 * 86400 else 86400
    k0 = math.floor(lo / sec)
    return ("hour" if sec == 3600 else "day"), sec, k0, math.floor(hi / sec) - k0 + 1


def _compare_ranges(lo: float, hi: float) -> dict:
    """The two ranges whose totals the tiles compare: the last 24 hours of a window longer than a
    day and a half and the 24 hours before them, else the window's halves. (Not calendar days: the
    last UTC day of a window is usually partial, and can be minutes long.)"""
    if hi - lo > 1.5 * 86400:
        return {"mode": "days", "labels": ["previous 24 h", "last 24 h"],
                "ranges": [[hi - 2 * 86400, hi - 86400], [hi - 86400, hi]]}
    mid = (lo + hi) / 2
    return {"mode": "halves", "labels": ["first half", "second half"], "ranges": [[lo, mid], [mid, hi]]}


def build(report: dict, ctx) -> dict:
    """The "ips" block of ``report`` (after the analyst): see the module docstring and DESIGN.md."""
    cfg = ctx.cfg
    target = norm((ctx.target or {}).get("ip", "")) if ctx.mode == "ipscan" else ""
    by_ip: dict[str, list] = defaultdict(list)
    no_ip = 0
    for x in ctx.signins:
        k = norm(x.ip)
        if not k:
            no_ip += 1
        elif not target or k == target:
            by_ip[k].append(x)
    anomalies = {a["session_id"]: a for a in report.get("anomalies", [])}
    if not by_ip:
        st_only = _st_block(ctx, anomalies, target, [], by_ip)
        return {"version": IPS_VERSION, "available": False, "mode": ctx.mode, "target": target or None,
                "reason": "no sign-in records with an IP address in this run" if not ctx.signins else
                "no sign-in from the target IP", **({"storage": st_only} if st_only else {})}

    state = ctx.state
    seen = Seen(state)
    profiles = getattr(state, "profiles", None)
    prof_ips: dict[str, set] = {}

    def implicated(a, ip: str) -> bool:
        """Did this IP bring the anomaly? A probe or source session always; an identity's session
        unless the identity signed in successfully from the IP in the baseline (its own office or
        home IP, when the session was flagged for what came from its other IPs)."""
        if a.kind == "probe" or profiles is None:
            return True
        if a.entity not in prof_ips:
            p = profiles.get(a.entity)
            prof_ips[a.entity] = {norm(x) for x in p.ips} if p else set()
        return ip not in prof_ips[a.entity]

    sess: dict[str, list] = defaultdict(list)   # ip -> [(agg, first, last)]
    for a in ctx.aggs:
        spans: dict[str, list] = {}
        for e in a.edges:
            k = norm(e.ip)
            if k in by_ip:
                s = spans.setdefault(k, [e.first, e.last])
                s[0], s[1] = min(s[0], e.first), max(s[1], e.last)
        for k, (f, l) in spans.items():
            sess[k].append((a, f, l))

    all_ts = [x.ts for xs in by_ip.values() for x in xs]
    lo, hi = min(all_ts), max(all_ts)
    rows = [_row(ip, xs, sess.get(ip, []), anomalies, implicated, seen, cfg, lo) for ip, xs in by_ip.items()]

    # ---- totals, series, compare
    unit, sec, k0, nb = _window_unit(lo, hi)
    series = {k: [0] * nb for k in ("ips", "sign_ins", "failures", "blocked", "likely_malicious", "new_ips")}
    cmp = _compare_ranges(lo, hi)
    (a0, a1), (b0, b1) = cmp["ranges"]
    side = lambda t: 0 if a0 <= t < a1 else 1 if b0 <= t <= b1 else None  # noqa: E731
    metrics = {k: [0, 0] for k in ("ips", "sign_ins", "failures", "blocked", "new_ips", "likely_malicious",
                                   "success_after_block")}
    for r in rows:
        xs = by_ip[r["ip"]]
        lm = r["threat_verdict"] == "likely_malicious"
        is_new = r["baseline"] in ("new", "new_in_known_net")
        buckets, sides = set(), set()
        fb = _block_firsts(xs) if r["first_block"] is not None else {}
        for x in xs:
            i = math.floor(x.ts / sec) - k0
            buckets.add(i)
            series["sign_ins"][i] += 1
            sd = side(x.ts)
            if sd is not None:
                sides.add(sd)
                metrics["sign_ins"][sd] += 1
            if x.failed:
                series["failures"][i] += 1
                if sd is not None:
                    metrics["failures"][sd] += 1
            if x.error_code in BLOCK_CODES:
                series["blocked"][i] += 1
                if sd is not None:
                    metrics["blocked"][sd] += 1
            if x.success and x.entity in fb and x.ts > fb[x.entity] and sd is not None:
                metrics["success_after_block"][sd] += 1
        for i in buckets:
            series["ips"][i] += 1
            if lm:
                series["likely_malicious"][i] += 1
        for sd in sides:
            metrics["ips"][sd] += 1
            if lm:
                metrics["likely_malicious"][sd] += 1
        if is_new:
            series["new_ips"][math.floor(r["first"] / sec) - k0] += 1
            sd = side(r["first"])
            if sd is not None:
                metrics["new_ips"][sd] += 1
    cmp["metrics"] = metrics

    verdicts = Counter(r["threat_verdict"] for r in rows)
    classes = Counter(r["baseline"] for r in rows)
    lm_rows = [r for r in rows if r["threat_verdict"] == "likely_malicious"]
    risky_detected = [r for r in rows if r["time_to_detect"] is not None and r["threat_verdict"] != "benign"]
    attack = defaultdict(lambda: [0, 0])
    for r in rows:
        for t, n in r["attack_types"]:
            attack[t][0] += 1
            attack[t][1] += n
    totals = {
        "ips": len(rows), "sign_ins": sum(r["sign_ins"] for r in rows), "successes": sum(r["successes"] for r in rows),
        "failures": sum(r["failures"] for r in rows), "interrupts": sum(r["interrupts"] for r in rows),
        "blocked": sum(r["blocked"] for r in rows), "blocked_ips": sum(1 for r in rows if r["blocked"]),
        "likely_malicious": verdicts["likely_malicious"], "suspicious": verdicts["suspicious"],
        "anomalous_ips": sum(1 for r in rows if r["anomalous_sessions"]),
        "new": classes["new"], "new_in_known_net": classes["new_in_known_net"], "returning": classes["returning"],
        "not_compared": classes["not_compared"], "threat_list": sum(1 for r in rows if r["threat_list"]),
        "spray": sum(1 for r in rows if r["aggressiveness"] == "spray"),
        "success_after_block": sum(r["success_after_block"] for r in rows),
        "success_after_block_ips": sum(1 for r in rows if r["success_after_block"]),
        "ip_success_after_block": sum(r["ip_success_after_block"] for r in rows),
        "malicious_blocked": [sum(1 for r in lm_rows if r["blocked"]), len(lm_rows)],
        "blocked_after_password": sum(r["blocked_after_password"] for r in rows),
        # likely-malicious IPs whose every block came after a correct password (CA only)
        "malicious_blocked_after_password": sum(1 for r in lm_rows if r["blocked"] and r["blocked"] == r["blocked_after_password"]),
        "median_time_to_detect": _median([r["time_to_detect"] for r in risky_detected]),
        "detected_ips": len(risky_detected),
        "detected_on_first_sign_in": sum(1 for r in risky_detected if r["time_to_detect"] == 0),
        "detected_by": dict(Counter(r["detected_by"] for r in risky_detected)),
        "median_time_to_block": _median([r["time_to_block"] for r in rows if r["time_to_block"] is not None
                                         and r["threat_verdict"] != "benign"]),
        "sign_ins_without_ip": no_ip,
    }

    # ---- rows kept: every anomalous IP (capped), then the busiest others; the rest in "other"
    key = lambda r: (-VERDICT_RANK.get(r["threat_verdict"], 0), -r["threat_risk"], -r["sign_ins"], r["ip"])  # noqa: E731
    anom = sorted((r for r in rows if r["anomalous"]), key=key)
    rest = sorted((r for r in rows if not r["anomalous"]), key=lambda r: (-r["sign_ins"], r["ip"]))
    top = max(0, int(getattr(cfg, "ips_top", 200)))
    kept = anom[:IPS_ANOMALOUS_MAX] + rest[:top]
    left = anom[IPS_ANOMALOUS_MAX:] + rest[top:]
    other = {"ips": len(left), "sign_ins": sum(r["sign_ins"] for r in left),
             "successes": sum(r["successes"] for r in left), "failures": sum(r["failures"] for r in left),
             "blocked": sum(r["blocked"] for r in left), "anomalous_ips": len(anom[IPS_ANOMALOUS_MAX:])}
    kept.sort(key=key)

    # ---- Azure Key Vault requests per IP (the rows' IPs, and the IPs with no sign-in)
    kv_drops: dict[str, int] = {}
    kvi = kv_ip_rows(ctx, anomalies, target, kv_drops)
    kv_block = None
    if kvi:
        kept_ips = {r["ip"] for r in kept}
        for r in kept:
            e = kvi.get(r["ip"])
            if e is not None:
                r["keyvault"] = e
        # every Key Vault IP without a row in the output: no sign-in, or its row was not kept
        only = sorted(({**e, "sign_ins": ip in by_ip} for ip, e in kvi.items() if ip not in kept_ips),
                      key=lambda e: (-e["malicious_reads"], -VERDICT_RANK.get(e["worst_verdict"] or "", 0),
                                     -(e["unauth"] + e["denied"] + e["firewall"]), -e["requests"], e["ip"]))
        vals = list(kvi.values())
        kv_block = {
            "ips": len(kvi), "rows_with_kv": sum(1 for r in kept if "keyvault" in r),
            "kv_only": only[:KV_ONLY_MAX], "kv_only_total": len(only), "kv_only_more": max(0, len(only) - KV_ONLY_MAX),
            "totals": {k: sum(e[k] for e in vals) for k in ("requests", "changes", "ok", "denied", "firewall", "unauth",
                                                            "throttled", "malicious_reads")},
            "ips_with_malicious_reads": sum(1 for e in vals if e["malicious_reads"]),
            "source": "records" if getattr(ctx, "kv", None) else "sessions",
            "dropped": {k: n for k, n in sorted(kv_drops.items()) if n},
        }

    # ---- Azure Storage requests per IP (the rows' IPs, and the IPs with no sign-in)
    st_block = _st_block(ctx, anomalies, target, kept, by_ip)

    # ---- the time lapses, within the points cap, in row order
    points, with_tl, omitted = 0, 0, 0
    for r in kept:
        tl = r["timeline"]
        n = len(tl["rows"]) if tl else 0
        if tl and points + n > TL_POINTS_MAX:
            r["timeline"], r["timeline_omitted"] = None, True
            omitted += 1
            continue
        points += n
        with_tl += 1 if tl else 0
        r["timeline_omitted"] = False

    return {
        "version": IPS_VERSION, "available": True, "mode": ctx.mode, "target": target or None,
        "baseline_source": seen.source, "window": [lo, hi], "unit": unit, "t0": k0 * sec, "buckets": nb,
        "totals": totals, "compare": cmp, "series": series,
        "attack_types": [{"technique": t, "ips": v[0], "sessions": v[1]}
                         for t, v in sorted(attack.items(), key=lambda kv: (-kv[1][0], kv[0]))],
        "rows": kept, "rows_total": len(rows), "rows_kept": len(kept), "rows_anomalous": len(anom), "other": other,
        "caps": {"top": top, "anomalous_max": IPS_ANOMALOUS_MAX, "list": LIST_CAP, "sessions": SESSIONS_CAP,
                 "timeline": {"buckets_per_row": TL_BUCKETS_MAX, "points": TL_POINTS_MAX}},
        "timeline": {"version": 1, "cols": list(TL_COLS), "error_classes": list(ERROR_CLASSES),
                     "basis": "first sign-in from the IP", "steps": list(TL_STEPS), "rows_with": with_tl,
                     "rows_total": len(kept), "points": points, "omitted_rows": omitted},
        "block_codes": sorted(BLOCK_CODES),
        **({"keyvault": kv_block} if kv_block else {}),
        **({"storage": st_block} if st_block else {}),
    }


def kv_ip_rows(ctx, anomalies: dict, target: str = "", drops: dict | None = None) -> dict[str, dict]:
    """ip -> its Key Vault requests (see the module docstring); {} for a run without Key Vault.
    From the run's records (``ctx.kv``), else from the sessions' aggregates (counts per IP only).
    ``drops`` (optional) receives what the caps dropped: ips, callers, vaults."""
    drops = drops if drops is not None else {}
    for k in ("ips", "callers", "vaults", "secrets"):
        drops.setdefault(k, 0)
    sess: dict[str, list] = defaultdict(list)
    for a in ctx.aggs:
        kv = getattr(a, "kv", None)
        if kv:
            for ip in kv.get("ips") or ():
                k = norm(ip)
                if k and (not target or k == target):
                    sess[k].append(a)
    out: dict[str, dict] = {}

    def entry(ip: str) -> dict | None:
        e = out.get(ip)
        if e is None:
            if len(out) >= KV_IPS_MAX:
                drops["ips"] += 1
                return None
            e = out[ip] = {"ip": ip, "requests": 0, "changes": 0, "ok": 0, "denied": 0, "firewall": 0, "unauth": 0,
                           "throttled": 0, "ops": Counter(), "secrets": set(), "vaults": Counter(), "callers": Counter(),
                           "names": {}, "first": None, "last": None, "mal": 0}
        return e

    verdict = {}
    for ip, lst in sess.items():
        for a in lst:
            v = ((anomalies.get(a.session_id) or {}).get("analysis") or {}).get("verdict")
            verdict[(ip, a.entity, a.session_id)] = v
    lm: dict[tuple, list] = defaultdict(list)   # (ip, entity) -> spans of its likely-malicious sessions
    for ip, lst in sess.items():
        for a in lst:
            if verdict[(ip, a.entity, a.session_id)] == "likely_malicious":
                lm[(ip, a.entity)].append((a.start, a.end))
    recs = getattr(ctx, "kv", None) or ()
    for ev in recs:
        ip = norm(ev.ip)
        if not ip or (target and ip != target) or ev.cls == "system":
            continue
        e = entry(ip)
        if e is None:
            continue
        e["first"] = ev.ts if e["first"] is None else min(e["first"], ev.ts)
        e["last"] = ev.ts if e["last"] is None else max(e["last"], ev.ts)
        if ev.source == "activity":
            e["changes"] += 1
        else:
            e["requests"] += 1
            e["ops"][ev.cls] += 1
            if ev.outcome in ("ok", "denied", "firewall", "unauth", "throttled"):
                e[ev.outcome] += 1
            if ev.outcome == "ok" and ev.cls == "read" and ev.obj_kind == "secrets" and ev.obj:
                if len(e["secrets"]) < KV_SECRETS_MAX:
                    e["secrets"].add((ev.vault, ev.obj))
                elif (ev.vault, ev.obj) not in e["secrets"]:
                    drops["secrets"] += 1
                if ev.entity and any(lo <= ev.ts <= hi for lo, hi in lm.get((ip, ev.entity), ())):
                    e["mal"] += 1
        if ev.vault:
            if ev.vault in e["vaults"] or len(e["vaults"]) < KV_VAULTS_MAX:
                e["vaults"][ev.vault] += 1
            else:
                drops["vaults"] += 1
        if ev.entity:
            if ev.entity in e["callers"] or len(e["callers"]) < KV_CALLERS_MAX:
                e["callers"][ev.entity] += 1
                e["names"].setdefault(ev.entity, [ev.display or ev.entity, ev.kind])
            else:
                drops["callers"] += 1
    if not recs:   # a run on session aggregates: requests per IP only
        for ip, lst in sess.items():
            e = entry(ip)
            if e is None:
                continue
            for a in lst:
                e["requests"] += int(a.kv["ips"].get(ip, 0) or 0)
                if a.entity in e["callers"] or len(e["callers"]) < KV_CALLERS_MAX:
                    e["callers"][a.entity] += 1
                    e["names"].setdefault(a.entity, [a.display or a.entity, a.kind])
                else:
                    drops["callers"] += 1
                e["first"] = a.kv["first"] if e["first"] is None else min(e["first"], a.kv["first"])
                e["last"] = a.kv["last"] if e["last"] is None else max(e["last"], a.kv["last"])
    rows = {}
    for ip, e in out.items():
        lst = sess.get(ip, [])
        flagged = [verdict[(ip, a.entity, a.session_id)] for a in lst if a.session_id in anomalies]
        worst = max(flagged, key=lambda v: VERDICT_RANK.get(v or "", 0), default=None)
        vaults, vmore = _capped(e["vaults"])
        callers = [[e["names"][c][0], c, e["names"][c][1], n] for c, n in e["callers"].most_common(LIST_CAP)]
        rows[ip] = {
            "ip": ip, "requests": e["requests"], "changes": e["changes"], "ok": e["ok"], "denied": e["denied"],
            "firewall": e["firewall"], "unauth": e["unauth"], "throttled": e["throttled"],
            "ops": {c: n for c, n in sorted(e["ops"].items(), key=lambda kv: (-kv[1], kv[0]))},
            "secrets_read": len(e["secrets"]), "vaults": [v for v, _ in vaults], "vaults_more": vmore,
            "callers": callers, "callers_more": max(0, len(e["callers"]) - LIST_CAP),
            "first": e["first"], "last": e["last"],
            "sessions": len(lst), "anomalous_sessions": len(flagged), "worst_verdict": worst,
            "malicious_reads": e["mal"],
            "flag": (f"{e['mal']} successful secret read(s) from this IP in likely-malicious sessions: treat every "
                     f"secret read as exposed and rotate it") if e["mal"] else None,
        }
    return rows


def _st_block(ctx, anomalies: dict, target: str, kept: list, by_ip) -> dict | None:
    """The block's "storage" part: Azure Storage requests per IP, on the rows' IPs (r["storage"]) and for the IPs
    with no row (st_only). Also for a run with no sign-in IP at all (a Storage-only index or window): those callers
    are what the tab then shows."""
    st_drops: dict[str, int] = {}
    sti = st_ip_rows(ctx, anomalies, target, st_drops)
    st_block = None
    if sti:
        kept_ips = {r["ip"] for r in kept}
        for r in kept:
            e = sti.get(r["ip"])
            if e is not None:
                r["storage"] = e
        only = sorted(({**e, "sign_ins": ip in by_ip} for ip, e in sti.items() if ip not in kept_ips),
                      key=lambda e: (-e["malicious_bytes_out"], -VERDICT_RANK.get(e["worst_verdict"] or "", 0),
                                     -(e["denied"] + e["anonymous_failed"]), -e["requests"], e["ip"]))
        vals = list(sti.values())
        st_block = {
            "ips": len(sti), "rows_with_storage": sum(1 for r in kept if "storage" in r),
            "st_only": only[:ST_ONLY_MAX], "st_only_total": len(only), "st_only_more": max(0, len(only) - ST_ONLY_MAX),
            "totals": {k: sum(e[k] for e in vals) for k in ("requests", "ok", "denied", "throttled", "anonymous",
                                                            "anonymous_failed", "bytes_out", "bytes_in",
                                                            "malicious_reads", "malicious_bytes_out")},
            "ips_with_malicious_reads": sum(1 for e in vals if e["malicious_reads"]),
            "ips_anonymous": sum(1 for e in vals if e["anonymous"]),
            "estimated_ips": sum(1 for e in vals if e["estimated"]),
            "totals_complete": not st_drops.get("bucket_requests"),
            "source": "buckets" if getattr(ctx, "st", None) is not None else "sessions",
            "dropped": {k: n for k, n in sorted(st_drops.items()) if n},
        }

    return st_block


def st_ip_rows(ctx, anomalies: dict, target: str = "", drops: dict | None = None) -> dict[str, dict]:
    """ip -> its Azure Storage requests (see the module docstring); {} for a run without storage. From the
    run's storage buckets (``ctx.st``, a storage.StRun whose buckets carry their resolved caller), else from
    the sessions' aggregates (requests per IP only). ``drops`` receives what the caps dropped."""
    drops = drops if drops is not None else {}
    for k in ("ips", "callers", "accounts"):
        drops.setdefault(k, 0)
    st_aggs = [a for a in ctx.aggs if getattr(a, "st", None)]
    if not st_aggs and getattr(ctx, "st", None) is None:
        return {}
    by_entity: dict[str, list] = defaultdict(list)
    for a in st_aggs:
        by_entity[a.entity].append(a)
    verdict = {a.session_id: ((anomalies.get(a.session_id) or {}).get("analysis") or {}).get("verdict") for a in st_aggs}
    # an account's anonymous callers are one session: a CDN reader is not implicated by a blob hunter in the
    # same session, so an anonymous session counts for an IP only when the IP hunted, or when the session's
    # finding is about every anonymous reader (anonymous access new for the account, made public just before)
    anon_all: dict[str, bool] = {}
    for a in st_aggs:
        if a.kind == "anon":
            sigs = (anomalies.get(a.session_id) or {}).get("signals") or ()
            anon_all[a.session_id] = any(s.get("kind") in ("st_anonymous", "st_public_then_read") for s in sigs)

    def counts_for(a, ip: str) -> bool:
        return a.kind != "anon" or anon_all.get(a.session_id, False) or ip in {norm(x) for x in a.st.get("hunt") or ()}
    out: dict[str, dict] = {}
    sess: dict[str, set] = defaultdict(set)

    def entry(ip: str) -> dict | None:
        e = out.get(ip)
        if e is None:
            if len(out) >= ST_IPS_MAX:
                drops["ips"] += 1
                return None
            e = out[ip] = {"ip": ip, "requests": 0, "ok": 0.0, "denied": 0.0, "throttled": 0.0, "anonymous": 0,
                           "anonymous_failed": 0, "bytes_out": 0.0, "bytes_in": 0.0, "ops": Counter(),
                           "accounts": Counter(), "callers": Counter(), "names": {}, "first": None, "last": None,
                           "mal_reads": 0.0, "mal_bytes": 0.0, "est": False}
        return e

    def session_of(entity: str, ts: float):
        for a in by_entity.get(entity, ()):
            if a.start <= ts <= a.end:
                return a
        return None

    run = getattr(ctx, "st", None)
    buckets = list(run.buckets.values()) if run is not None else []
    for b in sorted(buckets, key=lambda b: (b.ts, b.id)):
        kept = {**b.ips, **b.nips}
        # a bucket keeps its IPS_KEEP addresses with the smallest hashes (and the new ones): the requests of
        # the addresses beyond are in no row, counted here (a key or SAS used from many addresses at once)
        lost_n = max(0, b.n - sum(x[0] for x in kept.values()))
        if lost_n:
            drops["bucket_ips"] = drops.get("bucket_ips", 0) + max(1, round(b.ipd.count()) - len(kept))
            drops["bucket_requests"] = drops.get("bucket_requests", 0) + lost_n
        if not kept:
            continue
        ok_n = sum(b.ok.values())
        bad_n = max(0, b.n - ok_n)
        alone = len(kept) == 1 and b.ipd.count() <= 1
        a0 = session_of(b.entity, b.ts) if b.entity else None
        for raw, (r, o, _h) in kept.items():
            ip = norm(raw)
            if not ip or (target and ip != target):
                continue
            e = entry(ip)
            if e is None:
                continue
            a = a0 if a0 is not None and counts_for(a0, ip) else None
            mal = a is not None and verdict.get(a.session_id) == "likely_malicious"
            if a is not None:
                sess[ip].add(a.session_id)
            share = 1.0 if alone else r / max(1, b.n)
            ok_share = 1.0 if alone else (o / ok_n if ok_n else 0.0)
            bad_share = 1.0 if alone else ((r - o) / bad_n if bad_n else 0.0)
            e["est"] = e["est"] or not alone
            e["requests"] += r
            e["ok"] += o
            e["denied"] += b.den * bad_share
            e["throttled"] += b.throttled * bad_share
            e["bytes_out"] += b.bout * ok_share
            e["bytes_in"] += b.bin * ok_share
            for c, n in b.cls.items():
                e["ops"][c] += n * share
            an = b.anon.get(raw)
            if an is not None:
                e["anonymous"] += an[0]
                e["anonymous_failed"] += an[1]
            if mal:
                e["mal_reads"] += b.ok.get("read", 0) * ok_share
                e["mal_bytes"] += b.bout * ok_share
            for acct, n in b.accts.items():
                if acct in e["accounts"] or len(e["accounts"]) < ST_ACCOUNTS_MAX:
                    e["accounts"][acct] += n * share
                else:
                    drops["accounts"] += 1
            if b.entity:
                if b.entity in e["callers"] or len(e["callers"]) < ST_CALLERS_MAX:
                    e["callers"][b.entity] += r
                    e["names"].setdefault(b.entity, [b.display or b.entity, b.kind])
                else:
                    drops["callers"] += 1
            e["first"] = b.ts if e["first"] is None else min(e["first"], b.ts)
            e["last"] = b.last if e["last"] is None else max(e["last"], b.last)
    if run is None:   # a run on session aggregates: requests per IP only
        for a in st_aggs:
            for raw, x in (a.st.get("ips") or {}).items():
                ip = norm(raw)
                if not ip or (target and ip != target):
                    continue
                e = entry(ip)
                if e is None:
                    continue
                if counts_for(a, ip):
                    sess[ip].add(a.session_id)
                e["requests"] += int(x.get("requests", 0) or 0)
                e["ok"] += int(x.get("ok", 0) or 0)
                if a.entity in e["callers"] or len(e["callers"]) < ST_CALLERS_MAX:
                    e["callers"][a.entity] += int(x.get("requests", 0) or 0)
                    e["names"].setdefault(a.entity, [a.display or a.entity, a.kind])
                else:
                    drops["callers"] += 1
                e["first"] = a.st["first"] if e["first"] is None else min(e["first"], a.st["first"])
                e["last"] = a.st["last"] if e["last"] is None else max(e["last"], a.st["last"])
    rows = {}
    for ip, e in out.items():
        sids = sorted(sess.get(ip, ()))
        flagged = [verdict[s] for s in sids if s in anomalies]
        worst = max(flagged, key=lambda v: VERDICT_RANK.get(v or "", 0), default=None)
        accts = [[x, round(n)] for x, n in sorted(e["accounts"].items(), key=lambda kv: (-kv[1], kv[0]))[:LIST_CAP]]
        callers = [[e["names"][c][0], c, e["names"][c][1], n] for c, n in e["callers"].most_common(LIST_CAP)]
        mal_reads, mal_bytes = round(e["mal_reads"]), round(e["mal_bytes"])
        rows[ip] = {
            "ip": ip, "requests": e["requests"], "ok": round(e["ok"]), "denied": round(e["denied"]),
            "throttled": round(e["throttled"]), "anonymous": e["anonymous"], "anonymous_failed": e["anonymous_failed"],
            "bytes_out": round(e["bytes_out"]), "bytes_in": round(e["bytes_in"]),
            "ops": {c: round(n) for c, n in sorted(e["ops"].items(), key=lambda kv: (-kv[1], kv[0])) if round(n)},
            "accounts": [x for x, _ in accts], "accounts_more": max(0, len(e["accounts"]) - LIST_CAP),
            "callers": callers, "callers_more": max(0, len(e["callers"]) - LIST_CAP),
            "first": e["first"], "last": e["last"], "estimated": e["est"],
            "sessions": len(sids), "anomalous_sessions": len(flagged), "worst_verdict": worst,
            "malicious_reads": mal_reads, "malicious_bytes_out": mal_bytes,
            "flag": (f"{mal_reads} successful storage read(s) ({mal_bytes / 1048576:.0f} MiB) from this IP in "
                     "likely-malicious sessions: treat what was read as exposed") if mal_reads else None,
        }
    return rows


def _block_firsts(xs: list) -> dict:
    """identity -> its first blocked sign-in from the IP. An Entra block refuses one sign-in of one
    identity (a lockout of an account, a Conditional Access policy on a user, device or app), not
    the IP: other identities signing in from it afterwards got past nothing."""
    out: dict[str, float] = {}
    for x in xs:
        if x.error_code in BLOCK_CODES and x.entity not in out:
            out[x.entity] = x.ts
    return out


def _signal(x) -> bool:
    """Does this sign-in carry, on its own, something a detection keys on: a failure or block, an
    Identity Protection risk, a legacy client, a failed Conditional Access policy."""
    return ((not x.success and x.error_code not in INTERRUPT_CODES) or x.error_code in BLOCK_CODES
            or x.risk_level in ("medium", "high") or bool(x.risk_events) or x.client in LEGACY_CLIENTS
            or bool(x.ca_failed))


def _row(ip: str, xs: list, sess: list, anomalies: dict, implicated, seen: Seen, cfg, start: float) -> dict:
    xs = sorted(xs, key=lambda x: x.ts)
    ts = [x.ts for x in xs]
    p = profile_of(xs, ip, cfg)
    found = findings(p, cfg)
    verdict, risk = verdict_of(found)
    days = {math.floor(x.ts / 86400) for x in xs}
    hours = {math.floor(x.ts / 3600) for x in xs}
    blocks = [x for x in xs if x.error_code in BLOCK_CODES]
    first_block = blocks[0].ts if blocks else None
    fb = _block_firsts(xs)
    after = [x for x in xs if x.success and x.entity in fb and x.ts > fb[x.entity]]
    after_ip = sum(1 for x in xs if first_block is not None and x.success and x.ts > first_block)
    legacy = sum(1 for x in xs if x.client in LEGACY_CLIENTS)

    # sessions with a sign-in from the IP; the anomalous ones and those the IP brought
    worst, threat = ("benign", 0), (verdict, risk)
    techniques, catalogue, named = Counter(), Counter(), Counter()
    flagged, implicated_n, detected = [], 0, []
    spans = []
    for a, f, l in sorted(sess, key=lambda s: (s[1], s[0].session_id)):
        an = anomalies.get(a.session_id)
        res = (an or {}).get("analysis") or {}
        spans.append((f, l, an is not None, res.get("risk_score")))
        if an is None:
            continue
        v = (res.get("verdict", "benign"), int(res.get("risk_score", 0)))
        worst = _worse(worst, v)
        imp = implicated(a, ip)
        if imp:
            implicated_n += 1
            threat = _worse(threat, v)
            # detected at the session's first sign-in from the IP that carries a signal; a session
            # flagged for what it is as a whole (a new network, travel) at its first sign-in here
            lo_i, hi_i = bisect_left(ts, f), bisect_right(ts, l)
            detected.append(next((x.ts for x in xs[lo_i:hi_i] if x.entity == a.entity and _signal(x)), f))
            for t in res.get("attack_techniques", []):
                techniques[t] += 1
            for c in res.get("catalogue", []):
                catalogue[c] += 1
            if res.get("pattern"):   # the known pattern the analyst named (patternrun, a PRE step)
                named[res["pattern"]["name"]] += 1
        flagged.append({"session_id": a.session_id, "entity": a.entity, "display": a.display, "kind": a.kind,
                        "start": f, "verdict": v[0], "risk": v[1], "types": an.get("types", []), "implicated": imp,
                        "pattern": (res.get("pattern") or {}).get("name")})
    flagged.sort(key=lambda s: (-VERDICT_RANK.get(s["verdict"], 0), -s["risk"], s["start"]))

    # time to detect: the IP's first sign-in to the earliest of: the first sign-in carrying a signal
    # in a flagged session the IP brought (entraprint), one Entra ID Protection rated risky, or
    # (threat list) its first sign-in
    by = []
    if detected:
        by.append((min(detected), "entraprint"))
    risky = [x.ts for x in xs if x.risk_level in ("medium", "high") or x.risk_events]
    if risky:
        by.append((risky[0], "identity_protection"))
    if p["threat_list"]:
        by.append((xs[0].ts, "threat_list"))
    det = min(by) if by else None
    first = xs[0].ts
    idents = Counter()
    names = {}
    for x in xs:
        if x.kind != "probe":
            idents[x.entity] += 1
            names.setdefault(x.entity, (x.display or x.entity, x.kind))
    failed_targets = p["identities_failed_only"] + p["account_names_tried"]
    targets = p["identities"] + p["account_names_tried"]
    if failed_targets >= SPRAY_MIN_TARGETS or (targets >= 10 and p["failure_ratio"] >= 0.5):
        aggr = "spray"
    elif p["identities_succeeded"] >= SHARED_MIN_IDENTITIES:
        aggr = "shared"
    else:
        aggr = "focused"
    baseline, seen_ok = seen.classify(ip, first, start)
    att, att_more = _capped(techniques)
    cat, cat_more = _capped(catalogue, 12)
    tl = ip_timeline(xs, spans)
    return {
        **p,
        "net": net_of(ip), "version": 6 if ":" in ip else 4,
        "verdict": verdict, "risk_score": risk, "findings": found,
        "baseline": baseline, "seen_ok": seen_ok,
        "active_days": len(days), "active_hours": len(hours), "duration": round(p["last"] - p["first"], 1),
        "legacy_sign_ins": legacy, "legacy_clients": sorted({x.client for x in xs if x.client in LEGACY_CLIENTS}),
        "identity_list": [[names[e][0], e, names[e][1], n] for e, n in idents.most_common(LIST_CAP)],
        "identity_list_more": max(0, len(idents) - LIST_CAP),
        "sessions": len(sess), "anomalous_sessions": len(flagged), "implicated_sessions": implicated_n,
        "worst_verdict": worst[0] if flagged else None, "max_risk": worst[1] if flagged else None,
        "threat_verdict": threat[0], "threat_risk": threat[1],
        "anomalous": bool(flagged) or verdict != "benign",
        "flagged": flagged[:SESSIONS_CAP], "flagged_more": max(0, len(flagged) - SESSIONS_CAP),
        "attack_types": att, "attack_types_more": att_more, "catalogue": cat, "catalogue_more": cat_more,
        # the known patterns the analyst named in the anomalous sessions this IP brought, most first
        "patterns": [[k, n] for k, n in named.most_common(3)], "patterns_more": max(0, len(named) - 3),
        "aggressiveness": aggr,
        "detected_at": det[0] if det else None, "detected_by": det[1] if det else None,
        "time_to_detect": round(det[0] - first, 1) if det else None,
        "blocked": len(blocks), "blocked_after_password": sum(1 for x in blocks if x.error_code in CONFIRMED_BLOCK_CODES),
        "first_block": first_block, "block_code": blocks[0].error_code if blocks else None,
        "time_to_block": round(first_block - first, 1) if blocks else None,
        "success_after_block": len(after), "identities_after_block": len({x.entity for x in after}),
        "ip_success_after_block": after_ip,
        "timeline": tl,
    }


@step("post", "ips")
def ips_step(report: dict, ctx) -> None:
    if ctx.prog is not None:
        ctx.prog.step("ips", "Per-IP metrics and time lapses (Threat IPs)")
    report["blocks"]["ips"] = build(report, ctx)


def summary_lines(block: dict, n: int = 10) -> list[str]:
    """A short text summary of the block for the CLI: the totals line and the riskiest rows, or
    why the block is not available (a run on session aggregates has no sign-in records)."""
    if not block or not block.get("available"):
        return [f"Not available: {block['reason']}"] if block and block.get("reason") else []
    t = block["totals"]
    out = [f"{t['ips']} client IPs, {t['sign_ins']} sign-ins ({t['failures']} failed, {t['blocked']} blocked); "
           f"{t['likely_malicious']} likely malicious, {t['suspicious']} suspicious; {t['new']} new to the baseline"
           + (f"; {t['success_after_block']} successes after a block" if t["success_after_block"] else "")]
    for r in block["rows"][:n]:
        if r["threat_verdict"] == "benign" and not r["anomalous_sessions"]:
            break
        att = r["attack_types"][0][0] if r["attack_types"] else "-"
        out.append(f"  {r['ip']:<16} risk={r['threat_risk']:>2} {r['threat_verdict'].upper():<16} "
                   f"sign-ins={r['sign_ins']:<4} {r['aggressiveness']:<8} {r['baseline']:<16} "
                   f"anomalous={r['anomalous_sessions']} {att}")
    return out
