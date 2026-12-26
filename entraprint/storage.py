"""Azure Storage activity as part of an identity's sessions (DESIGN.md, "Azure Storage").

Storage resource logs (StorageRead / StorageWrite / StorageDelete of the blob, file, queue and table
services) are 10 to 1000 times the sign-in volume, so they are never kept: each request is parsed into a
compact ``parser.StEvent`` and folded at once (``StRun.add``) into a **bucket**: one caller, one
``Config.st_bucket`` window (5 min). A bucket holds counters by operation class and outcome, bytes in and
out, distinct objects read / written / deleted (exact under a run-wide budget, then a coordinated hash
sample plus a 256-register HyperLogLog estimate: Distinct), containers, IPs, client families (kept by
smallest hash past their caps: order independent) and the few things the
signals need (denials then success, copies to other accounts, executable uploads, anonymous paths per
IP ...). Memory is bounded by ``Config.st_max_buckets`` and ``st_max_events`` (both counted when they
bite), whatever the number of records.

Callers. A request with an Entra principal (``identity.requester`` object id, UPN or app id: OAuth,
Kerberos with an Entra identity, a user delegation SAS that names its user) is **activity of that
identity**: its buckets join the identity's sessions like Key Vault events, resolved with the Key Vault
resolution order and the shared app id map (``keyvault.IdMap``; an object id nobody knows becomes
``kvcaller:<oid>``, the same entity as in Key Vault, shown as "Azure caller <oid>"). A request without a
principal is activity of its **credential**: ``stcred:<account>:<type>:<hash8>`` with ``type`` the
normalised ``identity.type`` (accountkey, sas, delegationsas, kerberos, localuser) and ``hash8`` the first
8 hex characters of the signing key's hash in ``identity.tokenHash`` (the account key, or the key a
service / account SAS is signed with: the SAS signature is an attribute, counted per session; a user
delegation SAS: its delegating principal, skoid; without a token hash: a hash of the account, type and
client family; a Kerberos caller: a hash of its SID; an SFTP local user: a hash of its name). Anonymous requests are one entity per account, ``stanon:<account>`` (the blob hunting of
one source is tracked per IP inside it): an anonymous caller has no identity at all, and the question is
"who reads this account anonymously", not "what does this IP do" (an IP's anonymous requests to several
accounts are several sessions). Credential and anonymous entities have their own sessions (kinds
``cred`` and ``anon``) and baselines. Callers matching ``Config.st_internal_agents`` (object replication,
Defender's malware scanner, trusted Azure services) are counted per account, never sessionized; a user
agent pattern needs an unforgeable property too (``internal``).

Storage relevant Azure Activity Log changes (``parser.record_to_st_change``) are kept as events of their
caller's sessions. Defender for Storage alerts and malware scanning results are display-only context
(``parser.record_to_st_context``, the Key Vault context machinery), in the run's Storage block
(``streport.py``).

A session without storage events gets none of this: its fingerprint, vector and verdict are exactly what
they were before Storage support (tests/test_storage.py pins it).

Pure Python, bounded, no network.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import math
import re
from collections import Counter
from datetime import datetime, timezone

from .config import ST_CLASS_NOTES, ST_KEY_ROLES, ST_OP_CLASS_ORDER, ST_OP_CLASSES, ST_ROLES, Config, ua_family

ST_VERSION = 1
NO_HISTORY_NOTE = "the baseline has no Azure Storage history: rebuild it with the Storage records"
EXACT_CAP = 512             # IP hashes kept exactly per bucket (Distinct without a run; beyond: the estimate)
EXACT_BUDGET = 400_000      # object hashes kept over the whole run; beyond, a coordinated hash sample (StRun.level)
SEEN_GENERATION = 262_144   # request ids remembered for de-duplication, per generation (two generations)
IPS_MAX = 16                # IPs shown per session (the busiest)
IPS_KEEP = 64               # IPs kept per bucket (the smallest hashes: order independent; beyond, an estimate)
IPS_SESSION = 256           # IPs kept per session for novelty and learning (the same rule)
NEW_IPS_MAX = 16            # IPs the baseline never saw (StRun.prime), kept per bucket / session on top
NETS_MAX = 64
CLIENTS_MAX = 8
CONTAINERS_MAX = 64         # containers kept per bucket / session (the smallest hashes; the rest counted)
SAS_MAX = 8                 # SAS signature hashes kept per bucket / session (the smallest; distinct count beyond)
ANON_IPS_MAX = 64           # anonymous sources tracked per bucket
ANON_PATHS_MAX = 64
SAMPLES_MAX = 5
CHANGES_MAX = 50            # Activity Log changes kept per session aggregate
RUN_CHANGES_MAX = 20_000
RUN_ACCOUNTS_MAX = 5_000
INTERNAL_MAX = 2_000
SESSION_HASHES = 2_000      # object hashes kept per session for cross-session coverage (Config.st_session_objects)
# baseline (StStore) caps
IDENTITIES_MAX = 50_000
ACCOUNTS_MAX = 5_000
ID_ACCOUNTS_MAX = 200
ID_CONTAINERS_MAX = 500
ID_IPS_MAX = 64
ID_NETS_MAX = 64
ID_CLIENTS_MAX = 32
ID_COV_DAYS = 14
ACCT_CALLERS_MAX = 300
ACCT_IPS_MAX = 512
ACCT_HOURS_MAX = 2160       # epoch hours with requests remembered per account (90 days)
PEERS_MAX = 5_000
CONFIG_MAX = 5_000
FAMILIES_MAX = 20_000

CONTAINER_DELETES = {"deletecontainer", "deleteshare", "deletefilesystem", "deletetable", "deletequeue"}
CRED_AUTHS = ("accountkey", "sas", "delegationsas", "kerberos", "localuser")
READ_LIKE = ("read",)
CONTENT_WRITES = {"putblob", "putblocklist", "appendblock", "putpage", "flushfile", "putrange", "createfile",
                  "write", "appendfile", "copyblob", "putblobfromurl"}
CHANGE_KINDS = {
    "list_keys": "account keys listed", "regenerate_key": "account key regenerated",
    "sas_issued": "SAS issued through ARM", "udk_issued": "user delegation key issued",
    "udk_revoked": "user delegation keys revoked", "failover": "account failover",
    "restore": "blob ranges restored", "immutability_removed": "immutability policy deleted",
    "legal_hold_cleared": "legal hold cleared", "immutability": "immutability policy change",
    "container_write": "container / share written", "container_delete": "container / share deleted",
    "service_write": "service properties written", "lifecycle": "lifecycle management policy change",
    "inventory": "inventory policy change", "replication": "object replication policy written",
    "replication_removed": "object replication policy deleted", "local_user": "SFTP / local user change",
    "encryption": "encryption scope change", "private_endpoint": "private endpoint connection change",
    "account_delete": "storage account deleted", "account_write": "storage account configuration change",
    "account_other": "other storage account operation", "diag_write": "diagnostic setting written",
    "diag_delete": "diagnostic setting deleted", "role_assignment": "role assignment",
    "role_removal": "role assignment removed", "lock_removed": "resource lock deleted",
    "defender_settings": "Defender for Storage settings change",
}


# ------------------------------------------------------------------ helpers

def op_class(op: str) -> str:
    """operationName -> operation class (config.ST_OP_CLASSES; a name not listed by its prefix)."""
    o = (op or "").lower()
    c = ST_OP_CLASSES.get(o)
    if c:
        return c
    if o.startswith("list") or o.startswith("query") and o.endswith("s"):
        return "list"
    if o.startswith("delete"):
        return "delete"
    if o.startswith("copy") or o.endswith("fromurl"):
        return "copy"
    if o.startswith("get") and ("propert" in o or "metadata" in o or "stats" in o):
        return "meta"
    if o.startswith("get") or o.startswith("read"):
        return "read"
    if o.startswith(("put", "set", "create", "append", "insert", "update", "merge", "rename")):
        return "write"
    return "other"


def op_classes_table() -> list[dict]:
    """`entraprint st ops`: the operation table, grouped by class."""
    by: dict[str, list[str]] = {}
    for op, c in ST_OP_CLASSES.items():
        by.setdefault(c, []).append(op)
    return [{"class": c, "operations": sorted(by.get(c, [])), "note": ST_CLASS_NOTES.get(c, "")}
            for c in ST_OP_CLASS_ORDER]


def h64(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode("utf-8", "replace"), digest_size=8).digest(), "little")


def h8(s: str) -> str:
    return hashlib.blake2b(s.encode("utf-8", "replace"), digest_size=4).hexdigest()


def name_hash(name: str) -> str:
    """A short, stable hash of an object name (Config.st_hash_names)."""
    return "h:" + hashlib.blake2b(name.encode("utf-8", "replace"), digest_size=6).hexdigest()


def history(profiles) -> bool:
    """True when the baseline has Storage history (events AND storage tokens in its vectors)."""
    st = getattr(profiles, "st", None)
    return bool(st is not None and st.history) and bool(getattr(profiles, "st_vectors", True))


def is_critical(account: str, container: str, patterns) -> bool:
    """``Config.st_critical``: globs (or "re:" regexes) on "<account>" or "<account>/<container>"."""
    names = [account] + ([f"{account}/{container}"] if container else [])
    for p in patterns or ():
        p = str(p).lower()
        for n in names:
            if p.startswith("re:"):
                try:
                    if re.search(p[3:], n):
                        return True
                except re.error:
                    continue
            elif fnmatch.fnmatchcase(n, p):
                return True
    return False


def network(ip: str) -> str:
    """The /24 (IPv4) or /48 (IPv6) of an address, private and link-local ones included (the callers of
    signals that judge public networks leave them out: ``public_networks``); "" for an unparsable one."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if a.version == 4:
        return ".".join(ip.split(".")[:3]) + ".0/24"
    return str(ipaddress.ip_network(f"{ip}/48", strict=False))


def public_networks(nets) -> list[str]:
    """The networks (``network``) that are not private, carrier-grade NAT, loopback or link-local."""
    return [n for n in nets if n and not is_private(n.split("/", 1)[0])]


_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                               "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]


def is_private(ip: str) -> bool:
    """RFC 1918, carrier-grade NAT, loopback and link-local (not the documentation ranges, which
    Python's is_private counts: the synthetic tenant's external addresses are in them)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _PRIVATE)


ST_LEVEL_MAX = 8   # the widest bucket (StRun._widen): st_bucket * 2**8, about 21 h at 5 minutes
TIMELINE_HOURS_MAX = 336   # hours of an account's timeline by class (the page's account drawer): two weeks
# account-hours of timeline the whole run keeps (about 220 bytes each, so about 11 MB): the block shows at most
# streport.ACCOUNTS_MAX accounts, so the run never holds RUN_ACCOUNTS_MAX two-week timelines; an hour that would
# go over is counted in the account's timeline_dropped (and the run's st_timeline_dropped), never folded
TIMELINE_RUN_HOURS_MAX = 50_000


def timeline_add(tl: dict, hour: int, cls: str, cap: int = TIMELINE_HOURS_MAX, budget: list | None = None) -> int:
    """Count one request in tl ({epoch hour: {class: n}}), keeping the newest ``cap`` hours whatever the order the
    records arrive in: an hour older than every kept one is not kept when tl is full, a newer one drops the oldest.
    ``budget`` ([hours left], shared by the run's accounts) bounds the hours all timelines hold together: a new
    hour for an account under its own cap takes one, and when none is left the request is not kept.
    Returns how many requests that left out (0 mostly)."""
    h = tl.get(hour)
    if h is None:
        if len(tl) >= cap:
            low = min(tl)
            if hour < low:
                return 1
            gone = tl.pop(low)
            h = tl[hour] = {cls: 1}
            return sum(gone.values())
        if budget is not None:
            if budget[0] <= 0:
                return 1
            budget[0] -= 1
        h = tl[hour] = {}
    h[cls] = h.get(cls, 0) + 1
    return 0


def _cap_add(c: dict, k, n: int, cap: int) -> bool:
    """c[k] += n when k is kept or there is room; False when dropped."""
    if k in c:
        c[k] += n
        return True
    if len(c) < cap:
        c[k] = n
        return True
    return False


def _hour(ts: float) -> int:
    return datetime.fromtimestamp(ts, tz=timezone.utc).hour


def _bucket(x: float) -> str:
    return "0" if x <= 0 else str(int(math.log2(x + 1)))


AUTH_LABELS = {"accountkey": "account key", "sas": "SAS", "delegationsas": "user delegation SAS",
               "kerberos": "Kerberos", "localuser": "SFTP local user", "oauth": "Entra ID (OAuth)",
               "anonymous": "anonymous"}


def _n(n: int, word: str) -> str:
    """"1 container", "3 containers"."""
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ------------------------------------------------------------------ distinct counting (bounded)

_M = 256   # HyperLogLog registers (about 6.5% standard error)


def _hll_add(reg: bytearray, h: int) -> None:
    j = h & (_M - 1)
    w = h >> 8
    r = 57 - w.bit_length() if w else 57
    if r > reg[j]:
        reg[j] = r


def _hll_count(reg: bytearray) -> int:
    z = 0.0
    zeros = 0
    for v in reg:
        z += 2.0 ** -v
        zeros += v == 0
    est = 0.7213 / (1 + 1.079 / _M) * _M * _M / z
    if est <= 2.5 * _M and zeros:
        est = _M * math.log(_M / zeros)
    return int(round(est))


def _sampled(h: int, level: int) -> bool:
    """Whether an object hash is in the run's coordinated sample at ``level`` (StRun.level): 1 in 2**level
    hashes, chosen by bits the HyperLogLog does not use for its rank, so every set keeps the same objects."""
    return level == 0 or ((h >> 8) & 0xFFFF) < (0x10000 >> level)


class Distinct:
    """Distinct 64-bit hashes.

    Without a run (IP hashes): exact up to ``cap``, then a HyperLogLog estimate.

    With a run (objects read / written / deleted): exact while the run's budget allows (StRun.kept <=
    EXACT_BUDGET). Beyond it the run raises its sample level (StRun._raise): every set then keeps only the
    hashes of a coordinated 1-in-2**level sample (the same objects in every set, so a read set and a write
    set still intersect: read-then-overwrite survives the budget) and a HyperLogLog of everything it saw
    (for counts). ``hll is None`` means the set is complete. The result does not depend on record order:
    the final level is the smallest at which the sample fits the budget."""
    __slots__ = ("exact", "hll")

    def __init__(self) -> None:
        self.exact: set[int] = set()
        self.hll: bytearray | None = None

    def add(self, h: int, run=None, cap: int = EXACT_CAP) -> None:
        if run is None:
            if self.hll is not None:
                _hll_add(self.hll, h)
                return
            if h in self.exact:
                return
            if len(self.exact) < cap:
                self.exact.add(h)
                return
            self._to_hll()
            _hll_add(self.hll, h)
            return
        if self.hll is not None:
            _hll_add(self.hll, h)
        if not _sampled(h, run.level):
            if self.hll is None:
                self._to_hll()
                _hll_add(self.hll, h)
            return
        if h in self.exact:
            return
        self.exact.add(h)
        run.kept += 1
        if run.kept > run.budget:
            run._raise()

    def _to_hll(self) -> None:
        self.hll = bytearray(_M)
        for x in self.exact:
            _hll_add(self.hll, x)

    def _resample(self, level: int) -> int:
        """Keep the hashes sampled at ``level`` (StRun._raise); returns how many are kept."""
        keep = {x for x in self.exact if _sampled(x, level)}
        if len(keep) < len(self.exact):
            if self.hll is None:
                self._to_hll()
            self.exact = keep
        return len(self.exact)

    def count(self) -> int:
        return len(self.exact) if self.hll is None else max(len(self.exact), _hll_count(self.hll))

    @property
    def is_exact(self) -> bool:
        return self.hll is None


NO_OBJECTS = Distinct()   # shared, never added to: the write / delete set of a bucket without any


def union_count(ds) -> tuple[int, bool]:
    """(distinct count of the union, exact?) of Distinct sets."""
    ds = [d for d in ds if d is not None]
    if all(d.hll is None for d in ds):
        u: set[int] = set()
        for d in ds:
            u |= d.exact
        return len(u), True
    reg = bytearray(_M)
    n_exact = 0
    for d in ds:
        if d.hll is not None:
            for i, v in enumerate(d.hll):
                if v > reg[i]:
                    reg[i] = v
        else:
            for x in d.exact:
                _hll_add(reg, x)
            n_exact = max(n_exact, len(d.exact))
    return max(n_exact, _hll_count(reg)), False


def _bk(d: dict, k, h: int, cap: int, make):
    """Bottom-k retention: ``d`` maps a key to a list whose last item is the key's hash; a new key is kept
    while there is room, else it replaces the kept key with the largest hash when its own is smaller.
    Returns (the key's list or None, (evicted key, its list) or None). The kept keys are the ``cap``
    smallest hashes of all keys seen and their counts are complete, whatever the order of arrival."""
    x = d.get(k)
    if x is not None:
        return x, None
    if len(d) < cap:
        x = d[k] = make(h)
        return x, None
    j = max(d, key=lambda q: d[q][-1])
    if h < d[j][-1]:
        old = d.pop(j)
        x = d[k] = make(h)
        return x, (j, old)
    return None, None


def _small_add(lst: list, x, cap: int) -> None:
    """lst: the ``cap`` smallest distinct values seen (order independent)."""
    if x in lst:
        return
    if len(lst) < cap:
        lst.append(x)
        lst.sort()
    elif x < lst[-1]:
        lst[-1] = x
        lst.sort()


# ------------------------------------------------------------------ the run's fold

class StBucket:
    """One caller's requests within one Config.st_bucket window (pseudo-event of its session)."""
    __slots__ = ("key", "idx", "entity", "kind", "display", "oid", "upn", "appid", "idtyp", "target", "target_type",
                 "auth", "ts", "last", "n", "cls", "ok", "out", "svc", "accts", "subs", "conts", "conts_more", "bin",
                 "bout", "rd", "wr", "dl", "ipd", "ips", "nets", "uas", "ua_raw", "lists", "lconts", "den",
                 "den_first", "den_last", "ok_first", "ok_last", "snapdel", "copies", "copy_n", "acl", "cfgops",
                 "web", "exe", "exe_names", "udk", "skoids", "throttled", "tier", "undel", "samples", "anon",
                 "keys", "tokens", "source", "id", "delegated", "notfound", "proto", "nips", "sas", "sasd", "run",
                 "cdel", "cpu", "level")

    def __init__(self, key: str, idx: int, ts: float) -> None:
        self.key, self.idx, self.ts, self.last, self.n = key, idx, ts, ts, 0
        self.entity = self.kind = self.display = ""
        self.oid = self.upn = self.appid = self.idtyp = self.target = self.target_type = ""
        self.auth = ""
        self.source = "bucket"
        self.id = f"{key}|{idx}"
        self.cls: dict[str, int] = {}
        self.ok: dict[str, int] = {}
        self.out: dict[str, int] = {}
        self.svc: dict[str, int] = {}
        self.accts: dict[str, int] = {}
        self.subs: dict[str, str] = {}       # account -> "sub/rg"
        self.conts: dict[str, list] = {}     # "acct/cont" -> [requests, reads ok, writes ok, deletes ok, lists, hash]
        self.conts_more = 0
        self.bin = self.bout = 0
        self.rd = Distinct()
        self.wr = NO_OBJECTS                 # created at the bucket's first write / delete (memory)
        self.dl = NO_OBJECTS
        self.ipd = Distinct()
        self.ips: dict[str, list] = {}       # ip -> [requests, ok, hash] (bottom-k: _bk)
        self.nips: dict[str, list] = {}      # ... IPs the baseline never saw (StRun.prime), kept on top
        self.nets: dict[str, list] = {}      # network -> [hash] (successful requests)
        self.uas: dict[str, list] = {}       # client family -> [requests, hash]
        self.ua_raw: list[str] = []
        self.lists = 0
        self.lconts: dict[str, list] = {}    # containers listed -> [hash]
        self.den = 0
        self.den_first = self.den_last = self.ok_first = self.ok_last = 0.0
        self.snapdel = self.copy_n = self.acl = self.cfgops = self.web = self.exe = 0
        self.udk = self.throttled = self.tier = self.undel = self.notfound = 0
        self.copies: dict[str, int] = {}     # "out:<account>" / "in:<account>" -> n
        self.exe_names: list[str] = []
        self.skoids: list[str] = []
        self.samples: dict[str, list] = {}
        self.anon: dict[str, list] = {}      # anonymous: ip -> [requests, failures, paths, hash]
        self.keys: list[str] = []
        self.tokens: list[str] = []
        self.sas: list[str] = []             # SAS signature hashes (the smallest SAS_MAX)
        self.sasd: Distinct | None = None    # ... and their distinct count
        self.run = None                      # the StRun (its sample level)
        self.delegated: list[str] = []
        self.proto: dict[str, int] = {}
        self.cdel: list[str] = []            # containers / shares / file systems / tables / queues deleted (the
        #                                      smallest CONTAINERS_MAX "acct/container"), DeleteContainer and the like
        self.cpu = 0                         # copies out of this account whose destination the log does not name
        self.level = 0                       # StRun._widen: the bucket spans st_bucket * 2**level seconds

    def merge(self, o: "StBucket", run=None) -> None:
        """Fold bucket ``o`` (the same caller, a later or earlier window) into this one (StRun._widen). Every
        field is merged the way StRun._fold builds it (sums, minima / maxima, bottom-k sets by hash, the
        earliest names), so a widened bucket is the bucket the same requests would have made at its width,
        whatever order they came in."""
        self.ts = min(self.ts, o.ts)
        self.last = max(self.last, o.last)
        self.n += o.n
        for a, b in ((self.cls, o.cls), (self.ok, o.ok), (self.out, o.out), (self.svc, o.svc), (self.accts, o.accts)):
            for k, v in b.items():
                a[k] = a.get(k, 0) + v
        if o.auth and (not self.auth or o.auth < self.auth):
            self.auth = o.auth
        for k, v in o.subs.items():
            if k not in self.subs and len(self.subs) < 16:
                self.subs[k] = v
        for k, v in o.conts.items():
            c, gone = _bk(self.conts, k, v[-1], CONTAINERS_MAX, lambda h: [0, 0, 0, 0, 0, h])
            if gone is not None:
                self.conts_more += gone[1][0]
            if c is None:
                self.conts_more += v[0]
            else:
                for i in range(5):
                    c[i] += v[i]
        self.conts_more += o.conts_more
        self.bin += o.bin
        self.bout += o.bout
        self.rd = _union(self.rd, o.rd, run)
        self.wr = _union(self.wr, o.wr, run)
        self.dl = _union(self.dl, o.dl, run)
        self.ipd = _union(self.ipd, o.ipd, None)
        if o.sasd is not None:
            self.sasd = _union(self.sasd or Distinct(), o.sasd, None)
        for ip, (r, k, h) in o.nips.items():
            x = self.nips.get(ip) or self.ips.get(ip)
            if x is None:
                x = _bk(self.nips, ip, h, NEW_IPS_MAX, lambda h: [0, 0, h])[0]
                if x is None:
                    x = _bk(self.ips, ip, h, IPS_KEEP, lambda h: [0, 0, h])[0]
            if x is not None:
                x[0] += r
                x[1] += k
        for ip, (r, k, h) in o.ips.items():
            x = self.ips.get(ip) or self.nips.get(ip)
            if x is None:
                x = _bk(self.ips, ip, h, IPS_KEEP, lambda h: [0, 0, h])[0]
            if x is not None:
                x[0] += r
                x[1] += k
        for k, v in o.nets.items():
            _bk(self.nets, k, v[-1], NETS_MAX, lambda h: [h])
        for k, (m, h) in o.uas.items():
            u = _bk(self.uas, k, h, CLIENTS_MAX, lambda h: [0, h])[0]
            if u is not None:
                u[0] += m
        for k, v in o.lconts.items():
            _bk(self.lconts, k, v[-1], CONTAINERS_MAX, lambda h: [h])
        for ip, (r, f, paths, h) in o.anon.items():
            a = _bk(self.anon, ip, h, ANON_IPS_MAX, lambda h: [0, 0, [], h])[0]
            if a is not None:
                a[0] += r
                a[1] += f
                for x in paths:
                    _small_add(a[2], x, ANON_PATHS_MAX)
        for src, dst, m in ((o.ua_raw, self.ua_raw, 3), (o.keys, self.keys, 2), (o.tokens, self.tokens, 4),
                            (o.sas, self.sas, SAS_MAX), (o.skoids, self.skoids, 4), (o.delegated, self.delegated, 4),
                            (o.cdel, self.cdel, CONTAINERS_MAX)):
            for x in src:
                _small_add(dst, x, m)
        for k, v in o.copies.items():
            _cap_add(self.copies, k, v, 16)
        for k, v in o.proto.items():
            _cap_add(self.proto, k, v, 4)
        for k, lst in o.samples.items():
            t = self.samples.setdefault(k, [])
            for ts, x in lst:
                _keep_first(t, ts, x, SAMPLES_MAX)
        for ts, x in o.exe_names:
            _keep_first(self.exe_names, ts, x, SAMPLES_MAX)
        for f in ("lists", "den", "snapdel", "copy_n", "acl", "cfgops", "web", "exe", "udk", "throttled", "tier",
                  "undel", "notfound", "cpu"):
            setattr(self, f, getattr(self, f) + getattr(o, f))
        self.den_first = min(x for x in (self.den_first, o.den_first) if x) if (self.den_first or o.den_first) else 0.0
        self.ok_first = min(x for x in (self.ok_first, o.ok_first) if x) if (self.ok_first or o.ok_first) else 0.0
        self.den_last = max(self.den_last, o.den_last)
        self.ok_last = max(self.ok_last, o.ok_last)


def _union(a: "Distinct", b: "Distinct", run) -> "Distinct":
    """a | b (StBucket.merge): a new set when ``a`` is the shared empty one. With a run, the hashes the union
    no longer holds twice are given back to its budget (StRun.kept)."""
    if b is NO_OBJECTS or (not b.exact and b.hll is None):
        return a
    if a is NO_OBJECTS:
        a = Distinct()
        if run is not None:
            run._distincts.append(a)
    before = len(a.exact) + len(b.exact)
    if a.hll is not None or b.hll is not None:
        if a.hll is None:
            a._to_hll()
        if b.hll is not None:
            for i, v in enumerate(b.hll):
                if v > a.hll[i]:
                    a.hll[i] = v
        else:
            for x in b.exact:
                _hll_add(a.hll, x)
    a.exact |= b.exact
    if run is None and a.hll is None and len(a.exact) > EXACT_CAP:
        a._to_hll()
    b.exact = set()   # b is gone: nothing of it counts any more
    b.hll = None
    if run is not None:
        run.kept -= before - len(a.exact)
    return a


def caller_key(ev) -> tuple[str, str]:
    """(bucket key, auth) of a data-plane request: "o:<oid>" / "u:<upn>" / "a:<appid>" for an Entra
    principal (resolved later), else the credential or anonymous entity (module docstring)."""
    if ev.oid:
        return f"o:{ev.oid}", ev.auth
    if ev.upn:
        return f"u:{ev.upn}", ev.auth
    if ev.appid:
        return f"a:{ev.appid}", ev.auth
    a = ev.auth or "other"
    if a == "anonymous":
        return f"stanon:{ev.account}", a
    if ev.token:
        # the signing key: an account key, or the key every service / account SAS of the account is signed
        # with (one entity for all of them, however many SAS are minted: the SAS is an attribute, ev.sas)
        t = ev.token
    elif a == "accountkey":
        t = h8(f"{ev.account}|{ev.key or 'key'}")
    elif a in ("delegationsas", "sas") and ev.skoid:
        # a user delegation SAS (no key part): its delegating principal
        t = h8(f"{ev.account}|{ev.skoid}")
    elif a == "kerberos" and ev.sid:
        t = ev.sid
    else:
        t = h8(f"{ev.account}|{a}|{ua_family(ev.ua) if ev.ua else '-'}")
    return f"stcred:{ev.account}:{a}:{t}", a


def cred_display(entity: str) -> str:
    if entity.startswith("stanon:"):
        return f"Anonymous access to {entity[7:]}"
    parts = entity.split(":")
    if len(parts) != 4:
        return entity
    acct, a, t = parts[1], parts[2], parts[3]
    label = {"accountkey": "Account key", "sas": "SAS", "delegationsas": "User delegation SAS",
             "kerberos": "Kerberos (no Entra identity)", "localuser": "SFTP / local user"}.get(a, a)
    return f"{label} {t} on {acct}"


UNFORGED_AUTHS = ("oauth", "kerberos")


def internal(ev, patterns) -> bool:
    """A caller of Config.st_internal_agents (counted per account, not sessionized). The user agent is
    chosen by the client, so a user agent pattern alone never exempts a request: it must also come with an
    Entra identity acting for an Azure resource (identity.delegatedResource) or from a private address
    (Azure's own network). A key, SAS or anonymous request with "ObjectReplication/" in its user agent is
    judged like any other. "app:" (an Entra app id) and "rp:" (the delegatedResource's provider) patterns
    match properties the caller cannot choose. An OAuth request with no requester at all (no object id, UPN or
    app id) is Azure's own: object replication logs its reads that way from public Azure addresses
    (Azure-Storage-EventHub-Schema.md 10.9), and a client cannot send an OAuth request without a token naming
    its principal; with a matching user agent it is internal too."""
    if not patterns:
        return False
    ua = ev.ua or ""
    for p in patterns:
        p = str(p)
        if p.startswith("app:"):
            if ev.appid and ev.appid == p[4:].lower() and ev.auth in UNFORGED_AUTHS:
                return True
        elif p.startswith("rp:"):
            if ev.delegated and ev.delegated.startswith(p[3:].lower()):
                return True
        elif p and p in ua and ev.auth in UNFORGED_AUTHS and (ev.delegated or (ev.ip and is_private(ev.ip)) or (
                ev.auth == "oauth" and not (ev.oid or ev.upn or ev.appid))):
            return True
    return False


class StRun:
    """The run's storage state, folded as records arrive (engine.Records): buckets per caller and
    window, Activity Log changes, per-account tallies, parse counters (with the context records under
    parser.CONTEXT_KEY). Bounded; every cap is counted in ``stats``."""

    def __init__(self, cfg: Config | None = None) -> None:
        cfg = cfg or Config()
        self.bucket = float(getattr(cfg, "st_bucket", 300.0)) or 300.0
        self.max_events = getattr(cfg, "st_max_events", None)
        self.max_buckets = getattr(cfg, "st_max_buckets", 40_000)
        self.hash_names = bool(getattr(cfg, "st_hash_names", False))
        self.internal = list(getattr(cfg, "st_internal_agents", []) or [])
        cats = getattr(cfg, "st_categories", None)
        self.categories = {c.lower() for c in cats} if cats else None
        svcs = getattr(cfg, "st_services", None)
        self.services = {s.lower() for s in svcs} if svcs else None
        self.buckets: dict[tuple[str, int], StBucket] = {}
        self.changes: list = []
        self.accounts: dict[str, dict] = {}
        self.tl_budget = [TIMELINE_RUN_HOURS_MAX]   # account-hours of timeline left (timeline_add)
        self.stats: dict = {}
        self.requests = 0
        # object hashes: kept exactly up to the budget, then a coordinated sample (Distinct, _raise)
        self.budget = EXACT_BUDGET
        self.kept = 0
        self.level = 0
        self._distincts: list[Distinct] = []
        # the baseline's addresses and networks (prime): an address outside them is kept in every bucket
        self.known_ips: set[str] | None = None
        self.known_nets: set[str] | None = None
        self._seen: set[int] = set()
        self._seen_old: set[int] = set()
        self._ids: dict[str, object] = {}   # Activity Log change id -> its event
        # widening (_widen): past st_max_buckets, the callers with the most buckets get wider ones
        self.levels: dict[str, int] = {}    # caller key -> its bucket level (width st_bucket * 2**level)
        self.idx_of: dict[str, set] = {}    # caller key -> the indexes of its buckets
        self.per_caller: int | None = None  # the most buckets a caller may hold (None: no limit yet)

    # -- de-duplication (Event Hub delivers at least once)
    def _dup(self, rid: str) -> bool:
        h = h64(rid)
        if h in self._seen or h in self._seen_old:
            return True
        if len(self._seen) >= SEEN_GENERATION:
            self._seen_old, self._seen = self._seen, set()
        self._seen.add(h)
        return False

    def _bump(self, k: str, n: int = 1) -> None:
        self.stats[k] = self.stats.get(k, 0) + n

    def _raise(self) -> None:
        """The object-hash budget is spent: halve the sample (Distinct) until it fits again (counted)."""
        while self.kept > self.budget and self.level < 16:
            self.level += 1
            self.kept = sum(d._resample(self.level) for d in self._distincts)
            self._bump("st_exact_budget_exhausted")
        self.stats["st_sample_level"] = self.level

    def prime(self, store: "StStore | None") -> None:
        """Before the run's records: the addresses and networks the baseline's Storage history knows
        (identities, client families, accounts). A bucket then keeps every address outside them (up to
        NEW_IPS_MAX) however many known addresses share it, so a new network cannot hide behind a busy,
        widely spread workload (st_cred_new_network). Without it (building a baseline, or a caller that
        has no state), a bucket keeps its IPS_KEEP addresses with the smallest hashes."""
        if store is None or not getattr(store, "history", False):
            return
        ips: set[str] = set()
        nets: set[str] = set()
        for group in (store.identities, store.families, store.accounts):
            for p in group.values():
                ips.update(p.get("ips") or ())
                nets.update(p.get("nets") or ())
        self.known_ips, self.known_nets = ips, nets

    def add_record(self, rec: dict, kind: str) -> None:
        """One record of st_category ``kind`` ("storage" | "activity" | "context")."""
        from .parser import add_kv_context, record_to_st, record_to_st_change, record_to_st_context
        if kind == "storage":
            ev = record_to_st(rec, self.stats, self.categories, self.services)
            if ev is not None:
                self.add(ev)
        elif kind == "activity":
            ev = record_to_st_change(rec, self.stats)
            if ev is not None:
                old = self._ids.get(ev.id)
                if old is not None:
                    # the same change twice (an operation's Start and result records, or a redelivery): one
                    # change at its earliest time, with whichever record carries the details
                    self._bump("st_activity_duplicates")
                    if ev.ts < old.ts:
                        old.ts = ev.ts
                    if ev.detail and not old.detail:
                        old.detail, old.target, old.target_type = ev.detail, ev.target, ev.target_type
                        old.pending = ev.pending
                elif len(self.changes) >= RUN_CHANGES_MAX:
                    self._bump("st_activity_dropped")
                else:
                    self._ids[ev.id] = ev
                    self.changes.append(ev)
                    self._tally(ev.account, ev.sub, ev.rg, ev.ts)
        elif kind == "context":
            c = record_to_st_context(rec, self.stats)
            if c is not None and add_kv_context(self.stats, c):
                self._bump(f"context_{c.kind}")

    def _tally(self, acct: str, sub: str, rg: str, ts: float) -> dict | None:
        if not acct:
            return None
        t = self.accounts.get(acct)
        if t is None:
            if len(self.accounts) >= RUN_ACCOUNTS_MAX:
                self._bump("st_accounts_dropped")
                return None
            t = self.accounts[acct] = {"n": 0, "sub": sub, "rg": rg, "svc": {}, "auth": {}, "cls": {}, "out": {},
                                       "bin": 0, "bout": 0, "first": ts, "last": ts, "internal": 0, "internal_agents": {},
                                       "anon_ok": 0, "anon_fail": 0, "denied": 0, "hours": {}, "callers": {},
                                       "tl": {}, "tl_dropped": 0}
        t["sub"] = t["sub"] or sub
        t["rg"] = t["rg"] or rg
        t["first"] = min(t["first"], ts)
        t["last"] = max(t["last"], ts)
        return t

    def add(self, ev) -> None:
        """Fold one data-plane request (parser.StEvent, source "st")."""
        if self._dup(ev.id):
            self._bump("st_duplicates")
            return
        t = self._tally(ev.account, ev.sub, ev.rg, ev.ts)
        if t is not None:
            t["n"] += 1
            t["svc"][ev.service or "?"] = t["svc"].get(ev.service or "?", 0) + 1
            t["auth"][ev.auth] = t["auth"].get(ev.auth, 0) + 1
            t["cls"][ev.cls] = t["cls"].get(ev.cls, 0) + 1
            t["out"][ev.outcome] = t["out"].get(ev.outcome, 0) + 1
            hr = int(ev.ts // 3600)
            _cap_add(t["hours"], hr, 1, 2000)
            lost = timeline_add(t["tl"], hr, ev.cls, budget=self.tl_budget)
            if lost:
                t["tl_dropped"] += lost
                if self.tl_budget[0] <= 0:
                    self._bump("st_timeline_dropped", lost)
            if ev.outcome == "ok":
                t["bin"] += ev.bytes_in
                t["bout"] += ev.bytes_out
            if ev.auth == "anonymous":
                t["anon_ok" if ev.outcome == "ok" else "anon_fail"] += 1
            if ev.outcome in ("denied", "network"):
                t["denied"] += 1
        if internal(ev, self.internal):
            if t is not None:
                t["internal"] += 1
                _cap_add(t["internal_agents"], (ev.ua or ev.delegated or ev.appid)[:60], 1, 8)
            self._bump("st_internal")
            return
        if self.max_events is not None and self.requests >= self.max_events:
            self._bump("st_dropped")
            return
        key, auth = caller_key(ev)
        if t is not None:
            _cap_add(t["callers"], key, 1, 200)
        lvl = self.levels.get(key, 0)
        idx = (int(ev.ts // self.bucket) >> lvl) << lvl
        b = self.buckets.get((key, idx))
        if b is None:
            if len(self.buckets) >= self.max_buckets and not self._widen(key) and \
                    not self._absorb(key, int(ev.ts // self.bucket)):
                self._bump("st_dropped_buckets")
                return
            lvl = self.levels.get(key, 0)
            idx = (int(ev.ts // self.bucket) >> lvl) << lvl
            b = self.buckets.get((key, idx))
        if b is None:
            b = self.buckets[(key, idx)] = StBucket(key, idx, ev.ts)
            b.oid, b.upn, b.appid, b.auth = ev.oid, ev.upn, ev.appid, auth
            b.run = self
            b.level = lvl
            self._distincts.append(b.rd)
            mine = self.idx_of.setdefault(key, set())
            mine.add(idx)
            if self.per_caller is not None and len(mine) > self.per_caller:
                self._raise_caller(key)
                self._compact()
                lvl = self.levels.get(key, 0)
                b = self.buckets[(key, (idx >> lvl) << lvl)]
        self.requests += 1
        self._fold(b, ev)

    # -- widening: bounded buckets without dropping a caller (Config.st_max_buckets)
    def _widen(self, key: str) -> bool:
        """The run holds st_max_buckets buckets and a request needs a new one. Rather than drop it (first come,
        first served: the aggregate would depend on the order of the records, and a few always-on callers
        would use the cap up within hours), lower the most buckets a caller may hold (``per_caller``: 4096,
        then halved) and widen the buckets of every caller above it, a level at a time (5, 10, 20 ... min,
        StBucket.merge), until the run fits. Bursty callers keep their 5-minute buckets; always-on ones get
        wider ones. The levels reached depend only on the records, not on their order (each caller's level is
        the lowest that keeps it within the final per_caller). False when nothing can be widened any more (a
        caller per bucket, or every busy caller at ST_LEVEL_MAX): the request is then dropped and counted."""
        while len(self.buckets) >= self.max_buckets:
            pc = 4096 if self.per_caller is None else self.per_caller // 2
            if pc < 1:
                return False
            self.per_caller = pc
            for k in [k for k, ix in self.idx_of.items() if len(ix) > pc]:
                self._raise_caller(k)
            self._compact()
        return True

    def _absorb(self, key: str, i0: int) -> bool:
        """No room left and nothing to widen: a caller that already has buckets widens its own until the request
        falls in one of them (up to ST_LEVEL_MAX), rather than lose it. False for a caller with no bucket."""
        if not self.idx_of.get(key):
            return False
        self._raise_caller(key, i0)
        lvl = self.levels.get(key, 0)
        return ((i0 >> lvl) << lvl) in self.idx_of[key]

    def _raise_caller(self, key: str, until: int | None = None) -> None:
        """Widen ``key``'s buckets a level at a time until it holds per_caller buckets (or, with ``until``, a bucket
        that index falls in) or reaches ST_LEVEL_MAX."""
        mine = self.idx_of[key]

        def more(lvl: int) -> bool:
            if until is not None:
                return ((until >> lvl) << lvl) not in mine
            return len(mine) > self.per_caller
        while more(self.levels.get(key, 0)) and self.levels.get(key, 0) < ST_LEVEL_MAX:
            lvl = self.levels.get(key, 0) + 1
            self.levels[key] = lvl
            new: set[int] = set()
            for i in sorted(mine):
                b = self.buckets.pop((key, i))
                j = (i >> lvl) << lvl
                t = self.buckets.get((key, j))
                if t is None:
                    b.idx, b.id, b.level = j, f"{key}|{j}", lvl
                    self.buckets[(key, j)] = b
                    new.add(j)
                else:
                    t.merge(b, self)
            self.idx_of[key] = mine = new
            self._bump("st_widened")
            self.stats["st_bucket_level_max"] = max(self.stats.get("st_bucket_level_max", 0), lvl)
        self.stats["st_widened_callers"] = len(self.levels)

    def _compact(self) -> None:
        """Forget the object sets of merged buckets (StBucket.merge emptied them): the live buckets' sets."""
        if len(self._distincts) > 3 * len(self.buckets) + 1024:
            self._distincts = [d for b in self.buckets.values() for d in (b.rd, b.wr, b.dl) if d is not NO_OBJECTS]

    def _fold(self, b: StBucket, ev) -> None:
        b.n += 1
        b.ts = min(b.ts, ev.ts)
        b.last = max(b.last, ev.ts)
        cls, ok = ev.cls, ev.outcome == "ok"
        b.cls[cls] = b.cls.get(cls, 0) + 1
        b.out[ev.outcome] = b.out.get(ev.outcome, 0) + 1
        if ok:
            b.ok[cls] = b.ok.get(cls, 0) + 1
        if ev.service:
            b.svc[ev.service] = b.svc.get(ev.service, 0) + 1
        if ev.protocol:
            _cap_add(b.proto, ev.protocol, 1, 4)
        if ev.auth != b.auth and ev.auth:
            b.auth = b.auth or ev.auth
        b.accts[ev.account] = b.accts.get(ev.account, 0) + 1
        if ev.account not in b.subs and len(b.subs) < 16:
            b.subs[ev.account] = f"{ev.sub}/{ev.rg}"
        ck = f"{ev.account}/{ev.container}" if ev.container else ""
        if ck:
            c, gone = _bk(b.conts, ck, h64(ck), CONTAINERS_MAX, lambda h: [0, 0, 0, 0, 0, h])
            if gone is not None:
                b.conts_more += gone[1][0]
            if c is None:
                b.conts_more += 1
            else:
                c[0] += 1
                if ok:
                    i = 1 if cls == "copy" and ev.peer_dir == "out" else \
                        {"read": 1, "write": 2, "copy": 2, "delete": 3, "list": 4}.get(cls)
                    if i:
                        c[i] += 1
        objkey = f"{ev.account}/{ev.container}/{ev.obj}" if ev.obj else ""
        run = self
        if ok:
            b.ok_first = min(b.ok_first, ev.ts) if b.ok_first else ev.ts
            b.ok_last = max(b.ok_last, ev.ts)
            if cls == "read":
                b.bout += ev.bytes_out
                if objkey:
                    b.rd.add(h64(objkey), run)
                    self._sample(b, "read", ev)
            elif cls in ("write", "copy"):
                b.bin += ev.bytes_in
                op = ev.op.lower()
                if objkey and cls == "copy" and ev.peer_dir == "out":
                    # the source side of a server-side copy (CopyBlobSource ...): the object leaves the account,
                    # a read for the bulk-read windows (ST-016 when the destination is not logged)
                    b.rd.add(h64(objkey), run)
                    self._sample(b, "read", ev)
                    if not ev.peer:
                        b.cpu += 1
                # a copy out writes in the other account, not this one (or a read then a write of the same
                # names would look like an overwrite in place)
                if objkey and (cls == "copy" and ev.peer_dir != "out" or cls == "write" and op in CONTENT_WRITES):
                    if b.wr is NO_OBJECTS:
                        b.wr = Distinct()
                        self._distincts.append(b.wr)
                    b.wr.add(h64(objkey), run)
                    self._sample(b, "write", ev)
                if objkey and ev.obj.lower().endswith(EXE_SUFFIXES) and op in CONTENT_WRITES:
                    b.exe += 1
                    _keep_first(b.exe_names, ev.ts, self._name(ev), SAMPLES_MAX)
                if ev.container == "$web":
                    b.web += 1
            elif cls == "delete":
                if objkey or ev.container:
                    if b.dl is NO_OBJECTS:
                        b.dl = Distinct()
                        self._distincts.append(b.dl)
                    b.dl.add(h64(objkey or ck), run)
                    self._sample(b, "delete", ev)
                if ck and not ev.obj and ev.op.lower() in CONTAINER_DELETES:
                    _small_add(b.cdel, ck, CONTAINERS_MAX)
                if "s" in ev.flags:
                    b.snapdel += 1
            elif cls == "list":
                b.lists += 1
                if ev.container:
                    _bk(b.lconts, ck, h64(ck), CONTAINERS_MAX, lambda h: [h])
            elif cls == "config":
                b.cfgops += 1
            elif cls == "acl" and ev.op.lower().startswith("set"):
                b.acl += 1
            elif cls == "credential":
                b.udk += 1
            elif cls == "tier":
                b.tier += 1
            elif cls == "undelete":
                b.undel += 1
            if cls == "copy":
                b.copy_n += 1
                if ev.peer:
                    _cap_add(b.copies, f"{ev.peer_dir or 'out'}:{ev.peer}", 1, 16)
        elif ev.outcome in ("denied", "network"):
            b.den += 1
            b.den_first = min(b.den_first, ev.ts) if b.den_first else ev.ts
            b.den_last = max(b.den_last, ev.ts)
        elif ev.outcome == "throttled":
            b.throttled += 1
        elif ev.outcome == "notfound":
            b.notfound += 1
        if cls == "list" and not ok:
            b.lists += 1
        if ev.ip:
            hip = h64(ev.ip)
            b.ipd.add(hip)
            x = b.ips.get(ev.ip) or b.nips.get(ev.ip)
            if x is None:
                net = network(ev.ip)
                if self.known_ips is not None and ev.ip not in self.known_ips and net not in self.known_nets \
                        and not is_private(ev.ip):
                    x = _bk(b.nips, ev.ip, hip, NEW_IPS_MAX, lambda h: [0, 0, h])[0]
                if x is None:
                    x = _bk(b.ips, ev.ip, hip, IPS_KEEP, lambda h: [0, 0, h])[0]
            if x is not None:
                x[0] += 1
                x[1] += ok
            if ok and (x is None or x[1] == 1):   # a network is noted at an address's first success
                net = network(ev.ip)
                if net:
                    _bk(b.nets, net, h64(net), NETS_MAX, lambda h: [h])
        if ev.ua:
            fam = ua_family(ev.ua)
            u = _bk(b.uas, fam, h64(fam), CLIENTS_MAX, lambda h: [0, h])[0]
            if u is not None:
                u[0] += 1
            _small_add(b.ua_raw, ev.ua, 3)
        if ev.key:
            _small_add(b.keys, ev.key, 2)
        if ev.token:
            _small_add(b.tokens, ev.token, 4)
        if ev.sas:
            if b.sasd is None:
                b.sasd = Distinct()
            b.sasd.add(h64(ev.sas))
            _small_add(b.sas, ev.sas, SAS_MAX)
        if ev.skoid:
            _small_add(b.skoids, ev.skoid, 4)
        if ev.delegated:
            _small_add(b.delegated, ev.delegated, 4)
        if ev.auth == "anonymous" and ev.ip:
            a = _bk(b.anon, ev.ip, h64(ev.ip), ANON_IPS_MAX, lambda h: [0, 0, [], h])[0]
            if a is not None:
                a[0] += 1
                a[1] += not ok
                _small_add(a[2], h64(objkey or ck or ev.account) & 0xFFFFFFFF, ANON_PATHS_MAX)

    def _name(self, ev) -> str:
        n = f"{ev.account}/{ev.container}/{ev.obj}"[:200]
        return name_hash(n) if self.hash_names else n

    def _sample(self, b: StBucket, k: str, ev) -> None:
        s = b.samples.get(k)
        if s is None:
            s = b.samples[k] = []
        _keep_first(s, ev.ts, self._name(ev), SAMPLES_MAX)

    # -- after the run's records
    def apply_bodies(self) -> None:
        from .parser import apply_st_bodies
        if any(e.pending for e in self.changes):
            self.changes = apply_st_bodies(self.changes, self.stats)

    def items(self) -> list:
        """Buckets and changes, in time order."""
        out = list(self.buckets.values()) + list(self.changes)
        out.sort(key=lambda e: (e.ts, e.id))
        return out

    def context(self) -> list:
        from .parser import kv_context
        return kv_context(self.stats)

    def counts(self) -> dict:
        return {"requests": self.requests, "buckets": len(self.buckets), "changes": len(self.changes),
                "accounts": len(self.accounts), "context": len(self.context()),
                **{k: v for k, v in sorted(self.stats.items()) if not k.startswith("_") and isinstance(v, int)}}


EXE_CODE = (".exe", ".dll", ".js", ".hta", ".lnk", ".msi", ".ps1", ".vbs", ".scr", ".bat", ".cmd", ".jar")
EXE_SUFFIXES = (".exe", ".dll", ".js", ".hta", ".iso", ".zip", ".lnk", ".msi", ".ps1", ".vbs", ".scr", ".bat",
                ".cmd", ".img", ".jar")


# ------------------------------------------------------------------ identity resolution

def resolve_all(run: StRun | None, signins=(), kv_store=None, entities=(), kv_events=()) -> list:
    """Buckets and changes of the run with their callers resolved, in time order (module docstring). Uses the
    Key Vault identity map (keyvault.IdMap: the run's sign-ins, the baseline's app id map, the run's Key
    Vault and Storage claims)."""
    if run is None:
        return []
    from .keyvault import IdMap
    run.apply_bodies()
    items = run.items()
    ids = IdMap.build(signins, kv_store, entities, list(kv_events or ()) + [e for e in items if e.source == "activity"])
    ids.learn_events([b for b in items if b.source == "bucket" and (b.oid or b.upn)])
    for e in items:
        _resolve(e, ids)
    return [e for e in items if e.entity]


def _resolve(e, ids) -> None:
    if e.source == "bucket" and not (e.oid or e.upn or e.appid):
        e.entity = e.key
        e.kind = "anon" if e.key.startswith("stanon:") else "cred"
        e.display = cred_display(e.key)
        return
    if e.oid and e.oid in ids.oids:
        e.entity, e.kind, e.display = ids.oids[e.oid]
    elif e.upn:
        e.entity, e.kind, e.display = e.upn, "user", ids.displays.get(e.upn, e.upn)
    elif not e.oid and e.appid and e.appid in ids.appids:
        e.entity, e.kind, e.display = ids.appids[e.appid]
    elif e.oid:
        hint = "sp" if e.idtyp == "app" else "user" if e.idtyp == "user" else ""
        e.entity, e.kind, e.display = ids.unknown(e.oid, hint)
    elif e.appid:
        e.entity, e.kind, e.display = f"kvcaller:{e.appid}", "sp", f"Azure caller {e.appid}"
    else:
        e.entity = e.kind = e.display = ""
    if e.display.startswith("Key Vault caller "):
        e.display = "Azure caller " + e.display[len("Key Vault caller "):]
    if e.source == "activity" and e.target:
        e.target_entity = ids.by_oid(e.target, e.target_type)[0]


# ------------------------------------------------------------------ session aggregate

def _detail_value(detail, key: str) -> str | None:
    for d in detail or ():
        if d.startswith(key + "="):
            return d[len(key) + 1:]
    return None


def ok_ips(st: dict) -> list[str]:
    """Every address a session's successful requests came from that the aggregate kept (its shown IPs are
    the busiest only)."""
    x = st.get("_ips_ok")
    if x is not None:
        return list(x)
    return [ip for ip, v in st.get("ips", {}).items() if v.get("ok")]


def _change_dict(c) -> dict:
    return {"ts": c.ts, "kind": c.cls, "op": c.op, "account": c.account, "scope": c.scope, "sub": c.sub,
            "rg": c.rg, "container": c.container, "detail": list(c.detail), "outcome": c.outcome,
            "target": c.target, "target_entity": c.target_entity, "ip": c.ip}


def _window_max(bs: list, window: float, fn, bucket: float = 300.0) -> tuple:
    """max over windows of fn(buckets): a window starts at each bucket and holds the buckets whose index
    is less than window / bucket after it, so it never spans more than ``window`` of requests (a burst that
    straddles a bucket boundary can be seen in part: thresholds are "within at most the window");
    returns (value, the window's first request)."""
    n = max(1, int(round(window / bucket))) if bucket > 0 else 1
    best, at = 0, 0.0
    j = 0
    for i, b in enumerate(bs):
        if j < i:
            j = i
        while j < len(bs) and bs[j].idx - b.idx < n:
            j += 1
        v = fn(bs[i:j])
        if v > best:
            best, at = v, b.ts
    return best, at


def aggregate_st(items, cfg: Config, hashed: bool = False) -> dict:
    """A session's storage buckets and changes -> its storage aggregate (SessionAgg.st). Bounded."""
    bs = sorted((x for x in items if x.source == "bucket"), key=lambda b: (b.idx, b.ts, b.id))
    chg = sorted((x for x in items if x.source == "activity"), key=lambda c: (c.ts, c.id))
    cls, ok, out, svc, accts, auth = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    conts: dict[str, list] = {}
    conts_more = 0
    ips: dict[str, list] = {}
    nets: set[str] = set()
    uas, copies, proto = Counter(), Counter(), Counter()
    samples: dict[str, list] = {}
    keys, tokens, skoids, delegated, exe_pairs, ua_raw = [], [], [], [], [], []
    subs: dict[str, str] = {}
    hours = Counter()
    n = bin_ = bout = den = snapdel = copy_n = acl = cfgops = web = exe = udk = thr = tier = undel = lists = nf = 0
    anon: dict[str, list] = {}
    nips: dict[str, list] = {}
    nets_d: dict[str, list] = {}
    uas_d: dict[str, list] = {}
    sas: list[str] = []
    lvl = max((b.run.level for b in bs if getattr(b, "run", None) is not None), default=0)
    for b in bs:
        n += b.n
        cls.update(b.cls)
        ok.update(b.ok)
        out.update(b.out)
        svc.update(b.svc)
        accts.update(b.accts)
        auth[b.auth] += b.n
        proto.update(b.proto)
        for a, s in b.subs.items():
            subs.setdefault(a, s)
        for k, v in b.conts.items():
            c, gone = _bk(conts, k, v[-1], CONTAINERS_MAX, lambda h: [0, 0, 0, 0, 0, h])
            if gone is not None:
                conts_more += gone[1][0]
            if c is None:
                conts_more += v[0]
            else:
                for i in range(5):
                    c[i] += v[i]
        conts_more += b.conts_more
        for src, dst, cap in ((b.ips, ips, IPS_SESSION), (b.nips, nips, NEW_IPS_MAX)):
            for ip, (r, o, h) in src.items():
                x = dst.get(ip)
                if x is None and dst is ips:
                    x = nips.get(ip)
                if x is None:
                    x = _bk(dst, ip, h, cap, lambda h: [0, 0, h])[0]
                    if x is None and dst is nips:
                        x = _bk(ips, ip, h, IPS_SESSION, lambda h: [0, 0, h])[0]
                if x is not None:
                    x[0] += r
                    x[1] += o
        for k, v in b.nets.items():
            _bk(nets_d, k, v[-1], NETS_MAX, lambda h: [h])
        for k, (m, h) in b.uas.items():
            u = _bk(uas_d, k, h, CLIENTS_MAX, lambda h: [0, h])[0]
            if u is not None:
                u[0] += m
        for x in b.sas:
            _small_add(sas, x, SAS_MAX)
        copies.update(b.copies)
        for k, s in b.samples.items():
            t = samples.setdefault(k, [])
            for ts, x in s:
                _keep_first(t, ts, x, SAMPLES_MAX)
        for ts, x in b.exe_names:
            _keep_first(exe_pairs, ts, x, SAMPLES_MAX)
        for src, dst, m in ((b.keys, keys, 2), (b.tokens, tokens, 4), (b.skoids, skoids, 4),
                            (b.delegated, delegated, 4), (b.ua_raw, ua_raw, 3)):
            for x in src:
                _small_add(dst, x, m)
        bin_ += b.bin
        bout += b.bout
        den += b.den
        snapdel += b.snapdel
        copy_n += b.copy_n
        acl += b.acl
        cfgops += b.cfgops
        web += b.web
        exe += b.exe
        udk += b.udk
        thr += b.throttled
        tier += b.tier
        undel += b.undel
        lists += b.lists
        nf += b.notfound
        hours[_hour(b.ts)] += b.n
        for ip, (r, f, paths, h) in b.anon.items():
            a = _bk(anon, ip, h, ANON_IPS_MAX, lambda h: [0, 0, [], h])[0]
            if a is not None:
                a[0] += r
                a[1] += f
                for x in paths:
                    _small_add(a[2], x, ANON_PATHS_MAX)
    nets = set(nets_d)
    for k, (m, _h) in uas_d.items():
        uas[k] = m
    sas_n = union_count([b.sasd for b in bs if b.sasd is not None])[0] if sas else 0
    objs_read, exact_r = union_count([b.rd for b in bs])
    objs_written, exact_w = union_count([b.wr for b in bs])
    objs_deleted, exact_d = union_count([b.dl for b in bs])
    ip_n, _ = union_count([b.ipd for b in bs])
    W = cfg.st_bulk_window
    B = float(getattr(cfg, "st_bucket", 300.0)) or 300.0
    read_burst, read_at = _window_max(bs, W, lambda w: union_count([x.rd for x in w])[0], B)
    bytes_burst, _ = _window_max(bs, W, lambda w: sum(x.bout for x in w), B)
    cont_burst, _ = _window_max(bs, W, lambda w: len({k for x in w for k, v in x.conts.items() if v[1]}), B)
    list_burst, list_at = _window_max(bs, cfg.st_enum_window, lambda w: sum(x.lists for x in w), B)
    lconts_burst, lc_at = _window_max(bs, cfg.st_enum_window, lambda w: len({k for x in w for k in x.lconts}), B)
    acct_burst, _ = _window_max(bs, cfg.st_cross_window,
                                lambda w: len({a for x in w for a in x.accts if x.ok.get("read") or x.ok.get("list")}), B)
    del_burst, _ = _window_max(bs, cfg.st_delete_window, lambda w: union_count([x.dl for x in w])[0], B)
    del_conts, _ = _window_max(bs, cfg.st_delete_window,
                               lambda w: len({k for x in w for k, v in x.conts.items() if v[3]}), B)
    ow_burst, _ = _window_max(bs, cfg.st_overwrite_window, lambda w: _overwrites(w, lvl), B)
    rn_burst, _ = _window_max(bs, cfg.st_overwrite_window, lambda w: _renamed(w, lvl), B)
    cdel_burst, _ = _window_max(bs, cfg.st_delete_window, lambda w: len({k for x in w for k in x.cdel}), B)
    cpu_burst, _ = _window_max(bs, cfg.st_copy_window, lambda w: sum(x.cpu for x in w), B)
    cdel: list[str] = []
    for b in bs:
        for x in b.cdel:
            _small_add(cdel, x, CONTAINERS_MAX)
    copy_burst, _ = _window_max(bs, cfg.st_copy_window, lambda w: sum(x.copy_n for x in w), B)
    # a discovery burst followed by reads: distinct objects read from the burst's start on, within twice
    # the enumeration window
    list_then_read = 0
    starts = [t for t in (list_at, lc_at) if t]
    if (list_burst >= cfg.st_enum_lists or lconts_burst >= cfg.st_enum_containers) and starts:
        t0 = min(starts)
        list_then_read = union_count([b.rd for b in bs if t0 <= b.ts < t0 + 2 * cfg.st_enum_window])[0]
    # denied then success: >= st_denied_min refusals within the window, then a success after them
    den_success, den_ts = 0, 0.0
    for i, b in enumerate(bs):
        if not b.den:
            continue
        acc, last_d = 0, 0.0
        for x in bs[i:]:
            if x.ts - b.ts >= cfg.st_denied_window:
                break
            acc += x.den
            last_d = max(last_d, x.den_last)
            if acc >= cfg.st_denied_min and x.ok_last > last_d and x.ok_last - b.den_first <= cfg.st_denied_window:
                den_success, den_ts = acc, x.ok_last
                break
        if den_success:
            break
    hunt = {}
    for ip, (r, f, paths, _h) in anon.items():
        if len(paths) >= cfg.st_hunt_paths and f * 2 > r:
            hunt[ip] = [len(paths), f, r]
    hunt = dict(sorted(hunt.items(), key=lambda kv: (-kv[1][0], kv[0]))[:8])
    # object hashes for the 24 h coverage (link, StStore.update): the st_session_objects with the smallest
    # sample bits (order independent; the HyperLogLog rank uses other bits), the rest counted
    allr: set[int] = set()
    for b in bs:
        allr |= b.rd.exact
    cap = cfg.st_session_objects
    hh = sorted(sorted(allr, key=lambda h: ((h >> 8) & 0xFFFFFF, h))[:cap]) if len(allr) > cap else sorted(allr)
    rh_more = max(0, len(allr) - cap)
    # the busiest IPs are shown; every kept IP (and those the baseline never saw) serve novelty and learning
    allips = {**ips, **nips}
    shown = sorted(allips.items(), key=lambda kv: (-kv[1][0], kv[0]))[:IPS_MAX]
    return {
        "requests": n, "activity": len(chg), "first": bs[0].ts if bs else (chg[0].ts if chg else 0.0),
        "last": max([b.last for b in bs] + [c.ts for c in chg] or [0.0]),
        "accounts": dict(sorted(accts.items())), "subs": dict(sorted(subs.items())),
        "services": dict(sorted(svc.items())), "auth": dict(sorted((k, v) for k, v in auth.items() if k)),
        "ops": {c: cls[c] for c in ST_OP_CLASS_ORDER if cls.get(c)}, "ok_ops": {c: ok[c] for c in ST_OP_CLASS_ORDER if ok.get(c)},
        "outcomes": dict(sorted(out.items())), "bytes_in": bin_, "bytes_out": bout,
        "objects_read": objs_read, "objects_written": objs_written, "objects_deleted": objs_deleted,
        "objects_exact": exact_r and exact_w and exact_d,
        "containers": {k: {"requests": v[0], "read": v[1], "write": v[2], "delete": v[3], "list": v[4]}
                       for k, v in sorted(conts.items())}, "containers_more": conts_more,
        "read_burst": read_burst, "read_burst_at": read_at, "bytes_burst": bytes_burst, "cont_burst": cont_burst,
        "list_burst": list_burst, "list_containers": lconts_burst, "list_then_read": list_then_read,
        "acct_burst": acct_burst, "delete_burst": del_burst, "delete_containers": del_conts,
        "overwrite_burst": max(ow_burst, rn_burst), "rewrite_burst": ow_burst, "rename_burst": rn_burst,
        "container_deletes": cdel, "container_delete_burst": cdel_burst, "copy_unknown_burst": cpu_burst,
        "copy_burst": copy_burst, "copies": dict(sorted(copies.items())),
        "copy_n": copy_n, "denied": den, "denied_then_success": den_success, "denied_success_at": den_ts,
        "snapshot_deletes": snapdel, "acl_writes": acl, "config_writes": cfgops, "web_writes": web,
        "exe_uploads": exe, "exe_names": [x for _, x in sorted(exe_pairs)], "udk": udk, "throttled": thr, "tier": tier, "undelete": undel,
        "lists": lists, "notfound": nf,
        "ips": {ip: {"requests": v[0], "ok": v[1]} for ip, v in sorted(shown)}, "ip_count": ip_n,
        "_ips_ok": sorted(ip for ip, v in allips.items() if v[1]), "ips_more": max(0, ip_n - len(shown)),
        "_ips_seen": sorted(allips),   # every kept address (IPS_SESSION + NEW_IPS_MAX): the search index (lookup)
        "networks": sorted(nets), "clients": dict(sorted(uas.items())), "user_agents": ua_raw,
        "protocols": dict(sorted(proto.items())), "keys": keys, "tokens": tokens, "sas": sas, "sas_count": sas_n,
        "skoids": skoids,
        "delegated": delegated, "hunt": hunt, "samples": {k: [x for _, x in sorted(v)] for k, v in samples.items()}, "hours": {str(k): v for k, v in sorted(hours.items())},
        "changes": [_change_dict(c) for c in chg[:CHANGES_MAX]], "changes_more": max(0, len(chg) - CHANGES_MAX),
        "linked": [], "_rh": hh, "objects_hashes_more": rh_more, "sample_level": lvl,
    }


def _overwrites(w, level: int = 0) -> int:
    """Objects read and rewritten in place within the window: exact while every set is complete, else
    the coordinated sample's intersection scaled up (Distinct: the read and write sets keep the same
    sampled objects, whatever the run's volume)."""
    r: set[int] = set()
    wr: set[int] = set()
    complete = True
    for x in w:
        r |= x.rd.exact
        wr |= x.wr.exact
        complete = complete and x.rd.hll is None and x.wr.hll is None
    both = r & wr
    if complete or level == 0:
        return len(both)
    return sum(1 for h in both if _sampled(h, level)) << level


def _renamed(w, level: int = 0) -> int:
    """Objects read and then deleted within the window while at least as many new objects were written (read,
    write under a new name such as <name>.locked, delete the original: encryption by copy), the smaller of the
    two: exact while every set is complete, else scaled up from the coordinated sample like _overwrites."""
    r: set[int] = set()
    wr: set[int] = set()
    dl: set[int] = set()
    complete = True
    for x in w:
        r |= x.rd.exact
        wr |= x.wr.exact
        dl |= x.dl.exact
        complete = complete and x.rd.hll is None and x.wr.hll is None and x.dl.hll is None
    if not dl or not wr:
        return 0
    gone = r & dl
    new = wr - r
    if complete or level == 0:
        return min(len(gone), len(new))
    return min(sum(1 for h in gone if _sampled(h, level)), sum(1 for h in new if _sampled(h, level))) << level


# ------------------------------------------------------------------ cross-session links

def _in_scope(change: dict, account: str, subs: dict) -> bool:
    """Whether a change (account or parent scope) covers ``account``."""
    if change.get("account"):
        return change["account"] == account
    sr = subs.get(account, "/")
    sub, rg = sr.split("/", 1) if "/" in sr else (sr, "")
    if change.get("scope") == "subscription":
        return change.get("sub") == sub
    if change.get("scope") == "resource_group":
        return change.get("sub") == sub and change.get("rg") == rg
    return change.get("scope") == "management_group"


def link(aggs, cfg: Config, store: "StStore | None" = None) -> None:
    """Cross-session joins, before fingerprinting (engine.to_aggs): listKeys then the account key used
    from a new address (ST-002), a storage role granted then the grantee's first data access (ST-028),
    public access opened then anonymous reads (ST-009/010/008), a local user created then used (ST-032),
    and the 24 h read coverage of an identity (ST-014). Findings go to agg.st["linked"]."""
    st_aggs = [a for a in aggs if a.st]
    if not st_aggs:
        return
    changes = []
    for a in st_aggs:
        for c in a.st["changes"]:
            if c["outcome"] == "ok":
                changes.append((c["ts"], a, c))
    changes.sort(key=lambda x: (x[0], x[1].session_id))
    # the configuration before each change (the baseline's StStore.config, then the run's earlier changes):
    # _change_signals judges a change to a weaker value, not the value a re-applied template carries
    conf: dict[str, dict] = {}
    for ts, src, c in changes:
        vals = config_values(c)
        if not vals or not c["account"]:
            continue
        cur = conf.get(c["account"])
        if cur is None:
            cur = conf[c["account"]] = dict((store.config.get(c["account"]) or {}) if store is not None else {})
        c["prev"] = {k: cur.get(k) for k in vals}
        cur.update(vals)

    def add(agg, kind, sev, text, refs=()):
        if not any(x["kind"] == kind and x["text"] == text for x in agg.st["linked"]):
            agg.st["linked"].append({"kind": kind, "severity": sev, "text": text, "refs": list(refs)})

    for ts, src, c in changes:
        k = c["kind"]
        if k == "list_keys":
            # every Shared Key credential of the account: the account key itself, and a service / account SAS
            # signed with it (the usual way AzCopy and Storage Explorer use a listed key); the lister's own
            # address is not a new place (the portal and Storage Explorer on the admin's workstation)
            for a in st_aggs:
                if a is src or not a.entity.startswith((f"stcred:{c['account']}:accountkey:",
                                                        f"stcred:{c['account']}:sas:")):
                    continue
                if not (0 <= a.st["first"] - ts <= cfg.st_listkeys_window or
                        a.start <= ts <= a.end and a.st["last"] >= ts):
                    continue
                known = set((store.identities.get(a.entity) or {}).get("ips", {})) if store is not None else set()
                fresh = [ip for ip in ok_ips(a.st) if ip not in known and ip != c.get("ip")]
                if fresh:
                    mins = max(0.0, (a.st["first"] - ts) / 60)
                    what = "Account key" if ":accountkey:" in a.entity else "A SAS signed with an account key"
                    add(a, "st_key_listed_then_used", 3,
                        f"{what} of {c['account']} used from {', '.join(fresh[:3])} (new for this credential) "
                        f"{mins:.0f} min after {src.display} listed the keys", ("ST-002", "ST-001"))
                    add(src, "st_key_listed_then_used", 3,
                        f"Listed the keys of {c['account']}; {what.lower()} was used from {', '.join(fresh[:3])} "
                        f"{mins:.0f} min later", ("ST-002", "ST-001"))
        elif k == "role_assignment" and c.get("target_entity"):
            role = _detail_value(c["detail"], "role") or ""
            for a in st_aggs:
                if a.entity != c["target_entity"] or a is src and a.st["first"] < ts:
                    continue
                if not (0 <= a.st["last"] - ts and a.st["first"] - ts <= cfg.st_grant_window):
                    continue
                used = [x for x in a.st["accounts"] if _in_scope(c, x, a.st["subs"])]
                if used and sum(a.st["ok_ops"].get(x, 0) for x in ("read", "list", "write", "delete", "copy")):
                    add(a, "st_grant_then_use", 3,
                        f"Storage data access on {', '.join(used[:3])} within {cfg.st_grant_window / 60:.0f} min of "
                        f"a role grant ({role or 'role'}) by {src.display}", ("ST-028",))
        elif (k == "account_write" and str(_detail_value(c["detail"], "allowBlobPublicAccess")).lower() == "true") or \
                (k == "container_write" and str(_detail_value(c["detail"], "publicAccess") or "none").lower()
                 not in ("none", "")):
            for a in st_aggs:
                if a.entity != f"stanon:{c['account']}":
                    continue
                if 0 <= a.st["first"] - ts <= cfg.st_public_window or a.start <= ts <= a.end:
                    reads = a.st["ok_ops"].get("read", 0) + a.st["ok_ops"].get("list", 0)
                    if reads:
                        add(a, "st_public_then_read", 3,
                            f"{reads} anonymous reads of {c['account']} after {src.display} opened it to public access "
                            f"({CHANGE_KINDS.get(k, k)})", ("ST-009", "ST-010", "ST-008"))
        elif k == "local_user" or (k == "account_write" and (str(_detail_value(c["detail"], "isSftpEnabled")).lower()
                                                               == "true" or str(_detail_value(
                                                                   c["detail"], "isLocalUserEnabled")).lower() == "true")):
            for a in st_aggs:
                if not a.entity.startswith(f"stcred:{c['account']}:localuser:"):
                    continue
                if 0 <= a.st["first"] - ts <= 86400:
                    add(a, "st_sftp_local_user", 3,
                        f"SFTP / local user access to {c['account']} after {src.display} created or enabled local users",
                        ("ST-032",))
    # one account key or SAS from many addresses over 24 h, across its sessions (ST-004 / ST-005): a leaked key
    # used in bursts hours apart is a session each, none of them wide
    creds: dict[str, list] = {}
    for a in st_aggs:
        if a.kind == "cred" and next(iter(a.st["auth"]), "") in ("accountkey", "sas", "delegationsas"):
            creds.setdefault(a.entity, []).append(a)
    for ent, xs in creds.items():
        if len(xs) < 2:
            continue
        xs.sort(key=lambda a: (a.start, a.session_id))
        auth = next(iter(xs[0].st["auth"]), "")
        for i, a in enumerate(xs):
            win = [b for b in xs[:i + 1] if a.start - 86400 < b.start]
            if len(win) < 2:
                continue
            ips = {ip for b in win for ip in ok_ips(b.st) if not is_private(ip)}
            nets = set(public_networks({network(ip) for ip in ips}))
            if auth == "accountkey" and len(ips) >= cfg.st_spread_ips:
                add(a, "st_cred_spread", 3, f"One account key used from {len(ips)} addresses over 24 h "
                    f"({len(win)} sessions)", ("ST-004",))
            elif auth != "accountkey" and len(nets) >= cfg.st_sas_networks:
                known = set((store.identities.get(ent) or {}).get("nets", {})) if store is not None else set()
                if len(nets - known) >= 1 and len(nets) > len(known):
                    add(a, "st_cred_spread", 2, f"One SAS used from {len(nets)} networks over 24 h ({len(win)} "
                        "sessions)", ("ST-005",))
    # 24 h read coverage of an identity (low and slow: ST-014)
    if store is None:
        return
    by: dict[str, list] = {}
    for a in st_aggs:
        if a.st.get("_rh"):
            by.setdefault(a.entity, []).append(a)
    for ent, xs in by.items():
        p = store.identities.get(ent)
        if not p or not p.get("cov_max"):
            continue
        xs.sort(key=lambda a: a.start)
        for i, a in enumerate(xs):
            reg = bytearray(_M)
            exact: set[int] = set()
            for b in xs:
                if a.start - 86400 < b.start <= a.start:
                    exact |= set(b.st["_rh"])
            for day, hexreg in (p.get("cov") or {}).items():
                if a.start - 86400 < (int(day) + 1) * 86400 and int(day) * 86400 <= a.start:
                    prev = bytes.fromhex(hexreg)
                    for j, v in enumerate(prev):
                        if v > reg[j]:
                            reg[j] = v
            for h in exact:
                _hll_add(reg, h)
            cov = max(len(exact), _hll_count(reg))
            usual = p["cov_max"]
            if cov >= cfg.st_coverage_min and cov >= cfg.st_coverage_factor * usual and \
                    a.st["read_burst"] < cfg.st_bulk_objects:
                add(a, "st_coverage_growth", 2,
                    f"Storage read coverage over 24 h: {cov} distinct objects (this identity's most in a day was "
                    f"{usual})", ("ST-014",))
                break


# ------------------------------------------------------------------ baseline profiles

# the pace maxima of a profile (identity / credential, and a credential's client family): profile key,
# session aggregate key
PACE_KEYS = (("read_max", "read_burst"), ("bytes_max", "bytes_burst"), ("cont_max", "cont_burst"),
             ("list_max", "list_burst"), ("lconts_max", "list_containers"), ("acct_max", "acct_burst"),
             ("del_max", "delete_burst"), ("ow_max", "overwrite_burst"), ("copy_max", "copy_burst"),
             ("den_max", "denied"), ("req_max", "requests"), ("snapdel_max", "snapshot_deletes"),
             ("thr_max", "throttled"), ("dc_max", "delete_containers"),
             ("dconts_max", "container_delete_burst"), ("tier_max", "tier"),
             ("copyu_max", "copy_unknown_burst"))
ID_SAS_MAX = 32


def _new_identity() -> dict:
    return {"sessions": 0, "first": 0.0, "last": 0.0, "accounts": {}, "containers": {}, "ops": {}, "auth": {},
            "read_max": 0, "bytes_max": 0, "cont_max": 0, "list_max": 0, "lconts_max": 0, "acct_max": 0,
            "del_max": 0, "ow_max": 0, "copy_max": 0, "den_max": 0, "req_max": 0, "exe": 0, "acl": 0, "udk": 0,
            "snapdel_max": 0, "thr_max": 0, "dc_max": 0, "dconts_max": 0, "tier_max": 0, "copyu_max": 0, "ips": {}, "nets": {}, "clients": {}, "hours": [0] * 24, "cov": {},
            "cov_max": 0, "changes": {}, "sas": {}, "sas_max": 0}


def _new_account() -> dict:
    return {"first": 0.0, "last": 0.0, "sub": "", "rg": "", "callers": {}, "auth": {}, "anon_ok": 0,
            "shared_key": 0, "hours": {}, "requests": 0, "services": {}, "ips": {}, "public": False}


def _keep_first(lst: list, ts: float, name: str, cap: int) -> None:
    """lst: [(ts, name)] of the ``cap`` earliest distinct names, whatever order they arrive in (records come
    in any order: Splunk returns the newest first)."""
    for i, (t, n) in enumerate(lst):
        if n == name:
            if ts < t:
                lst[i] = (ts, name)
            return
    if len(lst) < cap:
        lst.append((ts, name))
        return
    j = max(range(len(lst)), key=lambda i: lst[i])
    if (ts, name) < lst[j]:
        lst[j] = (ts, name)


def _touch(d: dict, k, ts: float, cap: int) -> None:
    """d[k] = ts (newest last); the oldest entry is evicted beyond cap."""
    d.pop(k, None)
    d[k] = ts
    while len(d) > cap:
        d.pop(next(iter(d)))


class StStore:
    """The baseline's Storage history (ProfileStore.st): per identity / credential and per account."""

    def __init__(self) -> None:
        self.version = ST_VERSION
        self.identities: dict[str, dict] = {}
        self.accounts: dict[str, dict] = {}
        self.families: dict[str, dict] = {}   # "<account>|<auth>|<client family>" -> {"ips": ..., "nets": ...}
        self.peers: dict[str, float] = {}     # accounts seen as copy peers / replication partners
        self.config: dict[str, dict] = {}     # account -> {field: value} from the Activity Log
        self.dropped: dict[str, int] = {}
        self.history = False
        self.first: float | None = None

    def _drop(self, k: str) -> None:
        self.dropped[k] = self.dropped.get(k, 0) + 1

    def update(self, agg) -> None:
        st = agg.st
        if not st:
            return
        self.history = True
        self.first = st["first"] if self.first is None else min(self.first, st["first"])
        p = self.identities.get(agg.entity)
        if p is None:
            if len(self.identities) >= IDENTITIES_MAX:
                self._drop("identities")
                return
            p = self.identities[agg.entity] = _new_identity()
        p["sessions"] += 1
        p["first"] = p["first"] or st["first"]
        p["last"] = max(p["last"], st["last"])
        for a in st["accounts"]:
            _touch(p["accounts"], a, st["last"], ID_ACCOUNTS_MAX)
        for c in st["containers"]:
            _touch(p["containers"], c, st["last"], ID_CONTAINERS_MAX)
        for c, n in st["ops"].items():
            p["ops"][c] = p["ops"].get(c, 0) + n
        for c, n in st["auth"].items():
            p["auth"][c] = p["auth"].get(c, 0) + n
        for k, f in PACE_KEYS:
            p[k] = max(p.get(k, 0), st.get(f, 0))
        for x in st.get("sas") or ():
            _touch(p["sas"], x, st["last"], ID_SAS_MAX)
        p["sas_max"] = max(p.get("sas_max", 0), st.get("sas_count", 0))
        p["exe"] += st["exe_uploads"]
        p["acl"] += st["acl_writes"]
        p["udk"] += st["udk"]
        okips = ok_ips(st)
        for ip in okips:
            _touch(p["ips"], ip, st["last"], ID_IPS_MAX)
        for net in st["networks"]:
            _touch(p["nets"], net, st["last"], ID_NETS_MAX)
        for c in st["clients"]:
            _touch(p["clients"], c, st["last"], ID_CLIENTS_MAX)
        for h, n in st["hours"].items():
            p["hours"][int(h)] += n
        for c in st["changes"]:
            p["changes"][c["kind"]] = p["changes"].get(c["kind"], 0) + 1
        if st.get("_rh"):
            day = str(int(st["first"] // 86400))
            reg = bytearray(bytes.fromhex(p["cov"][day])) if day in p["cov"] else bytearray(_M)
            for h in st["_rh"]:
                _hll_add(reg, h)
            p["cov"].pop(day, None)
            p["cov"][day] = reg.hex()
            while len(p["cov"]) > ID_COV_DAYS:
                p["cov"].pop(next(iter(p["cov"])))
            p["cov_max"] = max(p["cov_max"], _hll_count(reg) if len(st["_rh"]) > 0 else 0)
        if agg.kind == "cred":
            for a in st["accounts"]:
                fk = f"{a}|{next(iter(st['auth']), '')}|{next(iter(st['clients']), '-')}"
                f = self.families.get(fk)
                if f is None:
                    if len(self.families) >= FAMILIES_MAX:
                        self._drop("families")
                        continue
                    f = self.families[fk] = {"ips": {}, "nets": {}, "sessions": 0}
                f["sessions"] += 1
                for k, fk2 in PACE_KEYS:
                    f[k] = max(f.get(k, 0), st.get(fk2, 0))
                for ip in okips:
                    _touch(f["ips"], ip, st["last"], ID_IPS_MAX)
                for net in st["networks"]:
                    _touch(f["nets"], net, st["last"], ID_NETS_MAX)
        for a, n in st["accounts"].items():
            ac = self.accounts.get(a)
            if ac is None:
                if len(self.accounts) >= ACCOUNTS_MAX:
                    self._drop("accounts")
                    continue
                ac = self.accounts[a] = _new_account()
            ac["first"] = ac["first"] or st["first"]
            ac["last"] = max(ac["last"], st["last"])
            sr = st["subs"].get(a, "/")
            if "/" in sr:
                ac["sub"], ac["rg"] = (ac["sub"] or sr.split("/", 1)[0]), (ac["rg"] or sr.split("/", 1)[1])
            ac["requests"] += n
            _touch(ac["callers"], agg.entity, st["last"], ACCT_CALLERS_MAX)
            for au, m in st["auth"].items():
                ac["auth"][au] = ac["auth"].get(au, 0) + m
            if agg.kind == "anon" and st["ok_ops"]:
                ac["anon_ok"] += sum(st["ok_ops"].values())
            if st["auth"].get("accountkey") or st["auth"].get("sas"):
                ac["shared_key"] += 1
            for ip in okips:
                _touch(ac["ips"], ip, st["last"], ACCT_IPS_MAX)
            for s in st["services"]:
                ac["services"][s] = 1
            # requests per epoch hour (the account's expected volume, for silence): spread over the session's hours
            hrs = sorted({int(st["first"] // 3600), int(st["last"] // 3600)})
            for h in range(hrs[0], hrs[-1] + 1):
                k = str(h)
                ac["hours"][k] = ac["hours"].get(k, 0) + n / (hrs[-1] - hrs[0] + 1)
            while len(ac["hours"]) > ACCT_HOURS_MAX:
                ac["hours"].pop(next(iter(ac["hours"])))
        for peer in st["copies"]:
            _touch(self.peers, peer.split(":", 1)[1], st["last"], PEERS_MAX)
        self.learn_config(st["changes"])

    def learn_config(self, changes) -> None:
        for c in changes:
            if c["outcome"] != "ok" or not c["account"]:
                continue
            if c["kind"] == "replication":
                for d in c["detail"]:
                    if d.startswith(("destinationAccount=", "sourceAccount=")):
                        _touch(self.peers, d.split("=", 1)[1], c["ts"], PEERS_MAX)
            vals = config_values(c)
            if not vals:
                continue
            cf = self.config.get(c["account"])
            if cf is None:
                if len(self.config) >= CONFIG_MAX:
                    self._drop("config")
                    continue
                cf = self.config[c["account"]] = {}
            # the newest value wins, whatever order the sessions are learnt in ("@ts": when each was set)
            when = cf.setdefault("@ts", {})
            for k, v in vals.items():
                if (len(cf) < 200 or k in cf) and c["ts"] >= when.get(k, 0):
                    cf[k] = v
                    if len(when) < 200 or k in when:
                        when[k] = c["ts"]
            if str(_detail_value(c["detail"], "allowBlobPublicAccess")).lower() == "true" and c["account"] in self.accounts:
                self.accounts[c["account"]]["public"] = True

    def account_rate(self, account: str, hours: float) -> tuple[float, float]:
        """(expected requests in ``hours`` hours, share of baseline hours with requests) of an account."""
        ac = self.accounts.get(account)
        if not ac or not ac["hours"]:
            return 0.0, 0.0
        hs = [int(h) for h in ac["hours"]]
        span = max(1, max(hs) - min(hs) + 1)
        total = sum(ac["hours"].values())
        return total / span * hours, len(hs) / span

    def to_dict(self) -> dict:
        return {"version": self.version, "identities": self.identities, "accounts": self.accounts,
                "families": self.families, "peers": self.peers, "config": self.config, "dropped": self.dropped,
                "history": self.history, "first": self.first}

    @classmethod
    def from_dict(cls, d: dict | None) -> "StStore":
        s = cls()
        if not d:
            return s
        s.identities = d.get("identities") or {}
        for p in s.identities.values():
            for k, v in _new_identity().items():
                p.setdefault(k, v)
        s.accounts = d.get("accounts") or {}
        for a in s.accounts.values():
            for k, v in _new_account().items():
                a.setdefault(k, v)
        s.families = d.get("families") or {}
        s.peers = d.get("peers") or {}
        s.config = d.get("config") or {}
        s.dropped = d.get("dropped") or {}
        s.history = bool(d.get("history"))
        s.first = d.get("first")
        return s

    def empty(self) -> bool:
        return not (self.identities or self.accounts or self.history)


# ------------------------------------------------------------------ signals

def _sig(pillar, kind, sev, text, refs=(), details=(), tags=()):
    return (pillar, kind, max(1, min(3, sev)), text, list(details), list(tags), list(refs))


BROAD_PREFIX = 15


def _broad_rule(rule: str) -> bool:
    r = rule.strip()
    if r in ("0.0.0.0/0", "*", "0.0.0.0"):
        return True
    if "/" in r:
        try:
            return int(r.rsplit("/", 1)[1]) <= BROAD_PREFIX
        except ValueError:
            return False
    return False


CONFIG_KINDS = ("account_write", "service_write", "container_write", "lifecycle", "diag_write", "diag_delete")
LIFECYCLE_KEYS = ("delete_after_days", "delete_wide_days", "delete_prefix_days", "delete_snapshot_days",
                  "tier_to_archive_rules", "policy")
DIAG_KEYS = ("logs", "logs_off", "destination.workspace", "destination.eventhub", "destination.storage",
             "destination.partner")
STORAGE_LOGS = ("storageread", "storagewrite", "storagedelete")
# Activity Log configuration signals that Config.st_iac_callers lowers to severity 1
IAC_KINDS = ("st_public_access", "st_shared_key_enabled", "st_network_weakened", "st_replication", "st_static_website",
             "st_protection_removed", "st_lifecycle_delete", "st_logging_disabled", "st_sftp_local_user",
             "st_encryption_change")


def config_values(c: dict) -> dict:
    """{key: value} of the configuration a successful Activity Log change sets (StStore.config; link() keeps the
    values before it as c["prev"]). Keys: the detail's field for an account or service write, "<container>.<field>"
    for a container, "lifecycle.<field>" for the management policy (a field the policy no longer has is ""),
    "diag:<setting>.<field>" for a diagnostic setting (a deleted one: logs "deleted")."""
    k = c.get("kind")
    if k not in CONFIG_KINDS:
        return {}
    d = c.get("detail") or ()
    if k in ("diag_write", "diag_delete"):
        pre = f"diag:{_detail_value(d, 'setting') or ''}."
        if k == "diag_delete":
            return {pre + "logs": "deleted"}
        out = {pre + f: "" for f in DIAG_KEYS}
    elif k == "lifecycle":
        pre = "lifecycle."
        out = {pre + f: "" for f in LIFECYCLE_KEYS}
    else:
        pre = f"{c.get('container')}." if k == "container_write" else ""
        out = {}
    for x in d:
        if "=" not in x:
            continue
        f, v = x.split("=", 1)
        if f in ("from", "setting"):
            continue
        out[pre + f] = v
    return out


def _from_response(c: dict) -> bool:
    return "from=responseBody" in (c.get("detail") or ())


def _transition(c: dict, key: str, weak) -> str:
    """Whether change ``c`` set ``key`` (a config_values key) to a weaker value: "new" (it was something else
    before), "unknown" (no earlier value known: the baseline and the run never saw this setting), "" (not weak,
    not set, or the same value as before: a re-applied template)."""
    v = config_values(c).get(key)
    if v is None or v == "" or not weak(str(v).lower()):
        return ""
    prev = (c.get("prev") or {}).get(key)
    if prev is None:
        return "unknown"
    return "" if str(prev).lower() == str(v).lower() else "new"


def _days(v) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _matches(patterns, *names) -> bool:
    for p in patterns or ():
        p = str(p).lower()
        for n in names:
            if n and fnmatch.fnmatchcase(str(n).lower(), p):
                return True
    return False


def _change_signals(agg, p, store: StStore, cfg: Config, hist: bool) -> list[tuple]:
    """The Activity Log changes of a session. A configuration signal fires on a change to the weaker value (the
    value before: link() from the baseline's StStore.config and the run's earlier changes), not on the value a
    write carries: a template re-applied every day with the same values says nothing. A weak value whose earlier
    value is unknown is at most severity 2 (1 when the record carries only the resource's state, its responseBody)."""
    out = []
    routine = p["changes"] if p else {}
    deletes = 0
    removed = 0

    def adj(sev: int, state: str, c: dict) -> int:
        if state == "unknown":
            return min(sev, 1 if _from_response(c) else 2)
        return sev

    def note(state: str) -> str:
        return " (its earlier value is unknown)" if state == "unknown" else ""

    for c in agg.st["changes"]:
        k, d, acct = c["kind"], c["detail"], c["account"]
        where = acct or f"{c['scope']} {c['rg'] or c['sub']}"
        if c["outcome"] != "ok":
            if k in ("list_keys", "diag_delete", "account_write", "role_assignment"):
                out.append(_sig("structure", "st_change_denied", 1, f"Refused storage change: {CHANGE_KINDS.get(k, k)} "
                                f"on {where}", ("ST-033",)))
            continue
        crit = is_critical(acct, c["container"], cfg.st_critical) if acct else False
        public_ok = bool(acct) and _matches(getattr(cfg, "st_public_accounts", ()), acct)
        if k == "list_keys":
            sev = 1 if routine.get("list_keys") else 2
            out.append(_sig("structure", "st_list_keys", sev + crit, f"Listed the access keys of storage account {acct}"
                            + ("" if routine.get("list_keys") else " (first time for this identity)"), ("ST-001",)))
        elif k == "regenerate_key":
            out.append(_sig("structure", "st_regenerate_key", 1 if routine.get(k) else 2,
                            f"Regenerated an access key of {acct} ({_detail_value(d, 'keyName') or 'key'})", ("ST-003",)))
        elif k in ("sas_issued", "udk_issued"):
            out.append(_sig("structure", "st_sas_issued", 1 if routine.get(k) else 2 if k == "sas_issued" else 1,
                            f"{CHANGE_KINDS[k].capitalize()} on {acct}", ("ST-031" if k == "sas_issued" else "ST-030",)))
        elif k == "account_write":
            vals = config_values(c)
            t = _transition(c, "allowBlobPublicAccess", lambda v: v == "true")
            if t:
                # high; critical once anonymous reads follow (link: st_public_then_read)
                sev = 1 if public_ok else adj(2 + crit, t, c)
                out.append(_sig("structure", "st_public_access", sev, f"Storage account {acct} opened to public blob "
                                "access (allowBlobPublicAccess true)" + note(t)
                                + (" (an account of st_public_accounts)" if public_ok else ""), ("ST-009",)))
            t = _transition(c, "allowSharedKeyAccess", lambda v: v == "true")
            if t:
                out.append(_sig("structure", "st_shared_key_enabled", adj(2, t, c),
                                f"Shared Key authorization enabled on {acct} (account keys and SAS work again)" + note(t),
                                ("ST-011",)))
            t = _transition(c, "allowCrossTenantReplication", lambda v: v == "true")
            if t:
                out.append(_sig("structure", "st_replication", adj(3, t, c),
                                f"Cross-tenant object replication allowed on {acct}" + note(t), ("ST-017",)))
            weak, states = [], []
            for key, label, fn in (("publicNetworkAccess", "public network access enabled", lambda v: v == "enabled"),
                                   ("networkAcls.defaultAction", "firewall default action Allow", lambda v: v == "allow"),
                                   ("networkAcls.resourceAccessRules", "resource instance rule added", lambda v: True)):
                t = _transition(c, key, fn)
                if t:
                    weak.append(label)
                    states.append(t)
            rules = [r for r in str(vals.get("networkAcls.ipRules", "")).split(",") if r and _broad_rule(r)]
            if rules:
                prev = (c.get("prev") or {}).get("networkAcls.ipRules")
                old = set(str(prev or "").split(","))
                added = [r for r in rules if r not in old]
                if added:
                    weak.append(f"broad IP rule {', '.join(added[:2])}")
                    states.append("unknown" if prev is None else "new")
            if weak:
                t = "new" if "new" in states else "unknown"
                out.append(_sig("structure", "st_network_weakened", adj(2, t, c), f"Network controls of {acct} weakened: "
                                f"{'; '.join(weak)}" + note(t), ("ST-026",)))
            t = _transition(c, "isSftpEnabled", lambda v: v == "true") or \
                _transition(c, "isLocalUserEnabled", lambda v: v == "true")
            if t:
                out.append(_sig("structure", "st_sftp_local_user", adj(2, t, c), f"SFTP / local users enabled on {acct}"
                                + note(t), ("ST-032",)))
            t = _transition(c, "encryption.keySource", lambda v: v == "microsoft.keyvault") or \
                _transition(c, "encryption.keyVaultUri", lambda v: True)
            if t:
                out.append(_sig("structure", "st_encryption_change", adj(3, t, c),
                                f"Encryption of {acct} moved to a customer-managed key "
                                f"({vals.get('encryption.keyVaultUri', 'Key Vault')})" + note(t), ("ST-022",)))
            t = _transition(c, "minimumTlsVersion", lambda v: v in ("tls1_0", "tls1_1")) or \
                _transition(c, "supportsHttpsTrafficOnly", lambda v: v == "false")
            if t:
                out.append(_sig("structure", "st_network_weakened", 1, f"Transport security of {acct} lowered", ("ST-026",)))
        elif k == "service_write":
            prot, unk = [], False
            for key in config_values(c):
                if key.split(".")[0] in RECOVERY_FIELDS:
                    t = _transition(c, key, lambda v: v == "false")
                    if t:
                        prot.append(key)
                        unk = unk or t == "unknown"
            if prot:
                removed += 1
                out.append(_sig("structure", "st_protection_removed", adj(2, "unknown" if unk else "new", c),
                                f"Data protection removed on {acct}: {', '.join(prot)} turned off" + note(
                                    "unknown" if unk else ""), ("ST-020",)))
            t = _transition(c, "staticWebsite.enabled", lambda v: v == "true")
            if t:
                out.append(_sig("structure", "st_static_website", 1 if public_ok else adj(2, t, c),
                                f"Static website enabled on {acct}" + note(t), ("ST-025",)))
        elif k in ("immutability_removed", "legal_hold_cleared", "lock_removed"):
            removed += 1
            out.append(_sig("structure", "st_protection_removed", 2, f"{CHANGE_KINDS[k].capitalize()} on {where}",
                            ("ST-020",)))
        elif k == "container_write":
            t = _transition(c, f"{c['container']}.publicAccess", lambda v: v in ("blob", "container"))
            if t:
                pa = str(_detail_value(d, "publicAccess") or "").lower()
                out.append(_sig("structure", "st_public_access", 1 if public_ok else adj(2 + crit, t, c),
                                f"Container {acct}/{c['container']} made public ({pa})" + note(t), ("ST-010",)))
        elif k == "lifecycle":
            vals = config_values(c)
            prev = c.get("prev") or {}
            pol = vals.get("lifecycle.policy", "")
            same = prev.get("lifecycle.policy") is not None and prev.get("lifecycle.policy") == pol and \
                prev.get("lifecycle.delete_after_days") == vals.get("lifecycle.delete_after_days")
            wide = _days(vals.get("lifecycle.delete_wide_days"))
            scoped = _days(vals.get("lifecycle.delete_prefix_days"))
            snap = _days(vals.get("lifecycle.delete_snapshot_days"))
            if same:
                pass   # the same policy written again
            elif wide is not None and wide <= 1:
                out.append(_sig("structure", "st_lifecycle_delete", 3, f"Lifecycle rule on {acct} deletes every blob "
                                f"after {wide:g} day(s)", ("ST-021",)))
            elif wide is not None or scoped is not None or snap is not None:
                least = min(x for x in (wide, scoped, snap) if x is not None)
                what = ("every blob" if wide is not None else "blobs under some prefixes" if scoped is not None
                        else "snapshots / versions")
                new_caller = not routine.get("lifecycle")
                # a caller that never wrote a lifecycle policy: high whatever the days (the catalogue); an
                # account-wide delete rule: high; prefix and snapshot rules of the usual caller: medium
                sev = 2 if new_caller or wide is not None else 1
                out.append(_sig("structure", "st_lifecycle_delete", sev,
                                f"Lifecycle rule on {acct} deletes {what} after {least:g} day(s)"
                                + (" (first lifecycle policy written by this caller)" if new_caller else ""),
                                ("ST-021",)))
            elif vals.get("lifecycle.tier_to_archive_rules"):
                out.append(_sig("structure", "st_lifecycle_delete", 1, f"Lifecycle rule on {acct} moves data to Archive",
                                ("ST-021",)))
        elif k == "replication":
            dst = _detail_value(d, "destinationAccount") or ""
            known = dst in store.peers or dst in store.accounts
            if dst and dst != acct:
                out.append(_sig("structure", "st_replication", 3 if not known else 1,
                                f"Object replication from {acct} to {dst}" + ("" if known else " (an account the baseline "
                                                                                 "never saw)"), ("ST-017",)))
        elif k == "local_user":
            out.append(_sig("structure", "st_sftp_local_user", 2,
                            f"SFTP local user {_detail_value(d, 'user') or ''} created or changed on {acct}", ("ST-032",)))
        elif k == "diag_delete":
            out.append(_sig("structure", "st_logging_disabled", 3, f"Storage logging turned off on {where}: "
                            f"{CHANGE_KINDS[k]} ({_detail_value(d, 'setting') or ''})", ("ST-027",)))
        elif k == "diag_write":
            sig = _logging_signal(c, where)
            if sig is not None:
                out.append(sig)
        elif k == "defender_settings":
            out.append(_sig("structure", "st_logging_disabled", 2, f"Defender for Storage settings changed on {where}",
                            ("ST-027",)))
        elif k == "account_delete":
            deletes += 1
            out.append(_sig("structure", "st_account_deleted", 2 if deletes < 2 else 3,
                            f"Storage account {acct} deleted", ("ST-019",)))
        elif k == "encryption":
            out.append(_sig("structure", "st_encryption_change", 2, f"Encryption scope changed on {acct}", ("ST-022",)))
        elif k == "role_assignment":
            role = _detail_value(d, "role") or "a storage role"
            rid = next((r for r, n in ST_ROLES.items() if n == role), "")
            out.append(_sig("structure", "st_access_grant", 2 if (rid in ST_KEY_ROLES or "Owner" in role
                                                                  or "Contributor" in role) else 1,
                            f"Granted {role} on {where} to {c['target_entity'] or c['target'] or 'a principal'}",
                            ("ST-028",)))
        elif k == "failover":
            out.append(_sig("structure", "st_failover", 1, f"Failover of {acct}", ("ST-035",)))
        elif k == "container_delete":
            out.append(_sig("pace", "st_delete_burst", 2, f"Container or share deleted through ARM on {where}",
                            ("ST-018",)))
    if deletes >= 2:
        out = [x if x[1] != "st_account_deleted" else (x[0], x[1], 3, *x[3:]) for x in out]
    if removed >= 2:
        # two recovery controls removed: critical (one is high; a deletion or overwrite after it, signals())
        out = [x if x[1] != "st_protection_removed" else (x[0], x[1], 3, *x[3:]) for x in out]
    if _matches(getattr(cfg, "st_iac_callers", ()), agg.entity, agg.display):
        out = [x if x[1] not in IAC_KINDS else (x[0], x[1], 1, x[3] + " (a caller of st_iac_callers)", *x[4:])
               for x in out]
    return out


RECOVERY_FIELDS = ("deleteRetentionPolicy", "containerDeleteRetentionPolicy", "shareDeleteRetentionPolicy",
                   "isVersioningEnabled", "changeFeed", "restorePolicy")


def _log_set(v: str | None) -> set[str] | None:
    """The storage categories a diagnostic setting's "logs" value exports ("audit" and "allLogs", the category
    groups, include all three); None when unknown."""
    if v is None:
        return None
    xs = {x.strip().lower() for x in str(v).split(",")}
    if xs & {"alllogs", "audit"}:
        return set(STORAGE_LOGS)
    return xs & set(STORAGE_LOGS)


def _logging_signal(c: dict, where: str):
    """ST-027 for a diagnostic setting written: a storage category it stops exporting (StorageRead: critical, it
    hides a bulk download; StorageWrite / StorageDelete: high), or its destination changed. Compared with the
    setting's earlier value (link()); a setting never seen before is judged on what it leaves out."""
    vals = config_values(c)
    setting = _detail_value(c["detail"], "setting") or ""
    pre = f"diag:{setting}."
    prev = c.get("prev") or {}
    now = _log_set(vals.get(pre + "logs")) or set()
    before = prev.get(pre + "logs")
    had = set(STORAGE_LOGS) if before is None or before == "deleted" else (_log_set(before) or set())
    lost = sorted(had - now)
    if lost:
        sev = 3 if "storageread" in lost or not now else 2
        names = {"storageread": "StorageRead", "storagewrite": "StorageWrite", "storagedelete": "StorageDelete"}
        return _sig("structure", "st_logging_disabled", sev,
                    f"Storage logging turned off on {where}: diagnostic setting {setting or '?'} no longer exports "
                    f"{', '.join(names[x] for x in lost)}" + (" (its earlier value is unknown)" if before is None else ""),
                    ("ST-027",))
    moved = [f.split(".", 1)[1] for f in DIAG_KEYS[2:] if prev.get(pre + f) and prev.get(pre + f) != vals.get(pre + f)]
    if moved:
        return _sig("structure", "st_logging_disabled", 2,
                    f"Storage logs of {where} sent elsewhere: diagnostic setting {setting or '?'} changed its "
                    f"{', '.join(moved)} destination", ("ST-027",))
    return None


def signals(agg, profiles, cfg: Config, prof=None) -> tuple[list[tuple], list[str]]:
    """The Storage signals of a session: (pillar, kind, severity, text, details, tags, refs) tuples, and
    notes. Nothing for a session without storage events."""
    st = agg.st
    if not st:
        return [], []
    store: StStore = profiles.st
    out: list[tuple] = []
    notes: list[str] = []
    hist = history(profiles)
    p = store.identities.get(agg.entity) if hist else None
    known = p is not None and p["sessions"] >= 1
    ent_hist = prof is not None and prof.sessions >= cfg.min_history
    learning = not known and not ent_hist
    warm = cfg.warmup_days * 86400
    unknown_principal = not known and prof is None and profiles.established(agg.start, cfg.warmup_days) \
        and store.first is not None and agg.start - store.first >= warm
    lf = 2 if learning and not unknown_principal else 1
    # without Storage history every caller is "learning": novelty is suppressed, but the catalogue's critical
    # pace rows (bulk read, mass deletion, overwrite in place) keep their starting thresholds (severity capped
    # at 2 below, rel_cap), so an old baseline does not double them
    lfp = 1 if not hist else lf
    if not hist:
        notes.append(NO_HISTORY_NOTE)
    rel_cap = 3 if hist else 2
    rel_note = "" if hist else " (the baseline has no Azure Storage history: rebuild it)"
    accts = [a for a in st["accounts"] if a]
    crit = any(is_critical(a, "", cfg.st_critical) for a in accts) or \
        any(is_critical(*c.split("/", 1), cfg.st_critical) for c in st["containers"])
    novel_ok = hist and (known or ent_hist or unknown_principal)
    new_acct_cred = False   # a credential or caller new to the account (lower bulk thresholds)
    if hist:
        for a in accts:
            ac = store.accounts.get(a)
            if ac is not None and agg.entity not in ac["callers"]:
                new_acct_cred = True
    # a credential the baseline never saw (a rotated key, a SAS signed with a new key) inherits the pace and
    # addresses of its client family (account | auth | client family), so a nightly job does not become a
    # bulk reader the day its key is rotated
    fam = None
    if hist and not known and agg.kind == "cred":
        for a in accts:
            fam = store.families.get(f"{a}|{next(iter(st['auth']), '')}|{next(iter(st['clients']), '-')}")
            if fam:
                break
    base = p or fam
    if fam is not None and lf == 2:
        lf = 1

    def usual(k):
        return (base or {}).get(k, 0)

    # addresses new for this caller (and its family, and its accounts): every kept address, not only the
    # busiest shown (aggregate_st)
    kips = set((p or fam or {}).get("ips", {}))
    knets = set((p or fam or {}).get("nets", {}))
    acct_ips = set()
    for a in accts:
        acct_ips |= set((store.accounts.get(a) or {}).get("ips", {}))
    fresh = [ip for ip in ok_ips(st) if ip not in kips and network(ip) not in knets
             and ip not in acct_ips and not is_private(ip)] if hist and agg.kind != "anon" else []
    # first-seen thresholds (ST-013): a caller or credential new to the account, or reading from a new
    # network, once the baseline is past its warm-up
    first_seen = (not known and fam is None) or new_acct_cred or bool(fresh)

    # ---- pace: bulk read, discovery, cross-account, deletes, overwrites, copies, flooding
    rb, bb, cb = st["read_burst"], st["bytes_burst"], st["cont_burst"]
    f = cfg.st_bulk_factor
    big = ((rb >= cfg.st_bulk_objects * lfp and rb > f * usual("read_max")) or
           (bb >= cfg.st_bulk_bytes * lfp and bb > f * usual("bytes_max")) or
           (cb >= cfg.st_bulk_containers * lfp and cb > f * usual("cont_max") and rb >= cfg.st_bulk_new_objects * lfp))
    small = not big and first_seen and hist and (not learning or unknown_principal or fam is not None) and \
        (rb >= cfg.st_bulk_new_objects * lf or bb >= cfg.st_bulk_new_bytes * lf) and rb > f * usual("read_max")
    if big or small:
        out.append(_sig("pace", "st_bulk_read", (rel_cap if big else 2),
                        f"Storage bulk read: {rb} distinct objects, {_human(bb)} returned, {_n(cb, 'container')} within "
                        f"{cfg.st_bulk_window / 60:.0f} min" + (f" (this caller's most was {usual('read_max')} objects, "
                                                                 f"{_human(usual('bytes_max'))})" if p else
                                                                 f" (its client family's most was {usual('read_max')} "
                                                                 "objects)" if fam is not None and not small else
                                                                 " (first seen: a caller new to the account or a new "
                                                                 "network)" if small else "")
                        + rel_note, ("ST-013",), tags=["bulk"]))
    lb, lc = st["list_burst"], st["list_containers"]
    if (lb >= cfg.st_enum_lists * lf and lb > 3 * usual("list_max")) or \
            (lc >= cfg.st_enum_containers * lf and lc > 3 * usual("lconts_max")):
        if st["list_then_read"] >= cfg.st_enum_reads * lf:
            out.append(_sig("pace", "st_enum_then_read", rel_cap,
                            f"Storage enumeration then reads: {lb} list calls over {lc} containers, then "
                            f"{st['list_then_read']} distinct objects read" + rel_note, ("ST-012", "ST-013"), tags=["enum"]))
        else:
            out.append(_sig("pace", "st_enum", 2, f"Storage discovery burst: {lb} list calls over {lc} containers within "
                            f"{cfg.st_enum_window / 60:.0f} min" + (f" (this caller's most was {usual('list_max')})" if p
                                                                    else "") + rel_note, ("ST-012",), tags=["enum"]))
    ab = st["acct_burst"]
    if ab >= cfg.st_cross_accounts and ab > usual("acct_max"):
        out.append(_sig("pace", "st_cross_account", 2 if not big else rel_cap,
                        f"Storage reads across {ab} accounts within {cfg.st_cross_window / 60:.0f} min "
                        f"({', '.join(accts[:4])})" + rel_note, ("ST-012",)))
    db, dc = st["delete_burst"], st["delete_containers"]
    cd = st.get("container_delete_burst", 0)
    cdel = st.get("container_deletes") or []
    if (db >= cfg.st_delete_min * lfp and db > f * usual("del_max")) or \
            (dc >= cfg.st_delete_containers * lfp and dc > 2 * usual("dc_max") and db > usual("del_max")):
        out.append(_sig("pace", "st_delete_burst", rel_cap, f"Storage mass deletion: {db} objects from "
                        f"{_n(dc, 'container')} within {cfg.st_delete_window / 60:.0f} min"
                        + (f" (this caller's most was {usual('del_max')} objects from {usual('dc_max')})" if p else "")
                        + rel_note, ("ST-018",)))
    elif cd and cd > usual("dconts_max"):
        # whole containers / shares / file systems deleted (one call each, thousands of blobs): two or more are
        # high, as many as st_delete_containers critical; one critical container (Config.st_critical) high
        crit_c = [x for x in cdel if is_critical(*x.split("/", 1), cfg.st_critical)]
        sev = rel_cap if cd >= cfg.st_delete_containers * lfp else 2 if cd >= 2 or crit_c else 0
        if sev:
            out.append(_sig("pace", "st_delete_burst", sev, f"Storage containers deleted: {_n(cd, 'container')} within "
                            f"{cfg.st_delete_window / 60:.0f} min ({', '.join((crit_c or cdel)[:3])})"
                            + (f" (this caller's most was {usual('dconts_max')})" if p else "") + rel_note, ("ST-018",)))
    if st["snapshot_deletes"] >= 10 and st["snapshot_deletes"] > f * usual("snapdel_max"):
        out.append(_sig("pace", "st_snapshot_delete", 2, f"{st['snapshot_deletes']} snapshots or versions deleted",
                        ("ST-018", "ST-020")))
    ow = st["overwrite_burst"]
    if ow >= cfg.st_overwrite_min * lfp and ow > f * usual("ow_max"):
        rn = st.get("rename_burst", 0)
        how = (f"{ow} objects read, written again under new names and deleted" if rn > st.get("rewrite_burst", ow)
               else f"{ow} objects read then rewritten")
        out.append(_sig("pace", "st_overwrite_burst", rel_cap, f"Storage overwrite in place: {how} within "
                        f"{cfg.st_overwrite_window / 60:.0f} min (encryption in place?)" + rel_note, ("ST-023",)))
    tr = st.get("tier", 0)
    if tr >= cfg.st_tier_min * lfp and tr > f * usual("tier_max"):
        out.append(_sig("pace", "st_overwrite_burst", 2, f"Storage access tier changed on {tr} objects (SetBlobTier: "
                        "moved to Archive, the data is unreadable for hours)" + rel_note, ("ST-023",)))
    ext = {k.split(":", 1)[1]: n for k, n in st["copies"].items() if k.startswith("out:")
           and k.split(":", 1)[1] not in store.accounts and k.split(":", 1)[1] not in store.peers}
    if ext:
        n = sum(ext.values())
        sev = 3 if n >= cfg.st_copy_min or st["copy_burst"] >= cfg.st_copy_min else 2
        out.append(_sig("pace", "st_copy_external", sev if hist else min(sev, 2),
                        f"Server-side copy of {n} objects to {', '.join(sorted(ext)[:3])} (an account the baseline never "
                        "saw)", ("ST-016",)))
    else:
        # copies out of the account whose destination the record does not name (CopyBlobSource without
        # destinationUri: its Event Hub name is unconfirmed): a burst is high, never critical
        cu = st.get("copy_unknown_burst", 0)
        if cu >= cfg.st_copy_min * lfp and cu > f * usual("copyu_max"):
            out.append(_sig("pace", "st_copy_external", 2, f"Server-side copy of {cu} objects out of "
                            f"{', '.join(accts[:2])} within {cfg.st_copy_window / 60:.0f} min to a destination the log "
                            "does not name", ("ST-016",)))
    if st["denied_then_success"] >= cfg.st_denied_min:
        out.append(_sig("structure", "st_denied_then_success", 2,
                        f"{st['denied_then_success']} refused storage requests, then success within "
                        f"{cfg.st_denied_window / 60:.0f} min", ("ST-033",)))
    if st["throttled"] >= cfg.st_throttle_min and st["throttled"] > usual("thr_max") * 2:
        out.append(_sig("pace", "st_flood", 2, f"{st['throttled']} throttled storage requests", ("ST-040",)))
    # ---- anonymous access
    if agg.kind == "anon":
        for ip, (paths, fails, n) in list(st["hunt"].items())[:1]:
            # guessing paths that then succeed (found data) or at scale: severity 3
            sev = 3 if paths >= 3 * cfg.st_hunt_paths or (n > fails and paths >= 2 * cfg.st_hunt_paths) else 2
            out.append(_sig("pace", "st_blob_hunting", sev, f"Anonymous blob hunting from {ip}: {paths} distinct paths, "
                            f"{fails} of {n} requests failed", ("ST-007",)))
        okr = st["ok_ops"].get("read", 0) + st["ok_ops"].get("list", 0)
        if okr and hist:
            for a in accts:
                ac = store.accounts.get(a)
                # an account the baseline knows (for the warm-up period) with no anonymous success in it;
                # a new account's first anonymous reads are learning, as any first session
                if ac is not None and not ac["anon_ok"] and agg.start - ac["first"] >= warm:
                    out.append(_sig("novelty", "st_anonymous", 2,
                                    f"Anonymous reads of {a} ({okr} requests), an account with no anonymous access in "
                                    "the baseline", ("ST-008",)))
                    break
    # ---- novelty: accounts, containers, networks, clients (an identity with history, or an unknown one)
    if novel_ok and agg.kind != "anon":
        okd = sum(st["ok_ops"].get(x, 0) for x in ("read", "write", "delete", "copy", "list"))
        new_accts = [a for a in accts if not p or a not in p["accounts"]]
        if new_accts and okd and agg.kind != "cred":   # a credential belongs to its account
            out.append(_sig("novelty", "st_new_account", 3 if crit or big else 2 if known else 1,
                            f"Storage data access to account(s) this caller never used: {', '.join(new_accts[:4])}",
                            ("ST-034", "ST-013")))
        elif p:
            nc = [c for c, v in st["containers"].items() if c not in p["containers"] and (v["read"] or v["delete"])]
            if nc and (len(nc) >= 3 or crit):
                out.append(_sig("novelty", "st_new_container", 2 if crit else 1,
                                f"Reads or deletes in {len(nc)} containers this caller never used "
                                f"({', '.join(nc[:3])})", ("ST-013",)))
        if fresh and (known or fam is not None or unknown_principal):
            a0 = next(iter(st["auth"]), "")
            sev = 2 if a0 in ("accountkey", "sas", "delegationsas", "localuser") else 1
            if big or small or st["copy_n"]:
                sev += 1
            # ST-006 for a SAS (first use from a public address); ST-002 needs the listKeys before it (link:
            # st_key_listed_then_used), so a key from a new network is ST-034 only
            out.append(_sig("novelty", "st_cred_new_network", sev,
                            f"Storage {AUTH_LABELS.get(a0, a0) or 'access'} from a network new for this "
                            f"{'credential' if agg.kind == 'cred' else 'caller'}: {', '.join(fresh[:3])}",
                            ("ST-034", "ST-006") if a0 in ("sas", "delegationsas") else ("ST-034",)))
        if known and agg.kind == "cred" and p.get("sas") and p.get("sas_max", 0) <= 1 and st.get("sas"):
            # a credential that always used one SAS presents another (a new SAS minted with the same key)
            news = [x for x in st["sas"] if x not in p["sas"]]
            if news:
                out.append(_sig("novelty", "st_new_sas", 2 if fresh else 1,
                                f"A SAS new for this credential (signature {news[0]}; it always used one SAS)"
                                + (f", from {', '.join(fresh[:2])}" if fresh else ""), ("ST-006", "ST-031")))
        if known:
            newc = [c for c in st["clients"] if c not in p["clients"]]
            tools = [c for c in newc if c.lower().startswith(("azcopy", "storage explorer", "storageexplorer", "rclone"))
                     or "azcopy" in c.lower()]
            if tools:
                out.append(_sig("novelty", "st_new_client", 2, f"Bulk transfer tool new for this caller: "
                                f"{', '.join(tools[:2])}", ("ST-015",)))
            elif newc and any(c.startswith(("python", "curl", "powershell", "go-", "java", "wget", "axios", "node"))
                              or "script" in c for c in newc):
                out.append(_sig("novelty", "st_new_client", 1, f"Storage client new for this caller: "
                                f"{', '.join(newc[:2])}", ("ST-015",)))
    # spread of one credential
    a0 = next(iter(st["auth"]), "")
    if agg.kind == "cred" and a0 == "accountkey" and st["ip_count"] >= cfg.st_spread_ips:
        out.append(_sig("pace", "st_cred_spread", 3, f"One account key used from {st['ip_count']} addresses", ("ST-004",)))
    pub = public_networks(st["networks"])
    if agg.kind == "cred" and a0 in ("sas", "delegationsas") and len(pub) >= cfg.st_sas_networks and \
            len(pub) > len((p or {}).get("nets", {})):
        out.append(_sig("pace", "st_cred_spread", 2, f"One SAS used from {len(pub)} networks", ("ST-005",)))
    # ---- data-plane configuration, executable uploads, static website, delegation keys
    if st["acl_writes"] and not usual("acl"):
        out.append(_sig("structure", "st_public_access", 1 if known else 2,
                        f"Container access policy written {st['acl_writes']} times (SetContainerACL: the level set is not "
                        "logged)", ("ST-010",)))
    if st["exe_uploads"] and not usual("exe"):
        # an executable or script: 3; an archive or disk image (also a common business upload): 2
        code = any(n.lower().endswith(EXE_CODE) for n in st["exe_names"])
        out.append(_sig("structure", "st_executable_upload", 3 if code else 2,
                        f"{st['exe_uploads']} executable or archive uploads ({', '.join(st['exe_names'][:2])})", ("ST-024",)))
    if st["web_writes"] and (st["config_writes"] or not known):
        out.append(_sig("structure", "st_static_website", 2, f"{st['web_writes']} uploads to the static website ($web)",
                        ("ST-025",)))
    if st["udk"] and not usual("udk") and known:
        out.append(_sig("structure", "st_sas_issued", 1, "User delegation key minted (GetUserDelegationKey) for the "
                        "first time", ("ST-030",)))
    # ---- Activity Log changes and cross-session links
    out.extend(_change_signals(agg, p, store, cfg, hist))
    for x in st.get("linked") or ():
        out.append(_sig("structure", x["kind"], x["severity"] if hist else min(x["severity"], 2), x["text"], x["refs"]))
    # data protection removed and then data destroyed (ST-020 then ST-018 / ST-019 / ST-023): critical
    if any(s[1] == "st_protection_removed" for s in out) and \
            any(s[1] in ("st_delete_burst", "st_account_deleted", "st_snapshot_delete", "st_overwrite_burst")
                and s[2] >= 2 for s in out):
        out = [s if s[1] != "st_protection_removed" else (s[0], s[1], rel_cap, s[3] + "; data deleted or overwritten "
                                                          "in the same session", *s[4:]) for s in out]
    # one signal per kind (the strongest)
    best: dict[str, tuple] = {}
    for s in out:
        if s[1] not in best or s[2] > best[s[1]][2]:
            best[s[1]] = s
    out = sorted(best.values(), key=lambda s: -s[2])
    return out, notes


def is_st_token(t: str) -> bool:
    """A fingerprint token that only a session with storage events has (tokens(), the st_ signals)."""
    return t == "st" or t.startswith(("st:", "sig:st_"))


def text(agg, notes) -> str:
    st = agg.st
    ops = ", ".join(f"{c} x{n}" for c, n in st["ops"].items()) or "none"
    outs = ", ".join(f"{o} x{n}" for o, n in st["outcomes"].items() if o != "ok")
    accts = ", ".join(list(st["accounts"])[:4]) or "none"
    chg = ", ".join(sorted({CHANGE_KINDS.get(c["kind"], c["kind"]) for c in st["changes"]}))
    s = (f" Azure Storage: {st['requests']} requests to {len(st['accounts'])} accounts ({accts}) by "
         f"{', '.join(st['auth']) or 'no data-plane request'}; operations {ops}" + (f"; refused {outs}" if outs else "")
         + f"; {st['objects_read']} objects read ({_human(st['bytes_out'])}), {st['objects_written']} written, "
           f"{st['objects_deleted']} deleted" + (f"; Activity Log: {chg}" if chg else "") + ".")
    if notes:
        s += " Note: " + "; ".join(notes) + "."
    return s


def tokens(agg, tok: dict) -> None:
    """Embedding tokens of the session's storage activity (added to fingerprint tokens)."""
    st = agg.st
    tok["st"] += 1.5
    for c, n in st["ops"].items():
        tok[f"st:op:{c}"] += 0.5 + 0.5 * math.log1p(n)
    for o, n in st["outcomes"].items():
        if o != "ok":
            tok[f"st:out:{o}"] += 0.5 + 0.5 * math.log1p(n)
    for a in st["accounts"]:
        tok[f"st:acct:{a}"] += 1.0
    for a in st["auth"]:
        tok[f"st:auth:{a}"] += 1.0
    for s in st["services"]:
        tok[f"st:svc:{s}"] += 0.5
    for c in {c["kind"] for c in st["changes"]}:
        tok[f"st:chg:{c}"] += 1.0
    for c in st["clients"]:
        tok[f"st:client:{c}"] += 0.5
    tok[f"st:b:requests:{_bucket(st['requests'])}"] += 1.0
    tok[f"st:b:read:{_bucket(st['objects_read'])}"] += 1.0
    tok[f"st:b:written:{_bucket(st['objects_written'])}"] += 0.5
    tok[f"st:b:deleted:{_bucket(st['objects_deleted'])}"] += 0.5
    tok[f"st:b:bytes:{_bucket(st['bytes_out'] / 1048576)}"] += 0.5


def features(agg, notes) -> dict:
    st = agg.st
    return {"requests": st["requests"], "activity": st["activity"], "accounts": list(st["accounts"]),
            "auth": st["auth"], "ops": st["ops"], "outcomes": st["outcomes"], "bytes_out": st["bytes_out"],
            "bytes_in": st["bytes_in"], "objects_read": st["objects_read"], "objects_written": st["objects_written"],
            "objects_deleted": st["objects_deleted"], "read_burst": st["read_burst"], "list_burst": st["list_burst"],
            "delete_burst": st["delete_burst"], "overwrite_burst": st["overwrite_burst"],
            "containers": list(st["containers"])[:10], "changes": [CHANGE_KINDS.get(c["kind"], c["kind"])
                                                                   for c in st["changes"]][:10],
            "ips": list(st["ips"])[:8], "clients": list(st["clients"]), "notes": notes,
            "storage_only": storage_only(agg)}


def storage_only(agg) -> bool:
    """A session made of Azure Storage events only (no sign-in, AuditLogs or Key Vault event). Its baseline
    row is left out of the searches of sessions without storage events (engine._embed_into, meta "sto"):
    such rows did not exist before Storage support, and their few non-storage dimensions would otherwise
    make them the nearest neighbours of unrelated sign-in sessions."""
    return bool(agg.st) and not agg.events and not getattr(agg, "kv", None) and not getattr(agg, "audits", None)
