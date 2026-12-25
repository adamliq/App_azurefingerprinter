"""The target of an IP scan: up to 16 addresses or CIDR ranges (DESIGN.md, "Search and IP scan
over ranges").

``parse_targets`` is the one grammar of the scan's targets. The page has a port of it
(``splunk/ui/src/app/target.js``) for inline validation, the search box and the SPL builder;
``tests/test_entraprint.py`` and ``splunk/ui/test/app.test.mjs`` check both on the same cases.
Only the normalised CIDR texts it produces ever reach a search.

* strict IPv4 dotted quads (no leading zeros), or IPv6 without an embedded dotted quad or zone;
* an optional ``/prefix``; the host bits are cleared;
* a scan target needs at least /16 (IPv4) or /48 (IPv6); the page's search box, which only
  looks through the open run, allows /8 and /32 (``SEARCH_MIN_PREFIX``);
* at most 16 distinct ranges;
* error codes ``empty``, ``too_long``, ``chars``, ``address``, ``prefix``, ``too_broad``,
  ``too_many``, ``mapped`` (an IPv4-mapped IPv6 address: give the IPv4 address).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping

TARGET_VERSION = 1
MAX_TARGETS = 16
MAX_ITEM = 49
MIN_PREFIX = {4: 16, 6: 48}
SEARCH_MIN_PREFIX = {4: 8, 6: 32}
# What a scan leaves out, whatever its target (the page's banner and the CLI say so). A scan
# never learns. It reads only the records of the target's identities and addresses, so what is
# computed across a whole window's population is partial: CLUSTER (only among the scanned
# sessions), the spray spread over many networks (distributed_spray: only the networks those
# records hold) and the linking of related sessions. Without a baseline nothing is compared with
# past behaviour.
NOT_EVALUATED = ("learn",)
PARTIAL = ("cluster", "distributed_spray", "related")
WITHOUT_BASELINE = ("outlier", "nearest_baseline", "novelty")
MESSAGES = {
    "empty": "no address given",
    "too_long": "longer than 49 characters",
    "chars": "not an IPv4 or IPv6 address or CIDR range (no names, ports or zones)",
    "address": "not an IPv4 or IPv6 address or CIDR range",
    "prefix": "the prefix must be /0-/32 (IPv4) or /0-/128 (IPv6), with one '/'",
    "too_broad": "too broad: a range must be /16 or narrower (IPv4) or /48 or narrower (IPv6)",
    "too_many": f"more than {MAX_TARGETS} addresses or ranges",
    "mapped": "an IPv4-mapped IPv6 address (::ffff:a.b.c.d): give the IPv4 address itself",
}
ERROR_CODES = tuple(MESSAGES)

# ASCII whitespace only, so Python and JS split and trim alike
_WS = " \t\n\r\f\v"
_SPLIT = re.compile(r"[ \t\n\r\f\v,]+")
_CHARS = re.compile(r"[0-9A-Fa-f.:/]*")
_HEX4 = re.compile(r"[0-9A-Fa-f]{1,4}")
_DEC3 = re.compile(r"[0-9]{1,3}")
_BITS = {4: 32, 6: 128}


class TargetError(ValueError):
    """An invalid target; ``errors`` is ``[{"item", "code"}]`` in input order. The message names
    each bad item and says what is wrong with it."""

    def __init__(self, errors: list[dict]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(f"{e['item']!r} is {MESSAGES[e['code']]}" if e["code"] in ("address", "chars")
                                   else f"{e['item']!r}: {MESSAGES[e['code']]}" if e["item"]
                                   else MESSAGES[e["code"]] for e in self.errors))


def split_items(text) -> list[str]:
    """Addresses separated by commas and (ASCII) whitespace; empty items dropped. A list is split
    item by item (``--ip`` given several times, each with commas)."""
    if isinstance(text, (list, tuple)):
        return [x for t in text for x in split_items(t)]
    return [x for x in _SPLIT.split(str(text or "")) if x]


def _v4_ok(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(_DEC3.fullmatch(p) and not (len(p) > 1 and p[0] == "0") and int(p) <= 255 for p in parts)


def _v6_ok(s: str) -> bool:
    if "." in s:  # an embedded dotted quad: its str() changed in Python 3.13
        return False
    ok = lambda gs: all(_HEX4.fullmatch(g) for g in gs)  # noqa: E731
    if "::" in s:
        head, tail = s.split("::", 1)
        if "::" in tail:
            return False
        hs = head.split(":") if head else []
        ts = tail.split(":") if tail else []
        return ok(hs) and ok(ts) and len(hs) + len(ts) <= 7
    gs = s.split(":")
    return len(gs) == 8 and ok(gs)


def _mapped_dotted(s: str) -> bool:
    head, _, tail = s.rpartition(":")
    if not head or not _v4_ok(tail):
        return False
    q = [int(x) for x in tail.split(".")]
    hexed = f"{head}:{q[0] * 256 + q[1]:x}:{q[2] * 256 + q[3]:x}"
    return _v6_ok(hexed) and ipaddress.IPv6Address(hexed).ipv4_mapped is not None


def parse_one(item: str, min_prefix: Mapping[int, int] = MIN_PREFIX):
    """(network, None) or (None, error code) for one trimmed, non-empty item."""
    if len(item) > MAX_ITEM:
        return None, "too_long"
    if not _CHARS.fullmatch(item):
        return None, "chars"
    if item.count("/") > 1:
        return None, "prefix"
    addr, slash, pre = item.partition("/")
    version = 6 if ":" in addr else 4
    if slash:
        if not _DEC3.fullmatch(pre) or int(pre) > _BITS[version]:
            return None, "prefix"
        plen = int(pre)
    else:
        plen = _BITS[version]
    if not (_v6_ok(addr) if version == 6 else _v4_ok(addr)):
        return None, "mapped" if version == 6 and _mapped_dotted(addr) else "address"
    net = ipaddress.ip_network(f"{addr}/{plen}", strict=False)
    if version == 6 and net.network_address.ipv4_mapped is not None:
        return None, "mapped"
    if plen < min_prefix[version]:
        return None, "too_broad"
    return net, None


def ip_value(ip):
    """The address of ``ip`` as a log writes it (no zone; an IPv4-mapped IPv6 address,
    ::ffff:a.b.c.d, as its IPv4 address): the one normalisation every module shares
    (ipscan.normalise_ip, ipstats, lookup, escontext, the scan targets). ValueError if it is
    not an address."""
    a = ipaddress.ip_address(str(ip).strip().split("%", 1)[0])
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return a


def _sort_key(net) -> tuple:
    return (net.version, int(net.network_address), net.prefixlen)


def parse_targets(items: Iterable[str], min_prefix: Mapping[int, int] = MIN_PREFIX
                  ) -> tuple[list[str], list[str], list[dict]]:
    """(cidrs, query, errors). ``cidrs``: the distinct normalised ranges (``str(ip_network)``),
    sorted by (version, network, prefix); ``query``: the trimmed items as given; ``errors``:
    ``[{"item", "code"}]`` in input order (``too_many`` once, on the 17th distinct range)."""
    query: list[str] = []
    errors: list[dict] = []
    nets: dict[str, object] = {}
    for raw in items:
        item = str(raw).strip(_WS)
        if not item:
            continue
        query.append(item)
        net, code = parse_one(item, min_prefix)
        if code is not None:
            errors.append({"item": item, "code": code})
            continue
        text = str(net)
        if text in nets:
            continue
        if len(nets) >= MAX_TARGETS:
            if not any(e["code"] == "too_many" for e in errors):
                errors.append({"item": item, "code": "too_many"})
            continue
        nets[text] = net
    if not query:
        errors.append({"item": "", "code": "empty"})
    return [str(n) for n in sorted(nets.values(), key=_sort_key)], query, errors


@dataclass
class Target:
    """A validated scan target. ``single`` is the address when the target is exactly one address
    (the scan then keeps its single-IP output)."""
    cidrs: tuple[str, ...]
    query: tuple[str, ...]
    _nets: list = field(default_factory=list, repr=False)
    _memo: dict = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._nets = [ipaddress.ip_network(c) for c in self.cidrs]

    @classmethod
    def parse(cls, items) -> "Target":
        """``items``: a string (commas / whitespace), a list of strings, or a Target. TargetError
        on any invalid item."""
        if isinstance(items, Target):
            return items
        cidrs, query, errors = parse_targets(split_items(items))
        if errors:
            raise TargetError(errors)
        return cls(tuple(cidrs), tuple(query))

    @property
    def single(self) -> str | None:
        if len(self._nets) == 1 and self._nets[0].num_addresses == 1:
            return str(self._nets[0].network_address)
        return None

    @property
    def label(self) -> str:
        """What the page and the CLI print: the address, or the ranges joined by commas (a /32 or
        /128 without its prefix)."""
        return self.single or ", ".join(_short(c) for c in self.cidrs)

    def contains(self, ip: str) -> bool:
        """Is the address (as a log writes it) in one of the ranges? Memoised: a scan asks once
        per distinct address."""
        hit = self._memo.get(ip)
        if hit is None:
            hit = self.which(ip) is not None
            self._memo[ip] = hit
        return hit

    def which(self, ip: str) -> str | None:
        """The first range (normalised text) that holds the address, or None."""
        try:
            a = ip_value(ip)
        except ValueError:
            return None
        for c, n in zip(self.cidrs, self._nets):
            if a.version == n.version and a in n:
                return c
        return None

    def all_which(self, ip: str) -> list[str]:
        """Every range (normalised text) that holds the address: targets can overlap (a range
        and an address inside it), and each target's breakdown counts what it holds."""
        try:
            a = ip_value(ip)
        except ValueError:
            return []
        return [c for c, n in zip(self.cidrs, self._nets) if a.version == n.version and a in n]

    def payload(self) -> dict:
        return {"version": TARGET_VERSION, "cidrs": list(self.cidrs), "query": list(self.query),
                "single": self.single, "label": self.label}


def _short(c: str) -> str:
    return c[:-3] if c.endswith("/32") and ":" not in c else c[:-4] if c.endswith("/128") else c
