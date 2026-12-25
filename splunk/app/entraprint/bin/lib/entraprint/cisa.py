"""CISA rule indicators on Entra sign-ins and AuditLogs (DESIGN.md, "CISA ARTEX indicators").

entraprint vendors CISA's Sigma rule 261455 ("Detects ARTEX Framework IOCs and TTPs",
TLP:CLEAR) under ``rules/sigma/cisa/261455/`` and compiles its keyword lists into an indicator
table (``cisa_compile``, generated into ``cisa_c261455``). The matcher is webprint's
(``webprint/cisa.py``), cut down to the two sources entraprint reads:

* ``aad_signin``: userPrincipalName, userDisplayName, userAgent, appDisplayName,
  servicePrincipalName, resourceDisplayName, deviceDetail, the envelope's identity (text), and
  ipAddress (the address the sign-in came from: ``@a``, attributed) and the envelope's
  callerIpAddress (``@c``, claimed);
* ``aad_audit``: initiatedBy, targetResources, additionalDetails (text, objects as compact
  JSON) and the initiator's ipAddress (``@a``).

The raw record is matched in the parser, before any field is dropped, and only indicator **ids**
are kept (``SignIn.cisa`` / ``AuditEvent.cisa``: ``"c261455:320;c261455:17@a"``), never the
matched text. The rest of this module turns ids into what the engine and the page use: a
session summary (``SessionAgg.cisa``), its view (strength, categories, sign-ins per category),
the ``cisa_ioc`` signal, the analyst's factors, the IP scan's profile entry and the report block.

Pure Python, no network: the table is data and its values are never contacted.
"""
from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache

PREFIX = "c261455"
TIER = {"high": 0, "medium": 1, "low": 2}
CONF_IDX = {"high": 0, "medium": 1, "low": 2}
CONF_NAME = ("high", "medium", "low")
STRENGTHS = ("strong", "medium", "weak")
RANK = {"strong": 3, "medium": 2, "weak": 1, "": 0}
SEVERITY = {"strong": 3, "medium": 2, "weak": 1}
SOURCES = ("aad_signin", "aad_audit")
SESSION_IDS = 32          # ids listed per session view (by priority; the rest are counted)
SESSION_IPS = 16          # addresses kept per session summary (the rest are counted)
INDICATORS_MAX = 200      # report block: hit indicators listed (the rest are counted)
LIST_MAX = 50             # report block: sessions / IPs / identities listed (the rest are counted)
IP_IDS = 16               # IP scan: ids listed for the address
RULE_URL_RE = re.compile(r"^https://github\.com/cisagov/")
# Categories the client writes into the sign-in itself (user agent, names): a hit on them alone
# is attack evidence, not attribution of who ran the tool.
CLAIM_CATEGORIES = frozenset({"ua", "string", "tool"})
CLAIM_NOTE = " (client-written indicator: attack evidence, not AI attribution)"

_HEX = frozenset("0123456789abcdef")
_DIG = frozenset("0123456789")
_ALNUM = frozenset("0123456789abcdefghijklmnopqrstuvwxyz")
_CLS = {"hash": _HEX, "domain": _ALNUM | {"-"}, "ipv6": _HEX | {":"}, "token": _ALNUM,
        "token_": _ALNUM | {"_"}}
_FOLD = str.maketrans({chr(c): chr(c + 32) for c in range(65, 91)})


def fold(s: str, tr: dict = _FOLD) -> str:
    """ASCII A-Z -> a-z plus the table's fold_extra, nothing else (one character to one)."""
    return s.lower() if s.isascii() else s.translate(tr)


def fold_table(extra: dict | None) -> dict:
    if not extra:
        return _FOLD
    tr = dict(_FOLD)
    for k, v in extra.items():
        if len(k) != 1 or len(v) != 1:
            raise ValueError(f"fold_extra maps one character to one: {k!r} -> {v!r}")
        tr[ord(k)] = v
    return tr


def idnum(x: str) -> int:
    """The number of an id ('c261455:320@a' -> 320)."""
    return int(x.split(":", 1)[1].split("@", 1)[0])


def base_id(x: str) -> str:
    return x.split("@", 1)[0]


def cell(v) -> str:
    """A field value as matched text: strings verbatim, objects / arrays as compact JSON
    (ensure_ascii off, as Splunk's json_extract writes them), booleans True / False."""
    if v is None:
        return ""
    t = type(v)
    if t is str:
        return v
    if t is bool:
        return "True" if v else "False"
    if t is dict or t is list:
        return json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    return str(v)


def _maybe_json(v):
    if isinstance(v, str) and v[:1] in "[{":
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def _ci(d, name_lower: str):
    """The value of the first key equal to name ignoring case, in key order."""
    if not isinstance(d, dict):
        return None
    v = d.get(name_lower)
    if v is not None:
        return v
    for k, x in d.items():
        if type(k) is str and k.lower() == name_lower:
            return x
    return None


def _esc_before(s: str, i: int) -> bool:
    return i >= 3 and s[i - 3] == "%" and s[i - 2] in _HEX and s[i - 1] in _HEX


def bounded(s: str, i: int, j: int, mode: str, lb: bool, rb: bool) -> bool:
    """Is the occurrence s[i:j] of a needle in folded text s bounded for its mode."""
    if mode == "substring":
        return True
    if mode == "ipv4":
        if i > 0 and not _esc_before(s, i):
            a = s[i - 1]
            if a in _DIG or (a == "." and i >= 2 and s[i - 2] in _DIG):
                return False
        if j < len(s):
            b = s[j]
            if b in _DIG or (b == "." and j + 1 < len(s) and s[j + 1] in _DIG):
                return False
        return True
    cls = _CLS[mode]
    if lb and i > 0 and s[i - 1] in cls and not _esc_before(s, i):
        return False
    if rb and j < len(s) and s[j] in cls:
        return False
    return True


def _trie_regex(words) -> str:
    """A trie-factored alternation of literal words."""
    trie: dict = {}
    for w in words:
        d = trie
        for ch in w:
            d = d.setdefault(ch, {})
        d[""] = {}

    def rx(d):
        alts, opt = [], False
        for ch in sorted(d):
            if ch == "":
                opt = True
                continue
            alts.append(re.escape(ch) + rx(d[ch]))
        if not alts:
            return ""
        if opt:
            return "(?:" + "|".join(alts) + ")?"
        return alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
    return rx(trie)


def _needle_trie(words) -> dict:
    root: dict = {}
    for w in words:
        d = root
        for ch in w:
            d = d.setdefault(ch, {})
        d[""] = w
    return root


def _groups(words) -> tuple:
    """((trie regex, trie) per first character of `words`)."""
    by: dict[str, list] = {}
    for w in words:
        by.setdefault(w[0], []).append(w)
    return tuple((re.compile(_trie_regex(ws)), _needle_trie(ws)) for _, ws in sorted(by.items()))


def boundary_mode(ind: dict) -> tuple[str, bool, bool]:
    """(boundary mode, check left, check right): token mode bounds only a side whose edge
    character (of the original value) is alphanumeric; other modes both sides."""
    mode = ind["mode"]
    if mode == "token":
        bm = "token_" if ind["list"] == "keywords_2" else "token"
        v = fold(ind["value"])
        cls = _CLS[bm]
        return bm, v[0] in cls, v[-1] in cls
    return mode, True, True


def merge(ids) -> str:
    """Ids with roles, one entry per id (@a > @c > a text mention), sorted by id number."""
    best: dict[str, str] = {}
    for x in ids:
        if not x:
            continue
        i, _, r = x.partition("@")
        p = best.get(i)
        if p is None or r == "a" or (r == "c" and p == ""):
            best[i] = r
    return ";".join(i + ("@" + r if r else "") for i, r in sorted(best.items(), key=lambda kv: idnum(kv[0])))


def strength_of(cats, clause: str) -> str:
    """strong: a high-confidence hit, a strong clause, or medium hits in two or more categories;
    medium: a medium hit or a medium clause; weak: only low hits. `cats`: ((category, best
    confidence index), ...)."""
    if not cats:
        return ""
    if clause == "strong" or any(c == 0 for _, c in cats):
        return "strong"
    med = sum(1 for _, c in cats if c == 1)
    if med >= 2:
        return "strong"
    if med or clause == "medium":
        return "medium"
    return "weak"


class Info:
    """What a set of ids says: categories with their best confidence, address roles, clause,
    strength."""
    __slots__ = ("cats", "attributed", "shared", "claimed", "clause", "strength")

    def __init__(self, cats, attributed, shared, claimed, clause, strength):
        self.cats, self.attributed, self.shared, self.claimed = cats, attributed, shared, claimed
        self.clause, self.strength = clause, strength

    @property
    def role(self) -> str:
        return "attributed" if self.attributed else "shared" if self.shared else "claimed" if self.claimed else ""


class Matcher:
    """One compiled table."""

    def __init__(self, table: dict) -> None:
        t = self.t = table
        self._ftr = fold_table(t.get("fold_extra"))
        self.prefix = t["prefix"]
        self.digest = t["digest"]
        self.tag = f"{self.prefix}@{self.digest[:12]}"
        self.max_ids = t["max_ids"]
        self.cache_max = t["cache_max_len"]
        self.ind = {i["id"]: i for i in t["indicators"]}
        self.list_of = {i["id"]: i["list"] for i in t["indicators"]}
        self.clauses = [tuple(c) for c in t["clauses"]]
        self.multi = [c for c in self.clauses if len(c) > 1]
        self.single = frozenset(c[0] for c in self.clauses if len(c) == 1)
        self.anchor = dict(t["anchor"])
        entries: dict[str, list] = {}
        gated, gateless = set(), set()
        for i in t["indicators"]:
            bm, lb, rb = boundary_mode(i)
            for n in i["needles"]:
                entries.setdefault(n, []).append((i["id"], bm, lb, rb))
                (gated if i["gate"] else gateless).add(n)
        self.entries = entries
        key = lambda n: (-len(n), n)  # noqa: E731
        self.gated = sorted(gated, key=key)
        self.gateless = sorted(gateless, key=key)
        self._ggroups = _groups(self.gated)
        self.ipset: dict = {}
        for i in t["indicators"]:
            if i["category"] == "ip":
                self.ipset[ipaddress.ip_address(i["value"])] = i["id"]
        self._fplan = {}
        for src, fs in t["fields"].items():
            plan = []
            for path, cls, role in fs:
                top = path.startswith("r.")
                parts = (path[2:] if top else path).split(".")
                plan.append((top, parts[0].lower(), tuple(parts[1:]), cls, role))
            self._fplan[src] = plan
        self._hits = lru_cache(maxsize=65536)(self._field_hits)
        self.ip_id = lru_cache(maxsize=65536)(self._ip_id)
        self.info = lru_cache(maxsize=16384)(self._info)

    # ------------------------------------------------------------------ the event
    def event(self, rec: dict, src: str):
        """(text values, [(value, role)] IP fields) of a raw record."""
        p = _maybe_json(rec.get("properties"))
        if not isinstance(p, dict):
            p = {}
        tx: list = []
        ips: list = []
        for top, first, rest, cls, role in self._fplan[src]:
            if top:
                v = _ci(rec, first)
            else:
                v = _ci(p, first)
                if v is None:
                    v = _ci(rec, first)
            for k in rest:
                v = _maybe_json(v)
                v = v.get(k) if isinstance(v, dict) else None
            s = cell(v)
            if not s:
                continue
            if cls == "T":
                tx.append(s)
            else:
                s = s.strip()
                if s:
                    ips.append((s, role))
        return tx, ips

    # ------------------------------------------------------------------- text matching
    def _scan(self, s: str, needles) -> set:
        out: set = set()
        for n in needles:
            k = s.find(n)
            if k < 0:
                continue
            ln = len(n)
            for id_, mode, lb, rb in self.entries[n]:
                if id_ in out:
                    continue
                j = k
                while j >= 0:
                    if bounded(s, j, j + ln, mode, lb, rb):
                        out.add(id_)
                        break
                    j = s.find(n, j + 1)
        return out

    def _scan_groups(self, s: str, groups) -> set:
        """The ids of every bounded occurrence in s of the needles of `groups`: each position
        where a group's needle starts is walked in its trie (work grows with the occurrences)."""
        out: set = set()
        entries = self.entries
        n = len(s)
        for rx, trie in groups:
            mt = rx.search(s)
            while mt is not None:
                p = mt.start()
                d = trie
                k = p
                while k < n:
                    d = d.get(s[k])
                    if d is None:
                        break
                    k += 1
                    w = d.get("")
                    if w is not None:
                        for id_, mode, lb, rb in entries[w]:
                            if id_ not in out and bounded(s, p, k, mode, lb, rb):
                                out.add(id_)
                mt = rx.search(s, p + 1)
        return out

    def _field_hits(self, v: str) -> frozenset:
        return frozenset(self._scan_groups(fold(v, self._ftr), self._ggroups))

    def text_ids(self, tx) -> set:
        """Clause-filtered ids of the text values of one record."""
        hit: set = set()
        cm = self.cache_max
        for v in tx:
            h = self._hits(v) if len(v) < cm else self._field_hits(v)
            if h:
                hit |= h
        if not hit:
            return hit
        lo = self.list_of
        lists = {lo[i] for i in hit}
        if any(a in lists for a in self.anchor.values()):      # --noform: test 'session' too
            for v in tx:
                hit |= self._scan(fold(v, self._ftr), self.gateless)
            lists = {lo[i] for i in hit}
        ok = set(self.single & lists)
        for c in self.multi:
            if all(x in lists for x in c):
                ok.update(c)
        return {i for i in hit if lo[i] in ok}

    # ---------------------------------------------------------------------- IP fields
    def _ip_id(self, s: str) -> str:
        """The id of a listed address in an IP field ('' when not listed): port, brackets and
        zone stripped, strict parse, IPv4-mapped IPv6 as IPv4."""
        s = s.strip()
        if s.startswith("[") and "]" in s:
            s = s[1:s.index("]")]
        elif s.count(":") == 1:
            s = s.split(":")[0]
        s = s.split("%")[0]
        try:
            a = ipaddress.ip_address(s)
        except ValueError:
            return ""
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return self.ipset.get(a, "")

    # -------------------------------------------------------------------- the record
    def clause_of(self, ids) -> str:
        lists = {self.list_of[base_id(i)] for i in ids}
        if all(f"keywords_{k}" in lists for k in range(3, 8)):
            return "strong"
        if "keywords_1" in lists and "keywords_2" in lists:
            unt = any(self.ind[base_id(i)]["value"] == "UNTRUSTED_OUTPUT" for i in ids)
            return "strong" if unt else "medium"
        return ""

    def conf(self, id_: str, clause: str) -> str:
        """The confidence of a hit (the table's ``web`` column: Entra logs are cloud request
        logs) for the record's clause strength."""
        ind = self.ind[id_]
        if ind["list"] == "keywords_2":
            return "high" if clause == "strong" else "medium"
        return ind["confidence"]["web"]

    def prio(self, id_: str, clause: str) -> tuple:
        b = base_id(id_)
        c = self.conf(b, clause)
        member = clause == "strong" and self.list_of[b] not in self.single
        return (0 if c == "high" or member else TIER[c], idnum(b))

    def ids(self, rec: dict, src: str) -> str:
        """The record's ids with roles ('' when none): text hits, clause-filtered, and the listed
        addresses of its IP fields; capped at max_ids by priority, sorted by id number. An audit
        record's targets count only when the change engages with them (``actor_side``)."""
        if src == "aad_audit":
            rec = actor_side(rec)
        tx, ips = self.event(rec, src)
        text = self.text_ids(tx)
        roles = []
        for v, role in ips:
            i = self.ip_id(v)
            if i:
                roles.append(f"{i}@{role}")
        if not text and not roles:
            return ""
        out = merge(list(text) + roles)
        parts = out.split(";")
        if len(parts) > self.max_ids:
            clause = self.clause_of([x for x in parts if "@" not in x])
            keep = sorted(parts, key=lambda x: self.prio(x, clause))[:self.max_ids]
            out = merge(keep)
        return out

    def evaluate(self, rec: dict, src: str) -> "Result":
        ioc = self.ids(rec, src)
        inf = self.info(ioc) if ioc else None
        return Result(src, ioc, inf.strength if inf else "", inf.clause if inf else "",
                      inf.role if inf else "")

    # -------------------------------------------------------------------- strength
    def _info(self, ioc: str) -> Info:
        ids = [x for x in ioc.split(";") if x and base_id(x) in self.ind]
        text = [x for x in ids if "@" not in x]
        clause = self.clause_of(text) if text else ""
        cats: dict[str, int] = {}
        att = sh = cl = False
        for x in ids:
            b = base_id(x)
            ind = self.ind[b]
            cat = ind["category"]
            if "@" in x:
                if x.endswith("@a"):
                    if ind["shared_egress"]:
                        sh = True
                    else:
                        att = True
                else:
                    cl = True
                c = 2
            elif cat == "ip":
                # a listed address mentioned in text: medium; a shared-egress one only low
                c = 2 if ind["shared_egress"] else 1
            else:
                c = CONF_IDX[self.conf(b, clause)]
            if c < cats.get(cat, 3):
                cats[cat] = c
        ct = tuple(sorted(cats.items()))
        return Info(ct, att, sh, cl, clause, strength_of(ct, clause))

    def describe(self, id_: str) -> dict:
        ind = self.ind[base_id(id_)]
        return {"id": ind["id"], "list": ind["list"], "category": ind["category"],
                "confidence": ind["confidence"]["web"], "value": ind["value"], "mode": ind["mode"],
                "shared_egress": ind["shared_egress"]}

    def meta(self) -> dict:
        """The table's provenance and counts (the report block, the Settings card)."""
        t = self.t
        r = t["rule"]
        p = t["provenance"]
        cats: dict[str, int] = {}
        modes: dict[str, int] = {}
        for i in t["indicators"]:
            cats[i["category"]] = cats.get(i["category"], 0) + 1
            modes[i["mode"]] = modes.get(i["mode"], 0) + 1
        url = p.get("source_url") if RULE_URL_RE.match(str(p.get("source_url") or "")) else None
        return {"tag": self.tag, "prefix": self.prefix, "digest": self.digest,
                "rule": {k: r.get(k) for k in ("id", "title", "incident", "tlp", "author",
                                               "date", "modified", "level", "status")},
                "provenance": dict(p), "url": url, "indicators": len(t["indicators"]),
                "by_category": dict(sorted(cats.items())), "by_mode": dict(sorted(modes.items())),
                "shared_egress": sum(1 for i in t["indicators"] if i["shared_egress"]),
                "sources": sorted(t["fields"]), "coverage": t["coverage"],
                "not_observable": list(t["not_observable"])}


# AuditLogs activities where the targets say what the actor *worked with* (created, invited,
# consented to, gave a credential or an owner, assigned): a listed target there is evidence
# against the actor. Any other activity (delete, disable, block, remove, reset, a user update)
# is matched on the initiator and the details only, so a defender who removes or disables a
# listed account is never credited with the indicator (the hit belongs to the target).
ENGAGING_ACTIVITIES = ("add ", "invite ", "consent to ", "create ", "assign ", "redeem ", "set ",
                       "update application", "update service principal", "upload ")


def actor_side(rec: dict) -> dict:
    """The audit record as matched against the actor: without ``targetResources`` unless its
    activity is one of ENGAGING_ACTIVITIES."""
    if not isinstance(rec, dict):
        return rec
    p = _maybe_json(rec.get("properties"))
    body = p if isinstance(p, dict) else rec
    act = str(body.get("activityDisplayName") or rec.get("operationName") or "").strip().lower()
    if act.startswith(ENGAGING_ACTIVITIES) or not any(k.lower() == "targetresources" for k in body):
        return rec
    stripped = {k: v for k, v in body.items() if k.lower() != "targetresources"}
    if body is rec:
        return stripped
    return {**{k: v for k, v in rec.items() if k.lower() != "targetresources"}, "properties": stripped}


class Result:
    __slots__ = ("src", "ioc", "strength", "clause", "role")

    def __init__(self, src, ioc, strength, clause, role):
        self.src, self.ioc, self.strength, self.clause, self.role = src, ioc, strength, clause, role


_DEFAULT: Matcher | None = None


def default() -> Matcher:
    """The matcher of the bundled table (imported on first use)."""
    global _DEFAULT
    if _DEFAULT is None:
        from .cisa_c261455 import TABLE
        _DEFAULT = Matcher(TABLE)
    return _DEFAULT


def matcher(on=True) -> Matcher | None:
    """The parser's matcher: ``on`` is a bool (cfg.cisa) or a Matcher; None turns matching off."""
    if isinstance(on, Matcher):
        return on
    return default() if on else None


def record_ids(m: Matcher | None, rec: dict, src: str) -> str:
    """What the parser keeps of a raw record: its indicator ids with roles, '' when none (or
    when matching is off). A record that fails to match is never fatal: it keeps no ids."""
    if m is None:
        return ""
    try:
        return m.ids(rec, src)
    except (ValueError, TypeError, KeyError, AttributeError):
        return ""


def source_of(rec: dict) -> str:
    """'aad_signin' | 'aad_audit' | '' for a raw record (the `cisa test` command)."""
    from .config import AUDIT_CATEGORIES, SIGNIN_CATEGORIES
    cat = rec.get("category") if isinstance(rec, dict) else None
    if cat in SIGNIN_CATEGORIES:
        return "aad_signin"
    if cat in AUDIT_CATEGORIES:
        return "aad_audit"
    p = rec.get("properties") if isinstance(rec, dict) and isinstance(rec.get("properties"), dict) else rec
    if isinstance(p, dict):
        if "initiatedBy" in p:
            return "aad_audit"
        if p.get("userPrincipalName") or p.get("servicePrincipalId"):
            return "aad_signin"
    return ""


# ------------------------------------------------------------------ the session summary

def add(acc: dict, ioc: str, ip: str, kind: str, m: Matcher | None = None) -> None:
    """Fold one record's ids into a session summary (``SessionAgg.cisa``, JSON-ready):
    ``{"ids": {id[@role]: records}, "cats": {category: records}, "signins": n, "audits": n,
    "ips": {ip: records}, "ips_more": n}``. ``kind`` is "signin" or "audit". Every count is of
    records, so a category hit by three ids in one sign-in counts that sign-in once."""
    if not ioc:
        return
    m = m or default()
    ids = acc.setdefault("ids", {})
    cats = acc.setdefault("cats", {})
    seen = set()
    for x in ioc.split(";"):
        if x:
            ids[x] = ids.get(x, 0) + 1
            ind = m.ind.get(base_id(x))
            if ind is not None and ind["category"] not in seen:
                seen.add(ind["category"])
                cats[ind["category"]] = cats.get(ind["category"], 0) + 1
    k = "signins" if kind == "signin" else "audits"
    acc[k] = acc.get(k, 0) + 1
    acc.setdefault("signins", 0)
    acc.setdefault("audits", 0)
    if ip:
        ips = acc.setdefault("ips", {})
        if ip in ips or len(ips) < SESSION_IPS:
            ips[ip] = ips.get(ip, 0) + 1
        else:
            acc["ips_more"] = acc.get("ips_more", 0) + 1


def view(raw: dict | None, m: Matcher | None = None) -> dict | None:
    """The session's CISA block (anomaly["cisa"], result["cisa"]): ids by priority (<= 32, the
    rest counted in ids_more), categories with the records (sign-ins and audit events) that hit
    each, strength, address role, clause, the table tag. None without hits."""
    if not raw or not raw.get("ids"):
        return None
    m = m or default()
    known = {x: n for x, n in raw["ids"].items() if base_id(x) in m.ind}
    if not known:
        return None
    union = merge(known)
    inf = m.info(union)
    cats: dict[str, int] = dict(raw.get("cats") or {})
    for x, n in known.items():       # summaries without "cats": the most records of one id
        c = m.ind[base_id(x)]["category"]
        if c not in cats or not raw.get("cats"):
            cats[c] = max(cats.get(c, 0), n)
    ids = sorted(union.split(";"), key=lambda x: m.prio(x, inf.clause))
    return {"table": m.tag, "ids": sorted(ids[:SESSION_IDS], key=idnum), "ids_more": max(0, len(ids) - SESSION_IDS),
            "categories": dict(sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))),
            "confidence": {c: CONF_NAME[v] for c, v in inf.cats},
            "strength": inf.strength, "ip": inf.role, "clause": inf.clause,
            "signins": raw.get("signins", 0), "audits": raw.get("audits", 0),
            "ips": sorted(raw.get("ips") or {}), "ips_more": raw.get("ips_more", 0)}


def qualifies(v: dict | None) -> bool:
    """Does a session view make the session an anomaly on its own (detect's CISA type)?
    Strong or medium only: a weak hit (a listed address, a generic string) never does."""
    return bool(v) and v["strength"] in ("strong", "medium")


def claim_only(categories) -> bool:
    return bool(categories) and all(c in CLAIM_CATEGORIES for c in categories)


def signal_args(v: dict) -> tuple:
    """(pillar, kind, severity, text, details, tags) of the cisa_ioc signal. The text names
    categories and roles, never indicator values (it reaches the fingerprint and prompts)."""
    st = v["strength"]
    cats = sorted(v["categories"])
    text = (f"CISA ARTEX indicators ({st}, rule {v['table'].split('@')[0][1:]}): "
            + ", ".join(f"{c} x{v['categories'][c]}" for c in cats))
    role = {"attributed": "the sign-in address is listed", "shared": "a listed shared-egress address",
            "claimed": "a listed address in the envelope only"}.get(v["ip"])
    if role:
        text += f"; {role}"
    if v["clause"]:
        text += f"; {v['clause']} rule clause"
    if claim_only(cats):
        text += CLAIM_NOTE
    tags = [f"cisa:{c}" for c in cats] + [f"cisa:{st}"] + ([f"cisa:ip_{v['ip']}"] if v["ip"] else [])
    return "structure", "cisa_ioc", SEVERITY[st], text, list(v["ids"]), tags


# ------------------------------------------------------------------ the analyst

def corroborated(a: dict, churn=frozenset()) -> bool:
    """Corroboration of a match: a signal other than cisa_ioc (and not everyday churn) with
    severity >= 2, or two or more CISA categories."""
    for s in a.get("signals") or ():
        if s["kind"] != "cisa_ioc" and s["kind"] not in churn and s.get("severity", 0) >= 2:
            return True
    return len((a.get("cisa") or {}).get("categories") or {}) >= 2


def factors(a: dict, churn=frozenset()) -> tuple[list[dict], bool]:
    """The analyst's CISA factors (in place of the signal's severity) and whether the cap of 6
    applies (a weak or medium match without corroboration)."""
    cx = a.get("cisa") or {}
    st = cx.get("strength") or ""
    cats = ", ".join(sorted(cx.get("categories") or {}))
    corr = corroborated(a, churn)
    note = CLAIM_NOTE if claim_only(cx.get("categories") or {}) else ""
    if st == "strong":
        return [{"score_modifier": 4, "explanation":
                 f"CISA ARTEX indicator: {cats} (rule 261455, level high){note}"}], False
    if st == "medium":
        return [{"score_modifier": 2 if corr else 1, "explanation":
                 f"CISA ARTEX indicator: {cats} (rule 261455, medium confidence){note}"}], not corr
    if cx.get("ip") == "attributed":
        return [{"score_modifier": 2, "explanation": "Sign-in address on the CISA ARTEX list"}], not corr
    return [{"score_modifier": 0, "explanation":
             "CISA ARTEX match on a shared-egress, claimed or generic indicator only"}], not corr


TECHNIQUE = "T1078.004 Valid Accounts: Cloud Accounts"
TECHNIQUES = {"account": ("T1110 Brute Force",), "ua": ("T1059.009 Command and Scripting Interpreter: Cloud API",),
              "tool": ("T1059.009 Command and Scripting Interpreter: Cloud API",),
              "domain": ("T1583.001 Acquire Infrastructure: Domains",)}


def techniques(a: dict) -> set[str]:
    cx = a.get("cisa") or {}
    out = {TECHNIQUE}
    for c in cx.get("categories") or ():
        out.update(TECHNIQUES.get(c, ()))
    return out


def actions(a: dict) -> list[str]:
    cx = a.get("cisa") or {}
    who = a.get("display") or a.get("entity", "")
    ips = ", ".join(cx.get("ips") or []) or "the listed addresses"
    if cx.get("strength") == "strong":
        acts = [f"CISA ARTEX indicators matched: confirm no authorized ARTEX penetration test was running "
                f"(CISA's false-positive guidance), then revoke {who}'s sessions and refresh tokens, block "
                f"{ips} with a Conditional Access named location, and hunt the same indicator ids across "
                "the tenant (Settings, CISA indicators)"]
    else:
        acts = ["Do not block on this CISA match alone (CISA: historical VPS and correlation addresses need "
                f"corroboration): watch {ips} and correlate with the session's other signals"]
    if cx.get("ip") == "shared":
        acts.append("The listed address is shared egress (e.g. Cloudflare WARP): blocking it blocks unrelated users")
    return acts


CONTEXT = (
    "CISA INDICATORS: evidence.cisa lists ids of indicators from CISA Sigma rule 261455 (ARTEX, "
    "TLP:CLEAR, level high) that matched this session's raw sign-in or audit records, with their "
    "category and confidence; the indicator values are deliberately withheld. ip 'attributed' "
    "means the address the sign-in came from is on the list; 'shared' a listed shared-egress "
    "address (e.g. Cloudflare WARP) used by many unrelated people; 'claimed' an address only in "
    "the envelope. CISA's false-positive guidance: authorized penetration tests and research "
    "use the same tools, and historical VPS addresses need behavioural corroboration before any "
    "block; a single IP-only or low-confidence match is not proof of compromise.")


def evidence(cx: dict, m: Matcher | None = None) -> dict:
    """anomaly["cisa"] for a model prompt: ids as {id, category, confidence}, never values."""
    m = m or default()
    return {"strength": cx.get("strength"), "ip": cx.get("ip"), "clause": cx.get("clause"),
            "categories": cx.get("categories"),
            "ids": [{"id": x, "category": m.ind[base_id(x)]["category"],
                     "confidence": m.ind[base_id(x)]["confidence"]["web"]}
                    for x in cx.get("ids") or () if base_id(x) in m.ind]}


# ------------------------------------------------------------------ the IP scan

def ip_profile(signins, audits, ip: str, same, m: Matcher | None = None) -> dict | None:
    """The CISA entry of an IP scan profile: the hits of the address's own sign-ins and audit
    events (``same(x_ip, ip)`` tells which are its own). None without hits."""
    raw: dict = {}
    idents: set = set()
    for x in signins:
        c = getattr(x, "cisa", "")
        if c and same(x.ip, ip):
            add(raw, c, x.ip, "signin")
            idents.add(x.entity)
    for x in audits or ():
        c = getattr(x, "cisa", "")
        if c and same(x.ip, ip):
            add(raw, c, x.ip, "audit")
            idents.add(x.actor)
    v = view(raw, m)
    if v is None:
        return None
    ids = v["ids"]
    v.update({"ids": ids[:IP_IDS], "ids_more": v["ids_more"] + max(0, len(ids) - IP_IDS),
              "identities": len(idents), "listed": any(x.endswith("@a") for x in raw["ids"])})
    v.pop("ips", None)
    v.pop("ips_more", None)
    return v


def ip_finding(c: dict | None) -> dict | None:
    """The IP scan finding of a profile's CISA entry.

    ``severity`` is the display level on the findings' 0-3 scale (a strong hit is 3, high);
    ``weight`` is what it adds to the IP's risk score (a strong hit weighs 4)."""
    if not c:
        return None
    cats = ", ".join(sorted(c["categories"]))
    n = c["signins"] + c["audits"]
    if c["strength"] == "strong":
        sev, weight = 3, 4
    elif c["strength"] == "medium":
        sev = weight = 2
    else:
        sev = weight = 2 if c["ip"] == "attributed" else 0
    what = "the address itself is on the list" if c["ip"] == "attributed" else f"{cats}"
    return {"severity": sev, "weight": weight, "kind": "cisa_ioc",
            "text": f"CISA ARTEX indicators ({c['strength']}): {what}, in {n} record{'s' if n != 1 else ''}"
                    + ("" if c["strength"] == "strong" else " (corroborate before blocking: CISA's guidance)")}
