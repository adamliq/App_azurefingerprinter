"""Compile a CISA Sigma keyword rule into the deterministic indicator table (DESIGN.md, "CISA
ARTEX indicators"). Ported from webprint (``webprint/rules/compile.py``, its DESIGN.md 26.1) with
entraprint's own event (Entra sign-ins and AuditLogs only), coverage and gaps.

``compile_rule(rule, provenance, overrides)`` -> table (format 1): ``entraprint/
cisa_<prefix>.py`` (``entraprint cisa compile``). The engine imports only that module; this one
and ``cisa_sigma`` need PyYAML (a development / CI tool, not shipped in the Splunk app).
Canonical JSON (sorted keys, ``ensure_ascii=False``) makes the output byte-identical across runs.

Per value: a category, a match mode, a confidence per source class (web / host, as the reviewed
overrides give it; Entra logs are cloud request logs, so entraprint reads ``web``), the
shared-egress flag of listed addresses (``EGRESS``), whether the value is in the
gate (all lists but ``keywords_3``), and its spelling variants (raw, percent-encoded styles,
JSON-escaped, ``\\uXXXX``), all folded (ASCII A-Z -> a-z). Free-form values need a reviewed
``overrides.yaml`` entry. Ids are ``<prefix>:<n>``, n the 1-based position across lists in
file order; ``keep_ids`` (a previous table) keeps the id of every unchanged (list, value) and
gives new values max+1, so ids are append-only across revisions.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from . import cisa_sigma as sigma

FORMAT = 1
SEP = "\n"
MAX_IDS = 64
# The non-ASCII letters Splunk's caseless match() ("(?i)", Unicode case folding) folds onto an
# ASCII letter of a needle: U+212A KELVIN SIGN ~ k, U+017F LATIN SMALL LETTER LONG S ~ s
# (webprint's docker e2e, Splunk 10.6: both fold; U+0130 / U+0131 do not fold to i). The matcher
# folds them too, so a search written from the table would agree with it.
FOLD_EXTRA = {"\u212a": "k", "\u017f": "s"}
CACHE_MAX = 512
# Shared anycast / VPN egress ranges (webprint rules/egress.py): a listed address inside one is
# used by many unrelated clients (Cloudflare's proxy and WARP egress), so a hit on it is weighted
# like a claimed address: shown, never an anomaly on its own.
EGRESS = ("104.16.0.0/12", "172.64.0.0/13", "162.158.0.0/15", "141.101.64.0/18",
          "2606:4700::/32", "2a06:98c0::/29", "2a09:bac0::/29")


def is_shared(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in map(ipaddress.ip_network, EGRESS))


FREE_FORM = ("keywords_other", "keywords_1")
TYPED = {"keywords_sha256": ("hash", "hash", "high", "high"),
         "keywords_md5": ("hash", "hash", "high", "high"),
         "keywords_domains": ("domain", "domain", "medium", "medium"),
         # keywords_2: tool names whose confidence is the clause's (strong -> high, else medium)
         "keywords_2": ("tool", "token", "high", "high")}
CMDLINE_LISTS = ("keywords_3", "keywords_4", "keywords_5", "keywords_6", "keywords_7")
GATELESS = ("keywords_3",)                   # 'session': only after its anchor list hit
ANCHOR = {"keywords_3": "keywords_4"}        # gate-less list -> the discriminating list (--noform)
CATEGORIES = ("ip", "domain", "hash", "ua", "header", "query", "token", "banner", "tool",
              "cmdline", "file", "account", "repo", "ja4", "favicon", "commit", "string")
MODES = ("ipv4", "ipv6", "hash", "domain", "token", "substring")
CONFIDENCES = ("high", "medium", "low")

# The event per source (webprint DESIGN.md 26.2, the aad_signin / aad_audit rows of its table).
# [path, class, role]: class T text, I IP field matched by the engine (role a attributed: the
# address the record was made from; c claimed: the envelope's copy). Paths: "x" the properties
# value, else the top-level one (case-insensitive); "r.x" top level only; "x.y.z" deeper keys
# exact. Object and array values are matched as compact JSON.
FIELDS = {
    "aad_signin": [["userPrincipalName", "T", ""], ["userDisplayName", "T", ""],
                   ["userAgent", "T", ""], ["appDisplayName", "T", ""],
                   ["servicePrincipalName", "T", ""], ["resourceDisplayName", "T", ""],
                   ["deviceDetail", "T", ""], ["r.identity", "T", ""],
                   ["ipAddress", "I", "a"], ["r.callerIpAddress", "I", "c"]],
    "aad_audit": [["initiatedBy", "T", ""], ["targetResources", "T", ""],
                  ["additionalDetails", "T", ""],
                  ["initiatedBy.user.ipAddress", "I", "a"], ["initiatedBy.app.ipAddress", "I", "a"]],
}

# category x source: what is matched where
COVERAGE = {
    "ip (field)": {"aad_signin": "ipAddress (callerIpAddress claimed)",
                   "aad_audit": "initiatedBy user / app ipAddress"},
    "ip (mention)": {"aad_signin": "text fields", "aad_audit": "initiatedBy, targets, details"},
    "domain": {"aad_signin": "UPN, display names", "aad_audit": "initiatedBy, targets, details"},
    "hash": {"aad_signin": "gap", "aad_audit": "details"},
    "ua": {"aad_signin": "userAgent, deviceDetail", "aad_audit": "details (user agent)"},
    "account": {"aad_signin": "UPN, display name, identity",
                "aad_audit": "initiator, targets"},
    "tool / string / repo / file / cmdline": {"aad_signin": "text fields",
                                              "aad_audit": "text fields"},
    "header / query / token / ja4 / favicon / banner": {"aad_signin": "gap", "aad_audit": "gap"},
}
NOT_OBSERVABLE = [
    "Request headers, URLs, query strings and bodies: Entra sign-in and audit logs carry none of "
    "them (header names such as X-ARTX-KEY, query and token strings, registration emails).",
    "TLS fingerprints (JA4), favicon hashes (mmh3) and console banners: no identity log carries "
    "them.",
    "File hashes, file names, command lines and host artefacts: endpoint telemetry, not identity "
    "logs; matched only if a value is echoed in a display name or an audit detail.",
    "Destination IPs and domains (C2, dnslog.cn): no DNS or proxy telemetry; matched only as "
    "mentions in text fields.",
    "keywords_2 tool names and UNTRUSTED_OUTPUT: internal to the agent runtime; the clause is "
    "implemented for completeness.",
    "Mixed partial percent-encodings; non-canonical IPv6 spellings in text fields.",
    "Microsoft Graph activity, Key Vault, Azure Activity and other categories entraprint does "
    "not read.",
]

_HEXRE = re.compile(r"^[0-9a-fA-F]+$")
_NUMBER = re.compile(r"-?\d+(\.\d+)?")


def canon(o) -> str:
    return json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def fold(s: str) -> str:
    """ASCII A-Z -> a-z only (design 1.6.2)."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def variants(v: str, mode: str) -> list[str]:
    """The folded spellings of a value (design 1.6.4)."""
    if mode == "ipv4":
        return [str(ipaddress.ip_address(v))]
    if mode == "ipv6":
        a = ipaddress.ip_address(v)
        return sorted({a.compressed, a.exploded})          # RFC 5952 + zero-padded full form
    if mode == "hash":
        return [fold(v)]
    out = {fold(v)}
    if mode == "domain":
        return sorted(out)
    strict = quote(v, safe="-._~")
    comp = quote(v, safe="-._~!*'()")
    form = re.sub(r"[^&=]+", lambda m: quote(m.group(0), safe="-._~").replace("%20", "+"), v)
    for e in (strict, comp, form, strict.replace("%20", "+")):
        out.add(fold(e))
    if "\\" in v or '"' in v:
        out.add(fold(json.dumps(v, ensure_ascii=False)[1:-1]))
    if not v.isascii():
        out.add(fold(json.dumps(v, ensure_ascii=True)[1:-1]))
    return sorted(out)


def check_value(lst: str, v: str, mode: str) -> None:
    """Per-value assertions (design 1.3); ValueError on the first that fails."""
    if not v:
        raise ValueError(f"{lst}: empty value")
    if unicodedata.normalize("NFC", v) != v:
        raise ValueError(f"{lst}: {v!r} is not NFC")
    if any(c != c.lower() and not ("A" <= c <= "Z") for c in v) or \
            any(c != c.upper() and not ("a" <= c <= "z") for c in v if not c.isascii()):
        raise ValueError(f"{lst}: {v!r} has a cased non-ASCII letter")
    if "\n" in v or "$" in v:
        raise ValueError(f"{lst}: {v!r} contains a newline or $")
    if any(unicodedata.category(c) in ("Cc", "Cf") for c in v):
        raise ValueError(f"{lst}: {v!r} has a control or format character")
    if _NUMBER.fullmatch(v):
        raise ValueError(f"{lst}: {v!r} is a bare JSON number")
    if mode == "substring" and len(v) < 8 and v.isalnum():
        raise ValueError(f"{lst}: {v!r} is a short alphanumeric substring needle (use token)")


def _overrides(entries) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    for e in entries or ():
        if not isinstance(e, dict) or "list" not in e or "value" not in e:
            raise ValueError(f"overrides: bad entry {e!r}")
        k = (str(e["list"]), str(e["value"]).strip())
        if k in out:
            raise ValueError(f"overrides: duplicate entry {k!r}")
        cat, mode = e.get("category"), e.get("mode")
        conf = e.get("confidence") or {}
        if cat not in CATEGORIES:
            raise ValueError(f"overrides: {k!r}: unknown category {cat!r}")
        if mode not in MODES:
            raise ValueError(f"overrides: {k!r}: unknown mode {mode!r}")
        if conf.get("web") not in CONFIDENCES or conf.get("host") not in CONFIDENCES:
            raise ValueError(f"overrides: {k!r}: confidence needs web and host "
                             f"(high|medium|low)")
        out[k] = {"category": cat, "mode": mode,
                  "confidence": {"web": conf["web"], "host": conf["host"]}}
    return out


def _classify(lst: str, v: str, ovr: dict) -> tuple[str, str, str, str]:
    if lst in TYPED:
        return TYPED[lst]
    if lst == "keywords_ips":
        return "ip", ("ipv6" if ":" in v else "ipv4"), "low", "low"
    if lst in CMDLINE_LISTS:
        return "cmdline", "token", "high", "high"
    e = ovr.get((lst, v))
    if e is None:
        raise ValueError(f"{lst}: unreviewed free-form value {v!r} (add it to overrides.yaml)")
    return e["category"], e["mode"], e["confidence"]["web"], e["confidence"]["host"]


def compile_rule(rule_bytes: bytes, provenance: dict, overrides: list | None,
                 keep_ids: dict | None = None) -> dict:
    """The table (format 1) of one vendored rule file."""
    sha = hashlib.sha256(rule_bytes).hexdigest()
    if provenance.get("sha256") != sha:
        raise ValueError(f"rule sha256 {sha} differs from provenance {provenance.get('sha256')}")
    doc = sigma.load_rule(rule_bytes.decode("utf-8"))
    lists, cond = sigma.keyword_lists(doc)
    names = list(lists)
    order = {n: i for i, n in enumerate(names)}
    clauses = sigma.dnf(sigma.parse_condition(cond, names), order)
    m = re.match(r"(\d+)", str(doc.get("incident", "")))
    if not m:
        raise ValueError("the rule has no numeric incident")
    prefix = "c" + m.group(1)
    ovr = _overrides(overrides)
    used: set = set()
    prev: dict[tuple[str, str], int] = {}
    retired: list[int] = []
    if keep_ids:
        for i in keep_ids.get("indicators", ()):
            prev[(i["list"], i["value"])] = int(i["id"].split(":")[1])
        retired = list(keep_ids.get("retired", ()))
    nxt = max(list(prev.values()) + retired + [0]) + 1
    inds = []
    n = 0
    for lst in names:
        for raw in lists[lst]:
            v = raw.strip()
            n += 1
            cat, mode, cw, ch = _classify(lst, v, ovr)
            if lst in FREE_FORM:
                used.add((lst, v))
            check_value(lst, v, mode)
            if keep_ids:
                num = prev.get((lst, v))
                if num is None:
                    num, nxt = nxt, nxt + 1
            else:
                num = n
            shared = cat == "ip" and is_shared(v)
            inds.append({"id": f"{prefix}:{num}", "list": lst, "value": v, "category": cat,
                         "mode": mode, "confidence": {"web": cw, "host": ch},
                         "shared_egress": shared, "gate": lst not in GATELESS,
                         "needles": variants(v, mode)})
    unused = sorted(set(ovr) - used)
    if unused:
        raise ValueError(f"overrides name values the rule does not have: {unused[:5]}")
    if keep_ids:
        now = {int(i["id"].split(":")[1]) for i in inds}
        retired = sorted(set(retired) | (set(prev.values()) - now))
        inds.sort(key=lambda i: int(i["id"].split(":")[1]))
    ids = [i["id"] for i in inds]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate ids")
    for g in GATELESS:
        if g in lists and not any(g in c and len(c) > 1 for c in clauses):
            raise ValueError(f"gate-less list {g} must share a clause with a gated list")
    v4 = sorted((str(ipaddress.ip_address(i["value"])) for i in inds if i["mode"] == "ipv4"),
                key=lambda s: ipaddress.ip_address(s))
    v6 = sorted(ipaddress.ip_address(i["value"]).compressed for i in inds if i["mode"] == "ipv6")
    rule = {k: doc.get(k) for k in ("id", "title", "incident", "tlp", "author", "date",
                                    "modified", "level", "status", "tags", "falsepositives",
                                    "references", "logsource", "description")}
    t = {"format": FORMAT, "prefix": prefix, "provenance": dict(provenance),
         "rule": rule, "condition": cond, "lists": names, "clauses": [list(c) for c in clauses],
         "clause_strength": {"keywords_1+keywords_2": {"UNTRUSTED_OUTPUT": "strong",
                                                       "ARTEX": "medium"},
                             "+".join(CMDLINE_LISTS): "strong"},
         "anchor": dict(ANCHOR), "egress": list(EGRESS),
         "fold_extra": dict(FOLD_EXTRA), "sep": SEP, "max_ids": MAX_IDS, "cache_max_len": CACHE_MAX, "indicators": inds, "ipset": {"v4": v4, "v6": v6},
         "retired": retired, "fields": FIELDS, "coverage": COVERAGE,
         "not_observable": NOT_OBSERVABLE}
    t["digest"] = hashlib.sha256(canon(t).encode("utf-8")).hexdigest()
    return t


def stats(t: dict) -> dict:
    """Counts the tests and `rules list` show."""
    return {"indicators": len(t["indicators"]),
            "by_list": dict(Counter(i["list"] for i in t["indicators"])),
            "by_category": dict(sorted(Counter(i["category"] for i in t["indicators"]).items())),
            "by_mode": dict(sorted(Counter(i["mode"] for i in t["indicators"]).items())),
            "shared_egress": [i["id"] for i in t["indicators"] if i["shared_egress"]],
            "clauses": t["clauses"]}


# ------------------------------------------------------------------------------ emitters

def table_py(t: dict) -> str:
    """The Python module: the canonical JSON text, parsed once at import."""
    text = canon(t)
    chunks = [text[i:i + 96] for i in range(0, len(text), 96)]
    body = "\n".join("    " + repr(c) for c in chunks)
    return ('"""GENERATED by `entraprint cisa compile` from rules/sigma/cisa/'
            f'{t["prefix"][1:]}/ (CISA Sigma rule {t["rule"]["incident"]}, TLP:'
            f'{t["provenance"].get("tlp", "")}).\nDo not edit. Derived data; see NOTICE."""\n'
            "import json\n\n"
            f'DIGEST = "{t["digest"]}"\n'
            "TEXT = (\n" + body + "\n)\n"
            "TABLE = json.loads(TEXT)\n")


ROOT = Path(__file__).resolve().parents[1]
PY_OUT = ROOT / "entraprint"


def rule_dir(root: Path = ROOT, prefix: str = "c261455") -> Path:
    return root / "rules" / "sigma" / "cisa" / prefix[1:]


def compile_dir(d: Path, keep_ids: Path | None = None) -> dict:
    """Compile the vendored rule in directory d (one rule file + provenance.json +
    overrides.yaml)."""
    import yaml
    rules = sorted(p for p in d.iterdir() if p.name.startswith("CISA_SIGMA_"))
    if len(rules) != 1:
        raise ValueError(f"{d}: expected one CISA_SIGMA_* file, found {len(rules)}")
    prov = json.loads((d / "provenance.json").read_text(encoding="utf-8"))
    ovp = d / "overrides.yaml"
    ovr = yaml.safe_load(ovp.read_text(encoding="utf-8")) if ovp.exists() else []
    prev = json.loads(Path(keep_ids).read_text(encoding="utf-8")) if keep_ids else None
    return compile_rule(rules[0].read_bytes(), prov, ovr, prev)


def table_path(prefix: str) -> Path:
    return PY_OUT / f"cisa_{prefix}.py"


def rule_dirs(root: Path = ROOT) -> list[Path]:
    base = root / "rules" / "sigma" / "cisa"
    return sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []


def check(root: Path = ROOT) -> list[str]:
    """What is wrong with the vendored rules and their compiled tables ([] when all is well):
    the rule file's sha256 against provenance.json, the compile itself (overrides complete), and
    a byte-identical recompile of the committed table module."""
    bad = []
    for d in rule_dirs(root):
        prov = json.loads((d / "provenance.json").read_text(encoding="utf-8"))
        rule = next(p for p in d.iterdir() if p.name.startswith("CISA_SIGMA_"))
        sha = hashlib.sha256(rule.read_bytes()).hexdigest()
        if sha != prov.get("sha256"):
            bad.append(f"{rule.name}: sha256 {sha} != provenance {prov.get('sha256')}")
            continue
        try:
            t = compile_dir(d)
        except ValueError as e:
            bad.append(f"{d.name}: {e}")
            continue
        p = table_path(t["prefix"])
        if not p.exists() or p.read_text(encoding="utf-8") != table_py(t):
            bad.append(f"{p.name}: differs from a recompile of {d.name} (run `entraprint cisa compile`)")
    return bad


def main(argv: list[str]) -> int:
    """`entraprint cisa compile|check|list|show|test`."""
    import argparse
    ap = argparse.ArgumentParser(prog="entraprint cisa", description="CISA Sigma rule indicator tables")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compile", help="recompile rules/sigma/cisa/* into entraprint/cisa_<prefix>.py")
    c.add_argument("--keep-ids", help="a previous table (JSON) whose ids to keep")
    sub.add_parser("check", help="sha256, overrides and a byte-identical recompile (exit 1 on a difference)")
    ls = sub.add_parser("list", help="the indicators")
    ls.add_argument("--json", action="store_true")
    sh = sub.add_parser("show", help="one indicator (id or number)")
    sh.add_argument("id")
    te = sub.add_parser("test", help="the indicator ids of each record in Event Hub capture files")
    te.add_argument("files", nargs="+")
    a = ap.parse_args(argv)
    if a.cmd == "compile":
        for d in rule_dirs():
            t = compile_dir(d, Path(a.keep_ids) if a.keep_ids else None)
            p = table_path(t["prefix"])
            p.write_text(table_py(t), encoding="utf-8", newline="\n")
            st = stats(t)
            print(f"wrote {p.relative_to(ROOT)}: {t['prefix']}@{t['digest'][:12]}, "
                  f"{st['indicators']} indicators, categories {st['by_category']}")
        return 0
    if a.cmd == "check":
        bad = check()
        for b in bad:
            print(f"FAIL {b}")
        if not bad:
            print("ok")
        return 1 if bad else 0
    from . import cisa
    m = cisa.default()
    if a.cmd == "list":
        if a.json:
            print(json.dumps(m.t, ensure_ascii=False, indent=1))
            return 0
        for i in m.t["indicators"]:
            print(f"{i['id']}\t{i['list']}\t{i['category']}\t{i['mode']}\t{i['confidence']['web']}\t{i['value']}")
        return 0
    if a.cmd == "show":
        k = a.id if ":" in a.id else f"{m.prefix}:{a.id}"
        if k not in m.ind:
            print(f"no indicator {k}")
            return 1
        print(json.dumps(m.ind[k], ensure_ascii=False, indent=1))
        return 0
    from .parser import iter_records
    for n, rec in enumerate(iter_records(a.files), 1):
        src = cisa.source_of(rec)
        if src:
            r = m.evaluate(rec, src)
            if r.ioc:
                print(f"{n}\t{src}\t{r.strength}\t{r.ioc}")
    return 0
