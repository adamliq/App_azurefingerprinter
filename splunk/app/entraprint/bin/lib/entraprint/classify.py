"""Two-axis classification of every analysed session: intent x outcome (DESIGN.md, "Two-axis
classification"). Adapted from webprint's classify.py (its section 13.14).

The verdict says *how bad*; the class says *what kind of thing* happened and *how far it got*:
an attack that was blocked, an attack that got a token and then changed things, a workload doing
its job, a person on a new laptop. It is an extra lens: it never changes a verdict, a risk score
or what is flagged.

The rules are data (``classify_rules.RULES``); per axis, the first rule that holds decides. A
session's class::

    {"intent": "attack", "outcome": "blocked", "rule": "i_malicious_pattern + o_blocked",
     "rules": {"intent": "i_malicious_pattern", "outcome": "o_blocked"},
     "why": ["<the intent rule's explanation>", "<the outcome rule's explanation>"],
     "confidence": "high",                         # the lower of the two rules' confidences
     "conf": {"intent": "high", "outcome": "high"}, "v": "<rules version>"}

It runs as a POST step (after the analyst, whose verdict it reads) and sets ``class`` on
``report["results"]`` and ``report["anomalies"]`` (``uidata.ANOMALY_UI_KEYS``). The IP scan
classifies its own sessions (``classify_scan``). Report block ``report["blocks"]["classes"]``
(the page's ``run.x.classes``)::

    {"version": "<12 hex>", "rules_version": 2, "rules": 26,
     "intents": [[id, label], ...], "outcomes": [[id, label], ...],
     "scope": "sessions" | "anomalies", "classified": n, "anomalies": n,
     "matrix": [[n, ...], ...],            # intent rows x outcome columns, every classified session
     "anomaly_matrix": [[n, ...], ...],    # the same, anomalies only
     "cells": {"attack/blocked": {"sessions": n, "anomalies": n,
                                  "ids": [session ids: anomalies first, riskiest first],
                                  "ids_more": n}},  # ids beyond MAX_CELL_IDS (counted, not listed)
     "by_rule": {rule id: n}, "confidence": {"high": n, "medium": n, "low": n},
     "max_cell_ids": 200}

Pure Python, bounded (one view per session, a few dozen predicate tests), no network.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter

from .classify_rules import (BLOCK_CODES, CA_CODES, CLASS_FEATURES, CONFIDENCES, DISABLED_CODES, INTENTS, KV_ACT_CLASSES,
                             ST_DESTRUCTIVE_CHANGES,
                             LOCKOUT_CODES, MFA_DENIED_CODES, MFA_PROMPT_CODES, PW_INTERRUPT_CODES, NOVELTY_SIGNALS, OPS, OUTCOMES,
                             PRED_KINDS, RULES, RULES_VERSION, ABUSE_SIGNALS, ATTEMPT_SIGNALS, AXES, COMPROMISE_SIGNALS)
from .config import ERROR_NAMES
from .enrich import Context, step
from .patterns import ST_NO_HISTORY, kv_profile, st_profile

MAX_CELL_IDS = 200     # session ids listed per matrix cell (the rest are counted)
FEATURES = frozenset(CLASS_FEATURES)
KIND_TEXT = {"user": "user", "sp": "service principal", "mi": "managed identity", "probe": "outside network",
             "cred": "storage credential (account key, SAS or local user)", "anon": "anonymous storage caller"}


# =========================================================================== the rule table

def validate(rules=RULES) -> None:
    """ValueError on a malformed rule (unknown axis, class, predicate kind, feature or op); every
    axis must end with a rule that always holds, so every session gets a class."""
    from .patterns import FSET
    seen = set()
    for r in rules:
        if r["id"] in seen:
            raise ValueError(f"rule id {r['id']!r} defined twice")
        seen.add(r["id"])
        if r["axis"] not in AXES or r["class"] not in AXES[r["axis"]]:
            raise ValueError(f"rule {r['id']}: axis/class {r['axis']}/{r['class']}")
        if r["confidence"] not in CONFIDENCES:
            raise ValueError(f"rule {r['id']}: confidence {r['confidence']!r}")
        for p in r["all"] + r["any"] + r["none"]:
            if p["what"] not in PRED_KINDS or p.get("op", ">=") not in OPS:
                raise ValueError(f"rule {r['id']}: predicate {p!r}")
            if p["what"] == "f" and p["arg"] not in FSET and p["arg"] not in FEATURES:
                raise ValueError(f"rule {r['id']}: unknown feature {p['arg']!r}")
    for axis in AXES:
        last = [r for r in rules if r["axis"] == axis][-1]
        if last["all"] or last["any"] or last["none"]:
            raise ValueError(f"the last {axis} rule ({last['id']}) must always hold")


def rules_version(rules=RULES) -> str:
    """sha1 of the canonical JSON of the rules (12 hex digits), with RULES_VERSION."""
    text = json.dumps({"v": RULES_VERSION, "rules": list(rules)}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


validate()
VERSION = rules_version()


def rules_doc() -> dict:
    """What ``entraprint classify rules --json`` prints."""
    return {"version": VERSION, "rules_version": RULES_VERSION, "intents": [list(x) for x in INTENTS],
            "outcomes": [list(x) for x in OUTCOMES], "block_codes": list(BLOCK_CODES),
            "rules": [dict(r) for r in RULES]}


# =========================================================================== the session view

def _errors(agg) -> Counter:
    c: Counter = Counter()
    for e in agg.edges:
        for k, n in (e.errors or {}).items():
            try:
                c[int(k)] += n
            except (TypeError, ValueError):
                continue
    return c


def _audit_ok(a: dict) -> bool:
    """An AuditLogs change that went through (result success; a missing result counts as success)."""
    return str(a.get("result") or "success").lower() in ("success", "0")


_KV_VERBS = {"crypto": "used for crypto", "write": "written", "backup": "backed up", "restore": "restore(s)",
             "delete": "deleted", "purge": "purged", "recover": "recover request(s)"}


def _kv_acts(kv: dict) -> tuple[list[str], int, int, int]:
    """(what the session did in Key Vault, as text; how many such actions succeeded; requests
    refused; objects deleted or purged and vaults deleted) from SessionAgg.kv."""
    if not kv:
        return [], 0, 0, 0
    acts, n = [], 0
    reads = int(kv.get("secrets_read", 0) or 0)
    if reads:
        acts.append(f"{reads} secret(s) read")
        n += reads
    # successful actions only, from the outcome-aware lists of keyvault.aggregate_kv (a denied
    # delete or write on an object that was read successfully is no deletion or write)
    done = {"crypto": len(kv.get("crypto") or ()), "write": len(kv.get("writes") or ()),
            "backup": len(kv.get("backups") or ()), "restore": int(kv.get("restores", 0) or 0),
            "delete": len(kv.get("deletes") or ()),
            "purge": len([p for p in kv.get("purges") or () if p.get("outcome") == "ok"]),
            "recover": int(kv.get("recovers", 0) or 0)}
    for c in KV_ACT_CLASSES:
        k = done.get(c, 0)
        if k:
            acts.append(f"{k} {_KV_VERBS[c]}" if c in ("restore", "recover") else f"{k} object(s) {_KV_VERBS[c]}")
            n += k
    chg = [c for c in kv.get("changes") or () if c.get("outcome") == "ok"]
    if chg:
        kinds = sorted({str(c.get("kind", "")).replace("_", " ") for c in chg})
        acts.append(f"{len(chg)} vault change(s) in the Activity Log ({', '.join(kinds[:3])})")
        n += len(chg)
    outs = kv.get("outcomes") or {}
    refused = int(outs.get("denied", 0) or 0) + int(outs.get("firewall", 0) or 0)
    # destructive: objects deleted, purge attempts whatever their outcome (KV-025 "successful or
    # denied"), vaults deleted
    destructive = len(kv.get("deletes") or ()) + len(kv.get("purges") or ()) + sum(
        1 for c in chg if c.get("kind") in ("vault_delete", "vault_purge"))
    return acts, n, refused, destructive


def _human(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def _st_acts(st: dict) -> tuple[list[str], int, int, int]:
    """(what the session did in Azure Storage, as text; how many such actions succeeded; requests
    refused; destructive actions) from SessionAgg.st. Successful only: an object read (its data is
    exposed), written, deleted or copied, a successful Activity Log change. Listings and property reads
    are looks, not actions."""
    if not st:
        return [], 0, 0, 0
    acts, n = [], 0
    reads = int(st.get("objects_read", 0) or 0)
    if reads:
        acts.append(f"{reads} object(s) read ({_human(st.get('bytes_out', 0) or 0)})")
        n += reads
    for k, verb in (("objects_written", "written"), ("objects_deleted", "deleted")):
        x = int(st.get(k, 0) or 0)
        if x:
            acts.append(f"{x} object(s) {verb}")
            n += x
    out = sum(v for k, v in (st.get("copies") or {}).items() if str(k).startswith("out:"))
    if out:
        acts.append(f"{out} object(s) copied to another account")
        n += out
    chg = [c for c in st.get("changes") or () if c.get("outcome") == "ok"]
    if chg:
        kinds = sorted({str(c.get("kind", "")).replace("_", " ") for c in chg})
        acts.append(f"{len(chg)} storage change(s) in the Activity Log ({', '.join(kinds[:3])})")
        n += len(chg)
    refused = int(st.get("denied", 0) or 0)
    # destructive: objects deleted, snapshots / versions deleted, objects rewritten in place, accounts deleted
    # and recovery switched off (ST-018 ... ST-023)
    destructive = (int(st.get("objects_deleted", 0) or 0) + int(st.get("snapshot_deletes", 0) or 0)
                   + int(st.get("overwrite_burst", 0) or 0)
                   + sum(1 for c in chg if c.get("kind") in ST_DESTRUCTIVE_CHANGES))
    return acts, n, refused, destructive


def view(agg, cfg, row: dict, profile=None, audit: bool = True, kv_prof: dict | None = None,
         st_prof: dict | None = None) -> dict:
    """What the rules test: the session's features, signals, error codes, pattern matches, verdict,
    types and CISA strength. ``row``: its report entry (signals, patterns, types, analysis, cisa)."""
    from .patterns import features
    signals = row.get("signals") or ()
    f = features(agg, cfg, profile, signals, kv_prof, st_prof)
    kv = getattr(agg, "kv", None) or {}
    kv_acts, kv_n, kv_refused, kv_destructive = _kv_acts(kv)
    st = getattr(agg, "st", None) or {}
    st_acts, st_n, st_refused, st_destructive = _st_acts(st)
    errs = _errors(agg)
    ok = [a for a in agg.audits if _audit_ok(a)]
    cnt = lambda codes: sum(errs.get(c, 0) for c in codes)  # noqa: E731
    an = row.get("analysis") or {}
    f.update({
        "anomaly": 1 if row.get("types") else 0, "risk": an.get("risk_score", 0) or 0,
        "blocks": cnt(BLOCK_CODES), "lockouts": cnt(LOCKOUT_CODES), "disabled": cnt(DISABLED_CODES),
        "ca_block_codes": cnt(CA_CODES), "mfa_denied": cnt(MFA_DENIED_CODES), "mfa_prompts": cnt(MFA_PROMPT_CODES),
        "pw_interrupts": cnt(PW_INTERRUPT_CODES),
        "audits_ok": len(ok), "audits_failed": len(agg.audits) - len(ok),
        "kv_acted": kv_n, "kv_refused": kv_refused, "kv_destructive": kv_destructive,
        "st_acted": st_n, "st_refused": st_refused, "st_destructive": st_destructive,
    })
    sigs: dict[str, int] = {}
    for s in signals:
        k = s.get("kind")
        if k:
            sigs[k] = max(sigs.get(k, 0), int(s.get("severity", 1) or 1))
    st_outcomes = dict(st.get("outcomes") or {})
    hunt = _st_hunters(agg, st, sigs)
    if hunt is not None:
        # an account's anonymous callers share one session: when the finding is the blob hunting of a few
        # sources (not anonymous access new for the account, or made public just before, which are about
        # every reader), what the session did is what those sources did, as Threat IPs counts it
        ips, h_req, h_fail = hunt
        h_ok = max(0, h_req - h_fail)
        st_acts = [f"the hunting source(s) {', '.join(ips[:3])}: {h_ok} of {h_req} request(s) succeeded"]
        reads = int(st.get("objects_read", 0) or 0)
        if reads:
            st_acts.append(f"{reads} object(s) read by the account's anonymous callers as a whole")
        f.update({"st_ok": h_ok, "st_requests": h_req, "st_acted": h_ok, "st_refused": min(st_refused, h_fail),
                  "st_destructive": 0})
        st_outcomes = {"ok": h_ok, "failed": h_fail} if h_ok else {"failed": h_fail}
    return {"kind": agg.kind, "f": f, "sigs": sigs, "errs": errs, "patterns": list(row.get("patterns") or ()),
            "verdict": an.get("verdict") or "none", "types": list(row.get("types") or ()),
            "cisa": (row.get("cisa") or {}).get("strength") or "", "audits": [a.get("activity", "") for a in ok],
            "audits_failed": [a.get("activity", "") for a in agg.audits if not _audit_ok(a)],
            "kv_acts": kv_acts, "kv_outcomes": dict(kv.get("outcomes") or {}), "kv_ops": dict(kv.get("ops") or {}),
            "st_acts": st_acts, "st_outcomes": st_outcomes, "st_ops": dict(st.get("ops") or {})}


# signals about every anonymous reader of an account, not about the hunting sources (ipstats.st_ip_rows)
_ST_ANON_ALL = ("st_anonymous", "st_public_then_read")


def _st_hunters(agg, st: dict, sigs: dict) -> tuple[list[str], int, int] | None:
    """(the blob-hunting sources, their requests, their failures) of an anonymous session whose storage
    finding is the hunting alone; else None."""
    if agg.kind != "anon" or not st.get("hunt") or not sigs.get("st_blob_hunting") \
            or any(sigs.get(k) for k in _ST_ANON_ALL):
        return None
    ips, req, fail = [], 0, 0
    for ip, x in (st.get("hunt") or {}).items():
        if isinstance(x, (list, tuple)) and len(x) >= 3:
            ips.append(str(ip))
            req += int(x[2] or 0)
            fail += int(x[1] or 0)
    return (ips, req, fail) if ips else None


def _cmp(x: float, op: str, v: float) -> bool:
    return x >= v if op == ">=" else x <= v if op == "<=" else x == v


def test(p: dict, v: dict) -> bool:
    w, arg, op, val = p["what"], p["arg"], p.get("op", ">="), p.get("value", 1)
    items = [a for a in arg.split(",") if a]
    if w == "sig":
        return _cmp(max((v["sigs"].get(k, 0) for k in items), default=0), op, val)
    if w == "f":
        return _cmp(float(v["f"].get(arg, 0) or 0), op, val)
    if w == "err":
        return _cmp(sum(v["errs"].get(int(c), 0) for c in items), op, val)
    if w == "pattern":
        return any(m.get("id") in items and m.get("score", 0) >= val for m in v["patterns"])
    if w == "family":
        return any(m.get("family") in items and m.get("score", 0) >= val for m in v["patterns"])
    if w == "top":
        return bool(v["patterns"]) and v["patterns"][0].get("family") in items
    if w == "verdict":
        return v["verdict"] in items
    if w == "kind":
        return v["kind"] in items
    if w == "type":
        return bool(v["types"]) if "any" in items else any(t in items for t in v["types"])
    if w == "cisa":
        return v["cisa"] in items
    return False


def holds(rule: dict, v: dict) -> bool:
    return (all(test(p, v) for p in rule["all"]) and (not rule["any"] or any(test(p, v) for p in rule["any"]))
            and not any(test(p, v) for p in rule["none"]))


# =========================================================================== explanations

def _num(x) -> str:
    return str(int(x)) if float(x) == int(x) else f"{x:.2f}"


def _codes(errs: Counter, codes) -> str:
    out = [f"{c} {ERROR_NAMES.get(c, 'error')} x{n}" if n > 1 else f"{c} {ERROR_NAMES.get(c, 'error')}"
           for c, n in sorted(((c, errs[c]) for c in codes if errs.get(c)), key=lambda t: -t[1])[:3]]
    return ", ".join(out) or "no error code"


def _kinds(sigs: dict, kinds) -> str:
    hit = sorted((k for k in kinds if sigs.get(k)), key=lambda k: -sigs[k])
    txt = ", ".join(k.replace("_", " ") for k in hit[:3])
    return txt + (f" (+{len(hit) - 3})" if len(hit) > 3 else "") if hit else "none"


def _best(patterns, families) -> str:
    m = next((m for m in patterns if m.get("family") in families), None)
    return f"{m['name']} ({m.get('score', 0):.2f}, {m.get('confidence', '')})" if m else "none"


def facts(v: dict) -> dict:
    f, errs, sigs = v["f"], v["errs"], v["sigs"]
    acts = [a for a in v["audits"] if a]
    denied = v.get("audits_failed") or ()
    benign = _best(v["patterns"], ("benign",))
    return {
        "verdict": v["verdict"].replace("_", " ") if v["verdict"] != "none" else "not triaged",
        "risk": _num(f.get("risk", 0)), "cisa": v["cisa"] or "none", "kind": KIND_TEXT.get(v["kind"], v["kind"]),
        "types": "+".join(v["types"]) or "none",
        "attack_pattern": _best(v["patterns"], ("attack", "abuse")), "abuse_pattern": _best(v["patterns"], ("abuse",)),
        "benign_pattern": benign, "benign_suffix": f"; best match {benign}" if benign != "none" else "",
        "compromise": _kinds(sigs, COMPROMISE_SIGNALS), "attempts": _kinds(sigs, ATTEMPT_SIGNALS), "abuse": _kinds(sigs, ABUSE_SIGNALS + ("risky_change",)),
        "novelty": _kinds(sigs, NOVELTY_SIGNALS),
        "sign_ins": _num(f.get("sign_ins", 0)), "successes": _num(f.get("successes", 0)),
        "failures": _num(f.get("failures", 0)), "accounts": _num(f.get("accounts_tried", 0)),
        "confirmed": _num(f.get("passwords_confirmed", 0)),
        "scripted": f"{f.get('scripted_share', 0):.0%}", "ropc": _num(f.get("ropc", 0)),
        "audits": _num(len(acts)), "acts": "; ".join(acts[:2]) + (f" (+{len(acts) - 2})" if len(acts) > 2 else "")
        + (f"; {len(denied)} more failed" if denied else "")
        + (f"; and in Key Vault: {'; '.join(v['kv_acts'][:2])}" if v.get("kv_acts") else "")
        + (f"; and in Azure Storage: {'; '.join(v['st_acts'][:2])}" if v.get("st_acts") else ""),
        "denied": _num(len(denied)),
        "denied_acts": "; ".join(denied[:2]) + (f" (+{len(denied) - 2})" if len(denied) > 2 else ""),
        "blocks": _codes(errs, BLOCK_CODES), "prompts": _codes(errs, PW_INTERRUPT_CODES),
        "fails": _codes(errs, sorted(errs)),
        # Key Vault (SessionAgg.kv)
        "kv_ok": _num(f.get("kv_ok", 0)),
        "kv_token": (f"{_num(f.get('successes', 0))} successful sign-in(s)" if f.get("successes")
                     else f"{_num(f.get('kv_ok', 0))} Key Vault request(s) with a cached token (no sign-in in the session)"
                     if f.get("kv_ok") or not f.get("kv_changes")
                     else "A cached Azure Resource Manager token (no sign-in and no vault request in the session)"),
        "kv_acts": "; ".join((v.get("kv_acts") or [])[:3]) or "none",
        "kv_looks": ", ".join(f"{c} x{n}" for c, n in (v.get("kv_ops") or {}).items()) or "none",
        "kv_refusals": ", ".join(f"{o} x{n}" for o, n in (v.get("kv_outcomes") or {}).items()
                                 if o in ("denied", "firewall")) or "none",
        # Azure Storage (SessionAgg.st)
        "st_ok": _num(f.get("st_ok", 0)), "st_requests": _num(f.get("st_requests", 0)),
        "st_destructive": _num(f.get("st_destructive", 0)),
        "st_token": (f"{_num(f.get('successes', 0))} successful sign-in(s)" if f.get("successes")
                     else "A cached Azure Resource Manager token (no sign-in and no data-plane request in the session)"
                     if not f.get("st_ok") and f.get("st_changes")
                     else f"{_num(f.get('st_ok', 0))} storage request(s) with "
                          + ("a key, SAS or local user (no Entra sign-in)" if v["kind"] == "cred"
                             else "no credential (anonymous)" if v["kind"] == "anon"
                             else "a cached token (no sign-in in the session)")),
        "st_acts": "; ".join((v.get("st_acts") or [])[:3]) or "none",
        "st_looks": ", ".join(f"{c} x{n}" for c, n in (v.get("st_ops") or {}).items()) or "none",
        "st_refusals": ", ".join(f"{o} x{n}" for o, n in (v.get("st_outcomes") or {}).items()
                                 if o != "ok") or "none",
    }


class _Default(dict):
    def __missing__(self, k):
        return ""


def classify_view(v: dict, rules=RULES) -> dict:
    """The class of one session view."""
    fx = None
    pick: dict[str, dict] = {}
    for axis in AXES:
        for r in rules:
            if r["axis"] == axis and holds(r, v):
                pick[axis] = r
                break
    why = []
    for axis in AXES:
        r = pick[axis]
        if fx is None:
            fx = _Default(facts(v))
        why.append(r["why"].format_map(fx))
    ci, co = pick["intent"]["confidence"], pick["outcome"]["confidence"]
    return {"intent": pick["intent"]["class"], "outcome": pick["outcome"]["class"],
            "rule": f"{pick['intent']['id']} + {pick['outcome']['id']}",
            "rules": {"intent": pick["intent"]["id"], "outcome": pick["outcome"]["id"]},
            "why": why, "confidence": min(ci, co, key=CONFIDENCES.index),
            "conf": {"intent": ci, "outcome": co}, "v": VERSION}


def classify_session(agg, cfg, row: dict, profile=None, audit: bool = True, kv_prof: dict | None = None,
                     st_prof: dict | None = None) -> dict:
    return classify_view(view(agg, cfg, row, profile, audit, kv_prof, st_prof))


# =========================================================================== the report step

def _profile(ctx: Context, entity: str):
    st = ctx.state
    return st.profiles.get(entity) if st is not None and getattr(st, "profiles", None) is not None else None


def _empty_matrix() -> list[list[int]]:
    return [[0] * len(OUTCOMES) for _ in INTENTS]


I_IDX = {k: i for i, (k, _) in enumerate(INTENTS)}
O_IDX = {k: i for i, (k, _) in enumerate(OUTCOMES)}


def classify_report(report: dict, ctx: Context) -> dict:
    """Sets ``class`` on the report's sessions and returns the block."""
    aggs = {a.session_id: a for a in ctx.aggs}
    audit = bool(ctx.audits) or any(a.audits or a.changed_before for a in ctx.aggs)
    anomalies = {a["session_id"]: a for a in report.get("anomalies", [])}
    results = report.get("results")
    rows = results if results is not None else list(anomalies.values())
    matrix, amatrix = _empty_matrix(), _empty_matrix()
    cells: dict[str, list] = {}
    by_rule: Counter = Counter()
    conf: Counter = Counter()
    n = 0
    for r in rows:
        agg = aggs.get(r["session_id"])
        if agg is None:
            continue
        an = anomalies.get(r["session_id"])
        # an anomaly carries the analysis, the CISA view and the patterns the analyst saw
        src = {**r, **{k: an[k] for k in ("analysis", "cisa", "patterns", "types") if an is not None and k in an}}
        c = classify_session(agg, ctx.cfg, src, _profile(ctx, agg.entity), audit,
                             kv_profile(ctx.state, agg.entity) if getattr(agg, "kv", None) else None,
                             st_profile(ctx.state, agg.entity) if getattr(agg, "st", None) else None)
        r["class"] = c
        if an is not None and an is not r:
            an["class"] = c
        n += 1
        i, o = I_IDX[c["intent"]], O_IDX[c["outcome"]]
        matrix[i][o] += 1
        if an is not None:
            amatrix[i][o] += 1
        by_rule[c["rules"]["intent"]] += 1
        by_rule[c["rules"]["outcome"]] += 1
        conf[c["confidence"]] += 1
        risk = ((an or {}).get("analysis") or {}).get("risk_score", 0)
        cells.setdefault(f"{c['intent']}/{c['outcome']}", []).append((an is None, -risk, agg.start, agg.session_id))
    out_cells = {}
    for key, lst in cells.items():
        lst.sort()
        out_cells[key] = {"sessions": len(lst), "anomalies": sum(1 for t in lst if not t[0]),
                          "ids": [t[3] for t in lst[:MAX_CELL_IDS]], "ids_more": max(0, len(lst) - MAX_CELL_IDS)}
    return {"version": VERSION, "rules_version": RULES_VERSION, "rules": len(RULES),
            "intents": [list(x) for x in INTENTS], "outcomes": [list(x) for x in OUTCOMES],
            "scope": "sessions" if results is not None else "anomalies", "classified": n,
            "anomalies": sum(sum(row) for row in amatrix), "matrix": matrix, "anomaly_matrix": amatrix,
            "cells": dict(sorted(out_cells.items())), "by_rule": dict(sorted(by_rule.items())),
            "confidence": {k: conf.get(k, 0) for k in reversed(CONFIDENCES)}, "max_cell_ids": MAX_CELL_IDS}


@step("post", "classes")
def classes_step(report: dict, ctx: Context) -> None:
    report.setdefault("blocks", {})["classes"] = classify_report(report, ctx)


def classify_scan(sessions: list[dict], aggs, cfg, profiles=None) -> None:
    """The IP scan's own sessions (``ipscan.scan``: each with its signals, patterns, CISA view,
    types and triage) get a ``class`` too."""
    by_id = {a.session_id: a for a in aggs}
    audit = any(a.audits or a.changed_before for a in aggs)
    for s in sessions:
        agg = by_id.get(s["session_id"])
        if agg is not None:
            prof = profiles.get(agg.entity) if profiles is not None else None
            kvs = getattr(profiles, "kv", None) if getattr(agg, "kv", None) else None
            sts = getattr(profiles, "st", None) if getattr(agg, "st", None) else None
            stp = (sts.identities.get(agg.entity) if sts.history else dict(ST_NO_HISTORY)) if sts is not None else None
            s["class"] = classify_session(agg, cfg, s, prof, audit, kvs.identities.get(agg.entity) if kvs else None, stp)


def matrix_lines(block: dict | None) -> list[str]:
    """The block's matrix as text (``entraprint detect``): one line per intent with sessions."""
    if not block or not block.get("classified"):
        return []
    outs = [label for _, label in block["outcomes"]]
    w = max(len(label) for _, label in block["intents"])
    rows = [(label, [(f"{n} ({a})" if a else str(n)) if n else "." for n, a in zip(block["matrix"][i], block["anomaly_matrix"][i])])
            for i, (_, label) in enumerate(block["intents"]) if sum(block["matrix"][i])]
    cw = [max([len(o)] + [len(cells[j]) for _, cells in rows]) for j, o in enumerate(outs)]  # whole labels, aligned
    lines = [" " * w + "  " + "  ".join(f"{o:>{cw[j]}}" for j, o in enumerate(outs)) + "  (anomalies in brackets)"]
    for label, cells in rows:
        lines.append(f"{label:<{w}}  " + "  ".join(f"{c:>{cw[j]}}" for j, c in enumerate(cells)))
    return lines
