"""Datasets for the page's two-step workflow, as fortiprint's page has it: first *collect* (search
Splunk, look at what came back), then *build the baseline* or *analyse* from what was collected.

``entraprintcollect purpose=baseline|live`` parses the search's records and keeps them on the
search head, one dataset per purpose and Splunk user, in
``$SPLUNK_HOME/var/lib/entraprint/.datasets/<user>/<purpose>.pickle.gz``. The baseline step
(``entraprintstate action=build``) and the detect step (``action=detect``) then read it, so a
second step, a re-score with other thresholds or an append does not search Splunk again.

The parsed sign-ins and audit events are kept, not the sessions: sessions depend on the
configuration, and detection sessionizes with the baseline's own.
"""
from __future__ import annotations

import gzip
import hashlib
import os
import pickle
import re
import time
from pathlib import Path

from .config import Config
from .engine import Records

FORMAT = 1
PURPOSES = ("baseline", "live")


def user_dir(root: Path, user: str) -> Path:
    """The user's dataset directory: a readable name plus a hash, so no two users share one."""
    user = user or "nobody"
    safe = re.sub(r"[^A-Za-z0-9_.@-]", "_", user)[:40]
    return root / ".datasets" / f"{safe}-{hashlib.sha256(user.encode()).hexdigest()[:10]}"


def path(root: Path, user: str, purpose: str) -> Path:
    if purpose not in PURPOSES:
        raise ValueError(f"purpose must be one of {', '.join(PURPOSES)}, not {purpose!r}")
    return user_dir(root, user) / f"{purpose}.pickle.gz"


def save(p: Path, records: Records, skipped: int, source: dict) -> None:
    """Write next to the old dataset, then swap it in."""
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}")
    body = {"format": FORMAT, "records": records.records, "skipped": skipped, "source": source,
            "signins": records.signins, "audits": records.audits, "saved": time.time(),
            "kv": getattr(records, "kv", []), "kv_stats": getattr(records, "kv_stats", {}),
            "st": getattr(records, "st", None)}
    with gzip.open(tmp, "wb", compresslevel=3) as f:
        pickle.dump(body, f, protocol=pickle.HIGHEST_PROTOCOL)
    tmp.replace(p)


def load(p: Path) -> tuple[Records, int, dict]:
    """(records, skipped, source). The file is one this app wrote in its own state directory."""
    if not p.exists():
        raise ValueError(f"nothing collected yet for {p.stem.split('.')[0]}: press Search Splunk first")
    with gzip.open(p, "rb") as f:
        body = pickle.load(f)  # noqa: S301 - written by entraprintcollect, in the app's state dir
    if body.get("format") != FORMAT:
        raise ValueError("the collected data was saved by another entraprint version: search Splunk again")
    r = Records()
    r.signins, r.audits, r.records = body["signins"], body["audits"], body["records"]
    r.kv, r.kv_stats = body.get("kv", []), body.get("kv_stats", {})   # datasets from before Key Vault support: none
    r.st = body.get("st")   # storage.StRun (folded buckets, never the records); before Storage support: none
    return r, body["skipped"], {**body["source"], "saved": body["saved"]}


def kv_counts(records) -> dict:
    """Key Vault counts for the progress lines and result rows, as datasets.summary counts them:
    data-plane requests (AuditEvent) and Activity Log changes kept (duplicates are not kept), and
    requests over Config.kv_max_events counted but not kept."""
    kv = getattr(records, "kv", None) or []
    n = getattr(records, "kv_requests", None)
    if n is None:
        n = sum(1 for e in kv if e.source == "kv")
    st = getattr(records, "kv_stats", None) or {}
    return {"kv_events": int(n), "kv_changes": len(kv) - int(n), "kv_dropped": int(st.get("kv_dropped", 0))}


def st_counts(records) -> dict:
    """Azure Storage counts: data-plane requests folded, Activity Log changes kept, requests over the caps."""
    run = getattr(records, "st", None)
    if run is None:
        return {"st_requests": 0, "st_changes": 0, "st_dropped": 0}
    return {"st_requests": int(run.requests), "st_changes": len(run.changes),
            "st_dropped": int(run.stats.get("st_dropped", 0)) + int(run.stats.get("st_dropped_buckets", 0))}


def summary(purpose: str, records: Records, skipped: int, source: dict, cfg: Config | None = None,
            prog=None) -> dict:
    """What the page shows under "Loaded": sessions, identities, span, warnings."""
    aggs = records.aggs(cfg or Config(), prog)
    kinds: dict[str, int] = {}
    for e in {(a.entity, a.kind) for a in aggs}:
        kinds[e[1]] = kinds.get(e[1], 0) + 1
    warnings = []
    if skipped:
        warnings.append(f"{skipped} events were not JSON (not Entra ID records) and were skipped")
    if records.records and not records.signins:
        warnings.append("no sign-in records: check that the base search returns SignInLogs / "
                        "ServicePrincipalSignInLogs (or the entraprint_base macro)")
    elif not records.records:
        warnings.append("the search returned no events: check the time range and the entraprint_base macro")
    kv = getattr(records, "kv", None) or []
    kv_stats = getattr(records, "kv_stats", None) or {}
    n_kv = sum(1 for e in kv if e.source == "kv")
    dropped = int(kv_stats.get("kv_dropped", 0))
    if dropped:
        warnings.append(f"{dropped:,} Azure Key Vault requests over the cap of {n_kv:,} (kv_max_events) were counted "
                        "but not kept: shorten the time range, or raise kv_max_events")
    if kv_stats.get("kv_skipped_off"):
        warnings.append(f"{kv_stats['kv_skipped_off']:,} Azure Key Vault records were skipped: the baseline does not "
                        "read Key Vault (| entraprintstate action=set kv=t turns it on)")
    if kv and not getattr(cfg or Config(), "kv", True):
        warnings.append(f"{len(kv)} Azure Key Vault records were collected, but the baseline does not read Key Vault "
                        "(| entraprintstate action=set kv=t turns it on)")
    run = getattr(records, "st", None)
    stc = st_counts(records)
    if stc["st_dropped"]:
        warnings.append(f"{stc['st_dropped']:,} Azure Storage requests over the caps (st_max_events, st_max_buckets) "
                        "were counted but not folded: shorten the time range, or raise the caps")
    return {
        **({"st_requests": stc["st_requests"], "st_changes": stc["st_changes"], "st_accounts": len(run.accounts),
            "st_internal": int(run.stats.get("st_internal", 0))} if run is not None and (run.requests or run.changes) else {}),
        "purpose": purpose, "records": records.records, "skipped": skipped, "signins": len(records.signins),
        "audits": len(records.audits),
        # Azure Key Vault (keyvault.py): data-plane requests, Activity Log changes, vaults, parse counters
        "kv_events": n_kv, "kv_changes": len(kv) - n_kv, "kv_dropped": dropped, "kv_vaults": len({e.vault for e in kv if e.vault}),
        "kv_parse": {k: v for k, v in sorted(kv_stats.items()) if not k.startswith("_")},
        "sessions": len(aggs), "identities": len({a.entity for a in aggs}),
        "kinds": dict(sorted(kinds.items())),
        "from": min((a.start for a in aggs), default=None), "to": max((a.end for a in aggs), default=None),
        "source": source, "warnings": warnings,
    }
