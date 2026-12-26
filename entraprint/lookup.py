"""What the page's header search box looks through: a small index on each session of the run.

The search box (``splunk/ui/src/app/lookup.js``) answers from the run that is open in the page
and computes nothing new. Most of what it matches is already on a session's row (identity,
display name, session id, the top 25 sign-in edges), but a session can have more edges than
that. This POST step adds ``lookup`` to each entry of ``report["results"]``:

    {"ips": [...], "ips_more": n,           # every distinct IP of the session (normalised text)
     "apps": [...], "apps_more": n,         # application names
     "app_ids": [...], "app_ids_more": n,   # application (client) ids, the service principal's own included
     "object_ids": [...],                   # users: the object id (userId) of the identity; with Key
                                            # Vault, the caller's object ids (oid claim) too
     "kv_vaults": [...], "kv_vaults_more": n,    # Azure Key Vault: the vaults the session used
     "kv_objects": [...], "kv_objects_more": n}  # and its objects, "<vault>/<kind>/<name>" (the name a
                                                 # "h:" hash when Config.kv_hash_names is on)

The Key Vault keys are present only on a session with Key Vault events, and its Key Vault caller IPs
join ``ips`` (a token replayed from an IP with no sign-in is still found by that IP). A session with Azure
Storage requests adds its kept storage caller addresses to ``ips`` (``st_ips``: how many), and the addresses
over its keep (``ip_count`` past them) to ``ips_more``: a SAS or key used from many addresses is still found.

Azure Storage (only on a session with storage events; its storage caller IPs join ``ips`` too)::

     "st_accounts": [...], "st_accounts_more": n,      # storage accounts the session called or changed
     "st_containers": [...], "st_containers_more": n,  # "<account>/<container>" it touched
     "st_objects": [...], "st_objects_more": n,        # SAMPLE object paths "<account>/<container>/<blob>"
                                                       # (a "h:" hash when Config.st_hash_names is on); the
                                                       # objects read, written or deleted that are not among
                                                       # the samples are counted in st_objects_more
     "st_credentials": [...], "st_credentials_more": n # 8-hex hashes of the account keys / SAS signatures
                                                       # it used (never a key): search a hash from a log

and ``report["blocks"]["lookup"]``: ``{"version", "sessions", "ips", "capped_sessions", "caps"}``.
Every list is capped (``CAPS``) and the rest counted, never dropped silently.
"""
from __future__ import annotations

from collections import defaultdict

from .enrich import step
from .storage import ok_ips
from .target import ip_value

VERSION = 1
# ips: a spray session can use hundreds of addresses, and a capped one could fall out of a
# search, so the cap is high (short strings); the page still flags any session over a cap.
CAPS = {"ips": 1024, "apps": 32, "app_ids": 32, "object_ids": 4, "kv_vaults": 64, "kv_objects": 256}
# Azure Storage: in the block's caps only when the run has storage sessions (the block of a run without
# storage is what it was)
ST_CAPS = {"st_accounts": 64, "st_containers": 128, "st_objects": 64, "st_credentials": 16}


def norm_ip(ip: str) -> str:
    """The address as ipscan keeps it (compressed IPv6, lower case, no zone, an IPv4-mapped IPv6
    address as its IPv4 address), so the search finds what Threat IPs and the scans show."""
    try:
        return str(ip_value(ip))
    except ValueError:
        return str(ip)


def _text(x) -> str:
    """A value as the search index keeps it: text (a malformed record can carry a number, a list
    or an object where Entra writes a string)."""
    return x if isinstance(x, str) else "" if x is None else str(x)


def _capped(values, cap: int) -> tuple[list, int]:
    v = sorted({_text(x) for x in values} - {""})
    return v[:cap], max(0, len(v) - cap)


def session_lookup(agg, object_ids=()) -> dict:
    """The ``lookup`` entry of one SessionAgg."""
    out: dict = {}
    kv = getattr(agg, "kv", None) or {}
    st = getattr(agg, "st", None) or {}
    ips = [norm_ip(_text(e.ip)) for e in agg.edges if e.ip] + [norm_ip(_text(ip)) for ip in kv.get("ips") or () if ip]
    st_ips = {norm_ip(_text(ip)) for ip in list(st.get("_ips_seen") or ()) + list(st.get("ips") or ())
              + (ok_ips(st) if st else []) if ip}
    for key, vals in (("ips", ips + sorted(st_ips)),
                      ("apps", [e.app for e in agg.edges]),
                      ("app_ids", [e.app_id for e in agg.edges])):
        out[key], out[f"{key}_more"] = _capped(vals, CAPS[key])
    if st:
        # Azure Storage caller addresses: those the session kept (storage.IPS_SESSION); the rest of its distinct
        # count (ip_count, an estimate past a few hundred) is counted, so the page says a search may miss them
        out["st_ips"] = len(st_ips)
        out["ips_more"] += max(0, int(st.get("ip_count") or 0) - len(st_ips))
    out["object_ids"] = sorted({_text(x) for x in list(object_ids) + list(kv.get("oids") or ())} - {""})[:CAPS["object_ids"]]
    if kv:
        objs = (kv.get("objects") or {}).values()
        out["kv_vaults"], out["kv_vaults_more"] = _capped([v for v in kv.get("vaults") or () if v], CAPS["kv_vaults"])
        out["kv_objects"], out["kv_objects_more"] = _capped(
            [f"{o.get('vault', '')}/{o.get('kind', '')}/{o.get('name', '')}" for o in objs], CAPS["kv_objects"])
        # objects beyond the aggregate's own cap (keyvault.OBJECTS_MAX) are counted there
        out["kv_objects_more"] += int((kv.get("dropped") or {}).get("objects", 0) or 0)
    if st:
        accts = [a for a in st.get("accounts") or () if a] + [c.get("account") for c in st.get("changes") or ()
                                                              if c.get("account")]
        out["st_accounts"], out["st_accounts_more"] = _capped(accts, ST_CAPS["st_accounts"])
        out["st_containers"], out["st_containers_more"] = _capped(
            list(st.get("containers") or ()) + [f"{c['account']}/{c['container']}" for c in st.get("changes") or ()
                                                if c.get("account") and c.get("container")], ST_CAPS["st_containers"])
        # containers beyond the aggregate's own cap (storage.CONTAINERS_MAX) are counted there
        out["st_containers_more"] += int(st.get("containers_more", 0) or 0)
        objs = [x for xs in (st.get("samples") or {}).values() for x in xs] + list(st.get("exe_names") or ())
        out["st_objects"], more = _capped(objs, ST_CAPS["st_objects"])
        # the aggregate keeps a few sample paths per operation class only: every object read, written or
        # deleted that is not among them is counted as not indexed (an upper bound: an object read and then
        # deleted counts twice), so a search for it says the result may be incomplete
        touched = sum(int(st.get(k, 0) or 0) for k in ("objects_read", "objects_written", "objects_deleted"))
        out["st_objects_more"] = max(more, touched - len(out["st_objects"]))
        creds = list(st.get("tokens") or ()) + list(st.get("sas") or ())
        out["st_credentials"], more = _capped(creds, ST_CAPS["st_credentials"])
        out["st_credentials_more"] = more + max(0, int(st.get("sas_count", 0) or 0) - len(st.get("sas") or ()))
    return out


@step("post", "lookup")
def lookup_step(report: dict, ctx) -> None:
    results = report.get("results")
    if not results:
        return
    aggs = {a.session_id: a for a in ctx.aggs}
    ids: dict[str, set] = defaultdict(set)
    for s in ctx.signins:
        uid = _text(getattr(s, "user_id", ""))  # absent on records collected before the field existed
        if uid:
            ids[s.entity].add(uid)
    capped = 0
    has_st = False
    all_ips: set = set()
    for r in results:
        a = aggs.get(r["session_id"])
        if a is None:
            continue
        lk = session_lookup(a, ids.get(r["entity"], ()))
        r["lookup"] = lk
        all_ips.update(lk["ips"])
        capped += bool(lk["ips_more"] or lk["apps_more"] or lk["app_ids_more"] or lk.get("kv_vaults_more")
                       or lk.get("kv_objects_more") or lk.get("st_accounts_more") or lk.get("st_containers_more")
                       or lk.get("st_objects_more") or lk.get("st_credentials_more"))
        has_st = has_st or "st_accounts" in lk
    report["blocks"]["lookup"] = {"version": VERSION, "sessions": sum(1 for r in results if "lookup" in r),
                                  "ips": len(all_ips), "capped_sessions": capped,
                                  "caps": {**CAPS, **(ST_CAPS if has_st else {})}}
