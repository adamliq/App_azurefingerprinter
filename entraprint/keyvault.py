"""Azure Key Vault activity as part of an identity's sessions (DESIGN.md, "Azure Key Vault").

Key Vault data-plane requests (diagnostic category ``AuditEvent``) and Key Vault relevant Azure
Activity Log changes are parsed by ``parser.record_to_kv`` into ``KvEvent``s. This module:

* **resolves** each event's caller to the entity entraprint already keys sessions on (``resolve``,
  ``IdMap``): object id -> the user or workload identity of the run's sign-ins or the baseline's;
  UPN -> the user; app id -> the service principal or managed identity (a bounded app id map learned
  from ServicePrincipalSignInLogs / ManagedIdentitySignInLogs and kept in the baseline); an app-only
  token's object id -> ``sp:<oid>``; anything else -> a stable ``kvcaller:<oid or appid>``.
  Unauthenticated requests (``identity`` empty: 401 ``Authentication``) and Event Grid notifications
  have no caller: they stay vault-level events for the run's Key Vault block (``kvreport.py``);
* **aggregates** a session's events into ``SessionAgg.kv`` (``aggregate_kv``), bounded;
* keeps the **baseline profiles** (``KvStore``, ``ProfileStore.kv``): per identity the vaults,
  objects (first/last seen), operation classes, breadth, crypto use, clients, IPs and hours; per
  vault its callers, expected volume and certificates; the app id map;
* computes the **signals** (``signals``) and the embedding tokens and text of a session with Key
  Vault events (``tokens``, ``text``). A session without Key Vault events gets none of them, so
  its fingerprint, vector and verdict are exactly what they were before Key Vault support;
* links **grants to their first use** (``link_grants``): an access-policy or role grant to a
  principal, then that principal's first data-plane use within ``Config.kv_grant_window``.

Pure Python, bounded (every cap counts what it dropped), no network.
"""
from __future__ import annotations

import fnmatch
import hashlib
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .config import KV_CLASS_NOTES, KV_OP_CLASS_ORDER, KV_OP_CLASSES, Config, ua_family

KV_VERSION = 1
OBJECTS_MAX = 300            # distinct objects kept per session aggregate
CHANGES_MAX = 50             # Activity Log changes kept per session aggregate
IPS_MAX = 16                 # caller IPs kept per session aggregate
ID_OBJECTS_MAX = 1000        # objects remembered per identity (oldest last use evicted)
ID_IPS_MAX = 64              # Key Vault caller IPs remembered per identity
ID_CLIENTS_MAX = 32
VAULT_CALLERS_MAX = 300
VAULT_CERTS_MAX = 300
WORKLOADS_MAX = 20000        # app id map entries (service principals, managed identities)
IDENTITIES_MAX = 20000       # identities with a Key Vault profile
VAULTS_MAX = 5000
KNOWN_IPS_MAX = 20000        # authenticated Key Vault caller IPs (tenant-wide)

DATA_CLASSES = ("read", "list", "crypto", "write", "backup", "restore", "delete", "purge", "recover", "meta")
USE_CLASSES = ("read", "list", "crypto", "backup", "write")   # what "grant then use" counts as use
GRANT_KINDS = ("access_policy", "role_assignment", "vault_write")
NO_HISTORY_NOTE = "the baseline has no Key Vault history: rebuild it with the Key Vault records"
ACTIVITY_KINDS = {
    "access_policy": "access policy change", "role_assignment": "role assignment",
    "role_removal": "role assignment removed", "vault_write": "vault configuration change",
    "vault_delete": "vault deleted", "vault_purge": "deleted vault purged", "vault_other": "other vault change",
    "private_endpoint": "private endpoint connection change", "diag_write": "diagnostic setting written",
    "diag_delete": "diagnostic setting deleted", "object_write": "secret or key written through ARM",
}


# ------------------------------------------------------------------ helpers

def name_hash(name: str) -> str:
    return "h:" + hashlib.blake2b(name.encode("utf-8"), digest_size=6).hexdigest()


def is_critical(vault: str, name: str, patterns) -> bool:
    """Config.kv_critical: globs on the name or "<vault>/<name>" (case-insensitive), "re:" regexes."""
    if not name:
        return False
    n, vn = name.lower(), f"{vault}/{name}".lower()
    for p in patterns or ():
        p = str(p)
        if p.startswith("re:"):
            try:
                if re.search(p[3:], name, re.I) or re.search(p[3:], vn, re.I):
                    return True
            except re.error:
                continue
        elif fnmatch.fnmatchcase(n, p.lower()) or fnmatch.fnmatchcase(vn, p.lower()):
            return True
    return False


def client_family(ci: str) -> str:
    """'azure-cli/2.55.0' -> 'azure-cli'; 'Azure.Security.KeyVault.Secrets/4.5.0 (...)' -> the SDK name."""
    ci = (ci or "").strip()
    if not ci:
        return "none"
    fam = ua_family(ci)
    if fam not in ("other", "none", "Mozilla"):
        return fam[:48]
    return re.split(r"[/\s(;]", ci, maxsplit=1)[0][:48] or "other"


def _hour(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H")


def _short(items, n=4) -> str:
    items = list(items)
    s = ", ".join(str(x) for x in items[:n])
    return s + (f" (+{len(items) - n} more)" if len(items) > n else "")


def _max_distinct(pairs: list[tuple[float, str]], window: float) -> int:
    best, lo, counts = 0, 0, Counter()
    for t, k in pairs:
        counts[k] += 1
        while t - pairs[lo][0] > window:
            counts[pairs[lo][1]] -= 1
            if counts[pairs[lo][1]] == 0:
                del counts[pairs[lo][1]]
            lo += 1
        best = max(best, len(counts))
    return best


def op_classes_table() -> list[dict]:
    """The operation classes and the operation names in each (``entraprint kv ops``)."""
    by: dict[str, list[str]] = defaultdict(list)
    for op, c in KV_OP_CLASSES.items():
        by[c].append(op)
    return [{"class": c, "operations": sorted(by.get(c, [])), "note": KV_CLASS_NOTES.get(c, "")}
            for c in KV_OP_CLASS_ORDER]


# ------------------------------------------------------------------ identity resolution

class IdMap:
    """Who a Key Vault caller is: object id, UPN and app id -> (entity, kind, display)."""

    def __init__(self) -> None:
        self.oids: dict[str, tuple[str, str, str]] = {}
        self.appids: dict[str, tuple[str, str, str]] = {}
        self.displays: dict[str, str] = {}

    @classmethod
    def build(cls, signins=(), store: "KvStore | None" = None, entities=()) -> "IdMap":
        """From the run's sign-ins (they win), the baseline's app id map and its workload entities."""
        m = cls()
        if store is not None:
            for ent, (kind, display, appid) in store.workloads.items():
                if ent.startswith("sp:"):
                    m.oids.setdefault(ent[3:].lower(), (ent, kind, display))
                if appid:
                    m.appids.setdefault(appid, (ent, kind, display))
        for ent in entities:   # sp:<id> entities the baseline knows (ProfileStore.identities)
            if ent.startswith("sp:"):
                m.oids.setdefault(ent[3:].lower(), (ent, "sp", ent))
        for s in signins:
            if s.kind == "user":
                if s.user_id:
                    m.oids[s.user_id.lower()] = (s.entity, "user", s.display)
                m.displays[s.entity] = s.display
            elif s.kind in ("sp", "mi") and s.entity.startswith("sp:"):
                v = (s.entity, s.kind, s.display)
                m.oids[s.entity[3:].lower()] = v
                if s.app_id:
                    m.appids[s.app_id.lower()] = v
        return m

    def by_oid(self, oid: str, principal_type: str = "") -> tuple[str, str, str]:
        if oid in self.oids:
            return self.oids[oid]
        if principal_type.lower() in ("serviceprincipal", "managedidentity", "application"):
            return f"sp:{oid}", "sp", oid
        return f"kvcaller:{oid}", "user" if principal_type.lower() == "user" else "sp", f"Key Vault caller {oid}"


def resolve(ev, ids: IdMap) -> None:
    """Set ev.entity / kind / display (and target_entity for a grant). Order: object id known to the
    run or the baseline; UPN; app id map; an app-only token's object id as sp:<oid>; otherwise a
    stable kvcaller:<oid or appid>. No claims at all: entity "" (vault-level, kvreport.py)."""
    if ev.oid and ev.oid in ids.oids:
        ev.entity, ev.kind, ev.display = ids.oids[ev.oid]
    elif ev.upn:
        ev.entity, ev.kind, ev.display = ev.upn, "user", ids.displays.get(ev.upn, ev.upn)
    elif ev.appid and ev.appid in ids.appids:
        ev.entity, ev.kind, ev.display = ids.appids[ev.appid]
    elif ev.oid and ev.idtyp == "app":
        ev.entity, ev.kind, ev.display = f"sp:{ev.oid}", "sp", ev.oid
    elif ev.oid or ev.appid:
        key = ev.oid or ev.appid
        ev.entity, ev.kind, ev.display = f"kvcaller:{key}", "sp" if ev.appid else "user", f"Key Vault caller {key}"
    else:
        ev.entity, ev.kind, ev.display = "", "", ""
    if ev.target:
        ev.target_entity = ids.by_oid(ev.target, ev.target_type)[0]


def resolve_all(events, signins=(), store=None, entities=()) -> list:
    ids = IdMap.build(signins, store, entities)
    for ev in events:
        resolve(ev, ids)
    return events


# ------------------------------------------------------------------ session aggregate

def _objkey(ev, hashed: bool) -> tuple[str, str]:
    """(key, shown name) of the event's object; hashed names when Config.kv_hash_names."""
    if not ev.obj:
        return "", ""
    name = name_hash(ev.obj) if hashed else ev.obj
    return f"{ev.vault}/{ev.obj_kind}/{name}", name


def aggregate_kv(events, cfg: Config) -> dict:
    """A session's Key Vault events -> SessionAgg.kv (JSON-ready, bounded). {} when none."""
    if not events:
        return {}
    evs = sorted(events, key=lambda e: (e.ts, e.id))
    hashed = bool(getattr(cfg, "kv_hash_names", False))
    crit_pats = getattr(cfg, "kv_critical", ())
    ops, outcomes, by_op = Counter(), Counter(), Counter()
    vaults: dict[str, dict] = {}
    objects: dict[str, dict] = {}
    dropped = Counter()
    reads, lists, vault_seen, deletes = [], [], [], []
    denied_by: dict[str, list[float]] = defaultdict(list)
    denied_then_ok: list[dict] = []
    crypto: dict[str, dict] = {}
    purges, writes, backups = [], [], []
    ips, clients, hours = Counter(), Counter(), set()
    changes: list[dict] = []
    fw_ips: set[str] = set()
    restores = recovers = system = 0
    for e in evs:
        if e.source == "activity":
            if len(changes) < CHANGES_MAX:
                changes.append({"ts": e.ts, "kind": e.cls, "op": e.op, "vault": e.vault, "sub": e.sub, "rg": e.rg,
                                "scope": e.scope, "outcome": e.outcome, "target": e.target,
                                "target_entity": e.target_entity, "target_type": e.target_type,
                                "detail": list(e.detail), "ip": e.ip})
            else:
                dropped["changes"] += 1
            if e.ip:
                ips[e.ip] += 1
            continue
        if e.cls == "system":
            system += 1
            continue
        ops[e.cls] += 1
        outcomes[e.outcome] += 1
        if len(by_op) < 40 or e.op in by_op:
            by_op[e.op] += 1
        if e.ip:
            ips[e.ip] += 1
        if e.client:
            clients[client_family(e.client)] += 1
        hours.add(_hour(e.ts))
        v = vaults.setdefault(e.vault, {"n": 0, "ok": 0, "sub": e.sub, "rg": e.rg, "ops": {}, "hb": []})
        hb = int(e.ts // 3600)   # epoch hours with requests (the vault's expected activity, kvreport.py)
        if not v["hb"] or v["hb"][-1] != hb:
            v["hb"].append(hb)
        v["n"] += 1
        v["ok"] += e.outcome == "ok"
        v["ops"][e.cls] = v["ops"].get(e.cls, 0) + 1
        key, shown = _objkey(e, hashed)
        if key:
            o = objects.get(key)
            if o is None:
                if len(objects) >= OBJECTS_MAX:
                    dropped["objects"] += 1
                else:
                    o = objects[key] = {"vault": e.vault, "kind": e.obj_kind, "name": shown, "ops": {}, "ok": 0,
                                        "bad": 0, "first": e.ts, "crit": is_critical(e.vault, e.obj, crit_pats)}
            if o is not None:
                o["ops"][e.cls] = o["ops"].get(e.cls, 0) + 1
                if e.outcome == "ok":
                    o["ok"] += 1
                else:
                    o["bad"] += 1
        if e.outcome in ("ok", "denied", "firewall") and e.vault and e.cls in DATA_CLASSES:
            vault_seen.append((e.ts, e.vault))
        if e.outcome == "firewall" and e.ip:
            fw_ips.add(e.ip)
        dk = key or f"{e.vault}/"
        if e.outcome == "denied":
            denied_by[dk].append(e.ts)
        elif e.outcome == "ok" and denied_by.get(dk):
            recent = [t for t in denied_by[dk] if e.ts - t <= cfg.kv_denied_window]
            if len(recent) >= cfg.kv_denied_min and not any(d["obj"] == (shown or e.vault) for d in denied_then_ok):
                denied_then_ok.append({"obj": shown or e.vault, "vault": e.vault, "denied": len(recent), "at": e.ts,
                                       "op": e.op})
        if e.outcome != "ok":
            continue
        if e.cls == "read" and e.obj_kind == "secrets" and key:
            reads.append((e.ts, key))
        elif e.cls == "list":
            lists.append(e.ts)
        elif e.cls == "crypto" and key:
            c = crypto.setdefault(key, {})
            op = e.op.lower().replace("key", "", 1) or e.op
            c[op] = c.get(op, 0) + 1
        elif e.cls == "delete" and key:
            deletes.append((e.ts, key))
        elif e.cls in ("write", "backup") and key:
            lst = writes if e.cls == "write" else backups
            item = {"op": e.op, "obj": shown, "vault": e.vault, "kind": e.obj_kind}
            if item not in lst and len(lst) < 50:
                lst.append(item)
        elif e.cls == "restore":
            restores += 1
        elif e.cls == "recover":
            recovers += 1
        if e.cls == "vault" and e.op.lower() == "vaultdelete":
            changes.append({"ts": e.ts, "kind": "vault_delete", "op": e.op, "vault": e.vault, "sub": e.sub,
                            "rg": e.rg, "scope": "vault", "outcome": e.outcome, "target": "", "target_entity": "",
                            "target_type": "", "detail": ["data plane"], "ip": e.ip})
    for e in evs:   # purge attempts count whatever their outcome ("successful or denied")
        if e.source == "kv" and e.cls == "purge":
            purges.append({"obj": _objkey(e, hashed)[1] or e.vault, "vault": e.vault, "outcome": e.outcome,
                           "ts": e.ts})
    # list -> read: the most distinct secrets read within kv_enum_window after one list operation
    list_then_read = 0
    for t in lists[:50]:
        got = {k for (rt, k) in reads if t < rt <= t + cfg.kv_enum_window}
        list_then_read = max(list_then_read, len(got))
    data = [e for e in evs if e.source == "kv" and e.cls != "system"]
    out = {
        "v": KV_VERSION,
        "events": len(data), "activity": sum(1 for e in evs if e.source == "activity"), "system": system,
        "first": evs[0].ts, "last": evs[-1].ts,
        "ops": {c: ops[c] for c in KV_OP_CLASS_ORDER if ops.get(c)},
        "outcomes": dict(sorted(outcomes.items())),
        "by_op": dict(sorted(by_op.items())),
        "vaults": dict(sorted(vaults.items())),
        "objects": dict(sorted(objects.items())),
        "secrets_read": len({k for _, k in reads}),
        "read_burst": _max_distinct(reads, cfg.kv_bulk_window),
        "list_then_read": list_then_read,
        "lists": len(lists),
        "vault_burst": _max_distinct(vault_seen, cfg.kv_cross_window),
        "denied_then_ok": denied_then_ok[:10],
        "denied_objects": len([k for k, ts in denied_by.items() if ts]),
        "crypto": dict(sorted(crypto.items())[:40]),
        "deletes": sorted({k for _, k in deletes})[:50],
        "delete_burst": _max_distinct(deletes, cfg.kv_delete_window),
        "purges": purges[:20], "writes": writes, "backups": backups, "restores": restores, "recovers": recovers,
        "firewall_ips": sorted(fw_ips)[:IPS_MAX],
        "ips": dict(ips.most_common(IPS_MAX)), "ips_more": max(0, len(ips) - IPS_MAX),
        "clients": dict(clients.most_common(8)),
        "hours": sorted(hours),
        "changes": sorted(changes, key=lambda c: c["ts"]),
        "granted_before": [],
    }
    if dropped:
        out["dropped"] = dict(dropped)
    return out


def link_grants(aggs, events, cfg: Config) -> None:
    """An access-policy or role grant to a principal, then that principal's first data-plane use
    (read, list, crypto, backup, write) within Config.kv_grant_window: the grantee's session gets
    kv["granted_before"] (signal kv_grant_then_use). Correlated on the principal's object id and
    time; on the vault too when the grant names one."""
    grants = [e for e in events if e.source == "activity" and e.cls in GRANT_KINDS and e.outcome == "ok"
              and e.target_entity and "remove" not in e.detail]
    if not grants:
        return
    uses: dict[str, list] = defaultdict(list)
    for e in events:
        if e.source == "kv" and e.entity and e.outcome == "ok" and e.cls in USE_CLASSES:
            uses[e.entity].append(e)
    by_entity: dict[str, list] = defaultdict(list)
    for a in aggs:
        if a.kv:
            by_entity[a.entity].append(a)
    for g in grants:
        first = next((u for u in sorted(uses.get(g.target_entity, ()), key=lambda u: u.ts)
                      if g.ts <= u.ts <= g.ts + cfg.kv_grant_window and (not g.vault or u.vault == g.vault)), None)
        if first is None:
            continue
        for a in by_entity.get(g.target_entity, ()):
            if a.start <= first.ts <= a.end + 1:
                item = {"ts": g.ts, "kind": g.cls, "by": g.display or g.entity or "?", "by_entity": g.entity,
                        "vault": g.vault, "scope": g.scope, "detail": list(g.detail)[:4], "first_use": first.ts,
                        "use_op": first.op, "self": g.entity == g.target_entity}
                if item not in a.kv["granted_before"]:
                    a.kv["granted_before"].append(item)
                break


# ------------------------------------------------------------------ baseline profiles

def _new_identity() -> dict:
    return {"sessions": 0, "first": 0.0, "last": 0.0, "vaults": {}, "objects": {}, "ops": {}, "vops": [],
            "crypto_keys": {}, "crypto_max": 0, "breadth": 0, "list_read": 0, "max_vaults": 0, "max_events": 0,
            "deletes": 0, "purged": False, "clients": [], "ips": {}, "hours": [], "changes": []}


class KvStore:
    """The baseline's Key Vault history (``ProfileStore.kv``; saved in profiles.json under "kv").

    ``history`` is False for a baseline that saw no Key Vault event (built before Key Vault support,
    or without the records): novelty that needs history is then suppressed with NO_HISTORY_NOTE."""

    def __init__(self) -> None:
        self.history = False
        self.first: float | None = None
        self.last: float | None = None
        self.identities: dict[str, dict] = {}
        self.vaults: dict[str, dict] = {}
        self.workloads: dict[str, list] = {}     # sp:<id> -> [kind, display, appid]
        self.ips: dict[str, float] = {}          # authenticated caller IP -> last seen
        self.dropped: Counter = Counter()

    # the app id map: learned from every workload session (sign-ins), Key Vault or not
    def learn_ids(self, agg) -> None:
        if agg.kind not in ("sp", "mi") or not agg.entity.startswith("sp:"):
            return
        appid = next((e.app_id.lower() for e in agg.edges if e.app_id), "")
        if agg.entity not in self.workloads and len(self.workloads) >= WORKLOADS_MAX:
            self.dropped["workloads"] += 1
            return
        old = self.workloads.get(agg.entity)
        self.workloads[agg.entity] = [agg.kind, agg.display, appid or (old[2] if old else "")]

    def update(self, agg) -> None:
        kv = agg.kv
        if not kv:
            return
        self.history = True
        self.first = kv["first"] if self.first is None else min(self.first, kv["first"])
        self.last = kv["last"] if self.last is None else max(self.last, kv["last"])
        if agg.entity not in self.identities and len(self.identities) >= IDENTITIES_MAX:
            self.dropped["identities"] += 1
            return
        p = self.identities.setdefault(agg.entity, _new_identity())
        p["sessions"] += 1
        p["first"] = p["first"] or kv["first"]
        p["last"] = max(p["last"], kv["last"])
        for c, n in kv["ops"].items():
            p["ops"][c] = p["ops"].get(c, 0) + n
        for vname, v in kv["vaults"].items():
            if v["ok"] and vname:
                p["vaults"][vname] = kv["last"]
            for c in v["ops"]:
                vc = f"{vname}|{c}"
                if v["ok"] and vc not in p["vops"]:
                    p["vops"].append(vc)
        for key, o in kv["objects"].items():
            if not o["ok"]:
                continue
            cur = p["objects"].get(key)
            p["objects"][key] = [cur[0] if cur else o["first"], kv["last"],
                                 1 if (o["ops"].get("read") or (cur and cur[2])) else 0]
        if len(p["objects"]) > ID_OBJECTS_MAX:
            for k in sorted(p["objects"], key=lambda k: p["objects"][k][1])[:len(p["objects"]) - ID_OBJECTS_MAX]:
                del p["objects"][k]
                self.dropped["objects"] += 1
        crypto_n = sum(sum(x.values()) for x in kv["crypto"].values())
        p["crypto_max"] = max(p["crypto_max"], crypto_n)
        for key, x in kv["crypto"].items():
            p["crypto_keys"][key] = sorted(set(p["crypto_keys"].get(key, [])) | set(x))
        p["breadth"] = max(p["breadth"], kv["read_burst"])
        p["list_read"] = max(p["list_read"], kv["list_then_read"])
        p["max_vaults"] = max(p["max_vaults"], kv["vault_burst"])
        p["max_events"] = max(p["max_events"], kv["events"])
        p["deletes"] = max(p["deletes"], kv["delete_burst"])
        p["purged"] = p["purged"] or any(x["outcome"] == "ok" for x in kv["purges"])
        for c in kv["clients"]:
            if c not in p["clients"] and len(p["clients"]) < ID_CLIENTS_MAX:
                p["clients"].append(c)
        for ip in kv["ips"]:
            p["ips"][ip] = kv["last"]
            if ip not in self.ips and len(self.ips) >= KNOWN_IPS_MAX:
                self.dropped["ips"] += 1
            else:
                self.ips[ip] = kv["last"]
        if len(p["ips"]) > ID_IPS_MAX:
            for ip in sorted(p["ips"], key=lambda i: p["ips"][i])[:len(p["ips"]) - ID_IPS_MAX]:
                del p["ips"][ip]
        p["hours"] = sorted(set(p["hours"]) | set(kv["hours"]))
        for c in kv["changes"]:
            if c["kind"] not in p["changes"]:
                p["changes"].append(c["kind"])
        # vaults: callers, volume, certificates (for backing-secret reads)
        for vname, v in kv["vaults"].items():
            if not vname:
                continue
            if vname not in self.vaults and len(self.vaults) >= VAULTS_MAX:
                self.dropped["vaults"] += 1
                continue
            vp = self.vaults.setdefault(vname, {"events": 0, "ok": 0, "first": kv["first"], "last": kv["last"],
                                                "callers": {}, "certs": [], "sub": v["sub"], "rg": v["rg"],
                                                "active_hours": 0, "last_hb": 0})
            vp["events"] += v["n"]
            for hb in v.get("hb", ()):   # sessions arrive in time order: count each hour once
                if hb > vp.get("last_hb", 0):
                    vp["active_hours"] = vp.get("active_hours", 0) + 1
                    vp["last_hb"] = hb
            vp["ok"] += v["ok"]
            vp["first"] = min(vp["first"], kv["first"])
            vp["last"] = max(vp["last"], kv["last"])
            if agg.entity in vp["callers"] or len(vp["callers"]) < VAULT_CALLERS_MAX:
                vp["callers"][agg.entity] = kv["last"]
            else:
                self.dropped["vault_callers"] += 1
        for key, o in kv["objects"].items():
            if o["kind"] == "certificates" and o["vault"] in self.vaults:
                certs = self.vaults[o["vault"]]["certs"]
                if o["name"] not in certs and len(certs) < VAULT_CERTS_MAX:
                    certs.append(o["name"])

    def vault_rate(self, vault: str) -> tuple[float, float]:
        """(share of the baseline's hours the vault had requests in, requests per active hour); (0, 0)
        when unknown. An always-polled vault is near (1, n); a nightly job's vault near (0.04, n)."""
        v = self.vaults.get(vault)
        if not v or not v.get("active_hours"):
            return 0.0, 0.0
        span = max(1.0, (v["last"] - v["first"]) / 3600.0 + 1)
        return min(1.0, v["active_hours"] / span), v["events"] / v["active_hours"]

    def to_dict(self) -> dict:
        return {"v": KV_VERSION, "history": self.history, "first": self.first, "last": self.last,
                "identities": self.identities, "vaults": self.vaults, "workloads": self.workloads,
                "ips": self.ips, "dropped": dict(self.dropped)}

    @classmethod
    def from_dict(cls, d: dict | None) -> "KvStore":
        s = cls()
        if not d:
            return s
        s.history = bool(d.get("history"))
        s.first, s.last = d.get("first"), d.get("last")
        s.identities = d.get("identities") or {}
        s.vaults = d.get("vaults") or {}
        s.workloads = d.get("workloads") or {}
        s.ips = d.get("ips") or {}
        s.dropped = Counter(d.get("dropped") or {})
        return s

    def empty(self) -> bool:
        return not (self.history or self.workloads)


# ------------------------------------------------------------------ signals

def _approved(cfg: Config, vault: str, agg) -> bool:
    allowed = {x.lower() for x in (getattr(cfg, "kv_approved", {}) or {}).get(vault, [])}
    if not allowed:
        return False
    ent = agg.entity.lower()
    return ent in allowed or (ent.startswith("sp:") and ent[3:] in allowed) or \
        any(e.app_id.lower() in allowed for e in agg.edges if e.app_id)


def _weakening(detail) -> list[str]:
    out = []
    for d in detail:
        k, _, v = d.partition("=")
        lv = str(v).lower()
        if k == "publicNetworkAccess" and lv == "enabled":
            out.append("public network access enabled")
        elif k == "networkAcls.defaultAction" and lv == "allow":
            out.append("firewall default action Allow")
        elif k == "networkAcls.ipRules" and any(r.endswith(("/0", "/1", "/2", "/4", "/8")) or r == "0.0.0.0"
                                                 for r in lv.split(",")):
            out.append(f"broad IP rule ({v})")
    return out


def _recovery(detail) -> list[str]:
    out = []
    for d in detail:
        k, _, v = d.partition("=")
        lv = str(v).lower()
        if k == "enableSoftDelete" and lv == "false":
            out.append("soft delete disabled")
        elif k == "enablePurgeProtection" and lv == "false":
            out.append("purge protection off (it cannot be turned off once on: an attempt, or a vault without it)")
        elif k == "softDeleteRetentionInDays":
            try:
                if int(v) < 90:
                    out.append(f"soft-delete retention {v} days")
            except ValueError:
                pass
    return out


def signals(agg, profiles, cfg: Config, prof=None) -> tuple[list[tuple], list[str]]:
    """The Key Vault signals of a session: (pillar, kind, severity, text, details, tags, refs) tuples
    for fingerprint.Signal, and notes (e.g. NO_HISTORY_NOTE). Nothing for a session without Key
    Vault events. ``prof`` is the identity's sign-in profile (baseline.IdentityProfile) or None."""
    kv = agg.kv
    if not kv:
        return [], []
    store: KvStore = profiles.kv
    out: list[tuple] = []
    notes: list[str] = []
    hist = store.history
    p = store.identities.get(agg.entity) if hist else None
    known = p is not None and p["sessions"] >= 1
    ent_hist = prof is not None and prof.sessions >= cfg.min_history
    # an identity's first sessions (no sign-in history, no Key Vault profile) are learning, as for
    # sign-in novelty (fingerprint.py, has_history): no "never did this" signals, and the pace
    # thresholds that compare with its own history are doubled (a new pipeline's first run)
    learning = not known and not ent_hist
    lf = 2 if learning else 1
    if not hist:
        notes.append(NO_HISTORY_NOTE)
    objs = kv["objects"]
    ok_objs = {k: o for k, o in objs.items() if o["ok"]}
    read_objs = {k: o for k, o in ok_objs.items() if o["ops"].get("read")}

    # ---- pace: bulk extraction, enumeration then extraction, cross-vault breadth, deletes, flooding
    usual = p["breadth"] if p else 0
    if kv["read_burst"] >= cfg.kv_bulk_distinct * lf and kv["read_burst"] > usual * 1.5:
        out.append(("pace", "kv_bulk_read", 3,
                    f"Key Vault bulk secret read: {kv['read_burst']} distinct secrets within "
                    f"{cfg.kv_bulk_window / 60:.0f} min" + (f" (this identity's most was {usual})" if p else ""),
                    [], ["bulk"], []))
    usual_lr = p["list_read"] if p else 0
    if kv["list_then_read"] >= cfg.kv_enum_reads * lf and kv["list_then_read"] > usual_lr * 1.5:
        out.append(("pace", "kv_enum_then_read", 3,
                    f"Key Vault enumeration then extraction: a list followed by reads of {kv['list_then_read']} "
                    f"distinct secrets within {cfg.kv_enum_window / 60:.0f} min"
                    + (f" (this identity's most was {usual_lr})" if p else ""), [], ["enum"], []))
    vb = kv["vault_burst"]
    if vb >= cfg.kv_cross_vaults and vb > (p["max_vaults"] if p else 0):
        vs = [v for v in kv["vaults"] if v and not _approved(cfg, v, agg)]
        if len(vs) >= cfg.kv_cross_vaults:
            reads_n = sum(1 for o in read_objs.values())
            out.append(("pace", "kv_cross_vault", 3 if reads_n else 2,
                        f"Key Vault access across {vb} vaults within {cfg.kv_cross_window / 60:.0f} min: "
                        f"{_short(vs)}", vs, [], []))
    if kv["delete_burst"] >= cfg.kv_delete_min and kv["delete_burst"] > (p["deletes"] if p else 0):
        out.append(("pace", "kv_delete_burst", 3,
                    f"Key Vault delete burst: {kv['delete_burst']} objects deleted within "
                    f"{cfg.kv_delete_window / 60:.0f} min ({_short(kv['deletes'], 3)})", kv["deletes"], ["burst"], []))
    elif kv["deletes"] and hist and not learning and not (p and p["ops"].get("delete")):
        out.append(("pace", "kv_delete_burst", 2,
                    f"Key Vault objects deleted by an identity that never deleted any: {_short(kv['deletes'], 3)}",
                    kv["deletes"], ["first"], []))
    vdel = [c for c in kv["changes"] if c["kind"] in ("vault_delete", "vault_purge") and c["outcome"] == "ok"]
    if vdel:
        out.append(("pace", "kv_delete_burst", 3,
                    f"Key vault deleted: {_short(sorted({c['vault'] or c['rg'] or '?' for c in vdel}), 3)}",
                    [], ["vault"], []))
    if kv["purges"]:
        ok = [x for x in kv["purges"] if x["outcome"] == "ok"]
        routine = p is not None and p["purged"]
        out.append(("pace", "kv_purge", 2 if routine and not kv["deletes"] else 3,
                    f"Key Vault purge {'of' if ok else 'attempted on'} {_short([x['obj'] for x in kv['purges']], 3)}"
                    + (" (succeeded: permanent)" if ok else f" ({kv['purges'][0]['outcome']}: purge protection or "
                                                             f"permissions stopped it)")
                    + (" after deleting them" if kv["deletes"] else ""),
                    [x["obj"] for x in kv["purges"]], ["ok" if ok else "denied"], []))
    throttled = kv["outcomes"].get("throttled", 0)
    big = p is not None and p["max_events"] and kv["events"] >= cfg.kv_crypto_factor * p["max_events"] \
        and kv["events"] >= 500
    if throttled >= cfg.kv_throttle_min or big:
        out.append(("pace", "kv_flood", 2,
                    f"Key Vault request flood: {kv['events']} requests" + (f", {throttled} throttled (429)" if throttled else "")
                    + (f", {kv['events'] / p['max_events']:.0f}x this identity's largest session" if big else ""),
                    [], ["throttled" if throttled else "volume"], []))

    # ---- denied then success; probing; firewall
    if kv["denied_then_ok"]:
        d = kv["denied_then_ok"][0]
        out.append(("pace", "kv_denied_then_success", 3,
                    f"Key Vault access denied {d['denied']} times, then granted, on {d['obj']} within "
                    f"{cfg.kv_denied_window / 60:.0f} min: permission probing that got through",
                    [x["obj"] for x in kv["denied_then_ok"]], [], []))
    elif kv["outcomes"].get("denied", 0) >= cfg.kv_denied_min and kv["denied_objects"] >= 3:
        out.append(("pace", "kv_access_probing", 2,
                    f"Key Vault access denied {kv['outcomes']['denied']} times on {kv['denied_objects']} objects: "
                    f"permission discovery", [], [], []))
    if kv["firewall_ips"]:
        after = kv["outcomes"].get("ok", 0) > 0 and any(ip not in kv["firewall_ips"] for ip in kv["ips"])
        out.append(("novelty", "kv_firewall_denied", 2 if after else 1,
                    f"Key Vault firewall refused requests from {_short(kv['firewall_ips'], 3)}"
                    + (", then access succeeded from another address" if after else ""), kv["firewall_ips"], [], []))

    # ---- novelty against the identity's Key Vault history
    if hist and not learning:
        if not known:
            used = sorted(v for v, x in kv["vaults"].items() if v and x["ok"])
            if used:
                out.append(("novelty", "kv_new_vault", 3 if read_objs else 2,
                            f"First Key Vault use by this identity: {_short(used, 3)}"
                            + (f" ({len(read_objs)} objects read)" if read_objs else ""), used, ["first"], []))
        else:
            new_v = sorted(v for v, x in kv["vaults"].items() if v and x["ok"] and v not in p["vaults"]
                           and not _approved(cfg, v, agg))
            if new_v:
                rd = [o for o in read_objs.values() if o["vault"] in new_v]
                out.append(("novelty", "kv_new_vault", 3 if rd else 2,
                            f"Key vaults new for this identity: {_short(new_v, 3)}"
                            + (f" ({len(rd)} objects read)" if rd else ""), new_v, [], []))
            new_o = sorted(k for k in read_objs if k not in p["objects"])
            if new_o and not any(s[1] in ("kv_bulk_read", "kv_enum_then_read") for s in out):
                names = [read_objs[k]["name"] for k in new_o]
                out.append(("novelty", "kv_new_object", 2 if len(new_o) >= 3 else 1,
                            f"Key Vault objects this identity never read: {_short(names, 4)}", names, [], []))
            # low and slow: objects first read within kv_coverage_days, this session's included
            since = agg.start - cfg.kv_coverage_days * 86400
            if new_o and p["first"] and p["first"] <= since:
                firsts = [v[0] for v in p["objects"].values() if v[0] >= since and v[2]]
                recent = len(firsts) + len(new_o)
                days = len({int(t // 86400) for t in firsts} | {int(agg.start // 86400)})
                if recent >= cfg.kv_coverage_new:
                    # sustained: new objects on 3 or more days of the window is the low-and-slow shape
                    out.append(("novelty", "kv_coverage_growth", 3 if days >= 3 else 2,
                                f"Key Vault coverage growing: {recent} objects first read by this identity within "
                                f"{cfg.kv_coverage_days:.0f} days, on {days} different days (low-and-slow "
                                f"extraction?)", [], ["sustained"] if days >= 3 else [], []))
            # tooling: a client never used for Key Vault by this identity
            new_cl = [c for c in kv["clients"] if c not in p["clients"]]
            if new_cl:
                from .config import is_scripted
                out.append(("structure", "kv_new_client", 2 if any(is_scripted(c) for c in new_cl) else 1,
                            f"Key Vault client new for this identity: {_short(new_cl, 3)}", new_cl, new_cl[:3], []))
            # IP: weak on its own (shared NAT and proxy egress)
            sign_in_ips = prof.ips if prof is not None else set()
            new_ips = [ip for ip in kv["ips"] if ip not in p["ips"] and ip not in sign_in_ips]
            if new_ips and kv["outcomes"].get("ok"):
                out.append(("novelty", "kv_from_new_ip", 1,
                            f"Key Vault calls from IPs this identity never used: {_short(new_ips, 3)}", new_ips, [], []))
        # first-time critical access (also for an identity with no Key Vault history)
        horizon = agg.start - cfg.kv_first_critical_days * 86400
        crit = [k for k, o in read_objs.items() if o["crit"]
                and not (p and k in p["objects"] and p["objects"][k][1] >= horizon and p["objects"][k][2])]
        if crit:
            names = [read_objs[k]["name"] for k in crit]
            out.append(("novelty", "kv_first_critical", 3,
                        f"Critical Key Vault object read for the first time in {cfg.kv_first_critical_days:.0f} days "
                        f"by this identity: {_short(names, 3)}", names, [], []))
        # the backing secret of a certificate: its private key, if the certificate is exportable
        certs = {(o["vault"], o["name"]) for o in objs.values() if o["kind"] == "certificates"}
        for vname, vp in store.vaults.items():
            certs |= {(vname, c) for c in vp.get("certs", ())}
        backing = [o["name"] for k, o in read_objs.items() if o["kind"] == "secrets" and (o["vault"], o["name"]) in certs
                   and not (p and k in p["objects"])]
        if backing:
            out.append(("novelty", "kv_cert_key_read", 2,
                        f"Backing secret of a certificate read, new for this identity: {_short(backing, 3)} "
                        f"(the private key, if the certificate's key is exportable; a certificate get alone is not)",
                        backing, [], []))
        # crypto: unusual volume, a key new to this caller, signing by an identity that only manages keys
        crypto_n = sum(sum(x.values()) for x in kv["crypto"].values())
        if crypto_n:
            pmax = p["crypto_max"] if p else 0
            only_manage = p is not None and not p["ops"].get("crypto") and (p["ops"].get("write") or p["ops"].get("meta"))
            signs = sum(x.get("sign", 0) for x in kv["crypto"].values())
            new_keys = [k for k in kv["crypto"] if p is not None and k not in p["crypto_keys"]]
            if only_manage and signs:
                out.append(("structure", "kv_crypto_unusual", 3,
                            f"Key Vault signing ({signs} sign operations) by an identity that until now only managed "
                            f"keys: signing-service abuse?", sorted(kv["crypto"]), ["sign", "manager"], []))
            elif crypto_n >= cfg.kv_crypto_min and crypto_n > cfg.kv_crypto_factor * max(1, pmax):
                ops = Counter()
                for x in kv["crypto"].values():
                    ops.update(x)
                out.append(("pace", "kv_crypto_unusual", 2,
                            f"Key Vault crypto volume: {crypto_n} operations ({_short([f'{k} x{v}' for k, v in ops.most_common()], 3)}), "
                            f"this identity's most was {pmax}", sorted(kv["crypto"]), ["volume"], []))
            elif new_keys and known:
                out.append(("novelty", "kv_crypto_unusual", 2,
                            f"Key Vault keys this identity never used for crypto: "
                            f"{_short([k.rsplit('/', 1)[-1] for k in new_keys], 3)}", new_keys, ["new_key"], []))
        # tampering: writes of a class (per vault) this identity never made
        if kv["writes"]:
            newv = [w for w in kv["writes"] if not (p and f"{w['vault']}|write" in p["vops"])]
            if newv:
                strong = any(w["op"].lower() in ("keyimport", "certificateimport", "certificateissuerset",
                                                 "certificateissuerupdate") for w in newv) or \
                    any(w["kind"] == "secrets" for w in newv) and known
                out.append(("structure", "kv_tamper", 3 if strong else 2,
                            f"Key Vault objects written by an identity that never wrote to this vault: "
                            f"{_short([w['op'] + ' ' + w['obj'] for w in newv], 3)}",
                            [w["op"] + " " + w["obj"] for w in newv], [], []))
        if kv["backups"] and not (p and p["ops"].get("backup")):
            out.append(("structure", "kv_backup", 2,
                        f"Key Vault backup by an identity that never made one: "
                        f"{_short([b['op'] + ' ' + b['obj'] for b in kv['backups']], 3)} (a protected blob: movement "
                        f"of protected material, not plaintext extraction)", [], [], []))
    elif learning and hist:
        crypto_n = sum(sum(x.values()) for x in kv["crypto"].values())
        if crypto_n >= 2 * cfg.kv_crypto_min * cfg.kv_crypto_factor:
            out.append(("pace", "kv_crypto_unusual", 2,
                        f"Key Vault crypto volume: {crypto_n} operations by an identity with no history",
                        sorted(kv["crypto"]), ["volume"], []))

    # ---- Activity Log changes made in this session
    routine = set(p["changes"]) if p else set()
    for c in kv["changes"]:
        if c["outcome"] != "ok" and c["kind"] not in ("diag_delete",):
            continue
        where = c["vault"] or (f"resource group {c['rg']}" if c["rg"] else f"subscription {c['sub']}")
        kind = c["kind"]
        if kind in GRANT_KINDS and (c["target_entity"] or any(d.startswith("policy ") for d in c["detail"])):
            tgt = c["target_entity"] or c["target"]
            selfg = tgt == agg.entity
            tprof = profiles.get(tgt) if tgt else None
            fresh = tgt and (tprof is None or (tprof.first_seen and agg.start - tprof.first_seen < 7 * 86400))
            sev = 3 if selfg or fresh else (1 if kind in routine else 2)
            perms = [d for d in c["detail"] if d.startswith(("policy ", "role="))]
            out.append(("structure", "kv_access_grant", sev,
                        f"Key Vault access granted on {where} to {'itself' if selfg else tgt or '?'}"
                        + (" (a principal with little or no history)" if fresh and not selfg else "")
                        + (f": {_short(perms, 2)}" if perms else ""), [tgt] if tgt else [],
                        ["self" if selfg else "new_principal" if fresh else "grant"], []))
        if kind in ("vault_write", "access_policy"):
            if any(d.startswith("enableRbacAuthorization=") for d in c["detail"]):
                v = next(d for d in c["detail"] if d.startswith("enableRbacAuthorization="))
                out.append(("structure", "kv_rbac_model_change", 3,
                            f"Key Vault access-control model changed on {where} ({v}): check the effective "
                            f"permissions after the change", [where], [], []))
            weak = _weakening(c["detail"])
            if weak:
                out.append(("structure", "kv_network_weakened", 3,
                            f"Key Vault network controls weakened on {where}: {_short(weak, 3)}", weak, [], []))
            rec = _recovery(c["detail"])
            if rec:
                out.append(("structure", "kv_recover_ctrl", 2,
                            f"Key Vault recovery controls on {where}: {_short(rec, 2)}", rec, [], []))
        elif kind == "private_endpoint":
            out.append(("structure", "kv_private_endpoint_change", 1 if kind in routine else 2,
                        f"Key Vault private endpoint connection changed on {where} ({c['op'].rsplit('/', 1)[-1]})",
                        [where], [], []))
        elif kind == "diag_delete":
            out.append(("structure", "kv_logging_disabled", 3,
                        f"Key Vault diagnostic setting deleted on {where} ({_short(c['detail'], 2)})"
                        + ("" if c["outcome"] == "ok" else f" [{c['outcome']}]"), [where], ["delete"], []))
        elif kind == "diag_write":
            logs = next((d for d in c["detail"] if d.startswith("logs=")), "")
            off = logs and not any(x in logs.lower() for x in ("auditevent", "audit", "alllogs"))
            if off:
                out.append(("structure", "kv_logging_disabled", 3,
                            f"Key Vault audit logging turned off on {where} ({logs})", [where], ["off"], []))
            elif kind not in routine:
                out.append(("structure", "kv_logging_disabled", 2,
                            f"Key Vault diagnostic setting changed on {where} ({_short(c['detail'], 3)}): destination "
                            f"or categories redirected?", [where], ["changed"], []))
        elif kind == "object_write" and kind not in routine:
            out.append(("structure", "kv_tamper", 2, f"Secret or key written through Azure Resource Manager on {where}",
                        [where], ["arm"], []))
    # ---- a grant to this identity, then its first use
    if kv["granted_before"]:
        g = kv["granted_before"][0]
        mins = max(0.0, (g["first_use"] - g["ts"]) / 60)
        out.append(("structure", "kv_grant_then_use", 3,
                    f"Key Vault access granted by {'itself' if g['self'] else g['by']} on "
                    f"{g['vault'] or g['scope'] or '?'} ({ACTIVITY_KINDS.get(g['kind'], g['kind'])}), then used "
                    f"{mins:.0f} min later ({g['use_op']})", [x["by"] for x in kv["granted_before"]], [], []))
    if not hist:
        # without history only what needs none: pace, outcomes, changes and grants
        out = [s for s in out if s[1] not in ("kv_new_vault", "kv_new_object", "kv_coverage_growth", "kv_first_critical")]
    return out, notes


# ------------------------------------------------------------------ fingerprint text and tokens

def _bucket(x: float) -> str:
    import math
    return "0" if x <= 0 else str(int(math.log2(x + 1)))


def text(agg, notes) -> str:
    kv = agg.kv
    ops = ", ".join(f"{c} x{n}" for c, n in kv["ops"].items()) or "none"
    outs = ", ".join(f"{o} x{n}" for o, n in kv["outcomes"].items() if o != "ok")
    vs = ", ".join(sorted(v for v in kv["vaults"] if v)[:4]) or "none"
    chg = ", ".join(sorted({ACTIVITY_KINDS.get(c["kind"], c["kind"]) for c in kv["changes"]}))
    s = (f" Key Vault: {kv['events']} requests to {len([v for v in kv['vaults'] if v])} vaults ({vs}); "
         f"operations {ops}" + (f"; refused {outs}" if outs else "")
         + f"; {kv['secrets_read']} distinct secrets read, {len(kv['objects'])} objects touched"
         + (f"; Activity Log: {chg}" if chg else "") + ".")
    if notes:
        s += " Note: " + "; ".join(notes) + "."
    return s


def tokens(agg, tok: dict) -> None:
    """Embedding tokens of the session's Key Vault activity (added to fingerprint tokens)."""
    import math
    kv = agg.kv
    tok["kv"] += 1.5
    for c, n in kv["ops"].items():
        tok[f"kv:op:{c}"] += 0.5 + 0.5 * math.log1p(n)
    for o, n in kv["outcomes"].items():
        if o != "ok":
            tok[f"kv:out:{o}"] += 0.5 + 0.5 * math.log1p(n)
    for v in kv["vaults"]:
        if v:
            tok[f"kv:vault:{v}"] += 1.0
    for c in {c["kind"] for c in kv["changes"]}:
        tok[f"kv:chg:{c}"] += 1.0
    for c in kv["clients"]:
        tok[f"kv:client:{c}"] += 0.5
    tok[f"kv:b:events:{_bucket(kv['events'])}"] += 1.0
    tok[f"kv:b:secrets:{_bucket(kv['secrets_read'])}"] += 1.0
    tok[f"kv:b:objects:{_bucket(len(kv['objects']))}"] += 0.5


def features(agg, notes) -> dict:
    kv = agg.kv
    return {"events": kv["events"], "activity": kv["activity"], "vaults": sorted(v for v in kv["vaults"] if v),
            "ops": kv["ops"], "outcomes": kv["outcomes"], "secrets_read": kv["secrets_read"],
            "objects": len(kv["objects"]), "read_burst": kv["read_burst"], "list_then_read": kv["list_then_read"],
            "crypto": sum(sum(x.values()) for x in kv["crypto"].values()),
            "changes": [ACTIVITY_KINDS.get(c["kind"], c["kind"]) for c in kv["changes"]][:10],
            "ips": list(kv["ips"])[:8], "clients": list(kv["clients"]), "notes": notes}
