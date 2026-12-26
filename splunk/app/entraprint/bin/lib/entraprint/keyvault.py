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

import bisect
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
VAULT_HOURS_MAX = 2160       # epoch hours with requests remembered per vault (90 days)
VAULT_CREATED_MAX = 1000     # objects written remembered per vault (oldest evicted)
WORKLOADS_MAX = 20000        # app id map entries (service principals, managed identities)
IDENTITIES_MAX = 20000       # identities with a Key Vault profile
VAULTS_MAX = 5000
KNOWN_IPS_MAX = 20000        # authenticated Key Vault caller IPs (tenant-wide)
ID_VAULTS_MAX = 500          # vaults remembered per identity (oldest last use evicted)
ID_VOPS_MAX = 2000           # "<vault>|<class>" pairs remembered per identity (oldest evicted)
ID_CRYPTO_KEYS_MAX = 500     # keys used for crypto remembered per identity (oldest last use evicted)
USERS_MAX = 50000            # user object id -> entity (grant targets who did not sign in during the run)
CONFIG_MAX = 5000            # vaults and scopes whose configuration and grants are remembered
CONFIG_PRINCIPALS_MAX = 1024 # access policies / role holders per vault or scope (Azure's own limit is 1024)
CONFIG_FIELDS = ("enableRbacAuthorization", "publicNetworkAccess", "networkAcls.defaultAction",
                 "networkAcls.ipRules", "enableSoftDelete", "enablePurgeProtection", "softDeleteRetentionInDays")

DATA_CLASSES = ("read", "list", "crypto", "write", "backup", "restore", "delete", "purge", "recover", "meta")
USE_CLASSES = ("read", "list", "crypto", "backup", "write")   # what "grant then use" counts as use
GRANT_KINDS = ("access_policy", "role_assignment", "vault_write")
SP_TYPES = ("serviceprincipal", "managedidentity", "application")
NO_HISTORY_NOTE = "the baseline has no Key Vault history: rebuild it with the Key Vault records"
ACTIVITY_KINDS = {
    "access_policy": "access policy change", "role_assignment": "role assignment",
    "role_removal": "role assignment removed", "vault_write": "vault configuration change",
    "vault_delete": "vault deleted", "vault_purge": "deleted vault purged", "vault_other": "other vault change",
    "private_endpoint": "private endpoint connection change", "diag_write": "diagnostic setting written",
    "diag_delete": "diagnostic setting deleted", "object_write": "secret or key written through ARM",
}


# ------------------------------------------------------------------ helpers

def history(profiles) -> bool:
    """True when the baseline has usable Key Vault history: Key Vault events AND Key Vault tokens in
    its vectors (ProfileStore.kv_vectors). A baseline built before Key Vault support that later
    learned Key Vault sessions (detect --learn) has partial history only, and vectors without Key
    Vault: it stays "no history" (NO_HISTORY_NOTE) until it is rebuilt."""
    return bool(profiles.kv.history) and bool(getattr(profiles, "kv_vectors", True))


def change_where(c: dict) -> str:
    """Where an Activity Log change applies: the vault, or its parent scope."""
    if c.get("vault"):
        return c["vault"]
    sub = c.get("sub") or ""
    if sub.startswith("mg:"):
        return f"management group {sub[3:]}"
    return f"resource group {c['rg']}" if c.get("rg") else f"subscription {sub or '?'}"


AUDIT_CATEGORIES = ("auditevent", "audit", "alllogs")


def diag_state(detail, vc: dict | None) -> str:
    """What a diagnostic-setting write does to a vault's audit export, from its detail
    ("setting=<name>", "logs=<enabled categories>", "logs_off=<present but disabled>"):

    * "on": the setting exports AuditEvent (or the audit / allLogs group);
    * "off": an audit category is present and disabled, or this same setting exported audit
      events before (KvStore.config[vault]["diag"]);
    * "metrics": no log category at all (a metrics-only setting, e.g. from Azure Policy): a vault
      can have several settings, so this does not turn off another setting's audit export;
    * "changed": anything else (other categories only, or no body seen)."""
    d = {k: v for k, _, v in (str(x).partition("=") for x in detail or ())}
    on = d.get("logs", "").lower()
    off = d.get("logs_off", "").lower()
    if any(x in on for x in AUDIT_CATEGORIES):
        return "on"
    if any(x in off for x in AUDIT_CATEGORIES):
        return "off"
    if "logs" in d and ((vc or {}).get("diag") or {}).get(d.get("setting", "")):
        return "off"
    if on == "none" and not off:
        return "metrics"
    return "changed"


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
        self.types: dict[str, str] = {}   # unknown object id -> "sp" | "user" (learn_events)

    @classmethod
    def build(cls, signins=(), store: "KvStore | None" = None, entities=(), events=()) -> "IdMap":
        """From the run's sign-ins (they win), the baseline's app id map and its workload entities,
        then the run's own Key Vault and Activity Log claims (learn_events)."""
        m = cls()
        if store is not None:
            for ent, (kind, display, appid) in store.workloads.items():
                if ent.startswith("sp:"):
                    m.oids.setdefault(ent[3:].lower(), (ent, kind, display))
                if appid:
                    m.appids.setdefault(appid, (ent, kind, display))
            for oid, (ent, display) in store.users.items():
                m.oids.setdefault(oid, (ent, "user", display))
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
        m.learn_events(events)
        return m

    def learn_events(self, events) -> None:
        """A first pass over the run's Key Vault and Activity Log events, before any is resolved, so
        that every record of one principal resolves to the same entity whatever claims it carries:

        * object id -> UPN wherever a record carries both (a user's VaultPut has its UPN, its
          VaultDelete only the object id): the object id then resolves to that user;
        * object id -> principal type, from a token's idtyp claim and from the principal type of a
          role assignment (a grant's target and the grantee's own requests must be one entity)."""
        for e in events or ():
            if e.oid and e.upn and e.oid not in self.oids:
                self.oids[e.oid] = (e.upn, "user", self.displays.get(e.upn, e.upn))
            if e.oid and e.idtyp in ("app", "user"):
                self.types.setdefault(e.oid, "sp" if e.idtyp == "app" else "user")
            if getattr(e, "target", "") and e.target_type:
                t = e.target_type.lower()
                if t in SP_TYPES:
                    self.types.setdefault(e.target, "sp")
                elif t == "user":
                    self.types.setdefault(e.target, "user")

    def unknown(self, oid: str, hint: str = "") -> tuple[str, str, str]:
        """The one entity of an object id that is not known to the run's sign-ins or the baseline, the
        same from a grant (by_oid) and from the principal's own requests (resolve): sp:<oid> when the
        principal is known to be an application (idtyp=app, a role assignment's principal type),
        kvcaller:<oid> otherwise. ``hint``: "sp" | "user" from the record itself."""
        t = self.types.get(oid) or hint
        if t == "sp":
            return f"sp:{oid}", "sp", oid
        # not "sp" without evidence: a delegated token carries the client's app id too
        return f"kvcaller:{oid}", "user", f"Key Vault caller {oid}"

    def by_oid(self, oid: str, principal_type: str = "") -> tuple[str, str, str]:
        if oid in self.oids:
            return self.oids[oid]
        t = principal_type.lower()
        return self.unknown(oid, "sp" if t in SP_TYPES else "user" if t == "user" else "")


def resolve(ev, ids: IdMap) -> None:
    """Set ev.entity / kind / display (and target_entity / targets for a grant). Order:

    1. object id known to the run's sign-ins or the baseline (users, service principals, managed
       identities);
    2. UPN (a user);
    3. the app id map, ONLY when the token carries no object id (a true app-id-only record): in a
       delegated token the app id is the client application, so an unknown object id with an app id
       that maps to a known service principal is by construction another principal;
    4. an unknown object id: one entity per object id whatever the record (IdMap.unknown): sp:<oid>
       when the run shows it is an application (idtyp=app on any of its records, or a role
       assignment's principal type), kvcaller:<oid> otherwise (kind "user": a delegated token carries the
       client's app id too, so an app id says nothing about the caller's type);
    5. an app id alone: kvcaller:<appid>.

    Before any event is resolved, IdMap.learn_events maps object ids to the UPN and principal type
    their other records carry.

    No claims at all: entity "" (vault-level, kvreport.py)."""
    if ev.oid and ev.oid in ids.oids:
        ev.entity, ev.kind, ev.display = ids.oids[ev.oid]
    elif ev.upn:
        ev.entity, ev.kind, ev.display = ev.upn, "user", ids.displays.get(ev.upn, ev.upn)
    elif not ev.oid and ev.appid and ev.appid in ids.appids:
        ev.entity, ev.kind, ev.display = ids.appids[ev.appid]
    elif ev.oid:
        hint = "sp" if ev.idtyp == "app" else "user" if ev.idtyp == "user" else ""
        ev.entity, ev.kind, ev.display = ids.unknown(ev.oid, hint)
    elif ev.appid:   # an app-id-only token: an application
        ev.entity, ev.kind, ev.display = f"kvcaller:{ev.appid}", "sp", f"Key Vault caller {ev.appid}"
    else:
        ev.entity, ev.kind, ev.display = "", "", ""
    if ev.target:
        ev.target_entity = ids.by_oid(ev.target, ev.target_type)[0]
    if ev.source == "activity":
        tg = []
        for oid, perms in _policies(ev.detail).items():
            tg.append((oid, ids.by_oid(oid)[0], perms))
        if ev.cls == "role_assignment" and ev.target:
            role = next((d[5:] for d in ev.detail if d.startswith("role=")), "")
            tg.append((ev.target, ev.target_entity, f"role={role}" if role else "role"))
        ev.targets = tuple(tg[:20])


def resolve_all(events, signins=(), store=None, entities=()) -> list:
    ids = IdMap.build(signins, store, entities, events)
    for ev in events:
        resolve(ev, ids)
    return events


# ------------------------------------------------------------------ session aggregate

def _policies(detail) -> dict[str, str]:
    """Access policies named in a change's detail ("policy <oid>=<kind>:<perm,...>;...") -> {oid: perms}."""
    out = {}
    for d in detail or ():
        if d.startswith("policy "):
            oid, _, perms = d[7:].partition("=")
            if oid:
                out[oid] = perms
    return out


def _perm_set(perms: str) -> set[str]:
    """'keys:get;secrets:get,list' -> {'keys:get', 'secrets:get', 'secrets:list'}."""
    out = set()
    for part in (perms or "").split(";"):
        k, _, v = part.partition(":")
        out |= {f"{k}:{x}" for x in v.split(",") if x and x != "none"}
    return out


def _objkey(ev, hashed: bool) -> tuple[str, str]:
    """(key, shown name) of the event's object; hashed names when Config.kv_hash_names."""
    if not ev.obj:
        return "", ""
    name = name_hash(ev.obj) if hashed else ev.obj
    return f"{ev.vault}/{ev.obj_kind}/{name}", name


def obj_ok(o: dict, cls: str) -> bool:
    """True when an object of SessionAgg.kv["objects"] had a successful request of class ``cls``
    (``okops``; an aggregate made before okops existed: any success and any request of the class)."""
    okops = o.get("okops")
    if okops is not None:
        return bool(okops.get(cls))
    return bool(o.get("ok") and (o.get("ops") or {}).get(cls))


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
    purges, writes, backups, restored, released = [], [], [], [], []
    probes: list[tuple[float, str]] = []
    ips, clients, hours = Counter(), Counter(), set()
    changes: list[dict] = []
    fw_ips: set[str] = set()
    restores = recovers = system = 0
    oids = sorted({e.oid for e in evs if e.oid})[:4]   # the caller's object id(s): KvStore.users
    for e in evs:
        if e.source == "activity":
            if len(changes) < CHANGES_MAX:
                changes.append({"ts": e.ts, "kind": e.cls, "op": e.op, "vault": e.vault, "sub": e.sub, "rg": e.rg,
                                "scope": e.scope, "outcome": e.outcome, "target": e.target,
                                "target_entity": e.target_entity, "target_type": e.target_type,
                                "targets": [list(t) for t in e.targets], "detail": list(e.detail), "ip": e.ip})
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
                    o = objects[key] = {"vault": e.vault, "kind": e.obj_kind, "name": shown, "ops": {}, "okops": {},
                                        "ok": 0, "bad": 0, "first": e.ts,
                                        "crit": is_critical(e.vault, e.obj, crit_pats)}
            if o is not None:
                o["ops"][e.cls] = o["ops"].get(e.cls, 0) + 1
                if e.outcome == "ok":
                    o["ok"] += 1
                    o["okops"][e.cls] = o["okops"].get(e.cls, 0) + 1
                else:
                    o["bad"] += 1
        if e.outcome in ("ok", "denied", "firewall") and e.vault and e.cls in DATA_CLASSES:
            vault_seen.append((e.ts, e.vault))
        if e.outcome == "firewall" and e.ip:
            fw_ips.add(e.ip)
        dk = key or f"{e.vault}/"
        if e.outcome in ("denied", "notfound") and key:
            probes.append((e.ts, key))   # distinct object names refused or not found: name probing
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
        elif e.cls in ("write", "backup", "restore", "export") and (key or e.cls == "restore"):
            lst = {"write": writes, "backup": backups, "restore": restored, "export": released}[e.cls]
            item = {"op": e.op, "obj": shown or "?", "vault": e.vault, "kind": e.obj_kind}
            if item not in lst and len(lst) < 50:
                lst.append(item)
            if e.cls == "restore":
                restores += 1
        elif e.cls == "recover":
            recovers += 1
        if e.cls == "vault" and e.op.lower() == "vaultdelete":
            changes.append({"ts": e.ts, "kind": "vault_delete", "op": e.op, "vault": e.vault, "sub": e.sub,
                            "rg": e.rg, "scope": "vault", "outcome": e.outcome, "target": "", "target_entity": "",
                            "target_type": "", "targets": [], "detail": ["data plane"], "ip": e.ip})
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
        "restored": restored, "released": released,
        "probe_burst": _max_distinct(probes, cfg.kv_probe_window) if probes else 0,
        "firewall_ips": sorted(fw_ips)[:IPS_MAX],
        "ips": dict(ips.most_common(IPS_MAX)), "ips_more": max(0, len(ips) - IPS_MAX),
        "clients": dict(clients.most_common(8)),
        "hours": sorted(hours),
        "changes": sorted(changes, key=lambda c: c["ts"]),
        "granted_before": [],
        "oids": oids,
    }
    if dropped:
        out["dropped"] = dict(dropped)
    return out


def config_key(vault: str, scope: str, sub: str, rg: str) -> str:
    """Where KvStore.config keeps a change's vault or parent scope: the vault name, or
    "<scope>:<sub>/<rg>" for a role assignment at a resource group or subscription."""
    return vault or f"{scope or '?'}:{sub}/{rg}"


def grant_targets(kind: str, key: str, detail, targets, store: "KvStore | None") -> list[dict]:
    """The principals a change grants Key Vault access to, each {"oid", "entity", "perms", "state"}:

    * "new": the vault's remembered access policies (KvStore.config) are complete (learned from a
      full vault definition) and have none for it;
    * "extended": it had some, the change adds permissions;
    * "unchanged": a re-apply of what it already had (infrastructure as code): not a grant;
    * "unknown": nothing remembered for it (an old baseline, a vault first seen, a role holder or
      a policy of a vault whose full policy set was never seen).

    A full vault definition (``vault_write``, an ARM/Bicep/Terraform PUT carries every access policy)
    with no remembered policies is not counted as a grant at all ("unknown"; callers skip it): only
    access policy and role assignment operations are grants in their own right."""
    if kind not in GRANT_KINDS or "remove" in (detail or ()):
        return []
    vc = store.config.get(key) if store is not None else None
    out = []
    for t in targets or ():
        oid, ent, perms = (list(t) + ["", "", ""])[:3]
        if not oid:
            continue
        role = perms.startswith("role")
        known = (vc or {}).get("roles" if role else "policies")
        # an absent principal is "new" only when the vault's whole policy set is known (from a full
        # vault definition); policies learned one add at a time say nothing about the others
        full = bool((vc or {}).get("full")) and not role
        if known is None:
            state = "unknown"
        else:
            prev = known.get(oid)
            if prev is None:
                state = "new" if full else "unknown"
            elif role:
                state = "unchanged" if perms in prev else "extended"
            else:
                state = "extended" if _perm_set(perms) - _perm_set(prev) else "unchanged"
        out.append({"oid": oid, "entity": ent, "perms": perms, "state": state})
    return out


GRANT_CREATE_ACTIVITIES = ("add service principal", "add user", "add application", "add managed identity")


def link_grants(aggs, events, cfg: Config, store: "KvStore | None" = None, audits=None) -> None:
    """An access-policy or role grant to a principal, then that principal's first data-plane use
    (read, list, crypto, backup, write) within Config.kv_grant_window: the grantee's session gets
    kv["granted_before"] (signal kv_grant_then_use). Correlated on the principal's object id and
    time; on the vault too when the grant names one.

    Only real grants count (``grant_targets``: new or extended access; a re-apply of the same
    access policy or role assignment by infrastructure as code is not one). A grantee that had
    already used that vault (the baseline's KvStore, or earlier in this run) is marked ``prior``:
    the signal is then informational. ``store`` is the baseline's KvStore (None while building it).

    Also marks each change whose principal was created in the run's AuditLogs before it (``audits``:
    "Add service principal", "Add user", ...) with "created": positive evidence of a fresh principal
    (kv_access_grant)."""
    created: dict[str, float] = {}
    for a in audits or ():
        if str(a.activity).lower() in GRANT_CREATE_ACTIVITIES and a.result in ("success", ""):
            for k in a.target_keys:
                created[k.lower()] = min(created.get(k.lower(), a.ts), a.ts)
    disp = {a.entity: a.display for a in aggs}
    if created:
        for a in aggs:
            for c in (a.kv or {}).get("changes", ()):
                for oid, ent, _ in c.get("targets", ()):
                    keys = {ent.lower(), f"sp:{oid}".lower(), f"app:{disp.get(ent, '').lower()}"}
                    if any(created.get(k, c["ts"] + 1) <= c["ts"] for k in keys):
                        c["created"] = sorted(set(c.get("created", [])) | {ent})
    grants = []
    for e in events:
        if e.source != "activity" or e.cls not in GRANT_KINDS or e.outcome != "ok":
            continue
        key = config_key(e.vault, e.scope, e.sub, e.rg)
        for g in grant_targets(e.cls, key, e.detail, e.targets, store):
            # a full vault definition whose previous policies are unknown is followed too ("weak"):
            # a principal in it that never used the vault and uses it within the window is the
            # access-policy abuse pattern (KV-011) whether or not the PUT was a re-apply
            if (g["entity"] or g["oid"]) and g["state"] in ("new", "extended", "unknown"):
                grants.append((e, g))
    if not grants:
        return
    # uses by entity AND by the caller's object id: the grant names an object id, and the grantee's
    # requests are correlated on it (tenant + principal object id + vault + time), whatever entity
    # either side resolved to
    uses: dict[str, list] = defaultdict(list)
    for e in events:
        if e.source == "kv" and e.entity and e.outcome == "ok" and e.cls in USE_CLASSES:
            uses[e.entity].append(e)
            if e.oid and f"oid:{e.oid}" != e.entity:
                uses[f"oid:{e.oid}"].append(e)
    for v in uses.values():
        v.sort(key=lambda u: u.ts)
    by_entity: dict[str, list] = defaultdict(list)
    for a in aggs:
        if a.kv:
            by_entity[a.entity].append(a)
    for e, g in grants:
        cand = uses.get(g["entity"], []) if g["entity"] else []
        if not cand and g["oid"]:
            cand = uses.get(f"oid:{g['oid']}", [])
        first = next((u for u in cand
                      if e.ts <= u.ts <= e.ts + cfg.kv_grant_window and (not e.vault or u.vault == e.vault)), None)
        if first is None:
            continue
        ent = first.entity
        p = store.identities.get(ent) if store is not None else None
        prior = bool(p and first.vault in p["vaults"]) or \
            any(u.ts < e.ts and u.vault == first.vault for u in uses.get(ent, ()))
        if prior and g["state"] == "unknown":
            continue   # most likely a re-applied grant (no remembered policies to diff) to a principal using the vault
        weak = g["state"] == "unknown" and e.cls == "vault_write"
        for a in by_entity.get(ent, ()):
            if a.start <= first.ts <= a.end + 1:
                item = {"ts": e.ts, "kind": e.cls, "by": e.display or e.entity or "?", "by_entity": e.entity,
                        "vault": e.vault, "scope": e.scope, "detail": list(e.detail)[:4], "first_use": first.ts,
                        "use_op": first.op, "self": e.entity == ent, "state": g["state"], "prior": prior,
                        "weak": weak}
                if item not in a.kv["granted_before"]:
                    a.kv["granted_before"].append(item)
                break
    for a in by_entity.values():
        for x in a:
            # the strongest first: a grant to a principal that never used the vault
            x.kv["granted_before"].sort(key=lambda i: (i.get("prior", False), i["ts"]))


def mark_fresh(aggs, events, cfg: Config) -> None:
    """kv["fresh"]: the objects a session read that someone (any identity, this run) wrote within
    Config.kv_coverage_days before the session's last request: a consumer or a sync tool reading a
    secret just set is not coverage growth (kv_new_object, kv_coverage_growth)."""
    hashed = bool(getattr(cfg, "kv_hash_names", False))
    written: dict[str, list[float]] = {}
    for e in events:
        if e.source == "kv" and e.cls == "write" and e.outcome == "ok" and e.obj:
            ts = written.setdefault(_objkey(e, hashed)[0], [])
            if len(ts) < 8:
                ts.append(e.ts)
    if not written:
        return
    win = cfg.kv_coverage_days * 86400
    for a in aggs:
        kv = a.kv
        if not kv:
            continue
        fr = [k for k, o in kv["objects"].items() if k in written and obj_ok(o, "read")
              and any(o["first"] - win <= t <= kv["last"] for t in written[k])]
        if fr:
            kv["fresh"] = fr[:OBJECTS_MAX]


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
        self.users: dict[str, list] = {}         # user object id -> [entity, display] (grant targets)
        # per vault (or parent scope, config_key): the last seen configuration fields, access
        # policies {oid: perms} and role holders {oid: [role, ...]}: what a vault write or a grant
        # CHANGES (a Terraform/ARM apply re-sends the whole definition every time)
        self.config: dict[str, dict] = {}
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
        if agg.kind == "user":
            for oid in kv.get("oids", ()):
                if oid in self.users or len(self.users) < USERS_MAX:
                    self.users[oid] = [agg.entity, agg.display]
                else:
                    self.dropped["users"] += 1
        self.learn_config(kv["changes"])
        p = self.identities.setdefault(agg.entity, _new_identity())
        p["sessions"] += 1
        p["first"] = p["first"] or kv["first"]
        p["last"] = max(p["last"], kv["last"])
        for c, n in kv["ops"].items():
            p["ops"][c] = p["ops"].get(c, 0) + n
        for vname, v in kv["vaults"].items():
            if v["ok"] and vname:
                p["vaults"].pop(vname, None)   # newest last: eviction takes the least recently used
                p["vaults"][vname] = kv["last"]
            for c in v["ops"]:
                vc = f"{vname}|{c}"
                if v["ok"] and vc not in p["vops"]:
                    p["vops"].append(vc)
        while len(p["vaults"]) > ID_VAULTS_MAX:
            del p["vaults"][next(iter(p["vaults"]))]
            self.dropped["identity_vaults"] += 1
        if len(p["vops"]) > ID_VOPS_MAX:
            self.dropped["identity_vops"] += len(p["vops"]) - ID_VOPS_MAX
            del p["vops"][:len(p["vops"]) - ID_VOPS_MAX]
        for key, o in kv["objects"].items():
            if not o["ok"]:
                continue
            cur = p["objects"].get(key)
            p["objects"][key] = [cur[0] if cur else o["first"], kv["last"],
                                 1 if (obj_ok(o, "read") or (cur and cur[2])) else 0]
        if len(p["objects"]) > ID_OBJECTS_MAX:
            for k in sorted(p["objects"], key=lambda k: p["objects"][k][1])[:len(p["objects"]) - ID_OBJECTS_MAX]:
                del p["objects"][k]
                self.dropped["objects"] += 1
        crypto_n = sum(sum(x.values()) for x in kv["crypto"].values())
        p["crypto_max"] = max(p["crypto_max"], crypto_n)
        for key, x in kv["crypto"].items():
            p["crypto_keys"][key] = sorted(set(p["crypto_keys"].pop(key, [])) | set(x))   # newest last
        while len(p["crypto_keys"]) > ID_CRYPTO_KEYS_MAX:
            del p["crypto_keys"][next(iter(p["crypto_keys"]))]
            self.dropped["identity_crypto_keys"] += 1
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
                                                "active_hours": 0, "hbs": []})
            vp["events"] += v["n"]
            # each epoch hour with requests counted once, whatever order sessions arrive in (they
            # are folded by start, and one identity's long session can cover hours another's
            # later-starting session also has): a bounded sorted set of the newest hours
            hbs = vp.setdefault("hbs", [])
            if "last_hb" in vp:   # a profile from before the set: start it at the old watermark
                lh = vp.pop("last_hb")
                if lh and not hbs:
                    hbs.append(lh)
            for hb in v.get("hb", ()):
                i = bisect.bisect_left(hbs, hb)
                if i < len(hbs) and hbs[i] == hb:
                    continue
                if len(hbs) >= VAULT_HOURS_MAX and i == 0:
                    continue   # older than every remembered hour: counted when the set was smaller
                hbs.insert(i, hb)
                vp["active_hours"] = vp.get("active_hours", 0) + 1
                if len(hbs) > VAULT_HOURS_MAX:
                    del hbs[0]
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
            # objects written (created, set, imported): a later first read by another identity is
            # fresh, not coverage growth (created_before)
            if obj_ok(o, "write") and o["vault"] in self.vaults:
                cr = self.vaults[o["vault"]].setdefault("created", {})
                cr.pop(key, None)   # newest last
                cr[key] = o.get("first", kv["first"])
                while len(cr) > VAULT_CREATED_MAX:
                    del cr[next(iter(cr))]
                    self.dropped["vault_created"] += 1

    def created_before(self, key: str, ts: float, days: float) -> bool:
        """True when the object ``key`` ("<vault>/<kind>/<name>") was written at most ``days`` days
        before ``ts`` (by anyone, in the baseline)."""
        v = self.vaults.get(key.split("/", 1)[0])
        t = ((v or {}).get("created") or {}).get(key)
        return t is not None and 0 <= ts - t <= days * 86400

    def learn_config(self, changes) -> None:
        """Remember what successful Activity Log changes set: configuration fields of a vault write,
        access policies (add merges, remove drops, a full vault definition replaces), role holders."""
        for c in changes or ():
            if c.get("outcome") == "ok" and c["kind"] in ("diag_write", "diag_delete") and c.get("vault"):
                d = {k: v for k, _, v in (str(x).partition("=") for x in c.get("detail") or ())}
                name = d.get("setting", "")
                if name and (c["vault"] in self.config or len(self.config) < CONFIG_MAX):
                    diag = self.config.setdefault(c["vault"], {}).setdefault("diag", {})
                    if c["kind"] == "diag_delete":
                        diag.pop(name, None)
                    elif "logs" in d and (name in diag or len(diag) < 50):
                        diag[name] = diag_state(c.get("detail"), None) == "on"
                continue
            if c.get("outcome") != "ok" or c["kind"] not in ("vault_write", "access_policy", "role_assignment"):
                continue
            key = config_key(c["vault"], c.get("scope", ""), c.get("sub", ""), c.get("rg", ""))
            if key not in self.config and len(self.config) >= CONFIG_MAX:
                self.dropped["config"] += 1
                continue
            vc = self.config.setdefault(key, {})
            detail = c.get("detail") or ()
            if c["kind"] == "role_assignment":
                roles = vc.setdefault("roles", {})
                for oid, _ent, perms in c.get("targets", ()):
                    if oid not in roles and len(roles) >= CONFIG_PRINCIPALS_MAX:
                        self.dropped["config_principals"] += 1
                        continue
                    if perms not in roles.setdefault(oid, []):
                        roles[oid].append(perms)
                continue
            pols = _policies(detail)
            if c["kind"] == "vault_write":
                for d in detail:
                    k, _, v = d.partition("=")
                    if k in CONFIG_FIELDS:
                        vc.setdefault("fields", {})[k] = v
                if pols:
                    vc["policies"], vc["full"] = {}, True   # a vault PUT carries every access policy
            cur = vc.setdefault("policies", {}) if pols or c["kind"] == "access_policy" else None
            if cur is None:
                continue
            for oid, perms in pols.items():
                if "remove" in detail:
                    cur.pop(oid, None)
                elif oid in cur or len(cur) < CONFIG_PRINCIPALS_MAX:
                    cur[oid] = ";".join(sorted(_perm_set(cur.get(oid, "")) | _perm_set(perms))) or perms
                else:
                    self.dropped["config_principals"] += 1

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
                "ips": self.ips, "users": self.users, "config": self.config, "dropped": dict(self.dropped)}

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
        s.users = d.get("users") or {}
        s.config = d.get("config") or {}
        s.dropped = Counter(d.get("dropped") or {})
        return s

    def empty(self) -> bool:
        return not (self.history or self.workloads or self.users or self.config)


# ------------------------------------------------------------------ signals

def _approved(cfg: Config, vault: str, agg) -> bool:
    allowed = {x.lower() for x in (getattr(cfg, "kv_approved", {}) or {}).get(vault, [])}
    if not allowed:
        return False
    ent = agg.entity.lower()
    return ent in allowed or (ent.startswith("sp:") and ent[3:] in allowed) or \
        any(e.app_id.lower() in allowed for e in agg.edges if e.app_id)


def _grant_signal(g, c, kind, where, agg, profiles, routine, cfg):
    """kv_access_grant for one principal of a change (grant_targets), or None.

    Severity 3 only on positive evidence: a grant to the caller itself, or to a principal created
    in the run's AuditLogs before it (link_grants marks c["created"]) or first seen by the baseline
    less than 7 days earlier. A group or a principal entraprint cannot resolve (access policies carry
    no principal type; groups are the usual way to grant) is severity 2; a known principal 2 (1 when
    the caller makes such changes routinely); a re-apply of what it already had 1."""
    if g["state"] == "unchanged" and kind == "vault_write":
        return None   # one of the access policies a full vault definition re-sends
    if g["state"] == "unknown" and kind == "vault_write":
        return ("structure", "kv_access_grant", 1,
                f"Key Vault access policies in a full vault definition on {where} (previous policies unknown: a "
                f"re-apply or a grant; a principal in it that then uses the vault is kv_grant_then_use)",
                [g["entity"] or g["oid"]], ["unknown"], [])
    tgt = g["entity"] or g["oid"]
    selfg = tgt == agg.entity
    tprof = profiles.get(tgt) if tgt else None
    created = tgt in (c.get("created") or ())
    # first seen less than 7 days ago, and after the baseline's warm-up (before it, "first seen"
    # is only when the baseline window began)
    young = tprof is not None and tprof.first_seen and 0 <= agg.start - tprof.first_seen < 7 * 86400 \
        and profiles.established(tprof.first_seen, cfg.warmup_days)
    # a principal entraprint cannot resolve, or one with no history at all (no sign-in profile, no Key
    # Vault profile): sp:<oid> of a service principal that never signed in is as unknown as kvcaller:
    unresolved = tgt.startswith("kvcaller:") or not g["entity"] or \
        (tprof is None and tgt not in profiles.kv.identities)
    group = (c.get("target_type") or "").lower() == "group" and kind == "role_assignment"
    perms = g["perms"] or ""
    if g["state"] == "unchanged":
        sev, why, tag = 1, " (re-applied: it already had this access)", "reapply"
    elif selfg:
        sev, why, tag = 3, "", "self"
    elif created or young:
        sev, why, tag = 3, (" (a principal created in this run)" if created else
                            " (a principal first seen less than 7 days ago)"), "new_principal"
    elif group or unresolved:
        sev, why, tag = 2, " (a group or a principal entraprint does not know)", "group_or_unknown"
    else:
        sev, why, tag = (1 if kind in routine else 2), "", "grant"
    if g["state"] == "unknown" and sev > 1:
        why += " (previous access unknown)"
    return ("structure", "kv_access_grant", sev,
            f"Key Vault access granted on {where} to {'itself' if selfg else tgt or '?'}{why}"
            + (f": {perms}" if perms else ""), [tgt] if tgt else [], [tag], [])


BROAD_PREFIX = 15   # an IP rule of /15 or wider is broad (spl_kv KV-013 uses the same)


def _prefix_len(rule: str) -> int:
    """'10.0.0.0/8' -> 8; 99 for a single address or an unreadable rule."""
    try:
        return int(rule.rsplit("/", 1)[1]) if "/" in rule else 99
    except ValueError:
        return 99


def _config_signals(now: dict, prev: dict, where: str) -> list[tuple]:
    """Vault write: signal what CHANGED against the last remembered configuration (KvStore.config),
    not what the body carries (an infrastructure-as-code apply re-sends every field). A field with no
    remembered value gets severity 1 (2 for an open network) and "previous value unknown"."""
    out = []
    unk = " (previous value unknown)"
    v = now.get("enableRbacAuthorization")
    if v is not None:
        pv = prev.get("enableRbacAuthorization")
        if pv is None:
            out.append(("structure", "kv_rbac_model_change", 1,
                        f"Key Vault access-control model on {where}: enableRbacAuthorization={v}{unk}", [where],
                        ["unknown"], []))
        elif str(pv).lower() != str(v).lower():
            out.append(("structure", "kv_rbac_model_change", 3,
                        f"Key Vault access-control model changed on {where} (enableRbacAuthorization {pv} -> {v}): "
                        f"check the effective permissions after the change", [where], [], []))
    weak, weak_unk = [], []

    def _w(label, known_before, is_weak_before):
        (weak_unk if not known_before else weak if not is_weak_before else []).append(label)

    pna = str(now.get("publicNetworkAccess", "")).lower()
    if pna == "enabled":
        pv = prev.get("publicNetworkAccess")
        _w("public network access enabled", pv is not None, str(pv).lower() == "enabled")
    da = str(now.get("networkAcls.defaultAction", "")).lower()
    if da == "allow":
        pv = prev.get("networkAcls.defaultAction")
        _w("firewall default action Allow", pv is not None, str(pv).lower() == "allow")
    rules = [r for r in str(now.get("networkAcls.ipRules", "")).lower().split(",") if r]
    broad = [r for r in rules if r == "0.0.0.0" or r.startswith("0.0.0.0/") or _prefix_len(r) <= BROAD_PREFIX]
    if broad:
        pv = prev.get("networkAcls.ipRules")
        before = set(str(pv).lower().split(",")) if pv is not None else set()
        new_b = [r for r in broad if r not in before]
        if new_b:
            _w(f"broad IP rule ({','.join(new_b)})", pv is not None, False)
    if weak:
        out.append(("structure", "kv_network_weakened", 3,
                    f"Key Vault network controls weakened on {where}: {_short(weak, 3)}", weak, [], []))
    elif weak_unk:
        out.append(("structure", "kv_network_weakened", 2,
                    f"Key Vault network controls open on {where}: {_short(weak_unk, 3)}{unk}", weak_unk,
                    ["unknown"], []))
    rec, rec_unk = [], []
    sd = str(now.get("enableSoftDelete", "")).lower()
    if sd == "false":
        pv = prev.get("enableSoftDelete")
        (rec_unk if pv is None else rec if str(pv).lower() != "false" else []).append("soft delete disabled")
    pp = str(now.get("enablePurgeProtection", "")).lower()
    if pp == "false":
        pv = prev.get("enablePurgeProtection")
        if pv is None:
            rec_unk.append("purge protection off (a vault without it)")
        elif str(pv).lower() == "true":
            rec.append("purge protection turned off: an attempt (it cannot be disabled once enabled)")
    r = now.get("softDeleteRetentionInDays")
    if r is not None:
        try:
            days = int(r)
            pv = prev.get("softDeleteRetentionInDays")
            if pv is None:
                if days < 90:
                    rec_unk.append(f"soft-delete retention {days} days")
            elif days < int(pv):
                rec.append(f"soft-delete retention reduced {pv} -> {days} days")
        except ValueError:
            pass
    if rec:
        out.append(("structure", "kv_recover_ctrl", 2,
                    f"Key Vault recovery controls weakened on {where}: {_short(rec, 2)}", rec, [], []))
    elif rec_unk:
        out.append(("structure", "kv_recover_ctrl", 1,
                    f"Key Vault recovery controls on {where}: {_short(rec_unk, 2)}{unk}", rec_unk, ["unknown"], []))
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
    hist = history(profiles)
    p = store.identities.get(agg.entity) if hist else None
    known = p is not None and p["sessions"] >= 1
    ent_hist = prof is not None and prof.sessions >= cfg.min_history
    # an identity's first sessions (no sign-in history, no Key Vault profile) are learning, as for
    # sign-in novelty (fingerprint.py, has_history): no "never did this" signals, and the pace
    # thresholds that compare with its own history are doubled (a new pipeline's first run)
    learning = not known and not ent_hist
    # a principal the baseline never saw at all (no sign-in profile, no Key Vault profile): a new or
    # stolen service principal with no sign-in in the window is exactly what first-time critical
    # access (KV-005) and a new identity reading a vault (KV-028) are about, so it is NOT spared
    # the "first use" signals; only the pace thresholds are doubled (a new pipeline's first run)
    # (only once both the baseline and its Key Vault history are established: before that, a
    # principal new to the store most likely existed before the baseline window, as for sign-ins)
    warm = cfg.warmup_days * 86400
    unknown_principal = not known and prof is None and profiles.established(agg.start, cfg.warmup_days) \
        and store.first is not None and agg.start - store.first >= warm
    # a principal the baseline never saw keeps the user's thresholds (20 secrets in 5 min): a new or
    # stolen service principal with no sign-in is the bulk extraction case (KV-004, KV-028)
    lf = 2 if learning and not unknown_principal else 1
    if not hist:
        notes.append(NO_HISTORY_NOTE)
    objs = kv["objects"]
    fresh = set(kv.get("fresh") or ())
    ok_objs = {k: o for k, o in objs.items() if o["ok"]}
    read_objs = {k: o for k, o in ok_objs.items() if obj_ok(o, "read")}
    # what a read can export: a secret (a certificate's backing secret included). KeyGet returns the
    # public key only and CertificateGet the public certificate: neither is key export
    secret_reads = {k: o for k, o in read_objs.items() if o["kind"] == "secrets"}
    # an old baseline (no Key Vault history) cannot say what this identity's normal pace is:
    # pace signals relative to it are capped at 2 and say so
    rel_cap = 3 if hist else 2
    rel_note = "" if hist else " (the baseline has no Key Vault history: rebuild it)"

    # ---- pace: bulk extraction, enumeration then extraction, cross-vault breadth, deletes, flooding
    usual = p["breadth"] if p else 0
    if kv["read_burst"] >= cfg.kv_bulk_distinct * lf and kv["read_burst"] > usual * 1.5:
        out.append(("pace", "kv_bulk_read", rel_cap,
                    f"Key Vault bulk secret read: {kv['read_burst']} distinct secrets within "
                    f"{cfg.kv_bulk_window / 60:.0f} min" + (f" (this identity's most was {usual})" if p else "")
                    + rel_note, [], ["bulk"], []))
    usual_lr = p["list_read"] if p else 0
    if kv["list_then_read"] >= cfg.kv_enum_reads * lf and kv["list_then_read"] > usual_lr * 1.5:
        out.append(("pace", "kv_enum_then_read", rel_cap,
                    f"Key Vault enumeration then extraction: a list followed by reads of {kv['list_then_read']} "
                    f"distinct secrets within {cfg.kv_enum_window / 60:.0f} min"
                    + (f" (this identity's most was {usual_lr})" if p else "") + rel_note, [], ["enum"], []))
    vb = kv["vault_burst"]
    if vb >= cfg.kv_cross_vaults and vb > (p["max_vaults"] if p else 0):
        vs = [v for v in kv["vaults"] if v and not _approved(cfg, v, agg)]
        if len(vs) >= cfg.kv_cross_vaults:
            reads_n = sum(1 for o in read_objs.values())
            out.append(("pace", "kv_cross_vault", min(rel_cap, 3 if reads_n else 2),
                        f"Key Vault access across {vb} vaults within {cfg.kv_cross_window / 60:.0f} min: "
                        f"{_short(vs)}" + rel_note, vs, [], []))
    if kv["delete_burst"] >= cfg.kv_delete_min and kv["delete_burst"] > (p["deletes"] if p else 0):
        out.append(("pace", "kv_delete_burst", rel_cap,
                    f"Key Vault delete burst: {kv['delete_burst']} objects deleted within "
                    f"{cfg.kv_delete_window / 60:.0f} min ({_short(kv['deletes'], 3)})" + rel_note,
                    kv["deletes"], ["burst"], []))
    elif kv["deletes"] and hist and not learning and not (p and p["ops"].get("delete")):
        out.append(("pace", "kv_delete_burst", 2,
                    f"Key Vault objects deleted by an identity that never deleted any: {_short(kv['deletes'], 3)}",
                    kv["deletes"], ["first"], []))
    vdel = [c for c in kv["changes"] if c["kind"] == "vault_delete" and c["outcome"] == "ok"]
    if vdel:
        out.append(("pace", "kv_delete_burst", 3,
                    f"Key vault deleted: {_short(sorted({c['vault'] or c['rg'] or '?' for c in vdel}), 3)}",
                    [], ["vault"], []))
    if kv["purges"]:
        ok = [x for x in kv["purges"] if x["outcome"] == "ok"]
        # routine: this identity purged in these same vaults before (ephemeral environments torn
        # down by Terraform or CI every run), deleting no more than it used to; a denied purge by
        # an identity that never purged, or a first purge in a vault, stays severity 3
        pvaults = {x["vault"] for x in kv["purges"]}
        routine = p is not None and p["purged"] and all(f"{v}|purge" in p["vops"] for v in pvaults) \
            and kv["delete_burst"] <= max(p["deletes"], 1) * 1.5 and len(kv["deletes"]) <= max(p["deletes"], 1) * 1.5
        sev = (1 if ok or not kv["deletes"] else 2) if routine else 3
        out.append(("pace", "kv_purge", sev,
                    f"Key Vault purge {'of' if ok else 'attempted on'} {_short([x['obj'] for x in kv['purges']], 3)}"
                    + (" (succeeded: permanent)" if ok else f" ({kv['purges'][0]['outcome']}: purge protection or "
                                                             f"permissions stopped it)")
                    + (" after deleting them" if kv["deletes"] else "")
                    + (" - this identity purges in this vault routinely" if routine else ""),
                    [x["obj"] for x in kv["purges"]], ["ok" if ok else "denied"], []))
    # a deleted vault purged through Azure Resource Manager: permanent, whatever the outcome ("any
    # unexpected object or vault purge attempt, successful or denied")
    vpur = [c for c in kv["changes"] if c["kind"] == "vault_purge"]
    if vpur:
        ok = [c for c in vpur if c["outcome"] == "ok"]
        names = sorted({c["vault"] or "?" for c in vpur})
        out.append(("pace", "kv_purge", 3,
                    f"Deleted key vault purge {'of' if ok else 'attempted on'} {_short(names, 3)}"
                    + (" (succeeded: the vault and its objects are gone for good)" if ok else
                       f" ({vpur[0]['outcome']}: purge protection or permissions stopped it)"),
                    names, ["vault", "ok" if ok else "denied"], []))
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
        # a grant to this identity just before the success: Azure RBAC takes minutes to apply, so the
        # refusals are most likely the grant propagating (kv_grant_then_use reports the grant)
        granted = any(g["ts"] <= d["at"] and d["at"] - g["ts"] <= cfg.kv_denied_window + cfg.kv_grant_window
                      for g in kv["granted_before"])
        out.append(("pace", "kv_denied_then_success", 2 if granted else 3,
                    f"Key Vault access denied {d['denied']} times, then granted, on {d['obj']} within "
                    f"{cfg.kv_denied_window / 60:.0f} min: "
                    + ("after a grant to this identity (role propagation delay?)" if granted
                       else "permission probing that got through"),
                    [x["obj"] for x in kv["denied_then_ok"]], ["after_grant"] if granted else [], []))
    elif kv["outcomes"].get("denied", 0) >= cfg.kv_denied_min and kv["denied_objects"] >= 3:
        out.append(("pace", "kv_access_probing", 2,
                    f"Key Vault access denied {kv['outcomes']['denied']} times on {kv['denied_objects']} objects: "
                    f"permission discovery", [], [], []))
    # authenticated object-name probing: many distinct names refused or not found (404) in a short time
    pb = kv.get("probe_burst", 0)
    if pb >= cfg.kv_probe_names and not any(s[1] == "kv_access_probing" for s in out):
        out.append(("pace", "kv_access_probing", 2,
                    f"Key Vault object-name probing: {pb} distinct object names refused or not found within "
                    f"{cfg.kv_probe_window / 60:.0f} min", [], ["names"], []))
    if kv["firewall_ips"]:
        after = kv["outcomes"].get("ok", 0) > 0 and any(ip not in kv["firewall_ips"] for ip in kv["ips"])
        out.append(("novelty", "kv_firewall_denied", 2 if after else 1,
                    f"Key Vault firewall refused requests from {_short(kv['firewall_ips'], 3)}"
                    + (", then access succeeded from another address" if after else ""), kv["firewall_ips"], [], []))

    # ---- novelty against the identity's Key Vault history
    if hist and unknown_principal:
        used = sorted(v for v, x in kv["vaults"].items() if v and x["ok"] and not _approved(cfg, v, agg))
        if used:
            out.append(("novelty", "kv_new_vault", 3 if len(secret_reads) >= cfg.kv_bulk_distinct else 2,
                        f"Key Vault used by a principal the baseline never saw (no sign-in, no Key Vault history): "
                        f"{_short(used, 3)}" + (f" ({len(secret_reads)} secrets read)" if secret_reads else ""),
                        used, ["first", "new_principal"], []))
        # writes by a principal the baseline never saw: credential substitution (KV-016 / KV-020)
        # must not read as a routine rotation just because there is no history to compare with
        if kv["writes"]:
            ws = kv["writes"]
            strong = any(w["kind"] == "secrets" for w in ws) or any(
                w["op"].lower() in ("keyimport", "certificateimport", "certificateissuerset", "certificateissuerupdate")
                for w in ws)
            out.append(("structure", "kv_tamper", 3 if strong else 2,
                        f"Key Vault objects written by a principal the baseline never saw (no sign-in, no Key Vault "
                        f"history): {_short([w['op'] + ' ' + w['obj'] for w in ws], 3)}",
                        [w["op"] + " " + w["obj"] for w in ws], ["new_principal"], []))
    if hist and not learning:
        if not known:
            used = sorted(v for v, x in kv["vaults"].items() if v and x["ok"])
            if used and not unknown_principal:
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
            # objects written (created or given a new value) shortly before their first read, in this
            # run or the baseline, are fresh, not coverage: a consumer or a sync tool reading a secret
            # a developer or a rotator has just set
            fresh_n = 0
            new_o = []
            for k in sorted(read_objs):
                if k in p["objects"]:
                    continue
                if k in fresh or store.created_before(k, read_objs[k]["first"], cfg.kv_coverage_days):
                    fresh_n += 1
                else:
                    new_o.append(k)
            bulk = any(s[1] in ("kv_bulk_read", "kv_enum_then_read") for s in out)
            if new_o and not bulk:
                names = [read_objs[k]["name"] for k in new_o]
                out.append(("novelty", "kv_new_object", 2 if len(new_o) >= 3 else 1,
                            f"Key Vault objects this identity never read: {_short(names, 4)}"
                            + (f" ({fresh_n} more written just before: not counted)" if fresh_n else ""), names, [], []))
            # low and slow: objects first read within kv_coverage_days, this session's included, on at
            # least two different days (one burst is bulk extraction, not low and slow)
            since = agg.start - cfg.kv_coverage_days * 86400
            if new_o and not bulk and p["first"] and p["first"] <= since:
                firsts = [v[0] for k, v in p["objects"].items() if v[0] >= since and v[2]
                          and not store.created_before(k, v[0], cfg.kv_coverage_days)]
                recent = len(firsts) + len(new_o)
                days = len({int(t // 86400) for t in firsts} | {int(agg.start // 86400)})
                if recent >= cfg.kv_coverage_new and days >= 2:
                    # sustained: new objects on 3 or more days of the window is the low-and-slow shape
                    out.append(("novelty", "kv_coverage_growth", 3 if days >= 3 else 2,
                                f"Key Vault coverage growing: {recent} objects first read by this identity within "
                                f"{cfg.kv_coverage_days:.0f} days, on {days} different days (low-and-slow "
                                f"extraction?; objects written just before their first read are not counted)", [],
                                ["sustained"] if days >= 3 else [], []))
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
        # restores into a vault this identity never restored into: old values brought back
        # (credential or key substitution, KV-016 / KV-020) or material moved in from another vault
        rst = [r for r in kv.get("restored", ()) if not (p and f"{r['vault']}|restore" in p["vops"])]
        if rst:
            out.append(("structure", "kv_backup", 2,
                        f"Key Vault restore by an identity that never restored into {_short(sorted({r['vault'] for r in rst}), 2)}: "
                        f"{_short([r['op'] + ' ' + r['obj'] for r in rst], 3)} (old values brought back, or material "
                        f"moved in from another vault: substitution?)", [r["op"] + " " + r["obj"] for r in rst],
                        ["restore"], []))
        if kv["backups"] and not (p and p["ops"].get("backup")):
            out.append(("structure", "kv_backup", 2,
                        f"Key Vault backup by an identity that never made one: "
                        f"{_short([b['op'] + ' ' + b['obj'] for b in kv['backups']], 3)} (a protected blob: movement "
                        f"of protected material, not plaintext extraction)", [], [], []))
    if hist:
        # first-time critical access, whatever the identity's history (a principal new to the
        # baseline included: "even a single successful read"). Secrets only: a KeyGet or
        # CertificateGet of a critical object is reported at severity 1 with what it does not mean
        # the days are counted back from the baseline's end when the baseline is older than the
        # session: a stale baseline (not learned for weeks) must not turn the routine read of a
        # critical secret into "first time in 30 days"
        end = min(agg.start, store.last) if store.last else agg.start
        horizon = end - cfg.kv_first_critical_days * 86400
        stale = agg.start - end > 86400

        def _fresh(k):
            return not (p and k in p["objects"] and p["objects"][k][1] >= horizon and p["objects"][k][2])

        crit = [k for k, o in secret_reads.items() if o["crit"] and _fresh(k)]
        if crit:
            names = [secret_reads[k]["name"] for k in crit]
            out.append(("novelty", "kv_first_critical", 3,
                        f"Critical Key Vault secret read for the first time in {cfg.kv_first_critical_days:.0f} days "
                        + ("of the baseline " if stale else "")
                        + f"by this identity" + (" (a principal the baseline never saw)" if unknown_principal else "")
                        + f": {_short(names, 3)}", names, ["secret"], []))
        crit_meta = [k for k, o in read_objs.items() if o["crit"] and o["kind"] != "secrets" and _fresh(k)
                     and not (p and k in p["crypto_keys"])]   # a signer fetching its own key's public part
        if crit_meta and (not learning or unknown_principal):
            names = [read_objs[k]["name"] for k in crit_meta]
            out.append(("novelty", "kv_first_critical", 1,
                        f"Critical Key Vault key or certificate fetched for the first time by this identity: "
                        f"{_short(names, 3)} (KeyGet returns the public key only and CertificateGet the public "
                        f"certificate: not key export; the private key of an exportable certificate is its backing "
                        f"secret)", names, ["public"], []))
        # the first crypto use of a critical key by a caller that never used it
        crit_keys = [k for k in kv["crypto"] if objs.get(k, {}).get("crit")
                     and not (p and k in p["crypto_keys"])]
        if crit_keys and (not learning or unknown_principal) and \
                not any(x[1] == "kv_crypto_unusual" and x[2] == 3 for x in out):
            out = [x for x in out if not (x[1] == "kv_crypto_unusual" and "new_key" in x[5])]
            out.append(("structure", "kv_crypto_unusual", 3,
                        f"Critical Key Vault key used for crypto by a caller that never used it: "
                        f"{_short([k.rsplit('/', 1)[-1] for k in crit_keys], 3)}", crit_keys, ["critical"], []))
    # Secure Key Release (KeyRelease) and key export: the operations that DO hand private key material
    # out of the vault (to an attested environment). A release from a vault this identity never
    # released from is severity 3; with no Key Vault history, any release is 2 [unverified operation
    # names, as the Managed HSM ones]
    rel = kv.get("released") or []
    if rel:
        newr = [r for r in rel if not (p and f"{r['vault']}|export" in p["vops"])]
        if newr or not hist:
            out.append(("structure", "kv_key_release", 3 if (hist and newr) else 2,
                        f"Key Vault key released (Secure Key Release / export: private key material leaves the vault) "
                        + ("by an identity that never released from this vault" if hist and newr else
                           "(no Key Vault history to compare with)")
                        + f": {_short([r['op'] + ' ' + r['obj'] for r in (newr or rel)], 3)}",
                        [r["op"] + " " + r["obj"] for r in (newr or rel)], ["export"], []))
    if learning and hist:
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
        where = change_where(c)
        kind = c["kind"]
        key = config_key(c["vault"], c.get("scope", ""), c.get("sub", ""), c.get("rg", ""))
        if kind in GRANT_KINDS:
            for g in grant_targets(kind, key, c["detail"], c.get("targets", ()), store):
                sig = _grant_signal(g, c, kind, where, agg, profiles, routine, cfg)
                if sig:
                    out.append(sig)
        if kind == "vault_write":
            prev = (store.config.get(key) or {}).get("fields") or {}
            now = {k: v for k, _, v in (d.partition("=") for d in c["detail"]) if k in CONFIG_FIELDS}
            out.extend(_config_signals(now, prev, where))
        elif kind == "private_endpoint":
            out.append(("structure", "kv_private_endpoint_change", 1 if kind in routine else 2,
                        f"Key Vault private endpoint connection changed on {where} ({c['op'].rsplit('/', 1)[-1]})",
                        [where], [], []))
        elif kind == "diag_delete":
            out.append(("structure", "kv_logging_disabled", 3,
                        f"Key Vault diagnostic setting deleted on {where} ({_short(c['detail'], 2)})"
                        + ("" if c["outcome"] == "ok" else f" [{c['outcome']}]"), [where], ["delete"], []))
        elif kind == "diag_write":
            st = diag_state(c["detail"], store.config.get(key) if hist else None)
            if st == "off":
                out.append(("structure", "kv_logging_disabled", 3,
                            f"Key Vault audit logging turned off on {where} ({_short(c['detail'], 3)})", [where],
                            ["off"], []))
            elif st == "metrics":
                if kind not in routine:
                    out.append(("structure", "kv_logging_disabled", 1,
                                f"Key Vault diagnostic setting with no log categories written on {where} "
                                f"({_short(c['detail'], 3)}): metrics only, the audit export is another setting's",
                                [where], ["metrics"], []))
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
        prior = g.get("prior", False)
        # a full vault definition with unknown previous policies may be a re-apply: 2, or 3 when the
        # grantee is new to the baseline (no sign-in history, no Key Vault history)
        weak = g.get("weak", False) and not (prof is None and not known)
        out.append(("structure", "kv_grant_then_use", 1 if prior else 2 if weak else 3,
                    f"Key Vault access granted by {'itself' if g['self'] else g['by']} on "
                    f"{g['vault'] or g['scope'] or '?'} ({ACTIVITY_KINDS.get(g['kind'], g['kind'])}), then used "
                    f"{mins:.0f} min later ({g['use_op']})"
                    + (": it had used this vault before (a re-applied or widened grant)" if prior else
                       " (in a full vault definition whose previous access policies are unknown)" if g.get("weak")
                       else ""),
                    [x["by"] for x in kv["granted_before"]], ["prior"] if prior else ["weak"] if weak else [], []))
    if not hist:
        # without history only what needs none: pace, outcomes, changes and grants
        out = [s for s in out if s[1] not in ("kv_new_vault", "kv_new_object", "kv_coverage_growth", "kv_first_critical")]
    return out, notes


# ------------------------------------------------------------------ fingerprint text and tokens

def is_kv_token(t: str) -> bool:
    """A fingerprint token that only a session with Key Vault events has (tokens(), the kv_ signals)."""
    return t == "kv" or t.startswith(("kv:", "sig:kv_"))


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
