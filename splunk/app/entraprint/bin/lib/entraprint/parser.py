"""Parse Entra ID sign-in logs as diagnostic settings deliver them to Event Hub.

Each Event Hub message body is ``{"records": [ ... ]}``; every record has the
Azure Monitor envelope (``time``, ``category``, ``callerIpAddress``...) and the
sign-in itself under ``properties``. Supported categories: SignInLogs,
NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs and
ManagedIdentitySignInLogs. Other categories (AuditLogs, ...) are skipped.

Accepted files (optionally ``.gz``):

* ``.json``  - one Event Hub body, a JSON array of records, or one record;
* ``.jsonl`` / ``.ndjson`` / anything else - one body or one record per line
  (what ``entraprint consume`` writes, and what a Storage-account archive holds).

Records in the Microsoft Graph ``auditLogs/signIns`` shape (no envelope) are
accepted too. Event Hub delivers at least once, so records are de-duplicated on
their sign-in id.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, fields, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from . import cisa as _cisa
from .catalogue import ROLE_TEMPLATES, audit_findings, target_keys
from .config import (AUDIT_CATEGORIES, CA_REPORT_ONLY_HITS, INTERRUPT_CODES, MFA_INTERRUPT_CODES,
                     SIGNIN_CATEGORIES, TRUSTED_NETWORK_TYPES, UNKNOWN_ACCOUNT_CODES, VALIDATION_CODES,
                     ua_family)

_FRAC = re.compile(r"(\.\d{1,6})\d*")


@dataclass(slots=True)
class SignIn:
    ts: float
    id: str
    category: str
    kind: str              # user | sp | mi | probe (a name that is not an account in this tenant)
    entity: str            # user: UPN (lower case); sp/mi: "sp:<servicePrincipalId>"; probe: "probe:AS<n>"
    display: str           # user display name / service principal name
    app_id: str
    app: str
    resource_id: str
    resource: str
    ip: str
    asn: int = 0
    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    client: str = ""       # clientAppUsed (users) or clientCredentialType (service principals)
    interactive: bool = False
    error_code: int = 0
    failure_reason: str = ""
    auth_requirement: str = ""
    mfa_method: str = ""
    protocol: str = ""     # authenticationProtocol: none | deviceCode | ropc | saml20 | ...
    incoming_token: str = ""
    ca_status: str = ""
    risk_level: str = "none"
    risk_events: tuple[str, ...] = ()
    user_agent: str = ""
    os: str = ""
    browser: str = ""
    device_id: str = ""
    compliant: bool = False
    managed: bool = False
    cred_key: str = ""     # servicePrincipalCredentialKeyId / thumbprint / federatedCredentialId
    tenant: str = ""
    target: str = ""         # probe: the account name that was tried
    user_type: str = ""      # Member | Guest
    home_tenant: str = ""    # the identity's home tenant (differs from `tenant` for B2B guests)
    cross_tenant: str = ""   # crossTenantAccessType: none | b2bCollaboration | passthrough | serviceProvider ...
    app_owner_tenant: str = ""  # service principals: the tenant that registered the application
    ca_failed: tuple[str, ...] = ()       # enforced Conditional Access policies with result failure
    ca_report_only: tuple[str, ...] = ()  # report-only policies that would have blocked / challenged
    trusted_location: str = ""            # name of the trusted named location the IP belongs to
    mfa_skipped: tuple[str, ...] = ()     # policies granting MFA that did not apply (notApplied*)
    # session and token lineage
    sid: str = ""            # sessionId: one sign-in session, across all the tokens refreshed from it
    token_id: str = ""       # uniqueTokenIdentifier (joins Graph activity logs' SignInActivityId)
    transfer: str = ""       # originalTransferMethod: deviceCodeFlow | authenticationTransfer | none
    agent_type: str = ""     # agent.agentType for Entra Agent ID sign-ins
    cisa: str = ""           # CISA rule indicator ids of the raw record (cisa.py), never the matched text
    user_id: str = ""        # users: the object id (userId), for the page's search box

    @property
    def validation(self) -> str:
        """What this sign-in told whoever sent it about the credential: correct | wrong | unknown | ''."""
        v = VALIDATION_CODES.get(self.error_code)
        if v:
            return v
        if self.error_code in MFA_INTERRUPT_CODES and self.protocol == "ropc":
            return "correct"
        return ""

    @property
    def success(self) -> bool:
        return self.error_code == 0

    @property
    def interrupted(self) -> bool:
        return self.error_code in INTERRUPT_CODES

    @property
    def failed(self) -> bool:
        return not self.success and not self.interrupted

    @property
    def platform(self) -> str:
        """'<os>/<client family>', e.g. 'Windows10/Edge', 'none/python-requests'."""
        os_ = re.sub(r"\s+", "", self.os) or "none"
        return f"{os_}/{ua_family(self.user_agent, self.browser)}"


def parse_time(s: str | None) -> float | None:
    """ISO-8601 with up to 7 fractional digits ('2026-12-15T07:20:44.8812210+00:00' or ...Z)."""
    if not s:
        return None
    s = _FRAC.sub(r"\1", s.strip()).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _int(v, default: int = 0) -> int:
    try:
        return int(v) if v not in (None, "") else default
    except (TypeError, ValueError):
        return default


def _float(v) -> float | None:
    try:
        return float(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _kind(rec: dict, p: dict) -> str | None:
    cat = rec.get("category")
    if cat:
        return SIGNIN_CATEGORIES.get(cat)
    # Graph auditLogs/signIns shape: no envelope.
    if p.get("userPrincipalName") or p.get("userId"):
        return "user"
    if p.get("servicePrincipalId"):
        return "sp"
    return None


_STR_FIELDS: tuple[str, ...] = ()


def _texts(s: SignIn) -> SignIn:
    """Every text field as text: Entra writes strings, but a malformed or hand-edited record can
    carry a number, a list or an object there, and the steps that sort, join or index them must
    not fail on it (a number becomes its digits)."""
    global _STR_FIELDS
    if not _STR_FIELDS:
        _STR_FIELDS = tuple(f.name for f in fields(SignIn) if f.type in ("str", str))
    for k in _STR_FIELDS:
        v = getattr(s, k)
        if not isinstance(v, str):
            setattr(s, k, "" if v is None else str(v))
    return s


def record_to_signin(rec: dict, cisa=True) -> SignIn | None:
    """One diagnostic-settings record (or one Graph signIn) -> SignIn. Other records -> None.
    ``cisa`` (True, False or a cisa.Matcher): match the raw record against the CISA indicator
    table before fields are dropped, keeping only the ids (SignIn.cisa)."""
    if not isinstance(rec, dict):
        return None
    p = rec.get("properties")
    if not isinstance(p, dict):
        p = rec  # Graph shape
    kind = _kind(rec, p)
    if kind is None:
        return None
    ts = parse_time(p.get("createdDateTime")) or parse_time(rec.get("time"))
    if ts is None:
        return None

    status = p.get("status") or {}
    error_code = _int(status.get("errorCode"), _int(rec.get("resultType")))
    target = ""
    if kind == "user":
        upn = (p.get("userPrincipalName") or "").strip().lower()
        entity = upn or (p.get("userId") or "")
        display = p.get("userDisplayName") or rec.get("identity") or upn
        client = p.get("clientAppUsed") or ""
        cred_key = ""
        if error_code in UNKNOWN_ACCOUNT_CODES:
            # Not an account here: key on where the attempt came from, not on the made-up name.
            asn = _int(p.get("autonomousSystemNumber"))
            kind, target = "probe", upn
            entity = f"probe:AS{asn}" if asn else f"probe:{p.get('ipAddress') or rec.get('callerIpAddress') or '?'}"
            display = f"Sign-in attempts from {entity[6:]}"
    else:
        spid = p.get("servicePrincipalId") or p.get("appId") or ""
        entity = f"sp:{spid}"
        display = p.get("servicePrincipalName") or p.get("appDisplayName") or rec.get("identity") or spid
        client = p.get("clientCredentialType") or ("managedIdentity" if kind == "mi" else "")
        cred_key = (p.get("servicePrincipalCredentialKeyId") or p.get("servicePrincipalCredentialThumbprint")
                    or p.get("federatedCredentialId") or "")
    if not entity or entity == "sp:":
        return None

    loc = p.get("location") or {}
    if isinstance(loc, str):  # some exports flatten it
        loc = {"countryOrRegion": loc}
    geo = loc.get("geoCoordinates") or {}
    dev = p.get("deviceDetail") or {}
    mfa = p.get("mfaDetail") or {}
    mfa_method = mfa.get("authMethod") or ""
    if not mfa_method:
        for step in p.get("authenticationDetails") or []:
            m = step.get("authenticationMethod") or ""
            if step.get("succeeded") and m and m.lower() not in ("password", "previously satisfied"):
                mfa_method = m
                break
    risk_events = p.get("riskEventTypes_v2") or p.get("riskEventTypes") or []
    lat, lon = _float(geo.get("latitude")), _float(geo.get("longitude"))
    if lat == 0.0 and lon == 0.0:
        lat = lon = None

    pols = [x for x in (p.get("appliedConditionalAccessPolicies") or []) if isinstance(x, dict)]
    ca_failed = tuple(sorted({x.get("displayName") or x.get("id") or "?" for x in pols
                              if x.get("result") == "failure"}))
    ca_report_only = tuple(sorted({x.get("displayName") or x.get("id") or "?" for x in pols
                                   if x.get("result") in CA_REPORT_ONLY_HITS}))
    mfa_skipped = tuple(sorted({
        x.get("displayName") or x.get("id") or "?" for x in pols
        if str(x.get("result", "")).startswith("notApplied")
        and any(str(g).lower() in ("mfa", "requiremultifactorauthentication", "authenticationstrength")
                for g in (x.get("enforcedGrantControls") or []))}))
    agent = p.get("agent") if isinstance(p.get("agent"), dict) else {}
    trusted = ""
    for nl in p.get("networkLocationDetails") or []:
        if isinstance(nl, dict) and nl.get("networkType") in TRUSTED_NETWORK_TYPES:
            trusted = ", ".join(nl.get("networkNames") or []) or nl.get("networkType")
            break

    return _texts(SignIn(
        ts=ts,
        id=p.get("id") or p.get("originalRequestId") or "",
        category=rec.get("category") or ("SignInLogs" if kind == "user" else "ServicePrincipalSignInLogs"),
        kind=kind,
        entity=entity,
        display=display,
        app_id=p.get("appId") or "",
        app=p.get("appDisplayName") or p.get("appId") or "",
        resource_id=p.get("resourceId") or "",
        resource=p.get("resourceDisplayName") or p.get("resourceId") or "",
        ip=p.get("ipAddress") or rec.get("callerIpAddress") or "",
        asn=_int(p.get("autonomousSystemNumber")),
        country=loc.get("countryOrRegion") or rec.get("location") or "",
        city=loc.get("city") or "",
        lat=lat, lon=lon,
        client=client,
        interactive=bool(p.get("isInteractive", rec.get("category") == "SignInLogs")),
        error_code=error_code,
        failure_reason=status.get("failureReason") or "",
        auth_requirement=p.get("authenticationRequirement") or "",
        mfa_method=mfa_method,
        protocol=p.get("authenticationProtocol") or "",
        incoming_token=p.get("incomingTokenType") or "",
        ca_status=p.get("conditionalAccessStatus") or "",
        risk_level=(p.get("riskLevelDuringSignIn") or p.get("riskLevel") or "none"),
        risk_events=tuple(sorted(str(r) for r in risk_events if r and r != "none")),
        user_agent=p.get("userAgent") or "",
        os=dev.get("operatingSystem") or "",
        browser=dev.get("browser") or "",
        device_id=dev.get("deviceId") or "",
        compliant=bool(dev.get("isCompliant")),
        managed=bool(dev.get("isManaged")),
        cred_key=cred_key,
        tenant=rec.get("tenantId") or p.get("resourceTenantId") or "",
        target=target,
        user_type=p.get("userType") or "",
        home_tenant=p.get("homeTenantId") or "",
        cross_tenant=p.get("crossTenantAccessType") or "",
        app_owner_tenant=p.get("appOwnerTenantId") or "",
        ca_failed=ca_failed, ca_report_only=ca_report_only, trusted_location=trusted,
        mfa_skipped=mfa_skipped, sid=p.get("sessionId") or "", token_id=p.get("uniqueTokenIdentifier") or "",
        transfer=p.get("originalTransferMethod") or "",
        agent_type=(agent.get("agentType") or "") if agent.get("agentType") not in (None, "notAgentic") else "",
        cisa=_cisa.record_ids(_cisa.matcher(cisa), rec, "aad_signin") if cisa else "",
        user_id=(p.get("userId") or "") if kind == "user" else "",
    ))


def records_from_body(body) -> list[dict]:
    """An Event Hub message body (str/bytes/dict/list) -> its list of records."""
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", errors="replace")
    if isinstance(body, str):
        body = body.strip()
        if not body:
            return []
        body = json.loads(body)
    if isinstance(body, dict):
        recs = body.get("records")
        if isinstance(recs, list):
            return recs
        if "value" in body and isinstance(body["value"], list):  # Graph API page
            return body["value"]
        return [body]
    if isinstance(body, list):
        if any(isinstance(x, dict) and isinstance(x.get("records"), list) for x in body):
            # an outer array of Event Hub bodies (exports, Stream Analytics): [{"records": [...],
            # "EventProcessedUtcTime": ..., "PartitionId": ...}, ...]
            out = []
            for x in body:
                if isinstance(x, dict) and isinstance(x.get("records"), list):
                    out.extend(x["records"])
                else:
                    out.append(x)
            return out
        return body
    return []


def _open_text(path: Path) -> io.TextIOBase:
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def iter_records(paths: Iterable[str | Path]) -> Iterator[dict]:
    for p in paths:
        path = Path(p)
        stem_suffix = Path(path.stem).suffix if path.suffix == ".gz" else path.suffix
        with _open_text(path) as fh:
            if stem_suffix == ".json":
                yield from records_from_body(fh.read())
                continue
            for line in fh:
                if line.strip():
                    yield from records_from_body(line)


def read_signins(paths: Iterable[str | Path], cisa=True) -> Iterator[SignIn]:
    """Yield sign-ins from Event Hub captures / exports, de-duplicated on sign-in id."""
    return signins_from_records(iter_records(paths), cisa)


def signins_from_records(records: Iterable[dict], cisa=True) -> Iterator[SignIn]:
    """Sign-ins from diagnostic records (e.g. Splunk events' _raw), de-duplicated on sign-in id."""
    seen: set[tuple[str, str]] = set()
    cisa = _cisa.matcher(cisa)
    for rec in records:
        s = record_to_signin(rec, cisa)
        if s is None:
            continue
        if s.id:
            k = (s.category, s.id)
            if k in seen:
                continue
            seen.add(k)
        yield s


# ------------------------------------------------------------------ AuditLogs

@dataclass
class AuditEvent:
    """One directory change from AuditLogs, attributed to the identity that made it."""
    ts: float
    id: str
    activity: str
    actor: str              # entity key, as for sign-ins: UPN (lower case) or "sp:<servicePrincipalId>"
    actor_display: str
    ip: str
    targets: tuple[str, ...]
    result: str
    user_agent: str = ""
    findings: tuple = ()        # catalogue.audit_findings: what modifiedProperties show got weaker
    target_keys: tuple = ()     # catalogue.target_keys: identities changed, to link with their sign-ins
    cisa: str = ""              # CISA rule indicator ids of the raw record (cisa.py)

    def to_dict(self) -> dict:
        d = {"ts": self.ts, "activity": self.activity, "targets": list(self.targets), "ip": self.ip,
             "result": self.result, "user_agent": self.user_agent, "actor": self.actor,
             "findings": [dict(f, ids=list(f["ids"])) for f in self.findings]}
        if getattr(self, "cisa", ""):
            d["cisa"] = self.cisa
        return d


def _audit_targets(resources) -> tuple[str, ...]:
    """Readable names of what a change touched. displayName is often null in AuditLogs: fall back
    to the UPN, and take group/role/app names from modifiedProperties ("Group.DisplayName" on the
    user who was added). An id is only used when nothing better names the target."""
    names: list[str] = []
    named_by_props: set[str] = set()
    for t in resources or []:
        if not isinstance(t, dict):
            continue
        for mp in t.get("modifiedProperties") or []:
            k = (mp or {}).get("displayName") or ""
            if k.endswith(".DisplayName") and mp.get("newValue"):
                v = str(mp["newValue"]).strip().strip('"')
                if v:
                    kind = k.split(".", 1)[0]
                    names.append(f"{kind.lower()} {v}")
                    named_by_props.add(kind.lower())
            elif k == "Role.TemplateId" and mp.get("newValue"):  # a built-in role with no display name
                v = ROLE_TEMPLATES.get(str(mp["newValue"]).strip().strip('"').lower())
                if v and not any(n.startswith("role ") for n in names):
                    names.append(f"role {v}")
                    named_by_props.add("role")
    out: list[str] = []
    for t in resources or []:
        if not isinstance(t, dict):
            continue
        n = t.get("displayName") or t.get("userPrincipalName")
        if not n and str(t.get("type", "")).lower() in named_by_props:
            continue  # named above, from the other target's modifiedProperties
        out.append(n or t.get("id") or "?")
    return tuple(dict.fromkeys(out + names))


def record_to_audit(rec: dict, cisa=True) -> AuditEvent | None:
    """A diagnostic-settings AuditLogs record (or a Graph directoryAudit) -> AuditEvent.
    ``cisa`` as for record_to_signin (AuditEvent.cisa)."""
    if not isinstance(rec, dict):
        return None
    if rec.get("category") and rec["category"] not in AUDIT_CATEGORIES:
        return None
    p = rec.get("properties") if isinstance(rec.get("properties"), dict) else rec
    activity = p.get("activityDisplayName") or rec.get("operationName") or ""
    ts = parse_time(p.get("activityDateTime") or rec.get("time"))
    if not activity or ts is None or not (rec.get("category") or "initiatedBy" in p):
        return None
    by = p.get("initiatedBy") or {}
    user, app = by.get("user") or {}, by.get("app") or {}
    if user.get("userPrincipalName") or user.get("id"):
        actor = (user.get("userPrincipalName") or user.get("id")).lower()
        display, ip = user.get("displayName") or actor, user.get("ipAddress") or ""
    elif app.get("servicePrincipalId"):
        actor = f"sp:{app['servicePrincipalId']}"
        display, ip = app.get("displayName") or actor, ""
    else:
        return None
    targets = _audit_targets(p.get("targetResources"))
    res = p.get("targetResources")
    return AuditEvent(findings=tuple(audit_findings(activity, res)), target_keys=target_keys(res),
                      ts=ts, id=p.get("id") or rec.get("correlationId") or "", activity=activity, actor=actor,
                      actor_display=display, ip=ip or rec.get("callerIpAddress") or "", targets=targets,
                      result=str(p.get("result") or rec.get("resultType") or ""),
                      user_agent=p.get("userAgent") or "",
                      cisa=_cisa.record_ids(_cisa.matcher(cisa), rec, "aad_audit") if cisa else "")


def read_audits(paths: Iterable[str | Path], cisa=True) -> list[AuditEvent]:
    """AuditLogs records from the same Event Hub captures as the sign-ins, de-duplicated on id."""
    return audits_from_records(iter_records(paths), cisa)


def audits_from_records(records: Iterable[dict], cisa=True) -> list[AuditEvent]:
    """AuditLogs events from diagnostic records, de-duplicated on id, in time order."""
    seen: set[str] = set()
    out = []
    cisa = _cisa.matcher(cisa)
    for rec in records:
        a = record_to_audit(rec, cisa)
        if a is None:
            continue
        if a.id:
            if a.id in seen:
                continue
            seen.add(a.id)
        out.append(a)
    out.sort(key=lambda a: (a.ts, a.id))
    return out


# ------------------------------------------------------------------ Azure Key Vault

_CLAIM_OID = ("oid", "http://schemas.microsoft.com/identity/claims/objectidentifier")
_CLAIM_UPN = ("upn", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "unique_name",
              "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name")
_CLAIM_APPID = ("appid", "azp")
_CLAIM_IDTYP = ("idtyp",)
_SIGNATURE_STATUS = {"ok": 200, "success": 200, "succeeded": 200, "created": 201, "accepted": 202, "nocontent": 204,
                     "badrequest": 400, "unauthorized": 401, "forbidden": 403, "notfound": 404,
                     "conflict": 409, "toomanyrequests": 429, "throttled": 429, "internalservererror": 500,
                     "serviceunavailable": 503}
_FIREWALL = ("client address is not authorized", "forbiddenbyfirewall", "not authorized and caller is not a "
             "trusted service", "forbiddenbyconnection", "public network access is disabled")
KV_OBJECT_KINDS = ("secrets", "keys", "certificates")


@dataclass(slots=True)
class KvEvent:
    """One Key Vault data-plane request (AuditEvent, source "kv") or one Key Vault relevant Azure
    Activity Log change (source "activity"), attributed to the identity that made it.

    Never stored: secret values (not in the logs anyway), request URIs and their query strings, key
    material. The object name is kept as logged here; Config.kv_hash_names hashes it when the
    session is aggregated, so aggregates, baselines and reports hold only the hash."""
    ts: float
    id: str                # de-duplication key (Event Hub delivers at least once)
    source: str            # "kv" | "activity"
    op: str                # operationName as logged (activity: lower case, "microsoft.keyvault/vaults/write")
    cls: str               # kv: operation class (config.KV_OP_CLASSES); activity: change kind (keyvault.ACTIVITY_KINDS)
    outcome: str           # ok | denied | firewall | unauth | throttled | notfound | failed
    status: int            # HTTP status (0: not logged)
    vault: str             # vault name, lower case ("hsm:<name>" for a Managed HSM); "" for a parent scope
    sub: str = ""          # subscription id (lower case), from resourceId
    rg: str = ""           # resource group (lower case), from resourceId
    ip: str = ""           # callerIpAddress ("" when the log has none: Event Grid, some Activity records)
    oid: str = ""          # caller object id (claim oid / objectidentifier)
    upn: str = ""          # caller UPN (lower case)
    appid: str = ""        # caller application (client) id
    idtyp: str = ""        # claim idtyp ("app" | "user") when present
    obj_kind: str = ""     # secrets | keys | certificates | ""
    obj: str = ""          # object name (no version)
    version: str = ""      # object version (first 12 characters), "" when the request named none
    client: str = ""       # properties.clientInfo (at most 80 characters)
    # Activity Log only
    target: str = ""       # a grant's principal object id
    target_type: str = ""  # User | ServicePrincipal | Group | ...
    scope: str = ""        # role assignment scope: vault | resource_group | subscription
    detail: tuple = ()     # what changed: ("secrets:get,list", "publicNetworkAccess=Enabled", ...)
    target_entity: str = ""  # the grant's principal as an entraprint entity (keyvault.resolve)
    pending: str = ""        # "<scope kind>|<pending key>": request body not seen yet (_pending_key)
    targets: tuple = ()      # every principal the change names: ((oid, entity, perms or role), ...) (keyvault.resolve)
    # filled in by keyvault.resolve (engine.Records.aggs)
    entity: str = ""
    kind: str = ""
    display: str = ""

    @property
    def objkey(self) -> str:
        """'<vault>/<kind>/<name>' (kind: secrets | keys | certificates), '' when no object."""
        return f"{self.vault}/{self.obj_kind}/{self.obj}" if self.obj else ""


def _ci(d: dict, *names):
    """d[name] for the first of `names` present, matching keys case-insensitively (cheap: exact first)."""
    if not isinstance(d, dict):
        return None
    for n in names:
        if n in d:
            return d[n]
    low = {k.lower(): v for k, v in d.items() if isinstance(k, str)}
    for n in names:
        v = low.get(n.lower())
        if v is not None:
            return v
    return None


def _str(v) -> str:
    if v is None:
        return ""
    if isinstance(v, dict):  # Activity Log REST shape: {"value": ..., "localizedValue": ...}
        v = v.get("value") or v.get("localizedValue") or ""
    return str(v).strip()


def _claims(rec: dict) -> tuple[str, str, str, str]:
    """(oid, upn, appid, idtyp) of a record's identity.claim(s); "" for each claim absent."""
    ident = _ci(rec, "identity")
    if not isinstance(ident, dict):
        return "", "", "", ""
    c = _ci(ident, "claim", "claims")
    if not isinstance(c, dict):
        c = {}
    oid = _str(_ci(c, *_CLAIM_OID)).lower()
    upn = _str(_ci(c, *_CLAIM_UPN)).lower()
    if upn and "@" not in upn:
        upn = ""   # unique_name / name of an app token is not a UPN
    appid = _str(_ci(c, *_CLAIM_APPID)).lower()
    idtyp = _str(_ci(c, *_CLAIM_IDTYP)).lower()
    if not (oid or upn or appid):  # the legacy Activity Log shape names the caller at the top level
        caller = _str(_ci(rec, "caller"))
        if "@" in caller:
            upn = caller.lower()
        elif re.fullmatch(r"[0-9a-fA-F-]{36}", caller):
            oid = caller.lower()
    return oid, upn, appid, idtyp


_RID = re.compile(r"/subscriptions/([^/]+)(?:/resourcegroups/([^/]+))?", re.I)
_MG = re.compile(r"/providers/microsoft\.management/managementgroups/([^/]+)", re.I)
PARENT_SCOPES = ("resource_group", "subscription", "management_group")
ROLE_KINDS = ("role_assignment", "role_removal")


def _rid_parts(rid: str) -> tuple[str, str, str, str]:
    """resourceId -> (subscription, resource group, vault, kind) all lower case; kind is "vault",
    "hsm", "resource_group", "subscription", "management_group" (subscription "mg:<name>") or "".
    A deleted vault (/locations/<region>/deletedVaults/<name>, its purge) names the vault."""
    low = rid.lower()
    m = _RID.search(low)
    sub, rg = (m.group(1) or "", m.group(2) or "") if m else ("", "")
    for marker, kind in (("/providers/microsoft.keyvault/vaults/", "vault"),
                         ("/providers/microsoft.keyvault/managedhsms/", "hsm")):
        i = low.find(marker)
        if i >= 0:
            name = low[i + len(marker):].split("/", 1)[0]
            return sub, rg, (name if kind == "vault" else f"hsm:{name}"), kind
    i = low.find("/providers/microsoft.keyvault/locations/")
    if i >= 0:
        parts = low[i:].split("/")   # ['', 'providers', 'microsoft.keyvault', 'locations', loc, kind, name, ...]
        if len(parts) > 6 and parts[5] in ("deletedvaults", "deletedmanagedhsms") and parts[6]:
            return sub, rg, (parts[6] if parts[5] == "deletedvaults" else f"hsm:{parts[6]}"), \
                "vault" if parts[5] == "deletedvaults" else "hsm"
    if not m:
        g = _MG.search(low)
        if g:
            rest = low[g.end():]
            if not rest.strip("/") or rest.startswith("/providers/microsoft.authorization/"):
                return f"mg:{g.group(1)}", "", "", "management_group"
    if m:
        rest = low[m.end():]
        if not rest.strip("/") or rest.startswith("/providers/microsoft.authorization/"):
            return sub, rg, "", "resource_group" if rg else "subscription"
    return sub, rg, "", ""


def _status(code, signature: str, result_type: str) -> int:
    try:
        n = int(str(code).strip())
        if 100 <= n <= 599:
            return n
    except (TypeError, ValueError):
        pass
    for s in (signature, result_type):
        # "Failed.Conflict", "Succeeded.OK": the last part names the code
        for part in ((s or "").lower(), (s or "").lower().rsplit(".", 1)[-1]):
            part = re.sub(r"[\s_.-]", "", part)
            if part.isdigit() and 100 <= int(part) <= 599:
                return int(part)
            if part in _SIGNATURE_STATUS:
                return _SIGNATURE_STATUS[part]
    return 0


def _outcome(status: int, description: str, result_type: str, op_cls: str) -> str:
    d = (description or "").lower()
    if any(x in d for x in _FIREWALL):
        return "firewall"
    if status == 401 or op_cls == "auth":
        return "unauth"
    if status == 403:
        # refused because the object is disabled ("Operation get is not allowed on a disabled
        # secret"): an availability event (KV-017), not a permission refusal or probing
        return "disabled" if "disabled" in d else "denied"
    if status == 429:
        return "throttled"
    if status == 404:
        return "notfound"
    if 200 <= status < 400:
        return "ok"
    rt = (result_type or "").lower()
    if not status and rt in ("success", "succeeded", ""):
        return "ok"
    return "failed"


def kv_op_class(op: str) -> str:
    """The class of an AuditEvent operationName (config.KV_OP_CLASSES), by suffix when not listed."""
    from .config import KV_OP_CLASSES
    lo = op.lower()
    c = KV_OP_CLASSES.get(lo)
    if c:
        return c
    if lo.endswith("eventgridnotification"):
        return "system"
    for suffix, cls in (("purge", "purge"), ("recover", "recover"), ("backup", "backup"), ("restore", "restore"),
                        ("delete", "delete"), ("listdeleted", "list"), ("listversions", "list"), ("list", "list"),
                        ("getdeleted", "meta"), ("get", "meta"), ("set", "write"), ("update", "write"),
                        ("create", "write"), ("import", "write"), ("decrypt", "crypto"), ("unwrap", "crypto"),
                        ("sign", "crypto"), ("encrypt", "crypto"), ("wrap", "crypto"), ("verify", "crypto")):
        if lo.endswith(suffix):
            return cls
    return "other"


def _kv_object(uri: str) -> tuple[str, str, str]:
    """'https://v.vault.azure.net/secrets/name/version?x' -> ('secrets', 'name', 'version'[:12])."""
    if not uri:
        return "", "", ""
    path = uri.split("://", 1)[-1].split("?", 1)[0].split("#", 1)[0].split("/")
    if len(path) >= 3 and path[1].lower() in KV_OBJECT_KINDS and path[2]:
        return path[1].lower(), path[2], (path[3][:12] if len(path) > 3 else "")
    return "", "", ""


def _kv_time(rec: dict) -> float | None:
    return parse_time(_str(_ci(rec, "time", "TimeGenerated", "eventTimestamp")))


def record_to_kv(rec: dict, stats: dict | None = None) -> KvEvent | None:
    """A Key Vault AuditEvent record or a Key Vault relevant Azure Activity Log record -> KvEvent;
    anything else -> None. A Key Vault context record (Security, ServiceHealth, ResourceHealth,
    Policy: KvContext) is kept in ``stats`` (CONTEXT_KEY) and returns None. Every field is optional; keys are read case-insensitively; status codes
    may be numbers or strings. ``stats`` (a dict) counts what was kept and what was rejected, cheap
    rejects first."""
    if not isinstance(rec, dict):
        return None
    from .config import ACTIVITY_CATEGORIES, KV_CATEGORIES, KV_CONTEXT_CATEGORIES
    cat = kv_category(rec)
    if cat in KV_CATEGORIES:
        return _kv_audit_event(rec, stats)
    if cat in ACTIVITY_CATEGORIES:
        return _activity_event(rec, stats)
    if cat in KV_CONTEXT_CATEGORIES:
        # Defender, Service Health, Resource Health, Policy: Key Vault context, kept in the parse
        # counters (CONTEXT_KEY), never an event of an identity
        c = record_to_kv_context(rec, stats)
        if c is not None:
            add_kv_context(stats, c)
        return None
    if stats is not None and cat in ("alert", "autoscale", "recommendation"):
        stats["activity_rejected_category"] = stats.get("activity_rejected_category", 0) + 1
    return None


_ALERT_OP = "microsoft.security/locations/alerts/"   # a Defender for Cloud alert's Activity Log operations


def _alert_object(rec: dict) -> str:
    """A Microsoft Defender for Cloud alert that is not an Activity Log record: "export" (continuous
    export to Event Hubs: one flat PascalCase object with AlertType and SystemAlertId, no category;
    the shape of the Sentinel SecurityAlert table), "api" (the alerts REST API: type
    Microsoft.Security/Locations/alerts, the alert under properties), else "". Cheap (no key folding)."""
    if ("SystemAlertId" in rec or "systemAlertId" in rec or "systemalertid" in rec) and \
            ("AlertType" in rec or "alertType" in rec or "alerttype" in rec):
        return "export"
    t = rec.get("type") or rec.get("Type")
    if isinstance(t, str) and t.lower() == "microsoft.security/locations/alerts":
        return "api"
    return ""


def kv_category(rec: dict) -> str:
    """The category a record is routed by, lower case. Its ``category``, except:
    * a Defender for Cloud alert of continuous export or the alerts API (no category) is "security";
    * an Activity Log record whose category is "Administrative" but whose properties.eventCategory names
      a context category (Microsoft's Event Hubs mapping table gives the top-level category as "Always
      Administrative" and the real one in properties.eventCategory: learn.microsoft.com/azure/azure-monitor/
      fundamentals/activity-log-schema, "Schema from storage account and event hubs"), or whose
      operation is a Defender alert's (Microsoft.Security/locations/alerts/...), is that category.
    Cheap for every other record (one dict lookup)."""
    from .config import KV_CONTEXT_CATEGORIES
    cat = _str(_ci(rec, "category", "Category")).lower() if isinstance(rec, dict) else ""
    if cat and cat != "administrative":
        return cat
    if not isinstance(rec, dict):
        return cat
    if cat:   # Administrative
        props = rec.get("properties") or rec.get("Properties")
        if isinstance(props, dict):
            ec = _str(props.get("eventCategory") or props.get("EventCategory")).lower()
            if ec in KV_CONTEXT_CATEGORIES:
                return ec
        if _str(_ci(rec, "operationName", "OperationName")).lower().startswith(_ALERT_OP):
            return "security"
        return cat
    return "security" if _alert_object(rec) else cat


def _bump(stats, k: str, n: int = 1) -> None:
    if stats is not None:
        stats[k] = stats.get(k, 0) + n


def _kv_audit_event(rec: dict, stats) -> KvEvent | None:
    rid = _str(_ci(rec, "resourceId", "ResourceId"))
    sub, rg, vault, rkind = _rid_parts(rid)
    if rkind not in ("vault", "hsm"):
        _bump(stats, "kv_rejected_resource")
        return None
    ts = _kv_time(rec)
    if ts is None:
        _bump(stats, "kv_bad_time")
        return None
    op = _str(_ci(rec, "operationName", "OperationName"))
    cls = kv_op_class(op)
    props = _ci(rec, "properties", "Properties")
    props = props if isinstance(props, dict) else {}
    rt = _str(_ci(rec, "resultType", "ResultType"))
    sig = _str(_ci(rec, "resultSignature", "ResultSignature"))
    status = _status(_ci(props, "httpStatusCode"), sig, rt)
    outcome = _outcome(status, _str(_ci(rec, "resultDescription", "ResultDescription")), rt, cls)
    oid, upn, appid, idtyp = _claims(rec)
    okind, name, ver = _kv_object(_str(_ci(props, "id")))
    if not name:  # Authentication records name the object only in the request URI (path kept, query dropped)
        okind, name, ver = _kv_object(_str(_ci(props, "requestUri")))
    ip = _str(_ci(rec, "callerIpAddress", "CallerIPAddress"))
    if ip.count(":") == 1 and "." in ip:  # "1.2.3.4:5678"
        ip = ip.split(":", 1)[0]
    corr = _str(_ci(rec, "correlationId", "CorrelationId"))
    client = _str(_ci(props, "clientInfo"))[:80]
    eid = f"kv|{_str(_ci(rec, 'time'))}|{corr}|{op}|{okind}/{name}/{ver}|{ip}|{oid or appid}"
    _bump(stats, "kv_events")
    return KvEvent(ts=ts, id=eid, source="kv", op=op, cls=cls, outcome=outcome, status=status, vault=vault,
                   sub=sub, rg=rg, ip=ip, oid=oid, upn=upn, appid=appid, idtyp=idtyp, obj_kind=okind, obj=name,
                   version=ver, client=client)


def _json_value(v, limit: int = 65536):
    """requestbody / responseBody: a JSON string (or already an object) -> object, {} when not JSON."""
    if isinstance(v, (dict, list)):
        return v
    if not isinstance(v, str) or not v.strip() or len(v) > limit:
        return {}
    try:
        return json.loads(v)
    except ValueError:
        return {}


def _lower_keys(o, depth: int = 0):
    if depth > 8:
        return o
    if isinstance(o, dict):
        return {str(k).lower(): _lower_keys(v, depth + 1) for k, v in o.items()}
    if isinstance(o, list):
        return [_lower_keys(v, depth + 1) for v in o[:200]]
    return o


def _activity_kind(op: str, rkind: str) -> str | None:
    """Activity Log operationName (lower case) -> change kind, None when not Key Vault relevant."""
    if op.startswith("microsoft.keyvault/"):
        if "/accesspolicies/" in op:
            return "access_policy"
        if "/privateendpointconnection" in op:
            return "private_endpoint"
        if op.endswith("/purge/action") or "deletedvaults/purge" in op:
            return "vault_purge"
        if op in ("microsoft.keyvault/vaults/write", "microsoft.keyvault/managedhsms/write"):
            return "vault_write"
        if op in ("microsoft.keyvault/vaults/delete", "microsoft.keyvault/managedhsms/delete"):
            return "vault_delete"
        if op.startswith(("microsoft.keyvault/vaults/secrets/", "microsoft.keyvault/vaults/keys/")):
            return "object_write"   # a secret or key written through Azure Resource Manager
        return "vault_other"
    if op.startswith("microsoft.authorization/roleassignments/"):
        if rkind in ("vault", "hsm", *PARENT_SCOPES):
            return "role_assignment" if op.endswith("/write") else "role_removal" if op.endswith("/delete") else None
        return None
    if op.startswith("microsoft.insights/diagnosticsettings/") and rkind in ("vault", "hsm"):
        return "diag_delete" if op.endswith("/delete") else "diag_write"
    return None


PENDING_KEY = "_activity_bodies"   # in the parse counters: Start-record request bodies awaiting their result
PENDING_MAX = 5000


def _pending_key(corr: str, op: str, rid: str) -> str:
    """A Start record's request body waits for the result record of the SAME operation: one ARM or
    Bicep deployment gives all its resource operations the deployment's correlation id, so the key
    is the correlation id, the operation and the resource (case-insensitive)."""
    return f"{corr.lower()}|{op.lower()}|{rid.lower()}"


def kv_stats_view(stats: dict | None) -> dict:
    """The parse counters without the parser's working state."""
    return {k: v for k, v in sorted((stats or {}).items()) if not k.startswith("_")}


def kv_activity_relevant(rec: dict) -> bool:
    """An Activity Log record (any result type, Start included) of a change entraprint reads: Key
    Vault resources, role assignments, diagnostic settings of a vault (the Event Hub sink keeps
    these and drops the rest of the subscription's Activity Log)."""
    op = _str(_ci(rec, "operationName", "OperationName")).lower()
    rid = _str(_ci(rec, "resourceId", "ResourceId"))
    if not rid:
        ident = _ci(rec, "identity")
        auth = _ci(ident, "authorization") if isinstance(ident, dict) else None
        rid = _str(_ci(auth, "scope")) if isinstance(auth, dict) else ""
    if not op:
        return False
    rkind = _rid_parts(rid)[3]
    kind = _activity_kind(op, rkind)
    if kind in ROLE_KINDS and rkind in PARENT_SCOPES:
        # a parent-scope role assignment is relevant only with a Key Vault role; when this record
        # carries no body (a result record without responseBody), it is kept: its Start record may
        # name the role
        props = _ci(rec, "properties", "Properties")
        body = _record_body(props if isinstance(props, dict) else {})
        if body:
            return _activity_details(kind, rkind, rid, body, None) is not None
    return kind is not None


def _record_body(props: dict) -> dict:
    """The change's body in one record: requestbody (the Start record), else responseBody (the
    result record carries what was created: a role assignment's principal and role, a vault's full
    properties [unverified: Microsoft's Activity Log schema]); {} when neither is JSON."""
    for names in (("requestbody", "requestBody"), ("responseBody", "responsebody")):
        b = _lower_keys(_json_value(_ci(props, *names)))
        if isinstance(b, dict) and b:
            return b
    return {}


def _activity_details(kind: str, rkind: str, rid: str, body: dict, stats, final: bool = True):
    """(target, target_type, scope, detail) of an Activity Log change from its body; None for a
    parent-scope (resource group, subscription, management group) role assignment or removal whose
    role gives no Key Vault access, or whose role stays unknown (``final``: no body will follow)."""
    target = target_type = scope = ""
    detail: list[str] = []
    if kind in ROLE_KINDS:
        p = body.get("properties") if isinstance(body.get("properties"), dict) else body
        target = _str(p.get("principalid")).lower()
        target_type = _str(p.get("principaltype"))
        role = _str(p.get("roledefinitionid")).rsplit("/", 1)[-1].lower()
        from .config import KV_ROLES
        if rkind in PARENT_SCOPES and role not in KV_ROLES:
            if role:
                _bump(stats, "activity_rejected_role")   # a parent-scope role with no Key Vault access
                return None
            if final:
                _bump(stats, "activity_rejected_unknown_role")   # no body names the role: not kept
                return None
        if role:
            detail.append(f"role={KV_ROLES.get(role, role)}")
        scope = "vault" if rkind in ("vault", "hsm") else rkind
        if kind == "role_removal":
            target = target_type = ""   # a removal grants nothing; its role is kept for the analyst
    elif kind in ("access_policy", "vault_write"):
        p = body.get("properties") if isinstance(body.get("properties"), dict) else {}
        for ap in (p.get("accesspolicies") or [])[:20]:
            if not isinstance(ap, dict):
                continue
            perms = ap.get("permissions") if isinstance(ap.get("permissions"), dict) else {}
            granted = ";".join(f"{k}:{','.join(sorted(str(x).lower() for x in v))}"
                               for k, v in sorted(perms.items()) if isinstance(v, list) and v)
            if not target:
                target = _str(ap.get("objectid")).lower()
            detail.append(f"policy {_str(ap.get('objectid')).lower()}={granted or 'none'}")
        if kind == "access_policy" and "/accesspolicies/remove" in rid.lower():
            detail.append("remove")
        for key, label in (("enablerbacauthorization", "enableRbacAuthorization"),
                           ("publicnetworkaccess", "publicNetworkAccess"),
                           ("enablesoftdelete", "enableSoftDelete"), ("enablepurgeprotection", "enablePurgeProtection"),
                           ("softdeleteretentionindays", "softDeleteRetentionInDays")):
            if key in p:
                detail.append(f"{label}={p[key]}")
        acls = p.get("networkacls") if isinstance(p.get("networkacls"), dict) else {}
        if "defaultaction" in acls:
            detail.append(f"networkAcls.defaultAction={acls['defaultaction']}")
        if "bypass" in acls:
            detail.append(f"networkAcls.bypass={acls['bypass']}")
        rules = [str((r or {}).get("value", "")) for r in (acls.get("iprules") or []) if isinstance(r, dict)]
        if rules:
            detail.append(f"networkAcls.ipRules={','.join(rules[:8])}")
    elif kind == "diag_write":
        logs = body.get("properties", {}).get("logs") if isinstance(body.get("properties"), dict) else None
        if isinstance(logs, list):
            on = sorted({_str(x.get("category") or x.get("categorygroup")) for x in logs
                         if isinstance(x, dict) and str(x.get("enabled")).strip().lower() == "true"})
            off = sorted({_str(x.get("category") or x.get("categorygroup")) for x in logs
                          if isinstance(x, dict) and str(x.get("enabled")).strip().lower() != "true"} - {""})
            detail.append(f"logs={','.join(on) or 'none'}")
            if off:
                detail.append(f"logs_off={','.join(off)}")
        dest = [k for k in ("eventhubauthorizationruleid", "workspaceid", "storageaccountid", "marketplacepartnerid")
                if isinstance(body.get("properties"), dict) and body["properties"].get(k)]
        if dest:
            detail.append(f"destinations={','.join(dest)}")
    if kind in ("diag_write", "diag_delete"):
        name = rid.rstrip("/").rsplit("/", 1)[-1].lower()
        if name:
            detail.insert(0, f"setting={name}")
    return target, target_type, scope, detail


def apply_activity_bodies(events: list, stats: dict | None) -> list:
    """Request bodies of Start records that arrived after their result record (any order of
    records, e.g. Splunk's newest first): fill in the change's details; drop a parent-scope role
    assignment that turns out to give no Key Vault access. Returns the events kept."""
    pend = (stats or {}).get(PENDING_KEY) or {}
    out = []
    for e in events:
        if e.source == "activity" and e.pending:
            rkind, key = e.pending.split("|", 1)
            rid = key.split("|", 2)[2]
            e.pending = ""
            rb = pend.pop(key, None)
            got = _activity_details(e.cls, rkind, rid, _lower_keys(_json_value(rb)) if rb else {}, stats)
            if got is None:   # counted as kept when parsed; not kept after all
                if stats is not None:
                    stats["activity_events"] = stats.get("activity_events", 1) - 1
                continue
            if rb:
                e.target, e.target_type, e.scope, d = got
                e.detail = tuple(d[:12])
        out.append(e)
    return out


def _activity_event(rec: dict, stats) -> KvEvent | None:
    op = _str(_ci(rec, "operationName", "OperationName")).lower()
    if not op:
        _bump(stats, "activity_rejected_operation")
        return None
    rid = _str(_ci(rec, "resourceId", "ResourceId"))
    props = _ci(rec, "properties", "Properties")
    props = props if isinstance(props, dict) else {}
    ident = _ci(rec, "identity")
    auth = _ci(ident, "authorization") if isinstance(ident, dict) else None
    if not rid and isinstance(auth, dict):
        rid = _str(_ci(auth, "scope"))
    sub, rg, vault, rkind = _rid_parts(rid)
    kind = _activity_kind(op, rkind)
    if kind is None:
        _bump(stats, "activity_rejected_operation")
        return None
    rt = _str(_ci(rec, "resultType", "ResultType"))
    corr = _str(_ci(rec, "correlationId", "CorrelationId"))
    if rt.lower() in ("start", "started", "accept", "accepted", "begin", "inprogress"):
        _bump(stats, "activity_intermediate")   # the same change logs Success / Failure later
        # The request body is on the Start record [unverified: Microsoft's Activity Log schema]:
        # keep it, bounded, for the result record with the same correlation id
        rb = _ci(props, "requestbody", "requestBody")
        if rb and corr and stats is not None:
            pend = stats.setdefault(PENDING_KEY, {})
            if len(pend) >= PENDING_MAX:
                pend.pop(next(iter(pend)))
                _bump(stats, "activity_body_evicted")
            pend[_pending_key(corr, op, rid)] = rb
        return None
    ts = _kv_time(rec)
    if ts is None:
        _bump(stats, "activity_bad_time")
        return None
    sig = _str(_ci(rec, "resultSignature", "ResultSignature"))
    status = _status(_ci(props, "statusCode", "httpStatusCode"), sig, rt)
    outcome = "ok" if rt.lower() in ("success", "succeeded") or (200 <= status < 300) else \
        _outcome(status, _str(_ci(props, "statusMessage", "message")), rt, "")
    if outcome == "ok" and rt.lower() in ("failure", "failed"):
        outcome = "failed"
    oid, upn, appid, idtyp = _claims(rec)
    rb = _ci(props, "requestbody", "requestBody")
    if not rb and corr and stats is not None:
        rb = stats.get(PENDING_KEY, {}).pop(_pending_key(corr, op, rid), None)
    body = _lower_keys(_json_value(rb)) if rb else {}
    if not body:   # no Start record (yet): the result record's responseBody [unverified]
        body = _record_body({"responseBody": _ci(props, "responseBody", "responsebody")})
        rb = rb or (body or None)
    # without a body now, the Start record may still come (Splunk returns newest first): a
    # parent-scope role assignment is judged once it has (apply_activity_bodies)
    got = _activity_details(kind, rkind, rid, body, stats, final=bool(body) or not corr)
    if got is None:
        return None
    target, target_type, scope, detail = got
    if vault:   # the vault's region, for Service Health events that name a region: a vault definition's
        # location wins; else the first Activity Log location seen for the vault
        defined = region_norm(body.get("location")) if isinstance(body, dict) and rkind in ("vault", "hsm") else ""
        _note_region(stats, vault, defined or region_norm(_ci(rec, "location", "Location")), override=bool(defined))
    ip = _str(_ci(rec, "callerIpAddress", "CallerIPAddress"))
    eid = f"act|{_str(_ci(rec, 'time'))}|{corr}|{op}|{rid.lower()}|{rt.lower()}"
    _bump(stats, "activity_events")
    ev = KvEvent(ts=ts, id=eid, source="activity", op=op, cls=kind, outcome=outcome, status=status, vault=vault,
                 sub=sub, rg=rg, ip=ip, oid=oid, upn=upn, appid=appid, idtyp=idtyp, target=target,
                 target_type=target_type, scope=scope, detail=tuple(detail[:12]))
    if not rb and corr:
        # its Start record may come later (Splunk returns newest first): apply_activity_bodies
        ev.pending = f"{rkind}|{_pending_key(corr, op, rid)}"
    return ev


# ------------------------------------------------------------------ Key Vault context (Activity Log)
# Microsoft Defender alerts (Security), Service Health, Resource Health and Azure Policy records that
# concern Key Vault. They are context, never activity of an identity: they join no session, add no
# signal and never make a session anomalous (kvreport.py shows them, explains a vault's silence with
# a health event and reports recovery-control policy findings). Kept in the parse counters under
# CONTEXT_KEY (bounded, de-duplicated), so every path that carries kv_stats (engine.Records, the CLI,
# collected datasets, enrich.Context) carries them too.
CONTEXT_KEY = "_kv_context"
REGIONS_KEY = "_kv_regions"     # vault -> Azure region (normalised "australiaeast"), from records that name it
CONTEXT_MAX = 2500             # all kinds together (the sum of CONTEXT_KIND_MAX)
# each kind is capped on its own, so a flood of one (policy evaluations, alerts) never pushes out the
# health events that explain a silence at the end of the run; health and Defender keep the newest
CONTEXT_KIND_MAX = {"defender": 500, "service_health": 500, "resource_health": 500, "policy": 1000}
_CONTEXT_N = "_kv_context_n"   # kind -> records kept (working state, beside CONTEXT_KEY)
REGIONS_MAX = 20000
CONTEXT_KINDS = ("defender", "service_health", "resource_health", "policy")
_HEALTH_BAD = ("unavailable", "degraded", "down")
_HEALTH_RESOLVED = ("resolved", "complete", "completed", "mitigated", "closed", "rca")
# Service Health incidentType (or eventType) of an outage: advisories (ActionRequired, Informational,
# Security, HealthAdvisory, SecurityAdvisory) never explain a silence; Maintenance only inside a known
# impact window (impactStartTime and impactMitigationTime)
_HEALTH_INCIDENT = ("incident", "serviceissue")
_HEALTH_MAINTENANCE = ("maintenance", "plannedmaintenance")
# Key Vault named as a service: "Key Vault", "KeyVault" (the tokens the entraprint_kv macro selects)
_KEYVAULT_NAMED = re.compile(r"(?<![a-z0-9])key\s*vaults?(?![a-z0-9])", re.I)
# a Service Health incident about latency or performance only: it cannot explain zero requests
_HEALTH_LATENCY = re.compile(r"latenc|slow|performance", re.I)
_HEALTH_OUTAGE = re.compile(r"unavailab|outage|fail|error|connectivity|unable|timeout|time out|down\b|"
                            r"inaccessib|unreachab|availability", re.I)
# a policy definition about recovery controls (KV-026): soft delete, purge or deletion protection,
# matched on the definition only (its name, display name or id), never on the assignment's name
_RECOVERY_POLICY = re.compile(r"soft[\s_-]*delete|purge[\s_-]*protection|deletion[\s_-]*protection|recoverable", re.I)
# built-in definition ids: "Key vaults should have soft delete enabled", "Key vaults should have
# deletion protection enabled" [unverified against the current built-in list]
_RECOVERY_POLICY_IDS = ("1e66c121-a66a-4b1f-9b83-0fd99bf0fc2d", "0b60c0b2-2dc2-4e1c-b5c9-abbed971de53")
_DEFENDER_CLOSED = ("resolved", "dismissed")
# A Defender for Cloud alert about Key Vault: Microsoft documents every Defender for Key Vault alert type
# with the KV_ prefix (KV_SuspiciousIPAccess, KV_TORAccess ...: learn.microsoft.com/azure/defender-for-cloud/
# alerts-azure-key-vault, which warns that recent alerts may be undocumented, so any KV_ type counts); the
# Activity Log record of an alert names the attacked resource's type in properties.attackedResourceType
# ("Key Vault" for these, by analogy with the documented "Kubernetes Service") and has no alertType
_KV_ALERT_PREFIX = "kv_"
_KV_RESOURCE_TYPES = ("keyvault", "keyvaults", "microsoft.keyvault/vaults", "azurekeyvault")
_VAULT_NAME = re.compile(r"[a-z0-9-]{3,24}")   # a vault name (Key Vault naming rules): 3-24 letters, digits, hyphens
_DEFENDER_STATUS = "_kv_defender_status"        # alert id -> (ts, status) of the newest dismiss / resolve record
_DEFENDER_STATUS_MAX = 5000
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TEXT_MAX = 300


@dataclass(slots=True)
class KvContext:
    """One Key Vault context record of the Azure Activity Log (kind: defender | service_health |
    resource_health | policy)."""
    ts: float
    id: str
    kind: str
    op: str = ""             # operationName, lower case
    vault: str = ""          # the vault it concerns ("" for a regional Service Health event)
    sub: str = ""
    rg: str = ""
    regions: tuple = ()      # normalised Azure regions ("australiaeast"): the vault's, or those a health event names
    title: str = ""          # alertDisplayName / health title / policy definition
    status: str = ""         # health: current status or stage; defender: resultType (Active, Resolved); policy: complianceState
    previous: str = ""       # Resource Health previousHealthStatus
    severity: str = ""       # Defender severity, Activity Log level otherwise
    text: str = ""           # description / communication / details (bounded)
    alert_type: str = ""     # Defender alertType
    compromised: str = ""    # Defender compromisedEntity
    ips: tuple = ()          # Defender: attacker / client IPs named by the alert [unverified field names]
    principals: tuple = ()   # Defender: principals (UPN, object id) named by the alert [unverified field names]
    policy: str = ""         # policy definition name / display name
    assignment: str = ""     # policy assignment (its last path segment)
    recovery: bool = False   # policy about soft delete / purge protection / retention (KV-026)
    tracking: str = ""       # Service Health trackingId
    updated: float = 0.0     # defender: time of the newest dismiss / resolve record applied to the alert
    text_only: bool = False  # defender: Key Vault named only in the alert's title or description (no vault
                             # resource, type or KV_ alert type): no vault, never linked to sessions
    start: float = 0.0       # health: impactStartTime when given, else ts; defender: when the alert was raised
    end: float = 0.0         # health: impactMitigationTime when given [unverified], else 0 (open)
    itype: str = ""          # Service Health incidentType (or eventType): Incident, Maintenance, ActionRequired ...
    impact_known: bool = False   # Service Health: impactStartTime given

    @property
    def bad(self) -> bool:
        """A health record that reports Key Vault degraded or unavailable (not a recovery)."""
        st = self.status.lower()
        if self.kind == "resource_health":
            return any(x in st for x in _HEALTH_BAD)
        if self.kind == "service_health":
            if any(x in st for x in _HEALTH_RESOLVED):
                return False
            it = re.sub(r"[\s_-]", "", self.itype.lower())
            if it in _HEALTH_INCIDENT:
                return True
            # planned maintenance: only with its impact window (health_for checks the window)
            return it in _HEALTH_MAINTENANCE and self.impact_known and bool(self.end)
        return False

    @property
    def resolved(self) -> bool:
        """A Service Health record that closes its trackingId (stage Resolved, Mitigated, RCA ...)."""
        return self.kind == "service_health" and any(x in self.status.lower() for x in _HEALTH_RESOLVED)

    @property
    def latency_only(self) -> bool:
        """A Service Health incident about latency or performance only (no availability terms): it
        cannot explain a vault with zero requests."""
        s = f"{self.title} {self.text}"
        return self.kind == "service_health" and bool(_HEALTH_LATENCY.search(s)) and not _HEALTH_OUTAGE.search(s)

    @property
    def dismissed(self) -> bool:
        """A Defender alert dismissed (a false positive): listed, never linked to sessions."""
        return self.kind == "defender" and "dismiss" in self.status.lower()

    @property
    def closed(self) -> bool:
        """A Defender alert resolved or dismissed."""
        return self.kind == "defender" and any(x in self.status.lower() for x in _DEFENDER_CLOSED)

    @property
    def recovered(self) -> bool:
        """A Resource Health record of a vault that is available again after being degraded or unavailable."""
        return (self.kind == "resource_health" and not self.bad
                and any(x in self.previous.lower() for x in _HEALTH_BAD))

    def to_dict(self) -> dict:
        d = {"kind": self.kind, "ts": self.ts, "op": self.op, "vault": self.vault, "subscription": self.sub,
             "resource_group": self.rg, "regions": list(self.regions), "title": self.title, "status": self.status,
             "severity": self.severity, "text": self.text}
        if self.kind == "defender":
            d.update(alert_type=self.alert_type, compromised=self.compromised, ips=list(self.ips),
                     principals=list(self.principals), closed=self.closed, start=self.start)
            if getattr(self, "text_only", False):
                d["text_only"] = True
        elif self.kind == "policy":
            d.update(policy=self.policy, assignment=self.assignment, recovery=self.recovery)
        else:
            d.update(previous=self.previous, tracking=self.tracking, start=self.start, end=self.end or None,
                     bad=self.bad, recovered=self.recovered)
            if self.kind == "service_health":
                d.update(incident_type=self.itype, latency_only=self.latency_only)
        return d


def region_norm(s) -> str:
    """'Australia East' -> 'australiaeast'; '' for none or 'global'."""
    r = re.sub(r"[\s_-]", "", _str(s).lower())
    return "" if r in ("", "global") else r


def _props_of(rec: dict) -> dict:
    """properties as a dict: a dict, or a JSON string (some exports serialise it)."""
    p = _ci(rec, "properties", "Properties")
    if isinstance(p, str):
        p = _json_value(p)
    return p if isinstance(p, dict) else {}


def _as_obj(v):
    """A nested value that may be a JSON string (impactedServices, extendedProperties, policies)."""
    return _json_value(v) if isinstance(v, str) else v


def _note_region(stats, vault: str, region: str, override: bool = False) -> None:
    """Remember a vault's region: the first one seen, unless ``override`` (a vault definition's location)."""
    if stats is None or not vault or not region:
        return
    regs = stats.setdefault(REGIONS_KEY, {})
    if vault in regs:
        if override:
            regs[vault] = region
    elif len(regs) < REGIONS_MAX:
        regs[vault] = region


def kv_regions(stats: dict | None) -> dict:
    """vault -> region known from the run's records (Activity Log location, a vault definition's location)."""
    return dict((stats or {}).get(REGIONS_KEY) or {})


def _ctx_vault(rec: dict, props: dict) -> tuple[str, str, str, str, str]:
    """(sub, rg, vault, rkind, rid) of a context record: the resourceId, else properties.resourceId."""
    rid = _str(_ci(rec, "resourceId", "ResourceId")) or _str(_ci(props, "resourceId", "resourceUri"))
    sub, rg, vault, rkind = _rid_parts(rid)
    return sub, rg, vault, rkind, rid


def _vault_named(s: str) -> str:
    """A vault named by a Defender compromisedEntity: a vault resource id or a vault URL, else ''."""
    low = (s or "").strip().lower()
    if "/providers/microsoft.keyvault/" in low:
        return _rid_parts(low)[2]
    m = re.match(r"(?:https?://)?([a-z0-9-]{3,24})\.(?:vault\.azure\.net|managedhsm\.azure\.net)", low)
    if m:
        return m.group(1) if ".vault." in low else f"hsm:{m.group(1)}"
    return ""


def ip_norm(s) -> str:
    """An IPv4 or IPv6 address in one form (IPv6 compressed, lower case), '' when it is not one."""
    try:
        return ipaddress.ip_address(_str(s).strip("[]")).compressed
    except ValueError:
        return ""


_IPV6_CAND = re.compile(r"[0-9a-f]*:[0-9a-f:.]*[0-9a-f]", re.I)


def _resolve_refs(items) -> list:
    """An alert's Entities with their {"$ref": id} back-references resolved (continuous export,
    SecurityAlert: each entity is written once with a "$id", later mentions are {"$ref": id})."""
    items = items if isinstance(items, list) else []
    by_id = {}
    for e in items:
        if isinstance(e, dict) and "$id" in e:
            by_id[str(e["$id"])] = e
    out = []
    for e in items[:200]:
        if isinstance(e, dict) and "$ref" in e and len(e) == 1:
            e = by_id.get(str(e["$ref"]))
        if isinstance(e, dict) and e not in out:
            out.append(e)
    return out


def _defender_entities(props: dict, ents=None) -> tuple[tuple, tuple]:
    """(IPs, principals) a Defender alert names. Microsoft documents that a Key Vault alert carries the
    Object ID and the User Principal Name or IP address of the caller (learn.microsoft.com/azure/
    defender-for-cloud/defender-for-key-vault-introduction), not the field names: [unverified] they are
    read by key name from the alert's properties and its extendedProperties, and from its entities
    (the documented entity shapes: type "ip" with Address, type "account" with Name + UPNSuffix and
    AadUserId: learn.microsoft.com/azure/sentinel/entities-reference). IPv4 and IPv6, in ip_norm's form."""
    ips: list[str] = []
    who: list[str] = []

    def add_ip(v) -> None:
        s = _str(v)
        for m in _IPV4.findall(s) + _IPV6_CAND.findall(s):
            n = ip_norm(m)
            if n and n not in ips:
                ips.append(n)

    def add_who(v) -> None:
        s = _str(v).lower()
        if s and len(s) <= 256 and s not in who and (("@" in s and " " not in s)
                                                    or re.fullmatch(r"[0-9a-f-]{36}", s)):
            who.append(s)

    def scan(d: dict) -> None:
        for k, v in d.items():
            if not isinstance(k, str) or isinstance(v, (dict, list)):
                continue
            kl = re.sub(r"[\s_.-]", "", k.lower())
            if "ipaddress" in kl or kl.endswith(("ip", "ips", "ipaddr")):   # "Client IP address", attackerIp
                add_ip(v)
            elif any(x in kl for x in ("upn", "userprincipalname", "principalname", "objectid", "aaduserid",
                                       "principalid", "username", "user", "account")):
                add_who(v)

    scan(props)
    ext = _as_obj(_ci(props, "extendedProperties", "ExtendedProperties"))
    if isinstance(ext, dict):
        scan(ext)
    if ents is None:
        ents = _as_obj(_ci(props, "entities", "Entities"))
    for e in _resolve_refs(ents):
        typ = _str(_ci(e, "type", "Type")).lower()
        if typ == "ip":
            add_ip(_ci(e, "address", "Address"))
        elif typ == "account":
            name, suffix = _str(_ci(e, "name", "Name")), _str(_ci(e, "upnSuffix", "UPNSuffix"))
            if name and suffix:
                add_who(f"{name}@{suffix}")
            add_who(_ci(e, "aadUserId", "AadUserId"))
            add_who(_ci(e, "objectId", "ObjectId", "objectGuid", "ObjectGuid"))
    return tuple(ips[:8]), tuple(who[:8])


def _defender_body(rec: dict, props: dict) -> tuple[dict, str]:
    """(the alert's fields, shape) of a Defender for Cloud alert record. Shapes:
    * "activity": an Activity Log Security record (learn.microsoft.com/azure/defender-for-cloud/
      alerts-schemas, Azure Activity Log tab): the alert's fields are in properties (through Event Hubs
      flat or under properties.eventProperties: activity-log-schema's mapping table says nested, its
      example flat [unverified for alerts]; both are merged here); the display name is in
      eventName (properties.eventName through Event Hubs), the description in description
      (resultDescription through Event Hubs);
    * "export": continuous export (one flat PascalCase object, as the SecurityAlert table);
    * "api": the alerts REST API (the alert under properties)."""
    kind = _alert_object(rec)
    if kind == "export":
        return rec, kind
    if kind == "api":
        return props, kind
    ep = _as_obj(_ci(props, "eventProperties", "EventProperties"))
    if isinstance(ep, dict) and ep:
        return {**props, **ep}, "activity"
    return props, "activity"


def _alert_id(rec: dict, a: dict, props: dict) -> str:
    """An alert's id (lower case), the same on all its records: systemAlertId (export, API), else the last
    segment of an .../alerts/<id> resource id (the Activity Log's resourceId is the alert's own), else
    operationId / correlationId (both the alert id in the Activity Log: alerts-schemas), else ''."""
    aid = _str(_ci(a, "systemAlertId", "SystemAlertId", "alertId", "AlertId"))
    if not aid:
        for r in (_str(_ci(rec, "resourceId", "ResourceId")), _str(_ci(rec, "id"))):
            low = r.lower()
            i = low.find("/alerts/")
            if i >= 0 and "/providers/microsoft.security/" in low:
                aid = r[i + 8:].split("/", 1)[0]
                break
    if not aid:
        aid = _str(_ci(props, "operationId")) or _str(_ci(rec, "operationId", "correlationId", "CorrelationId"))
    return aid.lower()


def _health_services(props: dict) -> tuple[bool, list[str]]:
    """(Key Vault named, regions) of a Service Health record: properties.service / region, and
    properties.impactedServices (a JSON string: [{"ServiceName", "ImpactedRegions": [{"RegionName"}]}],
    [unverified] shape)."""
    names = [_str(_ci(props, "service", "serviceName"))]
    regions = [region_norm(r) for r in re.split(r"[,;]", _str(_ci(props, "region", "regionName")))]
    imp = _as_obj(_ci(props, "impactedServices", "ImpactedServices"))
    kv_regions_: list[str] = []
    for s in imp if isinstance(imp, list) else ():
        if not isinstance(s, dict):
            continue
        n = _str(_ci(s, "ServiceName", "serviceName", "name"))
        names.append(n)
        if _KEYVAULT_NAMED.search(n):
            for r in _ci(s, "ImpactedRegions", "impactedRegions") or []:
                if isinstance(r, dict):
                    kv_regions_.append(region_norm(_ci(r, "RegionName", "regionName", "name")))
                else:
                    kv_regions_.append(region_norm(r))
    title = _str(_ci(props, "title", "defaultLanguageTitle"))
    named = any(_KEYVAULT_NAMED.search(n) for n in names if n) or bool(_KEYVAULT_NAMED.search(title))
    regs = [r for r in kv_regions_ + regions if r]
    return named, list(dict.fromkeys(regs))


def kv_context_kind(rec: dict) -> str | None:
    """The context kind of an Activity Log record by its category, None when it is not one."""
    from .config import KV_CONTEXT_CATEGORIES
    cat = kv_category(rec)
    if cat not in KV_CONTEXT_CATEGORIES:
        return None
    return {"security": "defender", "servicehealth": "service_health", "resourcehealth": "resource_health",
            "policy": "policy"}[cat]


def record_to_kv_context(rec: dict, stats: dict | None = None) -> KvContext | None:
    """A Security, ServiceHealth, ResourceHealth or Policy record that concerns Key Vault -> KvContext;
    anything else -> None, counted (``context_rejected_<kind>``). Keys are read case-insensitively,
    properties may be a dict or a JSON string, the time is ``time`` / ``eventTimestamp``."""
    if not isinstance(rec, dict):
        return None
    kind = kv_context_kind(rec)
    if kind is None:
        return None
    props = _props_of(rec)
    op = _str(_ci(rec, "operationName", "OperationName")).lower()
    sub, rg, vault, rkind, rid = _ctx_vault(rec, props)
    loc = region_norm(_ci(rec, "location", "Location"))
    rt = _str(_ci(rec, "resultType", "ResultType"))
    level = _str(_ci(rec, "level", "Level"))
    c = KvContext(ts=0.0, id="", kind=kind, op=op, sub=sub, rg=rg, severity=level)
    ts_alt = None
    if kind == "defender":
        alert = _defender_context(rec, props, c, op, rid, rt, level, stats)
        if alert is None:
            return None
        ts_alt = alert or None
    elif kind == "resource_health":
        rtype = _str(_ci(props, "resourceType", "ResourceType")).lower()
        if rkind not in ("vault", "hsm") and not (rtype.startswith("microsoft.keyvault/") and vault):
            _bump(stats, "context_rejected_resource_health")
            return None
        c.vault = vault
        c.title = _str(_ci(props, "title"))[:200]
        c.status = _str(_ci(props, "currentHealthStatus", "availabilityState")) or rt
        c.previous = _str(_ci(props, "previousHealthStatus"))
        c.text = _str(_ci(props, "details", "summary", "cause"))[:_TEXT_MAX]
    elif kind == "service_health":
        named, regs = _health_services(props)
        if not named:
            _bump(stats, "context_rejected_service_health")
            return None
        c.regions = tuple(regs[:16])
        c.title = _str(_ci(props, "title", "defaultLanguageTitle"))[:200]
        c.status = _str(_ci(props, "stage", "status")) or rt
        c.text = _str(_ci(props, "communication", "defaultLanguageContent"))[:_TEXT_MAX]
        c.tracking = _str(_ci(props, "trackingId", "TrackingId"))[:64]
        c.itype = _str(_ci(props, "incidentType", "IncidentType", "eventType", "EventType"))[:40]
        c.start = parse_time(_str(_ci(props, "impactStartTime"))) or 0.0
        c.impact_known = bool(c.start)
        c.end = parse_time(_str(_ci(props, "impactMitigationTime"))) or 0.0
    else:   # policy
        rtype = _str(_ci(props, "resourceType")).lower()
        if rkind not in ("vault", "hsm") and not (rtype.startswith("microsoft.keyvault/") and vault):
            _bump(stats, "context_rejected_policy")
            return None
        defs, assigns = [], []
        pol = _as_obj(_ci(props, "policies", "Policies"))   # [{policyDefinitionName, ...}] [unverified]
        for p in pol if isinstance(pol, list) else ():
            if isinstance(p, dict):
                defs.append(_str(_ci(p, "policyDefinitionDisplayName", "policyDefinitionName",
                                     "policyDefinitionReferenceId")))
                assigns.append(_str(_ci(p, "policyAssignmentName", "policyAssignmentId")))
        name = _str(_ci(props, "policyDefinitionDisplayName", "policyDefinitionName")) or next((d for d in defs if d), "")
        if not name:
            name = _str(_ci(props, "policyDefinitionId")).rstrip("/").rsplit("/", 1)[-1]
        state = _str(_ci(props, "complianceState", "ComplianceState"))
        if not state:   # an audit or deny evaluation is logged for a non-compliant resource [unverified]
            state = "NonCompliant" if op.endswith(("/audit/action", "/deny/action", "/auditifnotexists/action")) else ""
        if state.lower().replace(" ", "").replace("-", "") != "noncompliant":
            _bump(stats, "context_policy_compliant")
            return None
        c.vault = vault
        c.policy = name[:200]
        c.title = name[:200]
        c.status = "NonCompliant"
        c.assignment = (_str(_ci(props, "policyAssignmentId", "policyAssignmentName"))
                        or next((x for x in assigns if x), "")).rstrip("/").rsplit("/", 1)[-1][:120]
        def_ids = [_str(_ci(props, "policyDefinitionId", "policyDefinitionName")).lower()]
        def_ids += [_str(_ci(p, "policyDefinitionName", "policyDefinitionId")).lower()
                    for p in (pol if isinstance(pol, list) else ()) if isinstance(p, dict)]
        c.recovery = bool(_RECOVERY_POLICY.search(" ".join([name, *defs]))
                          or any(i.rstrip("/").rsplit("/", 1)[-1] in _RECOVERY_POLICY_IDS for i in def_ids if i))
        c.text = (("deny: " if op.endswith("/deny/action") else "") + ", ".join(d for d in defs if d and d != name))[:_TEXT_MAX]
    ts = _kv_time(rec) or ts_alt
    if ts is None:
        _bump(stats, "context_bad_time")
        return None
    c.ts = ts
    c.start = c.start or ts
    if c.vault and not c.regions and loc and kind != "defender":
        # (a Defender alert's location is Microsoft.Security/locations/<loc>: Defender's, not the vault's)
        c.regions = (loc,)
    if c.vault and loc and kind == "resource_health":
        # a vault's region comes from its own resource's records (Administrative, Resource Health), never
        # from a Defender alert's location (Microsoft.Security/locations/...) or a policy evaluation
        _note_region(stats, c.vault, loc)
    corr = _str(_ci(rec, "correlationId", "CorrelationId"))
    if kind == "defender":
        # one alert's records (activate, resolve, dismiss; continuous export's updates) are one entry,
        # keyed on the alert id alone (the newest status is kept)
        c.start = c.start or ts
        if c.id:
            return c
    if kind == "policy":
        # repeated evaluations of one definition on one vault are one entry (the newest is kept)
        c.id = f"ctx|policy|{c.vault}|{rid.lower()}|{c.policy.lower()}|{c.assignment.lower()}"
        return c
    c.id = f"ctx|{kind}|{_str(_ci(rec, 'time', 'eventTimestamp'))}|{corr}|{op}|{rid.lower()}|{c.title}|{c.status}"
    return c


def _defender_context(rec: dict, props: dict, c: KvContext, op: str, rid: str, rt: str, level: str,
                      stats) -> float | None:
    """Fill ``c`` from a Defender for Cloud alert about Key Vault (any shape: _defender_body); None when
    the record is not one (counted ``context_rejected_defender``), or when it is a dismiss / resolve
    record, which names only the alert id: its status is applied to the alert's entry (now or when the
    alert comes: _defender_status). Else returns the alert's time when the record has no ``time``
    (export, API), or 0.0.
    A Key Vault alert is one with a KV_ alert type, or an attacked resource type of Key Vault, or a vault
    resource id (the record's resourceId in older samples, AzureResourceId, resourceIdentifiers, an
    azure-resource entity, a vault URL or resource id as compromisedEntity), or, when it names no other
    resource type, a display name or description that names Key Vault. The vault is the one a resource
    id names, else compromisedEntity as a bare vault name (the documented Activity Log record:
    "the name of the compromised resource"); never the alert's own resource id
    (Microsoft.Security/locations/<loc>/alerts/<id>). An alert that is Key Vault only by its text is
    ``text_only``: no vault here (kvreport.vault_by_name takes compromisedEntity when it is a vault of
    the run or baseline) and no session links. A dismiss / resolve record is only ever a status, even
    when it carries the alert's properties."""
    a, shape = _defender_body(rec, props)
    aid = _alert_id(rec, a, props)
    verb = op[len(_ALERT_OP):].split("/", 1)[0] if op.startswith(_ALERT_OP) else ""
    atype = _str(_ci(a, "alertType", "AlertType"))
    comp = _str(_ci(a, "compromisedEntity", "CompromisedEntity"))
    title = (_str(_ci(a, "alertDisplayName", "AlertDisplayName", "displayName", "DisplayName", "eventName",
                      "alertName", "AlertName", "title"))
             or _str(_ci(rec, "eventName", "EventName")))
    text = (_str(_ci(a, "description", "Description"))
            or _str(_ci(rec, "description", "resultDescription", "ResultDescription")))
    attacked = re.sub(r"[\s_-]", "", _str(_ci(a, "attackedResourceType", "AttackedResourceType", "resourceType",
                                             "ResourceType")).lower())
    ents = _resolve_refs(_as_obj(_ci(a, "entities", "Entities")))
    rids = [rid, _str(_ci(a, "azureResourceId", "AzureResourceId", "resourceId", "ResourceId"))]
    rids += [_str(_ci(r, "azureResourceId", "AzureResourceId")) for r in
             (_as_obj(_ci(a, "resourceIdentifiers", "ResourceIdentifiers")) or []) if isinstance(r, dict)]
    rids += [_str(_ci(e, "resourceId", "ResourceId")) for e in ents
             if _str(_ci(e, "type", "Type")).lower() == "azure-resource"]
    vrid, vault = "", ""
    for r in rids:
        if r:
            p = _rid_parts(r)
            if p[3] in ("vault", "hsm"):
                vrid, vault = r, p[2]
                break
    named = _vault_named(comp)
    kv_type = atype.lower().startswith(_KV_ALERT_PREFIX)
    kv_res = attacked in _KV_RESOURCE_TYPES or attacked.startswith("microsoft.keyvault/")
    other_res = bool(attacked) and not kv_res
    kv_text = not other_res and not atype and bool(_KEYVAULT_NAMED.search(title) or _KEYVAULT_NAMED.search(text))
    is_kv = bool(vault or named or kv_type or kv_res or kv_text)
    if verb in ("dismiss", "resolve") and aid and stats is not None:
        # a dismiss / resolve record names the alert by id only [community-reported operations]; it is
        # never an alert of its own, even when it carries the alert's properties: only its status is used
        st = "Dismissed" if verb == "dismiss" else "Resolved"
        ts = _kv_time(rec)
        if ts is not None:
            _defender_status(stats, f"ctx|defender|{aid}", ts, st)
            _bump(stats, "context_defender_status")
            return None
    if not is_kv:
        _bump(stats, "context_rejected_defender")
        return None
    # Key Vault named only in the text (a Resource Manager alert about key vaults, a VM alert whose
    # description mentions one): compromisedEntity is then not a vault, and the alert links no session
    c.text_only = not (vault or named or kv_type or kv_res)
    if not vault and not named and not c.text_only and _VAULT_NAME.fullmatch(comp.lower()):
        named = comp.lower()   # the documented record: compromisedEntity is the vault's name
    c.vault = vault or named
    if vrid:
        p = _rid_parts(vrid)
        c.sub, c.rg = p[0], p[1]
    if not c.sub:
        c.sub = _str(_ci(rec, "subscriptionId", "SubscriptionId")).lower()
    if not c.rg:
        c.rg = _str(_ci(rec, "resourceGroupName", "ResourceGroupName")).lower()
    c.title = title[:200]
    c.alert_type, c.compromised = atype[:120], comp[:200]
    c.severity = _str(_ci(a, "severity", "Severity")) or level
    c.status = rt or _str(_ci(a, "status", "Status")) or _str(_ci(rec, "status", "Status"))
    if not c.status or c.status.lower() in ("succeeded", "success", "updated"):
        c.status = {"resolve": "Resolved", "dismiss": "Dismissed", "activate": "Active"}.get(verb, c.status)
    c.start = parse_time(_str(_ci(a, "startTimeUtc", "StartTimeUtc", "startTime", "StartTime"))) or 0.0
    c.end = parse_time(_str(_ci(a, "endTimeUtc", "EndTimeUtc", "endTime", "EndTime"))) or 0.0
    c.text = text[:_TEXT_MAX]
    c.ips, c.principals = _defender_entities(a, ents)
    if comp and "@" in comp and comp.lower() not in c.principals:
        c.principals = (comp.lower(), *c.principals)[:8]
    if aid:
        c.id = f"ctx|defender|{aid}"
    if shape != "activity" or _kv_time(rec) is None:
        return parse_time(_str(_ci(a, "timeGeneratedUtc", "TimeGeneratedUtc", "TimeGenerated", "timeGenerated",
                                   "startTimeUtc", "StartTimeUtc"))) or 0.0
    return 0.0


def _defender_status(stats: dict, cid: str, ts: float, status: str) -> None:
    """A dismiss / resolve record of alert ``cid``: kept (newest per alert) and applied to the alert's entry
    when it is kept, now or later (_ctx_insert, merge_kv_stats). The ids of alerts not kept yet are
    bounded (_DEFENDER_STATUS_MAX: the oldest are dropped); a kept alert always takes its status."""
    pend = stats.setdefault(_DEFENDER_STATUS, {})
    old = pend.get(cid)
    cur = (stats.get(CONTEXT_KEY) or {}).get(cid)
    if old is None and cur is None and len(pend) >= _DEFENDER_STATUS_MAX:
        # full: the oldest tenth of the pending ids of alerts not kept (yet) make room (amortised)
        kept = stats.get(CONTEXT_KEY) or {}
        old_ids = sorted((v[0], k) for k, v in pend.items() if k not in kept)
        if not old_ids:
            return
        for _, k in old_ids[:max(1, _DEFENDER_STATUS_MAX // 10)]:
            del pend[k]
    if old is None or ts > old[0]:
        pend[cid] = (ts, status)
    if cur is not None:   # a kept alert takes it whatever the cap
        stats[CONTEXT_KEY][cid] = _with_status(stats, cur)


def _with_status(stats: dict, c: KvContext) -> KvContext:
    """``c`` with the newest dismiss / resolve status of its alert when that is newer than ``c``."""
    p = (stats.get(_DEFENDER_STATUS) or {}).get(c.id)
    if p is None or p[0] < c.ts or p[0] <= (getattr(c, "updated", 0.0) or 0.0):
        return c
    return replace(c, status=p[1], updated=p[0])


def _ctx_insert(stats: dict, c: KvContext) -> str:
    """Keep one context record: 'new', 'dup' (already kept; a newer record of the same alert or policy
    result replaces it), 'dropped' (over its kind's cap) or 'evicted' (kept, older ones of its kind
    dropped: the count is added to ``context_dropped``)."""
    keep = stats.setdefault(CONTEXT_KEY, {})
    n = stats.setdefault(_CONTEXT_N, {})
    old = keep.get(c.id)
    if c.kind == "defender":
        c = _with_status(stats, c)
    if old is not None:
        if c.ts > old.ts:   # the newest status of an alert / the newest evaluation of a policy result
            if c.kind == "defender":
                c.start = min(c.start or c.ts, old.start or old.ts)
                upd = getattr(old, "updated", 0.0) or 0.0
                if upd > max(c.ts, getattr(c, "updated", 0.0) or 0.0):   # a newer dismiss / resolve applied
                    c = replace(c, status=old.status, updated=upd)
            keep[c.id] = c
        return "dup"
    cap = CONTEXT_KIND_MAX.get(c.kind, 500)
    got = "new"
    if n.get(c.kind, 0) >= cap:
        if c.kind == "policy":
            _bump(stats, "context_dropped")
            return "dropped"
        # health and Defender keep the newest: evict the oldest tenth of the kind (amortised)
        mine = sorted((x for x in keep.values() if x.kind == c.kind), key=lambda x: (x.ts, x.id))
        if c.ts <= mine[0].ts:
            _bump(stats, "context_dropped")
            return "dropped"
        out = mine[:max(1, cap // 10)]
        for x in out:
            del keep[x.id]
        n[c.kind] -= len(out)
        _bump(stats, "context_dropped", len(out))
        got = "evicted"
    keep[c.id] = c
    n[c.kind] = n.get(c.kind, 0) + 1
    return got


def add_kv_context(stats: dict | None, c: KvContext) -> bool:
    """Keep a context record in the parse counters (de-duplicated, each kind capped: CONTEXT_KIND_MAX;
    over the cap, health and Defender records evict the oldest of their kind, policy results are
    dropped; either way counted as ``context_dropped``). Returns whether it was new."""
    if stats is None:
        return False
    got = _ctx_insert(stats, c)
    if got == "dup":
        _bump(stats, "context_duplicates")
        return False
    if got == "dropped":
        return False
    _bump(stats, "context_events")
    _bump(stats, f"context_{c.kind}")
    return True


def kv_context(stats: dict | None) -> list:
    """The run's Key Vault context records (KvContext), in time order."""
    return sorted(((stats or {}).get(CONTEXT_KEY) or {}).values(), key=lambda c: (c.ts, c.id))


def kv_context_relevant(rec: dict) -> bool:
    """A Security, ServiceHealth, ResourceHealth or Policy record entraprint keeps (the Event Hub sink), and
    every dismiss / resolve record of a Defender alert (it names the alert by id only: whether the alert is
    a Key Vault one is known only when the alert's own record is read)."""
    if record_to_kv_context(rec, None) is not None:
        return True
    op = _str(_ci(rec, "operationName", "OperationName")).lower()
    return op.startswith(_ALERT_OP) and op[len(_ALERT_OP):].split("/", 1)[0] in ("dismiss", "resolve")


def merge_kv_stats(dst: dict, src: dict) -> dict:
    """Fold one set of parse counters into another (counts add; each vault's last request and region,
    and the context records, merge)."""
    for cid, (ts, st) in sorted(((src or {}).get(_DEFENDER_STATUS) or {}).items(), key=lambda x: x[1][0]):
        _defender_status(dst, cid, ts, st)   # before the alerts, which _ctx_insert updates
    for k, v in (src or {}).items():
        if isinstance(v, bool):
            continue
        if isinstance(v, int):
            dst[k] = dst.get(k, 0) + v
        elif k == LAST_KEY:
            last = dst.setdefault(k, {})
            for vault, t in v.items():
                last[vault] = max(last.get(vault, 0.0), t)
        elif k == REGIONS_KEY:
            regs = dst.setdefault(k, {})
            for vault, r in v.items():
                if vault in regs or len(regs) < REGIONS_MAX:
                    regs[vault] = r
        elif k == CONTEXT_KEY:   # the counts that go with them are added as ints above
            for c in sorted(v.values(), key=lambda x: (x.ts, x.id)):
                _ctx_insert(dst, c)   # over a kind's cap: counted as context_dropped
    return dst


LAST_KEY = "_kv_last"   # in the parse counters: vault -> its newest data-plane request, kept or over the cap


def note_last(stats: dict | None, ev: KvEvent) -> None:
    """Remember a vault's newest data-plane request, BEFORE the cap (Config.kv_max_events) drops it: a
    capped busy vault must not look silent (kvreport, kv_silence). Bounded by the vaults."""
    if stats is None or ev.source != "kv" or not ev.vault or ev.cls == "system":
        return
    last = stats.setdefault(LAST_KEY, {})
    if ev.ts > last.get(ev.vault, 0.0) and (ev.vault in last or len(last) < 20000):
        last[ev.vault] = ev.ts


def read_kv(paths: Iterable[str | Path], stats: dict | None = None, max_requests: int | None = None) -> list[KvEvent]:
    """Key Vault AuditEvent and Activity Log records from the same captures, de-duplicated, in time order."""
    return kv_from_records(iter_records(paths), stats, max_requests)


def kv_from_records(records: Iterable[dict], stats: dict | None = None, max_requests: int | None = None) -> list[KvEvent]:
    """``max_requests`` (Config.kv_max_events): data-plane requests kept at most, the rest counted in
    stats["kv_dropped"] (Activity Log changes are few and always kept), as engine.Records does."""
    stats = {} if stats is None else stats
    seen: set[str] = set()
    out = []
    n = 0
    for rec in records:
        k = record_to_kv(rec, stats)
        if k is None:
            continue
        if k.id in seen:
            _bump(stats, "kv_duplicates")
            continue
        note_last(stats, k)
        if k.source == "kv" and max_requests is not None and n >= max_requests:
            _bump(stats, "kv_dropped")   # over the cap: counted, not kept
            continue
        seen.add(k.id)
        n += k.source == "kv"
        out.append(k)
    out = apply_activity_bodies(out, stats)
    out.sort(key=lambda e: (e.ts, e.id))
    return out


# ------------------------------------------------------------------ Azure Storage
# Storage resource logs (StorageRead / StorageWrite / StorageDelete of the blob, file, queue and table
# services) and the Storage relevant Azure Activity Log (docs/Azure-Storage-EventHub-Schema.md). A data-plane
# request is parsed into a compact StEvent and folded at once into its caller's bucket (storage.StRun):
# storage logs are 10-1000x the sign-in volume, so no record and no StEvent of the data plane is kept. The
# few Activity Log changes are kept as StEvents (source "activity").

_ST_TOKEN_KEY = re.compile(r"key([12])\(([0-9a-f]{8,})", re.I)
_ST_TOKEN_SAS = re.compile(r"sassignature\(([0-9a-f]{8,})", re.I)
_ST_HOST = re.compile(r"^(?:https?://)?([a-z0-9]{3,24})(?:-secondary)?\.(blob|file|queue|table|dfs|web)\.core\.", re.I)
_ST_SERVICE_SEG = {"blobservices": "blob", "fileservices": "file", "queueservices": "queue", "tableservices": "table"}
ST_AUTH_TYPES = ("oauth", "sas", "accountkey", "anonymous", "kerberos", "delegationsas", "localuser", "other")
ST_EXECUTABLE = (".exe", ".dll", ".js", ".hta", ".iso", ".zip", ".lnk", ".msi", ".ps1", ".vbs", ".scr", ".bat",
                 ".cmd", ".img", ".jar")


@dataclass(slots=True)
class StEvent:
    """One Azure Storage data-plane request (source "st") or one Storage relevant Azure Activity Log
    change (source "activity"). Never stored: request URLs and their query strings (only flags read
    from them), SAS signatures and token hashes beyond their first 8 hex characters, object contents."""
    ts: float
    id: str                # de-duplication key (correlationId; Event Hub delivers at least once)
    source: str            # "st" | "activity"
    op: str                # operationName (st: as logged; activity: lower case)
    cls: str               # st: operation class (config.ST_OP_CLASSES); activity: change kind (storage.CHANGE_KINDS)
    outcome: str           # ok | denied | network | notfound | conflict | range | throttled | failed
    status: int
    account: str           # storage account name, lower case ("" for a parent scope)
    service: str = ""      # blob | file | queue | table
    sub: str = ""
    rg: str = ""
    container: str = ""    # container / share / queue / table ("" for an account-level request)
    obj: str = ""          # blob / file path inside the container ("" when none)
    ip: str = ""           # callerIpAddress without its port
    auth: str = ""         # normalised identity.type: oauth | sas | accountkey | anonymous | kerberos | ...
    key: str = ""          # account key slot ("key1" / "key2") from identity.tokenHash
    token: str = ""        # first 8 hex characters of the signing key's hash (account key, key-signed SAS)
    sas: str = ""          # first 8 hex characters of the SAS signature hash (one per SAS issued)
    oid: str = ""          # OAuth requester.objectId (activity: the caller's object id claim)
    upn: str = ""
    appid: str = ""
    tenant: str = ""
    idtyp: str = ""        # activity: idtyp claim
    sid: str = ""          # Kerberos requester.smbPrimarySID (8-hex hash, never the SID)
    delegated: str = ""    # identity.delegatedResource: the acting resource's provider type (lower case)
    ua: str = ""           # userAgentHeader (at most 120 characters)
    bytes_in: int = 0      # requestBodySize
    bytes_out: int = 0     # responseBodySize (bytes returned, not the object's size)
    flags: str = ""        # from the URL: "s" snapshot / version addressed, "d" delegation SAS (skoid)
    skoid: str = ""        # user delegation SAS: the delegating principal's object id (uri skoid)
    peer: str = ""         # copy: the other account (from sourceUri / destinationUri / copyDestinationArmId)
    peer_dir: str = ""     # "out" (this account is the copy's source) | "in"
    protocol: str = ""
    # Activity Log only
    scope: str = ""        # account | resource_group | subscription | management_group | container | service
    detail: tuple = ()     # what changed: ("allowBlobPublicAccess=True", "publicAccess=Container", ...)
    target: str = ""       # a role grant's principal object id
    target_type: str = ""
    pending: str = ""      # "<scope>|<pending key>": request body not seen yet
    # filled in by storage.resolve
    target_entity: str = ""
    entity: str = ""
    kind: str = ""
    display: str = ""


def st_time(rec: dict) -> float | None:
    """time / TimeGenerated / eventTimestamp; the classic '2018/11/08 21:09:36.6900118' form too."""
    s = _str(_ci(rec, "time", "TimeGenerated", "eventTimestamp"))
    t = parse_time(s)
    if t is None and "/" in s[:10]:
        t = parse_time(s[:10].replace("/", "-") + "T" + s[11:].strip() if len(s) > 11 else s.replace("/", "-"))
    return t


def st_rid_parts(rid: str) -> tuple[str, str, str, str, str]:
    """resourceId -> (subscription, resource group, account, service, rest after the account), lower case.
    The account and service are found by name, not position (Microsoft's own sample has a typo'd path)."""
    low = (rid or "").lower()
    m = _RID.search(low)
    sub, rg = (m.group(1) or "", m.group(2) or "") if m else ("", "")
    i = low.find("/providers/microsoft.storage/storageaccounts/")
    if i < 0:
        return sub, rg, "", "", ""
    rest = low[i + len("/providers/microsoft.storage/storageaccounts/"):]
    acct, _, rest = rest.partition("/")
    svc = ""
    for seg in rest.split("/")[:2]:
        if seg in _ST_SERVICE_SEG:
            svc = _ST_SERVICE_SEG[seg]
            break
    return sub, rg, acct, svc, rest


def st_auth(t) -> str:
    """identity.type normalised: 'SAS Key' / 'SAS' -> sas, 'Account Key' -> accountkey, ..."""
    a = re.sub(r"[\s_-]", "", _str(t).lower())
    if a in ("saskey", "sas"):
        return "sas"
    if a in ("accountkey", "sharedkey", "key"):
        return "accountkey"
    if a in ("anonymous", "anonymouspreflight"):
        return "anonymous"
    if a in ("oauth", "bearer", "aad", "entra"):
        return "oauth"
    if a in ("kerberos", "delegationsas", "localuser"):
        return a
    return a[:20] or "other"


def st_ip(v) -> str:
    """callerIpAddress without its port: "a.b.c.d:port", "[v6]:port", a bare v4 or v6 address; an
    IPv4-mapped IPv6 address ("::ffff:a.b.c.d") becomes its IPv4 address. Anything unparsable is kept
    as given (without a port when one is obvious)."""
    ip = _str(v).strip()
    if ip.startswith("["):   # [v6]:port
        ip = ip[1:].split("]", 1)[0]
    elif ip.count(":") == 1:   # v4:port
        ip = ip.split(":", 1)[0]
    if ":" in ip:
        try:
            a = ipaddress.ip_address(ip.split("%", 1)[0])
        except ValueError:
            # "2001:db8::1:443": an unbracketed v6 address with a port cannot be split reliably; a v4-mapped
            # one with a port ("::ffff:1.2.3.4:443") can
            m = re.match(r"^(.*?)(?::\d{1,5})?$", ip)
            try:
                a = ipaddress.ip_address(m.group(1)) if m else None
            except ValueError:
                a = None
            if a is None:
                return ip
        if a.version == 6 and a.ipv4_mapped is not None:
            return str(a.ipv4_mapped)
        return str(a)
    return ip


def _st_status(code) -> int:
    """statusCode as an int: 403, "403", 403.0, " 403 "; 0 for "Unknown" (SMB) or anything else."""
    if isinstance(code, bool):
        return 0
    if isinstance(code, int):
        return code
    if isinstance(code, float):
        return int(code) if code == code and abs(code) < 1e6 else 0
    t = _str(code).strip()
    try:
        return int(t) if t.lstrip("-").isdigit() else int(float(t)) if t and abs(float(t)) < 1e6 else 0
    except ValueError:
        return 0


def st_outcome(status: int, text: str, metric: str) -> str:
    t = (text or "").lower()
    m = (metric or "").lower()
    if "throttl" in t or "serverbusy" in t or "throttl" in m or "serverbusy" in m or status in (429, 503):
        return "throttled"
    if t in ("authorizationfailure",) or "networkerror" in m or "networkerror" in t:
        return "network"   # a network rule refused the request [unconfirmed code]
    if status in (401, 403) or "authoriz" in t or "authenticat" in t or "authoriz" in m or "authenticat" in m \
            or "insufficientaccountpermissions" in t or "noauthenticationinformation" in t:
        return "denied"
    if status == 404 or t.endswith("notfound"):
        return "notfound"
    if status == 409:
        return "conflict"
    if status == 416:
        return "range"
    if 100 <= status < 400:
        return "ok"
    if not status and (m.startswith("success") or t in ("success", "anonymoussuccess", "sassuccess")):
        return "ok"   # statusCode "Unknown" or 0 (SMB): the normalised outcome decides
    return "failed"


def _st_host_account(url: str) -> str:
    m = _ST_HOST.match((url or "").strip())
    if m:
        return m.group(1).lower()
    if "/providers/microsoft.storage/storageaccounts/" in (url or "").lower():
        return st_rid_parts(url)[2]
    return ""


def _st_object(key: str, account: str) -> tuple[str, str]:
    """properties.objectKey '/account/container/blob/path' (leading slash optional) -> (container, path)."""
    parts = (key or "").strip("/").split("/", 2)
    if parts and parts[0].lower() == account:
        parts = parts[1:]
    elif len(parts) > 2:   # an objectKey without the account (not documented): keep it as is
        parts = (key or "").strip("/").split("/", 1)
    cont = parts[0] if parts else ""
    return cont[:128], ("/".join(parts[1:]) if len(parts) > 1 else "")[:1024]


def st_category(rec: dict) -> str:
    """'storage' (a storage resource log record), 'activity' (a Storage relevant Activity Log change),
    'context' (a Defender for Storage alert, a storage health or policy record, a malware scan result)
    or '' for anything else. Cheap: one category lookup for most records."""
    if not isinstance(rec, dict):
        return ""
    from .config import ACTIVITY_CATEGORIES, KV_CONTEXT_CATEGORIES, ST_CATEGORIES
    cat = _str(_ci(rec, "category", "Category")).lower()
    if cat in ST_CATEGORIES:
        return "storage"
    if not cat:
        if _malware_result(rec):
            return "context"
        return "context" if _alert_object(rec) and st_context_relevant(rec) else ""
    real = kv_category(rec)
    if real in KV_CONTEXT_CATEGORIES:
        return "context" if st_context_relevant(rec) else ""
    if cat in ACTIVITY_CATEGORIES and st_activity_relevant(rec):
        return "activity"
    return ""


def _low(d) -> dict:
    """A dict's string keys lower-cased ({} for anything else)."""
    if not isinstance(d, dict):
        return {}
    return {k.lower() if isinstance(k, str) else k: v for k, v in d.items()}


def record_to_st(rec: dict, stats: dict | None = None, categories=None, services=None) -> StEvent | None:
    """A StorageRead / StorageWrite / StorageDelete record -> StEvent (source "st"); None (counted in
    ``stats``) for anything else, or a category / service the configuration leaves out. Every field is
    optional except time, resourceId (or properties.accountName) and operationName; keys are read
    case-insensitively where cheap; numbers may be strings."""
    R = _low(rec)   # each dict's keys lower-cased once (a missing optional key costs one lookup)
    cat = _str(R.get("category")).lower()
    if categories is not None and cat not in categories:
        _bump(stats, "st_skipped_category")
        return None
    rid = _str(R.get("resourceid"))
    sub, rg, acct, svc, _rest = st_rid_parts(rid)
    props = R.get("properties")
    if isinstance(props, str):
        props = _json_value(props)
    P = _low(props)
    ident = R.get("identity")
    I = _low(ident)
    IP = _low(I.get("properties"))   # Microsoft's sample nests metricResponseType / objectKey here too
    acct = acct or _str(P.get("accountname")).lower()
    if not acct:
        _bump(stats, "st_rejected_resource")
        return None
    ts = st_time(rec)
    if ts is None:
        _bump(stats, "st_bad_time")
        return None
    st = _str(P.get("servicetype")).lower()
    svc = {"files": "file", "blob": "blob", "file": "file", "queue": "queue", "table": "table"}.get(st, svc or st)
    if services is not None and svc and svc not in services:
        _bump(stats, "st_skipped_service")
        return None
    op = _str(R.get("operationname"))
    from .storage import op_class
    cls = op_class(op)
    status = _st_status(R.get("statuscode"))
    text = _str(R.get("statustext"))
    metric = _str(P.get("metricresponsetype")) or _str(IP.get("metricresponsetype"))
    outcome = st_outcome(status, text, metric)
    okey = _str(P.get("objectkey")) or _str(IP.get("objectkey"))
    cont, obj = _st_object(okey, acct)
    ip = st_ip(R.get("calleripaddress"))
    auth = st_auth(I.get("type"))
    th = _str(I.get("tokenhash"))
    key = token = sas = ""
    if th and auth != "oauth":
        k = _ST_TOKEN_KEY.search(th)
        s = _ST_TOKEN_SAS.search(th)
        if k:   # the signing key (an account key, or the key a service / account SAS is signed with)
            key, token = f"key{k.group(1)}", k.group(2)[:8].lower()
        if s:   # the SAS itself: an attribute of the credential, not its identity (storage.caller_key)
            sas = s.group(1)[:8].lower()
    Q = _low(I.get("requester"))
    oid = _str(Q.get("objectid") or Q.get("oid")).lower()
    upn = _str(Q.get("upn") or Q.get("uniquename")).lower()
    if upn and "@" not in upn:
        upn = ""
    appid = _str(Q.get("appid")).lower()
    tenant = _str(Q.get("tenantid")).lower()
    sid = _str(Q.get("smbprimarysid"))
    if sid:
        sid = hashlib.blake2b(sid.encode(), digest_size=4).hexdigest()
    if not token and auth not in ("oauth", "anonymous", "accountkey", "sas"):
        un = _str(Q.get("username"))   # SFTP local user [unverified]
        if un:
            token = hashlib.blake2b(un.lower().encode(), digest_size=4).hexdigest()
    dr = I.get("delegatedresource")
    delegated = ""
    if isinstance(dr, dict):
        drid = _str(_ci(dr, "resourceId", "ResourceId")).lower()
        i = drid.rfind("/providers/")
        if i >= 0:
            delegated = "/".join(drid[i + 11:].split("/")[:2])
    ua = _str(P.get("useragentheader")).strip().strip('"')[:120]
    url = _str(P.get("url") or P.get("requesturl")) or _str(R.get("uri"))
    q = url.split("?", 1)[1].lower() if "?" in url else ""
    flags, skoid = "", ""
    if "snapshot=" in q or "versionid=" in q or "deletetype=permanent" in q:
        flags += "s"
    m = re.search(r"(?:^|&)skoid=([0-9a-f-]{36})", q)
    if m:
        skoid, flags = m.group(1), flags + "d"
    if not (cont or obj) and url:   # an account-level objectKey: the URL's path names the container
        path = url.split("://", 1)[-1].split("?", 1)[0].split("/")
        if len(path) > 1 and path[1]:
            cont = path[1][:128]
    peer = peer_dir = ""
    dst = _str(P.get("destinationuri") or P.get("copydestinationarmid"))
    src = _str(P.get("sourceuri") or P.get("copysource"))
    if dst:
        peer, peer_dir = _st_host_account(dst), "out"
    elif src:
        peer, peer_dir = _st_host_account(src), "in"
    elif cls == "copy" and op.lower().endswith("source"):
        peer_dir = "out"
    if peer == acct:
        peer = ""
    corr = _str(R.get("correlationid"))
    eid = corr or f"{_str(R.get('time'))}|{op}|{okey}|{ip}|{_str(P.get('clientrequestid'))}"
    _bump(stats, "st_events")
    return StEvent(ts=ts, id=f"{eid}|{op}" if corr else eid, source="st", op=op, cls=cls, outcome=outcome,
                   status=status, account=acct, service=svc, sub=sub, rg=rg, container=cont, obj=obj, ip=ip,
                   auth=auth, key=key, token=token, sas=sas, oid=oid, upn=upn, appid=appid, tenant=tenant, sid=sid,
                   delegated=delegated, ua=ua, bytes_in=_int(P.get("requestbodysize")),
                   bytes_out=_int(P.get("responsebodysize")), flags=flags, skoid=skoid, peer=peer,
                   peer_dir=peer_dir, protocol=_str(R.get("protocol")).upper()[:8])


# --- Storage relevant Activity Log (control plane)

def st_change_kind(op: str, rest: str, acct: str, rkind: str) -> str | None:
    """Activity Log operationName (lower case) -> storage change kind (storage.CHANGE_KINDS), None when not
    Storage relevant. ``rest``: the resource id after the account; ``rkind``: _rid_parts' parent-scope kind."""
    if op.startswith("microsoft.storage/storageaccounts/"):
        o = op[len("microsoft.storage/storageaccounts/"):]
        table = (("listkeys/action", "list_keys"), ("regeneratekey/action", "regenerate_key"),
                 ("listaccountsas/action", "sas_issued"), ("listservicesas/action", "sas_issued"),
                 ("revokeuserdelegationkeys/action", "udk_revoked"), ("failover/action", "failover"),
                 ("restoreblobranges/action", "restore"), ("blobservices/generateuserdelegationkey/action", "udk_issued"),
                 ("blobservices/containers/immutabilitypolicies/delete", "immutability_removed"),
                 ("blobservices/containers/clearlegalhold/action", "legal_hold_cleared"),
                 ("blobservices/containers/immutabilitypolicies/", "immutability"),
                 ("blobservices/containers/setlegalhold/action", "immutability"),
                 ("blobservices/containers/write", "container_write"), ("blobservices/containers/delete", "container_delete"),
                 ("fileservices/shares/delete", "container_delete"), ("fileservices/shares/write", "container_write"),
                 ("blobservices/write", "service_write"), ("fileservices/write", "service_write"),
                 ("queueservices/write", "service_write"), ("tableservices/write", "service_write"),
                 ("managementpolicies/", "lifecycle"), ("inventorypolicies/", "inventory"),
                 ("objectreplicationpolicies/delete", "replication_removed"),
                 ("objectreplicationpolicies/", "replication"), ("localusers/", "local_user"),
                 ("encryptionscopes/", "encryption"), ("privateendpointconnection", "private_endpoint"),
                 ("delete", "account_delete"), ("write", "account_write"))
        for suffix, kind in table:
            if o == suffix or (suffix.endswith("/") and o.startswith(suffix)) or \
                    (suffix == "privateendpointconnection" and suffix in o):
                return kind
        return "account_other"
    if op.startswith("microsoft.insights/diagnosticsettings/") and acct:
        return "diag_delete" if op.endswith("/delete") else "diag_write"
    if op.startswith("microsoft.authorization/roleassignments/") and (acct or rkind in PARENT_SCOPES):
        return "role_assignment" if op.endswith("/write") else "role_removal" if op.endswith("/delete") else None
    if op.startswith("microsoft.authorization/locks/") and op.endswith("/delete") and acct:
        return "lock_removed"
    if op.startswith("microsoft.security/") and acct and ("defenderforstoragesettings" in op or "advancedthreatprotection" in op):
        return "defender_settings"
    return None


def _st_rid(rec: dict) -> str:
    rid = _str(_ci(rec, "resourceId", "ResourceId"))
    if not rid:
        ident = _ci(rec, "identity")
        auth = _ci(ident, "authorization") if isinstance(ident, dict) else None
        rid = _str(_ci(auth, "scope")) if isinstance(auth, dict) else ""
    return rid


def _st_role(body: dict) -> tuple[str, str, str]:
    p = body.get("properties") if isinstance(body.get("properties"), dict) else body
    return (_str(p.get("principalid")).lower(), _str(p.get("principaltype")),
            _str(p.get("roledefinitionid")).rsplit("/", 1)[-1].lower())


def st_activity_relevant(rec: dict) -> bool:
    """A Storage relevant Activity Log record (any result type, Start included): Microsoft.Storage operations,
    diagnostic settings, role assignments and lock removals on a storage account, Defender for Storage
    settings, and parent-scope role assignments with a role that reaches storage data (config.ST_ROLES; a
    parent-scope record without a body is kept: its Start record may name the role)."""
    op = _str(_ci(rec, "operationName", "OperationName")).lower()
    if not op:
        return False
    rid = _st_rid(rec)
    acct = st_rid_parts(rid)[2]
    rkind = _rid_parts(rid)[3] if not acct else ""
    kind = st_change_kind(op, "", acct, rkind)
    if kind in ROLE_KINDS and not acct:
        from .config import ST_GENERIC_ROLES, ST_ROLES
        props = _ci(rec, "properties", "Properties")
        body = _record_body(props if isinstance(props, dict) else {})
        if body:
            r = _st_role(body)[2]
            return r in ST_ROLES and r not in ST_GENERIC_ROLES
        return True   # no body: its Start record may name a storage role (record_to_st_change decides)
    return kind is not None


def _st_bool(v) -> str:
    return str(v).strip().lower() if isinstance(v, (bool, str, int)) else ""


def st_change_details(kind: str, rid: str, body: dict, stats=None) -> tuple:
    """(target, target_type, role, detail) of a storage change from its body (a JSON object, keys lower
    case). Property changes hide in account / service writes as fields of the body: a PATCH carries only
    the changed ones."""
    target = target_type = role = ""
    detail: list[str] = []
    b = body if isinstance(body, dict) else {}
    p = b.get("properties") if isinstance(b.get("properties"), dict) else b
    if kind in ROLE_KINDS:
        target, target_type, role = _st_role(b)
        from .config import ST_ROLES
        if role:
            detail.append(f"role={ST_ROLES.get(role, role)}")
        if kind == "role_removal":
            target = target_type = ""
    elif kind == "account_write":
        for key, label in (("allowblobpublicaccess", "allowBlobPublicAccess"), ("allowsharedkeyaccess", "allowSharedKeyAccess"),
                           ("allowcrosstenantreplication", "allowCrossTenantReplication"),
                           ("publicnetworkaccess", "publicNetworkAccess"), ("minimumtlsversion", "minimumTlsVersion"),
                           ("supportshttpstrafficonly", "supportsHttpsTrafficOnly"), ("issftpenabled", "isSftpEnabled"),
                           ("islocaluserenabled", "isLocalUserEnabled"), ("allowedcopyscope", "allowedCopyScope"),
                           ("defaulttooauthauthentication", "defaultToOAuthAuthentication")):
            if key in p:
                detail.append(f"{label}={p[key]}")
        acls = p.get("networkacls") if isinstance(p.get("networkacls"), dict) else {}
        if "defaultaction" in acls:
            detail.append(f"networkAcls.defaultAction={acls['defaultaction']}")
        if "bypass" in acls:
            detail.append(f"networkAcls.bypass={acls['bypass']}")
        rules = [str((r or {}).get("value", "")) for r in (acls.get("iprules") or []) if isinstance(r, dict)]
        if rules:
            detail.append(f"networkAcls.ipRules={','.join(rules[:8])}")
        if acls.get("resourceaccessrules"):
            detail.append("networkAcls.resourceAccessRules=added")
        enc = p.get("encryption") if isinstance(p.get("encryption"), dict) else {}
        if enc.get("keysource"):
            detail.append(f"encryption.keySource={enc['keysource']}")
        kvp = enc.get("keyvaultproperties") if isinstance(enc.get("keyvaultproperties"), dict) else {}
        if kvp.get("keyvaulturi"):
            detail.append(f"encryption.keyVaultUri={_str(kvp['keyvaulturi'])[:120]}")
    elif kind == "service_write":
        for key, label in (("deleteretentionpolicy", "deleteRetentionPolicy"),
                           ("containerdeleteretentionpolicy", "containerDeleteRetentionPolicy"),
                           ("sharedeleteretentionpolicy", "shareDeleteRetentionPolicy"),
                           ("changefeed", "changeFeed"), ("restorepolicy", "restorePolicy")):
            v = p.get(key)
            if isinstance(v, dict) and "enabled" in v:
                detail.append(f"{label}.enabled={v['enabled']}")
        if "isversioningenabled" in p:
            detail.append(f"isVersioningEnabled={p['isversioningenabled']}")
        sw = p.get("staticwebsite") if isinstance(p.get("staticwebsite"), dict) else {}
        if "enabled" in sw:
            detail.append(f"staticWebsite.enabled={sw['enabled']}")
    elif kind == "container_write":
        if "publicaccess" in p:
            detail.append(f"publicAccess={p['publicaccess']}")
    elif kind == "lifecycle":
        pol = p.get("policy") if isinstance(p.get("policy"), dict) else {}
        days = []
        wide, scoped, snap = [], [], []   # base blobs of the whole account, of some prefixes; snapshots / versions
        archive = 0
        rules = [r for r in (pol.get("rules") or [])[:50] if isinstance(r, dict)]
        for r in rules:
            if str(r.get("enabled", True)).strip().lower() == "false":
                continue
            dfn = r.get("definition") if isinstance(r.get("definition"), dict) else {}
            acts = dfn.get("actions") if isinstance(dfn.get("actions"), dict) else {}
            flt = dfn.get("filters") if isinstance(dfn.get("filters"), dict) else {}
            prefixed = bool([x for x in (flt.get("prefixmatch") or []) if str(x).strip("/")]) or \
                bool(flt.get("blobindexmatch"))
            for tname, tgt in acts.items():
                if not isinstance(tgt, dict):
                    continue
                d = tgt.get("delete")
                if isinstance(d, dict):
                    for k, v in d.items():
                        if k.startswith("days") and _float(v) is not None:
                            days.append(_float(v))
                            (snap if tname in ("snapshot", "version") else scoped if prefixed else wide).append(_float(v))
                if isinstance(tgt.get("tiertoarchive"), dict):
                    archive += 1
        if days:
            detail.append(f"delete_after_days={min(days):g}")
        for label, xs in (("delete_wide_days", wide), ("delete_prefix_days", scoped), ("delete_snapshot_days", snap)):
            if xs:
                detail.append(f"{label}={min(xs):g}")
        if archive:
            detail.append(f"tier_to_archive_rules={archive}")
        if rules:
            # the policy as a whole (rules and their filters), to tell a re-applied policy from a changed one
            detail.append("policy=" + hashlib.blake2b(json.dumps(rules, sort_keys=True, default=str).encode(),
                                                      digest_size=4).hexdigest())
    elif kind == "replication":
        for key, label in (("sourceaccount", "sourceAccount"), ("destinationaccount", "destinationAccount")):
            v = _str(p.get(key))
            if v:
                detail.append(f"{label}={(_st_host_account(v) or v.rsplit('/', 1)[-1]).lower()}")
                if "/subscriptions/" in v.lower():
                    detail.append(f"{label}.subscription={st_rid_parts(v)[0]}")
    elif kind == "local_user":
        for key, label in (("hassshpassword", "hasSshPassword"), ("hassshkey", "hasSshKey"),
                           ("hassharedkey", "hasSharedKey")):
            if key in p:
                detail.append(f"{label}={p[key]}")
        scopes = [f"{_str((s or {}).get('resourcename'))}:{_str((s or {}).get('permissions'))}"
                  for s in (p.get("permissionscopes") or [])[:4] if isinstance(s, dict)]
        if scopes:
            detail.append(f"permissionScopes={','.join(scopes)}")
    elif kind == "encryption":
        if p.get("source"):
            detail.append(f"source={p['source']}")
        kvp = p.get("keyvaultproperties") if isinstance(p.get("keyvaultproperties"), dict) else {}
        if kvp.get("keyuri"):
            detail.append(f"keyUri={_str(kvp['keyuri'])[:120]}")
    elif kind == "diag_write":
        logs = p.get("logs")
        if isinstance(logs, list):
            on = sorted({_str(x.get("category") or x.get("categorygroup")) for x in logs
                         if isinstance(x, dict) and str(x.get("enabled")).strip().lower() == "true"} - {""})
            off = sorted({_str(x.get("category") or x.get("categorygroup")) for x in logs
                          if isinstance(x, dict) and str(x.get("enabled")).strip().lower() != "true"} - {""})
            detail.append(f"logs={','.join(on) or 'none'}")
            if off:
                detail.append(f"logs_off={','.join(off)}")
        for key, label in (("workspaceid", "workspace"), ("eventhubauthorizationruleid", "eventhub"),
                           ("storageaccountid", "storage"), ("marketplacepartnerid", "partner")):
            v = _str(p.get(key))
            if v:
                detail.append(f"destination.{label}={v.rstrip('/').rsplit('/', 1)[-1].lower()[:64]}")
    elif kind == "regenerate_key":
        if b.get("keyname"):
            detail.append(f"keyName={b['keyname']}")
    elif kind == "sas_issued":
        for key in ("signedpermission", "signedexpiry", "signedservices", "signedresourcetypes"):
            if key in b:
                detail.append(f"{key}={_str(b[key])[:40]}")
    if kind in ("diag_write", "diag_delete"):
        name = rid.rstrip("/").rsplit("/", 1)[-1].lower()
        if name:
            detail.insert(0, f"setting={name}")
    return target, target_type, role, detail


_ST_PENDING = "_st_activity_bodies"


def record_to_st_change(rec: dict, stats: dict | None = None) -> StEvent | None:
    """A Storage relevant Activity Log record -> StEvent (source "activity"). The Start record's request
    body is held (bounded) for its result record, as for Key Vault (parser._pending_key); a result record
    read before its Start record is marked ``pending`` (apply_st_bodies). A parent-scope role assignment
    whose role gives no storage access is dropped (``st_activity_rejected_role``)."""
    op = _str(_ci(rec, "operationName", "OperationName")).lower()
    rid = _st_rid(rec)
    sub, rg, acct, svc, rest = st_rid_parts(rid)
    rkind = ""
    if not acct:
        sub, rg, _v, rkind = _rid_parts(rid)
    kind = st_change_kind(op, rest, acct, rkind) if op else None
    if kind is None:
        _bump(stats, "st_activity_rejected_operation")
        return None
    props = _props_of(rec)
    rt = _str(_ci(rec, "resultType", "ResultType"))
    corr = _str(_ci(rec, "correlationId", "CorrelationId"))
    start = rt.lower() in ("start", "started", "accept", "accepted", "begin", "inprogress")
    if start and kind == "list_keys":
        # listKeys may be logged as its Start record only (Azure-Storage-EventHub-Schema.md 11.1): the Start
        # record is the event; its result record, when there is one, is the same event (one id per call)
        pass
    elif start:
        _bump(stats, "st_activity_intermediate")
        rb = _ci(props, "requestbody", "requestBody")
        if rb and corr and stats is not None:
            pend = stats.setdefault(_ST_PENDING, {})
            if len(pend) >= PENDING_MAX:
                pend.pop(next(iter(pend)))
                _bump(stats, "st_activity_body_evicted")
            pend[_pending_key(corr, op, rid)] = rb
        return None
    ts = st_time(rec)
    if ts is None:
        _bump(stats, "st_activity_bad_time")
        return None
    sig = _str(_ci(rec, "resultSignature", "ResultSignature"))
    status = _status(_ci(props, "statusCode", "httpStatusCode"), sig, rt)
    outcome = "ok" if rt.lower() in ("success", "succeeded") or (200 <= status < 300) else \
        _outcome(status, _str(_ci(props, "statusMessage", "message")), rt, "")
    if outcome == "ok" and rt.lower() in ("failure", "failed"):
        outcome = "failed"
    oid, upn, appid, idtyp = _claims(rec)
    rb = _ci(props, "requestbody", "requestBody")
    if not rb and corr and stats is not None:
        rb = stats.get(_ST_PENDING, {}).pop(_pending_key(corr, op, rid), None)
    body = _lower_keys(_json_value(rb)) if rb else {}
    from_response = False
    if not body:
        body = _record_body({"responseBody": _ci(props, "responseBody", "responsebody")})
        rb = rb or (body or None)
        from_response = bool(body)
    target, target_type, role, detail = st_change_details(kind, rid, body, stats)
    if from_response and detail and kind in ("account_write", "service_write", "container_write", "lifecycle",
                                             "diag_write"):
        # the resource's state after the call, not the fields the call changed (storage._change_signals compares
        # it with the previous values instead of reading it as a change)
        detail.insert(0, "from=responseBody")
    if kind in ROLE_KINDS and not acct:
        from .config import ST_GENERIC_ROLES, ST_ROLES
        if role and (role not in ST_ROLES or role in ST_GENERIC_ROLES):
            _bump(stats, "st_activity_rejected_role")
            return None
        if not role and (body or not corr):
            _bump(stats, "st_activity_rejected_unknown_role")
            return None
    cont = ""
    for marker in ("/containers/", "/shares/"):
        i = rest.find(marker)
        if i >= 0:
            cont = rest[i + len(marker):].split("/", 1)[0]
    if acct:
        scope = "container" if cont else "service" if svc else "account"
    else:
        scope = rkind
    if kind in ("local_user",):
        i = rest.find("localusers/")
        if i >= 0:
            detail.insert(0, f"user={rest[i + 11:].split('/', 1)[0]}")
    eid = f"act|{corr}|{op}|{rid.lower()}" if kind == "list_keys" and corr else \
        f"act|{_str(_ci(rec, 'time'))}|{corr}|{op}|{rid.lower()}|{rt.lower()}"
    if start:
        outcome = "ok"
    ev = StEvent(ts=ts, id=eid, source="activity",
                 op=op, cls=kind, outcome=outcome, status=status, account=acct, service=svc, sub=sub, rg=rg,
                 container=cont, ip=_str(_ci(rec, "callerIpAddress", "CallerIPAddress")), oid=oid, upn=upn,
                 appid=appid, idtyp=idtyp, scope=scope, detail=tuple(detail[:12]), target=target,
                 target_type=target_type)
    if not rb and corr and not start and kind != "list_keys":
        ev.pending = f"{rkind or scope}|{_pending_key(corr, op, rid)}"
    _bump(stats, "st_activity_events")
    return ev


def apply_st_bodies(events: list, stats: dict | None) -> list:
    """Request bodies of Start records read after their result record: fill in the change's details; drop a
    parent-scope role assignment whose role gives no storage access. Returns the events kept."""
    pend = (stats or {}).get(_ST_PENDING) or {}
    out = []
    for e in events:
        if e.pending:
            scope, key = e.pending.split("|", 1)
            rid = key.split("|", 2)[2]
            e.pending = ""
            rb = pend.pop(key, None)
            if rb:
                t, tt, role, d = st_change_details(e.cls, rid, _lower_keys(_json_value(rb)))
                keep = [x for x in e.detail if x.startswith("user=")]   # from the resource id (local users)
                e.target, e.target_type, e.detail = t, tt, tuple((keep + d)[:12])
                from .config import ST_GENERIC_ROLES, ST_ROLES
                if e.cls in ROLE_KINDS and not e.account and (role not in ST_ROLES or role in ST_GENERIC_ROLES):
                    _bump(stats, "st_activity_rejected_role")
                    _bump(stats, "st_activity_events", -1)
                    continue
            elif e.cls in ROLE_KINDS and not e.account:
                _bump(stats, "st_activity_rejected_unknown_role")
                _bump(stats, "st_activity_events", -1)
                continue
        out.append(e)
    return out


# --- Storage context: Defender for Storage alerts, malware scanning results, health, policy
# Display-only, as Key Vault's (parser.KvContext, the same machinery and caps): kept in the storage parse
# counters under CONTEXT_KEY, never an identity's activity, never a signal or a verdict. ``vault`` holds the
# storage account's name on these records.

_ST_ALERT_PREFIX = ("storage.", "storage_")
_ST_RESOURCE_TYPES = ("storage", "storageaccount", "storageaccounts", "microsoft.storage/storageaccounts",
                      "azurestorage", "blobstorage")
_STORAGE_NAMED = re.compile(r"(?<![a-z0-9])(?:azure\s+)?(?:storage(?:\s+accounts?)?|blob\s+storage|azure\s+files)"
                            r"(?![a-z0-9])", re.I)
_ST_ACCOUNT_NAME = re.compile(r"[a-z0-9]{3,24}")


def _malware_result(rec: dict) -> bool:
    t = _str(_ci(rec, "eventType", "EventType", "type")).lower()
    return t == "microsoft.security.malwarescanningresult"


def _st_alert_fields(rec: dict) -> tuple[dict, str, str, list[str], str]:
    """(alert fields, alert type, attacked resource type, resource ids named, title + text) of a Defender alert."""
    props = _props_of(rec)
    a, _shape = _defender_body(rec, props)
    atype = _str(_ci(a, "alertType", "AlertType"))
    attacked = re.sub(r"[\s_-]", "", _str(_ci(a, "attackedResourceType", "AttackedResourceType", "resourceType",
                                             "ResourceType")).lower())
    ents = _resolve_refs(_as_obj(_ci(a, "entities", "Entities")))
    rids = [_str(_ci(rec, "resourceId", "ResourceId")), _str(_ci(a, "azureResourceId", "AzureResourceId", "resourceId",
                                                                  "ResourceId"))]
    rids += [_str(_ci(r, "azureResourceId", "AzureResourceId")) for r in
             (_as_obj(_ci(a, "resourceIdentifiers", "ResourceIdentifiers")) or []) if isinstance(r, dict)]
    rids += [_str(_ci(e, "resourceId", "ResourceId")) for e in ents if _str(_ci(e, "type", "Type")).lower() == "azure-resource"]
    text = " ".join([_str(_ci(a, "alertDisplayName", "AlertDisplayName", "displayName", "eventName", "alertName")),
                     _str(_ci(rec, "eventName", "EventName")), _str(_ci(a, "description", "Description")),
                     _str(_ci(rec, "resultDescription", "ResultDescription"))])
    return a, atype, attacked, [r for r in rids if r], text


def st_context_relevant(rec: dict) -> bool:
    """A Defender for Storage alert (a Storage.* alert type, an attacked resource type of Storage, a storage
    account resource id, or, naming no other resource type, a title naming Azure Storage), a Resource Health
    or Policy record of a storage account, a Service Health event naming Storage (and not Key Vault), or a
    Defender malware scanning result (Event Grid)."""
    if not isinstance(rec, dict):
        return False
    if _malware_result(rec):
        return True
    kind = kv_context_kind(rec) if _str(_ci(rec, "category", "Category")) else ("defender" if _alert_object(rec) else None)
    if kind is None:
        return False
    if kind == "defender":
        op = _str(_ci(rec, "operationName", "OperationName")).lower()
        if op.startswith(_ALERT_OP) and op[len(_ALERT_OP):].split("/", 1)[0] in ("dismiss", "resolve"):
            return True   # names the alert id only: kept for both Key Vault and Storage alerts
        a, atype, attacked, rids, text = _st_alert_fields(rec)
        if atype.lower().startswith(_ST_ALERT_PREFIX) or attacked in _ST_RESOURCE_TYPES \
                or attacked.startswith("microsoft.storage/"):
            return True
        if any(st_rid_parts(r)[2] for r in rids):
            return True
        return not atype and not attacked and bool(_STORAGE_NAMED.search(text)) and not _KEYVAULT_NAMED.search(text)
    props = _props_of(rec)
    if kind == "service_health":
        names = " ".join([_str(_ci(props, "service", "serviceName")), _str(_ci(props, "title", "defaultLanguageTitle")),
                          _str(_ci(props, "impactedServices", "ImpactedServices"))])
        return bool(_STORAGE_NAMED.search(names)) and not _KEYVAULT_NAMED.search(names)
    rid = _str(_ci(rec, "resourceId", "ResourceId")) or _str(_ci(props, "resourceId", "resourceUri"))
    return bool(st_rid_parts(rid)[2])


def record_to_st_context(rec: dict, stats: dict | None = None) -> KvContext | None:
    """A storage context record -> KvContext (its ``vault`` is the storage account), with the Key Vault
    machinery's shapes, alert ids, dismiss / resolve lifecycle and caps (kept with add_kv_context in the
    storage parse counters). Kinds: defender, malware, service_health, resource_health, policy."""
    if not isinstance(rec, dict):
        return None
    if _malware_result(rec):
        return _malware_context(rec, stats)
    kind = kv_context_kind(rec) if _str(_ci(rec, "category", "Category")) else ("defender" if _alert_object(rec) else None)
    if kind is None:
        return None
    props = _props_of(rec)
    op = _str(_ci(rec, "operationName", "OperationName")).lower()
    rt = _str(_ci(rec, "resultType", "ResultType"))
    level = _str(_ci(rec, "level", "Level"))
    rid = _str(_ci(rec, "resourceId", "ResourceId")) or _str(_ci(props, "resourceId", "resourceUri"))
    sub, rg, acct, _svc, _rest = st_rid_parts(rid)
    c = KvContext(ts=0.0, id="", kind=kind, op=op, sub=sub, rg=rg, severity=level)
    ts_alt = None
    if kind == "defender":
        a, atype, attacked, rids, _text = _st_alert_fields(rec)
        aid = _alert_id(rec, a, props)
        verb = op[len(_ALERT_OP):].split("/", 1)[0] if op.startswith(_ALERT_OP) else ""
        if verb in ("dismiss", "resolve") and aid and stats is not None:
            ts = st_time(rec)
            if ts is not None:
                _defender_status(stats, f"ctx|defender|{aid}", ts, "Dismissed" if verb == "dismiss" else "Resolved")
                _bump(stats, "context_defender_status")
            return None
        if not st_context_relevant(rec):
            _bump(stats, "context_rejected_defender")
            return None
        named = ""
        for r in rids:
            p = st_rid_parts(r)
            if p[2]:
                named, c.sub, c.rg = p[2], p[0] or c.sub, p[1] or c.rg
                break
        comp = _str(_ci(a, "compromisedEntity", "CompromisedEntity"))
        if not named:
            named = _st_host_account(comp) or (comp.lower() if _ST_ACCOUNT_NAME.fullmatch(comp.lower()) else "")
        c.vault = named
        c.sub = c.sub if (c.sub and not rid.lower().count("/microsoft.security/")) else c.sub or \
            _str(_ci(rec, "subscriptionId", "SubscriptionId")).lower()
        if not c.rg:
            c.rg = _str(_ci(rec, "resourceGroupName", "ResourceGroupName")).lower()
        c.title = (_str(_ci(a, "alertDisplayName", "AlertDisplayName", "displayName", "DisplayName", "eventName",
                            "alertName", "AlertName", "title")) or _str(_ci(rec, "eventName", "EventName")))[:200]
        c.alert_type, c.compromised = atype[:120], comp[:200]
        c.severity = _str(_ci(a, "severity", "Severity")) or level
        c.status = rt or _str(_ci(a, "status", "Status")) or _str(_ci(rec, "status", "Status"))
        if not c.status or c.status.lower() in ("succeeded", "success", "updated"):
            c.status = {"resolve": "Resolved", "dismiss": "Dismissed", "activate": "Active"}.get(verb, c.status)
        c.start = parse_time(_str(_ci(a, "startTimeUtc", "StartTimeUtc", "startTime", "StartTime"))) or 0.0
        c.end = parse_time(_str(_ci(a, "endTimeUtc", "EndTimeUtc", "endTime", "EndTime"))) or 0.0
        c.text = (_str(_ci(a, "description", "Description")) or
                  _str(_ci(rec, "description", "resultDescription", "ResultDescription")))[:_TEXT_MAX]
        c.ips, c.principals = _defender_entities(a, _resolve_refs(_as_obj(_ci(a, "entities", "Entities"))))
        if comp and "@" in comp and comp.lower() not in c.principals:
            c.principals = (comp.lower(), *c.principals)[:8]
        c.text_only = not named and not atype.lower().startswith(_ST_ALERT_PREFIX) and attacked not in _ST_RESOURCE_TYPES
        if aid:
            c.id = f"ctx|defender|{aid}"
        if _alert_object(rec) or st_time(rec) is None:
            ts_alt = parse_time(_str(_ci(a, "timeGeneratedUtc", "TimeGeneratedUtc", "TimeGenerated", "timeGenerated",
                                         "startTimeUtc", "StartTimeUtc"))) or None
    elif kind == "resource_health":
        if not acct:
            _bump(stats, "context_rejected_resource_health")
            return None
        c.vault = acct
        c.title = _str(_ci(props, "title"))[:200]
        c.status = _str(_ci(props, "currentHealthStatus", "availabilityState")) or rt
        c.previous = _str(_ci(props, "previousHealthStatus"))
        c.text = _str(_ci(props, "details", "summary", "cause"))[:_TEXT_MAX]
    elif kind == "service_health":
        if not st_context_relevant(rec):
            _bump(stats, "context_rejected_service_health")
            return None
        _named, regs = _health_services(props)
        imp = _as_obj(_ci(props, "impactedServices", "ImpactedServices"))
        sregs = []
        for s in imp if isinstance(imp, list) else ():
            if isinstance(s, dict) and _STORAGE_NAMED.search(_str(_ci(s, "ServiceName", "serviceName", "name"))):
                for r in _ci(s, "ImpactedRegions", "impactedRegions") or []:
                    sregs.append(region_norm(_ci(r, "RegionName", "regionName", "name") if isinstance(r, dict) else r))
        c.regions = tuple(dict.fromkeys([r for r in sregs + regs if r]))[:16]
        c.title = _str(_ci(props, "title", "defaultLanguageTitle"))[:200]
        c.status = _str(_ci(props, "stage", "status")) or rt
        c.text = _str(_ci(props, "communication", "defaultLanguageContent"))[:_TEXT_MAX]
        c.tracking = _str(_ci(props, "trackingId", "TrackingId"))[:64]
        c.itype = _str(_ci(props, "incidentType", "IncidentType", "eventType", "EventType"))[:40]
        c.start = parse_time(_str(_ci(props, "impactStartTime"))) or 0.0
        c.impact_known = bool(c.start)
        c.end = parse_time(_str(_ci(props, "impactMitigationTime"))) or 0.0
    else:   # policy
        if not acct:
            _bump(stats, "context_rejected_policy")
            return None
        name = _str(_ci(props, "policyDefinitionDisplayName", "policyDefinitionName")) or \
            _str(_ci(props, "policyDefinitionId")).rstrip("/").rsplit("/", 1)[-1]
        state = _str(_ci(props, "complianceState", "ComplianceState"))
        if not state:
            state = "NonCompliant" if op.endswith(("/audit/action", "/deny/action", "/auditifnotexists/action")) else ""
        if state.lower().replace(" ", "").replace("-", "") != "noncompliant":
            _bump(stats, "context_policy_compliant")
            return None
        c.vault, c.policy, c.title, c.status = acct, name[:200], name[:200], "NonCompliant"
        c.assignment = _str(_ci(props, "policyAssignmentId", "policyAssignmentName")).rstrip("/").rsplit("/", 1)[-1][:120]
        c.recovery = bool(re.search(r"soft[\s_-]*delete|versioning|immutab|point[\s_-]*in[\s_-]*time", name, re.I))
    ts = st_time(rec) or ts_alt
    if ts is None:
        _bump(stats, "context_bad_time")
        return None
    c.ts = ts
    c.start = c.start or ts
    loc = region_norm(_ci(rec, "location", "Location"))
    if c.vault and not c.regions and loc and kind not in ("defender", "policy"):
        c.regions = (loc,)
    if kind == "defender" and c.id:
        return c
    if kind == "policy":
        c.id = f"ctx|policy|{c.vault}|{rid.lower()}|{c.policy.lower()}|{c.assignment.lower()}"
        return c
    corr = _str(_ci(rec, "correlationId", "CorrelationId"))
    c.id = f"ctx|{kind}|{_str(_ci(rec, 'time', 'eventTimestamp'))}|{corr}|{op}|{rid.lower()}|{c.title}|{c.status}"
    return c


def _malware_context(rec: dict, stats) -> KvContext | None:
    """A Defender for Storage malware scanning result (Event Grid ``Microsoft.Security.MalwareScanningResult``:
    data.blobUri, data.scanResultType Malicious / No threats found, data.scanResultDetails.malwareNamesFound,
    data.scanFinishedTimeUtc [shape from Microsoft's documentation, not captured]). Kept as context kind
    "malware" (bounded with the Defender alerts' cap); a clean result is counted, not kept."""
    data = _as_obj(_ci(rec, "data", "Data"))
    data = data if isinstance(data, dict) else {}
    res = _str(_ci(data, "scanResultType", "ScanResultType"))
    uri = _str(_ci(data, "blobUri", "BlobUri"))
    acct = _st_host_account(uri)
    if not res or res.lower().replace(" ", "") in ("nothreatsfound", "clean"):
        _bump(stats, "context_malware_clean")
        return None
    if res.lower() != "malicious":
        # Error, Not Scanned (too large, password-protected, timed out ...): routine, not malware; kept as
        # context (the blob was not checked), never a finding (streport)
        _bump(stats, "context_malware_scan_failed")
    ts = parse_time(_str(_ci(data, "scanFinishedTimeUtc", "ScanFinishedTimeUtc"))) or \
        parse_time(_str(_ci(rec, "eventTime", "EventTime", "time")))
    if ts is None:
        _bump(stats, "context_bad_time")
        return None
    det = _as_obj(_ci(data, "scanResultDetails", "ScanResultDetails"))
    names = [str(x) for x in ((_ci(det, "malwareNamesFound", "MalwareNamesFound") or []) if isinstance(det, dict) else [])][:4]
    path = uri.split("://", 1)[-1].split("?", 1)[0].split("/", 1)[-1] if "/" in uri.split("://", 1)[-1] else ""
    topic = _str(_ci(rec, "topic", "Topic"))
    sub, rg, _a, _s, _r = st_rid_parts(topic)
    c = KvContext(ts=ts, id=f"ctx|malware|{_str(_ci(rec, 'id', 'Id')) or uri}|{res}", kind="malware",
                  op="microsoft.security.malwarescanningresult", vault=acct, sub=sub, rg=rg,
                  title=f"Malware scanning: {res}", status=res, severity="High" if res.lower() == "malicious" else "",
                  text=(f"{path[:200]}" + (f": {', '.join(names)}" if names else "")))
    c.alert_type = "MalwareScanningResult"
    c.compromised = path[:200]
    return c
