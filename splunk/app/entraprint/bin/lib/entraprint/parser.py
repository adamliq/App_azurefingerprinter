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
import io
import json
import re
from dataclasses import dataclass, fields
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
