"""The Entra ID detection catalogue (120 scenarios: AUD, SIN, SPI, COR) mapped onto entraprint.

Three things live here:

* AUDIT_RULES: every AuditLogs activity the catalogue names, by lower-case prefix of
  activityDisplayName, with the severity of a change an identity has never made before and the
  catalogue ids it covers. Activity names follow Microsoft's audit activity reference; a few are
  listed in VERIFY because tenants and API versions word them differently.
* audit_findings(): checks on modifiedProperties old/new values. These spot what the activity
  name hides: a Conditional Access policy switched to report-only, a user excluded from it, an
  app made multitenant, a redirect URI added, a guest made a member.
* COVERAGE: for each of the 120 ids, how entraprint covers it (signal names), or why not.
"""
from __future__ import annotations

import json
import re

# activity prefix (lower case) -> (severity when new for the actor, catalogue ids)
AUDIT_RULES: dict[str, tuple[int, tuple[str, ...]]] = {
    # user account manipulation
    "add user": (2, ("AUD-001",)),
    "invite external user": (2, ("AUD-003",)),
    "enable account": (2, ("AUD-005",)),
    "delete user": (2, ("AUD-006",)),
    "hard delete user": (2, ("AUD-006",)),
    "restore user": (2, ("AUD-008",)),
    "reset user password": (2, ("AUD-010",)),
    "reset password (by admin)": (2, ("AUD-010",)),
    "set password policy": (3, ("AUD-012",)),
    "update password policy": (3, ("AUD-012",)),
    # authentication methods and MFA
    "user registered security info": (2, ("AUD-013",)),
    "user registered all required security info": (2, ("AUD-013",)),
    "admin registered security info": (2, ("AUD-013",)),
    "add passkey": (2, ("AUD-017",)),
    "user deleted security info": (2, ("AUD-014",)),
    "admin deleted security info": (2, ("AUD-014",)),
    "user changed default security info": (2, ("AUD-015",)),
    "admin updated security info": (2, ("AUD-016",)),
    "admin registered temporary access pass": (3, ("AUD-018",)),
    "create temporary access pass": (3, ("AUD-018",)),
    "authentication methods policy update": (3, ("AUD-019",)),
    "update authentication methods policy": (3, ("AUD-019",)),
    "update sspr settings": (3, ("AUD-020",)),
    "update self-service password reset": (3, ("AUD-020",)),
    "update authentication strength": (3, ("AUD-021",)),
    "require re-register": (2, ("AUD-022",)),
    # Conditional Access
    "add conditional access policy": (2, ()),
    "update conditional access policy": (3, ("AUD-024", "AUD-025", "AUD-026", "AUD-027", "AUD-028", "AUD-030",
                                              "AUD-031", "AUD-032", "AUD-033", "AUD-034")),
    "delete conditional access policy": (3, ("AUD-023",)),
    "add named location": (3, ("AUD-029",)),
    "update named location": (3, ("AUD-029",)),
    "delete named location": (2, ("AUD-029",)),
    # application registrations and enterprise applications
    "add application": (2, ("AUD-035",)),
    "add service principal credentials": (3, ("AUD-037", "AUD-038")),
    "remove service principal credentials": (2, ("AUD-039",)),
    "add service principal": (2, ("AUD-036",)),
    "update application – certificates and secrets management": (3, ("AUD-037", "AUD-038", "AUD-039")),
    "update application - certificates and secrets management": (3, ("AUD-037", "AUD-038", "AUD-039")),
    "add owner to application": (2, ("AUD-040",)),
    "add owner to service principal": (2, ("AUD-041",)),
    "consent to application": (3, ("AUD-045", "AUD-046")),
    "add delegated permission grant": (3, ("AUD-047",)),
    "add app role assignment to service principal": (3, ("AUD-048",)),
    "update service principal": (1, ("AUD-050",)),
    # privilege escalation and group manipulation
    "add member to role in pim completed (permanent)": (3, ("AUD-057",)),
    "add member to role completed (pim activation)": (2, ("AUD-056",)),
    "add member to role requested (pim activation)": (2, ("AUD-056",)),
    "add member to role approval requested (pim activation)": (2, ("AUD-056",)),
    "add member to role request approved (pim activation)": (2, ("AUD-056",)),
    "add member to role": (3, ("AUD-051", "AUD-052", "AUD-053", "AUD-054", "AUD-055")),
    "add eligible member to role": (3, ("AUD-058",)),
    "update role setting in pim": (3, ("AUD-059",)),
    "add member to group": (1, ("AUD-060",)),  # routine for admins (learned); weak, but groups carry access
    "add owner to group": (2, ("AUD-061",)),
    "add role definition": (3, ("AUD-064",)),
    "update role definition": (3, ("AUD-064",)),
    # federation, tenant and device manipulation
    "set federation settings on domain": (3, ("AUD-065",)),
    "set domain authentication": (3, ("AUD-065",)),
    "add unverified domain": (2, ("AUD-066",)),
    "add verified domain": (3, ("AUD-066",)),
    "verify domain": (3, ("AUD-066",)),
    "add a partner to cross-tenant access setting": (3, ("AUD-067",)),
    "update a partner cross-tenant": (3, ("AUD-067",)),
    "update the company default cross-tenant": (3, ("AUD-067",)),
    "delete partner specific cross-tenant": (2, ("AUD-067",)),
    "update authorization policy": (2, ("AUD-068",)),
    "update external collaboration settings": (2, ("AUD-068",)),
    "register device": (3, ("AUD-069",)),
    "add registered owner to device": (2, ("AUD-070",)),
    "add registered users to device": (2, ("AUD-070",)),
}
# longest prefix first, so "add service principal credentials" is not read as "add service principal"
_RULES = sorted(AUDIT_RULES.items(), key=lambda kv: -len(kv[0]))

# Changes a person makes for themselves. From a network they normally use they are weak evidence
# (severity 1); from anywhere else they keep their full severity.
SELF_SERVICE_AUDIT = ("register device", "add registered owner to device", "user registered security info",
                      "user registered all required security info", "add passkey",
                      "user changed default security info")

# Mass changes by one identity in one session (distinct targets >= Config.bulk_changes).
BULK_ACTIVITIES = {"delete user": "AUD-007", "hard delete user": "AUD-007", "reset user password": "AUD-011",
                   "reset password (by admin)": "AUD-011", "disable account": "AUD-007"}

# Changes made *to* an identity that matter if that identity's next sign-in is unusual:
# activity prefix -> catalogue ids.
LINK_ACTIVITIES: dict[str, tuple[str, ...]] = {
    "add user": ("COR-003",),
    "enable account": ("COR-004",),
    "reset user password": ("COR-002",),
    "reset password (by admin)": ("COR-002",),
    "admin registered temporary access pass": ("COR-002", "AUD-018"),
    "create temporary access pass": ("COR-002", "AUD-018"),
    "admin registered security info": ("COR-001",),
    "invite external user": ("COR-005",),
    "add member to role": ("COR-006",),
    "add eligible member to role": ("COR-006",),
    "add service principal": ("COR-011",),
    "update application – certificates and secrets management": ("COR-012", "COR-013", "COR-014"),
    "update application - certificates and secrets management": ("COR-012", "COR-013", "COR-014"),
    "add service principal credentials": ("COR-012", "COR-013"),
    "add app role assignment to service principal": ("COR-015",),
    "add owner to application": ("COR-016",),
    "add owner to service principal": ("COR-016",),
}
CREDENTIAL_LINKS = ("COR-012", "COR-013", "COR-014")

# The roles AUD-051 to AUD-055 name.
PRIVILEGED_ROLES = {
    "global administrator": "AUD-051", "company administrator": "AUD-051",
    "privileged role administrator": "AUD-052",
    "application administrator": "AUD-053", "cloud application administrator": "AUD-053",
    "authentication administrator": "AUD-054", "privileged authentication administrator": "AUD-054",
    "conditional access administrator": "AUD-055",
}


# Other built-in roles Microsoft labels PRIVILEGED: no catalogue row of their own, but assigning
# one is privilege escalation (campaigns.audit_stage, patterns' privileged_role_changes).
OTHER_PRIVILEGED_ROLES = frozenset({
    "security administrator", "security operator", "hybrid identity administrator", "exchange administrator",
    "sharepoint administrator", "user administrator", "helpdesk administrator", "password administrator",
    "intune administrator", "cloud device administrator", "domain name administrator",
    "external identity provider administrator", "partner tier1 support", "partner tier2 support",
    "directory writers", "global reader", "authentication policy administrator",
})
# Role.TemplateId of the privileged built-in roles (the target's displayName is often null; the
# parser names the role from this when nothing else does).
ROLE_TEMPLATES = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "c4e39bd9-1100-46d3-8c65-fb160da0071f": "Authentication Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f": "Security Operator",
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": "Hybrid Identity Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "SharePoint Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "729827e3-9c14-49f7-bb1b-9608f156bbb8": "Helpdesk Administrator",
    "966707d0-3269-4727-9be2-8c3a10f19b9d": "Password Administrator",
    "3a2c62db-5318-420d-8d74-23affee5d9d5": "Intune Administrator",
    "7698a772-787b-4ac8-901f-60d6b08affd2": "Cloud Device Administrator",
    "8329153b-31d0-4727-b945-745eb3bc5f31": "Domain Name Administrator",
    "be2f45a1-457d-42af-a067-6ec1fa63bc45": "External Identity Provider Administrator",
    "4ba39ca4-527c-499a-b93d-d9b492c50246": "Partner Tier1 Support",
    "e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8": "Partner Tier2 Support",
    "9360feb5-f418-4baa-8175-e2a00bac4301": "Directory Writers",
    "f2ef992c-3afb-46b9-b7cf-a126ee74c451": "Global Reader",
    "0526716b-113d-4c15-b2c8-68e3c22b9f80": "Authentication Policy Administrator",
}


def is_pim_activation(activity: str) -> bool:
    """A PIM just-in-time activation record ("Add member to role requested / completed (PIM
    activation)"): an eligible admin using a role, time-bound, not a new assignment."""
    return "(pim activation)" in (activity or "").lower()


def _role_name(t: str) -> str:
    t = t.lower().strip()
    name = t[5:] if t.startswith("role ") else t
    return ROLE_TEMPLATES.get(name, name).lower()


def privileged_role(targets) -> bool:
    """Does a role change's targets name a privileged role (PRIVILEGED_ROLES or
    OTHER_PRIVILEGED_ROLES, by name or Role.TemplateId)?"""
    return any((n := _role_name(t)) in PRIVILEGED_ROLES or n in OTHER_PRIVILEGED_ROLES for t in targets)


def audit_rule(activity: str) -> tuple[int, tuple[str, ...]] | None:
    act = activity.lower()
    for k, v in _RULES:
        if act.startswith(k):
            return v
    return None


def link_rule(activity: str) -> tuple[str, ...] | None:
    act = activity.lower()
    for k in sorted(LINK_ACTIVITIES, key=len, reverse=True):
        if act.startswith(k):
            return LINK_ACTIVITIES[k]
    return None


def role_ids(targets) -> tuple[str, ...]:
    """AUD-051..055 for the role named in a role assignment's targets ("role Global Administrator")."""
    out = []
    for t in targets:
        name = _role_name(t)
        if name in PRIVILEGED_ROLES:
            out.append(PRIVILEGED_ROLES[name])
    return tuple(dict.fromkeys(out))


# ------------------------------------------------------------------ modifiedProperties

def _value(v):
    """modifiedProperties values are JSON text, often a one-element list: '["Guest"]'."""
    if v is None:
        return None
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return None
        try:
            v = json.loads(s)
        except ValueError:
            return s.strip('"')
    if isinstance(v, list) and len(v) == 1:
        v = v[0]
    return v


def _lower_keys(o):
    if isinstance(o, dict):
        return {str(k).lower(): _lower_keys(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_lower_keys(x) for x in o]
    return o


def _get(d, *path):
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def _as_set(v) -> set:
    if v is None:
        return set()
    if isinstance(v, (list, tuple, set)):
        return {str(x).lower() for x in v}
    return {str(v).lower()}


def _ca_findings(old, new) -> list[dict]:
    """A Conditional Access policy before and after: what got weaker."""
    o, n = _lower_keys(old) or {}, _lower_keys(new) or {}
    if not isinstance(n, dict):
        return []
    name = n.get("displayname") or o.get("displayname") or "a Conditional Access policy"
    out = []

    def add(ids, what, sev=3):
        out.append({"sev": sev, "ids": ids, "text": f"{name}: {what}"})

    so, sn = str(o.get("state") or "").lower(), str(n.get("state") or "").lower()
    if so == "enabled" and sn == "disabled":
        add(("AUD-024",), "disabled")
    elif so == "enabled" and sn.startswith("enabledforreporting"):
        add(("AUD-025",), "switched to report-only")
    for key, ids, label in (("excludeusers", ("AUD-026",), "users excluded"),
                            ("excludegroups", ("AUD-027",), "groups excluded"),
                            ("excluderoles", ("AUD-026",), "roles excluded")):
        added = _as_set(_get(n, "conditions", "users", key)) - _as_set(_get(o, "conditions", "users", key))
        if added:
            add(ids, f"{label}: {', '.join(sorted(added)[:3])}")
    added = (_as_set(_get(n, "conditions", "applications", "excludeapplications"))
             - _as_set(_get(o, "conditions", "applications", "excludeapplications")))
    if added:
        add(("AUD-028",), f"applications excluded: {', '.join(sorted(added)[:3])}")
    added = (_as_set(_get(n, "conditions", "locations", "excludelocations"))
             - _as_set(_get(o, "conditions", "locations", "excludelocations")))
    if added:
        add(("AUD-029",), f"locations excluded: {', '.join(sorted(added)[:3])}")
    go = _as_set(_get(o, "grantcontrols", "builtincontrols"))
    gn = _as_set(_get(n, "grantcontrols", "builtincontrols"))
    if "mfa" in go and "mfa" not in gn or (_get(o, "grantcontrols", "authenticationstrength")
                                           and not _get(n, "grantcontrols", "authenticationstrength")):
        add(("AUD-030",), "MFA requirement removed")
    if go & {"compliantdevice", "domainjoineddevice"} and not gn & {"compliantdevice", "domainjoineddevice"}:
        add(("AUD-031",), "device compliance requirement removed")
    if str(_get(o, "grantcontrols", "operator") or "").upper() == "AND" and \
            str(_get(n, "grantcontrols", "operator") or "").upper() == "OR" and len(gn) > 1:
        add(("AUD-030", "AUD-031"), "grant controls changed from all-of to one-of")
    sfo, sfn = _get(o, "sessioncontrols", "signinfrequency"), _get(n, "sessioncontrols", "signinfrequency")
    if isinstance(sfo, dict) and sfo.get("isenabled") and not (isinstance(sfn, dict) and sfn.get("isenabled")):
        add(("AUD-032",), "sign-in frequency removed")
    elif isinstance(sfo, dict) and isinstance(sfn, dict) and sfo.get("type") == sfn.get("type") and \
            isinstance(sfo.get("value"), (int, float)) and isinstance(sfn.get("value"), (int, float)) and \
            sfn["value"] > sfo["value"]:
        add(("AUD-032",), f"sign-in frequency lengthened ({sfo['value']} to {sfn['value']} {sfn.get('type', '')})")
    pb = _get(n, "sessioncontrols", "persistentbrowser")
    if isinstance(pb, dict) and pb.get("isenabled") and str(pb.get("mode", "")).lower() == "always" and \
            _get(o, "sessioncontrols", "persistentbrowser") != _get(n, "sessioncontrols", "persistentbrowser"):
        add(("AUD-032",), "persistent browser sessions always allowed", 2)
    for key in ("signinrisklevels", "userrisklevels"):
        lost = _as_set(_get(o, "conditions", key)) - _as_set(_get(n, "conditions", key))
        if lost:
            add(("AUD-033",), f"{key[:-6].replace('signin', 'sign-in ').replace('user', 'user ')}risk levels no "
                              f"longer covered: {', '.join(sorted(lost))}")
    if _get(o, "conditions", "clientapplications") != _get(n, "conditions", "clientapplications") and (
            _get(o, "conditions", "clientapplications") or _get(n, "conditions", "clientapplications")):
        add(("AUD-034",), "workload identity scope changed", 2)
    return out


_URL = re.compile(r"https?://[^\s\"'\],\\]+", re.I)


def audit_findings(activity: str, resources) -> list[dict]:
    """Property-level findings for one AuditLogs record: [{"sev", "ids", "text"}]."""
    act = (activity or "").lower()
    out: list[dict] = []
    for t in resources or []:
        if not isinstance(t, dict):
            continue
        who = t.get("userPrincipalName") or t.get("displayName") or t.get("id") or "?"
        for mp in t.get("modifiedProperties") or []:
            if not isinstance(mp, dict):
                continue
            key = str(mp.get("displayName") or "")
            k = key.lower()
            old, new = mp.get("oldValue"), mp.get("newValue")
            if k == "conditionalaccesspolicy":
                out += _ca_findings(_value(old), _value(new))
            elif k == "accountenabled" and str(_value(old)).lower() == "false" and str(_value(new)).lower() == "true":
                out.append({"sev": 2, "ids": ("AUD-005",), "text": f"{who}: disabled account re-enabled"})
            elif k == "userprincipalname" and _value(old) and _value(new) and _value(old) != _value(new):
                out.append({"sev": 2, "ids": ("AUD-009",), "text": f"UPN changed: {_value(old)} to {_value(new)}"})
            elif k == "usertype" and str(_value(old)).lower() == "guest" and str(_value(new)).lower() == "member":
                out.append({"sev": 3, "ids": ("AUD-004",), "text": f"{who}: guest converted to member"})
            elif k == "appaddress":
                added = set(_URL.findall(str(new or ""))) - set(_URL.findall(str(old or "")))
                if added:
                    out.append({"sev": 2, "ids": ("AUD-042",),
                                "text": f"{who}: redirect URIs added: {', '.join(sorted(added)[:3])}"})
            elif k == "identifieruri" and _value(old) != _value(new) and _value(new):
                out.append({"sev": 2, "ids": ("AUD-043",), "text": f"{who}: identifier URI changed"})
            elif (k == "availabletoothertenants" and str(_value(new)).lower() == "true"
                  and str(_value(old)).lower() != "true") or (
                    k == "signinaudience" and "multiple" in str(_value(new)).lower()
                    and "multiple" not in str(_value(old)).lower()):
                out.append({"sev": 3, "ids": ("AUD-044",), "text": f"{who}: made multitenant"})
            elif k == "federatedidentitycredentials" and _value(new) and _value(new) != _value(old):
                out.append({"sev": 3, "ids": ("AUD-049",), "text": f"{who}: federated identity credential added"})
            elif (k.startswith(("strongauthenticationmethod", "strongauthenticationuserdetails",
                                "strongauthenticationphoneappdetail")) and act.startswith("update user")
                  and _value(new) != _value(old)):
                # the legacy path for an admin setting a user's MFA phone or methods (AUD-016's
                # "Admin updated security info" under another name)
                out.append({"sev": 2, "ids": ("AUD-016",), "text": f"{who}: MFA methods changed by an administrator"})
            elif k == "consentcontext.isadminconsent" and str(_value(new)).lower() == "true":
                out.append({"sev": 3, "ids": ("AUD-046",), "text": f"tenant-wide admin consent to {who}"})
            elif k == "membershiprule" and _value(old) != _value(new):
                out.append({"sev": 2, "ids": ("AUD-062",), "text": f"{who}: dynamic membership rule changed"})
            elif k == "isassignabletorole" and str(_value(new)).lower() == "true" and act.startswith("add group"):
                out.append({"sev": 2, "ids": ("AUD-063",), "text": f"role-assignable group created: {who}"})
            elif k == "preferredsinglesignonmode" and _value(old) != _value(new):
                out.append({"sev": 2, "ids": ("AUD-050",), "text": f"{who}: single sign-on mode changed"})
    return out


def target_keys(resources) -> tuple[str, ...]:
    """Entity keys of the identities a change touched, to link it with their sign-ins: a user's UPN
    (lower case), "sp:<id>" for a service principal, "app:<display name>" for an application."""
    out = []
    for t in resources or []:
        if not isinstance(t, dict):
            continue
        typ = str(t.get("type") or "").lower()
        if typ == "user" and (t.get("userPrincipalName") or t.get("id")):
            out.append((t.get("userPrincipalName") or t.get("id")).lower())
        elif typ == "serviceprincipal" and t.get("id"):
            out.append(f"sp:{t['id']}")
            if t.get("displayName"):
                out.append(f"app:{t['displayName'].lower()}")
        elif typ == "application" and t.get("displayName"):
            out.append(f"app:{t['displayName'].lower()}")
    return tuple(dict.fromkeys(out))


# ------------------------------------------------------------------ signals -> catalogue ids

SIGNAL_IDS: dict[str, tuple[str, ...]] = {
    "credential_validation": ("SIN-001", "SIN-003"),
    "distributed_spray": ("SIN-001",),
    "user_enumeration": ("SIN-001",),
    "client_id_spoofing": ("SIN-001",),
    "failure_burst": ("SIN-002", "SPI-003"),
    "auth_cycling": ("SIN-004",),
    "ca_evasion": ("SIN-004",),
    "disabled_account": ("SIN-008",),
    "break_glass_use": ("SIN-009",),
    "threat_intel_ip": ("SIN-010",),
    "impossible_travel": ("SIN-011",),
    "novel_country": ("SIN-012", "SPI-005"),
    "hosting_network": ("SIN-013",),
    "novel_network": ("SIN-014", "SPI-006"),
    "rare_network": ("SIN-014", "SPI-006"),
    "novel_ip": ("SPI-004",),
    "new_device_prt": ("SIN-015",),
    "novel_platform": ("SIN-015",),
    "ca_gap_client": ("SIN-016", "SIN-017"),
    "ca_failure": ("SIN-017",),
    "legacy_auth": ("SIN-018",),
    "risky_protocol": ("SIN-018",),
    "mfa_fatigue": ("SIN-019",),
    "session_multi_network": ("SIN-020",),
    "device_code_lineage": ("SIN-020",),
    "risky_sign_in": ("SIN-020",),
    "dormant_identity": ("SIN-007", "SPI-007"),
    "novel_credential": ("SPI-001", "SPI-002", "SPI-009"),
    "novel_resource": ("SPI-008",),
    "volume_spike": ("SPI-010",),
    "external_app": ("AUD-045",),
    "device_registration": ("AUD-069",),
    "bulk_change": ("AUD-007", "AUD-011"),
}


def signal_ids(kind: str, kind_of_identity: str, refs=()) -> tuple[str, ...]:
    # an Azure Storage signal names its own rows (storage.signals picks them by credential and change):
    # ST_SIGNAL_IDS lists every row a kind can cover, which is not what this one covers
    ids = list(refs) + ([] if kind.startswith("st_") and refs else list(SIGNAL_IDS.get(kind, ())))
    if kind_of_identity == "sp":
        ids = [i for i in ids if not i.startswith("SIN-")]
    else:
        ids = [i for i in ids if not i.startswith("SPI-")]
    return tuple(dict.fromkeys(ids))


# ------------------------------------------------------------------ coverage of the 120 ids

TITLES: dict[str, str] = {
    "AUD-001": 'Unauthorised user creation',
    "AUD-002": 'Privileged user creation',
    "AUD-003": 'Suspicious guest invitation',
    "AUD-004": 'Guest converted to member',
    "AUD-005": 'Disabled account re-enabled',
    "AUD-006": 'Unauthorised account deletion',
    "AUD-007": 'Mass account deletion',
    "AUD-008": 'Deleted account restoration',
    "AUD-009": 'User principal name modification',
    "AUD-010": 'Suspicious password reset',
    "AUD-011": 'Bulk password resets',
    "AUD-012": 'Password policy weakening',
    "AUD-013": 'Unauthorised MFA registration',
    "AUD-014": 'Authentication method removal',
    "AUD-015": 'Default MFA method modification',
    "AUD-016": 'Suspicious phone number registration',
    "AUD-017": 'Unauthorised FIDO2 security key registration',
    "AUD-018": 'Temporary Access Pass creation',
    "AUD-019": 'Authentication methods policy modification',
    "AUD-020": 'Self-service password reset policy modification',
    "AUD-021": 'Authentication strength policy weakening',
    "AUD-022": 'Suspicious MFA re-registration request',
    "AUD-023": 'Conditional Access policy deletion',
    "AUD-024": 'Conditional Access policy disabled',
    "AUD-025": 'Policy changed to report-only',
    "AUD-026": 'User exclusion added',
    "AUD-027": 'Group exclusion added',
    "AUD-028": 'Application exclusion added',
    "AUD-029": 'Named location modification',
    "AUD-030": 'MFA requirement removed',
    "AUD-031": 'Device compliance requirement removed',
    "AUD-032": 'Session control weakening',
    "AUD-033": 'Sign-in risk policy weakening',
    "AUD-034": 'Workload identity Conditional Access modification',
    "AUD-035": 'Unauthorised application registration',
    "AUD-036": 'Unauthorised service principal creation',
    "AUD-037": 'Application secret addition',
    "AUD-038": 'Application certificate addition',
    "AUD-039": 'Application credential removal',
    "AUD-040": 'Application owner addition',
    "AUD-041": 'Service principal owner addition',
    "AUD-042": 'Redirect URI modification',
    "AUD-043": 'Application identifier URI modification',
    "AUD-044": 'Application changed to multitenant',
    "AUD-045": 'Suspicious OAuth consent',
    "AUD-046": 'Unauthorised administrator consent',
    "AUD-047": 'Delegated permission grant',
    "AUD-048": 'Application permission grant',
    "AUD-049": 'Federated identity credential addition',
    "AUD-050": 'Enterprise application SSO configuration modification',
    "AUD-051": 'Global Administrator assignment',
    "AUD-052": 'Privileged Role Administrator assignment',
    "AUD-053": 'Application Administrator assignment',
    "AUD-054": 'Authentication Administrator assignment',
    "AUD-055": 'Conditional Access Administrator assignment',
    "AUD-056": 'Suspicious PIM role activation',
    "AUD-057": 'Permanent privileged role assignment',
    "AUD-058": 'Privileged eligible assignment',
    "AUD-059": 'PIM approval policy modification',
    "AUD-060": 'Privileged group membership addition',
    "AUD-061": 'Privileged group ownership change',
    "AUD-062": 'Dynamic group membership rule modification',
    "AUD-063": 'Role-assignable group creation',
    "AUD-064": 'Custom directory role modification',
    "AUD-065": 'Federation configuration modification',
    "AUD-066": 'Unauthorised domain addition or verification',
    "AUD-067": 'Cross-tenant access policy modification',
    "AUD-068": 'External collaboration policy weakening',
    "AUD-069": 'Suspicious device registration',
    "AUD-070": 'Unauthorised device ownership modification',
    "SIN-001": 'Password spraying',
    "SIN-002": 'Brute-force authentication',
    "SIN-003": 'Credential stuffing',
    "SIN-004": 'Successful authentication following repeated failures',
    "SIN-005": 'Compromised privileged account',
    "SIN-006": 'Compromised guest account',
    "SIN-007": 'Dormant account authentication',
    "SIN-008": 'Disabled account authentication attempts',
    "SIN-009": 'Emergency access account usage',
    "SIN-010": 'Authentication from malicious IP',
    "SIN-011": 'Impossible travel',
    "SIN-012": 'Authentication from a new country',
    "SIN-013": 'Authentication from an anonymous proxy',
    "SIN-014": 'Authentication from an unexpected ASN',
    "SIN-015": 'Authentication from an unfamiliar device',
    "SIN-016": 'Authentication from an unmanaged device',
    "SIN-017": 'Authentication from a non-compliant device',
    "SIN-018": 'Suspicious legacy authentication',
    "SIN-019": 'MFA fatigue',
    "SIN-020": 'Suspicious session or token use',
    "SPI-001": 'Compromised client secret',
    "SPI-002": 'Compromised application certificate',
    "SPI-003": 'Service principal authentication brute force',
    "SPI-004": 'Authentication from a new IP',
    "SPI-005": 'Authentication from a new country',
    "SPI-006": 'Authentication from an unexpected ASN',
    "SPI-007": 'Dormant service principal authentication',
    "SPI-008": 'Service principal accessing a new resource',
    "SPI-009": 'Newly added application credential used',
    "SPI-010": 'Abnormal authentication volume',
    "COR-001": 'Suspicious login followed by MFA registration',
    "COR-002": 'Password reset followed by unfamiliar authentication',
    "COR-003": 'Account creation followed by immediate authentication',
    "COR-004": 'Account reactivation followed by authentication',
    "COR-005": 'Guest invitation followed by suspicious authentication',
    "COR-006": 'Privileged role assignment followed by authentication',
    "COR-007": 'Suspicious login followed by Conditional Access changes',
    "COR-008": 'Suspicious login followed by application registration',
    "COR-009": 'Suspicious login followed by OAuth consent',
    "COR-010": 'Suspicious login followed by privileged group changes',
    "COR-011": 'New service principal followed by authentication',
    "COR-012": 'New application secret followed by credential usage',
    "COR-013": 'New certificate followed by certificate authentication',
    "COR-014": 'New federated credential followed by authentication',
    "COR-015": 'Application permission grant followed by authentication to the associated resource',
    "COR-016": 'Application ownership change followed by unusual authentication',
    "COR-017": 'Service principal authentication followed by directory changes',
    "COR-018": 'Suspicious user and service principal using the same IP',
    "COR-019": 'Suspicious user authentication, application credential change and workload authentication',
    "COR-020": 'Suspicious user authentication, application permission grant and workload authentication',
}

# status: "yes" = a signal fires on it; "partial" = covered when it is unusual for the identity, or
# only some forms of it; "no" = out of scope, with the reason.

_AUD_RULE_IDS = {i for _, (_, ids) in AUDIT_RULES.items() for i in ids}
_PROPERTY = {"AUD-004", "AUD-005", "AUD-009", "AUD-024", "AUD-025", "AUD-026", "AUD-027", "AUD-028", "AUD-029",
             "AUD-030", "AUD-031", "AUD-032", "AUD-033", "AUD-034", "AUD-042", "AUD-043", "AUD-044", "AUD-046",
             "AUD-049", "AUD-050", "AUD-062", "AUD-063"}

COVERAGE: dict[str, tuple[str, str]] = {}
for n in range(1, 71):
    i = f"AUD-{n:03d}"
    if i in _PROPERTY:
        COVERAGE[i] = ("yes", "config_weakening / risky_change: modifiedProperties old and new values")
    elif i in ("AUD-007", "AUD-011"):
        COVERAGE[i] = ("yes", "bulk_change: one identity, many targets in one session")
    elif i == "AUD-002":
        COVERAGE[i] = ("partial", "risky_change on Add user plus Add member to role in one session; "
                                  "changed_then_used when the new account then signs in unusually")
    elif i == "AUD-016":
        COVERAGE[i] = ("partial", "risky_change on the security-info activities; the phone number itself is "
                                  "not compared")
    elif i in ("AUD-020", "AUD-021", "AUD-022", "AUD-012"):
        COVERAGE[i] = ("partial", "risky_change on the activity; its settings are not compared")
    elif i in ("AUD-056", "AUD-057", "AUD-058", "AUD-059"):
        COVERAGE[i] = ("partial", "risky_change on the PIM activity, for an actor new to it; activation time "
                                  "and duration are not compared")
    elif i == "AUD-060":
        COVERAGE[i] = ("partial", "risky_change at severity 1: entraprint does not know which groups are "
                                  "privileged (Graph inventory)")
    elif i in _AUD_RULE_IDS:
        COVERAGE[i] = ("yes", "risky_change: an activity this identity never performed before")
    else:
        COVERAGE[i] = ("no", "not mapped")
COVERAGE.update({
    "SIN-001": ("yes", "credential_validation, distributed_spray, user_enumeration, CLUSTER"),
    "SIN-002": ("yes", "failure_burst"),
    "SIN-003": ("yes", "credential_validation with confirmed passwords; CLUSTER"),
    "SIN-004": ("yes", "auth_cycling, ca_evasion (failure then success with a changed method)"),
    "SIN-005": ("yes", "Config.privileged: the analyst adds weight to signals on privileged identities"),
    "SIN-006": ("yes", "guests are profiled like members (guest_home); all novelty signals apply"),
    "SIN-007": ("yes", "dormant_identity (Config.dormant_days)"),
    "SIN-008": ("yes", "disabled_account (error 50057)"),
    "SIN-009": ("yes", "break_glass_use (Config.break_glass): any sign-in"),
    "SIN-010": ("yes", "threat_intel_ip (Config.threat_ips, IPs or CIDRs)"),
    "SIN-011": ("yes", "impossible_travel"),
    "SIN-012": ("yes", "novel_country"),
    "SIN-013": ("partial", "hosting_network (ASN list) and risky_sign_in (Identity Protection's anonymizedIPAddress); "
                           "no IP-reputation feed of its own"),
    "SIN-014": ("yes", "novel_network, rare_network"),
    "SIN-015": ("yes", "novel_platform, new_device_prt"),
    "SIN-016": ("partial", "ca_gap_client; an unmanaged device alone is not a signal"),
    "SIN-017": ("partial", "ca_failure (53000), ca_gap_client"),
    "SIN-018": ("yes", "legacy_auth, risky_protocol"),
    "SIN-019": ("yes", "mfa_fatigue"),
    "SIN-020": ("yes", "session_multi_network, device_code_lineage, risky_sign_in"),
    "SPI-001": ("yes", "novel_credential with novel_network / novel_ip"),
    "SPI-002": ("yes", "novel_credential (certificate key ids are credential keys too)"),
    "SPI-003": ("yes", "failure_burst; credential_validation on the source network (7000215)"),
    "SPI-004": ("yes", "novel_ip"),
    "SPI-005": ("yes", "novel_country"),
    "SPI-006": ("yes", "novel_network, rare_network"),
    "SPI-007": ("yes", "dormant_identity"),
    "SPI-008": ("yes", "novel_resource"),
    "SPI-009": ("yes", "novel_credential; changed_then_used names the audit that added it (COR-012)"),
    "SPI-010": ("yes", "volume_spike: sign-ins per session against the identity's own maximum"),
    "COR-001": ("yes", "risky_change (security info) joined to the session that made it, plus changed_then_used "
                       "for admin-registered methods"),
    "COR-002": ("yes", "changed_then_used: password reset or Temporary Access Pass, then an unusual sign-in"),
    "COR-003": ("yes", "changed_then_used: account created, then an unusual sign-in"),
    "COR-004": ("yes", "changed_then_used: account re-enabled, then an unusual sign-in"),
    "COR-005": ("yes", "changed_then_used: guest invited, then an unusual sign-in"),
    "COR-006": ("yes", "changed_then_used: role assigned, then an unusual sign-in"),
    "COR-007": ("yes", "config_weakening / risky_change joined to the suspicious session that made it"),
    "COR-008": ("yes", "risky_change (Add application) joined to the session that made it"),
    "COR-009": ("yes", "risky_change (Consent to application) joined to the session; related app sessions"),
    "COR-010": ("partial", "risky_change (group membership, owner) joined to the session; privileged groups are "
                           "not known"),
    "COR-011": ("yes", "changed_then_used: service principal created, then an unusual sign-in"),
    "COR-012": ("yes", "changed_then_used: secret added, then a sign-in with a credential never used before"),
    "COR-013": ("yes", "changed_then_used: certificate added, then first use"),
    "COR-014": ("partial", "changed_then_used when the credential is added with the certificates-and-secrets "
                           "activity; federated sign-ins carry federatedCredentialId, not a key id"),
    "COR-015": ("yes", "changed_then_used: app role assigned, then an unusual sign-in"),
    "COR-016": ("yes", "changed_then_used: owner added, then an unusual sign-in"),
    "COR-017": ("yes", "risky_change on the service principal's own session"),
    "COR-018": ("partial", "the source-network sessions group users and apps refused from one network; "
                           "successful user and app sign-ins sharing an IP are not linked"),
    "COR-019": ("yes", "the user session's risky_change (credential added) and the app session's "
                       "changed_then_used name each other"),
    "COR-020": ("partial", "as COR-019 for an app role assignment; the grant's resource is not compared to the "
                           "token's"),
})


# Activity names to check against your tenant's AuditLogs: wording varies between services and
# API versions, and prefix matching misses a differently worded activity silently.
VERIFY = {"AUD-012", "AUD-016", "AUD-017", "AUD-018", "AUD-019", "AUD-020", "AUD-021", "AUD-022", "AUD-056",
          "AUD-057", "AUD-059", "AUD-064", "AUD-067", "AUD-068", "AUD-070"}


def coverage_counts() -> dict[str, int]:
    out: dict[str, int] = {}
    for status, _ in COVERAGE.values():
        out[status] = out.get(status, 0) + 1
    return out


def coverage_markdown() -> str:
    """The coverage table (docs/CATALOGUE.md is this output)."""
    c = coverage_counts()
    out = ["# Detection catalogue coverage", "",
           "How entraprint covers the 120 scenarios of the *Microsoft Entra ID detection catalogue for "
           "Splunk*. Generated by `entraprint catalogue`; the mapping is in `entraprint/catalogue.py`.", "",
           f"**{c.get('yes', 0)} covered, {c.get('partial', 0)} partly covered, {c.get('no', 0)} not covered.**",
           "", "Every finding in a report lists the catalogue ids of its signals (`catalogue` on each signal "
           "and in the analysis), so a Splunk detection and an entraprint finding can be matched.", "",
           "entraprint is behavioural: most AuditLogs scenarios fire when the identity making the change has "
           "never made it before (`risky_change`), joined to the sign-in session that made it. What "
           "`modifiedProperties` shows got weaker (`config_weakening`) is reported even for identities "
           "that make such changes routinely.", ""]
    head = {"AUD": "AuditLogs", "SIN": "SignInLogs", "SPI": "ServicePrincipalSignInLogs", "COR": "Cross-source"}
    mark = {"yes": "yes", "partial": "partly", "no": "no"}
    last = None
    for i in TITLES:
        if i[:3] != last:
            last = i[:3]
            out += ["", f"## {head[last]}", "", "| ID | Scenario | Covered | How |", "|---|---|---|---|"]
        st, how = COVERAGE[i]
        if i in VERIFY:
            how += " (check the activity name in your tenant)"
        out.append(f"| {i} | {TITLES[i]} | {mark[st]} | {how} |")
    return "\n".join(out) + "\n" + kv_coverage_markdown() + st_coverage_markdown()


# ------------------------------------------------------------------ Azure Key Vault (KV-001 ... KV-031)
# The 31 rows of docs/Azure-Key-Vault-Attacks-Behaviours-Patterns.md, in its order, with its priority.
# They are not among the 120 Entra ID scenarios above (TITLES, the Splunk searches of spl.py); the
# signals of keyvault.py and the run-level block of kvreport.py cover them.

KV_TITLES: dict[str, tuple[str, str]] = {
    "KV-001": ("Stolen credentials used to access a vault", "Critical"),
    "KV-002": ("Compromised managed identity", "Critical"),
    "KV-003": ("Secret enumeration", "High"),
    "KV-004": ("Bulk secret extraction", "Critical"),
    "KV-005": ("Targeted credential theft", "Critical"),
    "KV-006": ("Low-and-slow extraction", "High"),
    "KV-007": ("Cross-vault discovery and extraction", "High"),
    "KV-008": ("Access probing / permission discovery", "High"),
    "KV-009": ("Network restriction probing", "Medium-High"),
    "KV-010": ("Privilege escalation through Azure RBAC", "Critical"),
    "KV-011": ("Abuse of vault access policies", "Critical"),
    "KV-012": ("Access-control model changed", "Critical"),
    "KV-013": ("Public exposure / network controls weakened", "High"),
    "KV-014": ("Unauthorised private endpoint changes", "High"),
    "KV-015": ("Logging disabled or redirected", "Critical"),
    "KV-016": ("Secret tampering / credential substitution", "Critical"),
    "KV-017": ("Secret availability disrupted", "High"),
    "KV-018": ("Cryptographic key misuse", "Critical"),
    "KV-019": ("Signing service abuse", "Critical"),
    "KV-020": ("Key replacement or tampering", "Critical"),
    "KV-021": ("Backup / restore abuse", "High"),
    "KV-022": ("Certificate or private-key theft", "Critical"),
    "KV-023": ("Certificate substitution", "High"),
    "KV-024": ("Destructive deletion", "Critical"),
    "KV-025": ("Permanent destruction / purge attempts", "Critical"),
    "KV-026": ("Recovery-control changes", "High"),
    "KV-027": ("Persistence through identity credentials", "Critical"),
    "KV-028": ("New identity granted vault access", "Critical"),
    "KV-029": ("Secret used for lateral movement", "Critical"),
    "KV-030": ("Request flooding / resource exhaustion", "High"),
    "KV-031": ("Automation or tooling changes", "Medium-High"),
}

KV_COVERAGE: dict[str, tuple[str, str]] = {
    "KV-001": ("yes", "Key Vault requests join the caller's sign-in session: the session's sign-in signals (new "
                      "country, network, client, token replay) and its Key Vault signals are judged together; "
                      "`kv_from_new_ip`, `kv_new_vault`, `kv_new_object`"),
    "KV-002": ("yes", "`kv_new_vault` / `kv_new_object` for a managed identity (ManagedIdentitySignInLogs give its "
                      "app id; severity 3 when it reads from a vault it never used), `kv_from_new_ip`"),
    "KV-003": ("yes", "`kv_enum_then_read` (a list, then reads of `kv_enum_reads` distinct secrets within "
                      "`kv_enum_window`); listing across vaults: `kv_cross_vault`"),
    "KV-004": ("yes", "`kv_bulk_read`: `kv_bulk_distinct` distinct secrets within `kv_bulk_window`, beyond the "
                      "identity's own largest burst"),
    "KV-005": ("yes", "`kv_first_critical`: a `kv_critical` object read for the first time in "
                      "`kv_first_critical_days` days (also for an identity with no Key Vault history)"),
    "KV-006": ("yes", "`kv_coverage_growth`: `kv_coverage_new` objects first read within `kv_coverage_days` days "
                      "(severity 3 when spread over 3 or more days)"),
    "KV-007": ("yes", "`kv_cross_vault`: `kv_cross_vaults` vaults within `kv_cross_window`, outside `kv_approved`"),
    "KV-008": ("yes", "`kv_denied_then_success` (`kv_denied_min` refusals then success on the same object within "
                      "`kv_denied_window`; severity 2 right after a grant to the caller: role propagation), "
                      "`kv_access_probing` (refusals on many objects, or `kv_probe_names` distinct names refused or "
                      "not found within `kv_probe_window`); refusals of a disabled object are availability, not "
                      "probing; unauthenticated probing per IP in the run's Key Vault block"),
    "KV-009": ("yes", "`kv_firewall_denied` (firewall refusals; severity 2 when access then succeeds from another "
                      "address)"),
    "KV-010": ("yes", "`kv_access_grant` for role assignments on a vault (or a resource group, subscription or "
                      "management group with a Key Vault role), severity 3 for a self-grant or a principal with little "
                      "history; `kv_grant_then_use`, correlated on the grantee's object id"),
    "KV-011": ("yes", "`kv_access_grant` for access-policy writes (permissions listed), `kv_grant_then_use` within "
                      "`kv_grant_window` (also for a principal in a full vault definition whose previous policies are "
                      "unknown: severity 2, 3 for a principal new to the baseline)"),
    "KV-012": ("partial", "`kv_rbac_model_change` from the Activity Log request body; the effective permissions "
                          "after the change need configuration snapshots"),
    "KV-013": ("partial", "`kv_network_weakened`: public network access enabled, firewall default Allow, broad IP "
                          "rules, from the Activity Log request body (removed virtual-network rules are not "
                          "compared: no configuration snapshots)"),
    "KV-014": ("partial", "`kv_private_endpoint_change` (any private endpoint connection change; whether the "
                          "network is recognised needs a network inventory)"),
    "KV-015": ("yes", "`kv_logging_disabled` (diagnostic setting deleted; AuditEvent present and disabled, or no "
                      "longer exported by a setting that exported it; changed), and vault silence in the run's Key "
                      "Vault block (severity 3 while the vault's callers keep signing in)"),
    "KV-016": ("partial", "`kv_tamper`: secrets written by an identity that never wrote to the vault (the "
                          "application reading the new version needs application logs)"),
    "KV-017": ("partial", "`kv_delete_burst` and `kv_tamper` see the change; the failures that follow need "
                          "application telemetry"),
    "KV-018": ("yes", "`kv_crypto_unusual`: crypto volume beyond `kv_crypto_factor` x the identity's largest, keys "
                      "new to the caller"),
    "KV-019": ("partial", "`kv_crypto_unusual` (signing by an identity that only managed keys, severity 3); release "
                          "windows need CI/CD or signing-service logs"),
    "KV-020": ("yes", "`kv_tamper` (KeyCreate, KeyImport, KeyUpdate, KeyRotate by an identity that never wrote to "
                      "the vault; imports severity 3)"),
    "KV-021": ("yes", "`kv_backup` (a backup by an identity that never made one: protected blobs, so movement, not "
                      "plaintext extraction; a restore into a vault the identity never restored into)"),
    "KV-022": ("partial", "`kv_cert_key_read`: the backing secret of a certificate read by a new caller; "
                          "`kv_key_release` (Secure Key Release / key export by an identity that never released); "
                          "exportability needs a certificate inventory"),
    "KV-023": ("yes", "`kv_tamper` (certificate import, create, update, issuer and policy changes by a new writer)"),
    "KV-024": ("yes", "`kv_delete_burst` (`kv_delete_min` objects within `kv_delete_window`, a first delete, a "
                      "vault deletion)"),
    "KV-025": ("yes", "`kv_purge` (any purge attempt, successful or denied, of objects or of a deleted vault "
                      "through the Activity Log; delete then purge)"),
    "KV-026": ("partial", "`kv_recover_ctrl` (soft delete, purge protection, retention in the Activity Log request "
                          "body); `kv_policy_recovery` in the run's Key Vault block when the Activity Log's Policy "
                          "records report a vault non-compliant with a soft delete or purge protection definition; "
                          "vaults created without protection and no such policy need a configuration inventory"),
    "KV-027": ("yes", "the existing `changed_then_used` / `novel_credential` signals (AuditLogs and sign-ins) in the "
                      "same session as the identity's Key Vault reads"),
    "KV-028": ("yes", "`kv_access_grant` to a principal with little history, then `kv_grant_then_use`; the "
                      "principal's creation is in AuditLogs (`new_identity`)"),
    "KV-029": ("no", "needs the destinations' authentication logs (database, storage, other subscriptions)"),
    "KV-030": ("partial", "`kv_flood` (throttling, 429, and volume beyond the identity's largest session); latency "
                          "and failure metrics need Azure Monitor metrics"),
    "KV-031": ("yes", "`kv_new_client` (Key Vault client new for the identity; scripted clients severity 2), "
                      "`kv_enum_then_read`, authenticated object-name probing (`kv_access_probing`), unauthenticated "
                      "name probing in the run's block"),
}

KV_SIGNAL_IDS: dict[str, tuple[str, ...]] = {
    "kv_bulk_read": ("KV-004",),
    "kv_enum_then_read": ("KV-003", "KV-031"),
    "kv_new_vault": ("KV-001", "KV-002"),
    "kv_new_object": ("KV-001", "KV-002"),
    "kv_coverage_growth": ("KV-006",),
    "kv_first_critical": ("KV-005",),
    "kv_cross_vault": ("KV-007",),
    "kv_cert_key_read": ("KV-022",),
    "kv_denied_then_success": ("KV-008",),
    "kv_access_probing": ("KV-008", "KV-031"),
    "kv_key_release": ("KV-022",),
    "kv_firewall_denied": ("KV-009",),
    "kv_from_new_ip": ("KV-001",),
    "kv_new_client": ("KV-031",),
    "kv_crypto_unusual": ("KV-018", "KV-019"),
    "kv_tamper": ("KV-016", "KV-020", "KV-023"),
    "kv_backup": ("KV-021",),
    "kv_delete_burst": ("KV-024", "KV-017"),
    "kv_purge": ("KV-025",),
    "kv_recover_ctrl": ("KV-026",),
    "kv_access_grant": ("KV-010", "KV-011", "KV-028"),
    "kv_grant_then_use": ("KV-010", "KV-011", "KV-028"),
    "kv_rbac_model_change": ("KV-012",),
    "kv_network_weakened": ("KV-013",),
    "kv_private_endpoint_change": ("KV-014",),
    "kv_logging_disabled": ("KV-015",),
    "kv_flood": ("KV-030",),
    # run-level findings (kvreport.py)
    "kv_silence": ("KV-015",),
    "kv_unauth_probing": ("KV-008", "KV-031"),
    "kv_unapproved_caller": ("KV-007",),
    "kv_policy_recovery": ("KV-026",),   # Azure Policy: a vault non-compliant with a soft delete / purge protection definition
}
SIGNAL_IDS.update({k: v for k, v in KV_SIGNAL_IDS.items()})


# Key Vault behaviours without a Splunk search of their own (spl_kv.py has one for every other row), and why.
KV_NO_SPL: dict[str, str] = {
    "KV-017": "needs application telemetry to see the failures that follow; the engine's kv_delete_burst / "
              "kv_tamper see the change (KV-024, KV-016 have searches)",
    "KV-027": "the AuditLogs credential activity names the application object, not the service principal the "
              "Key Vault records name; the engine joins them in the identity's session",
    "KV-029": "needs the destinations' authentication logs",
}


def kv_coverage_markdown() -> str:
    """The Key Vault coverage table (appended to docs/CATALOGUE.md)."""
    n = {"yes": 0, "partial": 0, "no": 0}
    for st, _ in KV_COVERAGE.values():
        n[st] += 1
    out = ["", "## Azure Key Vault (KV)", "",
           "The 31 behaviours of *Azure Key Vault: attacks, behaviours and patterns to monitor* "
           "(docs/Azure-Key-Vault-Attacks-Behaviours-Patterns.md), from Key Vault `AuditEvent` records and the Azure "
           "Activity Log joined to the identities' sign-in sessions (README, \"Azure Key Vault\"). They are not among "
           "the 120 scenarios above. Every row has a Splunk search of its own (`entraprint spl`, spl/KV-0NN.spl, "
           "and the app's alerts), except " + ", ".join(KV_NO_SPL) + " (the Search column says why).", "",
           f"**{n['yes']} covered, {n['partial']} partly covered, {n['no']} not covered.**", "",
           "| ID | Behaviour | Priority | Covered | How | Search |", "|---|---|---|---|---|---|"]
    mark = {"yes": "yes", "partial": "partly", "no": "no"}
    for i, (title, prio) in KV_TITLES.items():
        st, how = KV_COVERAGE[i]
        out.append(f"| {i} | {title} | {prio} | {mark[st]} | {how} | {('no: ' + KV_NO_SPL[i]) if i in KV_NO_SPL else 'yes'} |")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ Azure Storage (ST-001 ... ST-040)
# docs/Azure-Storage-Attacks-Behaviours-Patterns.md. Not among the 120 scenario ids above: the signals of
# storage.py and the run-level block of streport.py cover them.

ST_TITLES: dict[str, tuple[str, str]] = {
    "ST-001": ("Account key listed (credential access)", "High"),
    "ST-002": ("Listed key then used from a new place", "Critical"),
    "ST-003": ("Account key regenerated", "High"),
    "ST-004": ("Account key leaked / used widely", "Critical"),
    "ST-005": ("One SAS used from many places", "High"),
    "ST-006": ("SAS first used from a public IP / used for unusual operations", "High"),
    "ST-007": ("Public container enumeration / blob hunting", "High"),
    "ST-008": ("Anonymous read of data", "High"),
    "ST-009": ("Account opened to public blob access", "Critical"),
    "ST-010": ("Container access level changed to public", "High"),
    "ST-011": ("Shared Key re-enabled", "High"),
    "ST-012": ("Authenticated discovery burst", "Medium"),
    "ST-013": ("Bulk read / exfiltration", "Critical"),
    "ST-014": ("Low-and-slow read coverage", "High"),
    "ST-015": ("AzCopy / bulk tool from a new identity", "Medium"),
    "ST-016": ("Server-side copy to another account", "High"),
    "ST-017": ("Cross-tenant object replication", "Critical"),
    "ST-018": ("Mass deletion", "Critical"),
    "ST-019": ("Account deleted", "Critical"),
    "ST-020": ("Data protection removed before impact", "Critical"),
    "ST-021": ("Lifecycle-triggered deletion", "High"),
    "ST-022": ("Ransom by customer-managed key / encryption scope", "Critical"),
    "ST-023": ("Mass overwrite / encrypt in place", "Critical"),
    "ST-024": ("Malware upload / hosting", "High"),
    "ST-025": ("Static website / phishing hosting", "High"),
    "ST-026": ("Network controls weakened", "High"),
    "ST-027": ("Storage logging or Defender disabled", "Critical"),
    "ST-028": ("Privilege grant then data access", "Critical"),
    "ST-029": ("New credential on an app then storage access", "High"),
    "ST-030": ("User delegation key minted", "Medium"),
    "ST-031": ("SAS issued through ARM / SAS policy violated", "Medium"),
    "ST-032": ("SFTP / local-user persistence", "High"),
    "ST-033": ("Denied then successful access (probing)", "Medium"),
    "ST-034": ("New country / ASN / app / Tor for a credential", "High"),
    "ST-035": ("Geo-replica read / failover", "Medium"),
    "ST-036": ("Cloud Shell profile access", "Medium"),
    "ST-037": ("Code injection via storage triggers", "High"),
    "ST-038": ("C2 over blob metadata", "Low"),
    "ST-039": ("Queue / table bulk read or destroy", "Medium"),
    "ST-040": ("Request flooding / throttling", "Medium"),
}

ST_COVERAGE: dict[str, tuple[str, str]] = {
    "ST-001": ("yes", "`st_list_keys` (severity 2 for a caller that never listed keys, 1 when routine; a Start-only "
                      "record counts)"),
    "ST-002": ("yes", "`st_key_listed_then_used`: listKeys by one caller, then the account key (`AccountKey`) or a "
                      "service / account SAS signed with an account key from an address new for that credential and "
                      "not the lister's own, within `st_listkeys_window`, on both sessions"),
    "ST-003": ("yes", "`st_regenerate_key` (severity 2 for a caller that never regenerated a key)"),
    "ST-004": ("partial", "`st_cred_spread`: one key from `st_spread_ips` addresses in a session, or over 24 h across "
                          "its sessions of the run; countries are not in storage logs (networks by /24)"),
    "ST-005": ("partial", "`st_cred_spread`: one SAS from `st_sas_networks` public /24 networks in a session, or "
                          "over 24 h across its sessions of the run (no countries)"),
    "ST-006": ("yes", "`st_cred_new_network` for a SAS (public address new for the SAS's signing key and the "
                      "account), with `st_bulk_read` at the first-seen thresholds when it reads in bulk; `st_new_sas` "
                      "when a credential that always used one SAS presents another"),
    "ST-007": ("yes", "`st_blob_hunting`: an anonymous source with `st_hunt_paths` distinct paths, most failing"),
    "ST-008": ("yes", "`st_anonymous`: anonymous success on an account with no anonymous success in the baseline"),
    "ST-009": ("yes", "`st_public_access` (allowBlobPublicAccess true in the Activity Log), then "
                      "`st_public_then_read` on the anonymous session within `st_public_window`; a finding in the block"),
    "ST-010": ("yes", "`st_public_access` (container publicAccess Blob / Container; SetContainerACL by a new caller: "
                      "the level is not logged), `st_public_then_read`"),
    "ST-011": ("partial", "`st_shared_key_enabled` and a finding; the first key / SAS use after it is followed by "
                          "`st_cred_new_network`, not joined"),
    "ST-012": ("yes", "`st_enum` (`st_enum_lists` list calls or `st_enum_containers` containers within "
                      "`st_enum_window`, 3x the caller's most), `st_enum_then_read`, `st_cross_account`"),
    "ST-013": ("yes", "`st_bulk_read`: `st_bulk_objects` distinct objects, `st_bulk_bytes` bytes or "
                      "`st_bulk_containers` containers within `st_bulk_window`, `st_bulk_factor` x the caller's most; "
                      "the first-seen thresholds (`st_bulk_new_objects`, `st_bulk_new_bytes`) for a caller or "
                      "credential new to the account or reading from a new network, once the baseline is past its "
                      "warm-up (a rotated key inherits its client family's most)"),
    "ST-014": ("yes", "`st_coverage_growth`: distinct objects read over 24 h (this run and the baseline's last days) "
                      "`st_coverage_factor` x the caller's most in a day"),
    "ST-015": ("yes", "`st_new_client` (AzCopy, Storage Explorer, rclone new for the caller: severity 2; scripted "
                      "clients 1)"),
    "ST-016": ("partial", "`st_copy_external`: server-side copies to an account outside the run's and the baseline's "
                          "(`st_copy_min` within `st_copy_window`: severity 3). The destination comes from "
                          "destinationUri / sourceUri, whose Event Hub names are unconfirmed: without them a copy-source "
                          "burst out of the account (CopyBlobSource) is severity 2 (destination not named), and its "
                          "objects count as reads in `st_bulk_read`"),
    "ST-017": ("yes", "`st_replication`: an object replication policy to an account the baseline never saw, or "
                      "allowCrossTenantReplication enabled"),
    "ST-018": ("yes", "`st_delete_burst`: `st_delete_min` objects (above `st_bulk_factor` x the caller's most), "
                      "`st_delete_containers` containers deleted from (above twice the caller's most), or whole "
                      "containers / shares / file systems deleted (two or more above the caller's most: high; "
                      "`st_delete_containers`: critical; one `st_critical` container: high) within "
                      "`st_delete_window`; `st_snapshot_delete`"),
    "ST-019": ("yes", "`st_account_deleted` (severity 3 for two or more in a session)"),
    "ST-020": ("yes", "`st_protection_removed`: soft delete, container soft delete, versioning, change feed or "
                      "point-in-time restore turned off (a change from on: a re-applied template is not), immutability "
                      "policy deleted, legal hold cleared, lock deleted; one is high, two or a deletion or overwrite "
                      "after it in the session critical"),
    "ST-021": ("yes", "`st_lifecycle_delete`: a changed lifecycle policy (the same policy written again says "
                      "nothing): an account-wide base-blob delete rule at 0-1 days critical, any delete rule written by "
                      "a caller that never wrote one or an account-wide one high, prefix and snapshot / version rules of "
                      "the usual caller medium; tier to Archive (1)"),
    "ST-022": ("partial", "`st_encryption_change` (keySource to a customer-managed key, encryption scopes); the key's "
                          "deletion is in the Key Vault records"),
    "ST-023": ("partial", "`st_overwrite_burst`: objects read and rewritten in place, or read, written again under "
                          "new names and deleted (encryption by copy), within `st_overwrite_window` (exact while the "
                          "run's object-hash budget lasts, then a coordinated hash sample, scaled up); `st_tier_min` "
                          "objects moved to another access tier (SetBlobTier: high). A blind overwrite (no read "
                          "first) and renames to one extension (RenamePath) are not told from normal writes; the "
                          "write:read ratio is not followed"),
    "ST-024": ("partial", "`st_executable_upload` (an executable or archive uploaded by a caller that never did); "
                          "malware scanning results and Defender alerts as context in the block"),
    "ST-025": ("partial", "`st_static_website` (static website enabled in the Activity Log, uploads to $web); page "
                          "content is not seen"),
    "ST-026": ("yes", "`st_network_weakened`: public network access, firewall default Allow, broad IP rules, "
                      "resource instance rules, lower TLS"),
    "ST-027": ("yes", "`st_logging_disabled`: a diagnostic setting deleted, or written so it stops exporting a "
                      "storage category it exported (StorageRead: critical; StorageWrite / StorageDelete: high; the "
                      "audit and allLogs groups count as all three) or sends the logs to another destination; "
                      "Defender for Storage settings changed; and `st_silence` in the block"),
    "ST-028": ("yes", "`st_access_grant` (storage data roles at the account or, for storage roles, a parent scope), "
                      "then `st_grant_then_use` within `st_grant_window`"),
    "ST-029": ("partial", "the existing `changed_then_used` / `novel_credential` signals (AuditLogs and sign-ins) in "
                          "the same session as the application's storage requests"),
    "ST-030": ("partial", "`st_sas_issued` for GetUserDelegationKey by a caller that never minted one and the ARM "
                          "action; requests with a user delegation SAS are a credential of their delegating principal "
                          "(`skoid`), whose object id is listed with the session, not joined to that principal's own "
                          "sessions"),
    "ST-031": ("partial", "`st_sas_issued` (listAccountSas / listServiceSas); SAS policy violations are not in the "
                          "Event Hub schema"),
    "ST-032": ("yes", "`st_sftp_local_user` (SFTP / local users enabled, a local user written) and its use by the "
                      "local user credential afterwards (severity 3)"),
    "ST-033": ("yes", "`st_denied_then_success` (`st_denied_min` refusals then success within `st_denied_window`)"),
    "ST-034": ("partial", "`st_cred_new_network` (a network new for the credential or identity and for the account), "
                          "`st_new_client`; countries, ASNs and Tor need IP enrichment of storage addresses"),
    "ST-035": ("partial", "`st_failover` (an account failover); reads of the -secondary endpoint are not told apart"),
    "ST-036": ("no", "needs the Cloud Shell file shares' owners"),
    "ST-037": ("no", "needs the function and Event Grid trigger containers' inventory"),
    "ST-038": ("no", "periodic metadata polling is not followed"),
    "ST-039": ("partial", "queue and table reads and deletes count in `st_bulk_read` and `st_delete_burst` like blobs"),
    "ST-040": ("yes", "`st_flood`: `st_throttle_min` throttled requests (429 / 503 ServerBusy) in a session"),
}

ST_SIGNAL_IDS: dict[str, tuple[str, ...]] = {
    "st_bulk_read": ("ST-013",),
    "st_enum": ("ST-012",),
    "st_enum_then_read": ("ST-012", "ST-013"),
    "st_cross_account": ("ST-012",),
    "st_new_account": ("ST-034", "ST-013"),
    "st_new_container": ("ST-013",),
    # its own catalogue ids depend on the credential (storage.signals: ST-006 for a SAS); ST-002 needs the
    # listKeys before it (st_key_listed_then_used)
    "st_cred_new_network": ("ST-034", "ST-006"),
    "st_cred_spread": ("ST-004", "ST-005"),
    "st_new_sas": ("ST-006", "ST-031"),
    "st_new_client": ("ST-015",),
    "st_anonymous": ("ST-008",),
    "st_blob_hunting": ("ST-007",),
    "st_public_then_read": ("ST-009", "ST-010", "ST-008"),
    "st_list_keys": ("ST-001",),
    "st_key_listed_then_used": ("ST-002", "ST-001"),
    "st_regenerate_key": ("ST-003",),
    "st_sas_issued": ("ST-030", "ST-031"),
    "st_public_access": ("ST-009", "ST-010"),
    "st_shared_key_enabled": ("ST-011",),
    "st_network_weakened": ("ST-026",),
    "st_protection_removed": ("ST-020",),
    "st_lifecycle_delete": ("ST-021",),
    "st_replication": ("ST-017",),
    "st_sftp_local_user": ("ST-032",),
    "st_logging_disabled": ("ST-027",),
    "st_account_deleted": ("ST-019",),
    "st_encryption_change": ("ST-022",),
    "st_access_grant": ("ST-028",),
    "st_grant_then_use": ("ST-028",),
    "st_delete_burst": ("ST-018",),
    "st_snapshot_delete": ("ST-018", "ST-020"),
    "st_overwrite_burst": ("ST-023",),
    "st_denied_then_success": ("ST-033",),
    "st_change_denied": ("ST-033",),
    "st_copy_external": ("ST-016",),
    "st_static_website": ("ST-025",),
    "st_executable_upload": ("ST-024",),
    "st_flood": ("ST-040",),
    "st_coverage_growth": ("ST-014",),
    "st_failover": ("ST-035",),
    # run-level findings (streport.py)
    "st_silence": ("ST-027",),
    "st_malware": ("ST-024",),
}
SIGNAL_IDS.update({k: v for k, v in ST_SIGNAL_IDS.items()})


# Azure Storage behaviours without a Splunk search of their own (spl_st.py has one for every other row), and why.
ST_NO_SPL: dict[str, str] = {
    "ST-029": "the AuditLogs credential activity names the application object, not the service principal the "
              "storage requests name; the engine joins them in the identity's session",
    "ST-036": "needs the Cloud Shell file shares' owners",
    "ST-037": "needs the function and Event Grid trigger containers' inventory",
    "ST-038": "periodic metadata polling is not followed",
    "ST-039": "queue and table reads and deletes count in the ST-013 and ST-018 searches like blobs",
}


def st_coverage_markdown() -> str:
    """The Azure Storage coverage table (appended to docs/CATALOGUE.md)."""
    n = {"yes": 0, "partial": 0, "no": 0}
    for st, _ in ST_COVERAGE.values():
        n[st] += 1
    out = ["", "## Azure Storage (ST)", "",
           "The 40 behaviours of *Azure Storage: attacks, behaviours and patterns to monitor* "
           "(docs/Azure-Storage-Attacks-Behaviours-Patterns.md), from Storage resource logs (StorageRead, StorageWrite, "
           "StorageDelete) and the Azure Activity Log joined to the identities' sign-in sessions, or to the credential "
           "(account key, SAS, local user) or anonymous caller when there is no identity (README, \"Azure Storage\"). "
           "They are not among the 120 scenarios above. Every row has a Splunk search of its own (`entraprint spl`, "
           "spl/ST-0NN.spl, and the app's alerts), except " + ", ".join(ST_NO_SPL) + " (the Search column says why).", "",
           f"**{n['yes']} covered, {n['partial']} partly covered, {n['no']} not covered.**", "",
           "| ID | Behaviour | Priority | Covered | How | Search |", "|---|---|---|---|---|---|"]
    mark = {"yes": "yes", "partial": "partly", "no": "no"}
    for i, (title, prio) in ST_TITLES.items():
        st, how = ST_COVERAGE[i]
        out.append(f"| {i} | {title} | {prio} | {mark[st]} | {how} | "
                   f"{('no: ' + ST_NO_SPL[i]) if i in ST_NO_SPL else 'yes'} |")
    return "\n".join(out) + "\n"
