"""Splunk searches (SPL) for the 120 scenarios of the Entra ID detection catalogue (and, from spl_kv.py,
the Azure Key Vault behaviours KV-0NN; from spl_st.py, the Azure Storage behaviours ST-0NN), generated from
entraprint's own mapping (catalogue.py) and thresholds (Config), so the two stay in step.

`entraprint spl --out DIR` writes one .spl file per catalogue id and DETECTIONS.md, which gives
each search the catalogue's detection-engineering fields: classification, telemetry, logic,
triage and assurance.

Conventions
* Data: Event Hub diagnostic records, one record per Splunk event, as the Splunk Add-on for
  Microsoft Cloud Services indexes them (sourcetype mscs:azure:eventhub). Fields are the JSON
  paths of the record ('properties.activityDisplayName'...). Set --index / --sourcetype.
* Every search is self-contained: it normalises its own fields, sets its own time range
  (earliest/latest in the search) and reports the last hour, so it can be scheduled hourly.
* Searches that judge "unusual" use a 30-day look-back in the same search, as entraprint does:
  a change or sign-in is flagged when the identity has not done it before in the window.
* Comments use ``` ... ``` (Splunk 8.1+). Lines marked TUNE are where tenants differ.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .catalogue import (AUDIT_RULES, BULK_ACTIVITIES, COVERAGE, KV_COVERAGE, KV_TITLES, PRIVILEGED_ROLES, ST_COVERAGE,
                        ST_TITLES, TITLES, VERIFY)
from .config import HOSTING_ASNS, LEGACY_CLIENTS, Config

LOOKBACK = "-30d@d"
RECENT = '"-65m@m"'  # report what was first seen in the last hour (+5 min of Event Hub lag)
HIGH_RISK_SCOPES = ("Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.Read.All", "Files.ReadWrite.All",
                    "Sites.Read.All", "Sites.ReadWrite.All", "Directory.ReadWrite.All", "User.ReadWrite.All",
                    "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All",
                    "RoleManagement.ReadWrite.Directory", "full_access_as_app", "EWS.AccessAsUser.All",
                    "offline_access", "Chat.Read", "ChannelMessage.Read.All")
SCOPE_RE = "|".join(x.replace(".", "\\.") for x in HIGH_RISK_SCOPES)
HIGH_RISK_RISKS = "anonymized|malicious|unfamiliar|tokenIssuerAnomaly|anomalousToken|attackerinTheMiddle"


@dataclass
class Detection:
    id: str
    severity: str          # low | medium | high | critical (Key Vault: the catalogue's Critical priority)
    mitre: str
    spl: str
    window: str
    false_positives: str
    investigate: str
    telemetry: str = ""


def title(cid: str) -> str:
    """The catalogue title of an Entra ID scenario (TITLES), a Key Vault (KV_TITLES) or an Azure Storage
    (ST_TITLES) behaviour."""
    return TITLES[cid] if cid in TITLES else KV_TITLES[cid][0] if cid in KV_TITLES else ST_TITLES[cid][0]


def coverage(cid: str) -> tuple[str, str]:
    return COVERAGE[cid] if cid in COVERAGE else KV_COVERAGE[cid] if cid in KV_COVERAGE else ST_COVERAGE[cid]


def _st_list(sourcetype: str) -> str:
    sts = [x.strip() for x in str(sourcetype).split(",") if x.strip()]
    if len(sts) > 1:
        return f'sourcetype IN ({", ".join(chr(34) + x + chr(34) for x in sts)})'
    return f'sourcetype="{sourcetype}"'


def kv_base(index: str = "azure", sourcetype: str = "mscs:azure:eventhub") -> str:
    """The Key Vault records: index and sourcetype, then raw terms that select them cheaply
    (spl_kv.KV_TERMS); the app's `entraprint_kv` macro has the same definition."""
    from .spl_kv import KV_TERMS
    sts = [x.strip() for x in str(sourcetype).split(",") if x.strip()]
    if len(sts) > 1:   # e.g. "mscs:azure:eventhub,mscs:azure:security:alert" (README, "Azure Key Vault")
        return f'index={index} sourcetype IN ({", ".join(chr(34) + x + chr(34) for x in sts)}) {KV_TERMS}'
    return f'index={index} sourcetype="{sourcetype}" {KV_TERMS}'


def st_base(index: str = "azure", sourcetype: str = "mscs:azure:eventhub") -> str:
    """The Azure Storage records: index and sourcetype, then raw terms that select them cheaply
    (spl_st.ST_TERMS); the app's `entraprint_storage` macro has the same definition."""
    from .spl_st import ST_TERMS
    return f"index={index} {_st_list(sourcetype)} {ST_TERMS}"


def _ip_test(x: str) -> str:
    x = x.strip()
    return f'cidrmatch("{x}", src_ip)' if "/" in x else f'src_ip="{x}"'


def _q(xs) -> str:
    return ", ".join(f'"{x}"' for x in xs)


def _activities(cid: str) -> list[str]:
    """The AuditLogs activity names entraprint maps to a catalogue id, as Microsoft writes them."""
    names = []
    for k, (_, ids) in AUDIT_RULES.items():
        if cid in ids:
            names.append(_title(k))
    return names


def _title(prefix: str) -> str:
    """'add member to role' -> 'Add member to role' (activity names are sentence case)."""
    return prefix[:1].upper() + prefix[1:].replace("(pim", "(PIM").replace(" pim ", " PIM ").replace("sspr", "SSPR")


class Builder:
    def __init__(self, cfg: Config, index: str = "azure", sourcetype: str = "mscs:azure:eventhub",
                 base: str | None = None, kv: str | None = None, st: str | None = None):
        self.cfg = cfg
        self.base = base or f'index={index} sourcetype="{sourcetype}"'
        self.kv = kv or kv_base(index, sourcetype)
        self.st = st or st_base(index, sourcetype)
        self.hosting = _q(sorted(str(a) for a in {*HOSTING_ASNS, *cfg.hosting_asns}))
        self.legacy = _q(sorted(LEGACY_CLIENTS))

    # ------------------------------------------------------------------ building blocks
    def audit(self, terms: str = "", earliest: str = "-65m@m") -> str:
        return (f"{self.base} category=AuditLogs {terms} earliest={earliest} latest=now\n"
                "| eval activity='properties.activityDisplayName', result='properties.result',\n"
                "       actor=lower(coalesce('properties.initiatedBy.user.userPrincipalName', "
                "'properties.initiatedBy.app.displayName', 'properties.initiatedBy.app.servicePrincipalId')),\n"
                "       actor_ip='properties.initiatedBy.user.ipAddress',\n"
                "       target_upn=mvmap('properties.targetResources{}.userPrincipalName', "
                "lower('properties.targetResources{}.userPrincipalName')),\n"
                "       target=coalesce(target_upn, 'properties.targetResources{}.displayName')\n"
                '| where result="success"')

    @staticmethod
    def props() -> str:
        """One row per target and modified property: each target keeps its own old/new values."""
        return ("| spath path=properties.targetResources{} output=tr\n"
                "| mvexpand tr\n"
                "| spath input=tr path=displayName output=t_name\n"
                "| spath input=tr path=userPrincipalName output=t_upn\n"
                "| spath input=tr path=type output=t_type\n"
                "| spath input=tr path=modifiedProperties{} output=mp\n"
                "| mvexpand mp\n"
                "| spath input=mp path=displayName output=prop\n"
                "| spath input=mp path=oldValue output=old\n"
                "| spath input=mp path=newValue output=new\n"
                '| eval t=coalesce(t_upn, t_name), old_v=trim(replace(old, "[\\[\\]\\"]", "")), '
                'new_v=trim(replace(new, "[\\[\\]\\"]", ""))')

    @staticmethod
    def role_name() -> str:
        return ("| eval mp=mvzip('properties.targetResources{}.modifiedProperties{}.displayName', "
                "'properties.targetResources{}.modifiedProperties{}.newValue', \"=\"),\n"
                '       role=trim(replace(mvindex(mvfilter(match(mp, "^Role\\.DisplayName=")), 0), '
                '"^Role\\.DisplayName=|\\"", ""))')

    def signin(self, terms: str = "", earliest: str = "-65m@m", cats: str = "category=SignInLogs") -> str:
        return (f"{self.base} {cats} {terms} earliest={earliest} latest=now\n"
                "| eval user=lower('properties.userPrincipalName'), app='properties.appDisplayName',\n"
                "       src_ip='properties.ipAddress', asn='properties.autonomousSystemNumber',\n"
                "       country='properties.location.countryOrRegion', city='properties.location.city',\n"
                "       error_code=tonumber('properties.status.errorCode'), failure='properties.status.failureReason',\n"
                "       ca_status='properties.conditionalAccessStatus', client_app='properties.clientAppUsed',\n"
                "       protocol='properties.authenticationProtocol', auth_req='properties.authenticationRequirement',\n"
                "       device_id='properties.deviceDetail.deviceId', managed='properties.deviceDetail.isManaged',\n"
                "       compliant='properties.deviceDetail.isCompliant', os='properties.deviceDetail.operatingSystem',\n"
                "       browser='properties.deviceDetail.browser', ua='properties.userAgent',\n"
                "       risk='properties.riskLevelDuringSignIn', risk_agg='properties.riskLevelAggregated',\n"
                "       risk_events=mvjoin('properties.riskEventTypes_v2{}', \",\"), user_type='properties.userType',\n"
                "       session_id='properties.sessionId', ok=if(error_code=0, 1, 0),\n"
                "       lat=tonumber('properties.location.geoCoordinates.latitude'), "
                "lon=tonumber('properties.location.geoCoordinates.longitude')")

    def suspicious(self) -> str:
        """entraprint's sign-in red flags that need no history (TUNE: the hosting ASN list)."""
        return (f"| eval hosting=if(in(asn, {self.hosting}), 1, 0), legacy=if(in(client_app, {self.legacy}), 1, 0),\n"
                '       suspicious=if(in(risk, "medium", "high") OR in(risk_agg, "medium", "high") OR hosting=1 '
                f'OR legacy=1 OR in(protocol, "deviceCode", "ropc") OR match(risk_events, "(?i){HIGH_RISK_RISKS}"), 1, 0)')

    def sp(self, terms: str = "", earliest: str = "-65m@m") -> str:
        return (f"{self.base} category=ServicePrincipalSignInLogs {terms} earliest={earliest} latest=now\n"
                "| eval sp_id='properties.servicePrincipalId', sp=coalesce('properties.servicePrincipalName', "
                "'properties.appDisplayName'),\n"
                "       app_id='properties.appId', src_ip='properties.ipAddress', asn='properties.autonomousSystemNumber',\n"
                "       country='properties.location.countryOrRegion', resource='properties.resourceDisplayName',\n"
                "       resource_id='properties.resourceId', error_code=tonumber('properties.status.errorCode'),\n"
                "       cred_type='properties.clientCredentialType', key_id='properties.servicePrincipalCredentialKeyId',\n"
                "       thumbprint='properties.servicePrincipalCredentialThumbprint', "
                "fic_id='properties.federatedCredentialId', ok=if(error_code=0, 1, 0)")

    @staticmethod
    def new_for(by: str, what: str = "") -> str:
        """First seen in the look-back, in the last hour; identities new to the window are left out
        (everything is new for them: see the dormant and new-account searches)."""
        return (f"| eventstats min(_time) as identity_first by {by.split()[0]}\n"
                f"| stats min(_time) as first_seen max(_time) as last_seen min(identity_first) as identity_first "
                f"count {what} by {by}\n"
                f"| where first_seen>=relative_time(now(), {RECENT}) AND identity_first<first_seen-86400\n"
                "| convert ctime(first_seen) ctime(last_seen)")

    def audit_new(self, cid: str, activities=None, extra: str = "") -> str:
        acts = activities or _activities(cid)
        return (self.audit(" OR ".join(f'"{a}"' for a in acts).join("()") if len(acts) > 1 else f'"{acts[0]}"',
                           earliest=LOOKBACK) + "\n"
                f"| search activity IN ({_q(acts)})\n" + (extra + "\n" if extra else "") +
                "``` TUNE: entraprint reports an activity the actor never performed in the look-back ```\n"
                "| stats min(_time) as first_seen max(_time) as last_seen count values(target) as targets "
                "values(actor_ip) as actor_ips by actor activity\n"
                f"| where first_seen>=relative_time(now(), {RECENT})\n"
                "| convert ctime(first_seen) ctime(last_seen)")

    def audit_all(self, cid: str, activities=None, extra: str = "", match: str = "") -> str:
        acts = activities or _activities(cid)
        if match:
            head = self.audit("", "-65m@m") + f'\n| where match(activity, "(?i){match}")'
        else:
            head = (self.audit(" OR ".join(f'"{a}"' for a in acts).join("()") if len(acts) > 1 else f'"{acts[0]}"')
                    + f"\n| search activity IN ({_q(acts)})")
        return (head + "\n" + (extra + "\n" if extra else "") +
                "| table _time actor actor_ip activity target")

    def ca_diff(self, path: str, label: str) -> str:
        return (self.audit('"Update conditional access policy"') + "\n" + self.props() + "\n"
                '| where prop="ConditionalAccessPolicy"\n'
                "| spath input=new path=displayName output=policy\n"
                f"| spath input=old path={path} output=o_list\n"
                f"| spath input=new path={path} output=n_list\n"
                '| eval added=mvmap(n_list, if(isnull(mvfind(o_list, "^".n_list."$")), n_list, null()))\n'
                "| where isnotnull(added)\n"
                f'| eval change="{label}: ".mvjoin(added, ", ")\n'
                "| table _time actor actor_ip policy change")

    def ca_state(self, new_state_regex: str, label: str) -> str:
        return (self.audit('"Update conditional access policy"') + "\n" + self.props() + "\n"
                '| where prop="ConditionalAccessPolicy"\n'
                "| spath input=old path=state output=old_state\n"
                "| spath input=new path=state output=new_state\n"
                "| spath input=new path=displayName output=policy\n"
                f'| where old_state="enabled" AND match(new_state, "{new_state_regex}")\n'
                f'| eval change="{label}"\n'
                "| table _time actor actor_ip policy old_state new_state change")

    def ca_grant_lost(self, controls: str, label: str) -> str:
        return (self.audit('"Update conditional access policy"') + "\n" + self.props() + "\n"
                '| where prop="ConditionalAccessPolicy"\n'
                "| spath input=new path=displayName output=policy\n"
                "| spath input=old path=grantControls.builtInControls{} output=o_ctl\n"
                "| spath input=new path=grantControls.builtInControls{} output=n_ctl\n"
                "| spath input=old path=grantControls.authenticationStrength.id output=o_strength\n"
                "| spath input=new path=grantControls.authenticationStrength.id output=n_strength\n"
                f'| eval had=mvfilter(match(o_ctl, "^({controls})$")), has=mvfilter(match(n_ctl, "^({controls})$"))\n'
                + ('| where (isnotnull(had) AND isnull(has)) OR (isnotnull(o_strength) AND isnull(n_strength))\n'
                   if controls == "mfa" else "| where isnotnull(had) AND isnull(has)\n") +
                f'| eval change="{label}"\n'
                "| table _time actor actor_ip policy o_ctl n_ctl change")

    def prop_change(self, acts, prop_regex: str, cond: str, label: str) -> str:
        return (self.audit(" OR ".join(f'"{a}"' for a in acts).join("()") if len(acts) > 1 else f'"{acts[0]}"')
                + "\n" + self.props() + "\n"
                f'| where match(prop, "(?i)^({prop_regex})$") AND {cond}\n'
                f'| eval change="{label}"\n'
                "| table _time actor actor_ip activity t prop old_v new_v change")

    def bulk(self, acts, cid) -> str:
        n = self.cfg.bulk_changes
        return (self.audit(" OR ".join(f'"{a}"' for a in acts).join("()")) + "\n"
                f"| search activity IN ({_q(acts)})\n"
                "| mvexpand target\n"
                "| bin _time span=1h\n"
                "| stats dc(target) as accounts values(target) as targets values(actor_ip) as actor_ips by _time actor activity\n"
                f"| where accounts>={n}  ``` entraprint bulk_changes={n} ```")

    def role(self, cid: str) -> str:
        roles = sorted(r.title() for r, i in PRIVILEGED_ROLES.items() if i == cid)
        return (self.audit('"Add member to role" OR "Add eligible member to role"') + "\n"
                '| where match(activity, "^Add (eligible )?member to role")\n' + self.role_name() + "\n"
                f"| search role IN ({_q(roles)})\n"
                "| table _time actor actor_ip activity role target_upn target")

    # COR: a change made to a user, then an unusual sign-in by that user (entraprint changed_then_used)
    def change_then_signin(self, acts, ids_note: str, minutes: int | None = None) -> str:
        window = int(minutes * 60) if minutes else int(self.cfg.link_window)
        return (f"{self.base} earliest={LOOKBACK} latest=now ((category=AuditLogs "
                + " OR ".join(f'"{a}"' for a in acts).join("()") + ") OR category=SignInLogs)\n"
                '| eval src=if(category="AuditLogs", "audit", "signin")\n'
                "| eval user=lower(if(src=\"audit\", mvindex('properties.targetResources{}.userPrincipalName', 0), "
                "'properties.userPrincipalName')),\n"
                "       activity='properties.activityDisplayName', changed_by=coalesce('properties.initiatedBy.user."
                "userPrincipalName', 'properties.initiatedBy.app.displayName'),\n"
                "       asn='properties.autonomousSystemNumber', client_app='properties.clientAppUsed',\n"
                "       protocol='properties.authenticationProtocol', risk='properties.riskLevelDuringSignIn',\n"
                "       risk_agg='properties.riskLevelAggregated', risk_events=mvjoin('properties.riskEventTypes_v2{}', \",\"),\n"
                "       ok=if(tonumber('properties.status.errorCode')=0, 1, 0)\n"
                f"| search (src=audit activity IN ({_q(acts)})) OR (src=signin ok=1)\n"
                + self.suspicious() + "\n"
                "``` an unusual sign-in: entraprint's red flags, or a network the user did not use before ```\n"
                '| eventstats min(eval(if(src="signin", _time, null()))) as asn_first by user asn\n'
                '| eval unusual=if(src="signin" AND (suspicious=1 OR asn_first=_time), _time, null()),\n'
                '       change_time=if(src="audit", _time, null()), change=if(src="audit", activity." by ".changed_by, null())\n'
                "| stats max(change_time) as change_time values(change) as changes values(unusual) as unusual "
                "values(eval(if(src=\"signin\", 'properties.ipAddress', null()))) as src_ips by user\n"
                f"| eval follow=mvmap(unusual, if(unusual>=change_time AND unusual<=change_time+{window}, unusual, null()))\n"
                f"| where isnotnull(follow) AND change_time>=relative_time(now(), \"-{window // 3600 + 1}h\")\n"
                f'| eval first_unusual=tonumber(mvindex(mvsort(follow), 0)), minutes_after=round((first_unusual-change_time)/60), '
                f'catalogue="{ids_note}"\n'
                "| convert ctime(change_time) ctime(first_unusual)\n"
                "| table user changes change_time first_unusual minutes_after src_ips catalogue")

    # COR: an unusual sign-in, then a change made by that user
    def signin_then_change(self, acts, ids_note: str, match: str = "") -> str:
        cond = (f'match(activity, "(?i){match}")' if match else f"in(activity, {_q(acts)})")
        terms = "" if match else " OR ".join(f'"{a}"' for a in acts).join("()")
        audit = f"(category=AuditLogs {terms})" if terms else "category=AuditLogs"
        return (f"{self.base} earliest=-26h latest=now ({audit} OR category=SignInLogs)\n"
                '| eval src=if(category="AuditLogs", "audit", "signin")\n'
                "| eval user=lower(if(src=\"audit\", 'properties.initiatedBy.user.userPrincipalName', "
                "'properties.userPrincipalName')),\n"
                "       activity='properties.activityDisplayName', asn='properties.autonomousSystemNumber',\n"
                "       client_app='properties.clientAppUsed', protocol='properties.authenticationProtocol',\n"
                "       risk='properties.riskLevelDuringSignIn', risk_agg='properties.riskLevelAggregated',\n"
                "       risk_events=mvjoin('properties.riskEventTypes_v2{}', \",\"), "
                "ok=if(tonumber('properties.status.errorCode')=0, 1, 0)\n"
                f'| where (src="audit" AND {cond}) OR (src="signin" AND ok=1)\n'
                + self.suspicious() + "\n"
                '| eval bad=if(src="signin" AND suspicious=1, _time, null()), done=if(src="audit", _time, null()),\n'
                '       what=if(src="audit", activity." (".mvjoin(\'properties.targetResources{}.displayName\', ", ").")", null())\n'
                "| stats values(bad) as bad values(done) as done values(what) as changes "
                "values(eval(if(src=\"signin\" AND suspicious=1, 'properties.ipAddress', null()))) as bad_ips by user\n"
                "| where isnotnull(done)\n| mvexpand done\n"
                "| eval near=mvmap(bad, if(bad<=done AND bad>=done-7200, bad, null()))\n"
                f"| where isnotnull(near) AND done>=relative_time(now(), {RECENT})\n"
                f'| eval catalogue="{ids_note}"\n'
                "| convert ctime(done)\n"
                "| table user done bad_ips changes catalogue")

    # COR: a change to an app or service principal, then its sign-ins
    def app_change_then_signin(self, acts, ids_note: str, need_new_key: bool) -> str:
        cond = "new_key=1" if need_new_key else "(new_ip=1 OR hosting=1)"
        return (f"{self.base} earliest={LOOKBACK} latest=now ((category=AuditLogs "
                + " OR ".join(f'"{a}"' for a in acts).join("()") + ") OR category=ServicePrincipalSignInLogs)\n"
                '| eval src=if(category="AuditLogs", "audit", "sp")\n'
                "| eval app=lower(if(src=\"audit\", mvindex('properties.targetResources{}.displayName', 0), "
                "coalesce('properties.servicePrincipalName', 'properties.appDisplayName'))),\n"
                "       activity='properties.activityDisplayName', changed_by=coalesce('properties.initiatedBy.user."
                "userPrincipalName', 'properties.initiatedBy.app.displayName'),\n"
                "       key=coalesce('properties.servicePrincipalCredentialKeyId', "
                "'properties.servicePrincipalCredentialThumbprint', 'properties.federatedCredentialId'),\n"
                "       src_ip='properties.ipAddress', asn='properties.autonomousSystemNumber',\n"
                "       ok=if(tonumber('properties.status.errorCode')=0, 1, 0)\n"
                f"| search (src=audit activity IN ({_q(acts)})) OR (src=sp ok=1)\n"
                f"| eval hosting=if(in(asn, {self.hosting}), 1, 0)\n"
                '| eventstats min(eval(if(src="sp", _time, null()))) as key_first by app key\n'
                '| eventstats min(eval(if(src="sp", _time, null()))) as ip_first by app src_ip\n'
                '| eval new_key=if(src="sp" AND key_first=_time, 1, 0), new_ip=if(src="sp" AND ip_first=_time, 1, 0)\n'
                f'| eval used=if(src="sp" AND {cond}, _time, null()), change_time=if(src="audit", _time, null()),\n'
                '       change=if(src="audit", activity." by ".changed_by, null())\n'
                "| stats max(change_time) as change_time values(change) as changes values(used) as used "
                "values(eval(if(src=\"sp\", src_ip, null()))) as src_ips by app\n"
                f"| eval follow=mvmap(used, if(used>=change_time AND used<=change_time+{int(self.cfg.link_window)}, used, null()))\n"
                f'| where isnotnull(follow) AND change_time>=relative_time(now(), "-{int(self.cfg.link_window) // 3600 + 1}h")\n'
                f'| eval first_use=tonumber(mvindex(mvsort(follow), 0)), minutes_after=round((first_use-change_time)/60), catalogue="{ids_note}"\n'
                "| convert ctime(change_time) ctime(first_use)\n"
                "| table app changes change_time first_use minutes_after src_ips catalogue")


def build(cfg: Config | None = None, index: str = "azure", sourcetype: str = "mscs:azure:eventhub",
          base: str | None = None, kv: str | None = None, kv_index: str | None = None,
          kv_sourcetype: str | None = None, st: str | None = None, st_index: str | None = None,
          st_sourcetype: str | None = None) -> list[Detection]:
    """The 120 Entra ID searches, then the Key Vault ones (spl_kv.py), then the Azure Storage ones
    (spl_st.py). `base` replaces `index=... sourcetype=...`, e.g. with a macro; `kv` replaces the Key
    Vault selection (`kv_base`), e.g. with the `entraprint_kv` macro, and `st` the Storage selection
    (`st_base`, the `entraprint_storage` macro); kv_index / kv_sourcetype and st_index / st_sourcetype
    when Key Vault or Storage logs are indexed elsewhere."""
    cfg = cfg or Config()
    b = Builder(cfg, index, sourcetype, base, kv or kv_base(kv_index or index, kv_sourcetype or sourcetype),
                st or st_base(st_index or index, st_sourcetype or sourcetype))
    D: list[Detection] = []

    def add(cid, sev, mitre, spl, window="hourly, last 65 minutes", fp="", inv="", tel=""):
        D.append(Detection(cid, sev, mitre, spl, window, fp, inv, tel))

    LB = "hourly; 30-day look-back in the search"
    novel_fp = ("The first time an identity does this in 30 days: new staff, new admins, projects. "
                "Lengthen the look-back for rare but routine work.")
    # ------------------------------------------------------------------ AuditLogs: user accounts
    add("AUD-001", "medium", "T1136.003 Create Account: Cloud Account", b.audit_new("AUD-001"), LB, novel_fp,
        "Who asked for the account? Did it sign in, from where (see COR-003)? Was it given roles or groups?")
    add("AUD-002", "high", "T1136.003 Create Account: Cloud Account; T1098.003 Additional Cloud Roles",
        b.audit('("Add user" OR "Add member to role" OR "Add eligible member to role")', "-25h") + "\n" + b.role_name() + "\n"
        "| eval user=mvindex(target_upn, 0)\n"
        "| stats min(eval(if(activity=\"Add user\", _time, null()))) as created "
        "min(eval(if(match(activity, \"member to role\"), _time, null()))) as role_time values(role) as roles "
        "values(actor) as actors by user\n"
        "| where isnotnull(created) AND isnotnull(role_time) AND role_time>=created AND role_time<=created+86400\n"
        f"| where role_time>=relative_time(now(), {RECENT})\n| convert ctime(created) ctime(role_time)",
        "hourly, last 25 hours", "Onboarding of a new administrator.",
        "Confirm the new admin with their manager; check the role's PIM settings and the account's sign-ins.")
    add("AUD-003", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        b.audit('"Invite external user"', LOOKBACK) + "\n"
        '| search activity="Invite external user"\n'
        '| eval guest=mvindex(target_upn, 0), domain=lower(replace(guest, "^.*_([^_#]+)#ext#.*$", "\\1"))\n'
        "| stats min(_time) as first_seen max(_time) as last_seen count values(guest) as guests values(actor) as inviters by domain\n"
        f"| where first_seen>=relative_time(now(), {RECENT})\n| convert ctime(first_seen) ctime(last_seen)",
        LB, "A new partner or supplier domain.",
        "Is the domain a known partner? Free mail and look-alike domains deserve a call to the inviter.")
    add("AUD-004", "high", "T1098 Account Manipulation",
        b.prop_change(["Update user"], "UserType", 'match(old_v, "(?i)guest") AND match(new_v, "(?i)member")',
                      "guest converted to member"),
        fp="A contractor hired as staff.", inv="Members get member defaults: check what the account can now read.")
    add("AUD-005", "medium", "T1098 Account Manipulation",
        b.audit('("Enable account" OR "Update user")') + "\n" + b.props() + "\n"
        '| where activity="Enable account" OR (prop="AccountEnabled" AND match(old_v, "(?i)false") AND '
        'match(new_v, "(?i)true"))\n| table _time actor actor_ip activity t prop old_v new_v',
        fp="A leaver's account reactivated for a handover.",
        inv="Why was it disabled? Watch its next sign-ins (COR-004).")
    add("AUD-006", "medium", "T1531 Account Access Removal", b.audit_new("AUD-006"), LB, novel_fp,
        "Restore from the deleted-users bin within 30 days if unexpected.")
    add("AUD-007", "high", "T1531 Account Access Removal",
        b.bulk([_title(k) for k, v in BULK_ACTIVITIES.items() if v == "AUD-007" and k != "disable account"]
               + ["Disable account"], "AUD-007"),
        fp="Leaver processing, HR-driven cleanup scripts.",
        inv="Revoke the actor's sessions; restore deleted users; check how the actor signed in.")
    add("AUD-008", "low", "T1098 Account Manipulation", b.audit_all("AUD-008"),
        fp="Accidental deletions being undone.", inv="Was the account deleted on purpose (offboarding, incident)?")
    add("AUD-009", "medium", "T1098 Account Manipulation",
        b.prop_change(["Update user"], "UserPrincipalName", "old_v!=new_v", "UPN changed"),
        fp="Name changes, domain migrations.", inv="Attackers rename accounts to hide or to impersonate.")
    add("AUD-010", "medium", "T1098 Account Manipulation", b.audit_new("AUD-010"), LB,
        "A new help-desk member. Routine help-desk resets are learned per actor.",
        "Confirm the request with the target user; watch the target's next sign-ins (COR-002).")
    add("AUD-011", "high", "T1098 Account Manipulation",
        b.bulk([_title(k) for k, v in BULK_ACTIVITIES.items() if v == "AUD-011"], "AUD-011"),
        fp="Planned password rotations.", inv="Revoke the actor's sessions; check the targets' next sign-ins.")
    add("AUD-012", "high", "T1556 Modify Authentication Process",
        b.audit('("Set password policy" OR "Update password policy" OR "Set company information")') + "\n" + b.props() + "\n"
        '| where match(prop, "(?i)password")\n| table _time actor actor_ip activity t prop old_v new_v',
        fp="Policy reviews.", inv="Compare old and new values: expiry, lockout, complexity.")
    # ------------------------------------------------------------------ authentication methods
    add("AUD-013", "high", "T1098.005 Account Manipulation: Device Registration",
        f"{b.base} earliest={LOOKBACK} latest=now ((category=AuditLogs (\"User registered security info\" OR "
        "\"Admin registered security info\" OR \"User registered all required security info\")) OR category=SignInLogs)\n"
        '| eval src=if(category="AuditLogs", "audit", "signin")\n'
        "| eval user=lower(if(src=\"audit\", mvindex('properties.targetResources{}.userPrincipalName', 0), "
        "'properties.userPrincipalName')),\n"
        "       ip=if(src=\"audit\", 'properties.initiatedBy.user.ipAddress', 'properties.ipAddress'),\n"
        "       activity='properties.activityDisplayName', ok=if(tonumber('properties.status.errorCode')=0, 1, 0)\n"
        '| where src="audit" OR ok=1\n'
        '| eval reg=if(src="audit", _time, null()), seen=if(src="signin", _time, null())\n'
        "| stats max(reg) as registered min(seen) as first_signin_from_ip values(activity) as activity by user ip\n"
        f"| where registered>=relative_time(now(), {RECENT}) AND (isnull(first_signin_from_ip) OR "
        "first_signin_from_ip>=registered-900)\n"
        "``` entraprint: self-service changes from a network the person normally uses are weak (severity 1) ```\n"
        "| convert ctime(registered) ctime(first_signin_from_ip)",
        LB, "New phones set up from a new home network or while travelling.",
        "Was the method registered from where the user normally works? Ask the user; remove unknown methods.")
    add("AUD-014", "medium", "T1556.006 Modify Authentication Process: Multi-Factor Authentication",
        b.audit_all("AUD-014"), fp="Phone replacements.", inv="Is the user left without MFA? Who removed it?")
    add("AUD-015", "medium", "T1556.006 Modify Authentication Process: Multi-Factor Authentication",
        b.audit_all("AUD-015"), fp="Users choosing a new default.", inv="A weaker default (SMS, voice) after a new method is suspicious.")
    add("AUD-016", "medium", "T1556.006 Modify Authentication Process: Multi-Factor Authentication",
        b.audit('("User registered security info" OR "Admin registered security info" OR "Admin updated security info" '
                'OR "Update user")', LOOKBACK) + "\n" + b.props() + "\n"
        '| rex field=new max_match=10 "(?i)PhoneNumber\\W+(?<phone>\\+?[0-9 ]{7,})"\n'
        "| where isnotnull(phone)\n| mvexpand phone\n| eval phone=replace(phone, \" \", \"\")\n"
        "| stats dc(t) as users values(t) as accounts max(_time) as last by phone\n"
        f"| where users>=2 AND last>=relative_time(now(), {RECENT})\n| convert ctime(last)",
        LB, "Shared desk phones, an assistant's phone on an executive's account.",
        "One attacker phone on several accounts is the pattern: remove it everywhere.",
        "The phone number is only in modifiedProperties when Microsoft logs it; check your tenant.")
    add("AUD-017", "medium", "T1556.006 Modify Authentication Process: Multi-Factor Authentication",
        b.audit("") + "\n"
        '| where match(activity, "(?i)passkey|fido2|security key") OR (match(activity, "(?i)registered security info") '
        'AND match(_raw, "(?i)fido2|passkey"))\n| table _time actor actor_ip activity target',
        fp="Passkey roll-outs.", inv="Attackers add passkeys for persistence that survives password resets.")
    add("AUD-018", "high", "T1098 Account Manipulation",
        b.audit("") + '\n| where match(activity, "(?i)temporary access pass")\n| table _time actor actor_ip activity target',
        fp="Help-desk onboarding and lost-phone recovery.",
        inv="Confirm with the target user out of band (voice can be cloned); see COR-002.")
    add("AUD-019", "high", "T1556 Modify Authentication Process",
        b.audit("") + '\n| where match(activity, "(?i)authentication methods? policy")\n' + b.props() +
        "\n| table _time actor actor_ip activity prop old_v new_v",
        fp="Planned method roll-outs.", inv="Look for weaker methods enabled (SMS, voice, email OTP) or scopes widened.")
    add("AUD-020", "medium", "T1556 Modify Authentication Process",
        b.audit("") + '\n| where match(activity, "(?i)sspr|self-service password reset|password reset policy")\n'
        + b.props() + "\n| table _time actor actor_ip activity prop old_v new_v",
        fp="Planned SSPR changes.", inv="Fewer methods required or security questions enabled weaken resets.")
    add("AUD-021", "high", "T1556 Modify Authentication Process",
        b.audit("") + '\n| where match(activity, "(?i)authentication strength")\n' + b.props() + "\n"
        '| rex field=old max_match=50 "(?<o_combo>\\b(?:password|sms|voice|email|fido2|x509\\w*|windowsHelloForBusiness|'
        'microsoftAuthenticator\\w*|temporaryAccessPass\\w*|softwareOath|hardwareOath|federated\\w*)[\\w,]*)"\n'
        '| rex field=new max_match=50 "(?<n_combo>\\b(?:password|sms|voice|email|fido2|x509\\w*|windowsHelloForBusiness|'
        'microsoftAuthenticator\\w*|temporaryAccessPass\\w*|softwareOath|hardwareOath|federated\\w*)[\\w,]*)"\n'
        '| eval added=mvmap(n_combo, if(isnull(mvfind(o_combo, "^".n_combo."$")), n_combo, null()))\n'
        "| where isnotnull(added)\n| table _time actor actor_ip activity added",
        fp="Adding stronger methods also shows as added.", inv="Added combinations with password, SMS or voice weaken the strength.")
    add("AUD-022", "medium", "T1556.006 Modify Authentication Process: Multi-Factor Authentication",
        b.audit("") + '\n| where match(activity, "(?i)re-?register|require.*registration|reset.*(mfa|multi-?factor)")\n'
        "| table _time actor actor_ip activity target",
        fp="Help-desk recovery.", inv="A re-registration lets whoever signs in next register their own method.")
    # ------------------------------------------------------------------ Conditional Access
    add("AUD-023", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.audit_all("AUD-023", extra=b.props() + '\n| spath input=old path=displayName output=policy'),
        fp="Policy clean-up.", inv="Which users and apps lost coverage? Restore from the old value in the record.")
    add("AUD-024", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_state("^disabled$", "policy disabled"), fp="Troubleshooting.", inv="Re-enable; check sign-ins while it was off.")
    add("AUD-025", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_state("^enabledForReporting", "switched to report-only"), fp="Troubleshooting a policy.",
        inv="Report-only enforces nothing: re-enable and check sign-ins while it was off.")
    add("AUD-026", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_diff("conditions.users.excludeUsers{}", "users excluded"), fp="Break-glass accounts, service accounts.",
        inv="Excluded ids are object ids: resolve them. An actor excluding themselves is the AiTM pattern (COR-007).")
    add("AUD-027", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_diff("conditions.users.excludeGroups{}", "groups excluded"), fp="Exception groups.",
        inv="Who can add members to the excluded group?")
    add("AUD-028", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_diff("conditions.applications.excludeApplications{}", "applications excluded"), fp="App compatibility fixes.",
        inv="Excluding an app (or a dev tool's client id) opens a path for every user.")
    add("AUD-029", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.audit('("Add named location" OR "Update named location" OR "Delete named location")') + "\n" + b.props() + "\n"
        '| rex field=new max_match=50 "(?<n_range>\\d{1,3}(?:\\.\\d{1,3}){3}/\\d{1,2})"\n'
        '| rex field=old max_match=50 "(?<o_range>\\d{1,3}(?:\\.\\d{1,3}){3}/\\d{1,2})"\n'
        '| eval o_all=" ".mvjoin(o_range, " ")." ", added=mvmap(n_range, if(like(o_all, "% ".n_range." %"), null(), n_range)),\n'
        '       trusted=if(match(new, "(?i)\\"?isTrusted\\"?\\s*:\\s*true") AND NOT match(old, "(?i)\\"?isTrusted\\"?\\s*:\\s*true"), "now trusted", null())\n'
        "| table _time actor actor_ip activity t added trusted",
        fp="Office moves, new VPN egress.", inv="A trusted range skips MFA where policies exclude trusted locations.")
    add("AUD-030", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_grant_lost("mfa", "MFA requirement removed"), fp="Replaced by an authentication strength.",
        inv="Restore the grant; list sign-ins the policy covered since the change.")
    add("AUD-031", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_grant_lost("compliantDevice|domainJoinedDevice", "device compliance requirement removed"),
        fp="Intune outages.", inv="Restore the grant; check unmanaged-device sign-ins since.")
    add("AUD-032", "medium", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.audit('"Update conditional access policy"') + "\n" + b.props() + "\n"
        '| where prop="ConditionalAccessPolicy"\n| spath input=new path=displayName output=policy\n'
        "| spath input=old path=sessionControls.signInFrequency.isEnabled output=o_sif\n"
        "| spath input=new path=sessionControls.signInFrequency.isEnabled output=n_sif\n"
        "| spath input=old path=sessionControls.signInFrequency.value output=o_val\n"
        "| spath input=new path=sessionControls.signInFrequency.value output=n_val\n"
        "| spath input=new path=sessionControls.persistentBrowser.mode output=n_pb\n"
        "| spath input=old path=sessionControls.persistentBrowser.mode output=o_pb\n"
        '| eval change=case(o_sif="true" AND n_sif!="true", "sign-in frequency removed",\n'
        '                   tonumber(n_val)>tonumber(o_val), "sign-in frequency lengthened ".o_val." to ".n_val,\n'
        '                   n_pb="always" AND o_pb!="always", "persistent browser always allowed")\n'
        "| where isnotnull(change)\n| table _time actor actor_ip policy change",
        fp="User-experience changes.", inv="Longer sessions keep stolen tokens useful for longer.")
    add("AUD-033", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.ca_diff("conditions.signInRiskLevels{}", "sign-in risk levels").replace(
            "| eval added=mvmap(n_list, if(isnull(mvfind(o_list, \"^\".n_list.\"$\")), n_list, null()))",
            "| eval added=mvmap(o_list, if(isnull(mvfind(n_list, \"^\".o_list.\"$\")), o_list, null()))").replace(
            '"sign-in risk levels: "', '"sign-in risk levels no longer covered: "'),
        fp="Risk policy redesign.", inv="Also check userRiskLevels in the same record.",
        tel="Shown for sign-in risk; change the path to conditions.userRiskLevels{} for user risk.")
    add("AUD-034", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.audit('"Update conditional access policy"') + "\n" + b.props() + "\n"
        '| where prop="ConditionalAccessPolicy"\n| spath input=new path=displayName output=policy\n'
        "| spath input=old path=conditions.clientApplications output=o_ca\n"
        "| spath input=new path=conditions.clientApplications output=n_ca\n"
        "| where coalesce(o_ca, \"\")!=coalesce(n_ca, \"\")\n| table _time actor actor_ip policy o_ca n_ca",
        fp="Onboarding a workload to a policy.", inv="Removed service principals lose location/risk enforcement.")
    # ------------------------------------------------------------------ apps
    add("AUD-035", "medium", "T1098.001 Account Manipulation: Additional Cloud Credentials", b.audit_new("AUD-035"),
        LB, novel_fp, "Who owns the app? What permissions and redirect URIs does it have?")
    add("AUD-036", "medium", "T1098.001 Account Manipulation: Additional Cloud Credentials", b.audit_new("AUD-036"),
        LB, novel_fp + " Microsoft first-party apps are added by Microsoft services.",
        "Is the app multitenant from another tenant (consent phishing)?")
    key_spl = (b.audit('("Update application – Certificates and secrets management" OR '
                       '"Update application - Certificates and secrets management" OR "Add service principal credentials" '
                       'OR "Remove service principal credentials")') + "\n" + b.props() + "\n"
               '| where match(prop, "(?i)^KeyDescription$")\n'
               '| rex field=old max_match=50 "KeyIdentifier=(?<o_key>[0-9a-f-]{36}),KeyType=(?<o_type>\\w+)"\n'
               '| rex field=new max_match=50 "KeyIdentifier=(?<n_key>[0-9a-f-]{36}),KeyType=(?<n_type>\\w+)"\n'
               '| eval n_pairs=mvzip(n_key, n_type, ":"), o_pairs=mvzip(o_key, o_type, ":")\n')
    add("AUD-037", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        key_spl + '| eval added=mvmap(n_pairs, if(isnull(mvfind(o_pairs, "^".n_pairs."$")) AND match(n_pairs, ":Password$"), n_pairs, null()))\n'
        "| where isnotnull(added)\n| table _time actor actor_ip activity t added",
        fp="Secret rotation by the app's owners or pipelines.",
        inv="Who added it and from where? Is the new key used (COR-012, SPI-009)?")
    add("AUD-038", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        key_spl + '| eval added=mvmap(n_pairs, if(isnull(mvfind(o_pairs, "^".n_pairs."$")) AND match(n_pairs, ":AsymmetricX509Cert$"), n_pairs, null()))\n'
        "| where isnotnull(added)\n| table _time actor actor_ip activity t added",
        fp="Certificate renewal.", inv="Is the new certificate used (COR-013)?")
    add("AUD-039", "medium", "T1531 Account Access Removal",
        key_spl + '| eval removed=mvmap(o_pairs, if(isnull(mvfind(n_pairs, "^".o_pairs."$")), o_pairs, null()))\n'
        "| where isnotnull(removed)\n| table _time actor actor_ip activity t removed",
        fp="Expired credential clean-up.", inv="Removing the owner's credential can lock them out of their own app.")
    add("AUD-040", "medium", "T1098 Account Manipulation", b.audit_new("AUD-040"), LB, novel_fp,
        "Owners can add credentials: watch the app's sign-ins (COR-016).")
    add("AUD-041", "medium", "T1098 Account Manipulation", b.audit_new("AUD-041"), LB, novel_fp,
        "Owners can add credentials: watch the app's sign-ins (COR-016).")
    add("AUD-042", "medium", "T1098 Account Manipulation",
        b.audit('"Update application"') + "\n" + b.props() + "\n"
        '| where prop="AppAddress"\n'
        '| rex field=new max_match=50 "(?<n_url>https?://[^\\s\\"\',\\]]+)"\n'
        '| rex field=old max_match=50 "(?<o_url>https?://[^\\s\\"\',\\]]+)"\n'
        '| eval o_all=" ".mvjoin(o_url, " ")." ", added=mvmap(n_url, if(like(o_all, "% ".n_url." %"), null(), n_url))\n'
        "| where isnotnull(added)\n| table _time actor actor_ip t added",
        fp="New environments.", inv="A redirect URI on an attacker's domain sends authorisation codes there.")
    add("AUD-043", "medium", "T1098 Account Manipulation",
        b.prop_change(["Update application"], "IdentifierUri", "old_v!=new_v", "identifier URI changed"),
        fp="App migrations.", inv="Identifier URIs control token audiences.")
    add("AUD-044", "high", "T1098 Account Manipulation",
        b.prop_change(["Update application"], "AvailableToOtherTenants|SignInAudience",
                      '((prop="AvailableToOtherTenants" AND match(new_v, "(?i)true") AND NOT match(old_v, "(?i)true")) '
                      'OR (prop="SignInAudience" AND match(new_v, "(?i)multiple") AND NOT match(old_v, "(?i)multiple")))',
                      "made multitenant"),
        fp="Publishing an app to customers.", inv="A multitenant app with secrets can be used from any tenant.")
    add("AUD-045", "high", "T1528 Steal Application Access Token",
        b.audit('"Consent to application"') + "\n" + b.props() + "\n"
        '| where prop="ConsentAction.Permissions"\n'
        f'| rex field=new max_match=100 "(?<scope>\\b(?:{SCOPE_RE})\\b)"\n'
        "| where isnotnull(scope)\n| eval scopes=mvdedup(scope)\n| table _time actor actor_ip t scopes",
        fp="Users adopting new tools.", inv="Who published the app (owner tenant)? Revoke the grant if unknown.")
    add("AUD-046", "high", "T1528 Steal Application Access Token",
        b.prop_change(["Consent to application"], "ConsentContext\\.IsAdminConsent", 'match(new_v, "(?i)true")',
                      "tenant-wide admin consent"),
        fp="Approved app onboarding.", inv="Check the consent against your app approval process.")
    add("AUD-047", "medium", "T1528 Steal Application Access Token",
        b.audit('"Add delegated permission grant"') + "\n" + b.props() + "\n"
        '| where match(prop, "(?i)Scope$")\n'
        f'| rex field=new max_match=100 "(?<scope>\\b(?:{SCOPE_RE})\\b)"\n'
        "| eval scopes=mvdedup(scope)\n| table _time actor actor_ip t new_v scopes",
        fp="Approved apps.", inv="High-risk scopes are listed separately.")
    add("AUD-048", "high", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.audit('"Add app role assignment to service principal"') + "\n" + b.props() + "\n"
        '| where match(prop, "(?i)AppRole\\.Value")\n'
        f'| eval high=if(match(new_v, "(?i){SCOPE_RE}"), 1, 0)\n'
        "| table _time actor actor_ip t new_v high",
        fp="Approved app onboarding.", inv="RoleManagement/AppRoleAssignment/Application.ReadWrite.All are paths to Global Admin.")
    add("AUD-049", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        b.audit('"Update application"') + "\n" + b.props() + "\n"
        '| where match(prop, "(?i)FederatedIdentityCredentials") AND new_v!=old_v\n'
        '| rex field=new "(?i)issuer\\W+(?<issuer>[^\\",]+)"\n| rex field=new "(?i)subject\\W+(?<subject>[^\\",]+)"\n'
        "| table _time actor actor_ip t issuer subject",
        fp="CI/CD (GitHub Actions, Azure DevOps) set-up.",
        inv="An unknown issuer or a broad subject lets someone else's workload sign in as the app.")
    add("AUD-050", "medium", "T1606.002 Forge Web Credentials: SAML Tokens",
        b.audit('"Update service principal"') + "\n" + b.props() + "\n"
        '| where match(prop, "(?i)PreferredSingleSignOnMode|SamlSingleSignOnSettings|PreferredTokenSigningKey'
        '|KeyCredentials")\n| table _time actor actor_ip t prop old_v new_v',
        fp="SSO onboarding.", inv="A new signing key or SSO mode on an existing app deserves a call to its owner.")
    # ------------------------------------------------------------------ privilege
    for cid in ("AUD-051", "AUD-052", "AUD-053", "AUD-054", "AUD-055"):
        add(cid, "high", "T1098.003 Account Manipulation: Additional Cloud Roles", b.role(cid),
            fp="Approved admin onboarding (should go through PIM).",
            inv="Confirm with the requester; prefer eligible (PIM) over active assignments.")
    add("AUD-056", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        b.audit('"Add member to role completed (PIM activation)"', LOOKBACK) + "\n" + b.role_name() + "\n"
        '| search activity="Add member to role completed (PIM activation)"\n'
        "| eval who=coalesce(mvindex(target_upn, 0), actor), hour=tonumber(strftime(_time, \"%H\"))\n"
        "| stats min(_time) as first_seen max(_time) as last_seen values(hour) as hours by who role\n"
        f"| where last_seen>=relative_time(now(), {RECENT}) AND first_seen>=relative_time(now(), {RECENT})\n"
        "| convert ctime(first_seen) ctime(last_seen)",
        LB, "Admins activating a role for the first time in 30 days.",
        "Was the activation expected? Check the sign-in that activated it.",
        "Activation hours are listed; add a hour filter for your business hours if needed.")
    add("AUD-057", "high", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.audit('"Add member to role"') + "\n" + b.role_name() + "\n"
        '| where match(activity, "(?i)\\(permanent\\)") OR (activity="Add member to role" AND actor!="ms-pim")\n'
        "| table _time actor actor_ip activity role target",
        fp="Break-glass accounts, legacy direct assignments.",
        inv="Permanent active roles bypass PIM approval and expiry.")
    add("AUD-058", "medium", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.audit('"Add eligible member to role"') + "\n" + b.role_name() + "\n"
        '| search activity="Add eligible member to role*"\n| table _time actor actor_ip activity role target',
        fp="Approved PIM onboarding.", inv="Eligibility is one activation away from the role.")
    add("AUD-059", "high", "T1556 Modify Authentication Process",
        b.audit("") + '\n| where match(activity, "(?i)update role setting in pim")\n' + b.props() +
        "\n| table _time actor actor_ip activity t prop old_v new_v",
        fp="PIM policy reviews.", inv="Look for approval, MFA or justification requirements removed, longer durations.")
    add("AUD-060", "medium", "T1098 Account Manipulation",
        b.audit('"Add member to group"') + "\n"
        "| eval mp=mvzip('properties.targetResources{}.modifiedProperties{}.displayName', "
        "'properties.targetResources{}.modifiedProperties{}.newValue', \"=\"),\n"
        '       group=trim(replace(mvindex(mvfilter(match(mp, "^Group\\.DisplayName=")), 0), "^Group\\.DisplayName=|\\"", ""))\n'
        "``` TUNE: list your privileged and role-assignable groups ```\n"
        '| where match(group, "(?i)admin|privileged|global|tier ?0|break.?glass|pim")\n'
        "| table _time actor actor_ip group target_upn",
        fp="Approved membership changes.", inv="Replace the name pattern with your privileged groups.")
    add("AUD-061", "medium", "T1098 Account Manipulation",
        b.audit('"Add owner to group"') + '\n| where match(mvjoin(target, ","), "(?i)admin|privileged|global|tier ?0|pim")\n'
        "| table _time actor actor_ip activity target",
        fp="Group delegation.", inv="Owners manage membership: an owner can add themselves.")
    add("AUD-062", "medium", "T1098 Account Manipulation",
        b.prop_change(["Update group"], "MembershipRule", "old_v!=new_v", "dynamic membership rule changed"),
        fp="Rule maintenance.", inv="Rules on user-editable attributes let users add themselves.")
    add("AUD-063", "medium", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.prop_change(["Add group"], "IsAssignableToRole", 'match(new_v, "(?i)true")', "role-assignable group created"),
        fp="Admin tiering projects.", inv="Who are the owners and members?")
    add("AUD-064", "high", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.audit("") + '\n| where match(activity, "(?i)(add|update|delete) (custom )?role definition")\n' + b.props() +
        "\n| table _time actor actor_ip activity t prop old_v new_v",
        fp="Custom role maintenance.", inv="Check the permissions added to the role and who holds it.")
    # ------------------------------------------------------------------ federation, tenant, devices
    add("AUD-065", "high", "T1484.002 Domain or Tenant Policy Modification: Trust Modification",
        b.audit('("Set federation settings on domain" OR "Set domain authentication" OR "Update domain")') + "\n"
        '| where match(activity, "(?i)federation|domain authentication") OR match(_raw, "(?i)federat")\n'
        + b.props() + "\n| table _time actor actor_ip activity t prop old_v new_v",
        fp="Planned IdP migrations.", inv="A new federated domain or signing certificate lets someone mint tokens (Golden SAML).")
    add("AUD-066", "high", "T1484.002 Domain or Tenant Policy Modification: Trust Modification",
        b.audit("") + '\n| where match(activity, "(?i)^(add (un)?verified domain|verify domain)")\n'
        "| table _time actor actor_ip activity target",
        fp="New brands, acquisitions.", inv="Attackers add domains to federate them.")
    add("AUD-067", "high", "T1484.002 Domain or Tenant Policy Modification: Trust Modification",
        b.audit("") + '\n| where match(activity, "(?i)cross-tenant")\n' + b.props() +
        "\n| table _time actor actor_ip activity t prop old_v new_v",
        fp="Partner onboarding.", inv="Inbound trust of MFA or device claims from another tenant.")
    add("AUD-068", "medium", "T1484 Domain or Tenant Policy Modification",
        b.audit('("Update authorization policy" OR "Update external collaboration settings")') + "\n" + b.props() + "\n"
        '| where match(prop, "(?i)allowInvitesFrom|guestUserRoleId|allowedToSignUp|allowEmailVerifiedUsersToJoin'
        '|AllowInvitesFrom")\n| table _time actor actor_ip activity prop old_v new_v',
        fp="Collaboration policy changes.", inv="'everyone' can invite, or guests with member-level access, widen exposure.")
    add("AUD-069", "high", "T1098.005 Account Manipulation: Device Registration", b.audit_new("AUD-069"), LB,
        "New laptops and phones (entraprint rates a registration from a known network as weak).",
        "Was it registered from the user's usual network? Device-code phishing ends with a registration (SIN-020).")
    add("AUD-070", "medium", "T1098.005 Account Manipulation: Device Registration",
        b.audit('("Add registered owner to device" OR "Add registered users to device")') + "\n"
        "| where isnull(mvfind(target_upn, \"^\".actor.\"$\"))\n| table _time actor actor_ip activity target",
        fp="IT staging devices for users.", inv="An owner on someone else's device can take over its identity.")

    # ------------------------------------------------------------------ SignInLogs
    s, susp = b.signin, b.suspicious()
    acc = cfg.validation_accounts
    add("SIN-001", "high", "T1110.003 Brute Force: Password Spraying",
        s("(\"properties.status.errorCode\"=50126 OR \"properties.status.errorCode\"=50053 OR "
          "\"properties.status.errorCode\"=50034)", "-24h") + "\n"
        "| eval key=coalesce(\"AS\".asn, src_ip)\n"
        "| stats dc(user) as accounts count as attempts dc(src_ip) as ips values(error_code) as errors "
        "max(_time) as last by key\n"
        f"| where accounts>={acc} AND attempts<=accounts*3 AND last>=relative_time(now(), {RECENT})\n"
        f"``` entraprint credential_validation: >={acc} accounts from one network, few tries each ```\n"
        "| append [search " + b.base + " category=SignInLogs \"properties.status.errorCode\"=50126 earliest=-24h latest=now\n"
        "  | eval user=lower('properties.userPrincipalName'), asn='properties.autonomousSystemNumber'\n"
        "  | stats dc(user) as accounts count as attempts dc(asn) as networks by user\n"
        f"  | where attempts<={cfg.spray_max_accounts}\n"
        "  | stats dc(user) as accounts sum(networks) as networks\n"
        f"  | where accounts>={cfg.spray_sources} AND networks>={cfg.spray_sources}\n"
        "  | eval key=\"distributed (residential proxies)\"]\n"
        "| convert ctime(last)",
        "hourly, last 24 hours",
        "Shared NAT egress with many typos; a mail client with an old password.",
        "List the accounts; check for any success from the same networks afterwards (SIN-004).",
        "The appended search is entraprint's distributed_spray: many networks, one or two tries each. It cannot tell "
        "typos from attempts without the per-network success check entraprint does; tune spray thresholds.")
    add("SIN-002", "medium", "T1110.001 Brute Force: Password Guessing",
        s("(\"properties.status.errorCode\"=50126 OR \"properties.status.errorCode\"=50053)") + "\n"
        "| bin _time span=10m\n| stats count as failures dc(src_ip) as ips values(src_ip) as src_ips by _time user\n"
        f"| where failures>={cfg.failure_burst}",
        fp="Users with a saved old password on a device.", inv="Smart lockout (50053) shows Entra already stepped in.")
    add("SIN-003", "high", "T1110.004 Brute Force: Credential Stuffing",
        s("", "-65m@m") + "\n"
        "| eval failed_user=if(in(error_code, 50126, 50034), user, null())\n"
        "| stats dc(user) as accounts dc(failed_user) as failed_accounts count(eval(error_code=50126)) as wrong "
        "count(eval(error_code=50034)) as unknown count(eval(ok=1)) as successes values(user) as users by src_ip asn\n"
        "``` TUNE: many accounts failing from one source; a shared office NAT has many accounts but few failing ```\n"
        "| where failed_accounts>=5 AND wrong>0 AND (unknown>0 OR successes>0)",
        fp="Shared egress (VDI, proxies).", inv="Successes from the same IP are compromised accounts: reset and revoke.")
    add("SIN-004", "high", "T1110 Brute Force",
        s("", "-2h") + "\n"
        "| eval fail=if(in(error_code, 50126, 50053, 50076, 50074, 500121, 53003), _time, null()), win=if(ok=1, _time, null())\n"
        "| stats count(fail) as failures min(fail) as first_fail max(win) as success dc(src_ip) as ips values(src_ip) as src_ips by user\n"
        f"| where failures>=5 AND success>first_fail AND success>=relative_time(now(), {RECENT})\n"
        "| convert ctime(first_fail) ctime(success)",
        "hourly, last 2 hours", "A user who finally remembers the password.",
        "Same IP for failures and success, or a new network, points at a guessed password.")
    priv = ", ".join(f'"{p}"' for p in cfg.privileged)
    priv_src = (f"| eval privileged=if(in(user, {priv}), 1, 0)" if cfg.privileged else
                "| join type=left user [search " + b.base + " category=AuditLogs \"Add member to role\" earliest=-90d "
                "| eval user=lower(mvindex('properties.targetResources{}.userPrincipalName', 0)) | where isnotnull(user) "
                "| stats count as privileged by user | eval privileged=1]")
    add("SIN-005", "high", "T1078.004 Valid Accounts: Cloud Accounts",
        s("", LOOKBACK) + "\n" + susp + "\n" + priv_src + "\n| where privileged=1 AND ok=1\n"
        "| eventstats min(_time) as asn_first by user asn\n"
        "| eval new_network=if(asn_first>=relative_time(now(), " + RECENT + "), 1, 0)\n"
        f"| where _time>=relative_time(now(), {RECENT}) AND (suspicious=1 OR new_network=1)\n"
        "| table _time user app src_ip asn country risk hosting legacy protocol new_network",
        LB, "Admins travelling or on new networks.",
        "Privileged identities come from entraprint --privileged, or else from role assignments in the last 90 days.")
    add("SIN-006", "high", "T1078.004 Valid Accounts: Cloud Accounts",
        s("\"properties.userType\"=Guest", LOOKBACK) + "\n" + susp + "\n| where ok=1\n"
        "| eventstats min(_time) as country_first by user country\n| eventstats min(_time) as guest_first by user\n"
        f"| where _time>=relative_time(now(), {RECENT}) AND (suspicious=1 OR (country_first=_time AND guest_first<_time-86400))\n"
        "| table _time user app src_ip asn country risk hosting",
        LB, "Guests travelling.", "Contact the guest's home organisation; guests are profiled like members in entraprint.")
    add("SIN-007", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        s("\"properties.status.errorCode\"=0", "-90d@d") + "\n"
        f"| eval recent=if(_time>=relative_time(now(), {RECENT}), 1, 0)\n"
        "| stats max(eval(if(recent=0, _time, null()))) as previous min(eval(if(recent=1, _time, null()))) as now_seen "
        "values(eval(if(recent=1, src_ip, null()))) as src_ips by user\n"
        f"| where isnotnull(now_seen) AND isnotnull(previous) AND now_seen-previous>{int(cfg.dormant_days * 86400)}\n"
        "| eval dormant_days=round((now_seen-previous)/86400)\n| convert ctime(previous) ctime(now_seen)",
        "hourly, 90-day look-back", "Returning from leave.",
        f"entraprint dormant_days={cfg.dormant_days:g}. Confirm with the user or manager.")
    add("SIN-008", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        s("\"properties.status.errorCode\"=50057") + "\n"
        "| stats count as attempts values(src_ip) as src_ips values(app) as apps values(ua) as user_agents by user\n",
        fp="Leavers' devices still syncing.", inv="Attempts from new networks mean someone has the leaver's password.")
    bg = ", ".join(f'"{x}"' for x in cfg.break_glass) or '"breakglass1@contoso.com", "breakglass2@contoso.com"'
    add("SIN-009", "high", "T1078.004 Valid Accounts: Cloud Accounts",
        s("", "-65m@m", "(category=SignInLogs OR category=NonInteractiveUserSignInLogs)") + "\n"
        f"``` TUNE: your emergency-access accounts (entraprint --break-glass) ```\n| search user IN ({bg})\n"
        "| table _time user app src_ip country error_code",
        fp="Scheduled break-glass tests.", inv="Every use: confirm the emergency, then rotate the credentials.")
    add("SIN-010", "high", "T1078.004 Valid Accounts: Cloud Accounts",
        s() + "\n"
        + ("| eval listed=if(" + " OR ".join(_ip_test(x) for x in cfg.threat_ips) + ", 1, 0)\n"
           if cfg.threat_ips else
           "``` TUNE: entraprint --threat-ips, or your threat-intel lookup: | lookup threat_intel ip as src_ip ```\n"
           "| eval listed=0\n") +
        '| where listed=1 OR match(risk_events, "(?i)maliciousIPAddress|anonymizedIPAddress")\n'
        "| table _time user app src_ip asn country risk_events error_code",
        fp="Shared VPN providers on intel lists.", inv="Successful sign-ins first: reset, revoke and check the session.")
    add("SIN-011", "high", "T1550.001 Use Alternate Authentication Material: Application Access Token",
        s("\"properties.status.errorCode\"=0", "-25h") + "\n| where isnotnull(lat) AND isnotnull(lon)\n"
        "| sort 0 user _time\n"
        "| streamstats current=f window=1 last(lat) as plat last(lon) as plon last(_time) as ptime last(city) as pcity "
        "last(src_ip) as pip by user\n"
        "| eval rlat1=plat*pi()/180, rlat2=lat*pi()/180, dlat=rlat2-rlat1, dlon=(lon-plon)*pi()/180,\n"
        "       a=pow(sin(dlat/2), 2)+cos(rlat1)*cos(rlat2)*pow(sin(dlon/2), 2), km=round(6371*2*atan2(sqrt(a), sqrt(1-a))),\n"
        "       hours=max((_time-ptime)/3600, 1/60), kmh=round(km/hours)\n"
        f"| where km>={int(cfg.travel_min_km)} AND kmh>={int(cfg.travel_kmh)} AND _time>=relative_time(now(), {RECENT})\n"
        "| table _time user pcity pip city src_ip km kmh",
        "hourly, last 25 hours", "VPN egress, mobile carriers geolocated far away.",
        f"entraprint travel_min_km={cfg.travel_min_km:g}, travel_kmh={cfg.travel_kmh:g}.")
    add("SIN-012", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        s("\"properties.status.errorCode\"=0", LOOKBACK) + "\n" + b.new_for("user country", "values(src_ip) as src_ips values(app) as apps"),
        LB, "Travel.", "Combine with SIN-011/013: travel to a new country on a hosting network is the AiTM pattern.")
    add("SIN-013", "high", "T1090.003 Proxy: Multi-hop Proxy",
        s() + "\n" + susp + '\n| where hosting=1 OR match(risk_events, "(?i)anonymizedIPAddress")\n'
        "| stats count values(app) as apps values(ua) as user_agents by user src_ip asn country error_code",
        fp="Corporate VPN on cloud hosting; add its ASN to entraprint's --hosting-asn exceptions.",
        inv=f"Hosting ASNs come from entraprint's list ({len(HOSTING_ASNS)} built in, plus --hosting-asn).")
    add("SIN-014", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        s("\"properties.status.errorCode\"=0", LOOKBACK) + "\n"
        "| eventstats dc(user) as asn_users by asn\n"
        + b.new_for("user asn", "values(src_ip) as src_ips max(asn_users) as asn_users")
        + f"\n| where asn_users<={cfg.rare_asn_max_identities + 1}",
        LB, "New home ISPs.", "A network no one else in the tenant uses is rarer than a new one (entraprint rare_network).")
    add("SIN-015", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        s("\"properties.status.errorCode\"=0", LOOKBACK) + "\n"
        "| eval device=coalesce(device_id, os.\"/\".browser)\n" + b.new_for("user device", "values(src_ip) as src_ips"),
        LB, "New laptops and phones.", "A new device with a new network at once is stronger.")
    add("SIN-016", "low", "T1078.004 Valid Accounts: Cloud Accounts",
        s("\"properties.status.errorCode\"=0") + "\n"
        '| where managed="false" AND match(app, "(?i)azure portal|azure powershell|azure cli|graph|exchange online powershell")\n'
        "| stats count values(app) as apps values(src_ip) as src_ips by user os browser",
        fp="Admins on personal devices.", inv="Admin tools from unmanaged devices should be blocked by Conditional Access.")
    add("SIN-017", "low", "T1078.004 Valid Accounts: Cloud Accounts",
        s() + '\n| where (ok=1 AND compliant="false" AND ca_status="notApplied") OR error_code=53000\n'
        "| stats count(eval(ok=1)) as allowed count(eval(error_code=53000)) as blocked values(app) as apps by user os",
        fp="Devices mid-enrolment.", inv="Allowed sign-ins from non-compliant devices mean a policy gap (entraprint ca_gap_client).")
    add("SIN-018", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        s() + "\n" + susp + "\n| where legacy=1 OR protocol=\"ropc\"\n"
        "| stats count(eval(ok=1)) as successes count(eval(ok=0)) as failures values(src_ip) as src_ips by user client_app protocol",
        fp="Old printers and scanners using SMTP.", inv="Legacy and ROPC flows bypass MFA: block them.")
    add("SIN-019", "high", "T1621 Multi-Factor Authentication Request Generation",
        s("", "-2h") + "\n"
        '| eval denied=if(error_code=500121 OR match(failure, "(?i)denied|declined|fraud"), _time, null())\n'
        "| stats count(denied) as denials max(eval(if(ok=1, _time, null()))) as success min(denied) as first_denial by user\n"
        f"| where denials>={cfg.mfa_failures} AND first_denial>=relative_time(now(), \"-2h\")\n"
        "| eval accepted_after=if(success>first_denial, \"yes\", \"no\")\n| convert ctime(first_denial) ctime(success)",
        "hourly, last 2 hours", "Users fumbling a new authenticator.",
        "An acceptance after denials is a fatigue success: reset and revoke at once.")
    add("SIN-020", "high", "T1550.004 Use Alternate Authentication Material: Web Session Cookie",
        s("", "-2h", "(category=SignInLogs OR category=NonInteractiveUserSignInLogs)") + "\n"
        "| eval transfer='properties.originalTransferMethod'\n"
        "| stats dc(asn) as networks values(asn) as asns values(country) as countries values(ua) as user_agents "
        "values(transfer) as transfer values(risk_events) as risks max(_time) as last by user session_id\n"
        '| where (networks>=2 OR match(transfer, "(?i)deviceCode") OR match(risks, "(?i)tokenIssuerAnomaly|anomalousToken'
        f'|attackerinTheMiddle")) AND last>=relative_time(now(), {RECENT})\n| convert ctime(last)',
        "hourly, last 2 hours", "Mobile handover between Wi-Fi and cellular (same country, same user agent).",
        "entraprint session_multi_network and device_code_lineage. Revoke sessions; delete devices the session registered.",
        "sessionId is not on every record; NonInteractiveUserSignInLogs carry most token use.")

    # ------------------------------------------------------------------ ServicePrincipalSignInLogs
    p = b.sp
    add("SPI-001", "high", "T1078.004 Valid Accounts: Cloud Accounts",
        p("\"properties.status.errorCode\"=0 \"properties.clientCredentialType\"=clientSecret", LOOKBACK) + "\n"
        + b.new_for("sp_id asn", "values(sp) as sp values(src_ip) as src_ips values(key_id) as keys values(resource) as resources"),
        LB, "Apps moved to new hosting.", "A secret used from a new network: rotate it and check where it leaked.")
    add("SPI-002", "high", "T1078.004 Valid Accounts: Cloud Accounts",
        p("\"properties.status.errorCode\"=0", LOOKBACK) + '\n| where match(cred_type, "(?i)clientAssertion|certificate")\n'
        "| eval cred=coalesce(thumbprint, key_id)\n"
        + b.new_for("sp_id cred", "values(sp) as sp values(src_ip) as src_ips"),
        LB, "Certificate renewal.", "A new certificate: was it added in AuditLogs, by whom (COR-013)?")
    add("SPI-003", "high", "T1110 Brute Force",
        p("(\"properties.status.errorCode\"=7000215 OR \"properties.status.errorCode\"=7000222 OR "
          "\"properties.status.errorCode\"=700027 OR \"properties.status.errorCode\"=7000221)") + "\n"
        "| stats count as failures dc(sp_id) as apps values(sp) as sps values(error_code) as errors by src_ip asn\n"
        f"| where failures>={cfg.failure_burst} OR apps>={cfg.validation_apps}",
        fp="A deployment with an expired secret.",
        inv=f"entraprint credential_validation: {cfg.validation_apps}+ apps' secrets tried from one network = leaked secrets.")
    add("SPI-004", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        p("\"properties.status.errorCode\"=0", LOOKBACK) + "\n" + b.new_for("sp_id src_ip", "values(sp) as sp values(asn) as asn"),
        LB, "Autoscaling and new regions.", "Pair with SPI-006: a new IP on a new network is stronger.")
    add("SPI-005", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        p("\"properties.status.errorCode\"=0", LOOKBACK) + "\n" + b.new_for("sp_id country", "values(sp) as sp values(src_ip) as src_ips"),
        LB, "New regions.", "Workloads rarely change country.")
    add("SPI-006", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        p("\"properties.status.errorCode\"=0", LOOKBACK) + "\n" + b.new_for("sp_id asn", "values(sp) as sp values(src_ip) as src_ips"),
        LB, "Cloud migrations.", "Hosting providers the tenant never uses are the leaked-secret pattern.")
    add("SPI-007", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        p("\"properties.status.errorCode\"=0", "-90d@d") + "\n"
        f"| eval recent=if(_time>=relative_time(now(), {RECENT}), 1, 0)\n"
        "| stats max(eval(if(recent=0, _time, null()))) as previous min(eval(if(recent=1, _time, null()))) as now_seen "
        "values(sp) as sp by sp_id\n"
        f"| where isnotnull(now_seen) AND isnotnull(previous) AND now_seen-previous>{int(cfg.dormant_days * 86400)}\n"
        "| eval dormant_days=round((now_seen-previous)/86400)\n| convert ctime(previous) ctime(now_seen)",
        "hourly, 90-day look-back", "Quarterly jobs.", "Dormant apps with valid secrets are a favourite target.")
    add("SPI-008", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        p("\"properties.status.errorCode\"=0", LOOKBACK) + "\n" + b.new_for("sp_id resource_id", "values(sp) as sp values(resource) as resource values(src_ip) as src_ips"),
        LB, "New features.", "Key Vault, ARM and Graph are the sensitive ones (entraprint SENSITIVE_RESOURCES).")
    add("SPI-009", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        p("\"properties.status.errorCode\"=0", LOOKBACK) + "\n| eval cred=coalesce(key_id, thumbprint, fic_id)\n| where isnotnull(cred)\n"
        + b.new_for("sp_id cred", "values(sp) as sp values(src_ip) as src_ips values(asn) as asns"),
        LB, "Secret rotation.", "COR-012 links the credential to the audit record that added it.")
    add("SPI-010", "medium", "T1530 Data from Cloud Storage",
        p("", LOOKBACK) + "\n| bin _time span=1h\n| stats count by _time sp_id sp\n"
        "| eventstats max(eval(if(_time<relative_time(now(), \"-2h\"), count, null()))) as baseline_max by sp_id\n"
        f"| where _time>=relative_time(now(), \"-2h@h\") AND count>=max({cfg.volume_factor:g}*baseline_max, {cfg.volume_min})",
        LB, "Batch jobs, backfills.", f"entraprint volume_factor={cfg.volume_factor:g}, volume_min={cfg.volume_min}.")

    # ------------------------------------------------------------------ correlations
    sec = ["Update application – Certificates and secrets management",
           "Update application - Certificates and secrets management", "Add service principal credentials"]
    add("COR-001", "high", "T1098.005 Account Manipulation: Device Registration",
        b.signin_then_change(["User registered security info", "User registered all required security info"], "COR-001"),
        "hourly, last 26 hours", "Users setting up MFA while travelling.", "Remove the method; reset the password; revoke sessions.")
    add("COR-002", "high", "T1098 Account Manipulation",
        b.change_then_signin(["Reset user password", "Reset password (by admin)",
                              "Admin registered temporary access pass method for user"], "COR-002"),
        LB, "Users signing in after a reset from a network they rarely use.",
        "Call the user on a known number (not the one the caller gave). Voice can be cloned.")
    add("COR-003", "high", "T1136.003 Create Account: Cloud Account",
        b.change_then_signin(["Add user"], "COR-003"), LB, "New starters on their first day from home.",
        "Who created the account, from where? Disposable accounts are created, used and deleted within minutes.")
    add("COR-004", "high", "T1078.004 Valid Accounts: Cloud Accounts",
        b.change_then_signin(["Enable account"], "COR-004"), LB, "Returning staff.", "Why was it re-enabled, and by whom?")
    add("COR-005", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        b.change_then_signin(["Invite external user"], "COR-005"), LB, "Guests redeeming invitations.",
        "Guest sign-ins on hosting networks or with risk right after invitation.")
    add("COR-006", "high", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.change_then_signin(["Add member to role", "Add eligible member to role",
                              "Add member to role completed (PIM activation)"], "COR-006"),
        LB, "New admins.", "A role followed by an unusual sign-in: confirm both with the admin.")
    add("COR-007", "high", "T1556.009 Modify Authentication Process: Conditional Access Policies",
        b.signin_then_change([], "COR-007", "conditional access policy|named location"),
        "hourly, last 26 hours", "Admins changing policies while travelling.", "Revert the policy; revoke the actor's sessions.")
    add("COR-008", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        b.signin_then_change(["Add application", "Add service principal"] + sec, "COR-008"),
        "hourly, last 26 hours", "Developers on new networks.", "Delete the app or credential if unknown.")
    add("COR-009", "high", "T1528 Steal Application Access Token",
        b.signin_then_change(["Consent to application", "Add delegated permission grant",
                              "Add app role assignment to service principal"], "COR-009"),
        "hourly, last 26 hours", "Users consenting while travelling.", "Revoke the grant; check the app's sign-ins (entraprint links them).")
    add("COR-010", "high", "T1098 Account Manipulation",
        b.signin_then_change(["Add member to group", "Add owner to group"], "COR-010"),
        "hourly, last 26 hours", "Group owners on new networks.", "Which groups grant roles or app access?")
    add("COR-011", "high", "T1136.003 Create Account: Cloud Account",
        b.app_change_then_signin(["Add service principal", "Add application"], "COR-011", False),
        LB, "New integrations deploying.", "Who created it and where is it used from?")
    add("COR-012", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        b.app_change_then_signin(sec, "COR-012", True), LB, "Planned rotations.",
        "The new secret's first use: if the network is new too, it is the attacker's.")
    add("COR-013", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        b.app_change_then_signin(sec, "COR-013", True), LB, "Certificate renewals.",
        "Same search as COR-012: certificates and secrets share the activity; the key id tells them apart (AUD-038).")
    add("COR-014", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials",
        b.app_change_then_signin(["Update application"], "COR-014", True), LB, "New CI/CD pipelines.",
        "Federated sign-ins carry federatedCredentialId; check the issuer added in AUD-049.")
    add("COR-015", "high", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.app_change_then_signin(["Add app role assignment to service principal"], "COR-015", False), LB,
        "Newly approved permissions in use.", "Is the app now reading the resource it was granted, from a new network?")
    add("COR-016", "high", "T1098 Account Manipulation",
        b.app_change_then_signin(["Add owner to application", "Add owner to service principal"], "COR-016", False), LB,
        "Ownership handovers.", "A new owner can add credentials: check AUD-037 for the same app.")
    add("COR-017", "high", "T1098 Account Manipulation",
        f"{b.base} earliest=-26h latest=now ((category=ServicePrincipalSignInLogs \"properties.status.errorCode\"=0) OR category=AuditLogs)\n"
        '| eval src=if(category="AuditLogs", "audit", "sp")\n'
        "| eval sp_id=if(src=\"audit\", 'properties.initiatedBy.app.servicePrincipalId', 'properties.servicePrincipalId'),\n"
        "       asn='properties.autonomousSystemNumber', activity='properties.activityDisplayName'\n"
        '| where isnotnull(sp_id)\n'
        f"| eval hosting=if(in(asn, {b.hosting}), 1, 0)\n"
        "| eventstats min(eval(if(src=\"sp\", _time, null()))) as asn_first by sp_id asn\n"
        '| eval bad=if(src="sp" AND (hosting=1 OR asn_first>=relative_time(now(), "-26h")), _time, null()), '
        'done=if(src="audit", _time, null()), what=if(src="audit", activity, null())\n'
        "| stats values(bad) as bad values(done) as done values(what) as changes values(eval(if(src=\"sp\", "
        "'properties.servicePrincipalName', null()))) as sp by sp_id\n"
        "| where isnotnull(done)\n| mvexpand done\n| eval near=mvmap(bad, if(bad<=done AND bad>=done-7200, bad, null()))\n"
        f"| where isnotnull(near) AND done>=relative_time(now(), {RECENT})\n| convert ctime(done)\n| table sp_id sp done changes",
        "hourly, last 26 hours", "Provisioning connectors on new infrastructure.",
        "The disposable-user pattern: an app's credential creates users or grants roles (entraprint risky_change).")
    add("COR-018", "medium", "T1078.004 Valid Accounts: Cloud Accounts",
        f"{b.base} earliest=-24h latest=now (category=SignInLogs OR category=ServicePrincipalSignInLogs) "
        "\"properties.status.errorCode\"=0\n"
        "| eval who=if(category=\"SignInLogs\", lower('properties.userPrincipalName'), "
        "\"sp:\".'properties.servicePrincipalName'), src_ip='properties.ipAddress', asn='properties.autonomousSystemNumber',\n"
        "       risk='properties.riskLevelDuringSignIn'\n"
        f"| eval hosting=if(in(asn, {b.hosting}), 1, 0)\n"
        "| stats dc(eval(if(category=\"SignInLogs\", who, null()))) as users dc(eval(if(category!=\"SignInLogs\", who, null()))) as apps "
        "values(who) as identities max(hosting) as hosting values(risk) as risks by src_ip\n"
        '| where users>=1 AND apps>=1 AND (hosting=1 OR match(mvjoin(risks, ","), "medium|high"))',
        "hourly, last 24 hours", "Corporate egress shared by people and workloads.",
        "Exclude your own egress IPs; what remains is one actor using both a user and an app.")

    def three_way(cid, acts, note):
        return (f"{b.base} earliest={LOOKBACK} latest=now ((category=AuditLogs "
                + " OR ".join(f'"{a}"' for a in acts).join("()") + ") OR category=ServicePrincipalSignInLogs)\n"
                '| eval src=if(category="AuditLogs", "audit", "sp")\n'
                "| eval app=lower(if(src=\"audit\", mvindex('properties.targetResources{}.displayName', 0), "
                "coalesce('properties.servicePrincipalName', 'properties.appDisplayName'))),\n"
                "       actor=lower('properties.initiatedBy.user.userPrincipalName'), activity='properties.activityDisplayName',\n"
                "       key=coalesce('properties.servicePrincipalCredentialKeyId', 'properties.servicePrincipalCredentialThumbprint'),\n"
                "       src_ip='properties.ipAddress', asn='properties.autonomousSystemNumber', "
                "ok=if(tonumber('properties.status.errorCode')=0, 1, 0)\n"
                f"| search (src=audit activity IN ({_q(acts)})) OR (src=sp ok=1)\n"
                '| eventstats min(eval(if(src="sp", _time, null()))) as ip_first by app asn\n'
                '| eval used=if(src="sp" AND ip_first=_time, _time, null()), change_time=if(src="audit", _time, null())\n'
                "| stats max(change_time) as change_time values(actor) as actor values(used) as used values(src_ip) as src_ips by app\n"
                f"| eval follow=mvmap(used, if(used>=change_time AND used<=change_time+{int(cfg.link_window)}, used, null()))\n"
                f'| where isnotnull(follow) AND change_time>=relative_time(now(), "-{int(cfg.link_window) // 3600 + 1}h")\n'
                "| mvexpand actor\n"
                "| join type=inner actor [search " + b.base + " category=SignInLogs \"properties.status.errorCode\"=0 earliest=-26h\n"
                "    | eval actor=lower('properties.userPrincipalName'), asn='properties.autonomousSystemNumber',\n"
                "           risk='properties.riskLevelDuringSignIn', risk_agg='properties.riskLevelAggregated'\n"
                f"    | where in(asn, {b.hosting}) OR in(risk, \"medium\", \"high\") OR in(risk_agg, \"medium\", \"high\")\n"
                "    | eval ip='properties.ipAddress'\n"
                "    | stats max(_time) as suspicious_signin values(ip) as actor_ips by actor]\n"
                "| where suspicious_signin<=change_time AND suspicious_signin>=change_time-7200\n"
                f'| eval catalogue="{note}"\n| convert ctime(change_time) ctime(suspicious_signin)\n'
                "| table actor actor_ips suspicious_signin app change_time src_ips catalogue")

    add("COR-019", "high", "T1098.001 Account Manipulation: Additional Cloud Credentials", three_way("COR-019", sec, "COR-019"),
        LB, "Developers rotating secrets from home on a flagged network.",
        "The demo's Jane → svc-payroll-sync chain: revoke the user, rotate the app, review what the app read.")
    add("COR-020", "high", "T1098.003 Account Manipulation: Additional Cloud Roles",
        three_way("COR-020", ["Add app role assignment to service principal"], "COR-020"),
        LB, "Admins approving permissions while travelling.", "Remove the assignment; review the app's access since.")
    assert [d.id for d in D] == list(TITLES), "every catalogue id once, in catalogue order"
    if getattr(cfg, "kv", True):
        from .spl_kv import build_kv
        for t in build_kv(cfg, b.kv, b.base, b.hosting, b.legacy, b.suspicious()):
            D.append(Detection(*t))
    if getattr(cfg, "st", True):
        from .spl_st import build_st
        for t in build_st(cfg, b.st, b.base):
            D.append(Detection(*t))
    return D


# ------------------------------------------------------------------ output

# ---------------------------------------------------------------------- regex literals
def _literal(s: str, i: int) -> tuple[str, int]:
    """The SPL string literal starting at s[i] == '"': its raw text and the index after it."""
    j = i + 1
    while s[j] != '"':
        j += 2 if s[j] == "\\" else 1
    return s[i + 1:j], j + 1


def spl_unescape(raw: str) -> str:
    """What Splunk makes of a quoted string: \\" is a quote and \\\\ a backslash; other escapes stay."""
    return re.sub(r'\\([\\"])', r"\1", raw)


def regex_literals(spl: str) -> list[tuple[str, str]]:
    """(kind, raw literal) for each regex in a search: rex/regex patterns and the pattern argument
    of match(), replace() and mvfind() when it is a plain string literal. Splunk compiles a rex
    pattern only when an event reaches it, so a broken one can hide behind empty results."""
    out = []
    for m in re.finditer(r'\|\s*(?:rex|regex)\b[^"|]*', spl):
        if m.end() < len(spl) and spl[m.end()] == '"':
            out.append((m.group(0).split()[1], _literal(spl, m.end())[0]))
    for m in re.finditer(r"\b(match|replace|mvfind)\(", spl):
        depth, i = 0, m.end()
        while True:  # skip the first argument
            c = spl[i]
            if c == '"':
                i = _literal(spl, i)[1]
                continue
            depth += c in "(["
            depth -= c in ")]"
            if c == "," and depth == 0:
                break
            i += 1
        i += 1
        while spl[i] == " ":
            i += 1
        if spl[i] == '"':
            raw, k = _literal(spl, i)
            while spl[k] == " ":
                k += 1
            if spl[k] in ",)":  # the whole argument, not part of a concatenation
                out.append((m.group(1), raw))
    return out


def _telemetry(d: Detection) -> str:
    cats = [c for c in ("AuditLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "SignInLogs",
                        "ManagedIdentitySignInLogs", "AuditEvent", "Administrative", "StorageRead", "StorageWrite",
                        "StorageDelete")
            if f"category={c}" in d.spl]
    if "category=SignInLogs" in d.spl and "SignInLogs" not in cats:
        cats.append("SignInLogs")
    fields = sorted(set(__import__("re").findall(r"properties\.[A-Za-z_.{}0-9]+", d.spl)))
    acts = sorted(set(__import__("re").findall(r'"((?:Add|Update|Delete|Set|Reset|Enable|Invite|Restore|Hard|Consent|'
                                               r'Register|User|Admin|Remove|Verify|Disable)[^"]*)"', d.spl)))
    out = f"Event Hub categories: {', '.join(sorted(set(cats)))}. Fields: {', '.join(f'`{f}`' for f in fields)}."
    if d.id.startswith("KV-"):
        acts = []
        out += (" Caller: the identity claims (object id, UPN, application id), read from the raw record."
                + (" Activity Log request bodies are read from the Start record [unverified: Microsoft's "
                   "documented schema; no sample was supplied]." if "category=Administrative" in d.spl else ""))
    if d.id.startswith("ST-"):
        acts = []
        out += (" Caller: the requester's object id, UPN or application id (OAuth), else the credential (the signing "
                "key's hash, a user delegation SAS's principal) or the account for anonymous requests."
                + (" Activity Log request bodies are read from the Start record [unverified: Microsoft's "
                   "documented schema; no sample was supplied]." if "category=Administrative" in d.spl else ""))
    if acts:
        out += f" Activities: {'; '.join(acts)}."
    if d.id in VERIFY:
        out += " Check the activity name against your tenant's AuditLogs."
    if d.telemetry:
        out += " " + d.telemetry
    return out


def markdown(dets: list[Detection], cfg: Config, index: str, sourcetype: str, kv: str | None = None,
             st: str | None = None) -> str:
    n_kv = sum(1 for d in dets if d.id.startswith("KV-"))
    n_st = sum(1 for d in dets if d.id.startswith("ST-"))
    kv = kv or kv_base(index, sourcetype)
    st = st or st_base(index, sourcetype)
    out = ["# Entra ID, Azure Key Vault and Azure Storage detections for Splunk", "",
           "Generated by `entraprint spl` from entraprint's catalogue mapping (`entraprint/catalogue.py`) and "
           "configuration, for the 120 scenarios of the *Microsoft Entra ID detection catalogue for Splunk*"
           + (f" and {n_kv} of the 31 behaviours of *Azure Key Vault: attacks, behaviours and patterns to monitor*"
              if n_kv else "")
           + (f" and {n_st} of the 40 behaviours of *Azure Storage: attacks, behaviours and patterns to monitor*"
              if n_st else "") + ". Each search is also in `spl/<ID>.spl`.", "",
           "## Conventions", "",
           f"* **Data.** Event Hub diagnostic records indexed one record per event (`index={index} "
           f'sourcetype="{sourcetype}"`, the Splunk Add-on for Microsoft Cloud Services). Fields are the '
           "records' JSON paths. Regenerate with `--index` / `--sourcetype` for your environment.",
           f"* **Key Vault data.** The KV searches read Key Vault `AuditEvent` records and Key Vault relevant Azure "
           f"Activity Log records (`Administrative`) selected by raw terms (`{kv}`), then test `category`. "
           "Regenerate with `--kv-index` / `--kv-sourcetype` when they are indexed elsewhere. They correlate by "
           "principal object id, vault and time; an address alone is weak (shared NAT).",
           *([f"* **Storage data.** The ST searches read the Storage resource logs (`StorageRead`, `StorageWrite`, "
              f"`StorageDelete`) and Storage relevant Azure Activity Log records (`Administrative`) selected by raw "
              f"terms (`{st}`), then test `category`. Storage logs are high volume: index them on their own and "
              "regenerate with `--st-index` / `--st-sourcetype`. They correlate by account, credential and time: the "
              "requester for OAuth, the signing key's hash for account keys and SAS (`stcred:<account>:<auth>:<hash>`, "
              "as the engine names them when the record has `identity.tokenHash`), the account for anonymous "
              "requests. Without `tokenHash` (as in Microsoft's samples) the searches name an account key by its slot "
              "(`stcred:<account>:accountkey:key1`) and a SAS by its delegating principal or client family "
              "(`stcred:<account>:sas:azure-storage`), where the engine uses a hash: those rows do not join the "
              "engine's credential entities by name. Microsoft internal callers "
              "(`st_internal_agents`) are left out as the engine leaves them out."] if n_st else []),
           "* **Self-contained.** Every search normalises its own fields and sets its own time range, so it "
           "can be pasted into Search or saved and scheduled hourly as it is.",
           "* **Unusual = new for this identity.** Where entraprint judges a change or sign-in against the "
           "identity's own history, the search does the same with a 30-day look-back. Set the alert to "
           "trigger when results > 0.",
           "* **Same thresholds as entraprint.** Values come from the `Config` the command ran with: "
           f"bulk changes {cfg.bulk_changes}, accounts per spraying network {cfg.validation_accounts}, "
           f"distributed spray {cfg.spray_sources} networks of at most {cfg.spray_max_accounts} accounts, "
           f"link window {cfg.link_window / 3600:g} h, dormant {cfg.dormant_days:g} days, SP volume x{cfg.volume_factor:g} "
           f"(min {cfg.volume_min}), {len(HOSTING_ASNS) + len(cfg.hosting_asns)} hosting ASNs. "
           "`--break-glass`, `--privileged`, `--threat-ips` and `--hosting-asn` are written into SIN-005, "
           "SIN-009, SIN-010 and the hosting checks."
           + (f" Key Vault: {cfg.kv_bulk_distinct} distinct secrets in {cfg.kv_bulk_window / 60:g} min, a list then "
              f"{cfg.kv_enum_reads} distinct reads in {cfg.kv_enum_window / 60:g} min, grant then use within "
              f"{cfg.kv_grant_window / 60:g} min, {cfg.kv_denied_min} denied then success in "
              f"{cfg.kv_denied_window / 60:g} min, {cfg.kv_cross_vaults} vaults in {cfg.kv_cross_window / 60:g} min, "
              f"first critical read in {cfg.kv_first_critical_days:g} days ({len(cfg.kv_critical)} `kv_critical` "
              f"patterns), {cfg.kv_delete_min} deletes in {cfg.kv_delete_window / 60:g} min, any purge."
              if n_kv else "")
           + (f" Storage: bulk read {cfg.st_bulk_objects} objects or {cfg.st_bulk_bytes / 1e9:g} GB in "
              f"{cfg.st_bulk_window / 60:g} min at {cfg.st_bulk_factor:g}x the credential's usual (new: "
              f"{cfg.st_bulk_new_objects} objects or {cfg.st_bulk_new_bytes / 1e6:g} MB), {cfg.st_enum_lists} lists or "
              f"{cfg.st_enum_containers} containers in {cfg.st_enum_window / 60:g} min, {cfg.st_delete_min} deletes in "
              f"{cfg.st_delete_window / 60:g} min, {cfg.st_overwrite_min} objects read then rewritten in "
              f"{cfg.st_overwrite_window / 60:g} min, {cfg.st_denied_min} refusals then success in "
              f"{cfg.st_denied_window / 60:g} min, listKeys then the key from a new address within "
              f"{cfg.st_listkeys_window / 60:g} min, {cfg.st_copy_min} copies to an unknown account in "
              f"{cfg.st_copy_window / 60:g} min."
              if n_st else ""),
           "* **TUNE** comments mark lines that depend on your tenant.", "",
           "## Assurance", "",
           "These are detection hypotheses, like the catalogue's. The field paths are checked against the "
           "Event Hub samples in `tests/fixtures/` and entraprint's synthetic tenant, and every search is "
           "checked for balanced quotes and brackets and for regexes that compile. All 120 Entra ID searches "
           "have been run in "
           "Splunk 10.6.2 against the demo tenant, as plain searches and as the scheduled alerts of the "
           "entraprint Splunk app (`entraprint splunk-app`; see `splunk/docker/`). They are still hypotheses for "
           "your tenant: validate each against your data before enabling it, starting with the activity names "
           "marked for checking."
           + (" The Key Vault searches are new in 0.7.0: they are built for the same checks (`splunk/docker/"
              "test_app.py` expects several of them to fire on the demo tenant), but the AuditEvent shapes other than "
              "VaultGet and every Activity Log request body are constructed from Microsoft's documentation, not "
              "captured: check the field paths against your own records first." if n_kv else "")
           + (" The Azure Storage searches are new in 0.8.0: they are built for the same checks (`splunk/docker/"
              "test_app.py` expects several of them to fire on the demo tenant), but only three StorageRead / "
              "StorageWrite / StorageDelete records were captured; the other shapes and every Activity Log request "
              "body are constructed from Microsoft's documentation: check the field paths against your own records "
              "first." if n_st else ""), ""]
    sev = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
    for d in dets:
        st, how = coverage(d.id)
        kvd = d.id.startswith("KV-")
        std = d.id.startswith("ST-")
        out += [f"## {d.id} {title(d.id)}", "",
                f"**Classification.** {d.mitre}. Severity: {sev[d.severity]}"
                + (f" (catalogue priority {KV_TITLES[d.id][1]})" if kvd else "")
                + (f" (catalogue priority {ST_TITLES[d.id][1]})" if std else "") + ".", "",
                f"**Telemetry.** {_telemetry(d)}", "",
                f"**Logic.** Schedule: {d.window}. entraprint equivalent: {how}.", "",
                "```spl", d.spl, "```", "",
                f"**Triage.** False positives: {d.false_positives} Investigation: {d.investigate}", "",
                ("**Assurance.** Field paths checked against the synthetic tenant's Key Vault records (constructed "
                 "shapes, [unverified] for the Activity Log); not yet run in Splunk. "
                 if kvd else
                 "**Assurance.** Field paths checked against the supplied storage samples and the synthetic tenant's "
                 "storage records (constructed shapes, [unverified] for the Activity Log); not yet run in Splunk. "
                 if std else
                 "**Assurance.** Run in Splunk 10.6.2 against the demo tenant; field paths checked against sample events. ")
                + f"entraprint coverage: {'yes' if st == 'yes' else 'partly'}.", ""]
    if n_kv:
        from .spl_kv import ENGINE_ONLY
        out += ["## Key Vault behaviours without a search", "",
                "| ID | Behaviour | Why |", "|---|---|---|"]
        out += [f"| {i} | {KV_TITLES[i][0]} | {why} |" for i, why in ENGINE_ONLY.items()]
        out.append("")
    if n_st:
        from .spl_st import ENGINE_ONLY as ST_ONLY
        out += ["## Azure Storage behaviours without a search", "",
                "| ID | Behaviour | Why |", "|---|---|---|"]
        out += [f"| {i} | {ST_TITLES[i][0]} | {why} |" for i, why in ST_ONLY.items()]
        out.append("")
    return "\n".join(out)


def write(out_dir, cfg: Config | None = None, index: str = "azure", sourcetype: str = "mscs:azure:eventhub",
          only: str | None = None, kv_index: str | None = None, kv_sourcetype: str | None = None,
          st_index: str | None = None, st_sourcetype: str | None = None) -> list[Detection]:
    from pathlib import Path
    cfg = cfg or Config()
    kv = kv_base(kv_index or index, kv_sourcetype or sourcetype)
    st = st_base(st_index or index, st_sourcetype or sourcetype)
    dets = build(cfg, index, sourcetype, kv=kv, st=st)
    if only:
        dets = [d for d in dets if d.id.lower() == only.lower()]
    out = Path(out_dir)
    (out / "spl").mkdir(parents=True, exist_ok=True)
    for d in dets:
        (out / "spl" / f"{d.id}.spl").write_text(
            f"``` {d.id} {title(d.id)} | {d.mitre} | severity {d.severity} | {d.window} ```\n{d.spl}\n",
            encoding="utf-8")
    if not only:
        (out / "DETECTIONS.md").write_text(markdown(dets, cfg, index, sourcetype, kv, st), encoding="utf-8")
    return dets
