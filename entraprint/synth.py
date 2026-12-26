"""Synthetic Entra ID sign-in logs, shaped exactly like the Event Hub stream.

Every line of the output is one Event Hub message body, ``{"records": [...]}``,
holding diagnostic-settings records of the categories SignInLogs,
NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs and
ManagedIdentitySignInLogs (the same shape as the samples in tests/fixtures).

Tenant: contoso.com.au, an Australian company (AEDT, UTC+11) with 40 users and
five workload identities.

Baseline: 10 days of ordinary work. Live day: ordinary work plus five planted
scenarios:
  * jane.citizen     - adversary-in-the-middle: her session is replayed from a
                       hosting network in the Netherlands with a scripted client,
                       then enumerates Graph/ARM/Key Vault             (OUTLIER)
  * 8 users          - password spray (ROPC, python-requests, Vultr); one
                       password is right and hits 50076                (CLUSTER)
  * svc-payroll-sync - a new client secret used from DigitalOcean to reach
                       Key Vault and ARM                               (OUTLIER)
  * isla.johnson     - an autonomous attack agent (ARTEX-style) on a residential
                       proxy in her city: ROPC refused, ActiveSync blocked, then
                       her stolen refresh token with a spoofed browser UA (OUTLIER)
  * ben.nguyen       - works a day from Auckland on his usual laptop   (OUTLIER, lower risk)

Conditional Access. The tenant's policies (on every sign-in, in
appliedConditionalAccessPolicies) are:
  CA001 require MFA (excludes trusted locations and Intune Company Portal),
  CA010 block legacy authentication, CA030 require a compliant device on
  Windows/macOS (excludes trusted locations), CA040 block outside Australia
  (report-only), CA041 require MFA everywhere (report-only), and CA-W01 for
  workload identities (svc-monitoring only from Azure in Australia). The
  Melbourne branch office is a trusted named location. Three scenarios attack
  these policies:
  * james.king       - stolen session replayed through a Sydney residential proxy,
                       hunting for a CA gap: refused as Windows and as macOS (not
                       compliant), gets in as Linux via Company Portal (excluded
                       from MFA), then Office tokens through FOCI              (OUTLIER)
  * sophie.davis     - a sprayed password used at 02:30 from the trusted branch
                       network, where MFA is skipped                          (OUTLIER)
  * svc-monitoring   - its secret, leaked on GitHub, tried by an agent from Linode
                       (blocked by CA-W01), then from an Azure VM in Australia (OUTLIER)

From the research report (reports/AI attacks on Entra from outside.md):
  * ruby.kelly       - AI-personalised device-code phishing (EvilTokens / Storm-2372 style):
                       she enters the attacker's code; a Node.js poller on AWS redeems it
                       for the Authentication Broker, registers a device and signs in with
                       its Primary Refresh Token                              (OUTLIER)
  * 14 users         - client-id spoofing spray from Cloudflare: one ROPC attempt per
                       account, each with a random app id; two passwords are right (700016).
                       Invisible per account, one source session              (OUTLIER)
Round 3 (attacks the report describes, and benign look-alikes of the new signals):
  * grace.thomas     - ConsentFix: she pastes an Azure CLI sign-in URL; the code is redeemed
                       from a cloud workflow                                  (OUTLIER)
  * leaked secrets   - an agent tries GitHub-leaked secrets for three tenant apps from Contabo
                       (7000215), then the Acme vendor app's secret works      (OUTLIER x2)
  * svc-hr-connector - its certificate stolen: it creates a throwaway user, which signs in by
                       ROPC with curl seconds later, cycling clients (AntiFox) (OUTLIER x2)
  * cooper.scott     - quiet session replay: same city, residential ISP, his own browser user
                       agent; only the sessionId ties it to his laptop        (OUTLIER)
  * 12 users         - low-and-slow residential spray, one browser attempt per account from
                       a different Australian ISP each: a KNOWN GAP, expected to be missed
  * benign: sienna.baker joins a new laptop at the office; max.murphy (admin) uses Azure
    CLI for the first time; liam.jones (admin) moves from the office to a cafe mid-session.
CISA ARTEX indicators (rule 261455, TLP:CLEAR):
  * xavier.mitchell  - an ARTEX agent on a listed address (45.87.53.3), with ARTEX's user agent,
                       tries the rule's probe account names, then his account by ROPC with a
                       wrong password: matched on the rule's indicators (OUTLIER+CISA x2)

Every user sign-in carries a sessionId (one per device per day); stolen sessions and
tokens are replayed under the victim's sessionId. AuditLogs records are written too:
admins' routine changes in the baseline, and the attackers' consents, new credentials,
device registrations and MFA methods on the live day.
"""
from __future__ import annotations

import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

TENANT = "tenat123456789"
DOMAIN = "contoso.com.au"
LOCAL = timezone(timedelta(hours=11))  # AEDT

# (app id, app name)
OFFICEHOME = ("4765445b-32c6-49b0-83e6-1d93765276ca", "OfficeHome")
OWA = ("00000002-0000-0ff1-ce00-000000000000", "Office 365 Exchange Online")
MY_SIGNINS = ("19db86c3-b2b9-44cc-b339-36da233a3be2", "My Signins")
TEAMS = ("1fec8e78-bce4-4aaf-ab1b-5451cc387264", "Microsoft Teams")
OFFICE = ("d3590ed6-52b3-4102-aeff-aad2292ab01c", "Microsoft Office")
ONEDRIVE = ("ab9b8c07-8f02-4f72-87fa-80105867a763", "OneDrive SyncEngine")
OUTLOOK_MOBILE = ("27922004-5251-4030-b22d-91ecd9a37ea4", "Outlook Mobile")
PORTAL = ("c44b4083-3bb0-49c1-b47d-974e53cbdf3c", "Azure Portal")
AZ_PS = ("1950a258-227b-4e31-a9cf-717495945fc2", "Microsoft Azure PowerShell")
AAD_PS = ("1b730954-1685-4b74-9bfa-dec9592fb8fe", "Azure Active Directory PowerShell")
# (resource id, resource name)
R_EXO = ("00000002-0000-0ff1-ce00-000000000000", "Office 365 Exchange Online")
R_SPO = ("00000003-0000-0ff1-ce00-000000000000", "Office 365 SharePoint Online")
R_GRAPH = ("00000003-0000-0000-c000-000000000000", "Microsoft Graph")
R_TEAMS = ("cc15fd57-2c6c-4117-a88c-83b1d56b4bbe", "Microsoft Teams Services")
R_ARM = ("797f4846-ba00-4fd7-ba43-dac1f8f63013", "Azure Resource Manager")
R_KV = ("cfa8b339-82a2-471a-a3c9-0fc0be7a4093", "Azure Key Vault")
R_STORAGE = ("e406a681-f3d4-42a8-90b6-c2b029497af1", "Azure Storage")
R_LA = ("ca7f3f0b-7d91-482c-8e09-c5d840d0eac5", "Log Analytics API")
R_AADGRAPH = ("00000002-0000-0000-c000-000000000000", "Windows Azure Active Directory")

# (ip, asn, city, state, country, lat, lon)
OFFICE_NET = ("203.0.113.45", 1221, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)
CITIES = {
    "Sydney": ("New South Wales", "AU", -33.8688, 151.2093),
    "Melbourne": ("Victoria", "AU", -37.8136, 144.9631),
    "Brisbane": ("Queensland", "AU", -27.4698, 153.0251),
}
HOME_ASNS = [1221, 4804, 7545, 4764]  # Telstra, Optus, TPG, Aussie Broadband
MOBILE_ASN = 1221

UA_EDGE = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
           "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")
UA_CHROME_MAC = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
                 "Chrome/131.0.0.0 Safari/537.36")
UA_TEAMS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Teams/24295.605.3225.8804"
UA_OUTLOOK_IOS = "Outlook-iOS/4.2449.0"
UA_CHROME_LINUX = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/131.0.0.0 Safari/537.36")

# --- Conditional Access
BRANCH_NET = ("203.0.113.90", 1221, "Melbourne", "Victoria", "AU", -37.8136, 144.9631)
TRUSTED = {BRANCH_NET[0]: "Melbourne branch"}
COMPANY_PORTAL = ("9ba1a5c7-f17a-4de9-a1f1-6178c8d51223", "Microsoft Intune Company Portal")
CA001 = "CA001 - Require MFA for all users"
CA010 = "CA010 - Block legacy authentication"
CA030 = "CA030 - Require compliant device (Windows, macOS)"
CA040 = "CA040 - Block sign-ins outside Australia (report-only)"
CA041 = "CA041 - Require MFA everywhere (report-only)"
CAW01 = "CA-W01 - Workload identities: Azure Australia only"
_CA_IDS = {n: f"0c{i:06d}-0000-4000-8000-00000000ca{i:02d}" for i, n in
           enumerate([CA001, CA010, CA030, CA040, CA041, CAW01])}


def _ca_policies(*, app_id: str, os_: str, cc: str, trusted: bool, single_factor: bool, interactive: bool,
                 error: int, block: str | None) -> tuple[str, list[dict]]:
    """What appliedConditionalAccessPolicies and conditionalAccessStatus look like for a user sign-in."""
    def pol(name, result, grant):
        return {"id": _CA_IDS[name], "displayName": name, "enforcedGrantControls": grant,
                "enforcedSessionControls": [], "result": result}
    if block:   # refused by one policy
        return "failure", [pol(n, "failure" if n == block else "notApplied", g) for n, g in
                           ((CA001, ["Mfa"]), (CA010, ["Block"]), (CA030, ["RequireCompliantDevice"]))]
    if error:   # failed before Conditional Access was evaluated
        return "notApplied", []
    r001 = "notApplied" if trusted or app_id == COMPANY_PORTAL[0] else "success"
    r030 = "success" if os_ in ("Windows10", "MacOs") and not trusted else "notApplied"
    pols = [pol(CA001, r001, ["Mfa"]), pol(CA010, "notApplied", ["Block"]),
            pol(CA030, r030, ["RequireCompliantDevice"]),
            pol(CA040, "reportOnlySuccess" if cc == "AU" else "reportOnlyFailure", ["Block"]),
            pol(CA041, "reportOnlyInterrupted" if single_factor and interactive else "reportOnlySuccess",
                ["Mfa"])]
    status = "success" if "success" in (r001, r030) else "notApplied"
    return status, pols

FIRST = ["jane", "ben", "olivia", "liam", "charlotte", "noah", "amelia", "jack", "isla", "william",
         "mia", "oliver", "ava", "henry", "grace", "leo", "chloe", "lucas", "zoe", "thomas",
         "ruby", "james", "sophie", "ethan", "harper", "lachlan", "ella", "samuel", "matilda", "hugo",
         "evie", "archie", "willow", "harrison", "ivy", "xavier", "lily", "cooper", "sienna", "max",
         "chris", "emily", "jacob"]
LAST = ["citizen", "nguyen", "smith", "jones", "williams", "brown", "wilson", "taylor", "johnson", "white",
        "martin", "anderson", "thompson", "chen", "thomas", "walker", "harris", "lee", "ryan", "robinson",
        "kelly", "king", "davis", "wright", "evans", "roberts", "green", "hall", "wood", "jackson",
        "clarke", "patel", "khan", "lewis", "young", "mitchell", "campbell", "scott", "baker", "murphy",
        "walsh", "ross", "ford"]
ADMINS = {"liam.jones", "grace.thomas", "max.murphy", "chris.walsh"}  # chris.walsh: the help desk


def _uuid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def sid_for(u, os_: str, browser: str, ts: float) -> str:
    """One sign-in session per user, device and local day (deterministic, so attacks can reuse it)."""
    day = datetime.fromtimestamp(ts, tz=LOCAL).date().isoformat()
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{u.upn}|{os_}|{browser}|{day}"))


def _iso(ts: float, digits: int = 7) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    frac = f"{dt.microsecond:06d}{0:0{max(0, digits - 6)}d}"[:digits]
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + frac


class User:
    def __init__(self, i: int, rng: random.Random):
        self.name = f"{FIRST[i]}.{LAST[i]}"
        self.upn = f"{self.name}@{DOMAIN}"
        self.display = f"{FIRST[i].title()} {LAST[i].title()}"
        self.id = _uuid(rng)
        self.admin = self.name in ADMINS
        city = "Sydney" if i < 26 else rng.choice(["Melbourne", "Brisbane"])
        self.office = city == "Sydney"
        st, cc, lat, lon = CITIES[city]
        self.home = (f"198.51.100.{10 + i}", rng.choice(HOME_ASNS), city, st, cc, lat + rng.uniform(-0.1, 0.1),
                     lon + rng.uniform(-0.1, 0.1))
        self.mac = i % 4 == 3 and i not in (0, 1)
        self.device_id = _uuid(rng)
        self.phone = rng.random() < 0.6
        self.city = city


def _target(rng, name: str, typ: str, props=()) -> dict:
    """An AuditLogs targetResource; props are (name, old, new) modifiedProperties."""
    t = {"id": _uuid(rng), "displayName": name, "type": typ,
         "modifiedProperties": [{"displayName": k, "oldValue": o, "newValue": n} for k, o, n in props]}
    if typ == "User" and "@" in name:
        t["userPrincipalName"], t["displayName"] = name, None
    return t


class Writer:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.records: list[dict] = []

    # ------------------------------------------------------------- user sign-ins
    def user(self, ts: float, u: User, app, res, net, *, interactive: bool, client: str, ua: str,
             os_: str, browser: str, error: int = 0, failure: str = "", mfa: str = "", requirement: str = "",
             protocol: str = "none", managed: bool = True, risk: str = "none", risk_events=(),
             category: str | None = None, guest_home: str | None = None, cross: str = "none",
             ca_block: str | None = None, sid: str | None = None, transfer: str = "none",
             incoming: str | None = None, device_id: str | None = None) -> None:
        rng = self.rng
        ip, asn, city, state, cc, lat, lon = net
        trusted = TRUSTED.get(ip)
        if trusted and interactive and not error and not requirement:  # MFA is skipped here
            requirement, mfa = "singleFactorAuthentication", ""
        req = requirement or ("multiFactorAuthentication" if interactive else "singleFactorAuthentication")
        ca_status, ca_pols = _ca_policies(app_id=app[0], os_=os_, cc=cc, trusted=bool(trusted),
                                          single_factor=req == "singleFactorAuthentication",
                                          interactive=interactive, error=error, block=ca_block)
        rid = _uuid(rng)
        category = category or ("SignInLogs" if interactive else "NonInteractiveUserSignInLogs")
        corr = _uuid(rng)
        props = {
            "id": rid, "createdDateTime": _iso(ts) + "+00:00",
            "userDisplayName": u.display, "userPrincipalName": u.upn, "userId": u.id, "userType": "Guest" if guest_home else "Member",
            "appId": app[0], "appDisplayName": app[1], "resourceId": res[0], "resourceDisplayName": res[1],
            "resourceTenantId": TENANT, "homeTenantId": guest_home or TENANT, "ipAddress": ip, "autonomousSystemNumber": asn,
            "clientAppUsed": client, "userAgent": ua, "correlationId": corr, "originalRequestId": _uuid(rng),
            "isInteractive": interactive,
            "authenticationRequirement": req,
            "tokenIssuerName": "", "tokenIssuerType": "AzureAD",
            "processingTimeInMilliseconds": rng.randint(40, 400), "crossTenantAccessType": cross,
            "conditionalAccessStatus": ca_status,
            "appliedConditionalAccessPolicies": ca_pols,
            "status": ({"errorCode": 0, "additionalDetails": "MFA requirement satisfied by claim in the token"}
                       if not error else {"errorCode": error, "failureReason": failure}),
            "deviceDetail": {"deviceId": u.device_id if managed and os_ != "Ios" else "",
                             "displayName": "", "operatingSystem": os_, "browser": browser,
                             "isCompliant": managed, "isManaged": managed,
                             "trustType": "Azure AD joined" if managed and os_ != "Ios" else ""},
            "location": {"city": city, "state": state, "countryOrRegion": cc,
                         "geoCoordinates": {"latitude": round(lat, 4), "longitude": round(lon, 4)}},
            "riskDetail": "none", "riskLevelAggregated": risk, "riskLevelDuringSignIn": risk,
            "riskState": "none" if risk == "none" else "atRisk",
            "riskEventTypes": list(risk_events), "riskEventTypes_v2": list(risk_events),
            "networkLocationDetails": ([{"networkType": "trustedNamedLocation", "networkNames": [trusted]}]
                                       if trusted else []),
            "authenticationProtocol": protocol,
            "incomingTokenType": incoming or ("none" if interactive else "refreshToken"),
            "originalTransferMethod": transfer,
            "sessionId": sid if sid is not None else (sid_for(u, os_, browser, ts) if u.upn else ""),
            "uniqueTokenIdentifier": _uuid(rng)[:22],
        }
        if device_id is not None:
            props["deviceDetail"]["deviceId"] = device_id
            props["deviceDetail"]["trustType"] = "Azure AD registered"
        if mfa:
            props["mfaDetail"] = {"authMethod": mfa}
        self._envelope(ts, category, u.display, ip, cc, error, props, corr)

    # ---------------------------------------------------- workload identity sign-ins
    def workload(self, ts: float, sp: dict, res, net, *, error: int = 0, cred_key: str | None = None,
                 category: str = "ServicePrincipalSignInLogs") -> None:
        rng = self.rng
        ip, asn, city, state, cc, lat, lon = net
        ca_status, ca_pols = "notApplied", []
        if sp.get("ca"):
            ca_status = "failure" if error in (53003,) else "success"
            ca_pols = [{"id": _CA_IDS[sp["ca"]], "displayName": sp["ca"], "enforcedGrantControls": ["Block"],
                        "enforcedSessionControls": [], "result": ca_status}]
        corr = _uuid(rng)
        rid = _uuid(rng)
        props = {
            "id": rid, "createdDateTime": _iso(ts) + "+00:00",
            "appId": sp["app_id"], "appDisplayName": sp["name"], "appOwnerTenantId": sp.get("owner", TENANT),
            "servicePrincipalId": sp["id"], "servicePrincipalName": sp["name"],
            "servicePrincipalCredentialKeyId": cred_key if cred_key is not None else sp.get("key", ""),
            "servicePrincipalCredentialThumbprint": sp.get("thumbprint", ""),
            "clientCredentialType": sp["cred"], "federatedCredentialId": sp.get("fic", ""),
            "ipAddress": ip,
            "location": {"city": city, "state": state, "countryOrRegion": cc,
                         "geoCoordinates": {"latitude": lat, "longitude": lon}},
            "resourceDisplayName": res[1], "resourceId": res[0], "resourceServicePrincipalId": _uuid(rng),
            "resourceOwnerTenantId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
            "correlationId": corr, "originalRequestId": rid, "uniqueTokenIdentifier": _uuid(rng)[:22],
            "sessionId": "", "userAgent": "",
            "status": {"errorCode": error, **({"failureReason": "Access has been blocked by Conditional Access "
                                                                 "policies."} if error == 53003 else {})},
            "conditionalAccessStatus": ca_status, "appliedConditionalAccessPolicies": ca_pols,
            "conditionalAccessAudiences": [res[0]], "authenticationProcessingDetails": [],
            "networkLocationDetails": [], "autonomousSystemNumber": asn,
        }
        if category == "ManagedIdentitySignInLogs":
            props["managedIdentityType"] = "SystemAssigned"
            props["clientCredentialType"] = "managedIdentity"
        self._envelope(ts, category, sp["name"], ip, cc, error, props, corr)

    def audit(self, ts: float, activity: str, actor, ip: str, targets=(), category_: str = "ApplicationManagement"):
        """An AuditLogs record. `actor` is a User/Ghost or a workload dict; targets are (name, type) pairs."""
        rng = self.rng
        if isinstance(actor, dict):
            by = {"app": {"servicePrincipalId": actor["id"], "displayName": actor["name"], "appId": actor["app_id"]}}
            name = actor["name"]
        else:
            by = {"user": {"id": actor.id, "userPrincipalName": actor.upn, "displayName": actor.display,
                           "ipAddress": ip}}
            name = actor.display
        rid = "Directory_" + _uuid(rng)
        self.records.append({
            "time": _iso(ts) + "Z", "resourceId": f"/tenants/{TENANT}/providers/Microsoft.aadiam",
            "operationName": activity, "operationVersion": "1.0", "category": "AuditLogs", "tenantId": TENANT,
            "resultSignature": "None", "durationMs": 0, "callerIpAddress": ip, "correlationId": _uuid(rng),
            "identity": name, "Level": 4, "properties": {
                "id": rid, "category": category_, "correlationId": _uuid(rng), "result": "success",
                "resultReason": "", "activityDisplayName": activity, "activityDateTime": _iso(ts) + "+00:00",
                "loggedByService": "Core Directory", "operationType": "Add", "initiatedBy": by,
                "targetResources": [_target(rng, *t) for t in targets],
                "additionalDetails": []}})

    def _envelope(self, ts, category, identity, ip, cc, error, props, corr) -> None:  # noqa: D401
        self.records.append({
            "time": _iso(ts) + "Z", "resourceId": f"/tenants/{TENANT}/providers/Microsoft.aadiam",
            "operationName": "Sign-in activity", "operationVersion": "1.0", "category": category,
            "tenantId": TENANT, "resultType": str(error), "resultSignature": "None",
            "resultDescription": props["status"].get("failureReason", ""), "durationMs": 0,
            "callerIpAddress": ip, "correlationId": corr, "identity": identity, "Level": 4,
            "location": cc, "properties": props,
        })

    def write(self, path: Path, duplicate: int = 0, extra=None) -> None:
        """Write Event Hub message bodies (one per line), 1-40 records each, in time order.
        ``extra`` (the Key Vault writer, or a list: Key Vault then Azure Storage) appends its own bodies,
        batched with its own random stream, after these: the records above are byte for byte what they
        are without it."""
        rng = self.rng
        recs = sorted(self.records, key=lambda r: r["time"])
        bodies, i = [], 0
        while i < len(recs):
            n = rng.randint(1, 40)
            bodies.append(json.dumps({"records": recs[i:i + n]}))
            i += n
        for _ in range(duplicate):  # Event Hub is at-least-once: replay a few messages
            j = rng.randrange(len(bodies))
            bodies.insert(j + 1, bodies[j])
        for x in (extra if isinstance(extra, (list, tuple)) else [extra]):
            if x is None or not x.records:
                continue
            xr = sorted(x.records, key=lambda r: r["time"])
            i = 0
            while i < len(xr):
                n = x.rng.randint(1, 40)
                bodies.append(json.dumps({"records": xr[i:i + n]}))
                i += n
            if duplicate:   # one redelivered message, de-duplicated by the reader
                bodies.append(bodies[-1])
        path.write_text("\n".join(bodies) + "\n")


# ------------------------------------------------------------------ workload identities
PAYROLL = {"name": "svc-payroll-sync", "id": "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a",
           "app_id": "3c2b1a09-8f7e-4d6c-b5a4-c3d2e1f0a9b8", "cred": "clientSecret",
           "key": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
           "net": ("20.53.110.17", 8075, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)}
HR = {"name": "svc-hr-connector", "id": "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d",
      "app_id": "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0", "cred": "clientAssertion",
      "thumbprint": "8A1F0C3B9D2E7F64A5B8C1D0E9F2A3B4C5D6E7F8",
      "net": ("203.0.113.10", 1221, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)}
MONITOR = {"name": "svc-monitoring", "id": "2b3c4d5e-6f70-4812-9a3b-4c5d6e7f8091",
           "app_id": "6d5c4b3a-2918-4706-b5f4-e3d2c1b0a998", "cred": "clientSecret",
           "key": "7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918", "ca": CAW01,
           "net": ("20.53.110.55", 8075, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)}
BACKUP = {"name": "mi-backup-vm", "id": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
          "app_id": "e5f4d3c2-b1a0-4998-8877-665544332211", "cred": "managedIdentity",
          "net": ("20.53.110.40", 8075, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)}
DEPLOY = {"name": "svc-github-deploy", "id": "7a6b5c4d-3e2f-4109-8a7b-6c5d4e3f2a1b",
          "app_id": "a1b2c3d4-e5f6-4071-8293-a4b5c6d7e8f9", "cred": "federatedIdentityCredential",
          "fic": "d4c3b2a1-0f9e-4d8c-b7a6-958473625140"}


def workloads_day(w: Writer, day: datetime) -> None:
    """`day` is local midnight. Times below are UTC offsets from it (local = UTC+11)."""
    rng = w.rng
    utc0 = day.timestamp()
    # payroll: nightly batch at ~07:15 UTC, a handful of Graph tokens
    t = utc0 + (7 + 11) * 3600 + 15 * 60 + rng.uniform(0, 300)
    for _ in range(rng.randint(3, 6)):
        w.workload(t, PAYROLL, R_GRAPH, PAYROLL["net"])
        t += rng.uniform(60, 240)
    # HR connector: 08:00 local, certificate, from the office
    t = utc0 + 8 * 3600 + rng.uniform(0, 120)
    for _ in range(rng.randint(1, 3)):
        w.workload(t, HR, R_GRAPH, HR["net"])
        t += rng.uniform(30, 90)
    # monitoring: every 4 hours, ARM + Log Analytics
    for h in range(0, 24, 4):
        t = utc0 + h * 3600 + rng.uniform(0, 300)
        w.workload(t, MONITOR, R_ARM, MONITOR["net"])
        w.workload(t + rng.uniform(1, 5), MONITOR, R_LA, MONITOR["net"])
    # backup VM managed identity: every 6 hours, ARM + Storage
    for h in range(2, 24, 6):
        t = utc0 + h * 3600 + rng.uniform(0, 120)
        w.workload(t, BACKUP, R_ARM, BACKUP["net"], category="ManagedIdentitySignInLogs")
        w.workload(t + rng.uniform(1, 3), BACKUP, R_STORAGE, BACKUP["net"], category="ManagedIdentitySignInLogs")
    # deploy pipeline: 0-2 runs a day from GitHub-hosted runners (Azure US, a new IP each time)
    for _ in range(rng.choice([0, 1, 1, 2])):
        t = utc0 + rng.uniform(0, 10) * 3600
        net = (f"20.{rng.randint(1, 120)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}", 8075, "San Antonio",
               "Texas", "US", 29.4241, -98.4936)
        w.workload(t, DEPLOY, R_ARM, net)


# ------------------------------------------------------------------ users
def _desktop(u: User):
    if u.mac:
        return dict(ua=UA_CHROME_MAC, os_="MacOs", browser="Chrome 131.0.0")
    return dict(ua=UA_EDGE, os_="Windows10", browser="Edge 131.0.0")


def work_session(w: Writer, u: User, start: float, hours: float, net, *, quiet: bool = False) -> float:
    """A working day: interactive sign-ins at the start, then token refreshes. Returns the end time."""
    rng = w.rng
    d = _desktop(u)
    t = start
    if rng.random() < 0.04:  # a typo
        w.user(t, u, OFFICEHOME, R_GRAPH, net, interactive=True, client="Browser", error=50126,
               failure="Invalid username or password or Invalid on-premise username or password.", **d)
        t += rng.uniform(5, 20)
    if rng.random() < 0.3:  # asked for MFA again
        w.user(t, u, OFFICEHOME, R_GRAPH, net, interactive=True, client="Browser", error=50074,
               failure="Strong Authentication is required.", **d)
        t += rng.uniform(5, 25)
    w.user(t, u, OFFICEHOME, R_GRAPH, net, interactive=True, client="Browser",
           mfa=rng.choice(["Mobile app notification", "Mobile app notification", "OATH verification code"]), **d)
    t += rng.uniform(2, 20)
    w.user(t, u, OWA, R_EXO, net, interactive=True, client="Browser", **d)
    t += rng.uniform(10, 60)
    w.user(t, u, TEAMS, R_TEAMS, net, interactive=True, client="Mobile Apps and Desktop clients",
           ua=UA_TEAMS, os_=d["os_"], browser="Rich Client 5.2.0")
    end = start + hours * 3600
    apps = [(TEAMS, R_TEAMS), (TEAMS, R_GRAPH), (OFFICE, R_EXO), (ONEDRIVE, R_SPO), (OFFICE, R_SPO)]
    if u.admin:
        apps += [(PORTAL, R_ARM), (PORTAL, R_GRAPH)]
    while t < end:
        t += rng.uniform(600, 3000) if not quiet else rng.uniform(1800, 4000)
        app, res = rng.choice(apps)
        dd = d if app != TEAMS else dict(ua=UA_TEAMS, os_=d["os_"], browser="Rich Client 5.2.0")
        w.user(t, u, app, res, net, interactive=False, client="Mobile Apps and Desktop clients"
               if app != PORTAL else "Browser", **dd)
        if u.admin and rng.random() < 0.05:
            w.user(t + 2, u, PORTAL, R_KV, net, interactive=False, client="Browser", **d)
    return t


def phone_session(w: Writer, u: User, start: float) -> None:
    rng = w.rng
    net = (f"198.18.{rng.randint(0, 63)}.{rng.randint(1, 254)}", MOBILE_ASN, *u.home[2:])
    t = start
    for _ in range(rng.randint(2, 6)):
        w.user(t, u, OUTLOOK_MOBILE, R_EXO, net, interactive=False, client="Mobile Apps and Desktop clients",
               ua=UA_OUTLOOK_IOS, os_="Ios", browser="", managed=False)
        t += rng.uniform(60, 1500)


ADMIN_CHANGES = {
    "liam.jones": [("Update application – Certificates and secrets management", ("svc-monitoring", "Application"))],
    "grace.thomas": [("Add user", ("New starter", "User"))],
    "max.murphy": [("Add member to group", ("Finance Team", "Group"))],
    # the help desk resets passwords and issues Temporary Access Passes for colleagues who lost a phone
    "chris.walsh": [("Reset user password", None),
                    ("Admin registered temporary access pass method for user", None)],
}


def users_day(w: Writer, day: datetime, users: list[User], skip: set[str] = frozenset(),
              routine: bool = True) -> None:
    rng = w.rng
    for u in users:
        if u.name in skip or rng.random() < 0.08:  # leave, sick days
            continue
        at_office = u.office and rng.random() < 0.75
        net = OFFICE_NET if at_office else u.home
        if u.city == "Melbourne" and rng.random() < 0.3:
            net = BRANCH_NET
        start = (day + timedelta(hours=7.75, minutes=rng.uniform(0, 100))).timestamp()
        work_session(w, u, start, rng.uniform(7.5, 9.5), net)
        if u.admin and rng.random() < 0.4:  # each admin's routine change
            for act, tgt in ADMIN_CHANGES[u.name]:
                tgt = tgt or (rng.choice(users).upn, "User")
                w.audit(start + rng.uniform(1800, 5 * 3600), act, u, net[0], [tgt],
                        "ApplicationManagement" if tgt[1] == "Application" else "UserManagement")
        if routine and rng.random() < 0.01:  # a new phone, a new authenticator
            w.audit(start + rng.uniform(60, 1800), "User registered security info", u, net[0],
                    [(u.display, "User")], "UserManagement")
        if u.phone and rng.random() < 0.5:
            phone_session(w, u, (day + timedelta(hours=20, minutes=rng.uniform(0, 90))).timestamp())
        if rng.random() < 0.3:
            mail_check(w, u, (day + timedelta(hours=rng.uniform(17.5, 22))).timestamp(), net)


def mail_check(w: Writer, u: User, start: float, net) -> None:
    """A quick look at mail in the browser after hours: one to three sign-ins."""
    rng = w.rng
    d = _desktop(u)
    w.user(start, u, OWA, R_EXO, net, interactive=True, client="Browser", mfa="Mobile app notification", **d)
    for _ in range(rng.randint(0, 2)):
        start += rng.uniform(60, 900)
        w.user(start, u, OWA, R_EXO, net, interactive=False, client="Browser", **d)


# ------------------------------------------------------------------ planted scenarios
def _ca_json(name: str, exclude_users: list[str], state: str = "enabled") -> dict:
    """The ConditionalAccessPolicy value an AuditLogs record carries (old and new)."""
    return {"id": "b3c1a5e2-0f4d-4c1e-9a77-3b2d1e0c9f11", "displayName": name, "state": state,
            "conditions": {"applications": {"includeApplications": ["All"]},
                           "users": {"includeUsers": ["All"], "excludeUsers": exclude_users,
                                     "excludeGroups": ["4f1e2d3c-break-glass"]},
                           "clientAppTypes": ["all"]},
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}}


def aitm(w: Writer, u: User, day: datetime) -> None:
    """Session cookie stolen by an AiTM proxy, replayed from a hosting network."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=40)).timestamp()
    end = work_session(w, u, start, 8.5, OFFICE_NET)
    evil = ("192.0.2.77", 9009, "Amsterdam", "North Holland", "NL", 52.3676, 4.9041)
    t = (day + timedelta(hours=11, minutes=5)).timestamp()
    ua = "axios/1.7.7"
    d = _desktop(u)
    stolen = dict(sid=sid_for(u, d["os_"], d["browser"], t))  # the session cookie the kit relayed
    w.user(t, u, OFFICEHOME, R_GRAPH, evil, interactive=True, client="Browser", ua=ua, os_="", browser="",
           managed=False, mfa="Previously satisfied", risk="medium", risk_events=["unfamiliarFeatures"], **stolen)
    t += 8
    for app, res in [(AZ_PS, R_GRAPH), (AZ_PS, R_ARM), (AZ_PS, R_KV), (OFFICE, R_EXO), (OFFICE, R_SPO),
                     (AAD_PS, R_AADGRAPH)]:
        w.user(t, u, app, res, evil, interactive=False, client="Mobile Apps and Desktop clients", ua=ua,
               os_="", browser="", managed=False, **stolen)
        t += rng.uniform(3, 8)
    # persistence: a new secret on the payroll app (used from DigitalOcean this afternoon, see sp_abuse)
    w.audit(t + 20, "Update application – Certificates and secrets management", u, evil[0],
            [("svc-payroll-sync", "Application")])
    # ...and takes herself out of the MFA policy (Jane is a Conditional Access administrator)
    w.audit(t + 45, "Update conditional access policy", u, evil[0],
            [(CA001, "Policy", [("ConditionalAccessPolicy", json.dumps(_ca_json(CA001, [])),
                                 json.dumps(_ca_json(CA001, [u.id])))])], "Policy")
    for _ in range(6):  # then reads mail
        t += rng.uniform(120, 300)
        w.user(t, u, OFFICE, R_EXO, evil, interactive=False, client="Mobile Apps and Desktop clients", ua=ua,
               os_="", browser="", managed=False, **stolen)
    assert t < end


def spray(w: Writer, victims: list[User], day: datetime) -> None:
    """Low-and-slow ROPC password spray from a VPS range; one password is right (50076)."""
    rng = w.rng
    t = (day + timedelta(hours=3, minutes=10)).timestamp()
    for i, u in enumerate(victims):
        net = (f"192.0.2.{10 + i % 3}", 20473, "Dallas", "Texas", "US", 32.7767, -96.797)
        for attempt in range(2):
            ok_pw = i == 3 and attempt == 1
            w.user(t, u, AAD_PS, R_AADGRAPH, net, interactive=True, client="Mobile Apps and Desktop clients",
                   ua="python-requests/2.31.0", os_="", browser="", managed=False, protocol="ropc",
                   requirement="singleFactorAuthentication",
                   error=50076 if ok_pw else 50126,
                   failure="Due to a configuration change made by your administrator, or because you moved to a "
                           "new location, you must use multi-factor authentication to access the resource."
                   if ok_pw else "Invalid username or password or Invalid on-premise username or password.")
            t += rng.uniform(25, 40)


def sp_abuse(w: Writer, day: datetime) -> None:
    """A secret the attacker added to svc-payroll-sync, used from DigitalOcean."""
    rng = w.rng
    evil = ("192.0.2.200", 14061, "North Bergen", "New Jersey", "US", 40.7930, -74.0247)
    t = (day + timedelta(hours=14, minutes=30)).timestamp()
    key = "8d7c6b5a-4f3e-4d2c-9b1a-0f9e8d7c6b5a"
    for res in [R_GRAPH, R_GRAPH, R_KV, R_ARM, R_GRAPH, R_KV, R_ARM, R_GRAPH]:
        w.workload(t, PAYROLL, res, evil, cred_key=key)
        t += rng.uniform(20, 120)


def agentic(w: Writer, u: User, day: datetime) -> None:
    """An autonomous attack agent (ARTEX-style) with Isla's harvested password and refresh token.

    Deliberately quiet: a residential proxy in her own city, during her working day, touching
    only apps and resources she uses anyway. What gives it away is behaviour: it adapts when a
    sign-in is refused (ROPC, then a legacy protocol, then the stolen refresh token) and switches
    from its HTTP library to a spoofed browser user agent once reconnaissance is done."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=50)).timestamp()
    end = work_session(w, u, start, 8.5, u.home if not u.office else OFFICE_NET)
    asn = next(a for a in HOME_ASNS if a not in (u.home[1], OFFICE_NET[1]))
    proxy = ("198.51.100.231", asn, *u.home[2:])
    t = (day + timedelta(hours=10, minutes=20)).timestamp()
    httpx = dict(ua="python-httpx/0.27.0", os_="", browser="", managed=False)
    # 1. password only, via ROPC: right password, but MFA required
    w.user(t, u, OFFICE, R_EXO, proxy, interactive=True, client="Mobile Apps and Desktop clients",
           protocol="ropc", requirement="singleFactorAuthentication", error=50076,
           failure="you must use multi-factor authentication to access the resource.", **httpx)
    t += rng.uniform(2, 5)
    # 2. adapts: a legacy protocol that skips MFA. Conditional Access blocks it.
    w.user(t, u, OWA, R_EXO, proxy, interactive=True, client="Exchange ActiveSync",
           requirement="singleFactorAuthentication", error=53003, ca_block=CA010,
           failure="Access has been blocked by Conditional Access policies.", **httpx)
    t += rng.uniform(2, 5)
    # 3. adapts again: redeems the refresh token stolen from her laptop, now with her browser's user agent
    laptop = dict(sid=sid_for(u, "Windows10", "Edge 131.0.0", t))
    for app, res in [(OFFICE, R_EXO), (OFFICE, R_GRAPH), (OFFICE, R_EXO), (ONEDRIVE, R_SPO), (OFFICE, R_EXO),
                     (OFFICE, R_EXO), (ONEDRIVE, R_SPO), (OFFICE, R_EXO), (OFFICE, R_GRAPH), (OFFICE, R_EXO)]:
        t += rng.uniform(15, 45)
        w.user(t, u, app, res, proxy, interactive=False, client="Mobile Apps and Desktop clients",
               ua=UA_EDGE, os_="Windows10", browser="Edge 131.0.0", managed=False, **laptop)
    # 4. persistence: its own authenticator on her account
    w.audit(t + rng.uniform(10, 30), "User registered security info", u, proxy[0], [(u.display, "User")],
            "UserManagement")
    assert t < end


def traveller(w: Writer, u: User, day: datetime) -> None:
    rng = w.rng
    akl = ("192.0.2.150", 9500, "Auckland", "Auckland", "NZ", -36.8485, 174.7633)
    # Auckland is UTC+13 in December: 08:30 there is 06:30 in Sydney
    start = (day + timedelta(hours=6, minutes=30 + rng.uniform(0, 20))).timestamp()
    work_session(w, u, start, 8, akl)


# ------------------------------------------------------------------ Conditional Access
def ca_gap_hunt(w: Writer, u: User, day: datetime) -> None:
    """James's session, stolen by an AiTM kit, replayed through a residential proxy in Sydney. The
    device-compliance policy (CA030) refuses the replay as Windows and as macOS; the attacker then
    claims Linux, which CA030 doesn't cover, and the Company Portal client, which CA001 excludes. The
    refresh token it gets is a FOCI token: it is redeemed for Office, Exchange and SharePoint."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=25)).timestamp()
    end = work_session(w, u, start, 8.5, OFFICE_NET if u.office else u.home)
    asn = next(a for a in HOME_ASNS if a not in (u.home[1], OFFICE_NET[1]))
    proxy = ("198.51.100.244", asn, "Sydney", "New South Wales", "AU", -33.87, 151.21)
    t = (day + timedelta(hours=13, minutes=10)).timestamp()
    d = _desktop(u)
    stolen = sid_for(u, d["os_"], d["browser"], t)
    unmanaged = dict(managed=False, mfa="Previously satisfied", sid=stolen)
    w.user(t, u, OFFICEHOME, R_GRAPH, proxy, interactive=True, client="Browser", ua=UA_EDGE, os_="Windows10",
           browser="Edge 131.0.0", error=53000, failure="Device is not in required device state: compliant.",
           ca_block=CA030, **unmanaged)
    t += rng.uniform(20, 40)
    w.user(t, u, OFFICE, R_EXO, proxy, interactive=True, client="Mobile Apps and Desktop clients",
           ua=UA_CHROME_MAC, os_="MacOs", browser="Chrome 131.0.0", error=53000,
           failure="Device is not in required device state: compliant.", ca_block=CA030, **unmanaged)
    t += rng.uniform(20, 40)
    linux = dict(ua=UA_CHROME_LINUX, os_="Linux", browser="Chrome 131.0.0", managed=False, sid=stolen)
    w.user(t, u, COMPANY_PORTAL, R_GRAPH, proxy, interactive=True, client="Mobile Apps and Desktop clients",
           mfa="Previously satisfied", **linux)
    for app, res in [(OFFICE, R_EXO), (OFFICE, R_SPO), (OFFICE, R_GRAPH), (OFFICE, R_EXO), (ONEDRIVE, R_SPO),
                     (OFFICE, R_EXO)]:
        t += rng.uniform(30, 120)
        w.user(t, u, app, res, proxy, interactive=False, client="Mobile Apps and Desktop clients", **linux)
    assert t < end


def trusted_branch(w: Writer, u: User, day: datetime) -> None:
    """A sprayed password used at 02:30 from the Melbourne branch network (a compromised device there,
    or its VPN). The branch is a trusted location, so MFA (CA001) and compliance (CA030) are skipped."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=30)).timestamp()
    work_session(w, u, start, 8.5, OFFICE_NET if u.office else u.home)
    t = (day + timedelta(hours=2, minutes=30)).timestamp()
    d = dict(ua=UA_EDGE, os_="Windows10", browser="Edge 131.0.0", managed=False)
    w.user(t, u, OFFICEHOME, R_GRAPH, BRANCH_NET, interactive=True, client="Browser", **d)
    t += rng.uniform(5, 20)
    w.user(t, u, OWA, R_EXO, BRANCH_NET, interactive=True, client="Browser", **d)
    for _ in range(5):
        t += rng.uniform(60, 400)
        w.user(t, u, rng.choice([OWA, OFFICEHOME]), rng.choice([R_EXO, R_SPO]), BRANCH_NET, interactive=False,
               client="Browser", **d)


def leaked_secret(w: Writer, day: datetime) -> None:
    """svc-monitoring's secret, leaked in a GitHub repository, found and tried by an agent: CA-W01
    blocks it from Linode, so the agent moves to an Azure VM in Australia East and gets in."""
    rng = w.rng
    t = (day + timedelta(hours=16, minutes=5)).timestamp()
    linode = ("192.0.2.60", 63949, "Singapore", "Singapore", "SG", 1.3521, 103.8198)
    for res in (R_ARM, R_KV, R_GRAPH):
        w.workload(t, MONITOR, res, linode, error=53003)
        t += rng.uniform(1, 3)
    t += rng.uniform(40, 90)
    azure = ("20.70.14.9", 8075, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)
    for res in (R_KV, R_KV, R_STORAGE, R_ARM, R_KV, R_GRAPH, R_STORAGE):
        w.workload(t, MONITOR, res, azure)
        t += rng.uniform(2, 10)


# ------------------------------------------------------------------ from the research report
BROKER = ("29d9ed98-a469-4536-ade2-f981bc1d605e", "Microsoft Authentication Broker")
AZ_CLI = ("04b07795-8ddb-461a-bbee-02f9e1bf7b46", "Microsoft Azure CLI")
GRAPH_CLI = ("14d82eec-204b-4c2f-b7e8-296a70dab67e", "Microsoft Graph Command Line Tools")
R_DRS = ("01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9", "Device Registration Service")


def device_code_phish(w: Writer, u: User, day: datetime) -> None:
    """AI-personalised device-code phishing, as in Microsoft's April 2026 campaign and EvilTokens: the
    code is generated when Ruby opens the lure, she enters it on the real Microsoft page and approves
    MFA. A short-lived Node.js poller on AWS redeems it for the Authentication Broker, registers a
    device within minutes, and then uses that device's Primary Refresh Token (which survives a
    session revocation)."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=20)).timestamp()
    net = OFFICE_NET if u.office else u.home
    end = work_session(w, u, start, 8.5, net)
    poller = ("192.0.2.30", 14618, "Ashburn", "Virginia", "US", 39.0438, -77.4874)
    node = dict(ua="node", os_="", browser="", managed=False)
    t = (day + timedelta(hours=10, minutes=15)).timestamp()
    code = dict(sid=_uuid(rng), transfer="deviceCodeFlow")
    # 1. Ruby enters the code, from her own laptop
    w.user(t, u, BROKER, R_GRAPH, net, interactive=True, client="Mobile Apps and Desktop clients",
           protocol="deviceCode", mfa="Mobile app notification", **_desktop(u), **code)
    # 2. the poller redeems it and asks for a device-registration token
    t += rng.uniform(3, 8)
    w.user(t, u, BROKER, R_DRS, poller, interactive=False, client="Mobile Apps and Desktop clients", **node, **code)
    t += rng.uniform(20, 60)
    device = _uuid(rng)
    w.audit(t, "Register device", u, poller[0], [("DESKTOP-7Q2M4XK", "Device")], "Device")
    # 3. the new device's PRT: Office, mail, files, Graph
    for app, res in [(OFFICE, R_EXO), (OFFICE, R_GRAPH), (OFFICE, R_EXO), (ONEDRIVE, R_SPO), (OFFICE, R_SPO),
                     (OFFICE, R_EXO), (OFFICE, R_GRAPH), (OFFICE, R_EXO)]:
        t += rng.uniform(30, 240)
        w.user(t, u, app, res, poller, interactive=False, client="Mobile Apps and Desktop clients",
               incoming="primaryRefreshToken", device_id=device, **node, **code)
    assert t < end


def client_id_spray(w: Writer, victims: list[User], day: datetime) -> None:
    """Proofpoint's UNK_OutFlareAZ pattern: ROPC from Cloudflare, one attempt per account, each with a
    random client id the tenant doesn't know. A right password fails with 700016 (unknown client)
    instead of 50126, and app-scoped Conditional Access never applies to an app that doesn't exist."""
    rng = w.rng
    t = (day + timedelta(hours=1, minutes=40)).timestamp()
    for i, u in enumerate(victims):
        net = (f"192.0.2.{160 + i % 4}", 13335, "Los Angeles", "California", "US", 34.0522, -118.2437)
        right = i in (3, 9)
        w.user(t, u, (_uuid(rng), ""), R_GRAPH, net, interactive=True, client="Mobile Apps and Desktop clients",
               ua="python-requests/2.32.3", os_="", browser="", managed=False, protocol="ropc",
               requirement="singleFactorAuthentication", error=700016 if right else 50126,
               failure="Application with identifier was not found in the directory." if right
               else "Invalid username or password or Invalid on-premise username or password.")
        t += rng.uniform(150, 420)


# ------------------------------------------------------------------ round 3
def consentfix(w: Writer, u: User, day: datetime) -> None:
    """ConsentFix: Grace is talked into signing in to Azure CLI and pasting the localhost URL (with
    its authorization code) into a page; a Node.js workflow on AWS redeems the code at once."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=10)).timestamp()
    end = work_session(w, u, start, 8.5, OFFICE_NET)
    d = _desktop(u)
    t = (day + timedelta(hours=10, minutes=40)).timestamp()
    sid = sid_for(u, d["os_"], d["browser"], t)
    w.user(t, u, AZ_CLI, R_ARM, OFFICE_NET, interactive=True, client="Mobile Apps and Desktop clients",
           mfa="Previously satisfied", sid=sid, **d)
    workflow = ("192.0.2.40", 16509, "Ashburn", "Virginia", "US", 39.0438, -77.4874)
    node = dict(ua="node", os_="", browser="", managed=False, sid=sid)
    for res in (R_ARM, R_GRAPH, R_ARM, R_KV, R_GRAPH, R_KV):
        t += rng.uniform(20, 90)
        w.user(t, u, AZ_CLI, res, workflow, interactive=False, client="Mobile Apps and Desktop clients", **node)
    # then deletes six accounts through Graph (az ad user delete): destruction or cover
    for name in ("noah.brown", "jack.taylor", "henry.chen", "lucas.lee", "ava.thompson", "leo.walker"):
        t += rng.uniform(4, 12)
        w.audit(t, "Delete user", u, workflow[0], [(f"{name}@{DOMAIN}", "User")], "UserManagement")
    assert t < end


def leaked_secrets(w: Writer, day: datetime) -> None:
    """An agent with client secrets scraped from GitHub: three tenant apps reject theirs (7000215);
    the multi-tenant vendor app's secret works, and it reads mail through Graph."""
    rng = w.rng
    contabo = ("192.0.2.222", 51167, "Nuremberg", "Bavaria", "DE", 49.4521, 11.0767)
    t = (day + timedelta(hours=3, minutes=5)).timestamp()
    for sp in (PAYROLL, MONITOR, DEPLOY):
        w.workload(t, {**sp, "cred": "clientSecret", "ca": None}, R_GRAPH, contabo, error=7000215,
                   cred_key="")
        t += rng.uniform(2, 6)
    for res in (R_GRAPH, R_GRAPH, R_EXO, R_GRAPH, R_EXO, R_GRAPH):
        t += rng.uniform(5, 30)
        w.workload(t, ACME, res, contabo)


def disposable_user(w: Writer, day: datetime) -> None:
    """AntiFox (Abnormal, attributed with moderate confidence to ARTEX): the HR connector's stolen
    certificate is used to create a user, which signs in by ROPC seconds later, cycling client apps
    until one works, and is disabled five minutes after."""
    rng = w.rng
    vps = ("192.0.2.90", 62240, "London", "England", "GB", 51.5072, -0.1276)
    t = (day + timedelta(hours=4, minutes=15)).timestamp()
    w.workload(t, HR, R_GRAPH, vps)
    w.workload(t + 2, HR, R_GRAPH, vps)
    t += rng.uniform(3, 6)
    tmp = Ghost(f"svc-sync-7f3a@{DOMAIN}", "svc-sync-7f3a", _uuid(rng))
    w.audit(t, "Add user", HR, vps[0], [(tmp.upn, "User")], "UserManagement")
    curl = dict(ua="curl/7.88.1", os_="", browser="", managed=False, protocol="ropc",
                requirement="singleFactorAuthentication")
    t += rng.uniform(6, 9)
    w.user(t, tmp, AZ_PS, R_ARM, vps, interactive=True, client="Mobile Apps and Desktop clients", error=53003,
           failure="Access has been blocked by Conditional Access policies.", ca_block=CA001, **curl)
    for app, res in [(GRAPH_CLI, R_GRAPH), (TEAMS, R_TEAMS), (GRAPH_CLI, R_GRAPH)]:
        t += rng.uniform(2, 5)
        w.user(t, tmp, app, res, vps, interactive=True, client="Mobile Apps and Desktop clients", **curl)
    w.workload(t + 290, HR, R_GRAPH, vps)
    w.audit(t + 300, "Disable account", HR, vps[0], [(tmp.upn, "User")], "UserManagement")
    for app, res in [(GRAPH_CLI, R_GRAPH), (GRAPH_CLI, R_GRAPH)]:  # the agent didn't get the memo
        t += rng.uniform(310, 330)
        w.user(t, tmp, app, res, vps, interactive=True, client="Mobile Apps and Desktop clients", error=50057,
               failure="User account is disabled.", **curl)


def helpdesk_vishing(w: Writer, desk: User, u: User, day: datetime) -> None:
    """A cloned-voice call to the help desk as Emily, who is on leave: "I lost my phone". The
    help desk resets her password and issues a Temporary Access Pass, as it does most weeks; the
    caller signs in from a VPN, registers an authenticator of their own and reads her mail."""
    rng = w.rng
    t = (day + timedelta(hours=10, minutes=5)).timestamp()
    w.audit(t, "Reset user password", desk, OFFICE_NET[0], [(u.upn, "User")], "UserManagement")
    w.audit(t + 40, "Admin registered temporary access pass method for user", desk, OFFICE_NET[0],
            [(u.upn, "User")], "UserManagement")
    vpn = ("192.0.2.150", 60068, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)
    d = dict(ua=UA_EDGE, os_="Windows10", browser="Edge 131.0.0", managed=False)
    t += rng.uniform(600, 900)
    w.user(t, u, OFFICEHOME, R_GRAPH, vpn, interactive=True, client="Browser", mfa="Temporary Access Pass", **d)
    t += rng.uniform(60, 120)
    w.user(t, u, MY_SIGNINS, R_GRAPH, vpn, interactive=True, client="Browser", mfa="Previously satisfied", **d)
    w.audit(t + 30, "User registered security info", u, vpn[0], [(u.upn, "User")], "UserManagement")
    for app, res in [(OWA, R_EXO), (OWA, R_EXO), (OFFICE, R_SPO), (OWA, R_EXO)]:
        t += rng.uniform(60, 400)
        w.user(t, u, app, res, vpn, interactive=False, client="Browser", **d)


def helpdesk_genuine(w: Writer, desk: User, u: User, day: datetime) -> None:
    """Benign: Jacob really did lose his phone. The same reset and Temporary Access Pass, then he
    signs in from where he always works and sets up his new phone."""
    rng = w.rng
    net = OFFICE_NET if u.office else u.home
    t = (day + timedelta(hours=8, minutes=30)).timestamp()
    w.audit(t, "Reset user password", desk, OFFICE_NET[0], [(u.upn, "User")], "UserManagement")
    w.audit(t + 40, "Admin registered temporary access pass method for user", desk, OFFICE_NET[0],
            [(u.upn, "User")], "UserManagement")
    t += rng.uniform(300, 600)
    end = work_session(w, u, t, 8.0, net)
    w.audit(t + 120, "User registered security info", u, net[0], [(u.upn, "User")], "UserManagement")
    assert end > t


def quiet_replay(w: Writer, u: User, day: datetime) -> None:
    """A stolen refresh token replayed through a residential proxy in Cooper's own city, with his
    own browser's user agent, touching only what he uses. Only the sessionId gives it away."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=5)).timestamp()
    net = OFFICE_NET if u.office else u.home
    end = work_session(w, u, start, 8.5, net)
    d = _desktop(u)
    asn = next(a for a in HOME_ASNS if a not in (u.home[1], OFFICE_NET[1]))
    proxy = ("198.51.100.250", asn, *u.home[2:])
    t = (day + timedelta(hours=12, minutes=30)).timestamp()
    for app, res in [(OFFICE, R_EXO), (ONEDRIVE, R_SPO), (OFFICE, R_EXO), (TEAMS, R_TEAMS), (OFFICE, R_EXO)]:
        t += rng.uniform(300, 900)
        dd = d if app != TEAMS else dict(ua=UA_TEAMS, os_=d["os_"], browser="Rich Client 5.2.0")
        w.user(t, u, app, res, proxy, interactive=False, client="Mobile Apps and Desktop clients",
               managed=False, sid=sid_for(u, d["os_"], d["browser"], t), **dd)
    assert t < end


def residential_spray(w: Writer, victims: list[User], day: datetime) -> None:
    """CovertNetwork-1658 style: one browser sign-in attempt per account, each from a different
    residential ISP, spread over the day. Nothing about any one attempt, IP or network stands out;
    only distributed_spray, which looks across sources, catches it (DESIGN.md, section 9)."""
    rng = w.rng
    isps = [(38285, "Sydney"), (9443, "Melbourne"), (135887, "Brisbane"), (4739, "Adelaide"), (24093, "Perth"),
            (10143, "Sydney"), (133612, "Melbourne"), (17746, "Sydney"), (45671, "Brisbane"), (55803, "Perth"),
            (4826, "Melbourne"), (18200, "Sydney")]
    geo = {"Sydney": (-33.87, 151.21), "Melbourne": (-37.81, 144.96), "Brisbane": (-27.47, 153.03),
           "Adelaide": (-34.93, 138.6), "Perth": (-31.95, 115.86)}
    t = (day + timedelta(hours=7)).timestamp()
    for i, u in enumerate(victims):
        asn, city = isps[i % len(isps)]
        net = (f"198.51.100.{120 + i}", asn, city, "", "AU", *geo[city])
        w.user(t, u, OFFICEHOME, R_GRAPH, net, interactive=True, client="Browser", error=50126,
               failure="Invalid username or password or Invalid on-premise username or password.",
               managed=False, **_desktop(u))
        t += rng.uniform(1800, 3000)


def new_laptop(w: Writer, u: User, day: datetime) -> None:
    """Benign: Sienna's new laptop is joined at the office: a device-registration token, a "Register
    device" audit, then her day on the new device with its Primary Refresh Token."""
    rng = w.rng
    net = OFFICE_NET if u.office else u.home  # joined where she works
    t = (day + timedelta(hours=8, minutes=15)).timestamp()
    dev = _uuid(rng)
    d = _desktop(u)
    w.user(t, u, BROKER, R_DRS, net, interactive=True, client="Mobile Apps and Desktop clients",
           mfa="Mobile app notification", **d)
    w.audit(t + 20, "Register device", u, net[0], [(f"LT-{u.name.split('.')[0].upper()}-02", "Device")], "Device")
    for app, res in [(OFFICEHOME, R_GRAPH), (OWA, R_EXO), (TEAMS, R_TEAMS), (OFFICE, R_SPO), (TEAMS, R_GRAPH),
                     (OFFICE, R_EXO), (ONEDRIVE, R_SPO), (OFFICE, R_EXO)]:
        t += rng.uniform(300, 2400)
        dd = d if app != TEAMS else dict(ua=UA_TEAMS, os_=d["os_"], browser="Rich Client 5.2.0")
        w.user(t, u, app, res, net, interactive=app in (OFFICEHOME, OWA), client="Browser" if app in (
               OFFICEHOME, OWA) else "Mobile Apps and Desktop clients", incoming="primaryRefreshToken",
               device_id=dev, **dd)


def admin_first_cli(w: Writer, u: User, day: datetime) -> None:
    """Benign: Max, an admin, uses Azure CLI for the first time, from where he works, during his day."""
    rng = w.rng
    net = OFFICE_NET if u.office else u.home
    start = (day + timedelta(hours=8, minutes=0)).timestamp()
    end = work_session(w, u, start, 8.5, net)
    d = _desktop(u)
    t = (day + timedelta(hours=14)).timestamp()
    w.user(t, u, AZ_CLI, R_ARM, net, interactive=True, client="Mobile Apps and Desktop clients",
           mfa="Mobile app notification", **d)
    for _ in range(4):
        t += rng.uniform(60, 600)
        w.user(t, u, AZ_CLI, R_ARM, net, interactive=False, client="Mobile Apps and Desktop clients", **d)
    assert t < end


def cafe(w: Writer, u: User, day: datetime) -> None:
    """Benign: Liam works at the office in the morning and from a cafe after lunch, on the same laptop
    (one sessionId, two networks: the café's ISP is new for him)."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=5)).timestamp()
    t = work_session(w, u, start, 4, OFFICE_NET if u.office else u.home)
    cafe_net = ("198.51.100.99", 7545 if u.home[1] != 7545 else 4804, "Sydney", "New South Wales", "AU",
                -33.88, 151.2)
    d = _desktop(u)
    apps = [(TEAMS, R_TEAMS), (OFFICE, R_EXO), (ONEDRIVE, R_SPO), (OFFICE, R_EXO)]
    for _ in range(6):
        t += rng.uniform(600, 1800)
        app, res = rng.choice(apps)
        dd = d if app != TEAMS else dict(ua=UA_TEAMS, os_=d["os_"], browser="Rich Client 5.2.0")
        w.user(t, u, app, res, cafe_net, interactive=False, client="Mobile Apps and Desktop clients",
               sid=sid_for(u, d["os_"], d["browser"], t), **dd)


# ------------------------------------------------------------------ outside the tenant
FABRIKAM = "3d2c1b0a-9f8e-4d7c-b6a5-4f3e2d1c0b9a"      # a supplier whose consultant is a B2B guest
ACME_TENANT = "6f1e2d3c-4b5a-4c69-8d7e-1f2a3b4c5d6e"   # publisher of a sanctioned third-party app
EVIL_TENANT = "a9b8c7d6-e5f4-4a3b-9c2d-1e0f9a8b7c6d"   # the attacker's own tenant
AWS_US = ("54.85.120.17", 16509, "Ashburn", "Virginia", "US", 39.0438, -77.4874)
ACME = {"name": "Acme Meeting Rooms", "id": "4e3d2c1b-0a9f-48e7-b6d5-c4b3a2918f7e",
        "app_id": "b7a6c5d4-e3f2-4a1b-8c9d-0e1f2a3b4c5d", "cred": "clientSecret", "owner": ACME_TENANT,
        "key": "c3b2a1f0-e9d8-47c6-b5a4-938271605f4e"}
NOTETAKER_APP = ("5b8e1c2a-7d4f-4e3a-9b6c-2f1d0e9a8b7c", "MeetingMind AI Notetaker")
NOTETAKER = {"name": NOTETAKER_APP[1], "id": "0d9c8b7a-6f5e-4d4c-a3b2-c1d0e9f8a7b6", "app_id": NOTETAKER_APP[0],
             "cred": "clientSecret", "owner": EVIL_TENANT, "key": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"}
COMMON_FIRST = ["michael", "sarah", "david", "emma", "daniel", "jessica", "matthew", "laura", "andrew", "rachel",
                "joshua", "hannah", "ryan", "megan", "nathan", "kate", "adam", "lucy", "luke", "anna"]
COMMON_LAST = ["smith", "jones", "brown", "wilson", "taylor", "nguyen", "lee", "martin", "white", "kelly"]


class Ghost:
    """A name tried against the tenant that isn't an account (or an external guest)."""

    def __init__(self, upn: str, display: str = "", id_: str = ""):
        self.upn, self.display, self.id, self.device_id, self.name = upn, display, id_, "", upn.split("@")[0]
        self.mac = False


GUEST = Ghost("dan.kowalski@fabrikam-supplies.com", "Dan Kowalski (Fabrikam)", "e2d1c0b9-a8f7-4e6d-9c5b-4a3f2e1d0c9b")
GUEST_NET = ("198.51.100.120", 4764, "Brisbane", "Queensland", "AU", -27.4698, 153.0251)
GUEST_UA = dict(ua=UA_CHROME_MAC, os_="MacOs", browser="Chrome 131.0.0", managed=False)


def outside_day(w: Writer, day: datetime, users: list[User]) -> None:
    """Ordinary contact with the outside world: typos in user names, a sanctioned third-party app
    registered in its publisher's tenant, and a supplier's consultant working as a B2B guest."""
    rng = w.rng
    for u in users:
        if rng.random() < 0.02:  # mistyped user name: 50034 from the user's own network
            n = u.name
            i = rng.randrange(1, len(n) - 1)
            typo = Ghost(f"{n[:i] + n[i + 1:]}@{DOMAIN}")
            net = OFFICE_NET if u.office else u.home
            t = (day + timedelta(hours=rng.uniform(8, 17))).timestamp()
            w.user(t, typo, OFFICEHOME, R_GRAPH, net, interactive=True, client="Browser", error=50034,
                   failure="The user account does not exist in the directory.", **_desktop(u), managed=False)
    for h in (9, 15):  # the room-booking app reads calendars twice a day, from its publisher's AWS
        t = (day + timedelta(hours=h, minutes=rng.uniform(0, 20))).timestamp()
        for _ in range(rng.randint(2, 4)):
            w.workload(t, ACME, R_GRAPH, AWS_US)
            t += rng.uniform(5, 60)
    if rng.random() < 0.7:  # the guest consultant, most days
        t = (day + timedelta(hours=9, minutes=rng.uniform(0, 90))).timestamp()
        w.user(t, GUEST, OFFICEHOME, R_SPO, GUEST_NET, interactive=True, client="Browser",
               mfa="Mobile app notification", guest_home=FABRIKAM, cross="b2bCollaboration", **GUEST_UA)
        for _ in range(rng.randint(2, 6)):
            t += rng.uniform(600, 2400)
            w.user(t, GUEST, OFFICEHOME, R_SPO, GUEST_NET, interactive=False, client="Browser",
                   guest_home=FABRIKAM, cross="b2bCollaboration", **GUEST_UA)


def external_recon(w: Writer, real: list[User], day: datetime) -> None:
    """An AI agent outside the tenant guessing account names at machine speed (ROPC, python-httpx).
    Most guesses aren't accounts here (50034); the real ones it finds get a wrong password (50126)."""
    rng = w.rng
    net = ("192.0.2.140", 24940, "Falkenstein", "Saxony", "DE", 50.4779, 12.3713)
    guesses = [Ghost(f"{f}.{l}@{DOMAIN}") for f in COMMON_FIRST for l in COMMON_LAST]
    rng.shuffle(guesses)
    tries = guesses[:34] + real
    rng.shuffle(tries)
    t = (day + timedelta(hours=2, minutes=30)).timestamp()
    httpx = dict(ua="python-httpx/0.27.0", os_="", browser="", managed=False)
    for u in tries:
        exists = isinstance(u, User)
        w.user(t, u, OFFICE, R_EXO, net, interactive=True, client="Mobile Apps and Desktop clients",
               protocol="ropc", requirement="singleFactorAuthentication", error=50126 if exists else 50034,
               failure="Invalid username or password or Invalid on-premise username or password." if exists
               else "The user account does not exist in the directory.", **httpx)
        t += rng.uniform(1.5, 4)


def consent_phishing(w: Writer, u: User, day: datetime) -> None:
    """Mia consents to an 'AI notetaker' registered in the attacker's tenant. Her sign-in looks normal
    (office, her laptop, MFA); the app then reads mail with its own secret from a cloud host."""
    rng = w.rng
    start = (day + timedelta(hours=8, minutes=35)).timestamp()
    work_session(w, u, start, 8.5, OFFICE_NET)
    t = (day + timedelta(hours=10, minutes=5)).timestamp()
    w.user(t, u, NOTETAKER_APP, R_GRAPH, OFFICE_NET, interactive=True, client="Browser",
           mfa="Mobile app notification", **_desktop(u))
    grant = (f"[] => [[Id: Gy1xNDkS, ClientId: {NOTETAKER['id']}, PrincipalId: {u.id}, "
             "ResourceId: 6f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f, ConsentType: Principal, "
             "Scope:  openid profile User.Read Mail.Read offline_access, CreatedDateTime: , LastModifiedDateTime ]]; ")
    w.audit(t + 25, "Consent to application", u, OFFICE_NET[0], [(NOTETAKER_APP[1], "ServicePrincipal", (
        ("ConsentContext.IsAdminConsent", "", '"False"'), ("ConsentContext.IsAppOnly", "", '"False"'),
        ("ConsentContext.OnBehalfOfAll", "", '"False"'), ("ConsentContext.Tags", "", "[]"),
        ("ConsentAction.Permissions", "", json.dumps(grant)),
        ("TargetId.ServicePrincipalNames", "", json.dumps(NOTETAKER_APP[0]))))])
    t += 15 * 60
    for _ in range(24):
        w.workload(t, NOTETAKER, rng.choice([R_GRAPH, R_GRAPH, R_GRAPH, R_EXO]), AWS_US)
        t += rng.uniform(240, 360)


def compromised_guest(w: Writer, day: datetime) -> None:
    """The supplier is breached: the guest's account is driven from a VPS at night, pulling SharePoint."""
    rng = w.rng
    net = ("192.0.2.88", 16276, "Roubaix", "Hauts-de-France", "FR", 50.6942, 3.1746)
    t = (day + timedelta(hours=23, minutes=30)).timestamp()
    req = dict(ua="python-requests/2.32.3", os_="", browser="", managed=False)
    w.user(t, GUEST, OFFICEHOME, R_SPO, net, interactive=True, client="Browser",
           mfa="Previously satisfied", guest_home=FABRIKAM, cross="b2bCollaboration", **req)
    for res in [R_SPO, R_GRAPH, R_SPO, R_SPO, R_GRAPH, R_SPO, R_SPO, R_SPO]:
        t += rng.uniform(20, 90)
        w.user(t, GUEST, OFFICE, res, net, interactive=False, client="Mobile Apps and Desktop clients",
               guest_home=FABRIKAM, cross="b2bCollaboration", **req)


# ------------------------------------------------------------------ CISA ARTEX indicators
# An address and user agent from CISA's Sigma rule 261455 (TLP:CLEAR), as public indicators; the
# rule's probe account names (keywords_other) are its tell-tale test accounts.
ARTEX_NET = ("45.87.53.3", 212238, "Amsterdam", "North Holland", "NL", 52.3676, 4.9041)
ARTEX_UA = "artex-agent/1.2 (python-httpx/0.27.0)"
ARTEX_PROBES = ("pentest-probe-readonly", "zzq-random-nonexist-9182", "idor-probe-812")


def artex_indicators(w: Writer, u: User, day: datetime) -> None:
    """An ARTEX agent on a listed address, with ARTEX's own user agent, at night: it tries the
    framework's probe account names (not accounts here, 50034), then one real account by ROPC
    with a wrong password (50126). Matched on CISA rule 261455's indicators (address, user agent,
    probe names); written with its own random stream, after every other scenario, so they keep
    their records."""
    rng = w.rng
    t = (day + timedelta(hours=5, minutes=10)).timestamp()
    agent = dict(ua=ARTEX_UA, os_="", browser="", managed=False)
    for name in ARTEX_PROBES:
        w.user(t, Ghost(f"{name}@{DOMAIN}"), OFFICE, R_EXO, ARTEX_NET, interactive=True,
               client="Mobile Apps and Desktop clients", protocol="ropc", requirement="singleFactorAuthentication",
               error=50034, failure="The user account does not exist in the directory.", **agent)
        t += rng.uniform(2, 6)
    w.user(t, u, OFFICE, R_EXO, ARTEX_NET, interactive=True, client="Mobile Apps and Desktop clients",
           protocol="ropc", requirement="singleFactorAuthentication", error=50126,
           failure="Invalid username or password or Invalid on-premise username or password.", **agent)


def generate(out_dir: Path, seed: int = 7, days: int = 10, kv: bool = True, st: bool = True) -> tuple[Path, Path]:
    """``kv``: add the Azure Key Vault workloads and attacks (synth_kv.py; their own random stream,
    written after the other records, so kv=False writes exactly what it wrote before them). ``st``: the
    same for Azure Storage (synth_st.py), written after Key Vault's."""
    rng = random.Random(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    users = [User(i, rng) for i in range(len(FIRST))]
    by_name = {u.name: u for u in users}
    day0 = datetime(2026, 12, 15, tzinfo=LOCAL) - timedelta(days=days)

    wb = Writer(rng)
    for d in range(days):
        day = day0 + timedelta(days=d)
        users_day(wb, day, users)
        workloads_day(wb, day)
        outside_day(wb, day, users)
    kb = kl = None
    if kv:
        from .synth_kv import generate_kv
        kb, kl = generate_kv(seed, day0, days, by_name, Writer)
    sb = sl = None
    if st:
        from .synth_st import generate_st
        sb, sl = generate_st(seed, day0, days, by_name, Writer)
    base_path = out_dir / "baseline.jsonl"
    wb.write(base_path, extra=[kb, sb])

    wl = Writer(rng)
    live = day0 + timedelta(days=days)
    jane, ben, isla, mia, james, sophie, ruby, grace, cooper, sienna, maxm, liam = (by_name[n] for n in (
        "jane.citizen", "ben.nguyen", "isla.johnson", "mia.martin", "james.king", "sophie.davis", "ruby.kelly",
        "grace.thomas", "cooper.scott", "sienna.baker", "max.murphy", "liam.jones"))
    desk, emily, jacob = (by_name[n] for n in ("chris.walsh", "emily.ross", "jacob.ford"))
    users_day(wl, live, users, skip={x.name for x in (jane, ben, isla, mia, james, sophie, ruby, grace, cooper,
                                                      sienna, maxm, liam, emily, jacob, desk)}, routine=False)
    workloads_day(wl, live)
    outside_day(wl, live, users)
    aitm(wl, jane, live)
    victims = [users[i] for i in (2, 5, 7, 9, 11, 13, 17, 19)]  # olivia.smith ... thomas.robinson
    spray(wl, victims, live)
    sp_abuse(wl, live)
    traveller(wl, ben, live)
    agentic(wl, isla, live)
    # from outside the tenant
    external_recon(wl, [users[i] for i in (4, 6, 12, 15, 16, 18)], live)  # charlotte.williams ... zoe.ryan
    consent_phishing(wl, mia, live)
    compromised_guest(wl, live)
    # against Conditional Access
    ca_gap_hunt(wl, james, live)
    trusted_branch(wl, sophie, live)
    leaked_secret(wl, live)
    # from the research report
    device_code_phish(wl, ruby, live)
    client_id_spray(wl, users[23:37], live)  # ethan.wright ... (14 accounts)
    # round 3
    consentfix(wl, grace, live)
    leaked_secrets(wl, live)
    disposable_user(wl, live)
    quiet_replay(wl, cooper, live)
    residential_spray(wl, users[23:35], live)  # 12 of the client-id spray's accounts, later that day
    new_laptop(wl, sienna, live)
    admin_first_cli(wl, maxm, live)
    cafe(wl, liam, live)
    # from the detection catalogue
    work_session(wl, desk, (live + timedelta(hours=7, minutes=55)).timestamp(), 8.5, OFFICE_NET)
    helpdesk_vishing(wl, desk, emily, live)
    helpdesk_genuine(wl, desk, jacob, live)
    # CISA ARTEX indicators: its own random stream, so the scenarios above keep their records
    wa = Writer(random.Random(seed * 1_000_003 + 261455))
    artex_indicators(wa, by_name["xavier.mitchell"], live)
    wl.records.extend(wa.records)
    live_path = out_dir / "live.jsonl"
    wl.write(live_path, duplicate=3, extra=[kl, sl])
    return base_path, live_path
