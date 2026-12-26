"""Azure Key Vault activity of the synthetic tenant (entraprint synth): AuditEvent and Activity Log
records in the Event Hub shape, plus the sign-ins of the workload identities and people that make them.

Everything here draws from its own random stream and is written after the sign-in records
(``Writer.write(extra=...)``), so ``generate(kv=False)`` writes exactly the files it wrote before
Key Vault support, and the sign-ins of the existing scenarios are the same with or without it.

The record shapes follow docs/Azure-Key-Vault-EventHub-AuditEvent-Samples.md (AuditEvent; only its
VaultGet sample is Microsoft's own) and Microsoft's documented Activity Log schema for Event Hub
export ([unverified] here: no sample was supplied): category "Administrative", identity.claims and
identity.authorization, properties.requestbody as a JSON string, a "Start" record before the result.

Routine workloads (baseline and live; none of them may alert):
  * mi-app-web          managed identity polling one secret of kv-app-prod every 10 minutes, and
                        reading three more when the app restarts; one unauthenticated request an
                        hour from its own address (the SDK's bearer challenge)
  * svc-orders-api      an app reading its 3 secrets at each start (twice a day)
  * svc-secret-rotator  nightly rotation: SecretList, then SecretSet on three secrets
  * svc-release-pipeline a deployment pipeline on GitHub runners (a new IP each run): SecretList
                        then ~15 distinct SecretGet in a burst, 0-2 runs a day
  * svc-finance-etl     reads 4 secrets of kv-finance and 2 of kv-payroll every morning
  * mi-batch-legacy     managed identity polling kv-legacy every 15 minutes
  * svc-key-admin       manages the signing key and certificate every other day (no crypto)
  * svc-codesign        signs builds (KeySign) on weekdays; its records carry only the appid claim
  * svc-crm-sync        reads one secret of kv-crm every hour of the working day
  * svc-analytics       reads two secrets a day; from day 7 two more new ones each day (low and slow)
  * ravi.sharma         a developer reading kv-dev with Azure CLI on weekdays
  * cloud.ops           the platform team's admin account: re-applies kv-crm's access policy and
                        role assignment every other day (Activity Log only)
  * mi-policy-diag      Azure Policy's managed identity writing the vaults' diagnostic settings once
  * Event Grid          near-expiry notifications (no caller)

Planted on the live day (the user's implementation priorities 1-5 and the critical rows):
  (a) jane.citizen's stolen token (the existing AiTM scenario) from 192.0.2.77: SecretList on
      kv-finance, then 25 distinct SecretGet in 4 minutes
  (b) mi-app-web, compromised, reads kv-payroll, a vault it never used
  (c) cloud.ops creates svc-report-export (AuditLogs), grants it get/list on kv-finance (access
      policy, Activity Log); it signs in and reads 3 secrets 10 minutes later
  (d) svc-infra-automation from a hosting network: deletes kv-payroll's archive diagnostic
      setting, turns kv-legacy's AuditEvent logging off (kv-legacy then falls silent while
      mi-batch-legacy keeps signing in), deletes 6 secrets of kv-payroll and tries to purge one
      (denied: purge protection)
  (e) svc-crm-sync: 6 Forbidden SecretGet on kv-finance/fin-sftp-password, then success
  (f) ravi.sharma reads kv-app-prod/prod-db-password (critical, never read by him)
  (g) svc-key-admin signs 60 times with release-signing-key (it only ever managed keys)
  (h) unauthenticated probing from 192.0.2.150: 40 requests with no token against 3 vaults
  (i) svc-analytics' low-and-slow coverage reaches 9 new secrets in 7 days

Key Vault context of the Azure Activity Log (records written after everything above, from a random
stream of their own; shapes from docs/Azure-Activity-Log-Samples-EventHubs.md sections 3-5, the
[unverified] variants noted where they are written):
  * mi-func-reports     managed identity polling kv-reports every 15 minutes (routine); on the live
                        day it stops at 16:30 local and Resource Health reports kv-reports Unavailable
                        two minutes later: the vault's silence is explained by the platform (kv_silence,
                        downgraded), not raised
  * Service Health      a Key Vault incident in Southeast Asia (no vault there: explains nothing) and an
                        Azure SQL incident (not Key Vault: a cheap reject)
  * Defender            "Access from a suspicious IP address to a key vault" on kv-finance during
                        jane.citizen's harvest (a), in Microsoft's documented Activity Log shape (the
                        resourceId is the alert, compromisedEntity the vault's name, no alertType), naming
                        192.0.2.77 and her UPN: shown on the vault and her sessions, no verdict change; a
                        virtual machine alert (not Key Vault: rejected)
  * Policy              kv-dev non-compliant with "Key vaults should have deletion protection enabled"
                        (a recovery-control finding, severity 1) and kv-deploy with a public network
                        access definition (listed, no finding)
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta

SUB = "6b1f3e2a-7c4d-4e5f-9a8b-1c2d3e4f5a6b"
AZ_AU = ("20.53.110.{}", 8075, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)
API = "7.4"

VAULTS = {
    "kv-app-prod": "rg-app-prod", "kv-finance": "rg-finance", "kv-payroll": "rg-finance", "kv-deploy": "rg-devops",
    "kv-dev": "rg-dev", "kv-signing": "rg-security", "kv-legacy": "rg-legacy", "kv-crm": "rg-app-prod",
    "kv-reports": "rg-reporting",
}
FIN_SECRETS = [f"fin-{x}" for x in (
    "sftp-password", "bank-api-key", "swift-cert-pass", "erp-db-conn", "erp-api-key", "tax-portal-pass",
    "payments-hmac", "card-gateway-key", "treasury-api", "ledger-db-pass", "invoice-smtp", "audit-share-key",
    "fx-feed-token", "budget-db-conn", "ap-portal-pass", "ar-portal-pass", "expenses-api", "payroll-bridge",
    "reporting-db", "datalake-key", "backup-share", "vendor-portal", "procure-api", "gl-export-key",
    "close-bot-token", "cash-api", "recon-db", "bi-gateway")]
DEPLOY_SECRETS = [f"deploy-{x}" for x in (
    "acr-token", "aks-kubeconfig", "sql-admin", "storage-key", "cdn-key", "appinsights-key", "redis-pass",
    "servicebus-conn", "cosmos-key", "signalr-conn", "search-key", "frontdoor-key", "slack-webhook",
    "pagerduty-key", "sonar-token")]
PAYROLL_SECRETS = ["payroll-db-conn", "payroll-sftp", "payroll-bank-file-key", "payroll-api-key",
                   "payroll-smtp", "payroll-archive-key", "payroll-hr-bridge"]
APP_SECRETS = ["app-config-connstr", "orders-db-conn", "orders-api-key", "orders-storage-key",
               "smtp-relay-password", "prod-db-password"]
ANALYTICS_SECRETS = [f"analytics-{x}" for x in (
    "warehouse-conn", "events-key", "crm-export", "finance-export", "hr-export", "sales-db", "marketing-api",
    "support-db", "product-db", "ops-metrics", "billing-db", "partner-feed", "survey-api", "web-logs-key",
    "mobile-api", "geo-api", "ml-store")]


def _sp(name, id_, app_id, cred="clientSecret", ip_last=0, **kw):
    d = {"name": name, "id": id_, "app_id": app_id, "cred": cred,
         "net": (AZ_AU[0].format(ip_last), *AZ_AU[1:]) if ip_last else None}
    d.update(kw)
    return d


MI_WEB = _sp("mi-app-web", "3d4e5f60-7182-4394-a5b6-c7d8e9f0a1b2", "8f9e0d1c-2b3a-4c5d-8e7f-6a5b4c3d2e1f",
             "managedIdentity", 60)
ORDERS = _sp("svc-orders-api", "4e5f6071-8293-44a5-b6c7-d8e9f0a1b2c3", "9e0d1c2b-3a4c-4d5e-8f7a-5b4c3d2e1f0a",
             ip_last=70, key="2c3d4e5f-6a7b-4c8d-9e0f-1a2b3c4d5e6f")
ROTATOR = _sp("svc-secret-rotator", "5f607182-93a4-45b6-c7d8-e9f0a1b2c3d4", "0d1c2b3a-4c5d-4e6f-8a7b-4c3d2e1f0a9b",
              ip_last=80, key="3d4e5f6a-7b8c-4d9e-8f0a-2b3c4d5e6f7a")
RELEASE = _sp("svc-release-pipeline", "60718293-a4b5-46c7-d8e9-f0a1b2c3d4e5", "1c2b3a4c-5d6e-4f7a-8b9c-3d2e1f0a9b8c",
              "federatedIdentityCredential", fic="e5d4c3b2-a1f0-4e9d-8c7b-6a5f4e3d2c1b")
FIN = _sp("svc-finance-etl", "718293a4-b5c6-47d8-e9f0-a1b2c3d4e5f6", "2b3a4c5d-6e7f-4a8b-9c0d-2e1f0a9b8c7d",
          ip_last=85, key="4e5f6a7b-8c9d-4e0f-9a1b-3c4d5e6f7a8b")
MI_BATCH = _sp("mi-batch-legacy", "8293a4b5-c6d7-48e9-f0a1-b2c3d4e5f607", "3a4c5d6e-7f8a-4b9c-8d0e-1f0a9b8c7d6e",
               "managedIdentity", 95)
KEYADMIN = _sp("svc-key-admin", "93a4b5c6-d7e8-49f0-a1b2-c3d4e5f60718", "4c5d6e7f-8a9b-4c0d-9e1f-0a9b8c7d6e5f",
               ip_last=100, key="5f6a7b8c-9d0e-4f1a-8b2c-4d5e6f7a8b9c")
CODESIGN = _sp("svc-codesign", "a4b5c6d7-e8f9-4a01-b2c3-d4e5f6071829", "5d6e7f8a-9b0c-4d1e-8f2a-9b8c7d6e5f4a",
               ip_last=105, key="6a7b8c9d-0e1f-4a2b-9c3d-5e6f7a8b9c0d")
CRM = _sp("svc-crm-sync", "b5c6d7e8-f9a0-4b12-c3d4-e5f60718293a", "6e7f8a9b-0c1d-4e2f-9a3b-8c7d6e5f4a3b",
          ip_last=110, key="7b8c9d0e-1f2a-4b3c-8d4e-6f7a8b9c0d1e")
ANALYTICS = _sp("svc-analytics", "c6d7e8f9-a0b1-4c23-d4e5-f60718293a4b", "7f8a9b0c-1d2e-4f3a-8b4c-7d6e5f4a3b2c",
                ip_last=115, key="8c9d0e1f-2a3b-4c4d-9e5f-7a8b9c0d1e2f")
INFRA = _sp("svc-infra-automation", "d7e8f9a0-b1c2-4d34-e5f6-0718293a4b5c", "8a9b0c1d-2e3f-4a4b-9c5d-6e5f4a3b2c1d",
            ip_last=120, key="9d0e1f2a-3b4c-4d5e-8f6a-8b9c0d1e2f3a")
REPORT = _sp("svc-report-export", "e8f9a0b1-c2d3-4e45-f607-18293a4b5c6d", "9b0c1d2e-3f4a-4b5c-8d6e-5f4a3b2c1d0e",
             ip_last=125, key="0e1f2a3b-4c5d-4e6f-9a7b-9c0d1e2f3a4b")
POLICY_MI = _sp("mi-policy-diag", "f9a0b1c2-d3e4-4f56-0718-293a4b5c6d7e", "0c1d2e3f-4a5b-4c6d-9e7f-4a3b2c1d0e9f",
                "managedIdentity", 130)
REPORTS_MI = _sp("mi-func-reports", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "1b2c3d4e-5f6a-4b7c-9d8e-0f1a2b3c4d5e",
                 "managedIdentity", 135)
HOSTING = ("192.0.2.215", 31898, "Singapore", "Singapore", "SG", 1.3521, 103.8198)  # Oracle Cloud
EVIL_JANE = "192.0.2.77"
PROBE_IP = "192.0.2.150"
AZ_PS_APPID = "1950a258-227b-4e31-a9cf-717495945fc2"
AZ_CLI_APPID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
PORTAL_APPID = "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"
OID_CLAIM = "http://schemas.microsoft.com/identity/claims/objectidentifier"
UPN_CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"


def _rid(vault: str) -> str:
    return (f"/SUBSCRIPTIONS/{SUB.upper()}/RESOURCEGROUPS/{VAULTS[vault].upper()}/PROVIDERS/MICROSOFT.KEYVAULT/"
            f"VAULTS/{vault.upper()}")


class KvWriter:
    """Writes AuditEvent and Activity Log records into a synth.Writer's record list (its rng)."""

    def __init__(self, w) -> None:
        self.w = w
        self.rng = w.rng

    def _uuid(self) -> str:
        from .synth import _uuid
        return _uuid(self.rng)

    def _ver(self) -> str:
        return "%032x" % self.rng.getrandbits(128)

    def audit(self, ts: float, vault: str, op: str, *, who=None, ip: str = "", obj: tuple | None = None,
              status: int = 200, client: str = "Azure.Security.KeyVault.Secrets/4.5.0", appid_only: bool = False,
              description: str = "", versioned: bool = True) -> None:
        """who: an SP dict (oid + appid), a User/Ghost with .upn/.id plus an "appid" attribute, or None."""
        from .synth import _iso
        claim: dict = {}
        if isinstance(who, dict):
            claim = {"appid": who["app_id"]} if appid_only else {OID_CLAIM: who["id"], "appid": who["app_id"]}
        elif who is not None:
            claim = {OID_CLAIM: who.id, UPN_CLAIM: who.upn, "appid": getattr(who, "kv_appid", AZ_CLI_APPID)}
        props: dict = {"clientInfo": client, "httpStatusCode": status}
        if obj:
            kind, name = obj
            uri = f"https://{vault}.vault.azure.net/{kind}/{name}"
            props["requestUri"] = f"{uri}?api-version={API}"
            if status < 400:
                props["id"] = f"{uri}/{self._ver()}" if versioned and not op.endswith(("Delete", "Purge")) else uri
        else:
            props["requestUri"] = f"https://{vault}.vault.azure.net/secrets?api-version={API}"
        sig = {200: "OK", 202: "Accepted", 401: "Unauthorized", 403: "Forbidden", 404: "NotFound",
               429: "TooManyRequests"}.get(status, str(status))
        self.w.records.append({
            "time": _iso(ts) + "Z", "resourceId": _rid(vault), "operationName": op, "operationVersion": API,
            "category": "AuditEvent", "resultType": "Success" if status < 400 else sig, "resultSignature": sig,
            "resultDescription": description, "durationMs": str(self.rng.randint(2, 120)),
            "callerIpAddress": ip, "correlationId": self._uuid(), "identity": {"claim": claim} if claim else {},
            "properties": props})

    def eventgrid(self, ts: float, vault: str, op: str, obj: tuple) -> None:
        from .synth import _iso
        self.w.records.append({
            "time": _iso(ts) + "Z", "resourceId": _rid(vault), "operationName": op, "operationVersion": "2019-09-01",
            "category": "AuditEvent", "resultType": "Success", "resultSignature": "OK", "durationMs": "3",
            "callerIpAddress": "", "correlationId": self._uuid(), "identity": {},
            "properties": {"id": f"https://{vault}.vault.azure.net/{obj[0]}/{obj[1]}/{self._ver()}",
                           "clientInfo": "EventGrid", "httpStatusCode": 200}})

    def activity(self, ts: float, op: str, rid: str, *, who, ip: str, body: dict | None = None,
                 status: str = "OK") -> None:
        """An Azure Activity Log record (diagnostic-settings export), preceded by its Start record."""
        from .synth import _iso
        if isinstance(who, dict):
            claims = {OID_CLAIM: who["id"], "appid": who["app_id"], "idtyp": "app"}
        else:
            claims = {OID_CLAIM: who.id, UPN_CLAIM: who.upn, "appid": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"}
        corr = self._uuid()
        for i, rt in enumerate(("Start", "Success" if status in ("OK", "Created") else "Failure")):
            props = {"eventCategory": "Administrative", "entity": rid, "message": op.lower(),
                     "hierarchy": f"{SUB}"}
            if i == 0 and body is not None:
                props["requestbody"] = json.dumps(body)
            if i == 1:
                props["statusCode"] = status
            self.w.records.append({
                "time": _iso(ts + i * self.rng.uniform(0.5, 3)) + "Z", "resourceId": rid.upper(), "operationName": op.upper(),
                "category": "Administrative", "resultType": rt,
                "resultSignature": "Started." if i == 0 else f"Succeeded.{status}" if rt == "Success" else f"Failed.{status}",
                "durationMs": self.rng.randint(50, 900), "callerIpAddress": ip, "correlationId": corr,
                "identity": {"authorization": {"scope": rid, "action": op.lower()}, "claims": claims},
                "level": "Information", "location": "global", "properties": props})


# ------------------------------------------------------------------ helpers

def _net(sp) -> tuple:
    return sp["net"]


def _ok_reads(kw: KvWriter, t: float, sp, vault: str, names, gap=(0.2, 2.0), client=None, kind="secrets",
              op="SecretGet") -> float:
    for n in names:
        kw.audit(t, vault, op, who=sp, ip=_net(sp)[0] if isinstance(sp, dict) else sp.kv_ip, obj=(kind, n),
                 **({"client": client} if client else {}))
        t += kw.rng.uniform(*gap)
    return t


def _ops_sign_in(w, ops, t: float) -> None:
    """cloud.ops opens the Azure portal from the office before making changes (interactive, then
    a token for Azure Resource Manager)."""
    from .synth import OFFICE_NET, PORTAL, R_ARM, UA_EDGE
    d = dict(ua=UA_EDGE, os_="Windows10", browser="Edge 131.0.0")
    w.user(t, ops, PORTAL, R_ARM, OFFICE_NET, interactive=True, client="Browser", mfa="Mobile app notification", **d)
    w.user(t + 40, ops, PORTAL, R_ARM, OFFICE_NET, interactive=False, client="Browser", **d)


def _people():
    """The two people of the Key Vault scenarios (not among the 40 users: their sign-ins and reads
    come from this module's random stream)."""
    from .synth import DOMAIN, OFFICE_NET, Ghost, User
    rng = random.Random(4242)
    dev = User.__new__(User)
    dev.name, dev.upn, dev.display = "ravi.sharma", f"ravi.sharma@{DOMAIN}", "Ravi Sharma"
    dev.id, dev.device_id = "1a2b3c4d-0001-4e5f-8a9b-0c1d2e3f4a5b", "1a2b3c4d-0002-4e5f-8a9b-0c1d2e3f4a5b"
    dev.admin, dev.office, dev.mac, dev.phone, dev.city = False, True, False, False, "Sydney"
    dev.home = ("198.51.100.77", 1221, "Sydney", "New South Wales", "AU", -33.87 + rng.uniform(-0.05, 0.05), 151.2)
    dev.kv_ip, dev.kv_appid = OFFICE_NET[0], AZ_CLI_APPID
    ops = Ghost(f"cloud.ops@{DOMAIN}", "Cloud Operations", "2b3c4d5e-0003-4f6a-9b0c-1d2e3f4a5b6c")
    ops.kv_ip, ops.kv_appid = "203.0.113.45", PORTAL_APPID
    return dev, ops


# ------------------------------------------------------------------ routine days

def routine_day(w, kw: KvWriter, day: datetime, d: int, live: bool) -> None:
    """One day of the routine workloads. `day` is local midnight; `d` the day index (live = days)."""
    from .synth import AZ_CLI, OFFICE_NET, PORTAL, R_ARM, R_KV, work_session
    rng = kw.rng
    utc0 = day.timestamp()
    dev, ops = _people()
    # mi-app-web: token from IMDS three times a day, a poll every 10 minutes, a restart at 03:00 local
    for h in (0, 8, 16):
        w.workload(utc0 + h * 3600 + rng.uniform(0, 60), MI_WEB, R_KV, _net(MI_WEB), category="ManagedIdentitySignInLogs")
    t = utc0 + rng.uniform(60, 300)
    while t < utc0 + 86400 - 60:
        kw.audit(t, "kv-app-prod", "SecretGet", who=MI_WEB, ip=_net(MI_WEB)[0], obj=("secrets", "app-config-connstr"))
        if int((t - utc0) // 3600) != int((t - utc0 - 600) // 3600):   # the SDK's bearer challenge, hourly
            kw.audit(t - 0.4, "kv-app-prod", "Authentication", ip=_net(MI_WEB)[0], status=401, client="Unknown",
                     obj=("secrets", "app-config-connstr"), description="AKV10000: Request is missing a Bearer or PoP token.")
        t += 600 + rng.uniform(-20, 20)
    _ok_reads(kw, utc0 + 3 * 3600 + rng.uniform(0, 120), MI_WEB, "kv-app-prod", APP_SECRETS[1:4])
    # svc-orders-api: two starts a day
    for h in (8, 20):
        t = utc0 + h * 3600 + rng.uniform(0, 900)
        w.workload(t, ORDERS, R_KV, _net(ORDERS))
        _ok_reads(kw, t + rng.uniform(1, 3), ORDERS, "kv-app-prod", APP_SECRETS[1:4])
    # nightly rotation, 02:00 local
    t = utc0 + 2 * 3600 + rng.uniform(0, 300)
    w.workload(t, ROTATOR, R_KV, _net(ROTATOR))
    kw.audit(t + 1, "kv-app-prod", "SecretList", who=ROTATOR, ip=_net(ROTATOR)[0])
    for n in ("orders-api-key", "orders-storage-key", "smtp-relay-password"):
        t += rng.uniform(2, 8)
        kw.audit(t, "kv-app-prod", "SecretSet", who=ROTATOR, ip=_net(ROTATOR)[0], obj=("secrets", n),
                 client="Az.KeyVault/5.0.0")
    # the release pipeline: 0-2 runs a day from GitHub-hosted runners
    for _ in range(rng.choice([0, 1, 1, 2]) if not live else 1):
        t = utc0 + rng.uniform(1, 10) * 3600
        net = (f"20.{rng.randint(1, 120)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}", 8075, "San Antonio", "Texas",
               "US", 29.4241, -98.4936)
        w.workload(t, RELEASE, R_KV, net)
        kw.audit(t + 2, "kv-deploy", "SecretList", who=RELEASE, ip=net[0], client="azure-cli/2.67.0")
        t += 3
        for n in DEPLOY_SECRETS:
            kw.audit(t, "kv-deploy", "SecretGet", who=RELEASE, ip=net[0], obj=("secrets", n), client="azure-cli/2.67.0")
            t += rng.uniform(1, 4)
    # finance ETL, 06:00 local
    t = utc0 + 6 * 3600 + rng.uniform(0, 600)
    w.workload(t, FIN, R_KV, _net(FIN))
    t = _ok_reads(kw, t + 2, FIN, "kv-finance", FIN_SECRETS[1:5])
    _ok_reads(kw, t, FIN, "kv-payroll", PAYROLL_SECRETS[:2])
    # mi-batch-legacy: every 15 minutes (on the live day its logging is turned off at ~03:00 UTC, (d))
    for h in (0, 8, 16):
        w.workload(utc0 + h * 3600 + rng.uniform(0, 60), MI_BATCH, R_KV, _net(MI_BATCH), category="ManagedIdentitySignInLogs")
    stop = utc0 + 86400 if not live else utc0 + (11 + 3) * 3600 + 15 * 60   # 03:15 UTC on the live day
    t = utc0 + rng.uniform(30, 200)
    while t < min(stop, utc0 + 86400 - 30):
        kw.audit(t, "kv-legacy", "SecretGet", who=MI_BATCH, ip=_net(MI_BATCH)[0], obj=("secrets", "legacy-ftp-password"))
        t += 900 + rng.uniform(-30, 30)
    # key administration, every other day (key rotation, certificate check): never crypto
    if d % 2 == 0:
        t = utc0 + 10 * 3600 + rng.uniform(0, 3600)
        w.workload(t, KEYADMIN, R_KV, _net(KEYADMIN))
        for op, obj in (("KeyGet", ("keys", "release-signing-key")), ("KeyRotationPolicyGet", ("keys", "release-signing-key")),
                        ("KeyRotate", ("keys", "release-signing-key")), ("CertificateGet", ("certificates", "code-signing-cert")),
                        ("CertificatePolicyGet", ("certificates", "code-signing-cert"))):
            t += rng.uniform(2, 10)
            kw.audit(t, "kv-signing", op, who=KEYADMIN, ip=_net(KEYADMIN)[0], obj=obj, client="Az.KeyVault/5.0.0")
    # code signing on weekdays: appid-only claims (resolved through the app id map)
    if day.weekday() < 5:
        for _ in range(rng.randint(4, 10)):
            t = utc0 + rng.uniform(9, 17) * 3600
            w.workload(t, CODESIGN, R_KV, _net(CODESIGN))
            kw.audit(t + 1, "kv-signing", "KeySign", who=CODESIGN, ip=_net(CODESIGN)[0],
                     obj=("keys", "release-signing-key"), client="Azure.Security.KeyVault.Keys/4.5.0", appid_only=True)
    # CRM sync: hourly in the working day
    w.workload(utc0 + 8 * 3600, CRM, R_KV, _net(CRM))
    for h in range(8, 19):
        kw.audit(utc0 + h * 3600 + rng.uniform(0, 300), "kv-crm", "SecretGet", who=CRM, ip=_net(CRM)[0],
                 obj=("secrets", "crm-api-key"))
    # analytics: two usual secrets; from day 7 two new names a day (low and slow), three on the live day
    t = utc0 + 5 * 3600 + rng.uniform(0, 600)
    w.workload(t, ANALYTICS, R_KV, _net(ANALYTICS))
    names = ANALYTICS_SECRETS[:2]
    if d >= 7:
        k = 2 + 2 * (d - 7)
        names = names + ANALYTICS_SECRETS[k:k + (3 if live else 2)]
    _ok_reads(kw, t + 2, ANALYTICS, "kv-app-prod", names, gap=(30, 300))
    # the developer, weekdays, from the office: Azure portal and CLI, reads of kv-dev
    if day.weekday() < 5:
        start = (day + timedelta(hours=8, minutes=rng.uniform(0, 40))).timestamp()
        work_session(w, dev, start, rng.uniform(7.5, 8.5), OFFICE_NET)
        t = start + rng.uniform(3600, 4 * 3600)
        w.user(t, dev, AZ_CLI, R_KV, OFFICE_NET, interactive=False, client="Mobile Apps and Desktop clients",
               ua="", os_="Windows10", browser="")
        _ok_reads(kw, t + 3, dev, "kv-dev", [f"dev-{x}" for x in rng.sample(["sql", "storage", "redis", "api", "smtp"], 3)],
                  client="azure-cli/2.67.0")
        if rng.random() < 0.5:
            w.user(t + 600, dev, PORTAL, R_ARM, OFFICE_NET, interactive=False, client="Browser",
                   ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0.0.0", os_="Windows10", browser="Edge 131.0.0")
    # cloud.ops re-applies kv-crm's access policy and role assignment every other day (infrastructure as code)
    if d % 2 == 1:
        t = utc0 + 11 * 3600 + rng.uniform(0, 1800)
        _ops_sign_in(w, ops, t - 300)
        kw.activity(t, "Microsoft.KeyVault/vaults/accessPolicies/write", _rid("kv-crm").lower() + "/accesspolicies/add",
                    who=ops, ip=ops.kv_ip, body={"properties": {"accessPolicies": [
                        {"tenantId": "tenat123456789", "objectId": CRM["id"], "permissions": {"secrets": ["get"]}}]}})
        kw.activity(t + 60, "Microsoft.Authorization/roleAssignments/write",
                    _rid("kv-crm").lower() + "/providers/microsoft.authorization/roleassignments/" + kw._uuid(),
                    who=ops, ip=ops.kv_ip, status="Created", body={"properties": {
                        "roleDefinitionId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/"
                                            "4633458b-17de-408a-b874-0445c86b69e6",
                        "principalId": CRM["id"], "principalType": "ServicePrincipal"}})
    # svc-infra-automation: ARM every day, vault tags every third day
    t = utc0 + 9 * 3600 + rng.uniform(0, 600)
    w.workload(t, INFRA, R_ARM, _net(INFRA))
    if d % 3 == 0:
        kw.activity(t + 30, "Microsoft.KeyVault/vaults/write", _rid("kv-app-prod").lower(), who=INFRA, ip=_net(INFRA)[0],
                    body={"location": "australiaeast", "tags": {"owner": "platform", "cost-centre": "1200"}})
    # Event Grid: near-expiry notice for the SMTP relay password
    kw.eventgrid(utc0 + 11 * 3600 + 5 * 60, "kv-app-prod", "SecretNearExpiryEventGridNotification",
                 ("secrets", "smtp-relay-password"))
    # Azure Policy re-applies a diagnostic setting now and then (DeployIfNotExists remediation): the
    # policy's managed identity has no sign-ins and a session of its own each time
    if d in (1, 4, 7):
        t = utc0 + 13 * 3600
        for v in ("kv-dev", "kv-deploy", "kv-crm"):
            t += rng.uniform(5, 30)
            kw.activity(t, "Microsoft.Insights/diagnosticSettings/write",
                        _rid(v).lower() + "/providers/microsoft.insights/diagnosticsettings/to-eventhub", who=POLICY_MI,
                        ip="", body={"properties": {"eventHubAuthorizationRuleId": "/subscriptions/x/eh-rule",
                                                    "logs": [{"category": "AuditEvent", "enabled": True}]}})


# ------------------------------------------------------------------ the live day's scenarios

def live_attacks(w, kw: KvWriter, day: datetime, users: dict) -> None:
    from .synth import AZ_PS, OFFICE_NET, R_ARM, R_KV
    rng = kw.rng
    utc0 = day.timestamp()
    dev, ops = _people()
    jane = users["jane.citizen"]
    # (a) jane's stolen token (aitm(): 192.0.2.77 from 11:05 local): list, then 25 distinct reads in 4 minutes
    jane.kv_ip, jane.kv_appid = EVIL_JANE, AZ_PS[0]
    t = (day + timedelta(hours=11, minutes=9)).timestamp()
    kw.audit(t, "kv-finance", "SecretList", who=jane, ip=EVIL_JANE, client="axios/1.7.7")
    t += 4
    for n in FIN_SECRETS[:25]:
        kw.audit(t, "kv-finance", "SecretGet", who=jane, ip=EVIL_JANE, obj=("secrets", n), client="axios/1.7.7")
        t += rng.uniform(6, 9.5)
    # (b) mi-app-web, compromised, reads kv-payroll (never used) from its own VM
    t = (day + timedelta(hours=13, minutes=2)).timestamp()
    kw.audit(t, "kv-payroll", "SecretList", who=MI_WEB, ip=_net(MI_WEB)[0])
    _ok_reads(kw, t + 3, MI_WEB, "kv-payroll", PAYROLL_SECRETS[:4], gap=(2, 6))
    # (c) a new service principal, granted kv-finance access, reads 3 secrets 10 minutes later
    t = (day + timedelta(hours=14, minutes=10)).timestamp()
    _ops_sign_in(w, ops, t - 240)
    w.audit(t, "Add service principal", ops, ops.kv_ip, [(REPORT["name"], "ServicePrincipal")])
    t += 20 * 60
    kw.activity(t, "Microsoft.KeyVault/vaults/accessPolicies/write", _rid("kv-finance").lower() + "/accesspolicies/add",
                who=ops, ip=ops.kv_ip, body={"properties": {"accessPolicies": [
                    {"tenantId": "tenat123456789", "objectId": REPORT["id"],
                     "permissions": {"secrets": ["get", "list"]}}]}})
    w.workload(t + 9 * 60, REPORT, R_KV, _net(REPORT))
    _ok_reads(kw, t + 10 * 60, REPORT, "kv-finance", FIN_SECRETS[:3], gap=(1, 3))
    # (d) svc-infra-automation from a hosting network: logging off, deletes, a purge attempt
    t = (day + timedelta(hours=14, minutes=5)).timestamp()   # 03:05 UTC
    w.workload(t, INFRA, R_ARM, HOSTING)
    w.workload(t + 20, INFRA, R_KV, HOSTING)
    kw.activity(t + 60, "Microsoft.Insights/diagnosticSettings/delete",
                _rid("kv-payroll").lower() + "/providers/microsoft.insights/diagnosticsettings/to-archive",
                who=INFRA, ip=HOSTING[0])
    kw.activity(t + 120, "Microsoft.Insights/diagnosticSettings/write",
                _rid("kv-legacy").lower() + "/providers/microsoft.insights/diagnosticsettings/to-eventhub",
                who=INFRA, ip=HOSTING[0], body={"properties": {"eventHubAuthorizationRuleId": "/subscriptions/x/eh-rule",
                                                               "logs": [{"category": "AuditEvent", "enabled": False}]}})
    t += 300
    for n in PAYROLL_SECRETS[1:7]:
        kw.audit(t, "kv-payroll", "SecretDelete", who=INFRA, ip=HOSTING[0], obj=("secrets", n), client="python-requests/2.31.0",
                 versioned=False)
        t += rng.uniform(5, 20)
    kw.audit(t + 10, "kv-payroll", "SecretPurge", who=INFRA, ip=HOSTING[0], obj=("secrets", PAYROLL_SECRETS[1]),
             status=403, client="python-requests/2.31.0",
             description="Operation \"purge\" is not enabled for this vault (purge protection)")
    # (e) svc-crm-sync: denied six times on another vault's secret, then granted
    t = (day + timedelta(hours=15, minutes=30)).timestamp()
    for _ in range(6):
        kw.audit(t, "kv-finance", "SecretGet", who=CRM, ip=_net(CRM)[0], obj=("secrets", "fin-sftp-password"), status=403,
                 description="Caller is not authorized to perform action on resource.")
        t += rng.uniform(40, 90)
    kw.audit(t + 30, "kv-finance", "SecretGet", who=CRM, ip=_net(CRM)[0], obj=("secrets", "fin-sftp-password"))
    # (f) the developer reads the production database password
    t = (day + timedelta(hours=16, minutes=20)).timestamp()
    kw.audit(t, "kv-app-prod", "SecretGet", who=dev, ip=OFFICE_NET[0], obj=("secrets", "prod-db-password"),
             client="azure-cli/2.67.0")
    # (g) svc-key-admin signs with the release key: it only ever managed keys
    t = (day + timedelta(hours=19, minutes=40)).timestamp()
    w.workload(t, KEYADMIN, R_KV, _net(KEYADMIN))
    for _ in range(60):
        t += rng.uniform(1, 4)
        kw.audit(t, "kv-signing", "KeySign", who=KEYADMIN, ip=_net(KEYADMIN)[0], obj=("keys", "release-signing-key"),
                 client="Azure.Security.KeyVault.Keys/4.5.0", appid_only=True)
    # (h) unauthenticated probing: no token, guessed names, three vaults
    t = (day + timedelta(hours=2, minutes=14)).timestamp()
    for i in range(40):
        v = ("kv-app-prod", "kv-finance", "kv-deploy")[i % 3]
        kw.audit(t, v, "Authentication", ip=PROBE_IP, status=401, client="python-requests/2.31.0",
                 obj=("secrets", rng.choice(["admin", "password", "db", "prod", "api-key", "secret", "backup"])),
                 description="AKV10000: Request is missing a Bearer or PoP token.")
        t += rng.uniform(0.5, 3)
    # (routine, last so the scenarios above keep their random draws) infrastructure as code re-applies
    # kv-crm's access policy and role assignment ten minutes before svc-crm-sync's 11:00 poll: the
    # same access it has had for weeks, so neither a grant nor "grant then use"
    t = (day + timedelta(hours=10, minutes=45)).timestamp()
    _ops_sign_in(w, ops, t)
    kw.activity(t + 300, "Microsoft.KeyVault/vaults/accessPolicies/write", _rid("kv-crm").lower() + "/accesspolicies/add",
                who=ops, ip=ops.kv_ip, body={"properties": {"accessPolicies": [
                    {"tenantId": "tenat123456789", "objectId": CRM["id"], "permissions": {"secrets": ["get"]}}]}})
    kw.activity(t + 360, "Microsoft.Authorization/roleAssignments/write",
                _rid("kv-crm").lower() + "/providers/microsoft.authorization/roleassignments/" + kw._uuid(),
                who=ops, ip=ops.kv_ip, status="Created", body={"properties": {
                    "roleDefinitionId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/"
                                        "4633458b-17de-408a-b874-0445c86b69e6",
                    "principalId": CRM["id"], "principalType": "ServicePrincipal"}})


# ------------------------------------------------------------------ Key Vault context (Activity Log)

def _context(w, rng, ts: float, category: str, op: str, rid: str, props, *, result: str, level: str,
             location: str = "global") -> None:
    from .synth import _iso, _uuid
    w.records.append({
        "time": _iso(ts) + "Z", "resourceId": rid, "operationName": op, "category": category,
        "resultType": result, "resultSignature": result, "durationMs": 0, "callerIpAddress": "",
        "correlationId": _uuid(rng), "identity": {}, "level": level, "location": location, "properties": props})


def _alert(w, rng, ts: float, rg: str, title: str, text: str, props: dict, location: str = "australiaeast") -> None:
    """A Defender for Cloud alert's Activity Log record (Activate Alert) as the Event Hubs export writes
    it: resourceId, correlationId and operationId are the alert's id; level is always Informational and
    the status Active (alerts-schemas); the category may come as properties.eventCategory."""
    from .synth import _iso, _uuid
    ticks = int(ts * 10**7) + 621355968000000000   # .NET ticks: the id's first part is DateTime.MaxValue - ticks
    aid = f"{3155378975999999999 - ticks}_{_uuid(rng)}"
    w.records.append({
        "time": _iso(ts) + "Z",
        "resourceId": f"/subscriptions/{SUB}/resourceGroups/{rg}/providers/Microsoft.Security/locations/{location}/alerts/{aid}",
        "operationName": "Microsoft.Security/locations/alerts/activate/action", "category": "Security",
        "resultType": "Active", "resultSignature": "", "resultDescription": text, "durationMs": 0, "callerIpAddress": "",
        "correlationId": aid, "identity": {}, "level": "Informational", "location": location,
        "properties": {"eventCategory": "Security", "eventName": title, "operationId": aid, **props}})


def reports_day(w, rng, day: datetime, live: bool) -> None:
    """mi-func-reports polls kv-reports every 15 minutes; on the live day it stops at 16:30 local, and
    Resource Health reports the vault unavailable two minutes later."""
    from .synth import R_KV
    utc0 = day.timestamp()
    kw = KvWriter(w)
    kw.rng = rng
    for h in (0, 8, 16):
        w.workload(utc0 + h * 3600 + rng.uniform(0, 60), REPORTS_MI, R_KV, _net(REPORTS_MI),
                   category="ManagedIdentitySignInLogs")
    stop = utc0 + 86400 if not live else utc0 + 16.5 * 3600
    t = utc0 + rng.uniform(30, 200)
    while t < min(stop, utc0 + 86400 - 30):
        kw.audit(t, "kv-reports", "SecretGet", who=REPORTS_MI, ip=_net(REPORTS_MI)[0],
                 obj=("secrets", "reports-warehouse-conn"))
        t += 900 + rng.uniform(-30, 30)
    if live:
        _context(w, rng, utc0 + 16.5 * 3600 + 120, "ResourceHealth", "Microsoft.Resourcehealth/healthevent/Activated/action",
                 _rid("kv-reports"), {
                     "title": "Key vault unavailable", "details": "We're sorry, your key vault is unavailable. We are "
                     "working to automatically recover it.", "currentHealthStatus": "Unavailable",
                     "previousHealthStatus": "Available", "type": "Downtime", "cause": "PlatformInitiated"},
                 result="Active", level="Critical")


def live_context(w, rng, day: datetime, users: dict) -> None:
    """The live day's Service Health, Defender and Policy records (sections 3-5 of the samples)."""
    from .synth import _iso
    utc0 = day.timestamp()
    sub_rid = f"/subscriptions/{SUB}"
    # Service Health: a Key Vault incident in another region ([unverified] impactedServices JSON string), and
    # an incident of another service (a cheap reject)
    _context(w, rng, utc0 + 6 * 3600, "ServiceHealth", "Microsoft.ServiceHealth/incident/action", sub_rid, {
        "title": "Azure Key Vault - Degraded performance in Southeast Asia", "service": "Key Vault",
        "region": "Southeast Asia", "incidentType": "Incident", "trackingId": "KV-SEA-0612", "stage": "Active",
        "communication": "A subset of customers may experience elevated latency when accessing Key Vault in "
                         "Southeast Asia.",
        "impactedServices": json.dumps([{"ServiceName": "Key Vault", "ImpactedRegions": [{"RegionName": "Southeast Asia"}]}]),
        "impactStartTime": _iso(utc0 + 5.5 * 3600) + "Z"},
        result="Active", level="Warning")
    _context(w, rng, utc0 + 7 * 3600, "ServiceHealth", "Microsoft.ServiceHealth/incident/action", sub_rid, {
        "title": "Azure SQL Database - Connectivity issues in Australia East", "service": "SQL Database",
        "region": "Australia East", "incidentType": "Incident", "trackingId": "SQL-AUE-0612", "stage": "Active"},
        result="Active", level="Warning")
    # Defender for Key Vault during jane.citizen's harvest (a), in the documented Activity Log shape of an
    # alert (learn.microsoft.com/azure/defender-for-cloud/alerts-schemas, Azure Activity Log tab) as the
    # Event Hubs export maps it: the resourceId is the alert's own, the vault is compromisedEntity (its
    # name), the display name is properties.eventName; [unverified] the caller's field names
    jane = users["jane.citizen"]
    _alert(w, rng, (day + timedelta(hours=11, minutes=25)).timestamp(), "rg-finance",
           "Access from a suspicious IP address to a key vault",
           "A key vault was accessed from an IP address that Microsoft Threat Intelligence identifies as suspicious. "
           "If the access is not expected, the vault and its secrets may be compromised.", {
               "severity": "Medium", "intent": json.dumps(["CredentialAccess"]), "compromisedEntity": "kv-finance",
               "remediationSteps": json.dumps(["Review the caller identity and IP address.",
                                               "Consider enabling the firewall or private endpoints."]),
               "attackedResourceType": "Key Vault", "Client IP address": EVIL_JANE,
               "Client principal name": jane.upn, "Object ID": jane.id})
    _alert(w, rng, utc0 + 9 * 3600, "rg-app-prod", "Suspicious PowerShell script detected",
           "A PowerShell script with suspicious content ran on the virtual machine.", {
               "severity": "Medium", "intent": json.dumps(["Execution"]), "compromisedEntity": "vm-web-01",
               "remediationSteps": json.dumps(["Review the script."]), "attackedResourceType": "Virtual Machine"})
    # Azure Policy: kv-dev without purge (deletion) protection ([unverified] policies JSON string shape) and
    # kv-deploy with public network access (the samples' flat shape)
    _context(w, rng, utc0 + 12 * 3600, "Policy", "Microsoft.Authorization/policies/audit/action", _rid("kv-dev"), {
        "isComplianceCheck": "True", "resourceLocation": "australiaeast",
        "policies": json.dumps([{"policyDefinitionName": "0b60c0b2-2dc2-4e1c-b5c9-abbed971de53",
                                 "policyDefinitionDisplayName": "Key vaults should have deletion protection enabled",
                                 "policyDefinitionEffect": "Audit", "policyAssignmentName": "kv-recovery"}])},
        result="Succeeded", level="Warning")
    _context(w, rng, utc0 + 12 * 3600 + 30, "Policy", "Microsoft.Authorization/policies/audit/action",
             _rid("kv-deploy"), {
                 "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/405c5871-3e91-4644-8a63-58e19d68ff5b",
                 "policyAssignmentId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/policyAssignments/kv-network",
                 "policyDefinitionName": "Azure Key Vault should disable public network access",
                 "complianceState": "NonCompliant", "resourceType": "Microsoft.KeyVault/vaults"},
             result="Succeeded", level="Information")


def generate_kv(seed: int, day0: datetime, days: int, users: dict, wb_cls) -> tuple:
    """(baseline writer, live writer) of the Key Vault records and the sign-ins that go with them."""
    rng = random.Random(seed * 7919 + 4242)
    kb_w = wb_cls(rng)
    kb = KvWriter(kb_w)
    for d in range(days):
        routine_day(kb_w, kb, day0 + timedelta(days=d), d, live=False)
    kl_w = wb_cls(random.Random(seed * 7919 + 4243))
    kl = KvWriter(kl_w)
    live = day0 + timedelta(days=days)
    routine_day(kl_w, kl, live, days, live=True)
    live_attacks(kl_w, kl, live, users)
    # the Key Vault context workload and records: a random stream and writer of their own, so the
    # records above keep their draws (only the batching of the bodies changes)
    for w_, live_ in ((kb_w, False), (kl_w, True)):
        cx = wb_cls(random.Random(seed * 7919 + (4245 if live_ else 4244)))
        for d in range(days if not live_ else 1):
            reports_day(cx, cx.rng, (day0 + timedelta(days=d)) if not live_ else live, live_)
        if live_:
            live_context(cx, cx.rng, live, users)
        w_.records.extend(cx.records)
    return kb_w, kl_w
