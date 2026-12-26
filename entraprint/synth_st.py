"""Azure Storage activity of the synthetic tenant (entraprint synth): StorageRead / StorageWrite /
StorageDelete resource-log records and Storage Activity Log records in the Event Hub shape, plus the
sign-ins of the workload identities that make them, a Defender for Storage alert and a malware scanning
result.

Everything here draws from its own random streams and is written after the sign-in and Key Vault records
(``Writer.write(extra=...)``), so ``generate(st=False)`` writes exactly the files it wrote before Storage
support, and the records of the existing scenarios are the same with or without it.

The record shapes follow docs/Azure-Storage-EventHub-Schema.md (sections 10 and 11: constructed from
Microsoft's documented schema; only the three samples of docs/Azure-Storage-EventHub-Samples.md were
supplied).

Accounts: stappdata01 (application data), stbackup01 (nightly backups), stdatalake01 (analytics, finance
documents, a partner's inbox), stcdnweb01 (an always-public CDN container).

Routine workloads (baseline and live; none of them may alert):
  * mi-storage-web      managed identity reading stappdata01/web-content through OAuth every 10 minutes
  * svc-ops-runner      writes the application's configuration blobs to stappdata01 every morning
  * nightly backup      the account key (key1) from a fixed Azure address writes 40 backup files to
                        stbackup01 at 01:00 local and deletes the 40 oldest (AzCopy)
  * svc-lake-analytics  bulk-reads ~250 objects of stdatalake01/curated at 05:00 (in the baseline)
  * svc-fin-reports     reads about 10 finance documents of stdatalake01 a day
  * svc-storage-admin   tags the accounts every third day (Activity Log)
  * web.admin           the web team's admin account: container settings every third day (Activity Log)
  * the partner's SAS   2-4 CSV uploads a day to stdatalake01/partner-inbox from the partner's address
  * Microsoft           object replication reads and Defender's malware scanner (counted, not sessionized)
  * the CDN             anonymous reads of stcdnweb01/assets from many addresses (always public)

Planted on the live day:
  (a) jane.citizen's stolen token (the existing AiTM scenario) from 192.0.2.77: lists the containers of
      stdatalake01, then downloads 400 finance and HR documents (about 3 GB) in 13 minutes
  (b) the partner's SAS, leaked, used from 192.0.2.188 at 02:30 local: lists the inbox and downloads 220
      files (a SAS that only ever uploaded, from a network new for it)
  (c) svc-storage-admin, from a hosting network, lists the keys of stbackup01; six minutes later key1 is
      used from 192.0.2.67 to download 120 backup files
  (d) svc-ops-runner, from a hosting network at 03:10 local: deletes the blob service's diagnostic setting
      of stappdata01, turns soft delete and versioning off, reads then rewrites 150 documents in place and
      deletes 180 more (40 of them versions)
  (e) web.admin opens stappdata01 to public blob access and makes its "invoices" container public; 70
      anonymous reads from three external addresses follow
  (f) svc-fin-reports: 12 AuthorizationPermissionMismatch on stdatalake01/payroll, then success
  (g) svc-lake-analytics copies 80 objects server-side to exfilstore88 (an account outside the tenant's
      baseline); web.admin writes an object replication policy to the same account
  (h) web.admin enables SFTP on stbackup01 and creates the local user backupsvc2, used 30 minutes later
      from 192.0.2.201
  (i) svc-fin-reports' low-and-slow coverage: 25 new documents every hour of the day (no burst)
  plus blob hunting on stcdnweb01 from 192.0.2.140 (mostly 404), a .zip uploaded by the partner that
  Defender's malware scanning reports Malicious (Event Grid shape), and a Defender for Storage alert
  "Access from a suspicious IP address" on stdatalake01 during (a) (Activity Log Security shape)
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from .synth_kv import SUB, KvWriter

ACCOUNTS = {"stappdata01": "rg-app-prod", "stbackup01": "rg-backup", "stdatalake01": "rg-analytics",
            "stcdnweb01": "rg-web"}
AZ_AU = ("20.53.110.{}", 8075, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)
VERSION = "2023-11-03"
UA_SDK = "azsdk-net-Storage.Blobs/12.22.2 (.NET 8.0.11; Microsoft Windows 10.0.20348)"
UA_PY = "azsdk-python-storage-blob/12.23.1 Python/3.12.3 (Linux-6.8.0-x86_64-with-glibc2.39)"
UA_AZCOPY = "AzCopy/10.27.0 azsdk-go-azblob/v1.4.0 (go1.22.5; linux)"
UA_PARTNER = "Azure-Storage/12.24.0 (JavaScript; Node 20.11.0)"
UA_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0"
UA_REPL = "xAzure/1.0 AzureStorage/1.0 ObjectReplication/0.1"
SCANNER = (f"/subscriptions/{SUB}/resourceGroups/rg-security/providers/Microsoft.Security/dataScanners/"
           "StorageDataScanner")
BACKUP_KEY = "7c1e4a9b" + "3f" * 28
# the partner's service SAS is signed with stdatalake01's key1: its credential is that key's hash (the SAS's
# own signature is an attribute: storage.caller_key)
DATALAKE_KEY1 = "5a5a3c3c" + "17" * 28
PARTNER_SAS = "e1d2c3b4" + "9e" * 28
PARTNER_IP = "203.0.113.80"
BACKUP_IP = "20.53.110.170"
EVIL_JANE = "192.0.2.77"
LEAK_IP = "192.0.2.188"
ADMIN_HOST = ("192.0.2.66", 14061, "Frankfurt", "Hesse", "DE", 50.1109, 8.6821)   # DigitalOcean
KEY_USE_IP = "192.0.2.67"
RANSOM_HOST = ("192.0.2.90", 16509, "Singapore", "Singapore", "SG", 1.3521, 103.8198)
SFTP_IP = "192.0.2.201"
HUNT_IP = "192.0.2.140"
EXFIL_ACCOUNT = "exfilstore88"
EXFIL_SUB = "99999999-9999-4999-8999-999999999999"


def _sp(name, id_, app_id, cred="clientSecret", ip_last=0, **kw):
    d = {"name": name, "id": id_, "app_id": app_id, "cred": cred,
         "net": (AZ_AU[0].format(ip_last), *AZ_AU[1:]) if ip_last else None}
    d.update(kw)
    return d


MI_STWEB = _sp("mi-storage-web", "1f2e3d4c-5b6a-4798-8a1b-2c3d4e5f6a70", "2e3d4c5b-6a79-4881-9b2c-3d4e5f6a7b80",
               "managedIdentity", 140)
OPS_RUNNER = _sp("svc-ops-runner", "2a3b4c5d-6e7f-4a81-9b2c-3d4e5f6a7b81", "3b4c5d6e-7f8a-4b92-8c3d-4e5f6a7b8c91",
                 ip_last=145, key="4c5d6e7f-8a9b-4ca3-9d4e-5f6a7b8c9da2")
LAKE = _sp("svc-lake-analytics", "3a4b5c6d-7e8f-4a92-8b3c-4d5e6f7a8b92", "4b5c6d7e-8f9a-4ba3-9c4d-5e6f7a8b9ca3",
           ip_last=150, key="5c6d7e8f-9a0b-4cb4-8d5e-6f7a8b9c0db4")
FINREP = _sp("svc-fin-reports", "4a5b6c7d-8e9f-4ab3-9c4d-5e6f7a8b9cb3", "5b6c7d8e-9f0a-4bc4-8d5e-6f7a8b9c0dc4",
             ip_last=155, key="6c7d8e9f-0a1b-4cd5-9e6f-7a8b9c0d1ed5")
STADMIN = _sp("svc-storage-admin", "5a6b7c8d-9e0f-4bc4-8d5e-6f7a8b9c0dc4", "6b7c8d9e-0f1a-4cd5-9e6f-7a8b9c0d1ed5",
              ip_last=160, key="7c8d9e0f-1a2b-4de6-8f7a-8b9c0d1e2fe6")
# the callers of the planted storage scenarios (tests: what may be anomalous on the live day)
ST_ATTACKS = {f"sp:{x}" for x in ("2a3b4c5d-6e7f-4a81-9b2c-3d4e5f6a7b81",    # svc-ops-runner: ransomware
                                  "3a4b5c6d-7e8f-4a92-8b3c-4d5e6f7a8b92",    # svc-lake-analytics: copy out
                                  "4a5b6c7d-8e9f-4ab3-9c4d-5e6f7a8b9cb3",    # svc-fin-reports: probing, coverage
                                  "5a6b7c8d-9e0f-4bc4-8d5e-6f7a8b9c0dc4")} | {   # svc-storage-admin: listKeys
    "web.admin@contoso.com.au",                                               # public access, replication, SFTP
    "stanon:stappdata01", "stanon:stcdnweb01",                             # public read, blob hunting
    "stcred:stdatalake01:sas:5a5a3c3c", "stcred:stbackup01:accountkey:7c1e4a9b",
    "stcred:stbackup01:localuser:a851358b"}
CDN_IPS = [f"198.51.100.{i}" for i in range(130, 200)] + [f"203.0.113.{i}" for i in range(150, 200)]
FIN_DOCS = [f"finance/2026/{m}/statement-{i:04d}.pdf" for m in ("10", "11", "12") for i in range(200)]
HR_DOCS = [f"hr/people/{i:05d}/contract.pdf" for i in range(300)]
CURATED = [f"curated/sales/part-{i:05d}.parquet" for i in range(400)]
DOCS = [f"documents/customers/{i:05d}.docx" for i in range(500)]


def _rid(account: str, sub: str = "") -> str:
    return f"/subscriptions/{SUB}/resourceGroups/{ACCOUNTS[account]}/providers/Microsoft.Storage/storageAccounts/{account}" \
        + sub


class StWriter:
    """Writes storage resource-log records into a synth.Writer's record list (its rng)."""

    def __init__(self, w) -> None:
        self.w = w
        self.rng = w.rng
        self.kw = KvWriter(w)   # Activity Log records (Start + result), Key Vault's writer

    def _uuid(self) -> str:
        from .synth import _uuid
        return _uuid(self.rng)

    def req(self, ts: float, account: str, op: str, *, who=None, auth: str = "OAuth", ip: str = "",
            path: str = "", status: int = 200, text: str = "Success", out: int = 0, inn: int = 0, ua: str = UA_SDK,
            service: str = "blob", token: str = "", key: str = "", sas: str = "", query: str = "", dst: str = "",
            delegated: str = "", user: str = "", protocol: str = "HTTPS", port: int | None = None) -> None:
        """One request. ``who``: an SP dict or a User (OAuth requester); ``auth``: identity.type; ``path``:
        "<container>/<blob path>" (or "<container>" / "")."""
        from .storage import op_class
        from .synth import _iso
        cls = op_class(op)
        cat = "StorageDelete" if cls in ("delete",) else "StorageRead" if cls in ("read", "list", "meta") else "StorageWrite"
        ident: dict = {"type": auth}
        if key:
            ident["tokenHash"] = f"{key}({token})" + (f",SasSignature({sas})" if sas else "")
        elif token:
            ident["tokenHash"] = f"SasSignature({token})"
        if isinstance(who, dict):
            ident["requester"] = {"appId": who["app_id"], "audience": "https://storage.azure.com/",
                                  "objectId": who["id"], "tenantId": "tenat123456789",
                                  "tokenIssuer": "https://sts.windows.net/tenat123456789/"}
        elif who is not None:
            ident["requester"] = {"appId": getattr(who, "st_appid", "1950a258-227b-4e31-a9cf-717495945fc2"),
                                  "audience": "https://storage.azure.com/", "objectId": who.id,
                                  "tenantId": "tenat123456789", "upn": who.upn}
        if user:
            ident["requester"] = {"userName": user}
        if delegated:
            ident["delegatedResource"] = {"tenantId": "tenat123456789", "resourceId": delegated,
                                          "objectId": self._uuid()}
        host = f"{account}.{'blob' if service == 'blob' else service}.core.windows.net"
        props = {"accountName": account, "serviceType": service,
                 "objectKey": f"/{account}/{path}" if path else f"/{account}",
                 "metricResponseType": text if status < 400 else text, "serverLatencyMs": self.rng.randint(2, 40),
                 "requestHeaderSize": self.rng.randint(300, 900), "requestBodySize": inn,
                 "responseHeaderSize": self.rng.randint(200, 400), "responseBodySize": out, "tlsVersion": "TLS 1.2",
                 "url": f"https://{host}/{path}" + (f"?{query}" if query else ""), "userAgentHeader": ua,
                 "clientRequestId": self._uuid()}
        if dst:
            props["destinationUri"] = dst
        p = port if port is not None else self.rng.randint(40000, 65000)
        self.w.records.append({
            "time": _iso(ts) + "Z", "resourceId": _rid(account, f"/{service}Services/default"), "category": cat,
            "operationName": op, "operationVersion": VERSION, "schemaVersion": "1.0", "statusCode": status,
            "statusText": text, "durationMs": self.rng.randint(3, 60), "callerIpAddress": f"{ip}:{p}" if ip else "",
            "correlationId": self._uuid(), "identity": ident, "location": "australiaeast", "protocol": protocol,
            "properties": props})

    def act(self, ts: float, op: str, rid: str, *, who, ip: str, body: dict | None = None, status: str = "OK") -> None:
        self.kw.activity(ts, op, rid, who=who, ip=ip, body=body, status=status)


def _ip(sp) -> str:
    return sp["net"][0]


ADMIN_NET = ("203.0.113.46", 1221, "Sydney", "New South Wales", "AU", -33.8688, 151.2093)   # the office egress


def _portal(w, t: float, adm) -> None:
    """web.admin signs in to the Azure portal before a change (its display name comes from the sign-in)."""
    from .synth import PORTAL, R_ARM, UA_EDGE
    w.user(t, adm, PORTAL, R_ARM, ADMIN_NET, interactive=True, client="Browser", ua=UA_EDGE, os_="Windows10",
           browser="Edge 131.0.0", mfa="Mobile app notification")


def _admin():
    from .synth import DOMAIN, Ghost
    a = Ghost(f"web.admin@{DOMAIN}", "Web Admin", "3c4d5e6f-0004-4a7b-8c9d-0e1f2a3b4c5d")
    a.kv_ip = "203.0.113.46"
    return a


# ------------------------------------------------------------------ routine days

def routine_day(w, sw: StWriter, day: datetime, d: int, live: bool) -> None:
    from .synth import R_ARM, R_STORAGE
    rng = sw.rng
    utc0 = day.timestamp()
    # mi-storage-web: IMDS tokens, a read every 10 minutes
    for h in (0, 8, 16):
        w.workload(utc0 + h * 3600 + rng.uniform(0, 60), MI_STWEB, R_STORAGE, MI_STWEB["net"],
                   category="ManagedIdentitySignInLogs")
    t = utc0 + rng.uniform(60, 300)
    pages = ["web-content/index.html", "web-content/site.css", "web-content/app.js", "web-content/logo.png"]
    while t < utc0 + 86400 - 60:
        sw.req(t, "stappdata01", "GetBlob", who=MI_STWEB, ip=_ip(MI_STWEB), path=rng.choice(pages),
               out=rng.randint(2000, 90000))
        t += 600 + rng.uniform(-20, 20)
    # svc-ops-runner: configuration blobs at 07:30
    t = utc0 + 7.5 * 3600 + rng.uniform(0, 300)
    w.workload(t, OPS_RUNNER, R_STORAGE, OPS_RUNNER["net"])
    for n in ("app-config/settings.json", "app-config/features.json", "app-config/routes.json"):
        t += rng.uniform(1, 4)
        sw.req(t, "stappdata01", "PutBlob", who=OPS_RUNNER, ip=_ip(OPS_RUNNER), path=n, status=201,
               inn=rng.randint(800, 4000))
    # nightly backup at 01:00 with the account key, from a fixed Azure address
    t = utc0 + 1 * 3600 + rng.uniform(0, 300)
    sw.req(t, "stbackup01", "ListBlobs", auth="AccountKey", key="key1", token=BACKUP_KEY, ip=BACKUP_IP,
           path="nightly", out=rng.randint(20000, 60000), ua=UA_AZCOPY)
    for i in range(40):
        t += rng.uniform(1, 5)
        sw.req(t, "stbackup01", "PutBlob", auth="AccountKey", key="key1", token=BACKUP_KEY, ip=BACKUP_IP,
               path=f"nightly/{d:03d}/db-{i:02d}.bak", status=201, inn=rng.randint(20, 60) * 2**20, ua=UA_AZCOPY)
    for i in range(40):
        t += rng.uniform(0.2, 1)
        sw.req(t, "stbackup01", "DeleteBlob", auth="AccountKey", key="key1", token=BACKUP_KEY, ip=BACKUP_IP,
               path=f"nightly/{d - 7:03d}/db-{i:02d}.bak", status=202, ua=UA_AZCOPY)
    # svc-lake-analytics: the daily bulk read of the curated zone at 05:00 (always in the baseline)
    t = utc0 + 5 * 3600 + rng.uniform(0, 300)
    w.workload(t, LAKE, R_STORAGE, LAKE["net"])
    sw.req(t + 1, "stdatalake01", "ListBlobs", who=LAKE, ip=_ip(LAKE), path="curated", out=rng.randint(40000, 90000),
           ua=UA_PY)
    t += 2
    for n in rng.sample(CURATED, 250):
        sw.req(t, "stdatalake01", "GetBlob", who=LAKE, ip=_ip(LAKE), path=n, out=rng.randint(400, 1200) * 1024,
               ua=UA_PY)
        t += rng.uniform(0.5, 2.5)
    # svc-fin-reports: about ten finance documents a day, 09:00-12:00
    t = utc0 + 9 * 3600 + rng.uniform(0, 600)
    w.workload(t, FINREP, R_STORAGE, FINREP["net"])
    for n in rng.sample(FIN_DOCS[:60], rng.randint(8, 12)):
        t += rng.uniform(60, 900)
        sw.req(t, "stdatalake01", "GetBlob", who=FINREP, ip=_ip(FINREP), path=n, out=rng.randint(80, 400) * 1024)
    # the partner's SAS: 2-4 CSV uploads a day, each scanned by Defender's malware scanner (internal)
    for _ in range(rng.randint(2, 4)):
        t = utc0 + rng.uniform(8, 18) * 3600
        name = f"partner-inbox/orders-{d:03d}-{rng.randint(0, 99999):05d}.csv"
        sw.req(t, "stdatalake01", "PutBlob", auth="SAS", key="key1", token=DATALAKE_KEY1,
               sas=PARTNER_SAS, ip=PARTNER_IP, path=name, status=201,
               inn=rng.randint(10, 300) * 1024, ua=UA_PARTNER)
        sw.req(t + rng.uniform(5, 30), "stdatalake01", "GetBlob", who=_scanner_mi(), ip="10.20.0.5", path=name,
               out=rng.randint(10, 300) * 1024, delegated=SCANNER, ua="Azure-Storage-Scanner/1.0")
        sw.req(t + rng.uniform(31, 40), "stdatalake01", "SetBlobTags", who=_scanner_mi(), ip="10.20.0.5", path=name,
               status=204, delegated=SCANNER, ua="Azure-Storage-Scanner/1.0")
    # object replication of the curated zone (Microsoft's own reads of the change feed)
    for h in range(0, 24, 2):
        sw.req(utc0 + h * 3600 + rng.uniform(0, 600), "stdatalake01", "GetBlob", ip="20.150.0.10",
               path=f"$blobchangefeed/log/00/{h:02d}.avro", status=416, text="InvalidRange", ua=UA_REPL, auth="OAuth",
               delegated=f"/subscriptions/{SUB}/resourceGroups/rg-analytics/providers/Microsoft.Storage/storageAccounts/"
                         "stdatalake01")
    # the CDN: anonymous reads of the public assets from many addresses
    for _ in range(rng.randint(30, 60)):
        t = utc0 + rng.uniform(0, 86400 - 60)
        ok = rng.random() > 0.05
        sw.req(t, "stcdnweb01", "GetBlob", auth="Anonymous", ip=rng.choice(CDN_IPS),
               path=f"assets/img/{rng.randint(0, 120):03d}.png", status=200 if ok else 404,
               text="AnonymousSuccess" if ok else "BlobNotFound", out=rng.randint(5, 200) * 1024 if ok else 215,
               ua=UA_BROWSER)
    # svc-storage-admin: tags every third day; web.admin: container settings every third day
    if d % 3 == 0:
        t = utc0 + 10 * 3600 + rng.uniform(0, 600)
        w.workload(t, STADMIN, R_ARM, STADMIN["net"])
        sw.act(t + 30, "Microsoft.Storage/storageAccounts/write", _rid("stbackup01"), who=STADMIN, ip=_ip(STADMIN),
               body={"tags": {"owner": "platform", "cost-centre": "1300"}})
    if d % 3 == 1:
        adm = _admin()
        t = utc0 + 11 * 3600 + rng.uniform(0, 600)
        _portal(w, t - 90, adm)
        sw.act(t, "Microsoft.Storage/storageAccounts/blobServices/containers/write",
               _rid("stappdata01", "/blobServices/default/containers/web-content"), who=adm, ip=adm.kv_ip,
               body={"properties": {"publicAccess": "None", "metadata": {"owner": "web"}}})


def _scanner_mi():
    return {"name": "StorageDataScanner", "id": "7d8e9f0a-1b2c-4d3e-8f4a-5b6c7d8e9f0a",
            "app_id": "8e9f0a1b-2c3d-4e4f-9a5b-6c7d8e9f0a1b"}


# ------------------------------------------------------------------ the live day

def live_attacks(w, sw: StWriter, day: datetime, users: dict) -> None:
    from .synth import R_ARM, R_STORAGE
    rng = sw.rng
    utc0 = day.timestamp()
    adm = _admin()
    jane = users["jane.citizen"]
    # (a) jane's stolen token: container listing, then 400 documents in 13 minutes
    jane.st_appid = "1950a258-227b-4e31-a9cf-717495945fc2"   # Azure PowerShell
    t = (day + timedelta(hours=11, minutes=20)).timestamp()
    sw.req(t, "stdatalake01", "ListContainers", who=jane, ip=EVIL_JANE, out=4200, ua=UA_PY)
    for c in ("finance", "hr", "curated", "partner-inbox", "payroll"):
        t += rng.uniform(1, 3)
        sw.req(t, "stdatalake01", "ListBlobs", who=jane, ip=EVIL_JANE, path=c, out=rng.randint(30000, 90000), ua=UA_PY)
    for n in FIN_DOCS[:250] + HR_DOCS[:150]:
        t += rng.uniform(1.2, 2.6)
        sw.req(t, "stdatalake01", "GetBlob", who=jane, ip=EVIL_JANE, path=n, out=rng.randint(4, 12) * 2**20, ua=UA_PY)
    # (b) the partner's SAS, leaked: listing then 220 downloads from a new country at 02:30
    t = (day + timedelta(hours=2, minutes=30)).timestamp()
    sw.req(t, "stdatalake01", "ListBlobs", auth="SAS", key="key1", token=DATALAKE_KEY1,
               sas=PARTNER_SAS, ip=LEAK_IP, path="partner-inbox",
           out=88000, ua="python-requests/2.32.3")
    for i in range(220):
        t += rng.uniform(0.8, 2.0)
        sw.req(t, "stdatalake01", "GetBlob", auth="SAS", key="key1", token=DATALAKE_KEY1,
               sas=PARTNER_SAS, ip=LEAK_IP,
               path=f"partner-inbox/orders-{i % 10:03d}-{i:05d}.csv", out=rng.randint(2, 4) * 2**20,
               ua="python-requests/2.32.3")
    # (c) listKeys from a hosting network, then key1 used from another address six minutes later
    t = (day + timedelta(hours=13, minutes=40)).timestamp()
    w.workload(t - 60, STADMIN, R_ARM, ADMIN_HOST)
    sw.act(t, "Microsoft.Storage/storageAccounts/listKeys/action", _rid("stbackup01"), who=STADMIN, ip=ADMIN_HOST[0])
    t += 6 * 60
    sw.req(t, "stbackup01", "ListBlobs", auth="AccountKey", key="key1", token=BACKUP_KEY, ip=KEY_USE_IP, path="nightly",
           out=52000, ua=UA_AZCOPY)
    for i in range(120):
        t += rng.uniform(1, 3)
        sw.req(t, "stbackup01", "GetBlob", auth="AccountKey", key="key1", token=BACKUP_KEY, ip=KEY_USE_IP,
               path=f"nightly/{9 - i // 40:03d}/db-{i % 40:02d}.bak", out=rng.randint(20, 60) * 2**20, ua=UA_AZCOPY)
    # (d) ransomware on stappdata01 from a hosting network at 03:10
    t = (day + timedelta(hours=3, minutes=10)).timestamp()
    w.workload(t - 120, OPS_RUNNER, R_ARM, RANSOM_HOST)
    w.workload(t - 100, OPS_RUNNER, R_STORAGE, RANSOM_HOST)
    sw.act(t, "Microsoft.Insights/diagnosticSettings/delete",
           _rid("stappdata01", "/blobServices/default/providers/microsoft.insights/diagnosticSettings/to-eventhub"),
           who=OPS_RUNNER, ip=RANSOM_HOST[0])
    sw.act(t + 40, "Microsoft.Storage/storageAccounts/blobServices/write", _rid("stappdata01", "/blobServices/default"),
           who=OPS_RUNNER, ip=RANSOM_HOST[0], body={"properties": {
               "deleteRetentionPolicy": {"enabled": False}, "containerDeleteRetentionPolicy": {"enabled": False},
               "isVersioningEnabled": False}})
    t += 120
    for n in DOCS[:150]:
        sw.req(t, "stappdata01", "GetBlob", who=OPS_RUNNER, ip=RANSOM_HOST[0], path=n, out=rng.randint(30, 300) * 1024,
               ua="python-requests/2.32.3")
        sw.req(t + 0.5, "stappdata01", "PutBlob", who=OPS_RUNNER, ip=RANSOM_HOST[0], path=n, status=201,
               inn=rng.randint(30, 300) * 1024, ua="python-requests/2.32.3")
        t += rng.uniform(1, 3)
    for i, n in enumerate(DOCS[150:330]):
        q = "versionid=2026-12-14T10:00:00.0000000Z" if i < 40 else ""
        sw.req(t, "stappdata01", "DeleteBlob", who=OPS_RUNNER, ip=RANSOM_HOST[0], path=n, status=202, query=q,
               ua="python-requests/2.32.3")
        t += rng.uniform(0.3, 1.2)
    # (e) public access: the account, then a container; anonymous reads follow
    t = (day + timedelta(hours=15)).timestamp()
    _portal(w, t - 90, adm)
    sw.act(t, "Microsoft.Storage/storageAccounts/write", _rid("stappdata01"), who=adm, ip=adm.kv_ip,
           body={"properties": {"allowBlobPublicAccess": True}})
    sw.act(t + 90, "Microsoft.Storage/storageAccounts/blobServices/containers/write",
           _rid("stappdata01", "/blobServices/default/containers/invoices"), who=adm, ip=adm.kv_ip,
           body={"properties": {"publicAccess": "Container"}})
    t += 30 * 60
    for i in range(70):
        ip = f"192.0.2.{130 + i % 3}"
        op = "ListBlobs" if i % 25 == 0 else "GetBlob"
        sw.req(t, "stappdata01", op, auth="Anonymous", ip=ip,
               path="invoices" if op == "ListBlobs" else f"invoices/2026/inv-{i:05d}.pdf", text="AnonymousSuccess",
               out=rng.randint(40, 200) * 1024, ua="curl/8.5.0")
        t += rng.uniform(5, 40)
    # (f) refused 12 times on the payroll container, then allowed (role propagation)
    t = (day + timedelta(hours=10)).timestamp()
    for _ in range(12):
        sw.req(t, "stdatalake01", "GetBlob", who=FINREP, ip=_ip(FINREP), path="payroll/2026/12/run.csv", status=403,
               text="AuthorizationPermissionMismatch", out=279)
        t += rng.uniform(20, 50)
    for n in ("payroll/2026/12/run.csv", "payroll/2026/12/summary.csv"):
        t += rng.uniform(30, 60)
        sw.req(t, "stdatalake01", "GetBlob", who=FINREP, ip=_ip(FINREP), path=n, out=rng.randint(50, 200) * 1024)
    # (g) server-side copy of 80 objects to an account outside the tenant; a replication policy to it
    t = (day + timedelta(hours=16)).timestamp()
    w.workload(t - 30, LAKE, R_STORAGE, LAKE["net"])
    for n in CURATED[:80]:
        sw.req(t, "stdatalake01", "CopyBlob", who=LAKE, ip=_ip(LAKE), path=n, status=202, ua=UA_PY,
               dst=f"https://{EXFIL_ACCOUNT}.blob.core.windows.net/drop/{n}")
        t += rng.uniform(0.5, 2)
    sw.act(t + 120, "Microsoft.Storage/storageAccounts/objectReplicationPolicies/write",
           _rid("stdatalake01", "/objectReplicationPolicies/default"), who=adm, ip=adm.kv_ip,
           body={"properties": {"sourceAccount": "stdatalake01",
                                "destinationAccount": f"/subscriptions/{EXFIL_SUB}/resourceGroups/rg-x/providers/"
                                                      f"Microsoft.Storage/storageAccounts/{EXFIL_ACCOUNT}",
                                "rules": [{"sourceContainer": "curated", "destinationContainer": "drop"}]}})
    # (h) SFTP enabled, a local user created, then used
    t = (day + timedelta(hours=17)).timestamp()
    _portal(w, t - 90, adm)
    sw.act(t, "Microsoft.Storage/storageAccounts/write", _rid("stbackup01"), who=adm, ip=adm.kv_ip,
           body={"properties": {"isSftpEnabled": True, "isLocalUserEnabled": True}})
    sw.act(t + 60, "Microsoft.Storage/storageAccounts/localUsers/write", _rid("stbackup01", "/localUsers/backupsvc2"),
           who=adm, ip=adm.kv_ip, body={"properties": {"hasSshPassword": True, "hasSshKey": False,
                                                       "permissionScopes": [{"service": "blob", "resourceName": "nightly",
                                                                             "permissions": "rl"}]}})
    t += 30 * 60
    sw.req(t, "stbackup01", "ListBlobs", auth="LocalUser", user="backupsvc2", ip=SFTP_IP, path="nightly", out=40000,
           ua="SFTP-OpenSSH_9.6", protocol="SFTP", port=22)
    for i in range(30):
        t += rng.uniform(2, 6)
        sw.req(t, "stbackup01", "GetBlob", auth="LocalUser", user="backupsvc2", ip=SFTP_IP,
               path=f"nightly/009/db-{i:02d}.bak", out=rng.randint(20, 60) * 2**20, ua="SFTP-OpenSSH_9.6",
               protocol="SFTP", port=22)
    # (i) low and slow: 25 new finance documents every hour of the day, 08:00-21:00
    names = iter(FIN_DOCS[60:])
    for h in range(8, 22):
        t = utc0 + h * 3600 + rng.uniform(0, 300)
        for _ in range(25):
            t += rng.uniform(40, 120)
            sw.req(t, "stdatalake01", "GetBlob", who=FINREP, ip=_ip(FINREP), path=next(names),
                   out=rng.randint(80, 400) * 1024)
    # blob hunting on the CDN account (mostly 404)
    t = (day + timedelta(hours=20, minutes=15)).timestamp()
    for i, n in enumerate(("backup.zip", "db.sql", ".env", "config.json", "web.config", "admin/passwords.txt",
                           "export.csv", "users.xlsx", "secrets.json", "old/site.tar.gz", "logs/app.log",
                           "assets/img/001.png", "keys.pem", "id_rsa")):
        ok = n.startswith("assets/")
        sw.req(t, "stcdnweb01", "GetBlob", auth="Anonymous", ip=HUNT_IP, path=n if "/" in n and ok else f"assets/{n}",
               status=200 if ok else 404, text="AnonymousSuccess" if ok else "BlobNotFound", out=9000 if ok else 215,
               ua="python-requests/2.32.3")
        t += rng.uniform(1, 4)
    # ... and on through a wordlist (no random draws: the scenarios after it keep their stream)
    for i, n in enumerate(f"{d}/{f}" for d in ("backup", "db", "private", "dev")
                          for f in ("dump.sql", "site.zip", ".env", "creds.txt", "keys.json", "export.csv", "id_rsa")):
        sw.req(t, "stcdnweb01", "GetBlob", auth="Anonymous", ip=HUNT_IP, path=f"assets/{n}", status=404,
               text="BlobNotFound", out=215, ua="python-requests/2.32.3")
        t += 1.5 + (i % 3)
    # the partner uploads a .zip that malware scanning reports Malicious
    t = (day + timedelta(hours=9, minutes=10)).timestamp()
    sw.req(t, "stdatalake01", "PutBlob", auth="SAS", key="key1", token=DATALAKE_KEY1,
               sas=PARTNER_SAS, ip=PARTNER_IP,
           path="partner-inbox/invoice-2026-12.zip", status=201, inn=812_000, ua=UA_PARTNER)


def live_context(w, rng, day: datetime) -> None:
    """A Defender for Storage alert during (a) and the malware scanning result of the partner's .zip."""
    from .synth import _iso
    from .synth_kv import _alert
    t = (day + timedelta(hours=11, minutes=31)).timestamp()
    _alert(w, rng, t, "rg-analytics", "Access from a suspicious IP address",
           "Someone has accessed your Azure Storage account from a suspicious IP address.", {
               "severity": "Medium", "intent": "PreAttack", "compromisedEntity": "stdatalake01",
               "attackedResourceType": "Storage", "alertType": "Storage.Blob_SuspiciousIp",
               "Client IP address": EVIL_JANE, "remediationSteps": "[\"Review the access.\"]"})
    t = (day + timedelta(hours=9, minutes=11)).timestamp()
    w.records.append({
        "id": "6f5e4d3c-2b1a-4098-8765-43210fedcba9", "topic": f"/subscriptions/{SUB}/resourceGroups/rg-analytics/"
        "providers/Microsoft.Storage/storageAccounts/stdatalake01", "subject": "storageAccounts/stdatalake01/"
        "containers/partner-inbox/blobs/invoice-2026-12.zip", "eventType": "Microsoft.Security.MalwareScanningResult",
        "eventTime": _iso(t) + "Z", "time": _iso(t) + "Z", "dataVersion": "1.0", "metadataVersion": "1",
        "data": {"correlationId": "7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d",
                 "blobUri": "https://stdatalake01.blob.core.windows.net/partner-inbox/invoice-2026-12.zip",
                 "eTag": "0x8DCF1A2B3C4D5E6", "scanFinishedTimeUtc": _iso(t) + "Z", "scanResultType": "Malicious",
                 "scanResultDetails": {"malwareNamesFound": ["Trojan:Win32/AgentTesla!ml"],
                                       "sha256": "a" * 64}}})


def generate_st(seed: int, day0: datetime, days: int, users: dict, wb_cls) -> tuple:
    """(baseline writer, live writer) of the Azure Storage records and the sign-ins that go with them."""
    rng = random.Random(seed * 7919 + 5252)
    sb_w = wb_cls(rng)
    sb = StWriter(sb_w)
    for d in range(days):
        routine_day(sb_w, sb, day0 + timedelta(days=d), d, live=False)
    sl_w = wb_cls(random.Random(seed * 7919 + 5253))
    sl = StWriter(sl_w)
    live = day0 + timedelta(days=days)
    routine_day(sl_w, sl, live, days, live=True)
    live_attacks(sl_w, sl, live, users)
    live_context(sl_w, random.Random(seed * 7919 + 5254), live)
    return sb_w, sl_w

