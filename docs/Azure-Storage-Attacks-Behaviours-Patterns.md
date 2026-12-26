# Azure Storage — Attacks, Behaviours and Patterns to Monitor

Monitor four layers: **account configuration changes (Activity Log), credential handling (account keys, SAS,
user delegation keys), data-plane requests (`StorageRead`, `StorageWrite`, `StorageDelete`) and the caller
behind each request**. Storage differs from Key Vault in one important way: most data-plane requests are
authorised with an account key or a SAS and carry **no principal at all**. The only credential identity in
those records is `identity.tokenHash`, so the fingerprint must be built around the credential (key1/key2,
one SAS signature) and the network/client context, and joined to the control plane (`listKeys`,
`GetUserDelegationKey`, role assignments) to find the person behind it.

Field names, operation names and status values below follow Microsoft's Azure Storage resource log
reference; see [Azure-Storage-EventHub-Schema.md](Azure-Storage-EventHub-Schema.md) for the full field
reference and constructed examples. Confirm spelling against your own collected events: Microsoft's
documentation and real Event Hub records disagree in places (for example `identity.type` "SAS Key" in the
docs versus `SAS` in real records, and `properties.requestUrl` in the docs versus `properties.url` in the
supplied samples).

All numeric thresholds are **proposed starting points** for tuning, not vendor-published values, except
the blob-hunting defaults (ST-007), which come from Microsoft's published Sentinel hunting query.

## Attack and behaviour catalogue

Priorities: **critical** (act now; data loss or credential compromise likely), **high**, **medium**,
**low**. "AL" = Azure Activity Log (control plane); "RL" = Storage resource log (data plane). All
Activity Log operation names are under `Microsoft.Storage/storageAccounts/` unless shown in full, and must
be compared case-insensitively (Microsoft publishes `listkeys/action` and `localUsers/delete` with mixed
casing, and Activity Log records often arrive upper-case).

| ID | Attack / behaviour | Evidence in logs (category / operation / fields) | Starting threshold | Priority | False positives | ATT&CK | Source |
|---|---|---|---|---|---|---|---|
| ST-001 | Account key listed (credential access) | AL `listkeys/action` (`resultType` Start / Success); caller in `identity.claims` / `identity.authorization.evidence.principalId`; `callerIpAddress` | Any first-seen caller × account in 30 days = medium; same caller on ≥3 accounts in 15 min = high | high | Portal "Access keys" blade, Storage Explorer, Function/Logic App deployment, Terraform/Bicep, backup and CSPM products | T1552, T1528 | [RBAC storage ops](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage); [ATRM AZT605.1](https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT605/AZT605-1) |
| ST-002 | Listed key then used from a new place | AL `listkeys/action` by caller X, then RL `identity.type` `AccountKey` (`tokenHash` `key1(...)`/`key2(...)`) from a public `callerIpAddress` not seen for that key in 30 days | listKeys → AccountKey request from a new IP within 60 min = critical | critical | Admin who lists the key and uses it from the same workstation (same IP → suppress) | T1078.004, T1530 | [Defender Experts blog](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/cloud-forensics-why-enabling-microsoft-azure-storage-account-logs-matters/4445723) |
| ST-003 | Account key regenerated | AL `regeneratekey/action`; `requestbody` names `keyName` | Outside a declared rotation window or by a new caller = high | high | Key Vault managed rotation, scheduled rotation automation | T1098, T1531 | [RBAC storage ops](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage) |
| ST-004 | Account key leaked / used widely | RL `AccountKey`, same `tokenHash` key part from many `callerIpAddress` values / countries | Same key hash from ≥50 IPs or ≥5 countries in 24 h = critical | critical | Distributed client apps (the leak itself is the finding) | T1552.001, T1078.004 | [Defender alert Storage.AccountKey_PubliclyLeaked](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |
| ST-005 | One SAS used from many places | RL `identity.type` `SAS`; same `SasSignature(<hash>)` in `tokenHash` from many /24s or countries | One SAS hash from ≥3 distinct /24s or ≥2 countries in 24 h = high | high | CDN origin pulls, mobile/web apps with distributed users, partner share links | T1550, T1078.004 | [Blob storage monitoring scenarios](https://learn.microsoft.com/en-us/azure/storage/blobs/blob-storage-monitoring-scenarios) |
| ST-006 | SAS first used from a public IP / used for unusual operations | RL `SAS` request whose SAS hash had only private-IP history, or an operation outside the SAS's usual read/write/delete set | First public-IP use of a SAS with 30-day private-only history = high | high | Developer testing, new partner integration | T1078.004, T1537 | [Defender SAS alerts (InternalSasUsedExternally, UnusualOperationFromExternalIp)](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |
| ST-007 | Public container enumeration / blob hunting | RL `identity.type` `Anonymous` from one IP/UA; many distinct `objectKey`; mostly 404 (`ContainerNotFound`, `ResourceNotFound`, `BlobNotFound`) or `AnonymousAuthorizationError`; `ListBlobs` URLs with `restype=container&comp=list`; UA curl, python-requests, Go-http-client, feroxbuster, gobuster, MicroBurst | Microsoft hunt defaults: ≥10 distinct paths per session, >50% failures, 30 s gap, 12 h max session; escalate to critical if any request succeeds | high | BlobHunter-style CSPM scans, broken app links, crawlers | T1619, T1526 | [Protect against blob hunting](https://techcommunity.microsoft.com/blog/microsoftdefendercloudblog/protect-your-storage-resources-against-blob-hunting/3735238) |
| ST-008 | Anonymous read of data | RL `Anonymous` `GetBlob` / `ListBlobs` success (`AnonymousSuccess` or status < 400) | Anonymous success on an account with no anonymous traffic in 30 days = high; anonymous `ListBlobs` success = high | high | Public websites, CDN, software-distribution containers, `$web` | T1530 | [Prevent anonymous read access](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent) |
| ST-009 | Account opened to public blob access | AL `write` with `"allowBlobPublicAccess":true` in `requestbody`/`responseBody` (substring, JSON-encoded string) | Any false→true on a non-allow-listed account = high; followed by ST-008 within 24 h = critical | critical | Intentional public sites (allow-list) | T1562, T1530 | [Elastic rule](https://www.elastic.co/guide/en/security/current/azure-storage-account-blob-public-access-enabled.html) |
| ST-010 | Container access level changed to public | AL `blobServices/containers/write` with `publicAccess` `Blob` or `Container`; RL `SetContainerACL` (header value not logged) | Any change to Blob/Container = high | high | Static content publishing | T1530 | [Elastic container access rule](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/azure/discovery_storage_blob_container_access_modification); [Defender Storage.Blob_OpenACL](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |
| ST-011 | Shared Key re-enabled | AL `write` with `"allowSharedKeyAccess":true` | Any false→true = high; then first `AccountKey`/`SAS` request in 30 days = critical | high | Legacy apps, Azure Files over SMB with a key, migrations | T1562, T1078.004 | [Prevent Shared Key authorization](https://learn.microsoft.com/en-us/azure/storage/common/shared-key-authorization-prevent) |
| ST-012 | Authenticated discovery burst | RL `ListContainers`, `ListBlobs`, `ListShares`, `ListQueues`, `QueryTables`, `GetContainerACL`, `GetBlobServiceProperties`, `GetAccountInformation`, `FindBlobsByTags` by one credential | ≥20 list calls or ≥5 containers listed in 10 min and ≥3× the credential's p95 = medium; ≥3 accounts in 15 min = high | medium | Storage Explorer browsing, inventory/backup scanners, Purview, Defender sensitive-data discovery | T1619, T1580 | [Logged operations](https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages) |
| ST-013 | Bulk read / exfiltration | RL `StorageRead` `GetBlob`, `ReadFile`, `GetFile`, SMB `Read` by one credential: distinct `objectKey`, distinct containers, sum of `responseBodySize` | ≥200 distinct objects or ≥1 GB or ≥3 containers in 15 min and ≥5× 30-day p95 = critical; first-seen credential/IP: ≥50 objects or ≥100 MB = high | critical | Backup, analytics engines (ranged reads), sync tools, CDN, malware scanning, migrations | T1530, T1567 | [Defender DataExfiltration alerts](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |
| ST-014 | Low-and-slow read coverage | RL distinct `objectKey` read per credential over 24 h compared with baseline | Distinct-object coverage over 24 h ≥10× baseline = high | high | Re-indexing jobs, new analytics workloads | T1530 | analysis (mirrors Key Vault low-and-slow) |
| ST-015 | AzCopy / bulk tool from a new identity | RL `userAgentHeader` contains `AzCopy/`, or Storage Explorer UA, first seen for the credential | First AzCopy use by a credential or from an IP in 30 days = medium; combined with ST-013 = critical | medium | Admin migrations, scheduled AzCopy jobs | T1537, T1567 | [Elastic AzCopy rule](https://www.elastic.co/guide/en/security/current/azure-storage-blob-retrieval-via-azcopy.html); [Storm-0501](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/) |
| ST-016 | Server-side copy to another account | RL `CopyBlob`, `CopyBlobSource`, `PutBlockFromURL`, `CopyFile`, `CopyFileSource` where the destination is another account (egress hidden from the client IP) | ≥50 copy-source rows in 15 min to an unknown destination = high | high | DR copies, data-platform staging, migrations | T1537 | [Logged operations](https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages) |
| ST-017 | Cross-tenant object replication | AL `objectReplicationPolicies/write` naming an unknown destination account/tenant; AL `write` with `"allowCrossTenantReplication":true` | Any policy to an unknown account or tenant = critical; flag change to true = high | critical | Planned DR across tenants (rare; allow-list) | T1537 | [Prevent cross-tenant object replication](https://learn.microsoft.com/en-us/azure/storage/blobs/object-replication-prevent-cross-tenant-policies) |
| ST-018 | Mass deletion | RL `StorageDelete` `DeleteBlob`, `DeleteContainer`, `DeleteFile`, `DeleteDirectory`, `DeleteShare`, `DeleteQueue`, `DeleteTable`, `ClearMessages` by one credential | ≥100 deletes or ≥3 containers/shares in 10 min and ≥5× baseline = critical | critical | Temp/cache cleanup, ETL staging purges, CI retention, `azcopy sync --delete-destination` | T1485 | [Defender DeletionAnomaly](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |
| ST-019 | Account deleted | AL `Microsoft.Storage/storageAccounts/delete` | Any by a non-IaC identity = high; ≥2 accounts in 60 min by one caller = critical | critical | Decommissioning, IaC teardown | T1485 | [Storm-0501](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/) |
| ST-020 | Data protection removed before impact | AL `blobServices/write` with `deleteRetentionPolicy`/`containerDeleteRetentionPolicy` `enabled:false`, versioning or change feed off; `fileServices/write` share soft delete off; `blobServices/containers/immutabilityPolicies/delete`; `clearLegalHold/action`; `Microsoft.Authorization/locks/delete` | Any one on a production account = high; ≥2 by the same caller in 60 min or followed by ST-018/ST-019 = critical | critical | Decommissioning, cost clean-up, test environments | T1490 | [Datadog data-protection rule](https://docs.datadoghq.com/security/default_rules/def-000-i2h/); [Storm-0501](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/) |
| ST-021 | Lifecycle-triggered deletion | AL `managementPolicies/write` whose body contains a `delete` action with `daysAfterModificationGreaterThan` 0 or 1, or a mass tier-to-archive rule (the resulting deletes are system actions and are probably not in RL) | Any write by a new caller, or a delete rule with ≤1 day = high | high | Normal retention tuning | T1485.001 | [ATT&CK T1485.001](https://attack.mitre.org/techniques/T1485/001/) |
| ST-022 | Ransom by customer-managed key / encryption scope | AL `encryptionScopes/write`; `write` changing `encryption.keySource` to `Microsoft.Keyvault` or a new `keyvaultproperties`; same caller creates a vault (`Microsoft.KeyVault/vaults/write`) and key (KV `KeyCreate`), later `KeyDelete` / purge | New vault + key + storage CMK/scope change by one caller within 24 h = critical; any delete/disable of a key used by storage = critical | critical | Planned CMK onboarding and rotation | T1486 | [Storm-0501](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/) |
| ST-023 | Mass overwrite / encrypt in place | RL `PutBlob`/`PutBlockList`/`SetBlobProperties` on objects the same credential just read (`GetBlob` → `PutBlob` same `objectKey`); `RenamePathFile` to a new extension; mass `SetBlobTier` to Archive; mass `SetBlobMetadata` | ≥50 distinct objects read-then-rewritten in 15 min, or ≥50 renames to one extension, or write:read ratio ≥3× baseline = critical | critical | ETL in-place rewrites, image processing, Delta/Parquet compaction, AzCopy sync | T1486, T1565.001 | [Oct 2025 attack chain](https://www.microsoft.com/en-us/security/blog/2025/10/20/inside-the-attack-chain-threat-activity-targeting-azure-blob-storage/) |
| ST-024 | Malware upload / hosting | RL `PutBlob`/`PutBlockList` of `.exe .dll .js .hta .iso .zip .lnk .msi` by a new credential; then anonymous `GetBlob` of it from many IPs; Defender `Storage.Blob_AM.MalwareFound`, `Storage.Blob_MalwareHashReputation`, `Storage.Blob_MalwareDownload` | First executable upload by a credential = medium; anonymous downloads of it from ≥20 IPs in 1 h = high; any Defender malware alert = high | high | Software distribution, CI artefacts | T1105, T1608.001 | [Malware scanning](https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning) |
| ST-025 | Static website / phishing hosting | RL `SetBlobServiceProperties` (static website enabled) then `PutBlob` into `$web` of `.html` with login-themed names; anonymous reads; Defender `Storage.Blob_PhishingContent` | Static-website enablement on an account without a web role = high; `$web` write by a new credential = high | high | Legitimate SPAs and docs sites | T1583.006, T1608 | [Oct 2025 attack chain](https://www.microsoft.com/en-us/security/blog/2025/10/20/inside-the-attack-chain-threat-activity-targeting-azure-blob-storage/) |
| ST-026 | Network controls weakened | AL `write` with `publicNetworkAccess` `Enabled`, `networkAcls.defaultAction` `Allow`, a broad `ipRules` entry, `bypass` widened, `resourceAccessRules` added; `privateEndpointConnections/write` / `PrivateEndpointConnectionsApproval/action` from a foreign subscription | Deny→Allow or an ipRule of /16 or wider = high; followed by public-IP data access within 60 min = critical | high | Troubleshooting, IaC drift, onboarding | T1562.007 | [ARM schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.storage/storageaccounts) |
| ST-027 | Storage logging or Defender disabled | AL `Microsoft.Insights/diagnosticSettings/delete` or `write` on `.../blobServices/default` (and file/queue/table); Defender for Storage plan or malware scanning switched off (`Microsoft.Security/...` write); unexpected silence for an account with traffic | Any = high; silence > 2× the normal gap for an active account = medium | critical | Workspace migration, cost reduction, policy remediation | T1562.008, T1562.001 | [Monitor Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage) |
| ST-028 | Privilege grant then data access | AL `Microsoft.Authorization/roleAssignments/write` granting Storage Blob Data Owner/Contributor/Reader, Storage Account Contributor, Contributor or Owner; then RL `OAuth` requests by that `requester.objectId` | Grant → first OAuth data access within 30 min = critical | critical | Onboarding, PIM activation, Defender scanner role grant (allow-list `Microsoft.Security/dataScanners`) | T1098 | [Built-in storage roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage) |
| ST-029 | New credential on an app then storage access | Entra AuditLogs "Add service principal credentials" / federated credential, then RL `OAuth` with that `requester.appId` | Credential added → storage access within 24 h = high | high | Secret rotation pipelines | T1098.001 | analysis (Entra AuditLogs + RL join) |
| ST-030 | User delegation key minted | RL `GetUserDelegationKey` (OAuth, `requester` names the minting principal); AL `blobServices/generateUserDelegationKey/action`; followed by SAS reads (`DelegationSas` if emitted, or URI with `skoid`/`sktid`) | First `GetUserDelegationKey` by a principal in 30 days = medium; followed by SAS reads from a new IP = high | medium | Apps that issue short-lived user delegation SAS | T1550, T1528 | [Defender Experts blog](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/cloud-forensics-why-enabling-microsoft-azure-storage-account-logs-matters/4445723) |
| ST-031 | SAS issued through ARM / SAS policy violated | AL `listAccountSas/action`, `listServiceSas/action` (only when ARM signs the SAS); RL SAS expiry status "Policy violated…" (LA column `SasExpiryStatus`; Event Hub name unconfirmed) | Any long-lived SAS policy violation on a sensitive account = medium | medium | Tools that sign SAS through ARM | T1528 | [SAS expiration policy](https://learn.microsoft.com/en-us/azure/storage/common/sas-expiration-policy) |
| ST-032 | SFTP / local-user persistence | AL `write` with `isSftpEnabled` / `isLocalUserEnabled` true; `localusers/write`, `localusers/regeneratePassword/action`, `localusers/listKeys/action`, `localUsers/regenerateSharedKey/action` | Any local user created by a new caller, or SFTP enabled on a sensitive account = high | high | B2B file-drop onboarding | T1136.003, T1098 | [SFTP support](https://learn.microsoft.com/en-us/azure/storage/blobs/secure-file-transfer-protocol-support) |
| ST-033 | Denied then successful access (probing) | RL `AuthorizationPermissionMismatch`, `AuthorizationFailure`, `AuthenticationFailed`, `SASAuthorizationError`, `InsufficientAccountPermissions` (403) then success for the same credential/IP | ≥10 denies then a success in 15 min = medium; network denials (`AuthorizationFailure`) followed by an ST-026 rule change = high | medium | Misconfigured apps after role changes | T1078.004, T1110 | [Common REST error codes](https://learn.microsoft.com/en-us/rest/api/storageservices/common-rest-api-error-codes) |
| ST-034 | New country / ASN / app / Tor for a credential | RL per credential (`requester.objectId`, key hash or SAS hash): new country/ASN (ipstats), Tor or CISA-listed IP, new `requester.appId`, new `userAgentHeader` family | New country + new UA for a credential = medium; Tor or threat-intel IP = high | high | VPN, travel, mobile apps | T1078.004 | [Defender Tor/Geo/App alerts](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |
| ST-035 | Geo-replica read / failover | AL `failover/action`; RL reads on the `-secondary` endpoint by a new credential | Any unplanned failover = medium | medium | DR tests | T1530 | [Threat matrix MS-T833](https://microsoft.github.io/Threat-matrix-for-storage-services/) |
| ST-036 | Cloud Shell profile access | RL reads of the Cloud Shell file share / `.img` by a credential other than its owner | Any non-owner read = medium | medium | Owner on a new device | T1552 | [Threat matrix MS-T834](https://microsoft.github.io/Threat-matrix-for-storage-services/) |
| ST-037 | Code injection via storage triggers | RL `PutBlob` into function package containers (`scm-releases`, `azure-webjobs-*`) or Event Grid-triggered input containers by a new credential | Any by a non-deployment credential = high | high | Deployments | T1525, T1059 | [Threat matrix MS-T823/MS-T824](https://microsoft.github.io/Threat-matrix-for-storage-services/) |
| ST-038 | C2 over blob metadata | RL periodic `GetBlobMetadata`/`GetBlobProperties` on one `objectKey` from one IP, plus `SetBlobMetadata` by another credential | ≥24 polls/day with ≤10% jitter = low | low | Health probes, lease renewals | T1102 | [Oct 2025 attack chain](https://www.microsoft.com/en-us/security/blog/2025/10/20/inside-the-attack-chain-threat-activity-targeting-azure-blob-storage/) |
| ST-039 | Queue / table bulk read or destroy | RL `PeekMessages`/`GetMessages` bulk, `ClearMessages`, `DeleteQueue`; `QueryEntities` bulk, `DeleteTable` | Same per-credential thresholds as ST-013 / ST-018 per service | medium | Worker scale-out, table migrations | T1530, T1485 | [Logged operations](https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages) |
| ST-040 | Request flooding / throttling | RL `ServerBusy` (503), `*ThrottlingError`, `metricResponseType` `ClientThrottlingError`/`ServerBusyError`; one caller dominating volume | Throttling errors ≥5% of an account's requests in 15 min with one caller ≥50% of volume = medium | medium | Batch jobs, load tests | T1499 | [Monitor Blob Storage reference](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference) |

## Important interpretation points

- **SAS and AccountKey requests carry no principal.** `identity.requester` exists only for `OAuth`
  (and `smbPrimarySID` for Kerberos). For `SAS` and `AccountKey` the only credential identity is
  `identity.tokenHash`: `key1(<sha256>)` / `key2(...)` for an account key and
  `key1(<sha256>),SasSignature(<sha256>)` for a SAS. Treat the key or SAS hash as a pseudo-identity
  (for example `key:<account>/key1`, `sas:<first 8 hex of SasSignature>`, `anon:<ip>`), and find the person
  through the control plane (`listkeys/action`, `GetUserDelegationKey`, `listAccountSas`). `tokenHash` is
  optional: the supplied samples do not have it, so fall back to account + auth type + IP + UA.
- **listKeys is control plane.** It appears only in the Activity Log (`Microsoft.Storage/storageAccounts/listkeys/action`),
  never in `StorageRead`. Owner, Contributor and Storage Account Contributor include it, so any of
  them can read all data through the keys ([Prevent anonymous read access](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent)).
  Whether the listKeys `responseBody` carries or redacts the keys is undocumented; do not rely on it.
- **SAS generation is not logged.** A SAS signed client-side from a key leaves no record; only ARM-signed
  SAS (`listAccountSas/action`, `listServiceSas/action`) and user delegation keys (`GetUserDelegationKey`)
  leave a trace.
- **Anonymous access only works when public access is allowed** (`allowBlobPublicAccess` true on the
  account and a container `publicAccess` of `Blob` or `Container`). `$web` (static website) is the
  exception and is readable anonymously even when public blob access is off. New accounts since 2023
  default to `allowBlobPublicAccess=false` ([default change](https://techcommunity.microsoft.com/t5/azure-storage-blog/azure-storage-updating-some-default-security-settings-on-new/ba-p/3819554)).
- **Failed anonymous requests are mostly not logged.** Only anonymous successes, server errors, timeouts
  and 304s are logged ([Monitor Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage)),
  so blob hunting against an account without public access is largely invisible in these logs.
- **`responseBodySize` is the bytes returned, not the object size.** Analytics engines read blobs in
  ranges (`downloadRange` `bytes=…`), so many small `GetBlob` rows for one `objectKey` are one object; count
  distinct objects and sum bytes separately.
- **Microsoft internal callers look like users.** Object replication (and vaulted blob backup, which uses
  it) appears with `userAgentHeader` `xAzure/1.0 AzureStorage/1.0 ObjectReplication/0.1` and produces
  constant `GetBlob` 416 `InvalidRange` ([Q&A](https://learn.microsoft.com/en-us/answers/questions/1704853/azure-storage-blobs-vaulted-backup-generating-getb)).
  Defender for Storage malware scanning reads each uploaded blob with a managed identity
  (`Microsoft.Security/dataScanners`) and writes index tags (`SetBlobTags`). Trusted services (Backup,
  Event Grid, Monitor, File Sync, Data Factory, Purview) reach the account through `delegatedResource` or
  first-party app ids. Recognise these before scoring.
- **The service's own actions are not logged.** Lifecycle tiering and deletes, inventory, geo-replication
  and change feed run as system transactions; detect lifecycle abuse on `managementPolicies/write`.
  Activity in `insights-logs-*` containers is filtered out of the logs.
- **Portal browsing is logged.** Viewing an account in the portal produces `ListContainers`, `ListBlobs`
  and property reads (referrer `blob:https://portal.azure.com/…` or browser UA).
- **`statusText` is not just Success/Failure.** Since version 2017-04-17 it carries the REST error code
  (`AuthorizationPermissionMismatch`, `BlobNotFound`, `InvalidRange`, …); SAS and account-key successes
  show plain `Success` in real records. Classify outcome on `statusCode` < 400 and use
  `metricResponseType` as the normalised outcome.
- **Property changes hide in Activity Log bodies.** `allowBlobPublicAccess`, `allowSharedKeyAccess`,
  `allowCrossTenantReplication`, network ACLs, SFTP and encryption changes all arrive as
  `storageAccounts/write`; the values are in `properties.requestbody` / `properties.responseBody` as
  JSON-encoded strings. Match substrings; a PATCH body carries only the changed fields.

## Sources to collect in Splunk

| Source | What it provides |
|---|---|
| Storage resource logs `StorageRead`, `StorageWrite`, `StorageDelete` (blob, file, queue, table diagnostic settings) | Data-plane requests: operation, object, auth type, credential hash, OAuth caller, IP, UA, sizes, outcome |
| Azure Activity Log (Administrative) | listKeys, regenerateKey, account and service property changes, containers, policies, local users, encryption scopes, deletes, role assignments, locks, diagnostic settings |
| Azure Activity Log (Security) / Defender for Storage alerts | `Microsoft.Security/locations/alerts/activate/action` with Storage.* alert types |
| Key Vault `AuditEvent` | Customer-managed key creation, deletion and purge for ST-022 |
| Entra `AuditLogs` and sign-in logs | Credential additions (ST-029) and context for OAuth callers |
| Defender malware scanning results (Event Grid `Microsoft.Security.MalwareScanningResult`) | Per-blob scan verdicts; not in the `records` envelope |
| Storage account inventory | Public/static-website allow-lists, sensitive accounts, approved IaC identities, rotation windows |

Send storage logs to their own event hub. Enable `StorageWrite` and `StorageDelete` broadly and
`StorageRead` on sensitive accounts, and cap reads in the engine: read volume equals the account's
transaction count.

## Detection measures and initial thresholds

| Measure | Example starting condition |
|---|---|
| Key listed then used | `listkeys/action` → `AccountKey` request from a new IP within 60 min (ST-002) |
| Key / SAS spread | One key hash from ≥50 IPs or ≥5 countries in 24 h; one SAS hash from ≥3 /24s or ≥2 countries in 24 h (ST-004, ST-005) |
| Distinct objects read | ≥200 distinct objects or ≥1 GB or ≥3 containers in 15 min, and ≥5× the credential's p95; ≥50 objects or ≥100 MB for a first-seen credential or IP (ST-013) |
| Enumeration | ≥20 list calls or ≥5 containers listed in 10 min, ≥3× p95; ≥3 accounts in 15 min (ST-012) |
| Blob hunting | Anonymous session ≥10 distinct paths, >50% failures, 30 s gap, 12 h max (ST-007) |
| Mass deletion | ≥100 deletes or ≥3 containers/shares in 10 min, ≥5× baseline; ≥2 account deletes in 60 min (ST-018, ST-019) |
| Overwrite | ≥50 distinct objects read then rewritten in 15 min, or ≥50 renames to one extension (ST-023) |
| Copy out | ≥50 copy-source rows in 15 min to an unknown destination (ST-016) |
| Grant then use | Storage data role or listKeys-capable role granted → OAuth access by that principal within 30 min (ST-028) |
| Protection removal chain | ≥2 of soft-delete off / immutability delete / lock delete / legal hold clear by one caller in 60 min (ST-020) |
| Configuration then access | Public access, Shared Key or network opening followed by matching data access within 60 min / 24 h (ST-009, ST-011, ST-026) |
| Denied then success | ≥10 denials then success in 15 min (ST-033) |
| Telemetry loss | Diagnostic setting change, or silence > 2× the normal gap for an active account (ST-027) |

Treat these thresholds as starting points. Backup, analytics, sync and migration tools legitimately
generate bursts; allow-list them by credential, not by IP.

## Recommended implementation priority

Start with:

1. **listKeys → AccountKey use from a new IP** (ST-001/ST-002), with key-hash spread (ST-004).
2. **Bulk read / exfiltration per credential** (ST-013), including AzCopy (ST-015).
3. **Mass deletion and the Storm-0501 protection-removal chain** (ST-018, ST-019, ST-020).
4. **Public exposure: account or container opened, then anonymous reads** (ST-009, ST-010, ST-008).
5. **Logging or Defender disabled** (ST-027).

## Correlation guidance

- Correlate primarily by **account resource id + credential + time**, where the credential is
  `requester.objectId` for OAuth, the key slot or SAS signature hash for Shared Key, `smbPrimarySID` for
  Kerberos and the client IP for anonymous requests. Upper-case the subscription and compare resource ids
  case-insensitively; parse the account name and service segment rather than fixed positions.
- Join the control plane to the data plane on **account + time window**: Activity Log caller of
  `listkeys/action` or `roleAssignments/write` → data-plane credential first seen within 60 min.
- Join to **Key Vault** on the key URI in `encryption.keyvaultproperties` / encryption scope for ST-022.
- Use `correlationId` to de-duplicate records (unique per request).
- IP alone is weak: storage callers often sit behind NAT, Azure service ranges or private endpoints
  (private `callerIpAddress`). Prefer credential + UA + IP together.
- Suppress Microsoft internal callers (object replication UA, `Microsoft.Security/dataScanners`,
  `delegatedResource` of trusted services, first-party app ids) before baselining, and exclude
  `$logs`, `insights-logs-*`, `insights-metrics-*` and `azure-webjobs-hosts` containers by default.

## What is NOT visible in these logs

- Most **failed anonymous requests** (403/404 probes against a private account).
- **SAS creation** signed client-side; the SAS permissions, expiry and allowed IPs (only the signature hash).
- **Lifecycle, inventory, replication and other service-initiated** actions.
- The **value** set by `SetContainerACL` / `SetBlobServiceProperties` (the header is not logged); use the
  Activity Log for container `publicAccess` when changes go through ARM.
- **Object contents**, malware verdicts (Defender / Event Grid only) and classification.
- **Who holds a key**: account-key and SAS requests name no principal.
- Reliable presence of `tokenHash`, `uri`, `protocol`, `location` in every record (absent in the supplied
  samples); the Event Hub names of `SasExpiryStatus` and other Log Analytics-only columns.
- How **SFTP** local-user requests appear in resource logs (undocumented).
- Whether the listKeys `responseBody` contains keys, and Activity Log body truncation limits.

## Sources

- Monitor Blob Storage reference: https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference
- Monitor Blob Storage (coverage): https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage
- Blob storage monitoring scenarios: https://learn.microsoft.com/en-us/azure/storage/blobs/blob-storage-monitoring-scenarios
- Logged operations and status messages: https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages
- Common REST error codes: https://learn.microsoft.com/en-us/rest/api/storageservices/common-rest-api-error-codes
- Storage RBAC operations: https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage
- Built-in storage roles: https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage
- Prevent Shared Key authorization: https://learn.microsoft.com/en-us/azure/storage/common/shared-key-authorization-prevent
- Prevent anonymous read access: https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent
- SAS expiration policy: https://learn.microsoft.com/en-us/azure/storage/common/sas-expiration-policy
- Cross-tenant object replication: https://learn.microsoft.com/en-us/azure/storage/blobs/object-replication-prevent-cross-tenant-policies
- SFTP support: https://learn.microsoft.com/en-us/azure/storage/blobs/secure-file-transfer-protocol-support
- Defender for Storage alerts: https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage
- Malware scanning: https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning
- Threat matrix for storage: https://microsoft.github.io/Threat-matrix-for-storage-services/
- Storm-0501 (Aug 2025): https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/
- Attack chain targeting Blob Storage (Oct 2025): https://www.microsoft.com/en-us/security/blog/2025/10/20/inside-the-attack-chain-threat-activity-targeting-azure-blob-storage/
- Defender Experts, storage account logs: https://techcommunity.microsoft.com/blog/microsoft-defender-experts/cloud-forensics-why-enabling-microsoft-azure-storage-account-logs-matters/4445723
- Blob hunting: https://techcommunity.microsoft.com/blog/microsoftdefendercloudblog/protect-your-storage-resources-against-blob-hunting/3735238
- Azure Threat Research Matrix AZT605.1: https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT605/AZT605-1
- Elastic rules: https://www.elastic.co/guide/en/security/current/azure-storage-account-blob-public-access-enabled.html , https://www.elastic.co/guide/en/security/current/azure-storage-blob-retrieval-via-azcopy.html
- Datadog data-protection rule: https://docs.datadoghq.com/security/default_rules/def-000-i2h/
- MITRE ATT&CK: T1530, T1537, T1619, T1485, T1485.001, T1486, T1490, T1562.008 (https://attack.mitre.org/)
