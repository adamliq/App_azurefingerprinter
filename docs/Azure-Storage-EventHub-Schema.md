# Azure Storage resource logs and Activity Log: Event Hub field reference

This document is the field reference for Azure Storage diagnostic logs (`StorageRead`, `StorageWrite`,
`StorageDelete`) and the Storage-related Azure Activity Log records as they arrive through **Azure Event
Hubs**, with constructed example records for every identity shape and the control-plane operations
entraprint cares about. The detection catalogue is in
[Azure-Storage-Attacks-Behaviours-Patterns.md](Azure-Storage-Attacks-Behaviours-Patterns.md).

> **Provenance**
> - The only **captured** records are the three in [Azure-Storage-EventHub-Samples.md](Azure-Storage-EventHub-Samples.md)
>   (`GetBlob` SAS, `PutBlob` AccountKey, `DeleteBlob` SAS).
> - Every other example below is **constructed from Microsoft's documented schema, not captured**, and is
>   labelled so. Values (ids, hashes, IPs from documentation ranges) are illustrative.
> - Microsoft's documentation and real Event Hub records disagree in places; those places are marked
>   **[doc/real differ]** and the parser should accept both forms. Items Microsoft does not document are
>   marked **[unconfirmed]**.
> - The field names are those Microsoft gives for storage-account and Event Hub destinations (camelCase).
>   Log Analytics (`StorageBlobLogs`, `StorageFileLogs`, `StorageQueueLogs`, `StorageTableLogs`) uses
>   different, PascalCase names (for example `identity.type` → `AuthenticationType`, `identity.tokenHash`
>   → `AuthenticationHash`) ([reference](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference)).

**Sources**
- [Azure Blob Storage monitoring data reference](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference)
- [Azure Files monitoring reference](https://learn.microsoft.com/en-us/azure/storage/files/storage-files-monitoring-reference),
  [Queue](https://learn.microsoft.com/en-us/azure/storage/queues/monitor-queue-storage-reference),
  [Table](https://learn.microsoft.com/en-us/azure/storage/tables/monitor-table-storage-reference)
- [Monitor Blob Storage (what is logged)](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage)
- [Storage Analytics logged operations and status messages](https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages)
- [StorageBlobLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs)
- [Activity log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema)
- [Microsoft.Storage RBAC operations](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage)
- [Storage account ARM template reference](https://learn.microsoft.com/en-us/azure/templates/microsoft.storage/storageaccounts)
- [Defender for Storage alerts](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage)

---

## 1. Routing and envelope

- Each storage service has its own diagnostic setting and resource id suffix:
  `.../providers/Microsoft.Storage/storageAccounts/<account>/blobServices/default`, `fileServices/default`,
  `queueServices/default`, `tableServices/default`. Each has exactly three categories: `StorageRead`,
  `StorageWrite`, `StorageDelete`.
- Event Hub delivers the usual envelope, many records per event:

```json
{
  "records": [
    { "time": "...", "resourceId": "...", "category": "StorageRead", "operationName": "GetBlob" }
  ]
}
```

- Microsoft's reference example has a typo in its resource id
  (`/storageAccounts/mystorageaccount/storageAccounts/blobServices/default`); real records use
  `/storageAccounts/<account>/blobServices/default`. Parse the account name and the service segment by
  name, not position, and compare case-insensitively (Activity Log ids are often upper-case).
- Logging is **best effort**. All authenticated requests (success and failure, including SAS and OAuth)
  are logged. Anonymous requests are logged only for successes, server errors, client/server timeouts
  and failed GETs with 304; other failed anonymous requests are **not** logged. Requests made by the
  service itself are not logged, and activity in `insights-logs-*` containers is filtered out. Portal
  browsing is logged. Logs cannot be sent to the account being monitored
  ([Monitor Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage)).

## 2. Top-level fields

| Field | Type | Notes |
|---|---|---|
| `time` | string | ISO-8601 UTC, 7 fractional digits, `Z` (`2026-12-26T10:15:23.1234567Z`). The classic format `2018/11/08 21:09:36.6900118` also appears in Microsoft prose; accept both. |
| `resourceId` | string | Service resource (see §1). |
| `category` | string | `StorageRead`, `StorageWrite`, `StorageDelete`. |
| `operationName` | string | REST or SMB operation (see §6). |
| `operationVersion` | string | `x-ms-version` of the request (`2023-11-03`). |
| `schemaVersion` | string | `1.0`. |
| `statusCode` | int | HTTP status (integer in Microsoft's sample and the captured records). Microsoft notes it may be `Unknown` when the request was interrupted: parse as int with a string fallback. |
| `statusText` | string | See §7. |
| `durationMs` | int | Total request time. |
| `callerIpAddress` | string | `ip:port` (`198.51.100.42:53124`). Strip the port. IPv6 form is **[unconfirmed]**: accept `[v6]:port`, bare IPv6 and bare IPv4. Private addresses appear for private endpoints, service endpoints and same-region Azure callers. |
| `correlationId` | string | GUID, unique per request: use for de-duplication. |
| `location` | string | Account region. Absent from the captured samples. |
| `protocol` | string | `HTTP`, `HTTPS`, `SMB`, `NFS`. Absent from the captured samples. |
| `uri` | string | Full request URI with query (SAS query parameters such as `skoid`, `sktid`, `sp`, `se` may be present; the `sig` value is not useful). Absent from the captured samples. **[doc/real differ]** |
| `identity` | object | §3. |
| `properties` | object | §5. |

## 3. `identity` object

| Field | Type | Present for | Notes |
|---|---|---|---|
| `identity.type` | string | all | Emitted values: `OAuth`, `SAS`, `AccountKey`, `Anonymous`, `Kerberos` (Azure Files SMB). Microsoft's table text says `SAS Key` / `Account Key` **[doc/real differ]**; the metric dimension also has `DelegationSas` and `AnonymousPreflight` (presence in logs **[unconfirmed]**). Normalise by removing spaces and lower-casing. |
| `identity.tokenHash` | string | AccountKey, SAS, OAuth | AccountKey: `key1(<SHA-256 hex>)` or `key2(...)`. SAS: `key1(<sha256>),SasSignature(<SHA-256 of the URL-decoded sig>)`. OAuth: bare SHA-256 of the token. Absent from the captured samples: optional. |
| `identity.authorization[]` | array | OAuth (RBAC/ABAC) | `{action, denyAssignmentId, principals[{id,type}], reason (Policy, NoApplicablePolicy, MissingAttributes), result (Granted, Denied), roleAssignmentId, roleDefinitionId, type (RBAC, ABAC)}`. |
| `identity.requester` | object | OAuth, Kerberos | `{appId, audience, objectId, tenantId, tokenIssuer, upn, uniqueName, userName (internal), smbPrimarySID (Kerberos)}`. Microsoft's table writes `appID`, the JSON sample `appId` **[doc/real differ]**: accept both. No `upn` for managed identities or cross-tenant callers; `objectId` is the reliable key. |
| `identity.delegatedResource` | object | OAuth via an Azure resource | `{tenantId, resourceId (ARM id of the acting resource, e.g. a VM or `Microsoft.Security/dataScanners`), objectId}`. Use it to recognise trusted-service access. |

Microsoft's JSON sample also nests a `properties` object (`metricResponseType`, `objectKey`) inside
`identity`; real records carry them in top-level `properties`. Read both.

### Identity shapes

| Shape | `identity.type` | Credential identity available | Principal available |
|---|---|---|---|
| Microsoft Entra ID (user, service principal, managed identity) | `OAuth` | `tokenHash` (per token) | `requester.objectId`, `appId`, `tenantId`, `upn` (users only); `authorization[]` |
| Account key | `AccountKey` | `tokenHash` key slot `key1`/`key2` | none |
| Service or account SAS (key-signed) | `SAS` | `tokenHash` key slot + `SasSignature` hash | none |
| User delegation SAS | `SAS` (or `DelegationSas`, **[unconfirmed]**) | `SasSignature` hash; URI `skoid`/`sktid` name the delegating principal | indirect: `skoid` in `uri`, and the `GetUserDelegationKey` request that minted the key |
| Anonymous | `Anonymous` | none (client IP + UA only) | none |
| Kerberos (Azure Files SMB) | `Kerberos` | none | `requester.smbPrimarySID` (and `upn`/`objectId` for Entra Kerberos) |

## 4. Microsoft internal and trusted callers

| Caller | How it appears | Source |
|---|---|---|
| Object replication / vaulted blob backup | `userAgentHeader` `xAzure/1.0 AzureStorage/1.0 ObjectReplication/0.1`; steady `GetBlob` 416 `InvalidRange` on the change feed; foreign Azure IP | [Q&A](https://learn.microsoft.com/en-us/answers/questions/1704853/azure-storage-blobs-vaulted-backup-generating-getb) |
| Defender for Storage malware scanning | `OAuth` by the managed identity of a `Microsoft.Security/dataScanners` resource (Storage Blob Data Owner); extra `GetBlob` then `SetBlobTags` after uploads. UA/IP/appId **[unconfirmed]** | [Malware scanning](https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning) |
| Trusted services (Backup, Event Grid, Monitor, Event Hubs Capture, File Sync, Data Factory, Purview, Synapse, Site Recovery, …) | `delegatedResource.resourceId` provider, first-party `requester.appId`, Azure-range or private IP. Signatures **[unconfirmed]** | [Trusted Azure services](https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security-trusted-azure-services) |
| Azure portal | referrer `blob:https://portal.azure.com/<guid>`, browser UA; OAuth or AccountKey (Files defaults to Shared Key) | [Shared Key prevention](https://learn.microsoft.com/en-us/azure/storage/common/shared-key-authorization-prevent) |
| Storage Explorer | lists with `AccountKey`, transfers with `SAS` | [Defender Experts blog](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/cloud-forensics-why-enabling-microsoft-azure-storage-account-logs-matters/4445723) |
| Lifecycle management, inventory, geo-replication, change feed | Not logged (service-initiated) | [Monitor Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage) |

## 5. `properties` object

| Field | Type | Notes |
|---|---|---|
| `accountName` | string | Storage account. |
| `requestUrl` | string | Documented name. The captured samples use **`url`** instead **[doc/real differ]**; accept `url`, `requestUrl` and top-level `uri`. |
| `userAgentHeader` | string | Documented as quoted; strip surrounding quotes. |
| `referrerHeader` | string | Portal: `blob:https://portal.azure.com/<guid>`. |
| `clientRequestId` | string | May be empty. |
| `etag` | string | Quoted. |
| `serverLatencyMs` | int | |
| `serviceType` | string | `blob`, `file`/`files`, `queue`, `table` (Microsoft writes `files`; accept both). |
| `operationCount` | int | 0-based count for batched logging. |
| `requestHeaderSize`, `requestBodySize`, `responseHeaderSize`, `responseBodySize` | int | May be empty on failure. `responseBodySize` is bytes returned (ranges), not object size. |
| `contentLengthHeader` | int | |
| `requestMd5`, `serverMd5` | string | May be empty. |
| `lastModifiedTime` | string | RFC 1123-like. |
| `conditionsUsed` | string | Semicolon `k=v` list. |
| `tlsVersion` | string | `TLS 1.2`. |
| `downloadRange` | string | `bytes=4-4194307`. |
| `accessTier`, `sourceAccessTier` | string | `Hot`, `Cool`, `Cold`, `Archive`. |
| `rehydratePriority` / `rehydrationPriority` | string | `High`, `Standard`; name inconsistent in Microsoft docs, accept both. |
| `metricResponseType` | string | Normalised outcome: `Success`, `SuccessWithThrottling`, `AuthenticationError`, `AuthorizationError`, `NetworkError`, `ClientThrottlingError`, `ClientTimeoutError`, `ClientOtherError`, `ServerBusyError`, `ServerTimeoutError`, `ServerOtherError`, and share/metadata throttling variants. |
| `objectKey` | string | `/account/container/blob` (captured samples have a leading slash; Microsoft's example does not). |
| `smbTreeConnectID`, `smbPersistentHandleID`, `smbVolatileHandleID`, `smbMessageID`, `smbCreditsConsumed`, `smbCommandDetail`, `smbFileId`, `smbSessionID`, `smbCommandMajor`, `smbCommandMinor` | string | Azure Files SMB only (hex strings). |
| `sasExpiryStatus`, `sourceUri`, `destinationUri`, `copyDestinationArmId`, `requestRegion`, `trafficClassification`, `sessionId`, `encryptionKeyTypeOfBlob`, `authorizationDetails` | string | Log Analytics columns whose Event Hub name is undocumented; camelCase assumed **[unconfirmed]**. `SasExpiryStatus` starts with `Policy violated` when a SAS exceeds the account SAS expiration policy ([SAS expiration policy](https://learn.microsoft.com/en-us/azure/storage/common/sas-expiration-policy)). |

## 6. Operation classes

Operation names from [logged operations](https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages).
`category` gives Read/Write/Delete; the class below is finer and is what a fingerprint should count.

| Class | Blob / ADLS Gen2 | Files (REST / SMB) | Queue | Table |
|---|---|---|---|---|
| read | `GetBlob`, `QueryBlobContents`, `GetBlockList`, `GetPageRanges`, `ReadFile` | `GetFile`, SMB `Read` | `GetMessage(s)`, `GetMessageWrite`, `PeekMessage(s)` | `QueryEntity`, `QueryEntities` |
| list | `ListBlobs`, `ListContainers`, `FindBlobsByTags`, `ListFilesystems`, `ListFilesystemDir`, `ListFilesystemFile` | `ListFiles`, `ListShares`, `ListHandles`, `ListFileRanges`, SMB `QueryDirectory` | `ListQueues` | `QueryTable`, `QueryTables` |
| metadata | `GetBlobProperties`, `GetBlobMetadata`, `GetBlobTags`, `GetContainerProperties`, `GetContainerMetadata`, `GetAccountInformation`, `GetBlobServiceProperties`, `GetBlobServiceStats`, `GetPathStatus`, `GetFileProperties` | `GetFileProperties`, `GetFileMetadata`, `GetDirectoryProperties`, `GetShareProperties`, `GetShareStats`, SMB `QueryInfo` | `GetQueueMetadata`, `GetQueueServiceProperties`, `GetMessageRead` (empty queue) | `GetTableServiceProperties` |
| write | `PutBlob`, `PutBlock`, `PutBlockList`, `AppendBlock`, `PutPage`, `ClearPage`, `CreateContainer`, `SetBlobMetadata`, `SetBlobProperties`, `SetBlobTags`, `SetBlobExpiry`, `CreateFilesystem`, `CreatePathFile`, `CreatePathDir`, `AppendFile`, `FlushFile`, `RenamePathFile`, `RenamePathDir` | `CreateFile`, `CreateDirectory`, `CreateShare`, `PutRange`, `ClearRange`, `SetFileMetadata`, `SetFileProperties`, SMB `Create`/`Write`/`SetInfo` | `PutMessage`, `UpdateMessage`, `CreateQueue`, `SetQueueMetadata` | `InsertEntity`, `InsertOrMergeEntity`, `InsertOrReplaceEntity`, `UpdateEntity`, `MergeEntity`, `CreateTable`, `EntityGroupTransaction` |
| config | `SetBlobServiceProperties` (static website, CORS, soft delete) | `SetFileServiceProperties`, `SetShareProperties` | `SetQueueServiceProperties` | `SetTableServiceProperties` |
| acl | `GetContainerACL`, `SetContainerACL`, `SetPathAccessControl`, `GetPathAccessControl` | `GetShareAcl`, `SetShareAcl`, `PutFilePermission`, `GetFilePermission` | | |
| copy | `CopyBlob`, `CopyBlobSource`, `CopyBlobDestination`, `IncrementalCopyBlob`, `AbortCopyBlob`, `PutBlockFromURL` | `CopyFile`, `CopyFileSource`, `CopyFileDestination`, `AbortCopyFile`, `PutRangeFromURL` | | |
| lease | `AcquireBlobLease`, `RenewBlobLease`, `ReleaseBlobLease`, `BreakBlobLease`, `ChangeBlobLease`, `*ContainerLease`, `LeaseFile` | `AcquireFileLease`, `BreakFileLease`, `ChangeFileLease`, `ReleaseFileLease`, SMB `Lock` | | |
| tier | `SetBlobTier` | | | |
| snapshot | `SnapshotBlob` | `SnapshotShare`, `CreateFileSnapshot` | | |
| delete | `DeleteBlob`, `DeleteContainer`, `DeleteFilesystem`, `DeleteFile`, `DeleteDirectory` | `DeleteFile`, `DeleteDirectory`, `DeleteShare` | `DeleteMessage`, `ClearMessages`, `DeleteQueue` | `DeleteEntity`, `DeleteTable` |
| undelete | `UndeleteBlob` | | | |
| credential | `GetUserDelegationKey` | `GetEncryptionKey` | | |
| session / preflight | `BlobPreflightRequest` | `FileSessionConnect`, `FilePreflightRequest`, SMB `Negotiate`, `SessionSetup`, `TreeConnect`, `TreeDisconnect`, `Logoff`, `Close`, `Echo`, `Cancel`, `ChangeNotify`, `Flush`, `Ioctl`, `OplockBreak` | `QueuePreflightRequest` | `TablePreflightRequest` |
| auth failure | any operation with `statusCode` 401/403 (`AuthenticationFailed`, `AuthorizationPermissionMismatch`, `AuthorizationFailure`, `InsufficientAccountPermissions`, `NoAuthenticationInformation`, `*AuthorizationError`) | same | same | same |
| system | object replication UA, `CopyBlobSource`/`CopyBlobDestination` internal rows, Defender scanner tags | | | |

## 7. `statusText` values

- Classic values: `Success`, `AnonymousSuccess`, `SASSuccess`; and with `Anonymous`/`SAS` prefixes:
  `ThrottlingError`, `ClientTimeoutError`, `ServerTimeoutError`, `ClientOtherError`, `ServerOtherError`,
  `AuthorizationError`, `NetworkError`
  ([logged operations](https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages)).
- Since version 2017-04-17 `ClientOtherError` is replaced by the REST error code, so modern records carry
  codes such as `AuthenticationFailed` (403), `NoAuthenticationInformation` (401), `InvalidAuthenticationInfo`,
  `AccountIsDisabled`, `InsufficientAccountPermissions` (403), `ResourceNotFound` (404),
  `ResourceAlreadyExists` (409), `ConditionNotMet` (304/412), `InvalidRange` (416), `ServerBusy` (503),
  `OperationTimedOut`, `InternalError`, and blob codes `BlobNotFound`, `ContainerNotFound`,
  `BlobAlreadyExists`, `LeaseIdMissing`, `BlobArchived`, `BlobImmutableDueToPolicy`
  ([common codes](https://learn.microsoft.com/en-us/rest/api/storageservices/common-rest-api-error-codes),
  [blob codes](https://learn.microsoft.com/en-us/rest/api/storageservices/blob-service-error-codes)).
- `AuthorizationPermissionMismatch` (RBAC denial) and `AuthorizationFailure` (network rule denial) are seen
  in real logs but are not on the fetched Microsoft code pages **[unconfirmed]**.
- The captured SAS and AccountKey records show plain `Success` (not `SASSuccess`). Classify success as
  `statusCode` < 400 and prefer `metricResponseType` as the normalised outcome.

## 8. Activity Log: Microsoft.Storage operations

Control-plane changes arrive in the Activity Log (`category` `Administrative`, or `Write` in Microsoft's
own Event Hub sample: prefer `properties.eventCategory`). Operation strings are from
[Microsoft.Storage RBAC operations](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage)
and must be compared **case-insensitively**. Request and response bodies are in `properties.requestbody`
(lower-case b) and `properties.responseBody` as **JSON-encoded strings**; match substrings, and expect PATCH
bodies to carry only changed fields. Body truncation limits are **[unconfirmed]**.

| Operation (prefix `Microsoft.Storage/storageAccounts/`) | Meaning | Body fields of interest |
|---|---|---|
| `write` | Create or update account | `allowBlobPublicAccess`, `allowSharedKeyAccess`, `allowCrossTenantReplication`, `publicNetworkAccess`, `networkAcls.defaultAction`/`ipRules`/`bypass`/`resourceAccessRules`, `minimumTlsVersion`, `supportsHttpsTrafficOnly`, `isSftpEnabled`, `isLocalUserEnabled`, `allowedCopyScope`, `defaultToOAuthAuthentication`, `encryption.keySource`/`keyvaultproperties`, `sasPolicy`, `keyPolicy`, `immutableStorageWithVersioning` |
| `delete` | Delete account | |
| `listkeys/action` | List account keys (credential access) | Response body contents (redacted or not) **[unconfirmed]** |
| `regeneratekey/action` | Regenerate key1/key2 | `keyName` |
| `listAccountSas/action`, `listServiceSas/action` | ARM-signed SAS | SAS parameters (`signedPermission`, `signedExpiry`, …) |
| `revokeUserDelegationKeys/action` | Revoke all user delegation keys | |
| `failover/action` | Geo failover | |
| `restoreBlobRanges/action` | Point-in-time restore | |
| `blobServices/write` | Blob service properties | `deleteRetentionPolicy.enabled/days`, `containerDeleteRetentionPolicy`, `isVersioningEnabled`, `changeFeed.enabled`, `restorePolicy` |
| `blobServices/generateUserDelegationKey/action` | User delegation key | |
| `blobServices/containers/write`, `/delete` | Container create/update/delete | `publicAccess` (`None`, `Blob`, `Container`) |
| `blobServices/containers/immutabilityPolicies/write`, `/delete`, `/lock/action`, `/extend/action` | Immutability | `immutabilityPeriodSinceCreationInDays` |
| `blobServices/containers/setLegalHold/action`, `clearLegalHold/action` | Legal hold | `tags` |
| `fileServices/write`, `fileServices/shares/write`, `/delete`, `/restore/action` | Files service and shares | `shareDeleteRetentionPolicy` |
| `queueServices/write`, `tableServices/write` | Queue/table service properties | |
| `managementPolicies/write`, `/delete` | Lifecycle rules | `policy.rules[].definition.actions.baseBlob.delete.daysAfterModificationGreaterThan`, `tierToArchive` |
| `inventoryPolicies/write`, `/delete` | Blob inventory | |
| `objectReplicationPolicies/write`, `/delete` | Object replication | `sourceAccount`, `destinationAccount`, `rules[]` |
| `localusers/write`, `localUsers/delete`, `localusers/listKeys/action`, `localusers/regeneratePassword/action`, `localUsers/regenerateSharedKey/action` | SFTP local users | `hasSshKey`, `hasSshPassword`, `permissionScopes[]` |
| `encryptionScopes/write` | Encryption scope | `source` (`Microsoft.Storage`, `Microsoft.KeyVault`), `keyVaultProperties.keyUri` |
| `privateEndpointConnections/write`, `/delete`, `PrivateEndpointConnectionsApproval/action` | Private endpoints | `privateLinkServiceConnectionState.status` |
| `Microsoft.Insights/diagnosticSettings/write`, `/delete` on `.../blobServices/default/providers/microsoft.insights/diagnosticSettings/<name>` | Storage logging changed | `logs[].category`, `enabled`; operation casing and resource id shape **[unconfirmed]** |
| `Microsoft.Authorization/roleAssignments/write` | Role grant at account scope | `roleDefinitionId` (storage roles below) |
| `Microsoft.Authorization/locks/delete` | Resource lock removed | |

Storage-relevant role definition ids ([built-in storage roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage)):
Storage Blob Data Owner `b7e6dc6d-f1e8-4753-8033-0f276bb0955b`; Storage Blob Data Contributor
`ba92f5b4-2d11-453d-a403-e96b0029c9fe`; Storage Blob Data Reader `2a2b9908-6ea1-4ae2-8e65-a410df84e7d1`;
Storage Blob Delegator `db58b8e5-c6ad-4a2a-8342-4190687cbf4a`; Storage Account Contributor
`17d1049b-9a84-46fb-8f53-869881c3d3ab`; Storage Account Key Operator Service Role
`81a9662b-bebf-436f-a333-f67b29880f12`; Reader and Data Access `c12c1c16-33a1-487b-954d-41c89c60f349`;
Defender for Storage Data Scanner `1e7ca9b1-60d1-4db8-a914-f2ca1ff27c40`. Owner, Contributor and Storage
Account Contributor include `listkeys/action` and so grant full data access through the keys.

## 9. Defender for Storage alert types

From [Alerts for Azure Storage](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage).
In the Activity Log they arrive in the Security category as `Microsoft.Security/locations/alerts/activate/action`
(the shape entraprint already reads for Defender for Key Vault). Most `Storage.Blob_*` types have a
`Storage.Files_*` twin. Per-alert property keys are **[unconfirmed]**.

| Alert type | Name | Severity | Tactic |
|---|---|---|---|
| `Storage.Blob_SuspiciousApp` | Access from a suspicious application | High/Medium | Initial Access |
| `Storage.Blob_SuspiciousIp`, `Storage.Files_SuspiciousIp` | Access from a suspicious IP address | High/Medium/Low | Pre Attack |
| `Storage.Blob_PhishingContent`, `Storage.Files_PhishingContent` | Phishing content hosted on a storage account | High | Collection |
| `Storage.Blob_OpenACL` | Container access level changed to allow unauthenticated public access | Medium | Collection |
| `Storage.Blob_TorAnomaly`, `Storage.Files_TorAnomaly` | Authenticated access from a Tor exit node | High/Medium | Initial Access |
| `Storage.Blob_GeoAnomaly`, `Storage.Files_GeoAnomaly` | Access from an unusual location | Informational | Initial Access |
| `Storage.Blob_AnonymousAccessAnomaly` | Unusual unauthenticated access to a container | Informational | Initial Access |
| `Storage.Blob_MalwareHashReputation`, `Storage.Files_MalwareHashReputation` | Potential malware uploaded | High | Lateral Movement |
| `Storage.Blob_OpenContainersScanning.SuccessfulDiscovery` / `.FailedAttempt` | Public containers discovered / scanned | High/Medium/Low | Collection |
| `Storage.Blob_AccessInspectionAnomaly`, `Storage.Files_AccessInspectionAnomaly` | Unusual access inspection | Informational | Discovery |
| `Storage.Blob_DataExfiltration.AmountOfDataAnomaly` / `.NumberOfBlobsAnomaly`; `Storage.Files_DataExfiltration.AmountOfDataAnomaly` / `.NumberOfFilesAnomaly` | Unusual amount of data extracted | High/Low | Exfiltration |
| `Storage.Blob_ApplicationAnomaly`, `Storage.Files_ApplicationAnomaly` | Unusual application accessed a storage account | Informational | Execution |
| `Storage.Blob_DataExplorationAnomaly`, `Storage.Files_DataExplorationAnomaly` | Unusual data exploration | Informational | Execution |
| `Storage.Blob_DeletionAnomaly`, `Storage.Files_DeletionAnomaly` | Unusual deletion | Informational | Exfiltration |
| `Storage.Blob_AccountSas.InternalSasUsedExternally`, `.UnusualOperationFromExternalIp`, `.UnusualExternalAccess` (and Files) | Suspicious external SAS use | Informational | Exfiltration / Resource Development / Impact |
| `Storage.Blob_AM.MalwareFound`, `Storage.File_AM.MalwareFound` | Malicious blob / file uploaded (malware scanning) | High | Lateral Movement |
| `Storage.Blob_MalwareDownload` | Malicious blob was downloaded | High (Low for EICAR) | Lateral Movement |
| `Storage.AccountKey_PubliclyLeaked` | Suspected exposure of account key in a distributed client application | High | Credential Access |
| `*.Sensitive` variants (`AnonymousAccessAnomaly`, `DataExfiltration.*`, `SuspiciousApp`, `SuspiciousIp`, `TorAnomaly`, `GeoAnomaly`, `OpenACL`) | Same, on accounts with sensitive data | mostly High | as above |

Malware scan verdicts are also published as Event Grid events (`Microsoft.Security.MalwareScanningResult`,
`data.scanResultType` `Malicious` / `No threats found` / `Not Scanned`), which are **not** in the
`records` envelope ([configure malware scanning](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-storage-configure-malware-scan)).

---

## 10. Constructed data-plane examples (one per identity shape)

Each record below is the inner record of `records[]`.

### 10.1 OAuth (Microsoft Entra ID user) — `GetBlob`

> Constructed from Microsoft's documented schema, not captured. The identity block follows the OAuth
> fragment in the [reference](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference).

```json
{
  "time": "2026-12-26T11:02:14.4410021Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageRead",
  "operationName": "GetBlob",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 200,
  "statusText": "Success",
  "durationMs": 22,
  "callerIpAddress": "192.0.2.17:50122",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000101",
  "location": "australiaeast",
  "protocol": "HTTPS",
  "uri": "https://stprodaudit01.blob.core.windows.net/reports/monthly-summary.csv",
  "identity": {
    "type": "OAuth",
    "tokenHash": "8f3a1c0e5b6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f",
    "authorization": [
      {
        "action": "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
        "denyAssignmentId": "",
        "principals": [{ "id": "aaaa0000-1111-2222-3333-444455556666", "type": "User" }],
        "reason": "Policy",
        "result": "Granted",
        "roleAssignmentId": "bbbb0000-1111-2222-3333-444455556666",
        "roleDefinitionId": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
        "type": "RBAC"
      }
    ],
    "requester": {
      "appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "audience": "https://storage.azure.com/",
      "objectId": "aaaa0000-1111-2222-3333-444455556666",
      "tenantId": "cccc0000-1111-2222-3333-444455556666",
      "tokenIssuer": "https://sts.windows.net/cccc0000-1111-2222-3333-444455556666/",
      "upn": "analyst01@contoso.example"
    }
  },
  "properties": {
    "accountName": "stprodaudit01",
    "userAgentHeader": "azsdk-python-storage-blob/12.24.0 Python/3.12.4 (Linux)",
    "clientRequestId": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    "etag": "\"0x8DD2A6F1C3B4E50\"",
    "serverLatencyMs": 15,
    "serviceType": "blob",
    "operationCount": 0,
    "requestHeaderSize": 1820,
    "requestBodySize": 0,
    "responseHeaderSize": 330,
    "responseBodySize": 18432,
    "contentLengthHeader": 0,
    "tlsVersion": "TLS 1.2",
    "accessTier": "Hot",
    "metricResponseType": "Success",
    "objectKey": "/stprodaudit01/reports/monthly-summary.csv"
  }
}
```

### 10.2 OAuth via managed identity with `delegatedResource` (Defender malware scanner) — `SetBlobTags`

> Constructed from Microsoft's documented schema, not captured. The scanner's UA and app id are
> unconfirmed; no `upn` because the caller is a managed identity.

```json
{
  "time": "2026-12-26T10:16:12.0021100Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageWrite",
  "operationName": "SetBlobTags",
  "operationVersion": "2021-12-02",
  "schemaVersion": "1.0",
  "statusCode": 204,
  "statusText": "Success",
  "durationMs": 9,
  "callerIpAddress": "10.20.0.5:443",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000102",
  "identity": {
    "type": "OAuth",
    "tokenHash": "1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a",
    "authorization": [
      {
        "action": "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/write",
        "principals": [{ "id": "eeee0000-1111-2222-3333-444455556666", "type": "ServicePrincipal" }],
        "reason": "Policy",
        "result": "Granted",
        "roleAssignmentId": "ffff0000-1111-2222-3333-444455556666",
        "roleDefinitionId": "1e7ca9b1-60d1-4db8-a914-f2ca1ff27c40",
        "type": "RBAC"
      }
    ],
    "requester": {
      "appId": "99990000-1111-2222-3333-444455556666",
      "audience": "https://storage.azure.com",
      "objectId": "eeee0000-1111-2222-3333-444455556666",
      "tenantId": "cccc0000-1111-2222-3333-444455556666",
      "tokenIssuer": "https://sts.windows.net/cccc0000-1111-2222-3333-444455556666/"
    },
    "delegatedResource": {
      "tenantId": "cccc0000-1111-2222-3333-444455556666",
      "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Security/dataScanners/StorageDataScanner",
      "objectId": "eeee0000-1111-2222-3333-444455556666"
    }
  },
  "properties": {
    "accountName": "stprodaudit01",
    "userAgentHeader": "azsdk-net-Storage.Blobs/12.19.1 (.NET 8.0; Linux)",
    "serviceType": "blob",
    "serverLatencyMs": 6,
    "requestHeaderSize": 1700,
    "requestBodySize": 210,
    "responseHeaderSize": 250,
    "responseBodySize": 0,
    "tlsVersion": "TLS 1.2",
    "metricResponseType": "Success",
    "objectKey": "/stprodaudit01/reports/new-report.csv"
  }
}
```

### 10.3 AccountKey with `tokenHash` — `ListBlobs`

> Constructed from Microsoft's documented schema, not captured (the captured `PutBlob` AccountKey sample
> has no `tokenHash`).

```json
{
  "time": "2026-12-26T12:40:03.5500000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageRead",
  "operationName": "ListBlobs",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 200,
  "statusText": "Success",
  "durationMs": 41,
  "callerIpAddress": "203.0.113.77:61002",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000103",
  "protocol": "HTTPS",
  "uri": "https://stprodaudit01.blob.core.windows.net/reports?restype=container&comp=list",
  "identity": {
    "type": "AccountKey",
    "tokenHash": "key1(0F2A6B4C8D1E3F5A7B9C0D2E4F6A8B0C1D3E5F7A9B0C2D4E6F8A0B1C3D5E7F9A)"
  },
  "properties": {
    "accountName": "stprodaudit01",
    "requestUrl": "https://stprodaudit01.blob.core.windows.net/reports?restype=container&comp=list",
    "userAgentHeader": "AzCopy/10.27.1 azsdk-go-azblob/v1.4.0 (go1.22.5; linux)",
    "serviceType": "blob",
    "serverLatencyMs": 33,
    "requestHeaderSize": 600,
    "requestBodySize": 0,
    "responseHeaderSize": 300,
    "responseBodySize": 52144,
    "tlsVersion": "TLS 1.2",
    "metricResponseType": "Success",
    "objectKey": "/stprodaudit01/reports"
  }
}
```

### 10.4 Service SAS with `SasSignature` — `GetBlob` ranged read

> Constructed from Microsoft's documented schema, not captured.

```json
{
  "time": "2026-12-26T13:05:44.1200000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageRead",
  "operationName": "GetBlob",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 206,
  "statusText": "Success",
  "durationMs": 120,
  "callerIpAddress": "198.51.100.200:40112",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000104",
  "protocol": "HTTPS",
  "uri": "https://stprodaudit01.blob.core.windows.net/exports/db.bak?sv=2023-11-03&sr=b&sp=r&se=2027-01-31T00:00:00Z&sig=REDACTED",
  "identity": {
    "type": "SAS",
    "tokenHash": "key2(7E1D3C5B9A0F2E4D6C8B0A1F3E5D7C9B2A4F6E8D0C1B3A5F7E9D2C4B6A8F0E1D),SasSignature(5C7E9A1B3D5F7092B4D6F8A0C2E4B6D8F0A2C4E6B8D0F2A4C6E8B0D2F4A6C8E0)"
  },
  "properties": {
    "accountName": "stprodaudit01",
    "url": "https://stprodaudit01.blob.core.windows.net/exports/db.bak",
    "userAgentHeader": "curl/8.5.0",
    "serviceType": "blob",
    "serverLatencyMs": 98,
    "requestHeaderSize": 420,
    "requestBodySize": 0,
    "responseHeaderSize": 380,
    "responseBodySize": 4194304,
    "downloadRange": "bytes=0-4194303",
    "tlsVersion": "TLS 1.3",
    "accessTier": "Cool",
    "metricResponseType": "Success",
    "objectKey": "/stprodaudit01/exports/db.bak"
  }
}
```

### 10.5 User delegation SAS — `GetUserDelegationKey` then a delegation-SAS `GetBlob`

> Constructed from Microsoft's documented schema, not captured. Whether the second record's
> `identity.type` is `SAS` or `DelegationSas` is unconfirmed; the `skoid` in `uri` names the delegating
> principal, and the `tokenHash` is expected to have no `keyN(...)` part (unconfirmed).

```json
{
  "time": "2026-12-26T14:00:01.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageRead",
  "operationName": "GetUserDelegationKey",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 200,
  "statusText": "Success",
  "durationMs": 14,
  "callerIpAddress": "192.0.2.17:50190",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000105",
  "uri": "https://stprodaudit01.blob.core.windows.net/?restype=service&comp=userdelegationkey",
  "identity": {
    "type": "OAuth",
    "tokenHash": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "authorization": [
      {
        "action": "Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action",
        "principals": [{ "id": "aaaa0000-1111-2222-3333-444455556666", "type": "User" }],
        "reason": "Policy",
        "result": "Granted",
        "roleAssignmentId": "bbbb1111-1111-2222-3333-444455556666",
        "roleDefinitionId": "db58b8e5-c6ad-4a2a-8342-4190687cbf4a",
        "type": "RBAC"
      }
    ],
    "requester": {
      "appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "audience": "https://storage.azure.com/",
      "objectId": "aaaa0000-1111-2222-3333-444455556666",
      "tenantId": "cccc0000-1111-2222-3333-444455556666",
      "tokenIssuer": "https://sts.windows.net/cccc0000-1111-2222-3333-444455556666/",
      "upn": "analyst01@contoso.example"
    }
  },
  "properties": {
    "accountName": "stprodaudit01",
    "userAgentHeader": "azsdk-python-storage-blob/12.24.0 Python/3.12.4 (Linux)",
    "serviceType": "blob",
    "requestBodySize": 120,
    "responseBodySize": 610,
    "tlsVersion": "TLS 1.2",
    "metricResponseType": "Success",
    "objectKey": "/stprodaudit01"
  }
}
```

```json
{
  "time": "2026-12-26T14:03:27.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageRead",
  "operationName": "GetBlob",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 200,
  "statusText": "Success",
  "durationMs": 19,
  "callerIpAddress": "203.0.113.140:55001",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000106",
  "uri": "https://stprodaudit01.blob.core.windows.net/reports/monthly-summary.csv?sv=2023-11-03&sr=b&sp=r&skoid=aaaa0000-1111-2222-3333-444455556666&sktid=cccc0000-1111-2222-3333-444455556666&skt=2026-12-26T14:00:00Z&ske=2026-12-27T14:00:00Z&sks=b&skv=2023-11-03&se=2026-12-27T14:00:00Z&sig=REDACTED",
  "identity": {
    "type": "SAS",
    "tokenHash": "SasSignature(3E5A7C9B1D3F5072A4C6E8B0D2F4A6C8E0B2D4F6A8C0E2B4D6F8A0C2E4B6D8F0)"
  },
  "properties": {
    "accountName": "stprodaudit01",
    "userAgentHeader": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "serviceType": "blob",
    "responseBodySize": 18432,
    "tlsVersion": "TLS 1.2",
    "metricResponseType": "Success",
    "objectKey": "/stprodaudit01/reports/monthly-summary.csv"
  }
}
```

### 10.6 Anonymous — `ListBlobs` success and a failed blob probe

> Constructed from Microsoft's documented schema, not captured. The 404 probe is logged only in some
> cases (anonymous failures are mostly not logged).

```json
{
  "time": "2026-12-26T15:11:09.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-web/providers/Microsoft.Storage/storageAccounts/stpublicweb01/blobServices/default",
  "category": "StorageRead",
  "operationName": "ListBlobs",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 200,
  "statusText": "AnonymousSuccess",
  "durationMs": 12,
  "callerIpAddress": "198.51.100.9:61414",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000107",
  "uri": "https://stpublicweb01.blob.core.windows.net/backup?restype=container&comp=list",
  "identity": { "type": "Anonymous" },
  "properties": {
    "accountName": "stpublicweb01",
    "userAgentHeader": "python-requests/2.32.3",
    "serviceType": "blob",
    "responseBodySize": 9120,
    "tlsVersion": "TLS 1.2",
    "metricResponseType": "Success",
    "objectKey": "/stpublicweb01/backup"
  }
}
```

```json
{
  "time": "2026-12-26T15:11:10.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-web/providers/Microsoft.Storage/storageAccounts/stpublicweb01/blobServices/default",
  "category": "StorageRead",
  "operationName": "GetBlob",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 404,
  "statusText": "BlobNotFound",
  "durationMs": 3,
  "callerIpAddress": "198.51.100.9:61415",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000108",
  "identity": { "type": "Anonymous" },
  "properties": {
    "accountName": "stpublicweb01",
    "userAgentHeader": "python-requests/2.32.3",
    "serviceType": "blob",
    "responseBodySize": 215,
    "metricResponseType": "ClientOtherError",
    "objectKey": "/stpublicweb01/backup/passwords.txt"
  }
}
```

### 10.7 Kerberos (Azure Files over SMB) — `Read`

> Constructed from Microsoft's documented schema, not captured.

```json
{
  "time": "2026-12-26T09:30:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-files/providers/Microsoft.Storage/storageAccounts/stfiles01/fileServices/default",
  "category": "StorageRead",
  "operationName": "Read",
  "operationVersion": "2019-07-07",
  "schemaVersion": "1.0",
  "statusCode": 0,
  "statusText": "Success",
  "durationMs": 2,
  "callerIpAddress": "10.1.2.3:49832",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000109",
  "protocol": "SMB",
  "identity": {
    "type": "Kerberos",
    "requester": {
      "smbPrimarySID": "S-1-5-21-1111111111-2222222222-3333333333-1104"
    }
  },
  "properties": {
    "accountName": "stfiles01",
    "serviceType": "file",
    "smbSessionID": "0x2C000000000001",
    "smbTreeConnectID": "0x5",
    "smbFileId": "0x900000000001",
    "smbCommandMajor": "0x8",
    "smbCreditsConsumed": "0x1",
    "responseBodySize": 65536,
    "metricResponseType": "Success",
    "objectKey": "/stfiles01/finance/q4/ledger.xlsx"
  }
}
```

### 10.8 OAuth denied — `AuthorizationPermissionMismatch`

> Constructed from Microsoft's documented schema, not captured.

```json
{
  "time": "2026-12-26T16:20:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageRead",
  "operationName": "ListContainers",
  "operationVersion": "2023-11-03",
  "schemaVersion": "1.0",
  "statusCode": 403,
  "statusText": "AuthorizationPermissionMismatch",
  "durationMs": 4,
  "callerIpAddress": "203.0.113.25:54300",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000110",
  "identity": {
    "type": "OAuth",
    "authorization": [
      {
        "action": "Microsoft.Storage/storageAccounts/blobServices/containers/read",
        "principals": [{ "id": "12340000-1111-2222-3333-444455556666", "type": "ServicePrincipal" }],
        "reason": "NoApplicablePolicy",
        "result": "Denied",
        "type": "RBAC"
      }
    ],
    "requester": {
      "appId": "56780000-1111-2222-3333-444455556666",
      "audience": "https://storage.azure.com/",
      "objectId": "12340000-1111-2222-3333-444455556666",
      "tenantId": "cccc0000-1111-2222-3333-444455556666"
    }
  },
  "properties": {
    "accountName": "stprodaudit01",
    "userAgentHeader": "azsdk-go-azblob/v1.4.0 (go1.22.5; linux)",
    "serviceType": "blob",
    "metricResponseType": "AuthorizationError",
    "objectKey": "/stprodaudit01"
  }
}
```

### 10.9 Microsoft internal — object replication `GetBlob` 416

> Constructed from Microsoft's documented schema and the UA Microsoft support quotes, not captured.

```json
{
  "time": "2026-12-26T17:00:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "category": "StorageRead",
  "operationName": "GetBlob",
  "operationVersion": "2021-08-06",
  "schemaVersion": "1.0",
  "statusCode": 416,
  "statusText": "InvalidRange",
  "durationMs": 3,
  "callerIpAddress": "20.150.0.10:443",
  "correlationId": "4a0c1e2f-801e-0042-1234-abcdef000111",
  "identity": { "type": "OAuth" },
  "properties": {
    "accountName": "stprodaudit01",
    "userAgentHeader": "xAzure/1.0 AzureStorage/1.0 ObjectReplication/0.1",
    "serviceType": "blob",
    "metricResponseType": "ClientOtherError",
    "objectKey": "/stprodaudit01/$blobchangefeed/log/00/2026/12/26/1700/00000.avro"
  }
}
```

---

## 11. Constructed Activity Log examples (Microsoft.Storage)

All records below are **constructed from Microsoft's documented schema, not captured**
([Activity log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema)).
`requestbody`/`responseBody` are JSON-encoded strings. Only the identity claims that matter are shown.

### 11.1 `listkeys/action`

```json
{
  "time": "2026-12-26T09:58:01.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION",
  "category": "Administrative",
  "resultType": "Start",
  "resultSignature": "Started.",
  "durationMs": 0,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000201",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
      "action": "Microsoft.Storage/storageAccounts/listKeys/action",
      "evidence": {
        "role": "Contributor",
        "roleAssignmentId": "77770000-1111-2222-3333-444455556666",
        "roleDefinitionId": "b24988ac-6180-42a0-ab88-20f7382dd24c",
        "principalId": "aaaa0000-1111-2222-3333-444455556666",
        "principalType": "User"
      }
    },
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "analyst01@contoso.example",
      "appid": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "entity": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
    "message": "Microsoft.Storage/storageAccounts/listKeys/action"
  }
}
```

### 11.2 `regeneratekey/action`

```json
{
  "time": "2026-12-26T10:05:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/REGENERATEKEY/ACTION",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 640,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000202",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"keyName\":\"key1\"}"
  }
}
```

### 11.3 `listAccountSas/action`

```json
{
  "time": "2026-12-26T10:07:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTACCOUNTSAS/ACTION",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 120,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000203",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"signedServices\":\"b\",\"signedResourceTypes\":\"sco\",\"signedPermission\":\"rl\",\"signedExpiry\":\"2027-12-31T00:00:00Z\"}"
  }
}
```

### 11.4 `write` — public blob access and Shared Key enabled

```json
{
  "time": "2026-12-26T10:10:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 1810,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000204",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"allowBlobPublicAccess\":true,\"allowSharedKeyAccess\":true,\"publicNetworkAccess\":\"Enabled\",\"networkAcls\":{\"defaultAction\":\"Allow\",\"bypass\":\"AzureServices\",\"ipRules\":[]}}}",
    "responseBody": "{\"properties\":{\"allowBlobPublicAccess\":true,\"allowSharedKeyAccess\":true,\"allowCrossTenantReplication\":false,\"minimumTlsVersion\":\"TLS1_2\",\"publicNetworkAccess\":\"Enabled\"}}"
  }
}
```

### 11.5 `write` — customer-managed key moved to another vault

```json
{
  "time": "2026-12-26T10:12:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 2200,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000205",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"encryption\":{\"keySource\":\"Microsoft.Keyvault\",\"keyvaultproperties\":{\"keyvaulturi\":\"https://kv-new-01.vault.azure.net\",\"keyname\":\"storage-cmk\"}}}}"
  }
}
```

### 11.6 `blobServices/write` — soft delete and versioning disabled

```json
{
  "time": "2026-12-26T10:14:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/BLOBSERVICES/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 410,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000206",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"deleteRetentionPolicy\":{\"enabled\":false},\"containerDeleteRetentionPolicy\":{\"enabled\":false},\"isVersioningEnabled\":false,\"changeFeed\":{\"enabled\":false}}}"
  }
}
```

### 11.7 `blobServices/containers/write` — container made public

```json
{
  "time": "2026-12-26T10:16:30.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default/containers/reports",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/BLOBSERVICES/CONTAINERS/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 300,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000207",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"publicAccess\":\"Container\"}}"
  }
}
```

### 11.8 `blobServices/containers/immutabilityPolicies/delete`

```json
{
  "time": "2026-12-26T10:18:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default/containers/reports/immutabilityPolicies/default",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/BLOBSERVICES/CONTAINERS/IMMUTABILITYPOLICIES/DELETE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 260,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000208",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": { "eventCategory": "Administrative", "statusCode": "OK" }
}
```

### 11.9 `objectReplicationPolicies/write` — destination in another tenant

```json
{
  "time": "2026-12-26T10:20:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/objectReplicationPolicies/default",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/OBJECTREPLICATIONPOLICIES/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 520,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000209",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"sourceAccount\":\"stprodaudit01\",\"destinationAccount\":\"/subscriptions/99999999-9999-9999-9999-999999999999/resourceGroups/rg-x/providers/Microsoft.Storage/storageAccounts/stexternal99\",\"rules\":[{\"sourceContainer\":\"reports\",\"destinationContainer\":\"drop\"}]}}"
  }
}
```

### 11.10 `managementPolicies/write` — delete after one day

```json
{
  "time": "2026-12-26T10:22:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/managementPolicies/default",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/MANAGEMENTPOLICIES/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 330,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000210",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"policy\":{\"rules\":[{\"name\":\"purge\",\"enabled\":true,\"type\":\"Lifecycle\",\"definition\":{\"filters\":{\"blobTypes\":[\"blockBlob\"]},\"actions\":{\"baseBlob\":{\"delete\":{\"daysAfterModificationGreaterThan\":1}}}}}]}}}"
  }
}
```

### 11.11 `encryptionScopes/write`

```json
{
  "time": "2026-12-26T10:24:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/encryptionScopes/scope1",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/ENCRYPTIONSCOPES/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 700,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000211",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"source\":\"Microsoft.KeyVault\",\"keyVaultProperties\":{\"keyUri\":\"https://kv-new-01.vault.azure.net/keys/storage-cmk\"}}}"
  }
}
```

### 11.12 `localusers/write` — SFTP local user

```json
{
  "time": "2026-12-26T10:26:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/localUsers/drop1",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/LOCALUSERS/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 280,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000212",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "OK",
    "requestbody": "{\"properties\":{\"hasSshPassword\":true,\"hasSshKey\":false,\"permissionScopes\":[{\"permissions\":\"rwdlc\",\"service\":\"blob\",\"resourceName\":\"reports\"}]}}"
  }
}
```

### 11.13 Diagnostic setting deleted on `blobServices/default`

> Operation casing and resource id shape are unconfirmed.

```json
{
  "time": "2026-12-26T10:28:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default/providers/microsoft.insights/diagnosticSettings/to-eventhub",
  "operationName": "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 150,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000213",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": { "eventCategory": "Administrative", "statusCode": "OK" }
}
```

### 11.14 Role assignment — Storage Blob Data Reader at account scope

```json
{
  "time": "2026-12-26T10:30:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01/providers/Microsoft.Authorization/roleAssignments/88880000-1111-2222-3333-444455556666",
  "operationName": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.Created",
  "durationMs": 900,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000214",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": {
    "eventCategory": "Administrative",
    "statusCode": "Created",
    "requestbody": "{\"Id\":\"88880000-1111-2222-3333-444455556666\",\"Properties\":{\"PrincipalId\":\"12340000-1111-2222-3333-444455556666\",\"PrincipalType\":\"ServicePrincipal\",\"RoleDefinitionId\":\"/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1\",\"Scope\":\"/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01\"}}"
  }
}
```

### 11.15 `delete` — storage account deleted

```json
{
  "time": "2026-12-26T10:40:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Storage/storageAccounts/stprodaudit01",
  "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.OK",
  "durationMs": 3100,
  "callerIpAddress": "203.0.113.25",
  "correlationId": "5b1d2e3f-0000-4000-8000-000000000215",
  "identity": {
    "claims": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "aaaa0000-1111-2222-3333-444455556666"
    }
  },
  "level": "Informational",
  "properties": { "eventCategory": "Administrative", "statusCode": "OK" }
}
```

### 11.16 Defender for Storage alert (Activity Log Security)

> Constructed from the documented Activity Log alert shape
> ([alerts schemas](https://learn.microsoft.com/azure/defender-for-cloud/alerts-schemas)), not captured.
> `attackedResourceType` "Storage" and the caller keys are unconfirmed.

```json
{
  "time": "2026-12-26T10:45:00.0000000Z",
  "resourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/Microsoft.Security/locations/australiaeast/alerts/2517000000000000000_0a1b2c3d-1111-2222-3333-444455556666",
  "operationName": "Microsoft.Security/locations/alerts/activate/action",
  "category": "Security",
  "resultType": "Active",
  "resultSignature": "",
  "resultDescription": "A storage account key was used from many IP addresses in different countries.",
  "durationMs": 0,
  "callerIpAddress": "",
  "correlationId": "2517000000000000000_0a1b2c3d-1111-2222-3333-444455556666",
  "identity": {},
  "level": "Informational",
  "properties": {
    "eventCategory": "Security",
    "eventName": "Suspected exposure of account key in a distributed client-side application",
    "operationId": "2517000000000000000_0a1b2c3d-1111-2222-3333-444455556666",
    "severity": "High",
    "intent": "[\"CredentialAccess\"]",
    "compromisedEntity": "stprodaudit01",
    "remediationSteps": "[\"Regenerate the account key and review the clients that use it.\"]",
    "attackedResourceType": "Storage"
  }
}
```

## How to use this reference

- Parse leniently: every field except `time`, `resourceId`, `category` and `operationName` may be absent.
- Build the credential identity in this order: `requester.objectId` (OAuth) → `requester.smbPrimarySID`
  (Kerberos) → SAS signature hash → key slot (`key1`/`key2`) → `identity.type` + account (when
  `tokenHash` is absent, as in the captured samples) → client IP (Anonymous).
- Classify operations with §6, outcomes with `statusCode` and `metricResponseType`, and suppress the
  internal callers in §4 before scoring.
