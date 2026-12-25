# Azure Key Vault — Attacks, Behaviours and Patterns to Monitor

Monitor three layers: **vault configuration changes, access to secrets/keys/certificates, and the identity making the request**. Correlating these layers gives stronger detections than alerting on individual operations.

The operation names below are common Key Vault audit names. Confirm their exact spelling and field mappings against your collected events.

## Attack and behaviour catalogue

| Attack / behaviour | Patterns to monitor | Primary detection sources | Priority |
|---|---|---|---|
| Stolen credentials used to access a vault | Successful secret/key access by an identity from a new IP, country, network, or client application; especially following suspicious sign-ins | Key Vault `AuditEvent` + Entra `SignInLogs`, `ServicePrincipalSignInLogs` | Critical |
| Compromised managed identity | Managed identity accesses a vault or object it has never used; unexpected source network; increased reads after compromise of its VM, Function or App Service | Key Vault `AuditEvent` + `ManagedIdentitySignInLogs` + workload telemetry | Critical |
| Secret enumeration | Bursts of `SecretList` or `SecretListVersions`; enumeration across multiple vaults; listing followed by reads | Key Vault `AuditEvent` | High |
| Bulk secret extraction | Many successful `SecretGet` requests against distinct secret names or versions within a short period; unusually high breadth for the identity | Key Vault `AuditEvent` | Critical |
| Targeted credential theft | First-time or unusual access to a sensitive secret, such as a production database password, application credential, or signing credential—even a single successful read | Key Vault `AuditEvent` + secret criticality inventory | Critical |
| Low-and-slow extraction | Small numbers of reads spread over hours/days, but increasing distinct secret coverage; access outside the identity’s normal object set | Key Vault `AuditEvent` + historical baseline | High |
| Cross-vault discovery and extraction | One principal lists or reads secrets across several vaults, subscriptions, or resource groups in an unusual sequence | Key Vault `AuditEvent` + Azure Activity Log | High |
| Access probing / permission discovery | Repeated denied list/get operations; attempts against many object names; denial followed by success for the same identity/object | Key Vault `AuditEvent` | High |
| Network restriction probing | Requests denied by firewall rules from unfamiliar addresses; changes in source IP followed by successful access | Key Vault `AuditEvent` | Medium–High |
| Privilege escalation through Azure RBAC | New or changed role assignments granting secret/key access, especially to the actor itself or a recently created principal; subsequent data access | Azure Activity Log + Key Vault `AuditEvent` | Critical |
| Abuse of vault access policies | Access policy grants `get`, `list`, `decrypt`, `sign`, `backup`, `restore`, `delete` or `purge`; newly authorised principal immediately uses those permissions | Azure Activity Log + Key Vault `AuditEvent` | Critical |
| Access-control model changed | `enableRbacAuthorization` changes; subsequent access-policy modifications or unexpected access. Evaluate the effective permissions after the change | Azure Activity Log + configuration snapshots | Critical |
| Public exposure / network controls weakened | Public network access enabled; firewall default changed to Allow; broad IP rules added; virtual-network restrictions removed; bypass settings changed | Azure Activity Log + configuration snapshots | High |
| Unauthorised private endpoint changes | Unexpected private endpoint connection approved, added, or removed; changes linked to an unrecognised network/subscription | Azure Activity Log + network inventory | High |
| Logging disabled or redirected | Diagnostic setting deleted/modified; `AuditEvent` collection disabled; destination changed; unexpected silence while workload activity continues | Azure Activity Log + ingestion health monitoring | Critical |
| Secret tampering / credential substitution | Unexpected `SecretSet` or `SecretUpdate`; new version created by an unusual identity; application reads the new version soon afterwards | Key Vault `AuditEvent` + application logs | Critical |
| Secret availability disrupted | Secret disabled, expired, deleted, or changed so applications cannot authenticate; failures rise after the modification | Key Vault `AuditEvent` + application telemetry | High |
| Cryptographic key misuse | Unexpected `KeyDecrypt`, `KeyUnwrap` or `KeySign`; sudden volume increase; unfamiliar caller using a high-value key | Key Vault `AuditEvent` + application telemetry | Critical |
| Signing service abuse | Signing requests from identities that normally only manage keys; signing outside release windows; signing volume inconsistent with the legitimate workload | Key Vault `AuditEvent` + CI/CD or signing-service logs | Critical |
| Key replacement or tampering | Unexpected `KeyCreate`, `KeyImport`, `KeyUpdate`, rotation, or new key versions; applications begin using the changed key | Key Vault `AuditEvent` + key inventory | Critical |
| Backup / restore abuse | Unexpected `SecretBackup`, `KeyBackup`, `CertificateBackup`, or corresponding restore operations; unusual identity or destination vault | Key Vault `AuditEvent` | High |
| Certificate or private-key theft | Unexpected certificate-related secret reads; access to the backing secret of an exportable certificate; backup activity outside approved processes | Key Vault `AuditEvent` + certificate inventory | Critical |
| Certificate substitution | Unexpected certificate import/create/update, issuer changes, or policy changes; new certificate subsequently used by an application | Key Vault `AuditEvent` + certificate/application inventory | High |
| Destructive deletion | `SecretDelete`, `KeyDelete`, `CertificateDelete`, or vault deletion; multiple objects deleted rapidly; destructive action by a non-maintenance identity | Key Vault `AuditEvent` + Azure Activity Log | Critical |
| Permanent destruction / purge attempts | Any unexpected object/vault purge attempt, successful or denied; delete followed by purge | Key Vault `AuditEvent` + Azure Activity Log | Critical |
| Recovery-control changes | Changes to soft-delete retention or purge-protection configuration where permitted; newly created production vaults without required protection | Azure Activity Log + Azure Policy/configuration inventory | High |
| Persistence through identity credentials | Credential or federated identity credential added to an application/service principal with vault access; new credential then used to read secrets | Entra `AuditLogs` + Azure Activity Log where applicable + sign-in logs + Key Vault `AuditEvent` | Critical |
| New identity granted vault access | Service principal or managed identity created, granted access, then used for secret reads within a short period | Entra `AuditLogs` + Azure Activity Log + Key Vault `AuditEvent` | Critical |
| Secret used for lateral movement | Secret read followed by authentication to a database, storage account, application, or another subscription from an unusual source | Key Vault `AuditEvent` + destination authentication logs | Critical |
| Request flooding / resource exhaustion | Sharp rise in requests, throttling, latency, or failures; one caller dominating usage; legitimate application failures coincide | Key Vault audit logs + Azure Monitor metrics | High |
| Automation or tooling changes | New user agent/client information, regular request cadence, rapid list→get sequences, systematic object-name probing | Key Vault `AuditEvent`, where client information is available | Medium–High |

## Important interpretation points

- **`KeyGet` does not export private key material.** Investigate misuse of cryptographic operations such as decrypt, unwrap and sign separately.
- **Certificate retrieval is not always private-key theft.** Access to the certificate’s backing secret is more significant when its private key is exportable.
- **Backup blobs are protected**, so a backup operation is suspicious movement of protected material, not proof of plaintext extraction.
- **Purge protection cannot be disabled once enabled.** Monitor purge attempts and vaults created without it.
- **Entra `AuditLogs` do not capture all vault configuration changes.** Azure Activity Log is essential for Azure RBAC, vault configuration, networking and diagnostic settings.

## Sources to collect in Splunk

| Source | What it provides |
|---|---|
| Key Vault diagnostic category `AuditEvent` | Data-plane requests: caller, operation, object URI, outcome, source IP and request metadata |
| Azure Activity Log | Vault/resource writes and deletes, role assignments, access-policy changes, networking and diagnostic-setting changes |
| Entra `AuditLogs` | Application/service-principal changes and identity persistence |
| Entra `SignInLogs` | Interactive user sign-in context |
| Entra `NonInteractiveUserSignInLogs` | Non-interactive user authentication context |
| Entra `ServicePrincipalSignInLogs` | Application authentication context |
| Entra `ManagedIdentitySignInLogs` | Managed identity authentication context |
| Microsoft Defender for Key Vault alerts | Additional suspicious-access and threat detections, where enabled |
| Azure Monitor metrics | Request volume, failures, throttling, availability and latency |
| Vault/object/role inventory | Criticality, approved callers, permissions, network configuration, certificate exportability and expected usage |

With diagnostic logs routed through Event Hub, preserve the original JSON. Key Vault resource logs can appear as **`AZKVAuditLogs`** in resource-specific Log Analytics storage or **`AzureDiagnostics`** in legacy mode; those table names are not Event Hub categories.

## Detection measures and initial thresholds

| Measure | Example starting condition |
|---|---|
| Distinct secrets read | ≥20 distinct secret names in 5 minutes by one principal; tune to workload |
| Enumeration followed by extraction | List operation followed by reads of ≥10 distinct secrets in 10 minutes |
| Permission grant followed by use | New role/access-policy grant followed by secret read, backup, decrypt or sign within 30 minutes |
| Denied then successful access | ≥5 denied requests followed by success against the same vault/object in 15 minutes |
| First-time sensitive access | Principal reads a critical secret it has not accessed during the previous 30 days |
| Cross-vault access breadth | Principal accesses ≥3 vaults in 15 minutes outside its approved inventory |
| Read-volume anomaly | Request volume exceeds the principal’s normal range; combine with distinct-object count |
| Destructive activity | Any unapproved purge; rapid deletion of multiple objects |
| Configuration change followed by access | Network or authorisation change followed by access from a new principal/IP |
| Telemetry loss | No audit events despite expected application activity, especially after diagnostic-setting changes |

Treat these thresholds as starting points. Secret synchronisation tools, deployment pipelines, rotation jobs and application restarts can legitimately generate bursts.

## Recommended implementation priority

Start with:

1. Privilege grant → secret read.
2. Bulk secret extraction.
3. First-time critical-secret access.
4. Logging disabled.
5. Delete/purge activity.

Correlate primarily by **tenant + principal object ID + vault/resource ID + time**. IP alone is weak because workloads may share NAT or proxy egress.
