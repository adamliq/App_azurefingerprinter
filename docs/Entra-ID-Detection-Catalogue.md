# Microsoft Entra ID detection catalogue for Splunk

**120 scenarios** covering directory changes, user sign-ins and workload authentication. The first 100 are grouped by primary telemetry. The remaining 20 combine sources. These are detection hypotheses to validate against tenant data.

## Source index

| Prefix | Event Hub category | Log Analytics table | Coverage | Count |
|---|---|---|---|---:|
| AUD | `AuditLogs` | `AuditLogs` | Directory and policy changes | 70 |
| SIN | `SignInLogs` | `SigninLogs` | Interactive user sign-ins | 20 |
| SPI | `ServicePrincipalSignInLogs` | `AADServicePrincipalSignInLogs` | Workload authentication | 10 |
| COR | Multiple | Multiple | Correlated activity | 20 |

## Original Azure catalogue cross-reference

The 31 original matches below are the starting point for the expanded catalogue. They are included here for traceability and do not add to the 120 scenarios.

| Original category | Matching scenario suffixes | Sources |
|---|---|---|
| AZ-01 Microsoft Entra ID | 01–06 | SIN, AUD |
| AZ-02 MFA and Conditional Access | 01–06 | SIN, AUD |
| AZ-03 OAuth and enterprise applications | 01–05 | AUD |
| AZ-04 Service principals and managed identities | 01–03, 05–06 | SPI, AUD |
| AZ-05 Privileged Identity Management | 01–06 | AUD |
| AZ-06 Azure RBAC | 05 | AUD |
| AZ-16 Azure Virtual Desktop | 01 | SIN |
| AZ-27 Hybrid infrastructure | 04 | AUD |

## AuditLogs

### User account manipulation

| ID | Scenario | Detection focus |
|---|---|---|
| AUD-001 | Unauthorised user creation | Unexpected creator or account |
| AUD-002 | Privileged user creation | New identity receiving privileged access |
| AUD-003 | Suspicious guest invitation | External domain and inviter |
| AUD-004 | Guest converted to member | User type change |
| AUD-005 | Disabled account re-enabled | Account enabled property |
| AUD-006 | Unauthorised account deletion | Deleted identities |
| AUD-007 | Mass account deletion | Deletion volume per actor |
| AUD-008 | Deleted account restoration | Restored identities |
| AUD-009 | User principal name modification | Previous and new UPN |
| AUD-010 | Suspicious password reset | Initiator and target |
| AUD-011 | Bulk password resets | Distinct targeted accounts |
| AUD-012 | Password policy weakening | Password policy properties |

### Authentication methods and MFA

| ID | Scenario | Detection focus |
|---|---|---|
| AUD-013 | Unauthorised MFA registration | New authentication method |
| AUD-014 | Authentication method removal | Deleted method |
| AUD-015 | Default MFA method modification | Authentication preference |
| AUD-016 | Suspicious phone number registration | Authentication phone changes |
| AUD-017 | Unauthorised FIDO2 security key registration | Key registration event |
| AUD-018 | Temporary Access Pass creation | Issuing administrator and target |
| AUD-019 | Authentication methods policy modification | Policy changes |
| AUD-020 | Self-service password reset policy modification | SSPR settings |
| AUD-021 | Authentication strength policy weakening | Allowed authentication combinations |
| AUD-022 | Suspicious MFA re-registration request | Registration reset |

### Conditional Access

| ID | Scenario | Detection focus |
|---|---|---|
| AUD-023 | Conditional Access policy deletion | Deleted policy |
| AUD-024 | Conditional Access policy disabled | Enforcement state |
| AUD-025 | Policy changed to report-only | Previous and new state |
| AUD-026 | User exclusion added | Excluded identities |
| AUD-027 | Group exclusion added | Excluded groups |
| AUD-028 | Application exclusion added | Excluded applications |
| AUD-029 | Named location modification | IP ranges and trust settings |
| AUD-030 | MFA requirement removed | Grant controls |
| AUD-031 | Device compliance requirement removed | Grant controls |
| AUD-032 | Session control weakening | Session lifetime and persistence |
| AUD-033 | Sign-in risk policy weakening | Risk conditions |
| AUD-034 | Workload identity Conditional Access modification | Service principal scope |

### Application registrations and enterprise applications

| ID | Scenario | Detection focus |
|---|---|---|
| AUD-035 | Unauthorised application registration | Creator and application ID |
| AUD-036 | Unauthorised service principal creation | New enterprise application |
| AUD-037 | Application secret addition | Credential metadata |
| AUD-038 | Application certificate addition | Certificate credential changes |
| AUD-039 | Application credential removal | Deleted credentials |
| AUD-040 | Application owner addition | New owner |
| AUD-041 | Service principal owner addition | New owner |
| AUD-042 | Redirect URI modification | New redirect domains |
| AUD-043 | Application identifier URI modification | Identifier changes |
| AUD-044 | Application changed to multitenant | Sign-in audience |
| AUD-045 | Suspicious OAuth consent | User and application |
| AUD-046 | Unauthorised administrator consent | Tenant-wide consent |
| AUD-047 | Delegated permission grant | OAuth scopes |
| AUD-048 | Application permission grant | App role assignments |
| AUD-049 | Federated identity credential addition | Issuer, subject and audience where recorded |
| AUD-050 | Enterprise application SSO configuration modification | SAML and SSO settings |

### Privilege escalation and group manipulation

| ID | Scenario | Detection focus |
|---|---|---|
| AUD-051 | Global Administrator assignment | Role and target identity |
| AUD-052 | Privileged Role Administrator assignment | Role membership |
| AUD-053 | Application Administrator assignment | Role membership |
| AUD-054 | Authentication Administrator assignment | Role membership |
| AUD-055 | Conditional Access Administrator assignment | Role membership |
| AUD-056 | Suspicious PIM role activation | Activation time and requester |
| AUD-057 | Permanent privileged role assignment | Assignment duration |
| AUD-058 | Privileged eligible assignment | Eligibility changes |
| AUD-059 | PIM approval policy modification | Approval requirements |
| AUD-060 | Privileged group membership addition | Group and member |
| AUD-061 | Privileged group ownership change | Group owner |
| AUD-062 | Dynamic group membership rule modification | Membership rule changes |
| AUD-063 | Role-assignable group creation | Group configuration |
| AUD-064 | Custom directory role modification | Directory role permissions |

### Federation, tenant and device manipulation

| ID | Scenario | Detection focus |
|---|---|---|
| AUD-065 | Federation configuration modification | Federation properties |
| AUD-066 | Unauthorised domain addition or verification | Tenant domain changes |
| AUD-067 | Cross-tenant access policy modification | Inbound and outbound trust |
| AUD-068 | External collaboration policy weakening | Guest access restrictions |
| AUD-069 | Suspicious device registration | Device owner and registration |
| AUD-070 | Unauthorised device ownership modification | Registered owners |

## SignInLogs

### Credential and account compromise

| ID | Scenario | Detection focus |
|---|---|---|
| SIN-001 | Password spraying | Failures across multiple accounts |
| SIN-002 | Brute-force authentication | Repeated failures against one identity |
| SIN-003 | Credential stuffing | Unusual patterns of failed and successful sign-ins |
| SIN-004 | Successful authentication following repeated failures | Failure-to-success sequence |
| SIN-005 | Compromised privileged account | Privileged sign-in anomalies |
| SIN-006 | Compromised guest account | Guest sign-in anomalies |
| SIN-007 | Dormant account authentication | Time since previous sign-in |
| SIN-008 | Disabled account authentication attempts | Account-disabled errors |
| SIN-009 | Emergency access account usage | Break-glass sign-in |
| SIN-010 | Authentication from malicious IP | Threat intelligence match |

### Authentication anomalies

| ID | Scenario | Detection focus |
|---|---|---|
| SIN-011 | Impossible travel | Distance and elapsed time |
| SIN-012 | Authentication from a new country | User location history |
| SIN-013 | Authentication from an anonymous proxy | IP reputation and risk enrichment |
| SIN-014 | Authentication from an unexpected ASN | Network provider baseline |
| SIN-015 | Authentication from an unfamiliar device | Device ID and browser history |
| SIN-016 | Authentication from an unmanaged device | Management status |
| SIN-017 | Authentication from a non-compliant device | Compliance status |
| SIN-018 | Suspicious legacy authentication | Client and protocol |
| SIN-019 | MFA fatigue | Repeated challenges and denials |
| SIN-020 | Suspicious session or token use | Session, device, IP and risk anomalies |

## ServicePrincipalSignInLogs

### Service principal authentication

| ID | Scenario | Detection focus |
|---|---|---|
| SPI-001 | Compromised client secret | Unexpected successful authentication |
| SPI-002 | Compromised application certificate | Certificate use anomalies |
| SPI-003 | Service principal authentication brute force | Repeated failures |
| SPI-004 | Authentication from a new IP | Historical IP baseline |
| SPI-005 | Authentication from a new country | Geographic baseline |
| SPI-006 | Authentication from an unexpected ASN | Network baseline |
| SPI-007 | Dormant service principal authentication | Time since previous authentication |
| SPI-008 | Service principal accessing a new resource | New token target for this identity |
| SPI-009 | Newly added application credential used | Compare credential ID with audit history when available |
| SPI-010 | Abnormal authentication volume | Frequency baseline |

## Cross-source correlations

| ID | Scenario | Sources |
|---|---|---|
| COR-001 | Suspicious login followed by MFA registration | AUD + SIN |
| COR-002 | Password reset followed by unfamiliar authentication | AUD + SIN |
| COR-003 | Account creation followed by immediate authentication | AUD + SIN |
| COR-004 | Account reactivation followed by authentication | AUD + SIN |
| COR-005 | Guest invitation followed by suspicious authentication | AUD + SIN |
| COR-006 | Privileged role assignment followed by authentication | AUD + SIN |
| COR-007 | Suspicious login followed by Conditional Access changes | AUD + SIN |
| COR-008 | Suspicious login followed by application registration | AUD + SIN |
| COR-009 | Suspicious login followed by OAuth consent | AUD + SIN |
| COR-010 | Suspicious login followed by privileged group changes | AUD + SIN |
| COR-011 | New service principal followed by authentication | AUD + SPI |
| COR-012 | New application secret followed by credential usage | AUD + SPI |
| COR-013 | New certificate followed by certificate authentication | AUD + SPI |
| COR-014 | New federated credential followed by authentication | AUD + SPI |
| COR-015 | Application permission grant followed by authentication to the associated resource | AUD + SPI |
| COR-016 | Application ownership change followed by unusual authentication | AUD + SPI |
| COR-017 | Service principal authentication followed by directory changes | AUD + SPI |
| COR-018 | Suspicious user and service principal using the same IP | SIN + SPI |
| COR-019 | Suspicious user authentication, application credential change and workload authentication | AUD + SIN + SPI |
| COR-020 | Suspicious user authentication, application permission grant and workload authentication | AUD + SIN + SPI |

## Event Hub field reference

Paths are relative to one diagnostic record. In Splunk, `{}` selects array elements. Validate casing, nesting and availability against actual events. Schema versions, licensing and authentication methods affect field population. Keep each target paired with its own modified properties.

All three sources use `time` for event time and `tenantId` for tenant context where populated.

### AuditLogs

| JSON path | Purpose |
|---|---|
| `operationName` | Recorded operation |
| `resultType` | Operation result |
| `properties.activityDisplayName` | Directory activity |
| `properties.category` | Audit category |
| `properties.operationType` | Operation type |
| `properties.result` | Outcome |
| `properties.resultReason` | Result explanation |
| `properties.loggedByService` | Originating service |
| `properties.correlationId` | Activity correlation |
| `properties.initiatedBy.user.id` | Actor ID |
| `properties.initiatedBy.user.userPrincipalName` | Actor UPN |
| `properties.initiatedBy.user.ipAddress` | Actor IP |
| `properties.initiatedBy.app.appId` | Initiating application ID |
| `properties.initiatedBy.app.servicePrincipalId` | Initiating service principal |
| `properties.initiatedBy.app.displayName` | Initiating application name |
| `properties.targetResources{}.id` | Target object ID |
| `properties.targetResources{}.displayName` | Target name |
| `properties.targetResources{}.type` | Target type |
| `properties.targetResources{}.userPrincipalName` | Target UPN |
| `properties.targetResources{}.modifiedProperties{}.displayName` | Changed property |
| `properties.targetResources{}.modifiedProperties{}.oldValue` | Previous value |
| `properties.targetResources{}.modifiedProperties{}.newValue` | New value |
| `properties.additionalDetails{}` | Operation context |

### SignInLogs

| JSON path | Purpose |
|---|---|
| `properties.userId` | User object ID |
| `properties.userPrincipalName` | Username |
| `properties.userDisplayName` | Display name |
| `properties.userType` | Member or guest |
| `properties.appId` | Client application ID |
| `properties.appDisplayName` | Client application |
| `properties.ipAddress` | Source IP |
| `properties.autonomousSystemNumber` | Network ASN |
| `properties.resourceId` | Target resource identifier |
| `properties.resourceDisplayName` | Target resource |
| `properties.location.countryOrRegion` | Country |
| `properties.location.city` | City |
| `properties.conditionalAccessStatus` | Conditional Access outcome |
| `properties.status.errorCode` | Authentication result |
| `properties.status.failureReason` | Failure reason |
| `properties.correlationId` | Request correlation |
| `properties.uniqueTokenIdentifier` | Token identifier |
| `properties.clientAppUsed` | Client type |
| `properties.userAgent` | User agent |
| `properties.authenticationProtocol` | Authentication protocol |
| `properties.authenticationRequirement` | Authentication requirement |
| `properties.authenticationDetails{}` | Authentication steps |
| `properties.authenticationMethodsUsed{}` | Methods used |
| `properties.appliedConditionalAccessPolicies{}` | Applied policies |
| `properties.status.additionalDetails` | Additional result details |
| `properties.deviceDetail.deviceId` | Device identifier |
| `properties.deviceDetail.isManaged` | Management status |
| `properties.deviceDetail.isCompliant` | Compliance status |
| `properties.deviceDetail.trustType` | Trust relationship |
| `properties.deviceDetail.operatingSystem` | Operating system |
| `properties.deviceDetail.browser` | Browser |
| `properties.location.geoCoordinates` | Coordinates |
| `properties.riskLevelAggregated` | Aggregate risk |
| `properties.riskLevelDuringSignIn` | Sign-in risk |
| `properties.riskEventTypes_v2{}` | Risk classifications |
| `properties.riskState` | Risk state |
| `properties.sessionId` | Session identifier |

### ServicePrincipalSignInLogs

| JSON path | Purpose |
|---|---|
| `properties.servicePrincipalId` | Service principal object ID |
| `properties.servicePrincipalName` | Service principal name |
| `properties.appId` | Client application ID |
| `properties.appDisplayName` | Client application |
| `properties.ipAddress` | Source IP |
| `properties.autonomousSystemNumber` | Network ASN |
| `properties.resourceId` | Target resource identifier |
| `properties.resourceDisplayName` | Target resource |
| `properties.location.countryOrRegion` | Country |
| `properties.location.city` | City |
| `properties.conditionalAccessStatus` | Conditional Access outcome |
| `properties.status.errorCode` | Authentication result |
| `properties.status.failureReason` | Failure reason |
| `properties.correlationId` | Request correlation |
| `properties.uniqueTokenIdentifier` | Token identifier |
| `properties.appOwnerTenantId` | Application owner tenant |
| `properties.resourceOwnerTenantId` | Resource owner tenant |
| `properties.resourceServicePrincipalId` | Target service principal |
| `properties.clientCredentialType` | Credential type |
| `properties.servicePrincipalCredentialKeyId` | Credential identifier |
| `properties.servicePrincipalCredentialThumbprint` | Certificate thumbprint |
| `properties.federatedCredentialId` | Federated credential identifier |

## Correlation field mapping

Use tenant-aware object IDs. The table omits the `properties.` prefix for nested fields.

| Entity | AUD | SIN | SPI |
|---|---|---|---|
| Tenant | tenantId | tenantId | tenantId |
| Acting user | initiatedBy.user.id | userId | — |
| Target user | targetResources{}.id | userId | — |
| Username | initiatedBy.user.userPrincipalName | userPrincipalName | — |
| Application | initiatedBy.app.appId | appId | appId |
| Acting service principal | initiatedBy.app.servicePrincipalId | Where applicable | servicePrincipalId |
| Target object | targetResources{}.id | userId for a user | servicePrincipalId for a service principal |
| Source IP | initiatedBy.user.ipAddress | ipAddress | ipAddress |
| Credential | Modified credential metadata | — | servicePrincipalCredentialKeyId |
| Request | correlationId | correlationId | correlationId |
| Event time | time | time | time |

Distinguish the actor from the target. For a password reset followed by sign-in, match the target user. For a sign-in followed by a policy change, match the actor. Resolve application registration object IDs, client IDs and service principal object IDs through directory inventory. Separate operations can have different correlation IDs. Shared egress IPs can link unrelated users and applications.

SPI-009 needs audit history or a credential inventory to establish when a credential was added. COR-012 explicitly correlates the addition with subsequent use. A successful sign-in alone cannot establish which downstream operations occurred.

## Coverage limitations

| Scenario | Additional evidence |
|---|---|
| Non-interactive token abuse | NonInteractiveUserSignInLogs |
| Managed identity compromise | ManagedIdentitySignInLogs |
| Microsoft Graph API operations | MicrosoftGraphActivityLogs |
| User risk detections | UserRiskEvents, RiskyUsers |
| Workload identity risk | ServicePrincipalRiskEvents, RiskyServicePrincipals |
| Subscription RBAC changes | Azure Activity Log |
| Azure resource PIM operations | Azure Activity Log |
| Application data access | Resource-specific diagnostics |
| Application permissions and ownership | Microsoft Graph inventory |
| Identity provisioning abuse | ProvisioningLogs |
| AD FS authentication | ADFSSignInLogs and AD FS security logs |
| Endpoint credential theft | Defender for Endpoint |

## Catalogue summary

| Category | Scenarios |
|---|---:|
| User account manipulation | 12 |
| Authentication methods and MFA | 10 |
| Conditional Access | 12 |
| Application registrations and enterprise applications | 16 |
| Privilege escalation and group manipulation | 14 |
| Federation, tenant and device manipulation | 6 |
| Credential and account compromise | 10 |
| Authentication anomalies | 10 |
| Service principal authentication | 10 |
| Cross-source correlations | 20 |
| **Total** | **120** |

## Suggested Splunk detection engineering fields

- **Classification** — MITRE ATT&CK technique ID and severity
- **Telemetry** — Diagnostic category, Event Hub JSON fields, audit operation names and data quality requirements
- **Logic** — SPL query, correlation keys, detection window, baseline and enrichment requirements
- **Triage** — False-positive considerations and investigation steps
- **Assurance** — Detection coverage and validation status

