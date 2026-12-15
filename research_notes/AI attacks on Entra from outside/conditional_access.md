# Conditional Access (CA) evasion, probing and abuse by external attackers (2025-2026), and the Entra sign-in log artifacts each produces

Scope note: written December 2026 for a defender building a behavioural detector on Entra sign-in logs (SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, ManagedIdentitySignInLogs) streamed via Event Hub. Labels used: **[MS-DOC]** means documented by Microsoft (Learn / Graph schema / Message Center). **[RESEARCHER]** means researcher-observed or vendor detection content. **[INFERENCE]** means my own reasoning from cited material. No operational attack steps are included, only mechanics and log artifacts.

Field names use the Graph `signIn` names (camelCase). In Event Hub / Log Analytics they appear under `properties.*`. Elastic normalises them to snake_case (for example `azure.signinlogs.properties.conditional_access_status`).

---

## Q0. Reference: sign-in log fields and values that matter for CA detection

### Takeaway
CA outcome is spread over several fields:
- The top-level `conditionalAccessStatus` (success / failure / notApplied).
- The per-policy `appliedConditionalAccessPolicies[].result`, which has a much richer enum that includes report-only results and the newer `notAppliedAllAppsExclusion` and `notEnoughInformation`.
- `conditionalAccessAudiences`, the audience CA actually evaluated.
- `status.errorCode` (the AADSTS codes).

A single "notApplied" is normal. A detector needs to look at these fields per user, app and resource, and over time.

### Cited Findings

**`signIn` fields relevant to CA [MS-DOC]** ([Graph signIn resource, beta](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta)):

| Field | Values / meaning |
|---|---|
| `conditionalAccessStatus` | `success`, `failure`, `notApplied`, `unknownFutureValue` |
| `conditionalAccessAudiences` | "the audience that Conditional Access evaluated during a sign-in event". This can differ from `resourceId`. See Q2 on baseline scopes, where the audience is evaluated as Windows Azure Active Directory or a custom placeholder app. |
| `authenticationRequirement` | `singleFactorAuthentication` / `multiFactorAuthentication`. Doc: "If primary authentication fails, the sign-in attempt is not evaluated by Conditional Access, so the resulting value is `singleFactorAuthentication`." |
| `authenticationRequirementPolicies` | Sources of the requirement: CA, per-user MFA, Identity Protection, security defaults |
| `authenticationProtocol` | Includes `deviceCode`, `ropc`, `authenticationTransfer`, `refreshTokenGrant`, `prtGrant`, `prtBrokerBased`, `prtNonBrokerBased`, `onBehalfOf`, `clientCredentials`, `authorizationCodeWithPkce` / `authorizationCodeWithoutPkce`, `kerberos`, `seamlessSso`, and others |
| `originalTransferMethod` | `none`, `deviceCodeFlow`, `authenticationTransfer` |
| `incomingTokenType` | `none`, `primaryRefreshToken`, `saml11`, `saml20`, `remoteDesktopToken`, `refreshToken`. Doc warns: "Don't infer the lack of a token if it isn't one of the types listed." |
| `clientAppUsed` | `Browser`, `Exchange ActiveSync`, `Modern clients`, `IMAP`, `MAPI`, `SMTP`, `POP`, and so on. This is the legacy-auth indicator. |
| `deviceDetail` | `deviceId`, `operatingSystem`, `browser`, plus `isCompliant`, `isManaged` and `trustType` in Log Analytics |
| `userAgent` | Raw user-agent string. CA derives device platform from it (see Q3). |
| `tokenProtectionStatusDetails` | Replaces the deprecated `signInTokenProtectionStatus` / `appTokenProtectionStatus` (`none`, `bound`, `unbound`) |
| `sessionLifetimePolicies` | CA session controls applied |
| `authenticationContextClassReferences` | CA authentication contexts applied |
| `networkLocationDetails` | Named-location / trusted network info |
| `isThroughGlobalSecureAccess`, `globalSecureAccessIpAddress` | GSA path |
| `ipAddressFromResourceProvider` | IP the resource provider (for example Exchange) saw. "often null". Relevant to CAE split-IP. |
| `autonomousSystemNumber` | ASN of the sign-in network |
| `appOwnerTenantId`, `resourceOwnerTenantId` | `f8cdef31-a31e-4b4a-93e4-5f571e91255a` identifies Microsoft first-party apps (see the Elastic rule in Q2) |
| `clientCredentialType` | `clientSecret`, `clientAssertion`, `federatedIdentityCredential`, `managedIdentity`, `certificate` (SP sign-ins) |
| `servicePrincipalCredentialKeyId`, `servicePrincipalCredentialThumbprint` | SP credential used |
| `agent` | `agentic.agentSignIn`: agent type and parentAppID (agent identities) |
| `signInEventTypes` | `interactiveUser`, `nonInteractiveUser`, `servicePrincipal`, `managedIdentity` |
| `uniqueTokenIdentifier`, `sessionId`, `originalRequestId`, `correlationId` | Session and token correlation keys |

**`appliedConditionalAccessPolicies[]` sub-fields [MS-DOC]** ([appliedConditionalAccessPolicy resource](https://learn.microsoft.com/en-us/graph/api/resources/appliedconditionalaccesspolicy?view=graph-rest-beta), updated 2026-12-01):
- `result`: `success`, `failure`, `notApplied`, `notEnabled`, `unknown`, `unknownFutureValue`, `reportOnlySuccess`, `reportOnlyFailure`, `reportOnlyNotApplied`, `reportOnlyInterrupted`, `notAppliedAllAppsExclusion`, `reportOnlyNotAppliedAllAppsExclusion`, `notEnoughInformation`.
  - `notAppliedAllAppsExclusion` / `reportOnlyNotAppliedAllAppsExclusion` mean "an enabled all-apps exclusion skipped an enabled policy or a report-only policy".
  - `notEnoughInformation` means evaluation "lacked enough information to determine whether the policy applied". It "isn't a final sign-in outcome, and doesn't change policy enforcement."
  - The newer values are only returned when the caller requests them with `Prefer: include-unknown-enum-members`. This matters if you pull from Graph instead of Event Hub. [INFERENCE] Verify which values your diagnostic-settings stream emits.
- `conditionsSatisfied` / `conditionsNotSatisfied`: multi-valued `none`, `application`, `users`, `devicePlatform`, `location`, `clientType`, `signInRisk`, `userRisk`, `time`, `deviceState`, `client`, `ipAddressSeenByAzureAD`, `ipAddressSeenByResourceProvider`, `servicePrincipals`, `servicePrincipalRisk`, `authenticationFlows`, `insiderRisk`.
- `includeRulesSatisfied` / `excludeRulesSatisfied`: key/value pairs. Doc example: `[{"devicePlatform":"DevicePlatform"}]` "means the policy didn't apply, because the DevicePlatform condition was a match". This shows exactly which exclusion let a sign-in through.
- `enforcedGrantControls` (for example "Require multifactor authentication"; Elastic matches `Mfa`), `enforcedSessionControls`, `sessionControlsNotSatisfied`, `authenticationStrength`.
- The data is returned only to callers with privileges to read CA data.

**AADSTS error codes relevant to CA [MS-DOC]** ([Entra error code reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes), updated 2026-12-05):

| Code | Name and description |
|---|---|
| 53003 | BlockedByConditionalAccess: "Access has been blocked by Conditional Access policies. The access policy does not allow token issuance." |
| 53000 | DeviceNotCompliant: CA requires a compliant device and the device isn't compliant |
| 53001 | DeviceNotDomainJoined: CA requires a domain-joined device |
| 53002 | ApplicationUsedIsNotAnApprovedApp: approved client app required |
| 53004 | ProofUpBlockedDueToRisk |
| 53010 | ProofUpBlockedDueToSecurityInfoAcr: MFA registration only from specific locations or devices |
| 53011 | User blocked due to risk on home tenant |
| 50005 | DevicePolicyError: "User tried to sign in to a device from a platform not currently supported through Conditional Access policy" |
| 50076 | UserStrongAuthClientAuthNRequired: MFA required due to CA, per-user MFA, or a new location |
| 50074 | UserStrongAuthClientAuthNRequiredInterrupt: strong auth required, MFA not passed |
| 50079 / 50072 | MFA enrollment required |
| 50097 | DeviceAuthenticationRequired |
| 50129 | DeviceIsNotWorkplaceJoined |
| 50131 | ConditionalAccessFailed: "various Conditional Access errors such as bad Windows device state, request blocked due to suspicious activity, access policy, or security policy decisions" |
| 50155 / 50187 | DeviceAuthenticationFailed / DeviceInformationNotProvided |
| 50158 | External security challenge not satisfied (terms of use or a third-party MFA provider redirect). "This code alone doesn't indicate a failure." |
| 530032 | BlockedByConditionalAccessOnSecurityPolicy: tenant-level security policy blocks the request |
| 530034 | DelegatedAdminBlockedDueToSuspiciousActivity |
| 530035 | BlockedBySecurityDefaults: legacy auth or a request deemed unsafe by security defaults |
| 50126 | InvalidUserNameOrPassword: primary auth failure, so CA is not evaluated |
| 50053 | IdsLocked / malicious-IP block |
| 50173 | Grant revoked (password change / TokensValidFrom) |
| 50133 | SsoArtifactRevoked |

The same reference says error codes "are subject to change at any time" ([Entra error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)).

### Inferences
- **Credential-validity oracle.** CA failures (53003 / 53000 / 50076, and so on) are only produced after primary authentication succeeds. A failed sign-in carrying a CA error code therefore tells the attacker the password is valid. A burst of CA-failure codes across many app/resource/user-agent combinations from one source is a "post-credential CA probing" fingerprint. 50126 by contrast means the password is wrong.
- **Most precise bypass artifact.** A successful sign-in where `conditionalAccessStatus` is `notApplied` or `success`, `authenticationRequirement` is `singleFactorAuthentication`, and a policy whose `enforcedGrantControls` contains MFA shows `result: notApplied` (or `notAppliedAllAppsExclusion`).

### Gaps
- I could not confirm from Microsoft docs whether Event Hub diagnostic export emits the newer `result` enum values (for example `notAppliedAllAppsExclusion`, `notEnoughInformation`) by default, or maps them to `unknownFutureValue`.

---

## Q1. CA gap probing (cycling user agents / platforms / client IDs / resources)

### Takeaway
Tools such as MFASweep (BHIS), NoPrompt, TokenSmith, GraphRunner-style FOCI token swapping, and the Bader/Mollema "structured" CA-bypass methodology all work the same way. They take one valid credential or token and try many (client_id × resource × user-agent/platform × protocol) combinations until a single-factor success appears. In logs this shows as:
- One user (often one IP or ASN) with many distinct `appId` / `resourceId` / `userAgent` / `deviceDetail.operatingSystem` values in a short window.
- A mix of CA failures (53003, 50076, 53000) and one or more single-factor successes with `conditionalAccessStatus` = `notApplied`.

### Cited Findings
- **MFASweep [RESEARCHER].** Tests single-factor access against Microsoft Graph API, Azure Service Management, EWS, the M365 web portal with desktop and mobile user agents, and ActiveSync, among others ([MFASweep GitHub](https://github.com/dafthack/MFASweep); [BHIS "Exploiting MFA Inconsistencies on Microsoft Services"](https://www.blackhillsinfosec.com/exploiting-mfa-inconsistencies-on-microsoft-services/)). Secondary write-ups say it includes unusual user agents such as a Nintendo Switch UA, to hit unconfigured platforms (seen in search snippets only, not verified in primary).
- **NoPrompt [RESEARCHER].** Claranet tool released to "Detect MFA & Conditional Access Gaps in Entra ID". Reported to emulate multiple device fingerprints (Windows, Linux, iOS, Android) and rotate IPs across AWS regions to test geo/IP-based CA ([Claranet NoPrompt](https://www.claranet.com/us/node/4339); [GitHub gitcomrade/NoPrompt](https://github.com/gitcomrade/NoPrompt)). From the search snippet only, not fetched.
- **KPMG NL (Feb 2025) [RESEARCHER].** "attackers systematically try different client IDs (for Teams, SharePoint, Company Portal, etc.) to see which ones slip past your CAP" ([KPMG, Priority boarding for hackers](https://kpmg.com/nl/en/home/insights/2025/02/priority-boarding-for-hackers-closing-conditional-access-gaps.html)). From the search snippet only.
- **Structured CA-bypass research [RESEARCHER].** Fabian Bader and Dirk-jan Mollema gave the TROOPERS 2025 talk "Finding Entra ID CA Bypasses – the structured way" (2025-06-26). It maps first-party applications and how CA behaves differently per app/resource ([TROOPERS 25 talk](https://cfp.troopers.de/tr25-cfp/talk/TFSFQS); [slides PDF](https://dirkjanm.io/assets/raw/Finding%20Entra%20ID%20CA%20Bypasses%20-%20the%20structured%20way.pdf)).
- **Nested App Authentication (NAA / "BroCI") [RESEARCHER].** A newer class of probing surface. SpecterOps published an offensive walkthrough in August 2025 and an explainer in October 2025 ([SpecterOps, Going for Broke(ring)](https://specterops.io/blog/2025/08/13/going-for-brokering-offensive-walkthrough-for-nested-app-authentication/); [SpecterOps, NAA or BroCI](https://specterops.io/blog/2025/10/15/naa-or-broci-let-me-explain/)). TROOPERS 26 included a talk on NAA "Broker Client-based" and "Nested Client-based" bypass series covering MFA, compliant-device and token-protection policies ([TROOPERS 26 talk](https://troopers.de/troopers26/talks/ezcteq/)). Details are from search snippets only.
- **MS tooling [MS-DOC].** Microsoft offers the CA "What If" tool and a Security Copilot "Conditional Access optimization agent" to find gaps ([CA optimization agent](https://learn.microsoft.com/en-us/entra/security-copilot/conditional-access-agent-optimization)).
- **Detection content [RESEARCHER].** Secondary sources cite a Splunk analytic "O365 Multiple OS Vendors Authenticating From User" for MFASweep-style behaviour. Not verified against Splunk primary docs.

### Inferences
- **Probing fingerprint.** Per `userId` over ~10-60 minutes, look for:
  - High cardinality of `appId`, `resourceId`, `userAgent` family, `deviceDetail.operatingSystem` and `clientAppUsed`.
  - Many `status.errorCode` values in {53003, 50076, 50074, 53000, 53001, 53002, 50005, 530032, 530035}.
  - Plus at least one success with `authenticationRequirement` = `singleFactorAuthentication`.
- **AI-assisted / automated attackers [INFERENCE].** They make this enumeration cheap and systematic: exhaustive combination sweeps, fast cadence, consistent ordering. Expect regular inter-request timing, a non-browser `userAgent` (python-requests, Go-http-client, custom) or rapidly rotating spoofed UAs, and residential/cloud ASN rotation.
- **Platform probes.** OS strings such as "Linux", "Unknown", game consoles or ChromeOS that never appear for the user historically are a strong indicator. CA platform targeting is user-agent based (Q3).

### Gaps
- No primary 2025-2026 source quantifies how often these probes are seen in the wild. Not verified: whether "AI-agent" attackers have been publicly attributed to CA-gap enumeration specifically.
- I could not fetch the NoPrompt or KPMG content in full.

---

## Q2. Excluded / unprotected apps and resources

### Takeaway
The biggest documented 2025-2026 gap is the **"All resources with resource exclusions" baseline-scope gap**. If an "All resources" policy had even one excluded resource, any client requesting only baseline scopes (for example `openid`/`profile`/`User.Read`) to Graph got a token without CA enforcement. Mollema showed some first-party apps can then enumerate the directory.

Microsoft acknowledged the gap (MC1223829). Enforcement began rolling out on **15 June 2026**, but tenants can opt out or "Customize behavior". The gap may therefore persist in your tenant.

Separately, there are hardcoded/first-party exemptions (Intune Company Portal client and device-registration/enrollment flows), FOCI token swapping, and NAA brokering bypasses (fixed June 2026). Each leaves the signature "MFA policy `notApplied` but sign-in succeeded single-factor" on a Microsoft first-party `appId`.

### Cited Findings

**Baseline-scope / resource-exclusion gap**
- **Mechanism [RESEARCHER].** Mollema: when an "all resources" CA policy has one excluded resource, token requests for Microsoft Graph with only low-privilege scopes were issued without enforcement.
  - Public clients are the likely attack path: only a first-party client ID and valid credentials are needed.
  - Some Microsoft apps ignore token scopes on Graph calls and can enumerate users, groups, devices, contacts, applications, servicePrincipals and directoryRoles.
  - Example client: "Microsoft Bing Search" `cf36b471-5b44-428c-9ce7-313bf84528de`.
  - Microsoft's documented mitigation (custom security attribute targeting the "Windows Azure Active Directory" resource) could be bypassed by requesting only `openid`.
  - MSRC initially closed the reports as "by design", then acknowledged and rolled out a fix. Admins can opt in early at aka.ms/BaselineScopesSettingsUX.
  - Logs show "Policy not applied" ([dirkjanm.io, Bypassing CA policies that have a resource exclusion](https://dirkjanm.io/bypassing-conditional-access-with-resource-exclusion/), updated 2026-06-22).
- **Microsoft's documented scope list [MS-DOC].**
  - Baseline scopes are OIDC `email`, `offline_access`, `openid`, `profile` plus directory scopes `User.Read`, `User.Read.All`, `User.ReadBasic.All`, `People.Read`, `People.Read.All`, `GroupMember.Read.All`, `Member.Read.Hidden`.
  - "Previously, baseline scopes were automatically excluded from policy enforcement when a resource exclusion existed in an All resources policy."
  - Post-change, CA is "evaluated using Windows Azure Active Directory as the enforcement audience". Examples given: VS Code (openid/profile) and Azure CLI (User.Read only) were previously not prompted for MFA.
  - Admins can "Enable enforcement", "Customize behavior" (retain legacy behaviour per policy via a placeholder app that then appears as a **Conditional Access audience** in sign-in logs), or "Disable enforcement" (not recommended).
  - Microsoft gives the Graph query `conditionalAccessAudiences/any(a:a eq '<your-custom-app-id>')` to find affected apps ([MS Learn, Enforcement for baseline scopes](https://learn.microsoft.com/en-za/Entra/identity/conditional-access/concept-enforcement-resource-exclusions), updated 2026-10-08).
- **Timeline [MS-DOC].** MC1223829 originally targeted 27 March 2026, then 13 May, then 15 June 2026 ([MC1223829 tracker](https://mc.merill.net/message/MC1223829); [Tech Community announcement](https://techcommunity.microsoft.com/blog/microsoft-entra-blog/upcoming-conditional-access-change-improved-enforcement-for-policies-with-resour/4488925); [Help Net Security, 2026-01-29](https://www.helpnetsecurity.com/2026/01/29/microsoft-entra-conditional-access-policy-enforcement/)).
- **Unchanged behaviour after the fix [MS-DOC].** An excluded resource itself remains uncovered. Microsoft's own example: OneDrive sync requesting Exchange `Mail.Read` → "Conditional Access is not enforced because Exchange Online is excluded from the policy" ([MS Learn baseline scopes](https://learn.microsoft.com/en-za/Entra/identity/conditional-access/concept-enforcement-resource-exclusions)). Any explicit resource exclusion is still a hole for that resource.
- **Elastic prebuilt rule "Entra ID Conditional Access MFA Bypass with Unusual User, Client and Source ASN" [RESEARCHER / vendor detection].**
  - Type: New Terms rule on (user, app_id, ASN).
  - Conditions: `event.outcome:success`, `user_type:Member`, `authentication_requirement:singleFactorAuthentication`, `conditional_access_status` in (success, notApplied), `authentication_details.authentication_method:Password`, an applied CA policy with `enforced_grant_controls:Mfa` and `result:notApplied`, `resource_id:00000003-0000-0000-c000-000000000000` (Graph), and `app_owner_tenant_id:f8cdef31-a31e-4b4a-93e4-5f571e91255a` (Microsoft first-party).
  - It notes "overall CA status is never failure for this technique" ([Elastic rule docs](https://www.elastic.co/guide/en/security/8.19/entra-id-conditional-access-mfa-bypass-with-unusual-user-client-and-source-asn.html)).

**Intune Company Portal and device-compliance exemptions**
- **Company Portal client [RESEARCHER].**
  - Client ID `9ba1a5c7-f17a-4de9-a1f1-6178c8d51223`, disclosed by Mollema and Secureworks, BlackHat EU 2024.
  - It could obtain tokens despite a "require compliant device" policy, and despite a hybrid-join requirement. It is FOCI, so refresh tokens worked for MS Graph and AD Graph.
  - The in-app-browser sign-in was logged as Successful.
  - JUMPSEC's guidance: filter sign-ins for this appId, check whether an MFA CA policy applied, require MFA on Company Portal / Intune Enrollment. The client cannot be selected in the "What If" tool.
  - No Microsoft fix noted as of the Dec 2024 post ([JUMPSEC Labs, TokenSmith](https://labs.jumpsec.com/tokensmith-bypassing-intune-compliant-device-conditional-access/)).
- **Hardcoded exclusion with broad scopes [RESEARCHER].** The TROOPERS 2025 slides use Company Portal as an example of a hardcoded exclusion for device compliance policies that nonetheless had broad Azure AD Graph scopes ([search summary of the Mollema/Bader slides](https://dirkjanm.io/assets/raw/Finding%20Entra%20ID%20CA%20Bypasses%20-%20the%20structured%20way.pdf)).
- **Compliant-device as the only control [RESEARCHER].** KPMG (Feb 2025) says a CA policy that only requires a compliant device can be bypassed using the Intune Portal client ID and a special redirect URI. It advises adding MFA / authentication strength rather than relying on compliance alone ([KPMG](https://kpmg.com/nl/en/insights/technology-and-ai/priority-boarding-for-hackers-closing-conditional-access-gaps.html)).
- **Legacy "Customize behavior" scenarios [MS-DOC].** Microsoft lists "Public clients that must be exempt from compliant device requirements" as a legitimate reason to retain legacy behaviour ([MS Learn baseline scopes](https://learn.microsoft.com/en-za/Entra/identity/conditional-access/concept-enforcement-resource-exclusions)). Tenants that keep this keep the gap.

**NAA brokering bypass (fixed June 2026)**
- **Mechanism [RESEARCHER].** NetSPI showed that an Azure Portal refresh token could be "brokered" via the `brk_client_id` / `brk_redirect_uri` parameters to ADIbizaUX to get a Microsoft Graph token. "Conditional Access Policies were not applied to this type of token refresh."
  - The same flow to ARM was blocked with AADSTS53003.
  - Clients: Azure Portal `c44b4083-3bb0-49c1-b47d-974e53cbdf3c` → ADIbizaUX `74658136-14ec-4630-ad9b-26e160ff0fc6`. Also Intune for Education portal extension `f52f5287-0be2-4052-83e8-e69620aa67cc` and Intune portal extension `5926fc8e-304e-4f59-8bed-58ca97cc39a4`.
  - Requires a prior token. Microsoft fixed it on 8 June 2026 and NetSPI disclosed on 22 June 2026.
  - NetSPI gives no log-field details ([NetSPI](https://www.netspi.com/blog/technical-blog/cloud-pentesting/bypassing-microsoft-entra-conditional-access-policies-via-nested-app-authentication/)).

**Legacy authentication [MS-DOC]**
- Legacy-auth clients "don't support multifactor authentication (MFA) and don't pass device state information". They are selectable via the client apps condition (Exchange ActiveSync, "Other clients": SMTP, Autodiscover, EXO PowerShell, EWS, IMAP4, MAPI/HTTP, OAB, Outlook Anywhere, Outlook Service, POP3, Reporting Web Services).
- Policies created before August 2020 may keep the old client-apps configuration ([MS Learn CA conditions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions)).
- Log artifact: `clientAppUsed` ≠ `Browser` / `Modern clients`. Security-defaults blocks surface as 530035 ([error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)).

### Inferences
- **Detector rule.** Flag successful single-factor sign-ins where:
  - `appOwnerTenantId` is Microsoft;
  - any applied policy with an MFA, compliant-device or block grant has `result` in (`notApplied`, `notAppliedAllAppsExclusion`);
  - and (user, appId, ASN) is new.
  Watch especially appIds that are rare for the user: Bing Search `cf36b471…`, Company Portal `9ba1a5c7…`, ADIbizaUX `74658136…`, Azure CLI, VS Code, FOCI clients.
- **Post-June 2026 gap persistence.** Check `conditionalAccessAudiences`. Values of Windows Azure Active Directory (`00000002-0000-0000-c000-000000000000`) indicate the new baseline-scope enforcement path. A tenant placeholder app ID indicates the retained legacy gap.
- **Service accounts and break-glass.** Policy user exclusions show in `excludeRulesSatisfied` as a `users` key. Any interactive sign-in from an excluded account from a new ASN or user agent is high signal. [INFERENCE] I found no 2025-2026 primary source in this pass specifically documenting break-glass abuse in the wild.

### Gaps
- Not fetched: Microsoft's list of apps with hardcoded exclusions from device-compliance policies (the "Microsoft Intune Enrollment" / "Microsoft Intune" / Authenticator / device registration service behaviour). Verify on the MS Learn "Target resources" page (concept-conditional-access-cloud-apps).
- Device Registration Service treatment (only MFA/location-controllable via "Register or join devices" user action, not via All resources): not verified in this pass.
- Not fully verified: the residual status of the Company Portal bypass after the June 2026 baseline-scope enforcement.

---

## Q3. Device compliance / platform spoofing, PRT abuse, token protection limits

### Takeaway
Microsoft explicitly states that the device-platform condition comes from the unverified user agent. Any policy scoped by platform (for example "MFA on Windows/macOS only") can be dodged by sending a different UA. Microsoft recommends a "block unknown platforms" policy and pairing platform conditions with compliance or app-protection grants.

Device-bound controls (compliant / hybrid-joined) rely on device identity; PRT theft or rogue device registration satisfies them. Token Protection covers only a narrow set of resources and platforms: native apps on Windows/iOS/macOS for Exchange, SharePoint and Teams (plus AVD/W365), and browser only in preview for ARM.

### Cited Findings
- **Device platform [MS-DOC].** "Conditional Access identifies the device platform using information provided by the device, such as user agent strings. Because user agent strings can be modified, this information isn't verified."
  - Supported platforms: Android, iOS, Windows, macOS, Linux.
  - Microsoft "recommends creating a Conditional Access policy for unsupported device platforms", for example blocking ChromeOS by including any device, excluding supported platforms, and blocking ([MS Learn CA conditions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions), updated 2026-09-28).
  - macOS/Linux are not supported when "Require approved client app" or "Require app protection policy" are the only grant controls (same source).
- **Browser device identity [MS-DOC].** Device-based CA in browsers needs specific browser support: Edge signed-in, Chrome with the SSO extension or CloudAPAuthEnabled, Firefox 91+ with Windows SSO. "The device check fails if the browser is running in private mode or if cookies are disabled" (same source). An attacker without device identity therefore appears with an empty `deviceDetail.deviceId` and `isCompliant=false`.
- **Device filters [MS-DOC].** The "device state" condition is deprecated in favour of "Filter for devices" (`trustType`, `isCompliant`) (same source).
- **Token Protection [MS-DOC].**
  - Platforms: Windows native GA; iOS/iPadOS and macOS native (GA in the table, "Apple (Preview)" in the device section, with MDM-managed devices only plus the Enterprise SSO plug-in); browser preview only for "supported web apps that access Azure Resource Manager".
  - Resources: Exchange Online, SharePoint Online, Teams, plus AVD and Windows 365 on Windows.
  - Microsoft recommends report-only first and capturing both interactive and non-interactive logs ([MS Learn Token Protection](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection), updated 2026-08-20).
  - Log field: `tokenProtectionStatusDetails` (replacing deprecated `signInTokenProtectionStatus` with values `none`/`bound`/`unbound`) ([Graph signIn](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta)).
- **NAA research on token protection [RESEARCHER].** The TROOPERS 26 NAA talk reports bypass series that also affected token-protection policies ([TROOPERS 26](https://troopers.de/troopers26/talks/ezcteq/)). From the snippet; details not verified.
- **Trusted-device attack vector [RESEARCHER].** A May 2026 PT Security piece, "How a 'Trusted Device' Becomes an Attack Vector" ([dbugs.ptsecurity.com](https://dbugs.ptsecurity.com/news/bypassing-conditional-access-in-azure-ad-how-a-trusted-device-becomes-an-attack-vector-20260512)), was seen in search results but not fetched.

### Inferences
- **UA/OS drift.** Signal: `userAgent` OS family vs `deviceDetail.operatingSystem` vs the user's historical OS, and vs whether `deviceDetail.deviceId` is present. A user who always signs in from a compliant Windows device suddenly appearing as "Linux" or an unknown OS with no deviceId, succeeding single-factor, matches platform-gap exploitation.
- **PRT replay.** Shows `incomingTokenType` = `primaryRefreshToken` and `authenticationProtocol` in (`prtGrant`, `prtBrokerBased`, `prtNonBrokerBased`) with a known `deviceId` but a new IP/ASN. Device-bound CA will show `success`. Correlate the deviceId's usual IP/ASN.
- **Token Protection hints.** `tokenProtectionStatusDetails` showing unbound sessions for a user in a token-protection pilot is a hint. Resources outside the supported list (Graph, ARM native, third-party SaaS) are never protected.

### Gaps
- Exact `tokenProtectionStatusDetails` sub-field names and enum values were not fetched. They are believed to be `signInSessionStatus` and `signInSessionStatusCode`; verify on Graph `tokenProtectionStatusDetails`.
- No primary 2025-2026 source fetched on rogue device registration (for example ROADtx-style device join) log artifacts. These would appear in AuditLogs ("Add device", "Register device") as much as in sign-in logs.

---

## Q4. Token replay after CA satisfied (AiTM), CAE, report-only, workload identity CA

### Takeaway
CA is evaluated at token issuance and refresh, not per API call. Microsoft states this, including for agents.

After an AiTM proxy satisfies MFA, the stolen session cookie or refresh token yields tokens whose CA evaluation "succeeds" with MFA claims satisfied. The bad sign-ins look like `conditionalAccessStatus=success`, `authenticationRequirement=multiFactorAuthentication` (MFA "satisfied by claim in the token"), from a new IP/ASN, often in NonInteractiveUserSignInLogs.

CAE narrows the window only for Exchange, SharePoint, Teams and Graph, and only for specific critical events and IP-based named locations. CAE tokens can live up to 28 hours.

Report-only policies never block. Workload-identity CA covers only single-tenant SPs, with block only, a Workload ID Premium licence, and no coverage of managed identities or multi-tenant / Microsoft apps.

### Cited Findings
- **When CA is evaluated [MS-DOC].** "Conditional Access is evaluated whenever Microsoft Entra ID issues or refreshes an access token. Some resources also support Continuous Access Evaluation" ([MS Learn CA for agents](https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id)).
- **CAE [MS-DOC]** ([MS Learn CAE](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation), updated 2026-09-22):
  - Critical events covered: user deleted/disabled, password change/reset, MFA enabled for the user, admin revokes all refresh tokens, high user risk.
  - Latency "up to 15 minutes", but IP-location enforcement is instant.
  - Location policy sync is supported by Exchange Online, SharePoint Online, Teams and MS Graph.
  - "Token lifetime increases to long-lived, up to 28 hours, in CAE sessions."
  - "CAE only has insight into IP-based named locations". With MFA trusted IPs or country locations, "CAE won't be enforced after that user moves to a different location" and a one-hour token is issued.
  - Above 5,000 IP ranges, real-time location enforcement stops.
  - IP-variation exception: if Entra sees an allowed IP but the resource sees a disallowed one, Entra "issues a one-hour token that suspends IP address checks at the resource". Strict Location Enforcement (preview) removes this.
  - "CAE doesn't support Guest user accounts."
  - CA policy/group changes "could take up to one day" to reach resource providers.
  - Teams calls/chat "don't adhere to IP-based Conditional Access policies".
- **IP fields [MS-DOC].** `ipAddressFromResourceProvider` is the IP the RP saw, "often null" ([Graph signIn](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta)). `conditionsSatisfied` / `conditionsNotSatisfied` include `ipAddressSeenByAzureAD` and `ipAddressSeenByResourceProvider` ([appliedConditionalAccessPolicy](https://learn.microsoft.com/en-us/graph/api/resources/appliedconditionalaccesspolicy?view=graph-rest-beta)).
- **Report-only [MS-DOC].** Results appear as `reportOnlySuccess` / `reportOnlyFailure` / `reportOnlyNotApplied` / `reportOnlyInterrupted` ([appliedConditionalAccessPolicy](https://learn.microsoft.com/en-us/graph/api/resources/appliedconditionalaccesspolicy?view=graph-rest-beta)). The policy state value is `enabledForReportingButNotEnforced` ([MS Learn workload identity CA](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity)).
- **Workload identity CA [MS-DOC]** ([MS Learn workload identity CA](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity), updated 2026-05-18):
  - Requires a Workload Identities Premium licence.
  - "Policy can be applied to single tenant service principals that are registered in your tenant. Microsoft and third-party SaaS applications, including multitenant apps, are not covered… Managed identities aren't covered by policy."
  - Group-based assignment of SPs is not enforced.
  - Conditions: location and service-principal risk. Grant: block only.
  - Failure reason in Service principal sign-ins: "Access has been blocked due to Conditional Access policies."

### Inferences
- **AiTM / replay detection.** Rely on the following rather than on CA result:
  - A `sessionId` or `uniqueTokenIdentifier` lineage appearing from a new IP/ASN/country shortly after an interactive MFA sign-in.
  - Non-interactive sign-ins with `incomingTokenType=refreshToken` from hosting ASNs.
  - `authenticationRequirement=multiFactorAuthentication` with no fresh MFA step in `authenticationDetails` (MFA claim carried in the token).
  - Mismatch between `ipAddress` and `ipAddressFromResourceProvider`.
- **Report-only reliance.** A tenant whose only MFA policy is report-only will show `reportOnlyFailure` on successful sign-ins. Those should be treated as effective single-factor access.
- **ServicePrincipalSignInLogs.** CA blocks are only possible for licensed single-tenant SPs. For multi-tenant / third-party apps and all ManagedIdentitySignInLogs, behavioural baselining (IP/ASN, `clientCredentialType`, `servicePrincipalCredentialKeyId` novelty) is the only control.

### Gaps
- I did not fetch Microsoft's documentation on how authentication strengths (phishing-resistant MFA: FIDO2, Windows Hello for Business, certificate-based authentication) defeat AiTM. Treat "phishing-resistant MFA stops AiTM credential/MFA phishing but not post-issuance token replay or PRT theft" as a well-known [INFERENCE] needing a primary citation.
- No primary source fetched on an exact CAE indicator in sign-in logs (for example a "CAE token" flag). Not confirmed in the Graph schema.

---

## Q5. Microsoft-managed policies, authentication strengths, CA for agent identities, and 2025-2026 changes

### Takeaway
The key 2025-2026 platform changes:
1. Baseline-scope enforcement for "All resources" policies with exclusions (MC1223829; rollout from 15 June 2026; opt-out possible).
2. The NAA brokering CA-bypass fix (8 June 2026).
3. CA for agent identities (Agent ID), with new `agent` sign-in fields, new targeting (agent identities, blueprints, agent users) and documented carve-outs where CA does not apply.

### Cited Findings
- **Agent ID CA licensing [MS-DOC].** Requires M365 E7, or Agent 365 plus Entra P1 / M365 E3 ([MS Learn CA for agents](https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id), updated 2026-12-10). Search snippets of other Learn pages listed differing licence requirements (P1, or P1/P2 plus Agent 365). Licensing text has changed over the year.
- **Agent access patterns [MS-DOC].** Three patterns: OBO/delegated (policy targets the **user**), app-only (targets the agent identity or blueprint), and agent-user (targets the agent's user account).
  - "Policies scoped through the 'Users' assignment don't apply to agent user accounts", whether All users, groups, roles or external users.
  - Group-based inclusion/exclusion of agent users is unsupported.
  - Policies on agent identities do not cover the agent's user account (same source).
- **Where CA does not apply to agents [MS-DOC]:**
  - When a blueprint acquires a Graph token to create agent identities or agent users.
  - Intermediate exchange at `AAD Token Exchange Endpoint: Public` (resource ID `fb60f99c-7a34-4190-8149-302f77469936`).
  - When security defaults are enabled.
  - When API keys are used (outside Entra token issuance) (same source).
- **Device-dependent conditions for agents [MS-DOC].** The new "Agent execution environments (Preview)" condition scopes device-dependent controls to endpoint-based agent sessions. Device platform, filter for devices and network conditions apply to agent users only when the session starts from an endpoint ([MS Learn CA conditions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions)). Agent risk is a preview condition (same source).
- **Agent sign-in logging [MS-DOC].** The `signIn.agent` property (`agentic.agentSignIn`) carries agent type and parentAppID ([Graph signIn](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta)). Per search snippets of Learn/training pages, agent events appear in "User sign-ins (non-interactive)" ([MS Learn Agent ID](https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id)), from the snippet.
- **Authentication flows condition (preview) [MS-DOC].** Lets admins control device code flow and authentication transfer ([MS Learn CA conditions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions)). Log fields: `originalTransferMethod`, `authenticationProtocol=deviceCode`, and the `authenticationFlows` value in `conditionsSatisfied` ([Graph schema](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta)).

### Inferences
- **Agent gaps for the detector.** Agent user accounts silently fall outside every "All users" CA policy unless an agent-specific policy exists. A compromised or abused agent user will show `conditionalAccessStatus=notApplied` on sign-ins. Baseline sign-ins with a populated `agent` field separately.
- **Device code phishing.** Remains relevant wherever the authentication-flows policy is absent. Signal: `originalTransferMethod=deviceCodeFlow` for users who never used it, from a new ASN.

### Gaps
- Microsoft-managed CA policies (for example "MFA for admins accessing Microsoft admin portals", "MFA for per-user MFA users", "Block legacy authentication", "Block device code flow", "MFA for high-risk sign-ins") were not fetched in this pass. I could not verify their current 2026 set or how they appear in `appliedConditionalAccessPolicies` (they appear by display name "Microsoft-managed policy" per general knowledge, unverified).
- Not fetched: the authentication strength docs (built-in "Phishing-resistant MFA" strength and the `authenticationStrength` object in applied policies). Which attacks they stop needs a primary source.
- No primary 2025-2026 source fetched on trusted named location abuse (attackers egressing from customer VPN or cloud ranges added as trusted). The CAE doc warns against adding shared or non-dedicated egress IPs to trusted named locations "as it can weaken security" ([MS Learn CAE](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation)). That is the closest Microsoft statement found.
