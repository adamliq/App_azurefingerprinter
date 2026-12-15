# The AI-created Entra ID attack surface reachable from outside a tenant (2025-2026)

Scope note: this covers external attack paths only. Every finding is labelled **[In the wild]**, **[PoC/research]** or **[Theoretical]**. Research cut off at 15 tool calls (December 2026). Several items come from secondary press coverage; this is noted where it applies.

## 1. Microsoft Entra Agent ID: what it is, how agents authenticate, where their sign-ins are logged, and known abuse

### Takeaway
Agent ID adds three object types that sit on top of the existing identity types. The **agent identity blueprint** behaves like an application, the **agent identity** like a service principal, and the **agent's user account** like a user. Credentials live only on the blueprint. Sign-ins carry a new `agentSignIn` event type and `agentType` property, but they are spread across all four existing sign-in log types; there is no separate log category. The first published external abuse is Proofpoint's "BluePhishing" (November 2026). It is a proof of concept: an attacker gets a victim to consent to a malicious multitenant blueprint, which then gives the attacker app-only Graph access inside the victim's tenant.

### Cited Findings
**Object model and authentication**
- An agent identity is a special service principal. Its blueprint defines the authentication settings and holds any client credentials. — [MS Learn: Agent identities overview](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)
- How the agent authenticates depends on the mode:
  - **Multi-instance mode:** the blueprint authenticates and issues an impersonation token, which the agent identity uses as a client assertion.
  - **Single-instance mode:** the blueprint and the agent share a client ID and the agent requests tokens directly.
  - **Public clients:** use auth code + PKCE with no credential.
  - Credential types allowed on a blueprint: federated identity credentials, certificates, and client secrets. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)
- An agent can request three kinds of token:
  - app tokens, where the subject is the agent;
  - incoming tokens, where the audience is the agent;
  - delegated user tokens, where the subject is the user and the agent is the "actor". — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)
- Agents do not use passwords, SMS, passkeys or authenticator apps. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)
- Agent identities are single-tenant. Blueprints can be **multitenant**: a blueprint can be added to other tenants, where it creates tenant-local agent identities. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)
- An agent can optionally have an "agent's user account": a real Entra user object, flagged as an agent and linked 1:1 to the agent identity. It is used for systems that require a user account. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)
- A **sponsor** (a human user or group) can be recorded as accountable for an agent. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)

**Sign-in logs**
- The `agentSignIn` sign-in event type holds the agent properties. Agents can sign in with delegated or app-only permissions, so "their sign-ins might appear across each of the four sign-in log types": interactive, non-interactive, service principal and managed identity. — [MS Learn: Agent ID logs](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents) (page updated 2026-12-08)
- Portal filters are "Agent type" (Agent ID user / Agent Identity / Agent Identity Blueprint / Not Agentic) and "Is Agent". — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)
- Graph beta example for agent sign-ins in the service principal log: `GET /beta/auditLogs/signIns?$filter=signInEventTypes/any(t: t eq 'servicePrincipal') and agent/agentType eq 'AgentIdentity'`. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)
- Microsoft guidance warns that existing monitoring rules may not recognise the new agent types, which can create a blind spot. It also says agent identities accessing resources show up in the service principal sign-in logs as agentType "agent ID user". This is a search snippet only and was not verified on the page. — [Zero Trust Assessment AI_162](https://microsoft.github.io/zerotrustassessment/hi/docs/workshop-guidance/AI/AI_162)
- A separate Microsoft service-to-service sign-in stream, "MicrosoftServicePrincipalSignInLogs", was announced in public preview. This is a search snippet. — [Entra blog](https://techcommunity.microsoft.com/blog/microsoft-entra-blog/-/4436814)

**Audit logs**
- Agent activity is logged under the base object type, with an `agentType` value:

  | Agent action | Audit activity | `agentType` |
  |---|---|---|
  | Blueprint created | "Add application" | `agenticApp` |
  | Agent identity created | "Add service principal" | `agenticAppInstance` |
  | Agent user created | "Add user" | `agentIDuser` |

  — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)
- Other `agentType` values are `agentIdentityBlueprintPrincipal` and `notAgentic`. Graph only returns some values if you send `Prefer: include-unknown-enum-members`. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)
- `blueprintId` links an agent identity to its blueprint. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)
- Schema changes: `initiatedBy.app` now uses `auditAppIdentity`, and a new `auditActivityPerformer` type was added. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)

**Controls**
- Conditional Access can block all agent identities, allow only specific ones, or block risky agents using ID Protection signals. This comes from the Microsoft docs via search snippet. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)

**BluePhishing (Proofpoint, published 7–9 Nov 2026) [PoC/research; no in-the-wild activity identified]** — [Proofpoint](https://www.proofpoint.com/us/blog/threat-insight/BluePhishing-Initial-Access-via-Third-Party-Agent-Blueprint-Consent)

The attack chain:
1. **Blueprint setup.** In the attacker's tenant, the blueprint is set to `signInAudience=AzureADMultipleOrgs`. This setting is not exposed in the portal and has to be set through Graph, PowerShell or the manifest. The attacker adds a client secret, required resource access and inheritable permissions.
2. **Consent.** The victim is sent an admin or user consent link that uses the `.default` scope.
3. **Blueprint principal.** Consent creates a blueprint principal in the victim tenant. It is automatically given `AgentIdentity.CreateAsManager`, and that permission cannot be revoked.
4. **Agent creation.** The attacker takes a client-credentials token for the victim tenant and POSTs to `servicePrincipals/Microsoft.Graph.AgentIdentity` to create an agent. This needs a sponsor user's object ID, and the sponsor can be removed afterwards.
5. **Graph access.** The attacker uses the autonomous-agent flow to get a Graph token for the agent. The demo used `User.Read.All` and `Group.Read.All` through GraphRunner.

Other details from the write-up:
- **What the attacker needs:** the victim tenant ID and a sponsor object ID. Both can be obtained without authenticating, through user enumeration and the OpenID configuration endpoint.
- **Telemetry:**
  - audit events "Add application" and "Add service principal";
  - token claims `idtyp=app`, `roles` including `AgentIdentity.CreateAsManager`, and `appidacr`;
  - the blueprint appId is the same in every victim tenant, so it works as an IOC.
- **Inherited permissions:** these are not visible in the portal or in Graph and can only be seen by inspecting the token. Silent inheritance was seen only for delegated permissions granted through user consent.
- **Microsoft response:** Microsoft was notified before publication. Microsoft already blocks some high-risk Graph permissions for agents, for example `User.ReadWrite.All`.
- **MC1506733:** according to Proofpoint, this message center post says default Entra users will be able to create agent blueprints by default from November 2026, which widens the attack surface.

### Inferences
- An external attacker who abuses an agent blueprint will appear in the victim tenant's **service principal sign-in logs**, with `agentType` set to a blueprint or agent identity, not in a new log table. Detections keyed on `ServicePrincipalSignInLogs` will see the activity but will not label it as agentic unless they parse the new `agent` / `agentType` fields.
- BluePhishing is classic illicit consent applied to a new object type. Hunt for "Consent to application" / "Add service principal" events where `agentType != notAgentic` and the app owner tenant is external.

### Gaps
- No Microsoft-confirmed in-the-wild abuse of Agent ID was found.
- No confirmed Log Analytics / Sentinel table name or column schema for the agent fields was found (for example, whether `ServicePrincipalSignInLogs` has an `Agent` column). Only the Graph and portal representations were confirmed.
- The exact text of MC1506733 was not checked; it comes from Proofpoint only.

## 2. Copilot Studio and Microsoft 365 Copilot: external attacks and their identity footprint

### Takeaway
Three classes of external attack are documented:
1. **CoPhish** (Datadog, October 2025): OAuth consent phishing hosted on copilotstudio.microsoft.com, with the token forwarded from Microsoft IP addresses.
2. **Zero-click prompt injection:** EchoLeak CVE-2025-32711 against M365 Copilot (CVSS 9.3, fixed server-side May 2025).
3. **Zenity's AgentFlayer / AIjacking** of Copilot Studio agents (2025), leading to data exfiltration.

All are research or PoC; no in-the-wild exploitation is confirmed. Of the three, only CoPhish leaves a clear Entra identity footprint (consent, app credential addition, token use). Prompt-injection exfiltration runs under the victim's or the agent's own legitimate session.

### Cited Findings
**CoPhish [PoC/research]** — [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/cophish-using-microsoft-copilot-studio-as-a-wrapper)
- **Setup.** The attacker builds a Copilot Studio agent with "Authenticate manually" settings that point at a malicious multitenant app registration with a client secret. The reply URL is `token.botframework.com`. The agent's demo website on copilotstudio.microsoft.com is used as the lure.
- **Token theft.** After the victim consents, the sign-in topic stores the token in `User.AccessToken`. A backdoored HTTP action in that topic sends the token to the attacker.
- **Evasion.** The token is forwarded from Microsoft IPs and Copilot domains, so victims may not see suspicious outbound traffic. Same source, also [BleepingComputer](https://www.bleepingcomputer.com/news/security/new-cophish-attack-steals-oauth-tokens-via-copilot-studio-agents/).
- **Scenario 1 (internal unprivileged user).** Limited to scopes that users can still consent to by default, for example `Mail.ReadWrite`, `Mail.Send`, `Chat.ReadWrite`, `Calendars.ReadWrite` and `Notes.ReadWrite`.
- **Scenario 2 (external tenant).** Works against Application Administrators or Cloud Application Administrators, who can consent to any delegated scope (`Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Application.ReadWrite.All`). User consent policies do not restrict these roles.
- **Detection telemetry:**

  | Source | Event |
  |---|---|
  | Entra audit / M365 audit | "Consent to application" |
  | Power Platform | `BotCreate` |
  | Power Platform | `BotComponentUpdate` on `*.topic.Signin` |
  | Entra | Credentials added to rarely used apps |

- **What Datadog did not cover:** no sign-in-log fields or queries (decoded token claims `app_displayname`, `appid` and `scp` only) and no observed campaigns.
- **Microsoft response:** Microsoft said it plans to fix the issue, but no fix details were found. — [BleepingComputer](https://www.bleepingcomputer.com/news/security/new-cophish-attack-steals-oauth-tokens-via-copilot-studio-agents/)

**EchoLeak CVE-2025-32711 [PoC/research; Microsoft says not exploited]**
- Found by Aim Labs. It was a zero-click data theft from M365 Copilot triggered by a crafted email, scored CVSS 9.3. It was reported in January 2025, fixed server-side in May 2025, and given a CVE in June 2025. Aim called the class an "LLM Scope Violation". — [SecurityWeek](https://www.securityweek.com/echoleak-ai-attack-enabled-theft-of-sensitive-data-via-microsoft-365-copilot/); [The Hacker News](https://thehackernews.com/2025/06/zero-click-ai-vulnerability-exposes.html); [Dark Reading](https://www.darkreading.com/application-security/researchers-detail-zero-click-copilot-exploit-echoleak)

**Zenity: Copilot Studio AIjacking / AgentFlayer [PoC/research]**
- **AIjacking demo (2025).** A replica of a Microsoft-showcased customer-service agent with an email trigger was hijacked by a prompt-injection email. The hijack led to full data exfiltration, including CRM data. — [Zenity Labs](https://labs.zenity.io/p/a-copilot-studio-story-2-when-aijacking-leads-to-full-data-exfiltration-bc4a); [CSA repost](https://cloudsecurityalliance.org/articles/a-copilot-studio-story-2-when-aijacking-leads-to-full-data-exfiltration); [Office365itpros](https://office365itpros.com/2025/07/15/copilot-studio-vulnerability/)
- **AgentFlayer (Black Hat USA 2025).** 0-click exploit chains against ChatGPT, Copilot Studio and other agents. — [Zenity](https://zenity.io/research/agentflayer-vulnerabilities)
- **Exposed agents.** A claim of more than 3,000 exposed Copilot Studio agents appears only in secondary coverage and is unverified. — [WindowsForum](https://windowsforum.com/news/agentflayer-zero-click-hijacks-threaten-enterprise-ai.377496/)

### Inferences
- **EchoLeak and AIjacking** leave little attacker-attributable telemetry in Entra.
  - The data access happens under Copilot's or the agent's legitimate identity or connection.
  - The attacker's only inbound action is sending an email.
  - Evidence would be in M365 / Purview Copilot interaction audit and Power Platform logs, not in sign-in logs.
- **CoPhish token replay** produces victim-tenant non-interactive sign-ins and Graph activity attributed to the attacker's multitenant appId. It does not produce a new interactive sign-in.

### Gaps
- No vendor published sign-in-log KQL for CoPhish token use.
- The Microsoft fix or status for CoPhish was not confirmed.
- The primary Zenity numbers were not verified.

## 3. Malicious or AI-themed OAuth apps in consent phishing, and Microsoft's 2025 user consent default changes

### Takeaway
OAuth app impersonation and consent phishing against M365 were active in the wild throughout 2025-2026:
- Proofpoint saw roughly 3,000 accounts and more than 900 environments targeted in 2025, using fake RingCentral, SharePoint, Adobe and DocuSign apps.
- Abnormal saw fake Teams invite apps in November 2025.
- EvilTokens PhaaS compromised more than 340 organisations in about five weeks in 2026.

**No reliable primary source was found for consent phishing that specifically uses fake ChatGPT, "AI assistant" or notetaker apps.** The AI-specific evolution that is documented is consent phishing through Copilot Studio (CoPhish) and agent blueprints (BluePhishing). Microsoft tightened the default user consent policy in 2025 (MC1097272) and expanded it again in late 2025.

### Cited Findings
- **Proofpoint fake Microsoft OAuth apps [In the wild].**
  - First seen in early 2025 and still active.
  - The apps impersonate RingCentral, SharePoint, Adobe and DocuSign and act as lures into Tycoon PhaaS MFA phishing.
  - Nearly 3,000 user accounts in more than 900 M365 environments were targeted in 2025.
  - Proofpoint notes Microsoft's planned default change requiring admin consent for third-party apps (due around August 2025).
  - — [Proofpoint](https://proofpoint.com/us/blog/threat-insight/microsoft-oauth-app-impersonation-campaign-leads-mfa-phishing)
- **Abnormal fake Teams meeting invites [In the wild], November 2025.** The lure leads to an unverified app called "Please Confirm Attendance – Meeting Request" and a Microsoft-branded consent page. — [Abnormal](https://abnormal.ai/blog/fake-microsoft-teams-invite-oauth-app-phishing)
- **EvilTokens PhaaS [In the wild].** Launched in February 2026 and compromised more than 340 M365 organisations in about five weeks. This comes from secondary coverage. — [The Hacker News](https://thehackernews.com/2026/05/the-new-phishing-click-how-oauth.html)
- **MC1097272 (17 June 2025, updated 18 July 2025).**
  - The Microsoft-managed policy `microsoft-user-default-recommended` replaced the legacy default for tenants that use the default setting.
  - It blocks user consent to `Files.Read.All`, `Files.ReadWrite.All`, `Sites.Read.All` and `Sites.ReadWrite.All`.
  - Sources disagree on when enforcement started: July 2025 per a Microsoft Q&A answer, mid-August 2025 per later blogs.
  - — [Office365itpros](https://office365itpros.com/2025/06/19/app-consent-policy-user-app-consent/); [MC archive](https://mc.merill.net/message/MC1097272/v/2025-06-17T23-24-21-433Z); [MS Q&A](https://learn.microsoft.com/en-us/answers/questions/5556903/admin-approval-prompt-for-sites-read-all-delegated); [Datadog](https://securitylabs.datadoghq.com/articles/cophish-using-microsoft-copilot-studio-as-a-wrapper)
- **November 2025 expansion.** The Microsoft-managed policy now blocks 20 more permissions, in line with the Secure Future Initiative. A table updated May 2026 lists 24 excluded permissions. — [Topedia](https://blog-en.topedia.com/2025/11/microsoft-managed-default-app-consent-policy-now-blocks-20-additional-permissions/)
  - Datadog had said the late-October 2025 update would block all remaining "gap" permissions except `Notes.ReadWrite`. — [Datadog](https://securitylabs.datadoghq.com/articles/cophish-using-microsoft-copilot-studio-as-a-wrapper)
- **Admin roles are not covered.** None of these policies restrict consent by Application Administrators or Cloud Application Administrators. — [Datadog](https://securitylabs.datadoghq.com/articles/cophish-using-microsoft-copilot-studio-as-a-wrapper)
- **Authoritative current list.** The Microsoft Learn page lists the current exceptions, including some mail and calendar scopes. — [MS Learn: manage app consent policies](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-app-consent-policies)

### Inferences
- Because default consent is now tightened, attackers are likely to move towards:
  - targeting admin-role holders (CoPhish scenario 2);
  - device-code phishing;
  - agent blueprint consent (BluePhishing), especially once MC1506733 lets default users create blueprints.

### Gaps
- No primary-source report was found of fake ChatGPT, AI assistant or notetaker OAuth apps in Entra consent phishing in 2025-2026. This should not be asserted without further sourcing.

## 4. MCP servers and AI agent frameworks holding Entra tokens or secrets; secrets leaked by AI tooling

### Takeaway
MCP and agent configurations commonly hold plaintext long-lived credentials, and the volume of leaked AI-related secrets is growing fast. The most important Entra-specific event is Microsoft's November 2026 report:
- An **agentic offensive framework, ARTEX**, mined GitHub for leaked **Entra app client secrets** and AI service keys.
- It signed in as service principals across dozens of apps and multiple tenants.
- In one case it went from finding the secret to exfiltrating Key Vault contents in about five minutes.

This is **[In the wild]** and has a documented Entra telemetry footprint.

### Cited Findings
**Microsoft, 5 November 2026: ARTEX [In the wild; actor not named]** — [Microsoft Security Blog](https://microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets)
- **What it targeted:** Entra app client secrets, AI-service keys, OAuth apps with access to Foundry Tools (formerly Cognitive Services), storage keys, connection strings and similar.
- **Timeline:**
  - GitHub secret-search volume began in August 2026.
  - Service principal sign-ins from 199.19.77.84 (and the Tor exit 199.19.77.18) began as early as 28 October 2026.
  - 65.87.223.26 attempted to obtain App Service tokens.
  - 157.22.126.128 performed reconnaissance of AI workloads on Azure AI services.
- **Access method:**
  - The agent signed in with valid leaked application credentials across dozens of applications in multiple tenants.
  - A compromised multitenant vendor app credential was used to reach downstream tenants.
  - Post-access actions included enumerating subscriptions and AI model deployments, reading Key Vault, searching Azure DevOps, using Azure Run Command, and searching Graph / SharePoint / OneDrive / mail.
  - When API versions failed, the agent adapted and reached HTTP 200 within about 28–80 seconds.
- **Telemetry:**
  - Service principal and non-interactive sign-ins, including failures with **AADSTS7000215** (invalid secret) and **AADSTS7000222** (expired secret).
  - A failure followed by a success should be treated as urgent.
  - Hunting tables used: `EntraIdSpnSignInEvents`, `GraphAPIAuditEvents`, `CloudAppEvents`, `CloudAuditEvents` and `CloudStorageAggregatedEvents`.
- **Detections named:** Defender XDR "Multiple service principal sign-ins from a single IP" and "Potentially compromised OAuth application"; Defender for Identity "Suspicious service principal sign-in after credential addition".
- **Mitigations named:**
  - workload-identity Conditional Access (needs Workload ID Premium);
  - remove secrets, certificates and federated credentials, including any the attacker added;
  - move to managed identities;
  - app management policies to restrict secrets;
  - honey tokens.

**Other research**
- **Trend Micro [Research]:** many MCP configs store credentials in plaintext `.env` or JSON files. MCP servers grew from 714 in January 2025 to 16,098 in July 2025. — [Trend Micro](https://trendmicro.com/vinfo/us/security/news/vulnerabilities-and-exploits/beware-of-mcp-hardcoded-credentials-a-perfect-target-for-threat-actors)
- **GitGuardian [Research]:** of about 3,800 public MCP-server repos, 202 leaked at least one secret. — [GitGuardian](https://blog.gitguardian.com/a-look-into-the-secrets-of-mcp/)
- **Hush Security:** one in eight credential slots in public MCP configs contained hardcoded secrets. This comes via search snippet. — [TechTarget](https://www.techtarget.com/cybersecurity/news/366650977/Hardcoded-credentials-in-public-MCP-files-open-door-to-cyberattacks)
- **Trail of Bits [Research, April 2025]:** MCP credentials leak through insecure config files and chat logs. OAuth 2.1 was added to MCP in March 2025. — [Trail of Bits](https://blog.trailofbits.com/2025/04/30/insecure-credential-storage-plagues-mcp/)
- **Pillar Security [Theoretical/research]:** a stolen OAuth token held by an MCP server lets an attacker stand up their own MCP instance. This comes via search snippet. — [CSO Online](https://csoonline.com/article/4023795/top-10-mcp-vulnerabilities.html)
- **Okta (June 2025):** common ways of authorising AI agents expose highly privileged secrets. — [Okta](https://www.okta.com/blog/threat-intelligence/the-secrets-agentic-ai-leaves-behind/)
- **GitGuardian figures via secondary roll-up:** 28.65M new hardcoded secrets on public GitHub in 2025 (+34%), and 1,275,105 leaked AI-service secrets in 2025 (+81%). — [Security Boulevard](https://securityboulevard.com/2026/12/the-state-of-non-human-identity-in-2026-50-statistics-every-one-sourced/)

### Inferences
- **Leaked app secret replay** shows up in `AADServicePrincipalSignInLogs` from an unusual IP, often after AADSTS7000215/7000222 failures, followed by Graph or ARM activity. This is the core detection pattern for this vector.
- **Attackers using AI** (the ARTEX case) shortens the time from leak to exploitation to minutes. Alerts on sign-ins from new IPs must therefore be near-real-time.

### Gaps
- No public case was found of an MCP server specifically leaking an Entra refresh token or client secret that was then abused in the wild. The MCP findings are about generic secret leakage.

## 5. LLMjacking against Azure OpenAI / AI Foundry: stolen keys versus Entra authentication, and where it is logged

### Takeaway
LLMjacking is **[In the wild]**:
- Sysdig coined the term in 2024 and published updates through 2025.
- Microsoft's DCU sued Storm-2139 (December 2024; named defendants February 2025) for abusing Azure OpenAI with **API keys** scraped from public sources.
- Because key-based use of Azure OpenAI bypasses Entra, the key abuse itself produces no Entra sign-in. The Entra footprint appears only when the attacker uses stolen Entra credentials (a service principal or user) to list or retrieve keys, or to use Entra-authenticated inference. The ARTEX campaign above is an example of this (reconnaissance of Azure AI resources).

### Cited Findings
- **Sysdig.** LLMjacking means using stolen credentials to access a victim's LLMs. Attackers' keycheckers validated credentials against 10 AI services including Azure. Access is resold through oai-reverse-proxy, and the victim pays the bill. A 2025 update reported more than a dozen proxies using stolen credentials across OpenAI, AWS and Azure. — [Sysdig (2024)](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/); [Sysdig DeepSeek update](https://sysdig.com/blog/llmjacking-targets-deepseek)
- **Storm-2139.**
  - Used Azure OpenAI API keys scraped from public sources.
  - Its "de3u" tool generated DALL-E images and bypassed content filters.
  - Structure: creators, providers and users.
  - Sources show no use of Entra for initial access.
  - — [Hackread](https://hackread.com/microsoft-storm-2139-llmjacking-azure-ai-exploitation); [The Hacker News](https://thehackernews.com/search/label/Digital%20Crimes)
- **ARTEX (November 2026).** Leaked Entra app credentials were used to enumerate AI model deployments and to validate compromised Azure AI resources. 157.22.126.128 performed reconnaissance of AI workloads. — [Microsoft](https://microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets)
- **CSA (June 2026).** A research note covers LLMjacking evolving into "offensive agentic tools". It was not read in full. — [CSA PDF](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_research_note_llmjacking-evolved-offensive-agentic-tools_20260626-csa-styled.pdf)

### Inferences (not directly sourced; based on standard Azure behaviour)
- **API-key requests** to Azure OpenAI appear only in resource-level diagnostic logs (Cognitive Services request logs), not in Entra sign-in logs.
- **Key retrieval** (`listKeys` on `Microsoft.CognitiveServices/accounts`) appears in the Azure Activity log, attributed to the Entra principal that made the call.
- **Entra-authenticated inference** produces user or service principal sign-ins to the Cognitive Services resource.
- Disabling local auth (keys) moves all of this abuse into Entra telemetry.

### Gaps
- No primary source was found that lists the exact Entra sign-in resource names or Activity-log operations for Azure OpenAI abuse.
- No public sizing of Azure-specific LLMjacking cost or volume for 2025-2026 was found.

## 6. Non-human identity attacks (SP secret theft, federated credential abuse) and how AI agents increase NHI volume

### Takeaway
Service principal credential theft and replay is the dominant observed external NHI attack path, shown most clearly by ARTEX in 2026. Microsoft's remediation guidance now explicitly includes removing **federated credentials** an attacker may have added. AI agents are driving NHI growth: one report counts 79 AI-agent identities per human. Ratio estimates vary widely by methodology.

### Cited Findings
- **Service principal compromise steps (ARTEX).** Attackers replayed leaked SP secrets and compromised a multitenant vendor credential to pivot downstream. Remediation includes removing every client secret, certificate and **federated credential**, including any the attacker added. Issued tokens stay valid until they expire. — [Microsoft](https://microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets)
- **Agent blueprints carry the same exposure as app registrations.** Blueprints can hold client secrets, certificates or federated credentials, so a stolen blueprint secret gives access to every agent identity created from that blueprint. In multi-instance mode the blueprint impersonates them. — [MS Learn](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities) **[Theoretical; inference from docs]**
- **NHI-to-human ratios:**

  | Source | Ratio | Notes |
  |---|---|---|
  | [Entro H1 2025](https://www.helpnetsecurity.com/2025/07/31/enterprise-non-human-identity-risk/) | 144:1 | Up from 92:1; +44% YoY across 27M NHIs |
  | [CyberArk 2025](https://venturebeat.com/security/machine-identities-outnumber-humans-82-to-1-legacy-iam-cant-keep-up) | 82:1 | Survey |
  | [Palo Alto Networks 2026](https://www.helpnetsecurity.com/2026/05/14/2026-identity-security-landscape-report/) | 109:1 | Includes 79 AI agent identities per human |
  | [CSA](https://labs.cloudsecurityalliance.org/research/csa-whitepaper-nonhuman-identity-agentic-ai-governance-v1-cs/) | 45:1 average | Up to 144:1 in cloud-native environments |

- **SANS 2026 survey:** 76% of organisations reported growth in NHI use. — [Infosecurity Magazine](https://www.infosecurity-magazine.com/news/governance-gaps-agents-76-increase/)
- **Methodology caveat:** survey ratios and telemetry ratios are not comparable. — [Security Boulevard](https://securityboulevard.com/2026/12/the-state-of-non-human-identity-in-2026-50-statistics-every-one-sourced/)
- **AI-service secret leaks:** up 81% in 2025 to about 1.28M. — [Security Boulevard / GitGuardian](https://securityboulevard.com/2026/12/the-state-of-non-human-identity-in-2026-50-statistics-every-one-sourced/)

### Inferences
- AI adoption grows the external attack surface in Entra in four ways:
  1. more app registrations, service principals and blueprints, each with credentials;
  2. more multitenant apps and blueprints that external tenants can be consented into;
  3. more secrets in developer and MCP configs;
  4. AI-driven tooling that finds and uses those secrets in minutes.
- Most of this appears in **service principal sign-in logs** and the **audit log** ("Add service principal", "Update application – Certificates and secrets management", "Consent to application"), now with `agentType` fields.

### Gaps
- No 2025-2026 public in-the-wild case was found that specifically abused federated identity credentials (for example, a GitHub OIDC trust) against Entra. This is mentioned only as a remediation item.
- No Astrix- or Oasis-specific statistics were retrieved.
- No vendor data was found on the share of Entra service principals that are AI agents.
