# entraprint: design

Entraprint applies the PLoB approach (*Post-Logon Behaviour Fingerprinting and Detection*,
Splunk, Aug 2025) to **Microsoft Entra ID sign-in logs**, as diagnostic settings stream them to
Azure Event Hubs. It is a sibling of fortiprint, which does the same for FortiGate traffic, and
it keeps fortiprint's pipeline, detection rules and analyst. What changes is the entity (an
identity rather than an IP) and the signals.

PLoB looks at Windows 4624/4688 events: who logged on and which processes they ran. Entraprint
asks the same question of a cloud identity: **once it signs in, from where, with what client,
to which apps and resources, and how?**

## 1. Pipeline

```
Event Hub  {"records": [...]}  (SignInLogs, NonInteractiveUserSignInLogs,
        │                       ServicePrincipalSignInLogs, ManagedIdentitySignInLogs)
        │  eventhub.py       consumer → hourly JSONL files, write-then-checkpoint (at-least-once)
        │  parser.py         record → SignIn(ts, identity, app, resource, ip, asn, geo, client,
        │                    platform, auth requirement, protocol, CA, risk, error, credential…)
        │                    de-duplicated on sign-in id
        ▼
  sessionize.py              per identity: a new session after idle_gap (2 h) without sign-ins,
        │                    or after max_session (24 h); whole session analysed by default
        ▼
  aggregate.py               one edge per (IP, app, resource, client) + session context:
        │                    platforms, credentials, protocols, risk, CA, MFA, travel, token burst
        ▼
  baseline.py                per-identity history (IPs, ASNs, countries, apps, resources, clients,
        │                    platforms, credentials, hours, last location) + ASN popularity
        ▼
  fingerprint.py             Key Signals (novelty / pace / structure) placed first, then the summary
        │                    → text (for neural embedders) + weighted tokens (for the local embedder)
        ▼
  embed.py / store.py        hashing (default, local) | sentence-transformers | OpenAI;  NumPy | Milvus
        ▼
  engine.py                  OUTLIER: best baseline match < outlier_threshold
        │                    CLUSTER: near-identical sessions from ≥3 different identities, carrying signals
        ▼
  analyst.py                 context-aware triage: heuristic (offline) | Claude (JSON-schema output)
```

`embed.py`, `store.py`, the detection rules in `engine.py` and the analyst's structure are
fortiprint's, unchanged apart from names. The hashing embedder produces the same vectors for the
same tokens, so a future browser or KQL port can reuse fortiprint's JavaScript hash.

### Why the whole session, not the first 15 minutes

fortiprint fingerprints only the first 15 minutes after a host becomes active, as PLoB does.
Entraprint analyses whole sessions by default (`window=0`), for two reasons:

* Sign-ins are sparse. A user produces tens of sign-ins a day where a host produces thousands
  of flows, so a whole day still fits in one readable fingerprint.
* The "logon" is not where the attacker shows up. A stolen session cookie or refresh token is
  replayed *during* the victim's working day, from the attacker's network. In the demo,
  Jane's session starts in Sydney at 08:40, and the replay from Amsterdam arrives at 11:05.
  A 15-minute window would discard it.

`--window 900` restores the PLoB behaviour. `max_session` (24 h) stops always-on service
principals from forming a single endless session.

## 2. How PLoB concepts map to sign-in data

| PLoB (Windows)                    | entraprint (Entra ID)                                                        |
|-----------------------------------|-------------------------------------------------------------------------------|
| User + host identity              | User (UPN) or workload identity (`sp:<servicePrincipalId>`)                   |
| Logon event 4624                  | Identity signs in after `idle_gap` without sign-ins                           |
| Process tree (4688)               | Edges: (IP, application, resource, client), with successes, failures and error codes |
| Novel command line for this user  | Country, network, app, resource, client, platform or credential this identity has never used |
| Rapid execution (mean delta)      | Token bursts across many resources; impossible travel; failure bursts; MFA fatigue |
| Many child processes              | Legacy auth, device-code/ROPC flows, Identity Protection risk, CA blocks, scripted clients |
| Neo4j graph                       | `graph.py`: Identity → Session → Resource, Session → IP                      |
| text-embedding-3-large + Milvus   | Pluggable embedder and store; the default runs fully offline                  |
| Outlier < 0.92 / Cluster > 0.99   | Same two rules (`entraprint tune` for the outlier threshold)                  |
| Context-aware AI analyst          | Prompt changes with the anomaly type; JSON output with risk score             |

## 3. Parsing Event Hub records

* **Envelope.** Each Event Hub message body is `{"records": [...]}`. Each record carries
  `time`, `category`, `callerIpAddress`, `identity` and so on, with the sign-in under
  `properties`. AuditLogs records are read separately (see section 8); other categories are
  skipped. Records in the Graph `auditLogs/signIns` shape, which has no envelope, are accepted
  too.
* **Identity.** For users the key is the UPN in lower case, falling back to `userId`. For
  service principals and managed identities it is `sp:<servicePrincipalId>`: names are not
  unique, but the id is. Reports show the display name next to it.
* **Client.** For users this is `clientAppUsed`. For workload identities it is
  `clientCredentialType` (`clientSecret`, `clientAssertion`, `federatedIdentityCredential`,
  `managedIdentity`). The credential key id, thumbprint or federated credential id is kept
  separately.
* **Outcome.** Every sign-in is exactly one of these:
  * *success:* error code 0;
  * *interrupt:* the user was asked for more, for example 50074/50076 (MFA required) or 50140
    (keep me signed in);
  * *failure:* any other error code.

  An interrupt is not a failure. During a spray, 50076 means *the password was right*. The demo
  plants one such attempt, and the analyst's recommended actions point it out.
* **Platform.** `deviceDetail.operatingSystem` plus a version-free client family (`Edge`,
  `Outlook-iOS`, `python-requests`, `axios`, ...), so that browser updates don't look new.
* **At-least-once delivery.** Event Hub can redeliver a message after a consumer restart. The
  reader de-duplicates on (category, sign-in id), and the demo's live file contains three
  redelivered messages.
* **ASN.** `autonomousSystemNumber` is missing from some records, including the supplied user
  sample. An ASN of 0 means unknown, and unknown is never treated as a new network.
* **Names that aren't accounts.** A sign-in that fails with 50034 (the account does not exist)
  is not keyed on the name that was tried. It is keyed on the source network, as
  `probe:AS<n>`, and the name is kept as the session's target. A run of guesses then becomes one
  session per network, and made-up names never become identities.
* **Source copies.** A sign-in that tells its sender something about a credential is also
  copied into its network's `probe:AS<n>` session. That covers a wrong password (50126,
  50053), a right password stopped by Conditional Access (53000 to 53004, 530032) or by an
  unknown client id (700016), MFA demanded of an ROPC sign-in (50076/50079/50074; ROPC can't do
  MFA, so only a script gets there), and a bad client secret (7000215/7000222). The identity
  keeps its own copy (section 6).
* **Lineage and policy detail.** The parser also keeps `sessionId`, `uniqueTokenIdentifier`,
  `originalTransferMethod`, the `agent` property of Entra Agent ID sign-ins, and per policy
  which MFA-granting policies did not apply (`notApplied`, `notAppliedAllAppsExclusion`).
* **Outside the tenant.** The parser keeps `userType`, `homeTenantId` and
  `crossTenantAccessType` for users, and `appOwnerTenantId` for workload identities. A user is a
  guest when the type is `Guest` or the home tenant differs from the tenant. An app is external
  when its owner tenant is neither this tenant nor Microsoft's.

## 4. The fingerprint: signals first

```
Key Signals: First sign-in from countries: NL | Resources new for this identity: Azure Key Vault,
Azure Resource Manager, Windows Azure Active Directory | Impossible travel: Sydney, AU (203.0.113.45)
to Amsterdam, NL (192.0.2.77), 16643 km in 1 min | Networks new for this identity: AS9009 M247 |
Applications new for this identity: ... | User sign-ins from hosting/VPS networks: M247 | Token
burst: 6 distinct resources within 60s | Entra ID Protection risk medium: unfamiliarFeatures |
User sign-ins from scripted HTTP clients: none/axios | ... Session Summary: User Jane Citizen
(jane.citizen@contoso.com.au) active from 2026-12-14 21:40 UTC for 31919s. 35 sign-ins ...
```

| Pillar    | Signal                | Rule (defaults in `config.py`) |
|-----------|-----------------------|--------------------------------|
| Novelty   | `novel_country`       | Country this identity never signed in from: severity 3, or 2 if every attempt from it failed |
| Novelty   | `novel_network`       | ASN never used by this identity |
| Novelty   | `novel_ip`            | Service principal: any new IP (severity 2). User: new IP on a known network (severity 1) |
| Novelty   | `novel_app` / `novel_resource` | App or resource never used; severity 3 for Graph, AAD Graph, ARM, Key Vault, Storage, MDE |
| Novelty   | `novel_client`        | Client or credential type never used (`Exchange ActiveSync`, `clientSecret`...) |
| Novelty   | `novel_platform`      | User: new OS/client family |
| Novelty   | `novel_credential`    | Workload identity: a credential key id never used before (T1098.001) |
| Novelty   | `unusual_hour`        | Session starts more than an hour from any start hour in this identity's history |
| Novelty   | `rare_network`        | An ASN no *other* baseline identity uses: severity 2, or 1 for a user's non-hosting ISP |
| Novelty   | `hosting_network`     | User sign-ins from a hosting/VPS ASN (DigitalOcean, Vultr, M247, AWS...) that is new for them |
| Pace      | `impossible_travel`   | ≥900 km/h over ≥500 km between successful sign-ins, within the session or from the last known location |
| Pace      | `resource_burst`      | ≥5 distinct resources within 60 s: token enumeration (ROADtools, GraphRunner, AzureHound) |
| Pace      | `failure_burst`       | ≥10 failed sign-ins in one session |
| Pace      | `mfa_fatigue`         | ≥3 MFA denials or failures (500121...) |
| Pace      | `auth_cycling`        | From one IP new for this identity: ≥3 different sign-in methods (client + protocol) after a refusal. Severity 3 if a later one succeeded |
| Structure | `legacy_auth`         | IMAP/POP/SMTP/ActiveSync/"Other clients"; severity 3 if one succeeded |
| Structure | `risky_protocol`      | `deviceCode` (severity 3, device-code phishing) or `ropc` (severity 2) |
| Structure | `risky_sign_in`       | Entra ID Protection `riskLevelDuringSignIn` low/medium/high, plus risk event types |
| Structure | `ca_failure`          | Conditional Access blocked a sign-in; names the policies that failed |
| Structure | `ca_evasion`          | After a CA refusal, a success with a different app/platform (users) or resource (workload identities), from an IP new for the identity. Severity 3 (section 7) |
| Structure | `ca_probing`          | ≥3 different sign-in combinations refused by CA, none got in: policy-gap hunting |
| Structure | `ca_not_applied`      | User: a successful sign-in no CA policy evaluated, or a password-only one an MFA policy skipped (Elastic's rule), new for the identity |
| Structure | `ca_gap_client`       | User: first sign-in to Microsoft Authentication Broker or Intune Company Portal from an unmanaged device. Severity 3 |
| Structure | `ca_report_only`      | A report-only policy would have blocked or challenged the sign-in, new for the identity. Severity 1 (corroboration) |
| Pace      | `credential_validation` | Probe: ≥5 real accounts tested from one network, or ≥2 with a password confirmed right. Severity 3 if any was right |
| Structure | `client_id_spoofing`  | Probe: ≥10 client ids the tenant doesn't know (unnamed, or 700016) |
| Pace      | `machine_tempo`       | Person or probe: ≥8 interactive or failed sign-ins within 30 s |
| Structure | `session_multi_network` | User: one `sessionId` used from ≥2 networks, one of them new for the identity. Severity 3 for a hosting network or a client change |
| Structure | `device_code_lineage` | User: non-interactive tokens from a device-code sign-in (`originalTransferMethod`), redeemed from an IP new for the identity |
| Structure | `device_registration` | User: a token for Device Registration Service or Intune Enrollment from an IP new for the identity |
| Structure | `new_device_prt`      | User: a Primary Refresh Token from a device never seen for the identity |
| Novelty   | `dev_tool_client`     | User: Azure CLI, Azure/AAD/Graph PowerShell, VS Code, Bing Search or ADIbizaUX never used before. Severity 3 via ROPC or device code |
| Structure | `risky_change`        | AuditLogs: a consent, app credential, device, MFA method, role or CA change this identity never made before |
| Structure | `trusted_location_mfa_skip` | User: password-only interactive sign-in allowed by a trusted named location, from an IP the identity never used |
| Structure | `scripted_client`     | User sign-ins from HTTP libraries and AI SDKs (`python-requests`, `python-httpx`, `aiohttp`, `OpenAI/Python`, `axios`, `curl`...) |
| Structure | `client_switch`       | One IP new for this identity used both a scripted client and a browser/app client: user-agent spoofing after recon |
| Pace      | `user_enumeration`    | Probe: ≥5 account names that don't exist, tried from one network (severity 3 from 20) |
| Novelty   | `rare_app`            | User: an app no other identity in the tenant has used (consent phishing starts here) |
| Structure | `external_app`        | First sign-in of a workload identity whose app is registered in another tenant |
| Novelty   | `novel_access_path`   | User: a cross-tenant access type (`b2bCollaboration`, `passthrough`, `serviceProvider`...) new for the identity |
| Structure | `ip_churn`            | User: ≥6 IPs with successful sign-ins in one session |
| Structure | `high_failure_ratio`  | ≥30 % failed with ≥5 sign-ins (when there was no failure burst) |

Some rules follow from how sign-ins work:

* Novelty is only judged once an identity has `min_history` (3) sessions. Before that it gets a
  weak `new_identity` signal.
* **Only successful sign-ins become history.** A spray never makes the attacker's network
  "normal" for its victims, and an interrupted attempt never teaches a platform.
* Failed attempts *do* count when looking for novelty, at reduced severity, so a spray's new
  country still shows.
* **Baseline sessions are fingerprinted in time order**, each against the history before it,
  exactly as live sessions are. The baseline therefore contains ordinary novelty, such as a new
  phone IP or a first visit to the Azure portal, and live sessions with the same kind of novelty
  find a neighbour. This is the same rule as in fortiprint, for the same reason.

### Tokens

The hashing embedder weights:

* signal tokens: 2 to 6;
* identity kind: 2, which keeps users, workload identities and probes apart;
* guest, and an app registered in another tenant: 1.5 each;
* apps and resources: about 1 + log(count);
* clients, countries, platforms, protocols, authentication requirements and error codes:
  about 0.5 to 1;
* individual IPs: only 0.15.

Signals dominate the vector direction. Everyday churn, such as a new mobile IP, barely moves it.

## 5. Autonomous AI attack agents (ARTEX and similar)

Agentic attack frameworks such as ARTEX run a planner agent and worker agents, adapt when a step
fails, and may switch to a spoofed user agent after reconnaissance. The FBI has warned about
both behaviours. From the sign-in logs' point of view, an agent holding a stolen password and
refresh token does three things a person does not:

* **It drives an HTTP library.** Agent stacks use `httpx` (which underlies the OpenAI and
  Anthropic SDKs), `aiohttp` or `requests`. The scripted-client pattern matches these anywhere
  in the user agent (`Python/3.11 aiohttp/3.9.5`), not only at the start.
* **It changes method when refused** (`auth_cycling`). A person who mistypes retries the
  *same* method, which never fires this signal. An agent moves on to the next method: ROPC,
  then a legacy protocol, then device code or a stolen refresh token.
* **It changes user agent mid-session** (`client_switch`). Once it has a token, an agent that
  fakes a browser leaves both clients on the same new IP. Faking the user agent is meant to
  avoid the scripted-client signal, and here the evasion itself becomes the signal.

Both signals only count IPs that are new for the identity. An admin who runs a PowerShell
script and uses a browser from their usual office IP does not trigger them. The same admin
doing that from a hotel will, and it is a reasonable thing to check.

The demo plants such an agent against Isla, deliberately quiet:

* it uses a residential proxy in her own city, during her working day;
* it touches only apps and resources she uses anyway;
* so there is no new country, no hosting network, no impossible travel and no token burst.

| Variant (4 seeds) | Before these signals | With them |
|---|---|---|
| As planted: ROPC refused, ActiveSync blocked, then the stolen token | Flagged, NN 0.69 to 0.71 (by the legacy-auth and ROPC rules) | Flagged, NN 0.51 to 0.53, `auth_cycling` and `client_switch` lead |
| Quiet: a browser sign-in stopped by MFA, then the stolen token, with no legacy auth or ROPC | **Not flagged on any seed** | Flagged, NN 0.74 to 0.76, 8/10 likely malicious |

Across the same seeds the lowest benign score did not change, so the signals added no false
positives on the demo. The quiet variant is a test (`test_quiet_agent_without_legacy_or_ropc_is_still_caught`).

There are limits. An agent that fakes a browser user agent from its very first request, never
gets refused, and stays inside the victim's usual apps leaves only `novel_network` and novelty
of hours or resources. Sign-in logs also cannot see what it does with the token (Graph calls,
mailbox reads); that needs Graph activity logs or Defender for Cloud Apps. And none of this has
been tested against real ARTEX traffic: the scenario follows published descriptions of how such
agents behave.

## 6. Attacks from outside the tenant

Three ways in from outside leave a trace in your own tenant's sign-in logs, and each needs
handling the per-identity model would otherwise get wrong.

**Guessing account names.** An agent working through likely names (from LinkedIn, a breach
list, or a generated `first.last` list) produces failed sign-ins for names that don't exist
(50034). Keyed on the name, every guess would be its own identity with one sign-in, and nothing
would connect them. Keyed on the source network, the run becomes one `probe:` session. It
carries `user_enumeration`, the scripted client and the hosting network.

The research behind section 8 found that Entra has most likely not written 50034 rows to the
tenant's log since 2022 (see "What this cannot see" below). So the probe session is built mainly
from codes that *are* logged: every credential-validating failure is also copied into its
source network's session (section 3). An agent spreading one attempt per account across
hundreds of accounts never makes any single account look attacked, but its source session
carries `credential_validation`, severity 3 as soon as one password turned out to be right
(53003, 700016, or 50076 on ROPC). The recommended actions then name the accounts whose
passwords to reset. Probes get no
per-identity novelty: they never succeed, so they never build a history, and judging novelty
against an empty history would fire every novelty signal at once. (An early version did exactly
that. Ordinary username typos then became the nearest neighbour of real attacks, and raised
their scores by up to 0.23.) The real accounts the agent finds fail with 50126 under their own
names and form a cluster, and they also join the source session.

**Consent phishing.** A user is persuaded to grant an app registered in the attacker's tenant
(often posing as an AI assistant or note-taker) access to their mail or files. The app then
signs in with its *own* credentials, from wherever its publisher hosts it. Two halves appear:

* the user signs in to an app nobody in the tenant has used (`rare_app`);
* a workload identity owned by another tenant signs in for the first time (`external_app`).

Both are flagged, and `detect` links them in the report (`related`): the app lists the users
who signed in to it before it started on its own, and the user points to the app's session.
From sign-in logs alone both deliberately stay at *suspicious* (4/10). Sign-in logs cannot tell
a malicious app from a sanctioned one being set up, which produces exactly the same two halves.
Telling them apart needs the consent itself: the permissions granted, the publisher, and whether
it is verified. These are in AuditLogs. When AuditLogs is streamed too, the user's "Consent to
application" joins her session as `risky_change` (section 8), and she becomes *likely malicious*.

Tenant-new apps and identities need an established baseline. At the start of the baseline
window every app is "new" to the store, although it existed long before. So `rare_app` and
`external_app` only fire once the store holds `warmup_days` (3) of history. A sanctioned
third-party app that signs in throughout the baseline is not flagged.

**Partner and guest access.** A breached supplier's guest account is profiled like any member:
its networks, countries, apps and hours. In the demo, the guest's normal days in Brisbane are
not flagged, and a night session from OVH in France with `python-requests` is. A change in the
cross-tenant access path itself (`novel_access_path`) is also a signal, for example a guest
appearing through `passthrough` or a GDAP `serviceProvider` path.

**What this cannot see:**

* **Possibly the enumeration itself.** Microsoft does not document whether sign-ins for
  names that don't exist (50034) reach the tenant's sign-in log. The evidence collected so far
  says they mostly don't. A Microsoft Q&A thread reports that they stopped appearing around
  April 2022, Netwrix (2026) says they are not written, and a Sentinel rule description says
  Entra logs only requests that match existing accounts. If your tenant doesn't log them,
  `user_enumeration` stays silent. The source sessions still form from the attempts against
  real accounts, which are logged. Check your own logs: try a made-up name against your tenant
  and see whether a 50034 row arrives on the Event Hub.
* Enumeration through endpoints that don't create sign-ins (`GetCredentialType`, Autodiscover,
  OneDrive URL probing). Many tools prefer these because they are silent.
* What an external app does with the permissions it was granted. That needs AuditLogs (the
  consent) and Microsoft Graph activity logs (the calls).

Across six seeds (7, 1 to 5) every outside attack was flagged, and the benign baseline traffic
(typos, the sanctioned app, the guest's normal days) was never flagged. There were no false
positives on any seed. (An earlier version had two on seed 3: users on their home ISP for the
first time. They went away when the synthetic data changed, not because of a fix, so expect
cases like them.) The consent-phishing user is the weakest user detection (NN about 0.78),
because the rest of her day is normal. With AuditLogs joined (section 8), her consent is now
part of the evidence and she is triaged *likely malicious*.

## 7. Conditional Access

Conditional Access (CA) decides each sign-in from conditions the client mostly describes itself:
device platform (from the user agent, which Microsoft documents as unverified), client app,
resource, and network location. An attacker with a password or a stolen session, and an agent
even more so, can vary those conditions until a combination no policy covers gets through. The
sign-in log records every step: `conditionalAccessStatus`, and per policy
`appliedConditionalAccessPolicies[].result` (`success`, `failure`, `notApplied`,
`reportOnlyFailure`, `reportOnlyInterrupted`...). `networkLocationDetails` shows whether the IP
was in a trusted named location. Note that a CA refusal (53000, 53003...) is only returned after
the password has been checked, so the attacker learns from it that the password is right.

**Getting past a refusal (`ca_evasion`).** For each session, entraprint keeps the distinct
attempts CA refused, described as *app on platform* for users and *resource via credential* for
workload identities. It then looks at what succeeded afterwards. A success that looks different
from every refused attempt, from an IP the identity has never used, is the gap being found. The
same rule catches a user who changes their user agent from Windows to Linux, the agent of
section 5 changing from a blocked legacy protocol to a stolen refresh token, and a leaked
workload secret moving from a VPS to an Azure VM inside the allowed location. People retry from
where they are, so successes from the identity's known IPs don't count. Without a success,
three or more different refused combinations are `ca_probing` (the MFASweep pattern).

**No policy applied (`ca_not_applied`).** A sign-in that no policy evaluated is how most gaps
end. Examples are an excluded app, a platform no policy names, or a resource excluded from an
"All resources" policy (Microsoft changed the behaviour for that last case in 2026, but tenants
can keep the old one). This is only unusual for an identity whose successful sign-ins always had
CA applied, so the status is learned per identity, like the other history.

**Compliance-gap clients (`ca_gap_client`).** Researchers have used the Intune Company Portal
client to obtain tokens despite a compliant-device requirement, and Storm-2372's device-code
phishing used the Microsoft Authentication Broker client to register a device and obtain a
Primary Refresh Token. A user's first sign-in to either, from an unmanaged device, is severity 3.
The list is `CA_GAP_CLIENTS` in `config.py`.

**Trusted locations (`trusted_location_mfa_skip`).** Policies that skip MFA on a trusted network
turn a password into full access for anyone who reaches that network, for example through a
compromised branch device or the VPN. A password-only sign-in allowed by a trusted location, from
an IP the user has never used, is flagged. Staff who work at the branch every week build that
history and are not flagged (the demo baseline includes them).

**Report-only policies (`ca_report_only`).** A report-only policy that would have blocked or
challenged a session is worth showing to the analyst. It is a tenant already piloting the
control that would have stopped this. It is weak evidence on its own: a report-only "block
outside Australia" policy hitting a traveller restates `novel_country`. So it is severity 1, and
the heuristic analyst does not score it when `novel_country` is also present. The demo traveller
stays *suspicious*.

**Workload identities.** Conditional Access for workload identities (Workload ID Premium) can
only block, and applies only to single-tenant service principals. Its refusals appear in
ServicePrincipalSignInLogs like any other, and `ca_failure` and `ca_evasion` work the same way.
An allowed location of "Azure datacenters" admits anyone with an Azure subscription.

**What this cannot see:** what CA would decide for a sign-in that never happened, so a gap is
only visible once someone uses it; continuous access evaluation decisions at the resource; and
token replay that stays inside the conditions CA checked at issue time (same platform, same
city). That last case is what the novelty and pace signals are for.

## 8. Following the research report: AI-speed attacks

[`reports/AI attacks on Entra from outside.md`](<reports/AI attacks on Entra from outside.md>)
found that agentic attackers mostly use the old techniques, but much faster and at much larger
scale. Its recommendations are implemented as follows.

**Thin credential validation (source sessions).** Spraying from residential proxies and
rotating clouds keeps every account and IP under per-account and per-IP thresholds. Grouping
the logged failures by source network (sections 3 and 6) puts them back together. Two refinements:

* *Spoofed client ids.* Proofpoint's UNK_pyreq2323 and UNK_OutFlareAZ test passwords with
  random client ids, which never match an app-scoped CA policy. A right password then fails
  with 700016 instead of succeeding, and the other rows carry an app id with no name.
  `client_id_spoofing` counts these per source.
* *Machine tempo.* `machine_tempo` counts interactive or failed sign-ins only, because Office
  clients burst silent token refreshes at start-up.

**Session and token lineage.** Elastic, Wiz and others call the same session seen from two
networks the strongest single AiTM and replay indicator. `session_multi_network` keeps each
identity's recent `sessionId`s and the networks they were used from. In the demo it catches the
AiTM replay, the agent replaying Isla's refresh token, and James's stolen session. Device-code
phishing, the dominant 2026 technique (Storm-2372, EvilTokens, the April 2026 AI-personalised
campaign), leaves a chain:

1. a `deviceCode` sign-in (`risky_protocol`);
2. tokens redeemed elsewhere that still carry `originalTransferMethod=deviceCodeFlow`
   (`device_code_lineage`);
3. a token for Device Registration Service (`device_registration`);
4. sign-ins with a Primary Refresh Token from a device the user never had (`new_device_prt`).

The registered device and its PRT survive a session revocation, so the recommended actions say
to delete the device.

**Borrowed Microsoft clients.** Attack tooling uses Microsoft's own public clients, because
they are trusted and consented everywhere. `dev_tool_client` flags Azure CLI, Azure/AAD/Graph
PowerShell, VS Code, Bing Search and ADIbizaUX for users who never used them, at severity 3
when used through ROPC or device code. `ca_gap_client` now also fires for the Authentication
Broker and Company Portal used through those flows. The client ids are in `config.py`; check
the less common ones against your tenant.

**AuditLogs.** The persistence and access an attacker sets up don't appear in sign-in logs: a
consent, a new secret on an app, a registered device, a new MFA method, a role. When AuditLogs
is streamed to the same Event Hub, `read_audits` reads it. Each change joins the session of the
identity that made it, if that session started before the change and ended at most
`audit_after` (2 h) before it. Each identity learns its own changes, so admins' routine work is
not flagged. In real records `displayName` is often null (see the sample in `tests/fixtures/`),
so targets are named by UPN, and a group, role or app is named from the `Group.DisplayName`,
`Role.DisplayName`... entries in `modifiedProperties`. "Add member to group" is watched at
severity 1 only: it is routine admin work, but groups carry access. A change an identity never made before is `risky_change`. In the demo:

* Jane's replayed session adds a secret to `svc-payroll-sync`. The secret is used from
  DigitalOcean that afternoon.
* Mia's consent to the "AI notetaker" is now evidence, not an inference.
* Isla's agent registers its own authenticator.
* Ruby's attacker registers a device.

**Smaller changes.** `scripted_client` also recognises:

* the ARTEX user agents (`artex-*`, `norma`);
* `node`, HeadlessChrome, Playwright and Puppeteer;
* TeamFiltration's fixed Teams/Electron user agent.

A tool token in the user agent now wins over Entra's own browser field, which reads "Chrome"
for HeadlessChrome. The `agent` property of Entra Agent ID sign-ins is kept, so sanctioned
agents fingerprint apart from people.

**Not done (yet):**

* MicrosoftGraphActivityLogs: joining on `uniqueTokenIdentifier` to see the API calls a
  token made.
* Back-filling sessions with Identity Protection's offline detections (UserRiskEvents).
* A check of `conditionalAccessAudiences` for the retained baseline-scope gap.

The parser already keeps `uniqueTokenIdentifier` for the first of these.

## 9. A third round of scenarios

Eight more scenarios went into the demo tenant: five attacks taken from the research report and
three benign sessions that look like them. Each was built first, run against the detector as it
stood, and only then was the detector changed.

| Scenario | What happens | Result |
|---|---|---|
| ConsentFix (Grace) | She pastes an Azure CLI authorisation code into a phishing page; a Node.js client on AWS redeems it with her session | *likely malicious*: `session_multi_network`, `dev_tool_client`, `impossible_travel` |
| Leaked secrets | Secrets scraped from a repository, tried from Contabo: three are wrong (7000215), the vendor app's works and reads mail | the source network: `credential_validation` (3 apps); Acme Meeting Rooms: *likely malicious* |
| Disposable user (AntiFox) | The HR connector's stolen credential creates a user, which signs in by ROPC from the same VPS, cycles clients past Conditional Access and is disabled | HR app: `risky_change` "Add user"; the new user: `ca_evasion`, `new_identity`; both *likely malicious* |
| Quiet session replay (Cooper) | His session cookie, replayed from a residential proxy in Australia, Microsoft apps only | *suspicious*: only `session_multi_network` ties it together |
| Residential spray | One wrong password for each of 12 accounts, each from a different Australian ISP, one every 30-50 minutes | **was missed** (see below); now each source: `distributed_spray`, *suspicious* |
| New laptop (Sienna), benign | Device registration, a "Register device" audit, then her day with the new device's PRT | was *likely malicious*; now *suspicious* |
| First Azure CLI (Max), benign | An admin's first Azure CLI sign-in, from his usual network | *suspicious* (`dev_tool_client`) |
| Café Wi-Fi (Liam), benign | His browser session continues on a café's network | *suspicious* (risk 4-5, `session_multi_network`); on seed 7 the tuned threshold drops it |

What changed in the detector:

* **`distributed_spray`.** The residential spray was invisible: each source tried one account,
  so no per-source threshold could fire, and every source session was flagged only as a rare
  network and triaged *benign*. On one seed only 4 of 14 sources were flagged at all. `mark_spray`
  (in `aggregate.py`) now looks across sources. A *stray* source tried only wrong passwords, for at
  most `spray_max_accounts` (2) real accounts, none of which signed in successfully from that
  network. A user's own typo is followed by their success from the same network, so it is never
  stray. `spray_sources` (6) stray sources with different accounts within `spray_window` (24 h)
  are a distributed spray, and each one carries the signal. The 12 sources still don't form a
  cluster, because each fingerprint names its own network. They are listed as 12 findings
  with the same text. The analyst's actions say that blocking networks won't help.
* **Everyday churn is capped at *suspicious*.** Sienna's new laptop added up to 7: new app,
  new resource, an app no one else uses (the Authentication Broker), and a self-service device
  registration. A session whose only signals are new apps, resources, clients, platforms or dev
  tools, unusual hours or a severity-1 change can now reach 6 at most. Any network, country,
  session-lineage, Conditional Access or credential signal lifts the cap.
* **Wording.** `hosting_network` on a source session says "Sign-in attempts", not "User
  sign-ins": the leaked secrets were apps.

What this round shows about the limits:

* **Cooper's replay** stays *suspicious* (risk 5). Nothing about it is unusual except one session
  id seen from two networks. A residential proxy in the user's own country defeats every
  location signal. `session_multi_network` is the only thing that catches it, and it needs the
  `sessionId` field, which non-interactive rows don't always carry.
* **The spray's accounts.** Three of the 12 accounts also appear as *suspicious* user
  sessions, with one failed attempt from a new network. The source sessions are the better
  lead, and the actions name every account the spray tried.
* **The look-alikes.** Sienna and Max are real changes that someone should confirm, so
  *suspicious* is the honest verdict. Liam's café hop cannot be told apart from Cooper's replay
  by the session alone: both are one session id on a new residential network. It lands at risk
  4 to 5, next to Cooper's 5. A bigger gap would need to know whether the user's device was
  on that network: Intune or Defender device data, which entraprint doesn't read.

## 10. The Entra ID detection catalogue

The *Microsoft Entra ID detection catalogue for Splunk* lists 120 scenarios: 70 on AuditLogs,
20 on SignInLogs, 10 on ServicePrincipalSignInLogs and 20 that correlate sources. They are
written as Splunk rules: one event, a condition, an alert. entraprint covers them its own way:

* **The change is judged against the person who made it.** A risky AuditLogs activity is reported
  when the identity making it has never made it before (`risky_change`). It joins the sign-in
  session it came from, so "a suspicious sign-in followed by a CA change" (COR-007) is one
  finding, not two. A help desk resetting passwords is routine; a sales manager resetting
  one is not. `catalogue.AUDIT_RULES` holds every activity the catalogue names, with its
  severity and catalogue ids. It replaces the earlier short list.
* **What got weaker is read from `modifiedProperties`.** Activity names hide what matters:
  "Update conditional access policy" covers both tightening and switching a policy off.
  `audit_findings` compares the old and new values:
  * Conditional Access policies: disabled, switched to report-only, users, groups, roles, apps or
    locations excluded, MFA or device compliance removed, AND changed to OR, sign-in frequency
    removed or lengthened, risk levels dropped, workload scope changed;
  * users: guest made member, re-enabled, UPN changed;
  * apps: multitenant, a new redirect URI or identifier URI, a federated credential, SSO mode;
  * admin consent; dynamic membership rules; role-assignable groups.

  These are `config_weakening`. They are reported even for an admin who edits policies daily,
  one step weaker then, because the change itself is the risk.
* **Bulk changes.** `bulk_change` fires when one session deletes or resets at least
  `bulk_changes` (5) accounts (AUD-007, AUD-011).
* **Changes made *to* an identity, then its sign-in.** Most COR rows have this shape: a password
  reset, a Temporary Access Pass, a new account, a role, a new secret, then a sign-in.
  `link_targets` joins each change to the target identity's sessions in the next `link_window`
  (24 h). `changed_then_used` then fires on one of two conditions:
  * for a credential change (COR-012 to COR-014), the sign-in uses a credential the identity
    never used before;
  * for anything else, the session is already unusual (another signal of severity ≥2).

  A help desk reset followed by an ordinary sign-in is not reported. That is the difference
  between Jacob and Emily in the demo.
* **Sign-in facts that need no history:**
  * `disabled_account` (50057, SIN-008);
  * `break_glass_use` (SIN-009);
  * `threat_intel_ip` (SIN-010);
  * `dormant_identity` (SIN-007, SPI-007, after `dormant_days`, 30);
  * `volume_spike` for service principals (SPI-010: five times their largest baseline session,
    at least 50 sign-ins).

  `--privileged` adds one point of risk to any finding with real signals on those identities
  (SIN-005).
* **Typos are dropped from source sessions.** A source network holding only wrong passwords
  for one or two accounts, each of which then signs in from that network, is a user's own typo.
  In this round Ben's typo in Auckland was flagged as a source. `drop_typos` now removes such
  sessions before detection.

Every signal in a report carries the catalogue ids it covers, and so does the analysis.
`entraprint catalogue` prints the coverage table ([`docs/CATALOGUE.md`](docs/CATALOGUE.md)):
102 scenarios covered, 18 partly, none uncovered. "Partly" mostly means one of these:

* entraprint sees the activity but not the setting the scenario is about, such as password
  policy values or PIM durations;
* it lacks the directory inventory to know which groups are privileged.

**Splunk.** `entraprint spl` (`spl.py`) turns the same mapping into 120 standalone SPL
searches, so a SOC can run the catalogue in Splunk with entraprint's thresholds and
definitions, alongside or instead of the Python detector. Several things carry over:

* the activity names in `AUDIT_RULES`;
* the `modifiedProperties` checks, as `spath` on the old and new JSON;
* bulk, spray, link-window, dormant and volume thresholds from `Config`;
* the hosting-ASN and legacy-client lists;
* the watch lists.

Behavioural rules become 30-day first-seen searches: first time this actor made this change,
first time this user used this network. The COR searches look for a change to an identity
followed, within `link_window`, by an unusual sign-in. "Unusual" means entraprint's red flags
that need no history (risk, hosting network, legacy or ROPC/device-code flow) or a network the
user had not used before. Embedding similarity and clustering don't translate to SPL, so they
stay in entraprint. The tests check every search's field paths against the Event Hub samples
and the synthetic tenant, plus its quoting, brackets and commands. `mvmap` expressions that refer to
a second field, used to compare times, need Splunk 8.0+, and the comments need 8.1+.

**Run in Splunk.** `splunk/docker/run.sh` starts a Splunk Enterprise container (tested with
10.6.2). It loads the demo tenant through HEC, shifted so the live day ends now. Then it replays every
search hourly over 25 hours, setting the job's `now` as the scheduler would. All 120 run with no
error or warning, and 50 of the 52 planted identities are named. The run found three problems,
all fixed:
- SIN-003 flagged an office NAT; it now needs five *failing* accounts.
- `mvexpand` warned on a field missing in quiet hours.
- The demo's consent event lacked `ConsentAction.Permissions`.

The searches flag two benign lookalikes on a single rule each (a new laptop, a café network).
entraprint also reports them, but only as suspicious, which is the point of its scoring. The
splunk/docker README has the details and the config a production Splunk needs (`KV_MODE = json`
and higher `[kv]`/`[spath]` limits).

**Splunk app.** `entraprint splunk-app` (`splunk_app.py`) packages the same searches as an
installable app, `splunk/app/entraprint-<version>.spl`. It holds three things:
* 120 alerts, and one per Azure Key Vault (`spl_kv.py`) and Azure Storage (`spl_st.py`) behaviour SPL
  can express, disabled by default. Each runs hourly, with the minutes spread over the hour, and triggers on rows, at the
  catalogue's severity (Key Vault: up to critical, `alert.severity` 6).
* An `entraprint_base` macro in place of the index and sourcetype; `entraprint_kv` for the Key
  Vault records (same index by default, raw terms `spl_kv.KV_TERMS`: AuditEvent or Administrative
  with keyvault or roleassignments, the Key Vault context categories Security, Policy and
  ResourceHealth with keyvault, Security also with `KV_*` or a vault URL, ServiceHealth with "Key
  Vault" or keyvault: what the parser keeps, checked by
  `test_kv_macro_terms_select_what_the_engine_keeps`); `entraprint_storage` for the Storage records
  (`spl_st.ST_TERMS`, checked by `test_st_macro_terms_select_what_the_engine_keeps`); `entraprint_data`
  = all three, for the engine.
* An overview dashboard.

It also runs entraprint's own detection: the two custom search commands of the next part.
The app holds no lookups, indexes or `limits.conf`, and the package is reproducible. It passes
AppInspect, including the Splunk Cloud checks; the only warnings are informational ones about
the vendored SDK.

**The engine in Splunk.** `entraprintbaseline` and `entraprintdetect` (`splunk_commands.py`)
are reporting commands (splunklib, protocol v2, no map phase). Each collects the search's
`_raw` records on the search head and runs the CLI's pipeline on them. The baseline command
builds and tunes a baseline and saves it in the CLI's `--state` format in
`$SPLUNK_HOME/var/lib/entraprint/<name>/`. The detect command scores sessions against that
baseline and returns one row per OUTLIER or CLUSTER, with the heuristic analyst's verdict.

Three changes made the engine portable:
* **No NumPy.** Splunk's Python has none. `vectors.py` does the vector maths in pure Python
  when NumPy is missing. A hashing vector has a few dozen non-zeros out of 2,048, so an inverted
  index gives *exact* cosine search, with values rounded to float32 as NumPy stores them. It
  reads and writes the same `vectors.npy`. On the demo it finds the same anomalies with the
  same scores (score difference 0.0) and the same tuned threshold, in 1.7 s against NumPy's 1.0 s.
* **Records, not files.** `engine.Records` parses diagnostic records in batches, in any order,
  and keeps only the parsed sign-ins and audit events: about 9 KB per record at the peak.
* **Packaging.** `splunk-app` copies the engine's modules (not the CLI or the generators) and
  the vendored Splunk SDK for Python into `bin/lib/`.

**The page.** The app opens on fortiprint's page (`splunk/ui/`): the same Preact components,
ECharts charts, sigma.js graph, UMAP map and themes. fortiprint's page runs its engine in the
browser and keeps its vector database in IndexedDB. entraprint's keeps the engine in one place,
the Python on the search head, so the page, the scheduled alert and the CLI cannot drift apart.
The page's `engine.js` answers fortiprint's engine calls with searches: `entraprintdetect
output=ui` returns every session with its fingerprint, signals, sign-in edges, neighbours and
sparse vector, and the generating command `entraprintstate` reads a saved baseline (statistics,
sessions, nearest-neighbour queries, tuning, thresholds). The Data tab works as fortiprint's does,
in two steps: Search Splunk, then Build baseline / Append or Analyse / Re-score. fortiprint
holds what it searched in the browser between the steps; entraprint's `entraprintcollect`
keeps the parsed records on the search head, per Splunk user, and `entraprintstate
action=build|detect` reads them. The records are kept rather than sessions because the
sessions depend on the configuration: detection cuts them with the baseline's. The graph and the embedding map are
computed on the page from those rows. The browser holds the last run in memory and its
preferences, never the baseline. Changing a baseline's thresholds from the page needs
`admin_all_objects`, because the scheduled alert reads them too.

**One IP.** An analyst often starts from an address (a firewall alert, a threat report), not
from a range. `ipscan.py` keeps the sessions with a sign-in from the IP whole, because the rest
of a session is the context: a token replayed from a new IP is only visible against the same
identity's sign-ins before it. With a baseline the sessions go through `detect`; without one each
is fingerprinted with an empty profile store, and the signals that compare with history are
dropped, so what is left (spraying, enumeration, risky protocols, MFA fatigue, CA failures,
hosting networks, impossible travel) needs nothing learned. The IP's own verdict is computed from
its own sign-ins, apart from the sessions' verdicts: an office address that an attacker's session
also used is not malicious because the session is. To read little of the index, the page's SPL
finds the identities that signed in from the IP in a subsearch and reads only their records.

**Progress.** A search job reports only its own state (parsing, running, events scanned), not
what a custom command is doing, and a chunked command cannot add job messages while it runs.
But Splunk copies a chunked command's stderr into the job's `search.log` as it is written, and
the log can be read while the job runs (`GET search/jobs/<sid>/search.log`). So the commands
report through `entraprint/progress.py`: each step (read, sessionize, aggregate, fingerprint,
embed, neighbours, clusters, tune, triage, save) writes one `ENTRAPRINT_PROGRESS {json}` line
when it starts and then at most every half second with its count, the facts known so far
(records, sessions, identities) and the finished steps with their seconds. The page polls the
log with the job status every 750 ms and shows the newest line: the step, done / total, the
rate, the time left, and the steps done. Each command's result also carries the timing
(`timing`), which the page shows next to the result. The CLI reports nothing (`silent`).

The hourly alert searches 25 hours and reports the sessions that ended in the last hour
(`recent=3600`). Sessions are therefore rebuilt with their context. A session still running
at the hour mark is reported again an hour later under the same `session_id`, which the alert's
24-hour suppression absorbs. Cluster and spray detection depend on which sessions are in the
batch, so an hourly run is not a slice of a whole-day run: in the test, the union of the hourly
runs differed from one whole-day run by a handful of sessions. The test therefore compares each
hourly run with the engine on that run's own window, and those match exactly.

`splunk/docker/test_app.sh` installs it in a fresh Splunk 10.6.2 with default limits and checks
that:
* every regex compiles in Splunk;
* each alert, replayed hourly, returns exactly the rows of its plain search;
* every run with rows fires a triggered alert;
* the engine's saved baseline is byte for byte the CLI's, `entraprintdetect` returns the CLI's
  anomalies, and each hourly run of the anomaly alert returns what the engine finds in its window;
* the scheduler runs the alerts;
* the dashboard renders.

Testing found three more problems:
* AUD-042's URL regex, broken after SPL's unescaping, was hidden because Splunk compiles a `rex`
  pattern only when an event reaches it.
* The `/export` endpoint reports a fatally failed search as an empty result.
* Under the default `[kv] maxchars` of 10,240, a large sign-in loses its later fields, including
  the status.

**Caveats.** Fifteen activity names, marked in the table, come from Microsoft's documentation and
should be checked against your own AuditLogs: prefix matching misses a differently worded
activity without warning. The CA policy JSON keys are matched case-insensitively. Excluded users
appear as object ids, because AuditLogs does not name them. `dormant_identity` needs a baseline
longer than `dormant_days`, which the 10-day demo doesn't have; it is tested directly instead.

## 11. Detection

The rules are fortiprint's (see its DESIGN.md, section 4), applied to identities:

* **Outlier.** The nearest-neighbour score across the whole baseline is below
  `outlier_threshold`. The default is 0.90. On the demo tenant, across six seeds, every planted
  attack scores ≤0.84, every ordinary benign session ≥0.96, and `tune` picks 0.82 to 0.89. The
  three benign look-alikes of section 9 score 0.62 to 0.87 on purpose. Run `tune --apply` on your own baseline.
* **Cluster.** Sessions of **different identities** reach similarity ≥0.97. The cluster needs
  ≥3 identities, each member must carry a signal of severity ≥2, and no member may have a
  near-exact baseline match (≥0.98). This is the password-spray and phishing-campaign pattern.
  Identical *benign* days, such as forty people opening Teams and Outlook from the office, carry
  no signals, and they match the baseline.
* **Learning.** `detect --learn` folds unflagged sessions into the baseline, in time order.
  Flagged sessions are never learned automatically.

## 12. AI analyst

The analyst is the same as fortiprint's, with an identity-specific system prompt:

* **Evidence.** The model sees sign-in metadata only, with no mailbox, audit or Azure activity
  logs, and must say what that leaves unknown.
* **OUTLIER context.** *"Determine WHY this session is so unique"*: new countries, networks and
  hosting providers, impossible travel, scripted clients, sensitive resources, new credentials,
  legacy or device-code flows.
* **CLUSTER context.** *"Determine whether this is a coordinated attack (spray, phishing
  campaign, token-replay kit, a set of compromised service principals) or sanctioned activity
  (an IT rollout, migration, sibling automation accounts)"*.
* **Heuristic backend.** Scores signals offline, maps them to ATT&CK, and recommends Entra
  actions:
  * revoke sessions, reset the password and review MFA methods;
  * block networks with CA named locations, and look for 50076 among spray attempts;
  * for method cycling or a client switch, revoke tokens at once (the source is adapting) and
    find where the password or token was taken from;
  * for workload identities, audit "Add service principal credentials" and rotate secrets;
  * for a Conditional Access gap, replay the sign-in in the What If tool, block unknown
    platforms, remove app exclusions from MFA policies, and stop skipping MFA on trusted
    locations. If a workload secret got past CA, rotate it now;
  * for a source session with a confirmed password, reset those passwords now;
  * for device-code phishing, delete the attacker's registered device (its PRT survives a
    session revocation) and block the device-code flow;
  * for a `risky_change`, undo the consent, credential, device or MFA method first.

## 13. Deployment notes and limitations

* **Licensing and latency.** User sign-in logs need Entra ID P1/P2. Diagnostic settings deliver
  within minutes, but a sign-in can arrive late, so run `detect` on windows that have settled.
* **Sessions across runs.** Sessions are cut at file boundaries. If `detect` runs every hour on
  the last hour, a user's day becomes several sessions, and the baseline (built from whole days)
  stops matching. Run daily, or on windows that end in a quiet period, or use `--idle-gap` and
  `--window` consistently for both baseline and detection.
* **Geolocation.** IP geolocation is approximate, and mobile carriers and VPNs move users
  around. That is why impossible travel needs ≥500 km and floors time gaps at 60 s, and why
  `novel_country` for a user who travels is expected and triaged as *suspicious*, not
  *malicious*.
* **Hosting ASNs.** The built-in list is short and global. Add regional providers and corporate
  VPN egress networks with `--hosting-asn`. A corporate VPN on a hosting network should become
  part of each user's history and will then stop firing.
* **Not a replacement for Identity Protection.** Entraprint reads Identity Protection's risk
  fields as one signal among many. Its value is in behaviour that is new *for this identity* or
  shared *across identities*, which per-sign-in risk scoring does not look at.
* **Scale.** A sign-in session is about 50 tokens, so the exact NumPy store handles hundreds of
  thousands of sessions. Swap in `MilvusStore` (same interface) beyond that. `MilvusStore` is
  untested against a live server.
* **Data handling.** The default embedder and analyst keep everything local. The `openai` and
  `claude` options send fingerprints, which contain UPNs, IPs and locations, to that provider.
* **Not ported.** fortiprint's in-browser engine and IndexedDB vector database. The entraprint
  page uses fortiprint's UI, but the engine runs as search commands on the search head (section 10).
  The aggregate format (`entraprint export`) is the intended interface for a Sentinel/KQL front end.

## Known-pattern library

PLoB says a session is *different*. The known-pattern library says *what it is*: a password
spray, MFA fatigue, a replayed session, device-code or consent phishing, a leaked workload
secret, or (just as useful at triage) a scheduled workload or a person at their usual desk. It is
ported from webprint's library (its DESIGN.md, 13.1, 13.4 and 13.12) and adapted to sign-in and
audit evidence. Code: `patterns.py` (definitions, view, matcher), `patternrun.py` (the report
step), `src/app/patterns.js` and `views/patterns.jsx` (the page).

**Patterns are data.** A `PatternDef` has an id, a name, a family (`attack`, `abuse`, `benign`), the
identity kinds it can describe (`user`, `sp`, `mi`, `probe`), and four lists of predicates:
`require` (all must hold), `any_of` (one must hold), `support` and `against`. A predicate (`Pred`)
tests a signal's highest severity (`sig`; absent is 0, so `<= 0` means "no such signal"), a session
feature (`f`) or the identity kind (`kind`), with a weight and an explanation (`{v}` is the
observed value). Each pattern also lists ATT&CK techniques, detection-catalogue ids, a
`max_confidence` and a one-line note. `to_dict` / `from_dict` round-trip through JSON;
`from_dict` rejects unknown keys, features, signal kinds, families and kinds. The library version
is the sha1 of the canonical JSON (12 hex digits), recorded in every report. `entraprint patterns
list --json` writes the library in the format `--patterns FILE` reads (an id in the file
replaces the built-in pattern, a new id is appended); `Config.pattern_file` carries it, so
`baseline --patterns` saves it with the baseline for the Splunk commands, while `detect --patterns`
applies to that run only. A file that does not load is reported in the block (`error`) and the
built-in library is used, so a typo never loses a run; the CLI checks the file before it starts.

**Evidence: only what entraprint computes.** The view of a session is its signals (kind → highest
severity, from the report) and `PATTERN_FEATURES`, computed from the `SessionAgg`: sign-in,
success, failure and interactive counts and ratios; networks, countries, apps, sensitive
resources; the share of sign-ins from hosting networks, from scripted clients and from browsers;
ROPC, device-code and legacy-protocol sign-ins; MFA, MFA failures, Conditional Access refusals and
evasions, trusted-location IPs; the probe features (account names tried, unknown, tested,
passwords confirmed, app secrets tried, spoofed client ids, tempo); devices, known devices, guest
and external owner; AuditLogs counts by kind of change (roles, consents, app credentials, MFA
methods, Conditional Access, accounts created, deletions, devices); role changes whose target is a
privileged role (`catalogue.privileged_role`: the AUD-051..055 roles and the other built-in roles
Microsoft labels privileged, by name or `Role.TemplateId`; a Message Center Reader assignment is
a role change, not a privileged one, "Update role setting in PIM" is a PIM configuration change,
and a PIM activation, "Add member to role requested / completed (PIM activation)", is an eligible
admin using a role: none is an assignment); consents count consent and permission grants
("Add app role assignment to service principal") once per grant (one consent writes up to three
records: the largest count of one kind), not "Add app role assignment grant to user", which
assigns a user to an enterprise app, routine admin work; `admin_consents` counts tenant-wide
admin consents (AUD-046), which count against consent phishing with a network the identity uses; the identity's baseline
sessions; and one feature from the report, `cluster_identities` (the identities of the session's
CLUSTER), so the sprayed accounts' own sessions match the spray. No new parsing and no new
signal: a pattern only combines what the fingerprint already says.

**Scoring.** For a pattern whose kind, `require` and `any_of` hold:

```
S     = 1 + Σ weight(require) + weight(strongest any_of that holds) + Σ weight(support that holds)
T     = 1 + Σ weight(require) + max weight(any_of)                 + Σ weight(all support)
score = max(0, S - Σ weight(against that holds)) / T
```

Matches at `pattern_min_score` (0.5) or more are kept, the best `pattern_top_k` (3) per session by
(score, family attack < abuse < benign, id). Confidence is `high` at score ≥ 0.75 with a margin
of 0.1 over the best match of another family and coverage ≥ 0.8, `medium` at ≥ 0.6 with coverage
≥ 0.5, else `low`,
never above the pattern's `max_confidence` (`medium` for AiTM replay, impossible travel,
hosting-network sign-ins and the traveller: sign-in logs cannot prove them). Coverage is the share
of the pattern's predicate weight whose inputs the run could observe: AuditLogs features and
signals count as unobservable in a run with no AuditLogs. Each match carries `because` (the
predicates that held, strongest first, at most 6), `against` (at most 4) and `missing` (the
heaviest supporting predicates that did not hold, at most 3). A `missing` line states the
threshold against the value seen ("accounts tested: at least 10 needed, observed 8", "no
`legacy_auth` signal"), not the predicate's positive text, which would read as a contradiction.

**Where it runs.** `patternrun` is a PRE step of `enrich.finish`, so every path that makes a
report (CLI detect, `entraprintdetect`, `entraprintstate action=detect`, the IP scan with a
baseline, the demo) scores its sessions before the analyst runs. The IP scan triages its own
session list itself (`ipscan.scan` calls the heuristic analyst on every session from the IP, with
or without a baseline, before any report step), so it scores those sessions with the same
`Matcher` first (`ipscan._pattern_matches`; no baseline: no profile, signals that need no history
only); the CLI `ipscan` prints the named pattern too. CLI `detect` passes the parsed sign-ins and
audit events to the steps' `Context`, so `audit` is true when the input had AuditLogs even if none
joined a session (coverage is then not lowered). A report with `results` (detail) has every session
scored; one without (CLI `detect`, the hourly alert) has its anomalies scored, and the block says
which (`scope`). Per session the matches go on `results[i].patterns` and `anomalies[i].patterns`
(`uidata.ANOMALY_UI_KEYS`); the report block `blocks.patterns` (shape in `patternrun.py`'s
docstring) lists every pattern in library order with its sessions, identities, anomalies, how
often it was the best match, and at most 100 matched sessions (`matches_more` counts the rest).
`entraprintdetect` rows add `top_pattern` and `patterns`; `| entraprintstate action=patterns`
lists the library a baseline uses, reading only the baseline's `config.json`; when its
`pattern_file` cannot be read (a baseline built on another machine, a file moved or broken) it
lists the built-in library with `error` on every row, as the report step does, and the page shows
the error. Matching is pure Python, about 30 patterns times a few dozen
predicate tests per session; nothing is kept between runs (no `state.ext`).

**The analyst.** The heuristic analyst reads `patterns`: the top attack or abuse match at medium or
high confidence adds a reason ("Known pattern: … (score, confidence): evidence") with a score
modifier of 0, its ATT&CK techniques (those whose id the signals have not already given), and
`analysis.pattern`. A benign top match at medium or high confidence is noted the same way. The
risk score and the verdict still come from the signals alone, so the library cannot turn a
session malicious or clear it; it explains. The Claude analyst's prompt (`build_prompt`) gets the
matches as `known_patterns` (name, family, score, confidence, evidence lines), as a hint to weigh
with the rest of the evidence.

**The page.** A Patterns tab after Anomalies, built from sections (`SECTIONS` in
`views/patterns.jsx`); the library is the first, and archetypes (emerging, vanished, drift) are
meant to be the next. The library table shows each pattern's family (shape and label), counts,
ATT&CK ids and catalogue ids, with family, matched-only and text filters. Selecting a pattern
shows its definition and its sessions by score; opening a session shows the session panel, whose
"Known patterns" list (also on the Anomalies tab) has each match's score, confidence and evidence
(+ for, − against, · missing), and links back to the pattern. The Anomalies table shows the best
match as a muted second line under the top signal (family shape and name, the full list in its
tooltip) rather than a column of its own, which did not fit next to the session panel. The static demo shows the same, from `data.json`.

**What differs from webprint, and why.**

* **No prototypes.** webprint mixes a prototype similarity into the score (0.75 rule + 0.25
  cosine to a declared or learned prototype vector). Entraprint's sessions are a few dozen
  sign-ins with ~50 tokens, and its signals already carry the meaning a prototype adds; the
  score is the rule alone, so it needs no vectors, no baseline learning and no state, and works on
  an anomalies-only report.
* **No motifs, timing shapes or stages.** Those are request-sequence features of web logs. The
  Entra equivalents are already signals (`auth_cycling`, `machine_tempo`, `client_switch`,
  `ca_evasion`) or features (tempo, ROPC, device code), so predicates are `sig`, `f` and `kind`
  only, and no gate compilation is needed at this size.
* **Weights on `require` and `any_of`.** In webprint they count 1 each, so a pattern with many
  supporting predicates scores low on its core evidence alone. Here the core predicate's weight
  sets how much the defining evidence counts (a replayed session is an AiTM match before any
  supporting detail), which keeps a quiet replay (Cooper) above the threshold.
* **Signal predicates by severity, including absence.** Signals carry no tags in the report, so a
  predicate tests a kind and its severity; "no `novel_network`" is how the benign patterns say
  "from a network this identity uses".
* **Report-level evidence.** `cluster_identities` comes from detection (the CLUSTER), not from the
  aggregate, so a sprayed account's session names the spray rather than just "scripted sign-in".
* **Benign patterns are first-class.** Web logs have crawlers and health probes; Entra has
  scheduled workloads, people at their desk, office egress, travellers and new laptops. They are
  there so the analyst sees *why* a session is normal (54 of the demo's 57 unflagged sessions
  match one), and they are written with strong `against` predicates (a hosting network, a
  replayed session, a high-severity change) so they do not describe an attack.
* **No PATTERN anomaly type.** webprint adds a PATTERN type for library matches the vector store
  misses. Entraprint keeps OUTLIER and CLUSTER as the only detection types: a pattern names a
  session, it does not flag one. A later campaign / kill-chain layer can read `patterns` and the
  block (both documented above) as its input.

## 14. CISA ARTEX indicators

CISA's Sigma rule 261455 r1v1, *Detects ARTEX Framework IOCs and TTPs* (TLP:CLEAR, level high),
lists the ARTEX framework's infrastructure (addresses, domains), its user agents, probe account
names, tool names, hashes and runtime strings. Entraprint matches it as webprint does (webprint
DESIGN.md, section 26), restricted to what Entra logs carry.

**Vendoring.** `rules/sigma/cisa/261455/` holds the rule byte for byte (`.gitattributes`:
`rules/sigma/** -text`), `provenance.json` (source and raw URLs, retrieval date, sha256, TLP,
licence note) and `overrides.yaml` (the reviewed per-indicator overrides), all copied from
webprint. `NOTICE` carries the attribution; the Splunk app's `THIRD-PARTY-NOTICES.txt` gets
the same text (`splunk_app.CISA_NOTICE`, appended to the page bundle's notices), because the
app ships the compiled table in `bin/lib/entraprint/`.

**Compiler.** `entraprint/cisa_compile.py` is webprint's `rules/compile.py`, ported, with
`entraprint/cisa_sigma.py` (its Sigma reader). It needs PyYAML, so it is a development tool and
not shipped in the app (`ENGINE_MODULES` has `cisa`, `cisa_c261455`, `cisa_report`). Differences:

* `FIELDS` has only `aad_signin` (UPN, display name, user agent, app, service principal,
  resource, device details and the record's identity as text; `ipAddress` as the sign-in
  address `@a`, the envelope's `callerIpAddress` as `@c`) and `aad_audit` (initiator, targets,
  additional details as text; the initiator's user or app `ipAddress` as `@a`). No headers,
  opaque fields, host sources, browser table or SPL macros.
* An audit record's targets are matched only when the activity engages with them
  (`cisa.ENGAGING_ACTIVITIES`: add, invite, consent, create, assign, a credential or owner on an
  application ...). For any other activity (delete, disable, block, reset, update user) the
  matcher sees the record without `targetResources` (`cisa.actor_side`): the hit would be
  credited to the actor's session (`aggregate.attach_audits`), and a defender who removes a
  listed account must not become a high-confidence attack (`i_cisa`).
* `COVERAGE` and `NOT_OBSERVABLE` describe Entra fields. The indicator list, the IP set, the
  clause lists and the shared-egress addresses are webprint's, so the ids are the same (`c261455:N`)
  and a record gets the same ids from either matcher (`tests/test_cisa.py` keeps two vectors).
* The table digest therefore differs from webprint's (`c261455@923f45cee025` here): the
  digest covers the field map. `entraprint cisa check` checks the rule's sha256, the overrides
  and that a recompile writes `entraprint/cisa_c261455.py` byte for byte; the test suite runs it.

**Matching.** `cisa.Matcher` is webprint's matcher: ASCII folding plus Kelvin sign and long s,
first-character trie gates, `token` / `substring` / `ipv4` / `ipv6` / `hash` / `domain` boundaries
(ports and IPv4-mapped IPv6 stripped from address fields), the k1+k2 and k3..k7 clauses, a cap
of 64 ids per record by priority. `parser.record_to_signin` and `record_to_audit` run it on the
**raw** record before any field is dropped and keep only `SignIn.cisa` / `AuditEvent.cisa`, a
`;`-joined id list (`c261455:280@a;c261455:320`); the matched text is never kept. Matching is on
by default (`Config.cisa`); `--no-cisa`, `Records(cisa=False)` or `entraprintstate action=set
cisa=f` turns it off. A collected Splunk dataset is parsed with matching on; a baseline whose
`cisa` is off ignores the ids downstream. The datasets format is unchanged: old pickles have no
`cisa` field and read as no hits.

**Session summary.** `SessionAgg.cisa` (`cisa.add`): `{"ids": {id[@role]: records}, "cats":
{category: records}, "signins", "audits", "ips": {ip: records} (<= 16, then "ips_more")}`.
`attach_audits` merges an audit event's ids into the session it joins. `cisa.view` turns it
into the per-session block: `{"table", "ids" (<= 32 by priority, "ids_more"), "categories",
"confidence", "strength", "ip": "attributed|shared|claimed|", "clause", "signins", "audits",
"ips"}`. Strength as webprint: **strong** with a high-confidence indicator, a strong clause or
medium hits in two categories; **medium** with a medium indicator or clause; **weak** otherwise.

**Engine effects.**

* Signal `cisa_ioc`, pillar structure, severity 3 / 2 / 1 by strength; the text names the
  categories and the address's role, never an indicator value; details are the ids.
* A weak `cisa_ioc` enters neither the fingerprint text (which the sentence-transformers and
  OpenAI embedders embed) nor its token bag (the hashing embedder): `fingerprint._weak_cisa`
  skips it in both, so a listed address alone cannot move a session's embedding: **a weak hit never makes an anomaly on its own**
  (`test_weak_hit_never_makes_an_anomaly_alone`). A strong or medium hit adds the **CISA**
  anomaly type in `engine.detect`, after the OUTLIER hunt (before the CLUSTER hunt, so types read
  e.g. `OUTLIER+CISA+CLUSTER`); the session is then an
  anomaly whatever its nearest-neighbour score. `analyst.atype_of(types)` picks the type the
  analyst reads it as (CLUSTER, else OUTLIER, else CISA, else IP); `analyse_all`, the page's
  copied LLM prompt (`uidata.ui_rows`) and the IP scan's triage all use it, so a CISA-only
  anomaly gets the CISA context, not the OUTLIER one. `entraprint detect` prints a third count,
  "Found N CISA indicator anomalies".
* Analyst (`cisa.factors`): strong +4; medium +2 when corroborated (another signal of severity
  2 or more, or two categories), +1 when not; weak with an attributed, non-shared address +2;
  other weak 0. Uncorroborated weak or medium caps the score at 6. ATT&CK: T1078.004 plus the
  categories' techniques. Actions: rule out an authorized ARTEX test (CISA's false-positive
  note), revoke, block the address with a named location, hunt the same ids; "do not block on
  this match alone" for weak and medium; a warning for shared egress. The LLM prompt gets
  `evidence.cisa` (ids, category, confidence; never values) and a fixed context paragraph.
* Report (enrich PRE step `cisa`, `entraprint/cisa_report.py`): `r["cisa"]` on every result and
  anomaly with hits, and `report["blocks"]["cisa"]`: `enabled`, `table` (tag, digest, rule,
  provenance, source URL, counts by category and match mode, shared egress, coverage, what Entra
  cannot show), `hits` (records, sign-ins, audits, sessions, anomalies, by strength, by category,
  IPs, listed IPs, identities), and capped lists of indicators (<= 200), sessions, IPs and
  identities (<= 50 each, with `*_more` counts). Records are counted from the parsed records when
  the command has them (every Splunk command, the demo); the CLI's `detect` counts from the
  sessions, where a sign-in in both a probe source session and its account's session counts twice.
  In an IP scan (`Context.mode == "ipscan"`) the context holds every record of the search window,
  so only the records from the scanned address count (`test_ip_scan_block_counts_only_the_scanned_ip`).
* IP scan: `profile.cisa` (the address's own sign-ins and audit events: ids, categories,
  strength, listed, identities), a `cisa_ioc` finding (display severity 3, high, for strong,
  weighing 4 in the IP's risk score through the finding's `weight`; 2 for medium or an attributed
  weak address), and `cisa` on each session.
* `entraprintdetect` alert rows gain `cisa_strength` and `cisa_ids`; `entraprintstate action=info`
  gains `cisa` (the table and whether matching is on), which the page's Settings card shows.

**Not ported from webprint**, on purpose: the browser table and its r18 encoding (the page
never matches; the engine does), the SPL macros (the alerts stay the catalogue's; the brief:
no extra SPL), `cisa_authorized` and `cisa_suppress`, the `cisa_artex_ioc` pattern and the
CISA-001..013 catalogue entries (the known-pattern library has no CISA pattern: the `cisa_ioc`
signal and the CISA type carry it; the 120-id catalogue is unchanged), campaign and episode unions, redaction keys and IR slots (entraprint has neither).
Strong and medium sessions are flagged, so `learn` never adds them; weak ones are learned.

**Synthetic tenant.** `synth.artex_indicators` plants one scenario in the live day, written with
its own random stream after every other scenario so their records do not change: an agent on a
listed address (45.87.53.3, `c261455:280`) with ARTEX's user agent tries the rule's three probe
account names and then xavier.mitchell's password by ROPC. Two sessions (the probe source and
his account) are flagged OUTLIER+CISA, strong. The baseline has no hits.

**Cost.** Matching every raw record makes parsing about 4x slower (9,185 synthetic baseline
records: 0.77 s on, 0.19 s off); memory stays bounded (ids only). `entraprintdetect` and
`entraprintipscan` read the baseline's `cisa` setting before they parse (`match_cisa`), so
`entraprintstate action=set cisa=f` also removes the cost there; `entraprintcollect` and
`entraprintbaseline` always match, so a collected dataset carries the ids. The Settings card shows
the switch read-only.

**AppInspect.** The compiled table holds addresses, so `check_hostnames_and_ips` warns about
`bin/lib/entraprint/cisa_c261455.py`. They are detection data and never contacted.

## Threat IPs

Ported from webprint's Threat IPs tab (its DESIGN.md section 25 and splunk/DESIGN.md section 23)
and moved from WAF requests to Entra sign-ins. `entraprint/ipstats.py` is a POST enrich step
(`@step("post", "ips")`) that writes the report block `ips`; the page reads it as `run.x.ips`.

**Where the numbers come from.**

* IP counts come from the raw sign-ins (`Context.signins`), not from sessions: probe sessions
  (`probe:AS<n>`) duplicate validation failures, and a session can span several IPs. Sessions
  only give the session counts and the time lapse's sessions active (first to last sign-in from
  the IP).
* The per-IP verdict is the IP scan's: `ipscan.profile_of` and `findings`, then `verdict_of`. The
  same IP gets the same verdict in both tabs. The row's threat verdict and risk are the worse of
  that and the anomalous sessions it implicates. `profile_of` includes the IP's CISA entry
  (`cisa.ip_profile`, from its own sign-ins), so a listed address's `cisa_ioc` finding counts in
  both, by its `weight`.
* A long IP scan (many sessions, each with its patterns, CISA block and triage) leaves
  `entraprintipscan` as several `_ipscan` rows of `{part, parts, text}`, cut at
  `uidata.BLOCK_PART` as a long report block is; the page joins them (`engine.js` `scanHead`).
* An anomalous session implicates an IP unless the identity's baseline profile already has
  that IP as a successful one: a user's anomalous session from home does not make the home
  router a threat IP. Probe sessions always implicate theirs.
* *Blocked* is Entra's own refusal: 50053 (lockout), 50057 (disabled), and the Conditional
  Access block codes (`CA_BLOCK_CODES`). webprint used the WAF action; Entra has no WAF, and a
  failed password (50126) is a failure, not a block. Time to block runs from the IP's first
  sign-in to its first block.
* *Successes after block* is per identity, unlike webprint's. A WAF block stops the IP; an Entra
  block refuses one sign-in of one identity (a lockout locks an account, a Conditional Access
  policy judges a user's device or app), and the colleagues behind the same office or VPN IP
  sign in normally afterwards. So a success counts only when the same identity was blocked from
  the IP earlier; the IP-wide count is kept as `ip_success_after_block`.
* Time to detect is the IP's first sign-in to the earliest of: in an anomalous session the IP
  implicates, the first sign-in from it that carries a signal on its own (a failure or block,
  Identity Protection risk, a legacy client, a failed Conditional Access policy), or the
  session's first sign-in from it when the session was flagged as a whole (a new network,
  travel); Identity Protection's risk on one of its sign-ins; or a threat-list hit. A spray's
  first sign-in already fails, so most attacking IPs are detected on their first sign-in
  (0 s): the tile gives the count, and is hidden when nothing was detected. It measures the
  evidence, not when a scheduled run noticed it.
* 700016 (application not found) is its own error class, `unknown_app`: Entra checks it after
  the password, so it is app probing with a right password, not account enumeration (50034).
* The tiles compare the window's halves, or, for a window over a day and a half, the last 24
  hours with the 24 hours before them (not calendar days: the last UTC day is usually partial).
* IPv4-mapped IPv6 addresses count as their IPv4 address (and its /24); the unspecified and
  loopback addresses have no network.

**Baseline comparison.** `ProfileStore` keeps only each identity's successful IPs, with no times
and no global set, so it cannot say whether an IP was ever seen, even failing. `ipstats.remember`
keeps `state.ext["ipseen"]` (persisted as `ext/ipseen.json`, version 2): per IP and per /24 or
/48, the first and last sign-in and the first sign-in of a session from it that succeeded there
(null if none did), as exact epoch seconds; capped at 50,000 IPs and 20,000 networks, dropping
the oldest last sign-in first and counting what was dropped. It is filled by `build_baseline`
and `extend_baseline`. Learning runs inside `detect()` before the enrich steps, so the history
already holds the window's clean sessions when the step reads it. Exact times keep them out: an
IP is *returning* only when the history saw it before its first sign-in in the window (and
*seen_ok* only when a success came before it), and a network is *known* only when the history
saw it before the window started, so the window's IPs cannot make each other known. A learning
run, a run without learning and a re-score of the same window give the same classes (tested).
Without the history (a baseline from before this version), the identities' successful IPs and
their networks stand in, and the block says `baseline_source: "profiles"`. The first Append or
learning run on such a baseline seeds the history from them (`ipstats.seed`, at time 0, before
the new sessions reach the profiles) and then adds the new sessions, so its long-standing IPs
stay known; the block then says `"profiles+ext"` and the page notes the history is partial.

**Bounds.** Splunk runs the step in Python 3.13 without NumPy, on the search head, so everything is
pure Python and capped: rows are every anomalous IP (up to 2,000) plus `Config.ips_top` (200)
busiest others, with the rest summed as *other*. Each row lists at most 8 items per list, 20
flagged sessions and 400 time-lapse buckets (1 minute to 1 day, doubled until it fits). The
time lapse stores only buckets with activity, as rows of `timeline.cols`, and stops at 40,000
points over the block, in row order (`timeline_omitted` on the rest). The demo's block is about
200 KB.

**Splunk transport.** A block's JSON can be longer than Splunk's 131,072-character CSV field
limit for chunked commands, so `uidata.block_rows` sends a block over 60,000 characters as
several `_x:<name>` rows (`part`, `parts`, `text`) and `engine.js` joins them in order. Every
block benefits, not only `ips`.

**What differs from webprint.**

* No JavaScript engine: webprint computes the tab in the browser as well. Here the page only
  reads the block (as with every other engine output), so the demo's precomputed IP scans for
  the riskiest IPs stand in for live scans.
* Blocks are Entra error codes rather than WAF actions, and spraying counts identities and
  unknown account names, not URLs.
* The IP history is in the baseline (`ext`), since sign-in logs carry no per-IP reputation.
* *Shared* (5 or more identities succeed from the IP) replaces webprint's crawler and bot
  classes: in a tenant that is an office, VPN or proxy.

## Search box and IP scan over ranges

Ported from webprint's search box and targeted runs (its DESIGN.md section 24, `target.py`;
`SearchBox.jsx`, `investigate.jsx`, `TargetBanner.jsx`), adapted to sign-in data.

### The target (`target.py`, `splunk/ui/src/app/target.js`)

* One grammar, webprint's: strict IPv4 dotted quads (no leading zeros) or IPv6 without an
  embedded dotted quad or zone; an optional `/prefix` with the host bits cleared; at least /16
  (IPv4) or /48 (IPv6) for a scan, /8 or /32 for the search box; at most 16 distinct ranges.
  Error codes `empty`, `too_long`, `chars`, `address`, `prefix`, `too_broad`, `too_many`,
  `mapped`. Items split on commas and ASCII whitespace only, so Python and JS split alike.
  `tests/test_entraprint.py` runs the JS port in node on the same cases and compares.
* `cidrs` are `str(ip_network)` texts sorted by (version, network, prefix); only they ever
  reach SPL. A target that is exactly one address (`Target.single`) keeps the single-IP scan.
* An IPv4-mapped IPv6 address is refused (`mapped`): Entra writes an IPv4 client as IPv4.

### The scan (`ipscan.scan`)

* `scan(aggs, signins, ip, ...)` takes a string (commas), a list or a `Target`. Sessions are
  kept when any edge's IP is inside the target (`Target.contains`, memoised per address), and
  kept whole, as for one IP.
* One address: the output is unchanged, plus `target`. Several targets add `by_target` (per
  range), `addresses` (per address seen, the riskiest `MAX_ADDRESSES` = 256 first, with
  `addresses_seen` and `addresses_omitted`), and `ips` / `ips_more` on each session row.
* **Combined verdict.** Each address is judged on its own sign-ins with the single-IP findings.
  The set is also judged as a whole: a spray spread over a /30 shows as "failed sign-ins for 14
  identities that never succeeded from these addresses", which no single address reaches. The
  combined risk is the higher of the two; the riskiest addresses are named in a context finding
  (severity 0, so they are not counted twice).
* **Overlapping targets** (a range and an address or narrower range inside it) are kept as
  typed, not merged: each `by_target` row counts every address it holds (`Target.all_which`), so
  `192.0.2.0/24, 192.0.2.140` gives the /32 the same row as scanning 192.0.2.140 alone, and an
  address row lists all its ranges in `cidrs` (`cidr` is the first, for display). The rows of
  `by_target` can therefore add up to more than the totals.
* `target` in the output (and `report["target"]`'s place in the page's run summary): `cidrs`,
  `query`, `single`, `label`, `not_evaluated` (`learn`), `partial` (`cluster`,
  `distributed_spray`, `related`) and `without_baseline` (`outlier`, `nearest_baseline`,
  `novelty` when there is no baseline). The page's banner reads these.

**What differs from webprint, and why.** webprint filters on correlated views (client address
after X-Forwarded-For trust rules) and runs patterns, campaigns and archetypes read-only. A
sign-in has one IP and no forwarding chain, so there is nothing to trust or spoof: an edge's IP
is the address. entraprint has no campaign or archetype state yet, so only what depends on the
whole population is listed as partial: CLUSTER (among the scanned sessions only), the spray
across many networks (`distributed_spray` sees only the networks in the scanned records) and
related-session linking. webprint's targeted run is a mode of `detect`; here the scan was
already its own command (`entraprintipscan`) with a no-baseline mode, so the target extends
that command rather than `detect`.

### The SPL (`engine.js ipScanSpl` / `ipScanTargetsSpl`)

One address keeps today's search byte for byte. For several targets or a range:

```
search `base` [search `base` (<raw-term prefilter>)
  | spath output=ip path=properties.ipAddress | spath output=cip path=callerIpAddress | eval ip=coalesce(ip, cip)
  | where cidrmatch("<cidr>", ip) OR ...                          exact: the prefilter is a superset
  | <the identities (userId, servicePrincipalId) of those sign-ins> | stats values(t) as t values(ip) as ip
  | eval search = (<prefilter>) OR "<id>" OR ... ]                the target's own records + its identities'
| fields _raw | entraprintipscan ip="<cidrs>" compare=t|f
```

* **Raw-term prefilter** (`prefilterTerms`): IPv4 /32 and IPv6 /128, the quoted address (as the
  single-IP scan always searched); IPv4 /24-/31 `TERM(a.b.c.*)`, /17-/23 one `TERM(a.b.c.*)` per /24 (up to 256 terms a scan, then `TERM(a.b.*)`), /16 `TERM(a.b.*)`, and
  /8-/15 `TERM(a.*)` for the search box's raw-events link. In the JSON, `"` is a major breaker
  around the address, so the address is an indexed term and the prefix term is cheap. An address
  inside a prefiltered range gets no term of its own.
* **Exact filter**: `cidrmatch` after `spath` of the sign-in's IP field. The engine then keeps
  exactly the sessions in the target, so a looser prefilter costs only reading time.
* **IPv6 ranges** have no raw term (an address has many spellings, and `:` is a minor
  breaker): the subsearch then reads the time range whole and returns the exact addresses it
  saw (up to 1,000, address characters only) in place of the prefilter. Webprint made the same
  choice. A base search starting with `|` filters in the pipeline instead.
* The page's **Copy SPL** and the scan normalise the target the same way (`engine.js
  targetText`: one address in short form, else the normalised ranges), so the copied search is
  the one that runs (a `/32` is the single-IP search; `2001:0DB8:0::1` becomes `2001:db8::1`).
* Defence in depth: the builder throws unless every CIDR matches
  `^(?:[0-9.]+/\d{1,2}|[0-9a-f:]+/\d{1,3})$`.
* To verify in Splunk (`splunk/docker/page.cjs` checks it): `TERM(x*)` in the subsearch, and
  `cidrmatch` on IPv4 and IPv6 addresses.

### The search box (`lookup.py`, `splunk/ui/src/app/lookup.js`, `views/search.jsx`)

* Page-side, over the open run only (as webprint's T8): it works on Splunk runs, opened scans
  and the static demo alike, and never searches Splunk. Results live in their own **Search**
  tab (the page routes by hash: `#search?q=<query>` keeps the last query), with the session
  panel beside them, as on the Anomalies tab.
* A query that looks like an address (three dots, or two colons) is parsed with the strict
  grammar and the search minimum prefix; anything else is text, matched case-insensitively on
  the UPN or service principal id, display name, session id, object id, app id, application,
  resource and IP text. Each row says what it matched on.
* For an address, the sessions of its /24 (IPv4) or /64 (IPv6) from other addresses are listed
  apart: an attacker's neighbours often belong to it.
* A session row carries only its top 25 edges, so the `lookup` POST step (`lookup.py`) adds
  every distinct IP (normalised), application name and app id of the session, and a user's
  object id (the parser now keeps `userId` as `SignIn.user_id`), capped at 1,024 / 32 / 32 / 4
  with a count of the rest (the IP cap is high because a spray session is exactly what an analyst
  searches for). `report["blocks"]["lookup"]` records the caps and how many sessions hit one.
  The page matches on the index and the top edges together, and when sessions that did not
  match have a capped index (`*_more` > 0) the Search tab says the result can be incomplete.
  Runs made before the step still search their edges.
* Links: the session panel; **Show in graph** sets the graph's text filter (an address itself;
  a range, its octet-aligned prefix, with a warning when that is wider than the range);
  **Raw events in Search** (in Splunk) uses the quoted address, the range's prefix term then
  `cidrmatch`, or the matched identities (up to 20); **Scan this IP** / **Scan this range**
  (only when the IP scan would take it) opens the IP scan tab filled in.
* **Differs from webprint**: no `ip:`/`key:` entity syntax (entraprint's entities are UPNs and
  `sp:<id>`, found by text), no campaigns or kill chains yet, and no "Analyse this IP over a
  longer window" button: the IP scan tab is that.

### The demo

`entraprint demo-site` stores three scans (`DEMO_SCANS`): several targets and one address with
the baseline, a range without; and the scans of the riskiest Threat IPs rows (`DEMO_THREAT_SCANS`,
with the baseline, without run rows), so "Scan this IP" on Threat IPs works in the demo. The demo engine answers those and says which it holds for any
other target; the Search tab works on any query.

## Splunk ES context

Inside Splunk Web the page can look up, for the IPs and user identities of a run, what
Enterprise Security already knows: notables that mention them, the risk index, ES threat matches
(`threat_activity`) and the `ip_intel` threat-intelligence lookup. It is adapted from webprint's
design section 28 (`webprint/context.py`, `context_spl.py`, `ingest/context.js`), cut down to what
an identity product needs. Code: `entraprint/escontext.py` (the engine's half),
`splunk/ui/src/app/escontext.js` (probes, SPL, fetcher, guard), `splunk/ui/src/ui/escontext.jsx`
(ContextPanel, the ES context cell, the Settings card).

### Decisions

| # | Decision | Why |
|---|---|---|
| E1 | **Only `ip_intel` can change a verdict**, and only through `cfg.threat_ips` of one detect run (the `threat_intel_ip` signal, SIN-010). Notables, risk and `threat_activity` are display only | they depend on wall-clock time and on ES workflow state; a verdict must not change because an analyst closed a notable |
| E2 | The feed is a **pre-pass before detection**: the page lists the collected window's IPs (`entraprintstate action=ips`), looks them up, guards them and passes `threat_ips="a,b,c/24"` to `action=detect` | the signal is computed in the fingerprint, before the embedding: a feed after the fact would disagree with the verdicts |
| E3 | The feed is **run-scoped**: `_run_feed` adds the entries to the loaded `cfg.threat_ips` (static list first, duplicates skipped) and the command never saves it; `learn=t` with `threat_ips=` is refused, and the page sends no feed to a learning run | a feed must never reach the baseline's config or, through learned sessions, its vectors |
| E4 | **The engine re-validates the feed** (`escontext.parse_feed`): canonical address or strict CIDR, global (a fixed `NON_GLOBAL` table in both engines), IPv4 at least /16, IPv6 at least /32, at most 1000 entries; anything else is refused with its reason, never cut or fixed | the option is a search argument any user can type |
| E5 | **The page does the guard** (`guardFeed`): exact rows must equal a window address (never trust what the lookup returned), disabled and low-weight rows are dropped, a range may cover at most max(16, 5 %) of the window's addresses, the ranges together at most max(64, 10 %), and a range pull cut at 5000 rows feeds no range | webprint's blast-radius guard, with limits for identity windows (tens to thousands of addresses, not millions) |
| E6 | **Splunk does the exact lookup, the page matches ranges**: `inputlookup ip_intel where (ip="a" OR …)` per chunk, and one `where ip="*/*"` pull of the range rows | with `match_type = CIDR(ip)` the `lookup` command stops matching bare rows (webprint prototype P1); `inputlookup` reads rows as stored |
| E7 | The **scope** is engine-side and deterministic: the POST step `escontext` writes `report.blocks.escontext.scope` (global IPs and user UPNs of the run, ordered by anomalous first, highest risk, most sessions, value; at most 500 IPs and 250 users, with `ips_cut` / `users_cut`) | the Anomalies column looks up one bounded list, the anomalous values first; a later Threat IPs tab reads the same block |
| E8 | **The `notable` macro is used only when it resolves to `index=notable`** (followed up to 3 zero-argument macros; definitions are matched, never kept). Plans `prefix_pipe` (`search index=notable (values) \| search \`notable\``) and `prefix_search`; otherwise `raw` (`index=notable` alone) | the macro adds the review status and owner, but must not be trusted blindly; the values go into the first segment so the macro's lookups run on few events |
| E9 | **Open** = the last `status_end` is false; without the macro the status is **unknown**, never guessed | webprint P10 |
| E10 | **No owner name leaves Splunk**: the search itself maps the last owner to `unassigned`, `you` (the Splunk user, validated) or `assigned`, and returns only that class | privacy; webprint did it in the fetcher, here it is one step earlier |
| E11 | **Capability probes decide**, cached 10 minutes, **Check now** re-runs them: the ES app (`apps/local/SplunkEnterpriseSecuritySuite`), the macro chain, `eventcount` of the three indexes (an unreadable index is absent), the `ip_intel` definition and `inputlookup ip_intel max=1`. A source the probes rule out is not searched | no ES dependency, no failing searches |
| E12 | **Missing access is not zero**: each source has a status (`ok`, `partial` when rows were cut or Splunk warned, `not_available` with a reason, `error` with a reason, `off`); `summarize` gives `null` for an unusable source and the page shows "–" or "not available: <reason>" | |
| E13 | **SPL safety**: only canonical addresses (`checkIp`), user principal names (`checkUser`: one `@`, no quotes, spaces, backslashes, pipes or backticks; `#` is allowed for B2B guest UPNs such as `jane_fabrikam.com#EXT#@contoso.onmicrosoft.com`) and integers from code are interpolated, and quoted again; a search over 64 KB throws. Rule names, statuses and descriptions come back as data, are stripped of control and bidi characters and capped, and are rendered as text | injection surface |
| E14 | **No free link templates**: the Incident Review link is built in code (same origin, `SplunkEnterpriseSecuritySuite/incident_review?earliest=…&latest=…&search=event_id=<id>`) from an event id that matches `^[A-Za-z0-9._:@-]{1,200}$`, and only when the probe found ES | link injection |
| E15 | **Off by default**; settings per browser (`localStorage` `entraprint:escontext`), never in `Config` or the baseline; TI mode `feed` once turned on | the searches cost time and run as the user (they show in `_audit`) |
| E16 | Every search caps its rows (`head 2001`: the 2001st row marks a cut, counted in `cut` and shown as "incomplete"); a cut notable chunk marks every value it asked for `incomplete`, so a value hidden behind a noisy one reads "notables: incomplete" (or "N+ notables"), never "no notables" | no silent truncation |

### Shapes

`report.blocks.escontext` (also in `entraprintdetect output=ui` and `entraprintstate action=detect`
as the row `_x:escontext`, the page's `run.x.escontext`):

```json
{"version": 1,
 "scope": {"ips": ["203.0.113.45", "..."], "users": ["amelia.wilson@contoso.com.au", "..."],
           "ips_total": 65, "users_total": 45, "ips_cut": 0, "users_cut": 0,
           "anomalous_ips": 42, "anomalous_users": 43, "max_ips": 500, "max_users": 250},
 "feed": {"entries": 2, "sha256": "…", "static_entries": 0, "hit_ips": ["198.51.100.120"],
          "hit_ips_cut": 0, "hit_sessions": 3}}
```

Each session a feed entry hit carries `es_ti` (its IPs on the feed, at most 20; `es_ti_more`
counts the rest) on `report.results[i]` and `report.anomalies[i]`.

The page's engine calls (`src/app/engine.js`): `context({ips, users})` → `{enabled, sources:
{notables|risk|threat_activity|ip_intel: {status, reason?, cut?}}, ips: {ip: {nb, risk, ta, ti}},
users: {upn: {nb, risk}}, cut, scored, at, plan, es}`; `runContext()` (the block's scope);
`contextSettings`, `setContextSettings({settings})`, `contextProbe({force})`. `nb` is `{n, open,
closed, unknown, last, urgency, items: [{time, rule, urgency, open, status, owner, event_id}],
keys: [[id, open]]}` (at most 25 items; `keys` holds each notable's identity, the event id or else
time and rule, at most 500). `cut` is `{ips, users}` over the limits plus `skipped_ips` (not a
global address) and `invalid_users` (not a UPN the page can search for), shown in the panels.

* `summarize` counts a notable **once** across the values of a session (a notable with
  `src` = the session's IP and `user` = its UPN is one notable, not two), by `keys`; notables past
  a value's 500 kept identities are added without de-duplication.
* Results are keyed by the **canonical** address; `sessionValues`, `summarize` and `ContextPanel`
  canonicalise before indexing, so an IPv6 address Entra writes in upper case or uncompressed
  still finds its result.
* Looked-up values are kept in page memory until the settings change or **Check now**; a value
  that a source failed for (an expired session, a cancelled or failed search) is answered but not
  kept, so the next call searches it again.
* `ContextPanel` marks an ip_intel entry "scored" only when the scoring shown used it: its
  `scored` / `esTi` props (a session's `es_ti`), plus the last run's feed hits with `runScoped`
  (the session panel of a run session). The IP scan has no feed (`entraprintipscan` takes no
  `threat_ips=`), so its entries read "context only".
* Cancel during the ip_intel pre-pass aborts its searches (the run's abort signal) and the detect
  run does not start.
* `feed.hit_ips_cut` is always present (0 without a feed).
`ContextPanel`, `EsCell`, `summarize` and `sessionValues` are exported for other views (the
Threat IPs tab can add the same column from `runContext`).

### What differs from webprint, and why

* **Identities as well as IPs.** Entra sessions belong to users, so notables are matched on the
  user fields (`user`, `src_user`, `orig_user`, `risk_object`) as well as the address fields, and
  the risk index is read by `risk_object` = UPN. Service principals and probe sessions are not
  looked up as users (ES rarely names them the same way).
* **No `ctx_input` file, no byte parity with a Python engine.** In webprint both engines build
  the context; here the engine runs in Splunk and only the feed reaches it, as a validated search
  argument. The CLI takes threat IPs from `--threat-ips FILE` as before.
* **No XFF, AFD backend, APIM or trusted-proxy handling.** Sign-in logs carry the client address
  Entra saw; there is no proxy chain to attribute.
* **No TERM canary, no variant A2 / C, no `/16` buckets or per-priority pre-pass caps.** The
  window's IPs come from the collected records (`action=ips`, at most 5000), not from a search
  over the web data, and the values are few enough to search as quoted terms in chunks of 100.
* **No dash ranges.** `ip_intel` rows of the form `a-b` are not read (`where ip="*/*"` only).
* **Smaller blast-radius limits.** An identity window has tens to thousands of addresses, so
  max(16, 5 %) per range and max(64, 10 %) in all, against webprint's max(256, 1 %) and 500.
* **Owner classes in SPL**, not in the fetcher (E10), and no OPFS: settings live in
  `localStorage` and the context in page memory only.

### Tests

`tests/test_entraprint.py` (`test_escontext_*`): feed validation, the scope's order and caps, the
block and `es_ti` on the synthetic tenant, and the packaged commands (`action=ips`,
`action=detect threat_ips=` for one run only, the baseline's config unchanged, `learn=t` with a
feed refused, `entraprintdetect threat_ips=` equal to `action=detect`).
`splunk/ui/test/escontext.test.mjs`: address canonicalisation against Python's `ipaddress`, the
SPL builders refusing unvalidated values, macro plans, the guard, and the fetcher against mocked
Splunk REST (an ES site and a role with no ES access), and the engine's feed and cache.
`splunk/ui/test/demo_site.cjs` checks the static demo's "not available in the demo" state.
`splunk/docker/page.cjs` checks probes, the feed, the column and the panels in real Splunk, with
`splunk/docker/entraprint_es_stub` (`ES_STUB=1 test_app.sh`: indexes `notable`, `risk`,
`threat_activity` with sample events, a CSV `ip_intel` with `CIDR(ip)`, an ES-shaped
`notable` → `get_notable_index` chain) or without it (every source not available). The live ES
checks (a real `notable` macro, the real `ip_intel` KV collection, ES 7 and 8) are **not done**,
and the docker run with the stub has not been run yet.

## Identity graph: Dim mode, presets, filters panel and Table view

Ported from webprint's graph filter bar and Table view (its `graphfilter.js` and
`views/graph.jsx`), adapted to entraprint's identity → session → IP / app graph. Everything is
on the page (`splunk/ui/src/app/graph.js`, unit-tested in `test/app.test.mjs`); no engine module,
command or search changes, because each session row of `entraprintdetect output=ui` already
carries the verdict, risk, start, identity kind, types and edges the filter needs.

* **Two modes.** *Hide* is the 0.5.0 behaviour: `buildGraph` draws only the matching sessions and
  lays them out again. *Dim* calls `buildGraph` with `structFilter(filter)`, the filter without its
  session part (only *show IPs*, *show apps* and *shared by ≥ N*, which change what nodes exist),
  so the layout is that of the whole scope. `graphMatch(data, results, filter)` then runs the same
  `filterSessions` over the drawn sessions; a matching session lights up its identity (via `owns`)
  and its IPs and apps (via `flow`), and a link is lit when both of its ends are. A change of the
  session filter in Dim mode only re-greys the drawn graph; nothing is laid out again.
* **Dimming is a graphology attribute** (`dimmed`, plus a lower `z`), not a sigma node state, so
  the high-definition export (which renders the same graph again) carries it without copying
  states. When something is greyed (`dimsSomething`), the export's caption says "dimmed outside"
  before the session part of the filter only (the structural part removes nodes in both modes and
  is listed after it), adds the status line, and the legend a "Filtered out (dimmed)" swatch.
* **Status line.** Dim: "Highlighting N of M nodes and K of L links · X of Y sessions match".
  Hide: "Showing N nodes and K links · X of Y sessions match". In both modes X and Y count the
  whole scope (`graphMatch(data, results, filter, scopeSessions(...))`), so switching modes never
  changes them. What the *max sessions* cap left out follows: Hide "· N matching sessions not
  drawn", Dim "· N sessions in scope not drawn, M of them matching". When the cap cuts the scope in
  Dim mode, `buildGraph(..., {prefer: filter})` draws the matching sessions first (then the usual
  anomalous-first order), so the highlighted part is not what the cap drops; in that case a change
  of the session filter does redraw.
* **One default for unanalysed sessions.** Normal sessions carry no analysis; `verdictOf` /
  `riskOf` make them benign with risk 0 in the filter, the panel counts and the table alike, so
  filtering on *benign* never lists rows with a blank Verdict.
* **Presets** are filter patches (`PRESETS`): `verdicts` (a new filter key: the heuristic verdict),
  `type`, `failedOnly` and `kinds: [sp, mi]`. Pressing one sets its keys and leaves the rest of the
  filter; pressing it again resets only those keys. Arrays compare as sets, so a filter built with
  the Verdict or Identity checkboxes in another order still shows its preset as pressed. Of
  webprint's presets, CISA, confirmed outcome and resource have no counterpart here; its campaign
  preset came with wave 2 (*Campaign members*, with *Intent: attack* and *Known pattern matched*:
  see "Where campaigns, classes and archetypes meet"). Workload identities and failed sign-ins are
  the Entra cuts analysts reach for first.
* **A whole address is exact.** The text filter matches by substring, so `192.0.2.1` used to
  match `192.0.2.10` to `.199`, and `1.2.3.4` matched `11.2.3.4`. When the text is a whole IPv4 or
  IPv6 address (`target.normIp` parses it), only edges with that address match (both sides
  normalised); a prefix such as `192.0.2.` still matches by substring. Search's and the Threat IPs
  drawer's *Show in graph* send a whole address, so neither warns; a CIDR still goes as its
  octet-aligned prefix, with Search's warning when that is wider than the range.
* **Filters panel.** Collapsed by default behind "Filters (n active)" (a start/end window counts
  once). `filterCounts` gives the number of sessions in scope, before filtering, per session type,
  identity kind, verdict and signal, and with failed sign-ins.
* **Table view.** `nodeRows` / `linkRows` list the shown nodes or links (Dim: the highlighted
  ones; *list dimmed nodes too* adds the rest with Shown = Dimmed). The page renders at most 2,000
  rows and says so. Sorting is done in `GraphTable` over every row (`sortRows`, blanks last), then
  the cap applies, so sorting by risk always shows the riskiest sessions; only session rows are
  clickable and focusable. The CSV (`toCsv`, RFC 4180) has every row in the table's order; any text
  cell starting with `= + - @`, tab or CR gets a leading `'` (labels come from tenant data, such as
  app display names), only real numbers are left as they are. The
  table is always offered and is the first view when WebGL2 is missing or `forced-colors: active`
  (the canvas cannot follow the user's system colours). Unlike webprint it uses the existing
  `DataTable` (sortable) rather than a virtual table, which is why the page cap exists.
* The WebGL2 probe runs once per page and releases its context (`WEBGL_lose_context`), since
  browsers cap live WebGL contexts.
* **Not ported:** webprint's neighbour-depth and hide-isolated view options and its URL hash state.
* **Fix:** failed-sign-in links are now red as the legend says (the colour read a field the graph
  edges never had).
* **Seams.** `graphMatch`, `filterCounts`, `PRESETS` and `nodeRows` take plain data, so a later
  campaign or classification filter adds a filter key to `NO_FILTER` / `filterSessions` and, if
  wanted, a preset entry.

## Export and import

Ported from webprint's Data tab (Source card, Runs list, Baseline card; webprint README "How to use",
step 9), adapted to a page whose engine runs on the Splunk search head.

* **One file format, two writers.** A Report JSON is the parsed output of `entraprintdetect
  output=ui` (`uidata.ui_rows`) in a versioned envelope: `{format: "entraprint-run", version: 1,
  engine, exported_at, exported_by, label?, run: {meta, blocks, results}}`. `meta` is the `_run`
  row (`buildRun` keeps it as `run.meta` for every run, live, demo or imported, so `engine`,
  `score_distribution` and any key a later feature adds pass through; the page adds only the
  `source` and an IP scan's `ip` when the row has none), `blocks` the `_x:<name>` rows (`report["blocks"]`, the page's `run.x`), `results` the session
  rows. The page writes it from the run it holds (`src/app/transfer.js` `reportFromRun`); the CLI
  writes it with `detect --ui-report FILE` (`entraprint/transfer.py` `report_from_rows`), on the
  same path as Splunk (parsed records, `detect(detail=True)`, `enrich.finish`), at most
  `transfer.MAX_BYTES` (the page's limit): `transfer.dumps_report` drops `SLIM_STEPS` in order
  (vectors and neighbours of non-anomalous sessions, their fingerprint text, then the anomalies'
  vectors), records them in `meta.slimmed`, and refuses to write a file that still does not fit. Opening a file goes
  back through `rowsFromReport` and the same `EngineClient.buildRun` as a live run, so a feature
  that adds a block or a per-session key (`uidata.ANOMALY_UI_KEYS`) is exported and imported with
  no change here. `risk` and `signal_kinds`, which `buildRun` derives, are not written.
* **Validation, the same in both languages.** `validateReport` (JS) and `validate_report` (Python)
  check the format name, the version (newer than 1 is refused and says so), the size (64 MB, on
  the `File` before it is read), `meta.baseline` and `meta.at`, and per session the fields the page
  reads (`session_id`, `entity`, `start`, `types`, `signals`, `nn_score`; an anomaly needs its
  `analysis.risk_score`), and the shapes `buildRun` and the views rely on: every type is a string,
  every signal an object with a string `kind`, `edges` (if present) a list of objects, `cluster`
  null or an object. Numbers must be finite and not booleans in both. Errors name the file and the
  session, so a hand-edited file fails with the reason, not a TypeError. Both validators are
  checked against the same cases: pytest feeds each refused document to `validate_report` and, when
  Node is installed, to `parseReport` (the test is skipped, and says so, without Node), and
  expects the same reason.
* **Read-only, by the engine, not only the buttons.** While a report is open `EngineClient.call`
  refuses the calls that would mix it with live Splunk data (`LIVE_CALLS`: `loadSplunk`,
  `buildBaseline`, `detect`, `tune`, `ipScan`, `openIpScanRun`; `setConfig` with thresholds), and
  the page disables those buttons with the reason. Reading stays on: session detail, query by
  example, the graph, the embedding map. The run that was open comes back on *Leave*. Nothing of
  the import is stored: a reload starts from the baseline again.
* **Config import applies only what is safe.** `configDiff` lists every key of the file against
  the baseline's `cfg` and the page preferences. Applied: `outlier_threshold` and
  `cluster_threshold` (numbers in [-1, 1], through `entraprintstate action=set`, which checks
  `admin_all_objects` on the search head) and the page's time ranges (Splunk time syntax only).
  Not applied, with the reason: session and signal settings (a baseline is built with them, so
  changing them means rebuilding), watch lists (CLI options at build time), the baseline name (chosen
  in Settings) and the base search (SPL from a file is never saved, it would run as the user).
* **Config apply is all or nothing.** The thresholds are saved first (`action=set`); the page
  preferences are written only once that succeeds, so a non-admin user, a network error or a
  report opened after the preview leaves nothing changed, and the page says which key failed and
  why. The demo and read-only checks are made again at apply time.
* **CSV.** One row per session, key columns first (start, end, identity, display, kind, types,
  verdict, risk, nn_score, own_history_score, cluster, the triage summary, signals, catalogue, ATT&CK
  techniques, IPs, session_id). Data > Export writes every session; the Anomalies tab's *Export
  CSV* writes the rows its table shows, with its scope, type, search and risk filters; cells that start with `= + - @` are prefixed
  with `'` (CSV injection), numbers are left as they are. IPs come from the session's top 25 edges.

What differs from webprint, and why:

* webprint runs its engine in the browser and keeps many runs (in memory and in IndexedDB), so it
  has a Runs list with an Export button per run and exports baselines as state archives that it
  can import again. entraprint's page holds one run (the last, or the IP scan's) and the baseline
  lives on the search head, so there is no Runs list; the baseline export is its statistics and
  session list as JSON, for reading, and a baseline moves as its state directory (`--state DIR`,
  copied to `$SPLUNK_HOME/var/lib/entraprint/<baseline>/`).
* webprint reopens a report and can analyse IR files on it; here an imported report is a view,
  never an input to detection. webprint's gzip and context-input handling are not ported: Report
  JSON is plain JSON (1.2 MB for the demo's 127 sessions).
* webprint's config import covers its web-only settings (Front Door backends, APIM VIPs, trusted
  proxies, scanners, sensitive routes). entraprint's configuration is built into the baseline, so
  only the two thresholds can change on a built baseline.


## Where the wave-1 features meet

The known-pattern library, CISA ARTEX indicators, Threat IPs, the search box, Splunk ES context,
the graph filters and export were built on separate branches; where they touch:

- **Steps fail alone.** `enrich.finish` runs each PRE and POST step in `enrich._run`: a step that
  raises (a malformed record it did not expect) loses only its own block, the error goes to
  `blocks["step_errors"]` (`[{step, error}]`) and stderr (search.log in Splunk), and the alert,
  the page's Analyse and the IP scan go on; the page treats the missing block as absent. The
  tests set `ENTRAPRINT_STRICT_STEPS=1` (tests/conftest.py) so a step bug still fails them. The
  parser turns every text field of a sign-in into text (`parser._texts`), so a number or an
  object where Entra writes a string reaches no step.
- **One address form.** `target.ip_value` is the one normalisation of an address (no zone, an
  IPv4-mapped IPv6 address as its IPv4 address); the scans (single, several, ranges), Threat IPs,
  the search index (`lookup.norm_ip`) and the ES context scope (`escontext.canonical_ip`) use it.

- **Threat IPs rows** carry the IP's CISA ARTEX entry (`cisa`, from `ipscan.profile_of`) and the
  known patterns the analyst named in the anomalous sessions the IP brought (`patterns`:
  `[[name, sessions], ...]`, top 3, `patterns_more`); each flagged session lists its `pattern`.
  The table shows a CISA badge under the address; the drawer shows both, then the IP's ES context
  (`ContextPanel`), then the time lapse. The tab's filter finds rows by pattern name and by
  "cisa strong"; its CSV has `cisa` and `patterns` columns; `entraprintdetect output=ips` has
  `cisa_strength` and `patterns` fields.
- **The session panel** reads, after triage: known patterns, CISA ARTEX indicators, ES context, in
  the Anomalies tab and in the Search tab.
- **The search box** also lists the run's Threat IPs rows the query finds (`lookup().threatIps`:
  the rows inside an address or range; for text, those whose identities match), with their CISA
  strength and named patterns; a row opens in the Threat IPs drawer.
- **Export**: the Report JSON keeps every `run.x` block (patterns, cisa, ips, lookup,
  escontext); `transfer.report_from_rows` joins the blocks `uidata.block_rows` cuts into parts, so
  `detect --ui-report` writes them whole. The results CSV adds `top_pattern` and `cisa`.
- **The IP scan's `_ipscan` row** is cut into parts like a long block (patterns, CISA and triage on
  every session made it longer than Splunk's field limit); `engine.js scanHead` joins them.
- **Graph**: a filter sent from another tab (Search, Threat IPs) opens the filters panel, so what
  narrows the graph is in view. The anomalies table shows the CISA strength in the Type cell
  rather than a column of its own, which pushed "Top signal · pattern" out of the card.
- ~~Not done: a graph preset for "a known pattern matched".~~ Done in wave 2 (*Known pattern
  matched*, `patternMatched`).
- **Show in graph from the Threat IPs drawer** opens the graph on scope *all* (as Search and the
  archetypes do): an IP used only by identities with no anomaly was an empty graph in the default
  *Anomalous identities* scope.


## Campaigns and the kill chain

`entraprint/campaigns.py` is a POST enrich step (after the analyst: it reads the verdicts). It
groups a run's suspicious and likely-malicious sessions into campaigns and builds each one's
kill chain from the sign-in evidence and the AuditLogs. The block is `report["blocks"]["campaigns"]`
(the page's `run.x.campaigns`); each member session carries `campaign` on its result and its
anomaly (`uidata.ANOMALY_UI_KEYS`). It is ported from webprint's campaigns (13.7) and kill chain
(13.9), and adapted to identity data.

### Candidates and links

- **Candidates** are the anomalies whose verdict is suspicious or likely malicious (at most
  `CAND_MAX` 5,000, the riskiest first; the rest are counted in `candidates_cut`). For each, the
  step takes its *implicated* IPs (the session's IPs the identity's profile has never used), the
  IPs it succeeded from, the time of its first implicated sign-in (`t0`, the time its evidence
  carries), its top attack or abuse pattern (medium or high confidence), the identities it
  targeted (the outcomes of a probe or spray, the identity itself otherwise) and the ones whose
  password it confirmed (the outcome *correct*).
- **Union-find** over the candidates in start order. A key remembers the last candidate that had
  it and the end of their chain; a candidate links when it starts within `LINK_WINDOW` (6 h) of
  that end. Each union adds its reason (kind, value) to the group's counter, so every campaign
  says why its members are together.
- **Strong keys** link on their own: `ip:<ip>|<asn>` (the ASN is part of the key: the synthetic
  tenant, like real documentation ranges, has unrelated attackers on one /24); `cluster:<id>`;
  `spray:<network>` (each network of a `distributed_spray`); **consent** (the user session and
  the app session `anomaly.related.app_sessions` names, within `KILLCHAIN_WINDOW`, 24 h); and
  **change**: an AuditLogs event whose actor is a candidate's identity, and whose target (a user,
  or an app by display name) has a candidate session that starts within 24 hours after it. That
  is how the AiTM replay of Jane's session joins the service principal it gave a new secret.
- **Weak keys** link only in pairs: the /24 or /48 *with* its ASN, a hosting ASN, a targeted
  identity, the client family (`os/family`), the known pattern, the CISA entry. Two candidates
  link on a weak pair when both values match (network and pattern, say), except network with
  hosting ASN and client with pattern, which say the same thing twice. Each candidate has at most
  `WEAK_VALUES_MAX` (8) values per kind (the values dropped are counted in `caps.weak_values_cut`)
  and at most `WEAK_KEYS_MAX` (64) pair keys, the shallowest first: the first value of every kind
  in every pair before any second value (the keys skipped are counted in `caps.weak_keys_cut`).
- **Campaign gate:** a group is a campaign when it has two members and one is likely malicious,
  three members, or one likely-malicious member whose kill chain has two stages or more. The
  others are counted in `not_in_campaign`.

### The kill chain

Eight stages, each with an ATT&CK tactic: Reconnaissance (TA0043), Initial access (TA0001),
Credential access (TA0006), Persistence (TA0003), Privilege escalation (TA0004), Defense evasion
(TA0005), Lateral movement / collection (TA0008 / TA0009) and Impact (TA0040).

- **From the sessions:** each signal maps to a stage (`SIGNAL_STAGE`: `user_enumeration` to
  recon; sprays, legacy auth, client-id spoofing, device code, CISA to initial access; MFA
  fatigue, impossible travel, a second network, a new PRT to credential access; device
  registration and a new credential to persistence; CA evasion and client switching to defense
  evasion; resource bursts to lateral movement; bulk changes to impact), and so does each known
  pattern (`PATTERN_STAGE`). A successful sign-in from the campaign's IPs is initial access
  ("compromised"), a confirmed password is credential access (T1110.003), sensitive resources
  reached (`SENSITIVE_RESOURCES`, Exchange Online, SharePoint Online) are collection, listed most
  specific first with one technique each: Exchange (T1114.002), Key Vault (T1555.006), SharePoint
  (T1213.002), then any other (T1530),
  and an app or user that signs in after its credentials changed is lateral movement (T1550.001)
  or initial access.
- **From AuditLogs:** `audit_stage(activity, targets)` maps the activity by its longest matching
  prefix (`AUDIT_STAGES`): app credentials, owners and service principals, MFA methods, TAP and
  passkeys (an admin's "Update user" of StrongAuthentication* too: finding AUD-016), device
  registration, consents (an app role assignment to a service principal, an application
  permission, as T1098.003), owners (T1098), federation and domain settings (T1484.002), created
  and invited users (T1136.003) and password resets (a credential issued, T1098) to persistence;
  role assignments, role definitions and PIM role settings to privilege escalation, **only** when `catalogue.privileged_role(targets)` finds a privileged
  role (a custom help-desk role or a PIM setting on Reports Reader is no stage at all); a PIM
  activation of a privileged role is privilege escalation as T1078.004 (a role the actor was
  eligible for, not a new assignment); Conditional Access policies, named locations, authentication methods and
  SSPR, password and authorization policies, security defaults and diagnostic settings to
  defense evasion; deleting users and disabling accounts to impact (bulk resets are the
  `bulk_change` signal, impact).
- **Audit tie rules** (in order; the first that holds names the join): (a) the actor is an
  identity the campaign compromised, within 24 hours after the compromise; (b) the event's IP
  is one of the campaign's, between its first sign-in and 24 hours after its last; (c) the
  event was joined to a member session (`agg.audits`); (d) the event targets an identity the
  campaign compromised, within 24 hours before the compromise (a help-desk reset or TAP before
  the takeover), as initial access. Disabling an account the campaign itself created is defense
  evasion (T1070, cleaning up), not impact.
- Each stage keeps its first time, last time, at most `EVIDENCE_MAX` (8) evidence items with
  source (sign-in, pattern, AuditLogs), session or join, and its techniques. The progression
  sorts the stages by first time (ties in canonical order); `in_order` says whether it is the
  canonical order; `audit_stages` lists the stages AuditLogs gave.
- AuditLogs come from `ctx.audits` (the raw events); a run on aggregates has only the events
  joined to sessions (`audits.source` "sessions"). Kill-chain events tied to no campaign are
  listed in `unlinked` (at most 20), since they are often routine administration.

### Ids, state and new vs continuing

- The id is `K-` and the first 8 hex digits of a SHA-1 over the campaign's sorted keys (its
  `ip|asn` keys and compromised identities; a campaign with neither uses its first session id), so
  the same window gives the same ids. An id is never handed out twice in one run: when two groups
  have the same keys (one attacker IP in two bursts more than `LINK_WINDOW` apart), or a group's
  hash is a saved id that an earlier group of the run already continues, the later group hashes
  its keys plus its first session id.
- `state.ext["campaigns"]` (`ext/campaigns.json`) holds at most `STATE_MAX` 5,000 campaigns, each
  with at most `STATE_KEYS_MAX` 32 keys, first and last seen, runs, sessions and stages. A record
  last seen more than 90 days before the run is dropped; past the cap the oldest `last_seen` go.
  Both are counted in `evicted`. Each record also keeps the run windows it was counted in
  (`WINDOWS_MAX` 8, `windows_more`): a learning run whose window overlaps one already counted (a
  re-scored or overlapping range) adds no run and only the sessions that window lacked, so
  learning the same window twice does not inflate `runs` or `sessions`.
- A campaign whose key matches a saved record first seen before the window **continues** it: it
  takes the saved id and `first_seen_ever`, and `prior` says how many runs saw it. The others are
  **new**.
- Only a learning run (`learn` on, a full run, a baseline) writes the state. A learning run with
  no clean session to add still saves when the remembered campaigns changed
  (`ctx.data["campaigns_changed"]`, also the block's `state.saved`, is true only when a record was
  created, evicted or changed): `entraprintstate action=detect learn=t` saves when it is set, so
  re-scoring a window it already learned rewrites nothing; the CLI's `--learn` always saves;
  `entraprintdetect` never learns). An IP
  scan never does.

### Verdicts

The step never changes a score or a verdict. A member's triage gets one factor with
`score_modifier` 0 ("Part of campaign K-…: n sessions, m identities; kill chain A -> B"), so the
LLM prompt and the analyst see the context, and `risk_score` is still the sum of the factors.

### Bounds

Every cap has a counter in the block (`caps`, and a `*_more` field next to each cut list):
candidates 5,000, campaigns listed 200, members 50, targeted identities 30, IPs, compromised
identities and link reasons 20,
ATT&CK 16, evidence per stage 8, unlinked events 20, state 5,000, weak values 8 per kind, weak
pair keys 64 per candidate, windows 8 per saved record. On the synthetic tenant the step takes
about 15 ms for 71 candidates. Worst case: the linking costs O(candidates x (IPs + 64 weak keys)),
and a stress run with 5,000 candidates that each carry 8 hosting IPs, 8 targets and 8 CISA ids
(40,000 IPs, all in one campaign) takes about 7 s and a 52 MB peak for this step in pure Python
(the /24 of an IPv4 address is cut from the text, not parsed by `ipaddress`). Before the key cap it
took 26 s and 153 MB.

### Splunk and the page

- `entraprintdetect output=campaigns [min_risk=N]`: one row per campaign (id, status, label,
  verdict, risk, sessions, stages, IPs, ASNs, patterns, ATT&CK, link reasons, `json`); the
  alert rows carry `campaign`. `entraprintstate action=campaigns`: the saved records.
- The page's Campaigns tab (`views/campaigns.jsx`, `killchain.jsx`, `app/campaigns.js`) reads
  `run.x.campaigns`; the Remembered card calls `| entraprintstate action=campaigns`. "Show in
  graph" sets the graph filter key `campaign` (`graph.js NO_FILTER`), which keeps the member
  sessions. The session panel (Anomalies, Search, Patterns) shows the session's campaign.

### What differs from webprint, and why

- **Sources.** webprint joins web logs with extra sources (Defender, firewall, KV store
  episodes) to build its kill chain. Entraprint has sign-ins and AuditLogs only, so its chain
  stages come from session signals, known patterns and directory changes; there is no
  "extras" module and no episode store.
- **Linking.** webprint links on shared client traits with HLL-sized sets. Identity data has
  stronger joins (the same IP on the same ASN, a CLUSTER, an AuditLogs change of one member that
  another member then uses), so those link alone and the weak traits need a pair. No HLLs: the
  candidate set is small and capped.
- **Ids.** webprint numbers campaigns (K0001, ...) per run; entraprint hashes their keys, so an
  id is stable across runs on the same window, and a continuing campaign keeps its saved id.
- **No CAMPAIGN anomaly type.** A campaign groups anomalies the detectors already found; it adds
  context, not a new detection, and never changes a verdict.
- **State only with learning**, like the baseline itself; webprint updates its campaign store on
  every scheduled run.

### Tests

`tests/test_campaigns.py`: the planted attacks of seed 7 group as expected (sprays apart, the
residential-proxy spray as one, the benign look-alikes in none); the AiTM replay's chain has
AuditLogs persistence and evasion and joins its service principal by a change link; the
disposable account's create and disable; the deletion's impact; privileged roles only; the
session keys and the +0 factor; stable ids and unchanged verdicts; state only with learning,
continuing on a later run, bounded; the CLI; `output=campaigns` and `action=campaigns` from the
packaged app. `splunk/ui/test/app.test.mjs` covers the filters, members, CSV and graph filter;
`demo_site.cjs` and `splunk/docker/page.cjs` check the tab, the kill chain, the session panel,
the Threat IPs drawer and Show in graph.

## Two-axis classification

A verdict (likely malicious, suspicious, benign) mixes two questions an analyst asks separately:
*who or what is behind this session* and *how far did it get*. Each session therefore gets a class
on two axes, computed after triage by a POST step (`entraprint/classify.py`, block `classes`):

* **intent:** `attack | abuse | automation | benign_unusual | benign`;
* **outcome:** `attempted | blocked | partial | succeeded | acted`. *Blocked* is a control that
  stopped it (50053 lockout, 50057 disabled, 53000-53004 and 530032 Conditional Access, 500121,
  500122 and 50088 MFA denied); *partial* is a right password that got no token (50072, 50074,
  50076, 50079 MFA prompted; 50055, 50125, 50140, 50158, 50199, interrupts that only follow a right
  password; or the engine's `passwords_confirmed`); *succeeded* is a token issued; *acted* is a
  success followed by audit changes joined to the session that succeeded (`agg.audits` with result
  success; a session whose changes were all denied is *succeeded*, rule `o_succeeded_denied`, and
  its why names the failed activities). A probe that confirmed a password (`passwords_confirmed`)
  and was then stopped is *partial*, not blocked (rule `o_blocked_confirmed`, before `o_blocked`:
  Conditional Access and MFA answer only after the password was accepted, so the password is known
  and must be reset). Threat IPs counts such blocks apart too (`blocked_after_password`, and
  `malicious_blocked_after_password` in the totals: Conditional Access, 53000-53004 and 530032).

Decisions:

* **Rules as data, first match per axis.** `classify_rules.py` holds 28 rules in priority order (18
  intent, 10 outcome). A rule has `all`, `any` and `none` predicates over `sig` (signals), `f`
  (pattern features, `patterns.features`), `err` (error codes), `pattern` and `family` (known
  pattern scores), `top` (the best pattern's family), `verdict`, `kind`, `type` (anomaly types)
  and `cisa`, plus a confidence and a `why` template filled from the session's facts. The last rule
  of each axis always holds, so every session gets a class; `classify.validate()` checks the
  rules, and the version is a hash of them (`rules_version`), recorded in the block.
* **Reads, never writes.** The step runs after `analyse_all` and only adds `class`; verdicts, risk
  scores, types and the series are untouched (a test compares them with and without the step).
  The verdict is an input: an anomaly triaged likely malicious with an attack pattern is an
  attack at high confidence; an anomaly the analyst left benign but flagged becomes
  `benign_unusual`, not benign. Sessions no anomaly flagged are classified from their signals and
  patterns alone (`verdict: none`); a strong attack pattern on such a session is an attack at low
  confidence, so the matrix shows what the detector missed.
* **Abuse vs attack.** Abuse needs the identity's own risky changes without any compromise signal
  (no new network, travel, spoofing, spray, CA probing...) and no strong attack pattern; otherwise
  the same changes read as an attacker acting, i.e. attack / acted. `COMPROMISE_SIGNALS` (a
  credential, token or session in someone else's hands) and `ATTEMPT_SIGNALS` (probing, spraying,
  guessing: `i_malicious_attempt`, "attack activity") are separate lists, so a probe is never
  explained as a stolen session; a hosting network alone does not rule abuse out (an insider on a
  cloud VM or a VPN: `NOT_INSIDER_SIGNALS`).
* **Bounded.** Per cell the block keeps counts and at most `MAX_CELL_IDS` (200) ids, anomalies first
  then riskiest, with `ids_more`; `by_rule` and confidence counts complete it. Constant work per
  session, pure Python.
* **Where it shows.** Session rows carry `class` (copied to the page through `ANOMALY_UI_KEYS`);
  `entraprintdetect` adds `class_*` fields; the IP scan classifies its sessions
  (`classify_scan`, no verdict changes there either). On the page the chip sits under the anomaly
  types in the Type cell and under the verdict in the IP scan list: a column of its own pushed
  "Top signal · pattern" out of the card. The Overview matrix (Anomalies / All sessions) filters
  Anomalies by cell, row or column; the filter is kept in the hash
  (`#anomalies?class=attack/acted&scope=all`, `*` for any). The graph's filter panel has an
  intent select, and wave 2 added the *Intent: attack* preset (see "Where campaigns, classes and
  archetypes meet").

Differences from webprint (DESIGN.md 13.14) and why:

* webprint's axes are *attack confidence* (tier, basis, outcome attempted / indicated / confirmed)
  and *execution* (interactive, scripted, adaptive, AI suspected or confirmed). Web logs say little
  about who is behind a request but much about how it was run; Entra sign-in logs are the reverse:
  error codes say exactly what stopped a sign-in, and the identity's kind and history say who it
  should be. So entraprint's axes are intent and outcome, and execution stays where it already is
  (the `scripted_share` / ROPC features, the adaptive-agent pattern, the CISA ARTEX table).
* No AI attribution axis: user agents are client-written, and sign-in logs carry no host telemetry
  to confirm one; the adaptive-agent pattern and CISA indicators remain evidence for *attack*.
* webprint scores evidence groups with weights and caps; entraprint's evidence is already scored
  by the signals, the known patterns and the triage, so a class is a first-match decision over
  them, which keeps the explanation to one rule and one sentence per axis.
* Outcome comes from Entra error codes and AuditLogs rather than status codes, so `blocked` and
  `partial` are observed, not inferred; `acted` needs an audit change joined to the session.
* No JS twin: the page reads the class the engine computed, and the matrix from the block (it
  counts the rows itself when a report has no block).
* Not done: the demo tenant plants no insider-abuse scenario, so its abuse row is empty.
* **Only password-proving interrupts make *partial* (rules version 2).** `config.INTERRUPT_CODES`
  also holds codes that say nothing about a password: 50058 (silent SSO without a session),
  16000-16003 (account picker), 81010-81016 (Seamless SSO), 50097 (device authentication), 50143
  and 530034. Version 1 counted them all (the `interrupts` feature), so wrong passwords plus one
  50058 read as "the password was right". The `pw_interrupts` feature counts only
  `PW_INTERRUPT_CODES`; the other interrupts leave the outcome `attempted`.
* **Denied changes are not acting.** `agg.audits` holds every audit event of the actor joined to
  the session, failures included; *acted* counts only those with result success (`audits_ok`), and
  failed ones are counted (`audits_failed`) and named in the why.
* **Opening a session never hides it.** The class filter and scope live in the app's focus (and
  the URL). Opening a session from elsewhere (Overview, Search, Graph) keeps the filter only when
  that session passes it and widens the scope to all sessions when it is no anomaly
  (`focusForSession`); the tab bar opens Anomalies unfiltered, like its other filters. The IP
  scan's chip stacks its two parts so the narrow Verdict column does not widen the table.

## Archetypes

The known-pattern library names behaviour someone thought of. Archetypes group **every** session
into the behaviour kinds the tenant actually has, with no labels, and watch how a detection window
differs: an archetype that appears (**emerging**: a new kit, a spray, a new automation), one that
grows far beyond its baseline rate (**grown**, also emerging), one that should be there and is not
(**vanished**: a job that stopped, a backup identity or security connector that went quiet), and
one whose members changed (**drift**). Each is a finding even when no single session is an outlier.
Module `entraprint/archetypes.py`; Config `archetype_*`, `emerging_*`, `vanished_*`, `drift_*`.

### Decisions

* **Leader clustering, not k-means.** entraprint's vectors are the hashing embedder's sparse
  rows, and Splunk has no NumPy. Leader clustering with a cosine threshold (`archetype_sim`, 0.6)
  needs no k: each row joins the most similar running centre or starts one, at most
  `archetype_max` (64). It runs on
  a hashed sample (crc32 of the session id, at most `archetype_sample` = 5,000 rows, kept in time
  order), then one refinement pass (each sample row to its best final centre), then every baseline
  row is assigned to the fixed centres through an inverted index over the centres' dimensions
  (cost: rows x non-zeros x archetypes per dimension; no all-pairs work). A row below
  `archetype_sim` stays unassigned (`unassigned`) unless the set is full: then it joins its nearest
  archetype and is counted in `overflow` (only a row sharing no dimension with any centre stays
  unassigned). `update` does the same once the cap is reached. Ids are `A01, A02, ...` by size. The NumPy and pure-Python paths give the same block (tested).
* **Bounded state** (`state.ext["archetypes"]`, `ext/archetypes.json`, `MODEL_VERSION` 1): per
  archetype the centroid sketch (the `CENTRE_TERMS` = 160 largest dimensions of the members' sum),
  size, first/last start, the counts of its `FEATURES_KEEP` (40) most frequent readable features
  (`features_more` counts the rest), its identity kinds, up to 50 identities (`identities_more`),
  `EXEMPLARS` (5) sessions nearest the centre, the library pattern those exemplars match best, and
  its label, and a 168-bin hour-of-week histogram of its members' start times (UTC); for the whole
  baseline the counts of up to 4,000 features (for the labels' distinctiveness). About 30 KB on the
  demo tenant. The feature counters are bounded while folding, not only at the end: when one
  reaches `TRIM_FACTOR` (4) x its cap it is cut back to its 2 x cap most frequent keys (a lossy
  count: a dropped feature that reappears restarts from zero, and `features_more` is an upper
  bound), so peak memory does not grow with the number of distinct apps, networks or error codes.
  The centre sums are bounded by the embedder's dimension (2,048).
* **Readable features, not hashed tokens.** A hashed dimension cannot be read back, so each
  session is also described by features taken from its fingerprint: identity kind, signals (not
  `new_identity`), top apps and resources by name, client or credential type (client secret,
  certificate, federated credential, managed identity token, Browser ...), platform, country,
  ASN (and "hosting ASN" for the hosting list), protocol (ROPC, device code), authentication
  requirement, AI agent type, top error codes, guest / app from another tenant, "every sign-in
  failed". The label is the main identity kind (when it is >= 60% of the members) and up to four
  features held by at least half of the members, most distinctive first (class-based TF-IDF:
  `df(f, a) / n_a x log(1 + N / df(f))`, at most two signals and one feature of any other
  category), e.g. "managed identity, managed identity token, AS8075 Microsoft Azure, mi-backup-vm,
  Azure Storage".
* **Live assignment before learning.** `engine.detect` calls `archetypes.observe` before a
  learning run folds its clean sessions into the baseline, keeping a copy of the archetypes and the
  live vectors; the POST step compares the window with the archetypes as they were, and the copy
  is dropped when the step ends. `extend_baseline` (learning, append) then calls
  `archetypes.update`: each new row joins its archetype (the sketch and counts are re-bounded);
  rows that fit none are leader-clustered among themselves into new archetypes while there is room
  (ids continue). Nothing is refitted from scratch, so ids are stable across learning runs; a full
  refit is a baseline rebuild.
* **Emerging groups.** Live rows with a best similarity below `emerging_weak_sim` (0.7) (a weak
  member of a broad archetype can be new behaviour: the 14 accounts of the client-id spray are 0.61
  like an ordinary-user archetype) are linked by `vectors.pairs_at_least` at `emerging_link` (0.9)
  and union-find, like CLUSTER but without its signal or baseline requirements: emerging behaviour
  need not be hostile, and it is reported, not flagged. A group of >= 3 sessions from >= 3
  identities is a new archetype `N<n>`, labelled against the baseline's feature counts, with its
  nearest baseline archetype. At most `MAX_CANDIDATES` (2,000) rows are linked
  (`candidates_more`) and `archetype_max` groups listed (`emerging_more`).
* **Expected volume from the baseline's time profile**, not the share. Shares are shown (baseline
  vs live), but a window full of attack sessions would deflate every share and make ordinary
  archetypes look vanished. A flat rate (`size x live hours / baseline hours`) is not enough either:
  sign-ins follow office hours, so an 8-hour overnight window (the window of a scheduled job)
  expected office-hour volume and reported the everyday user archetype as vanished (and a peak
  window inflated "grown"). So `E` is the sum over the live window's hours (fractional at the
  edges) of the archetype's baseline sessions in that hour bin divided by the hours of that bin the
  baseline covered. The bin is the hour of week when the baseline spans >= `PROFILE_WEEK_DAYS` (14)
  days (every bin covered at least twice), the hour of day when it spans >= 1 day, else the flat
  rate; the counts are smoothed over the neighbouring hours (1/4, 1/2, 1/4). The block's
  `baseline.profile` says which (`hour-of-week`, `hour-of-day`, `flat`); a model saved without
  histograms uses the flat rate. Grown: `O >= emerging_growth x E`, `O >= 3` and
  `z = (O - E) / sqrt(E + 1) >= 3`. Vanished: `E >= 5`, `O <= 0.2 E`, a window >= 4 h
  (`vanished_min_hours`) that covers >= 2 of the archetype's **active hours**
  (`vanished_min_active_hours`: hours in bins at >= 1/4 of its busiest bin's rate; the whole window
  when flat). Sessions come in bursts, so a window that only grazes an archetype's busy hour (it
  starts at 22:06 after most of the 22:00 burst) is not evidence that it is gone. The test replays
  every 8-hour slice of the demo day: none reports vanished or grown (with the flat rate, 15 of 24
  did).
* **Drift** compares the baseline centre with the centre of the archetype's live members
  (cosine; drift below `drift_max_cos`, 0.9, with >= 5 live sessions) and lists the readable
  features whose share of members moved by >= 25 points. The page's Drift section lists every
  measured archetype, lowest similarity first, so the changes are visible below the threshold too.
* **Per session** `archetype: {id, label, status, emerging, sim}` (on results and anomalies,
  `uidata.ANOMALY_UI_KEYS`): the page lists an archetype's sessions from the run itself, so the
  block keeps only `MEMBERS_CAP` (25) members per archetype (`members_more`) for reports without
  results. An IP scan places its sessions but evaluates no population change (`mode: "ipscan"`).
* **Old baselines** (no `ext/archetypes.json`): the block is `available: false` with a note,
  sessions get no key, everything else runs; a learning run or an append fits the archetypes from
  the stored vectors (features from the store's meta: kind and signals only, for the old rows).
  Such a model has `features_from: "meta"` (in the block's `baseline` too): the note and the CLI
  say its labels stay coarse until a rebuild, and `_relabel` tells equal labels apart by their
  top exemplar ("user (like Jane Citizen)"), then by id.
* **Splunk**: `entraprintbaseline` and `entraprintstate action=build` fit them as a progress phase
  ("archetypes") of the build and return an `archetypes` count; the state is saved with the
  baseline. Detection saves it only with learning on, like the rest of the baseline.

### What differs from webprint, and why

* webprint fits mini-batch spherical k-means (k = 48) over a 200,000-row sample with k-means++ and
  dense centroid segments, needing NumPy; entraprint's tenants are far smaller per baseline and its
  engine must run on Splunk's Python, so it uses threshold leader clustering on sparse rows, which
  also needs no k.
* webprint counts populations per UTC day in HyperLogLogs and calls vanished from "present on 5 of
  the last 7 baseline days". entraprint keeps exact sizes and the baseline's time span (a learning
  run is idempotent because `extend_baseline` skips sessions already held) and an hour-of-week
  histogram per archetype, so expectations follow the time of day and week of the window (webprint
  caps its window at 24 hours and needs >= 20 hours for vanished; entraprint's windows are often a
  few hours, from a scheduled detection); there is no per-day presence test.
* webprint's labels are c-TF-IDF over bounded token prefixes (`sig:`, `op:`, `waf:` ...);
  entraprint's tokens include raw app ids and IPs, so it labels from readable identity features
  derived from the fingerprint instead (app names, credential types, networks).
* webprint's drift is a per-archetype volume z-score plus a Jensen-Shannon divergence of the mix;
  entraprint splits volume (grown, vanished) from content (drift: the centre moved, and which
  features), because for identities a stable volume with changed content (the same accounts now
  from new networks) is the interesting case.
* webprint's archetype map (a coloured projection) is not ported: the Embedding map tab already
  draws the run; the archetype is in each session's panel and is a graph filter instead.
* The synthetic tenant gained no scenario: its planted sprays and recon form the emerging groups,
  and the tests make a vanished archetype by removing one identity from the live window (adding a
  baseline-only identity would have changed the counts other features' tests rely on).

## Where campaigns, classes and archetypes meet

The three wave-2 features stay independent in the engine (three POST steps in the order
campaigns, classify, archetypes; none reads another's output) and meet on the page only, in
`splunk/ui/src/app/crosslinks.js`, from the per-session keys `campaign`, `class` and `archetype`:

* **Campaigns list their members' classes.** Each campaign row shows the worst class of its members
  (first by intent, attack first, then by the furthest outcome, as `classSortKey` sorts); the detail
  names the worst class and counts the members per class, and the member table has a Class column.
* **Archetypes name their campaigns.** An archetype's detail lists the campaigns whose members are
  in it, with how many sessions they share.
* **Threat IPs name the campaign of an IP** under the address (from the campaigns' IP lists, at most
  two ids and a count), and the id opens the campaign.
* **The header search finds campaigns and archetypes**: text matches a campaign by id, label,
  identity, pattern or technique (`filterCampaigns`) and an archetype by id or label; an address or
  range finds the campaigns with an IP in it. A campaign or archetype id typed whole also matches
  its sessions ("campaign", "archetype" in the Matched column).
* **Graph presets**: *Campaign members* (`campaign: "*"`, any campaign), *Intent: attack* and *Known
  pattern matched* (`patternMatched`: an attack or abuse known-pattern match; also a checkbox in the
  filters panel). This closes the wave-1 note above about a known-pattern preset.
* **Export**: the Report JSON already carries every `run.x` block, so `campaigns`, `classes` and
  `archetypes` round-trip; the demo check asserts it.
* **The session panel's archetype is a link.** On every tab that has a session panel (Anomalies,
  Search, Patterns, the archetype sections, the embedding map) the archetype opens in its section
  of the Patterns tab (`app.jsx openArchetype`, `crosslinks.archetypeSection`), selected and
  scrolled into view; an archetype in no section (too few sessions to compare) says so in a toast,
  as Search's archetype rows do (they use the same function).
* **Search counts identities as Campaigns and Threat IPs do**: probe pseudo-identities
  (`probe:<AS>`, attempts for names that do not exist) are counted apart (`lookup().probes`), and
  its session rows show the type, CISA strength, class and best known pattern as Anomalies does.

### The page shell after the waves

* **Sticky header.** The header search box made the header wrap below about 1,200 px, while the
  tab bar's sticky `top` was a fixed 49 px, so a scrolled page hid the tab bar under the header.
  The header now stays on one line down to 900 px (the subtitle, the baseline's counts, kept in
  its tooltip, and the last run's time give way; the search box shrinks to 140 px), and a
  `ResizeObserver` writes the header's and the tab bar's heights to `--fp-header-h` and
  `--fp-tabs-h`, which the tab bar and every sticky side panel use. A tab bar wider than the
  window fades at the side with more tabs, and the selected tab is scrolled into view.
* **Deep links in an open page.** `#search?q=…` and `#anomalies?class=…&scope=…` were read only
  when the page loaded; a `hashchange` listener now applies a link pasted or edited in an open
  page. The page still writes its own hash with `replaceState`, so Back and Forward do not step
  through tabs (not done: it would put every tab change in the history).
* **Dialogs keep the focus.** The header's `/` shortcut does nothing while an `aria-modal` dialog
  (the Threat IPs drawer) is open, so the focus never leaves the dialog for a box behind its
  backdrop.
* **The time lapse never reads past its buckets.** Its cursor is clamped to the current buckets in
  render (a coarser bucket, or a scan with fewer buckets, used to throw before the effect that
  clamps it ran); a new bucket size moves the cursor to the bucket that holds the same time, and a
  new timeline resets it in the same render.
* **Old reports on the Patterns tab.** A report with no pattern scores (made before the library, or
  written without it) lists the library without counts (the baseline's library in Splunk, the
  demo's own in the static demo) under a note saying the run has none, instead of an empty table.

## Azure Key Vault

Release 0.7.0 adds Key Vault data-plane requests (diagnostic category `AuditEvent`) and the Key
Vault relevant part of the Azure Activity Log to the engine (`parser.py` Key Vault section,
`keyvault.py`, `kvreport.py`, `synth_kv.py`). The source material is
`docs/Azure-Key-Vault-Attacks-Behaviours-Patterns.md` (31 behaviours, their priorities and the
thresholds), `docs/Azure-Key-Vault-EventHub-AuditEvent-Samples.md` and
`docs/Azure-Activity-Log-Samples-EventHubs.md`.

### Decisions

1. **Key Vault requests are activity of an identity.** `sessionize(signins, cfg, kv)` cuts one
   timeline per entity: sign-ins and resolved `KvEvent`s, sign-ins first at equal times, the same
   `idle_gap` / `max_session` / `window` rules. A Key Vault event starts or extends a session, so
   sessions of Key Vault events alone exist (a token is cached for an hour and refreshed for days:
   most Key Vault calls have no sign-in nearby). `Session.kv` holds them; `min_events` counts both.
   `aggregate()` takes the name and kind of a Key Vault-only session from its first event. Events
   with no caller (401 `Authentication` with an empty `identity`, Event Grid notifications) are
   not sessionized: they stay vault-level events for `kvreport.py`. Attaching unauthenticated
   requests to `probe:AS<n>` entities was rejected: Key Vault records carry no ASN, and the
   SDKs' bearer challenge makes every workload send them.
2. **Identity resolution** (`keyvault.resolve`, in this order): an object id (`oid` or the long
   `objectidentifier` claim) known to the run's sign-ins or the baseline (users by `userId`,
   service principals and managed identities by `servicePrincipalId`) -> that entity; the UPN ->
   the user; the app id -> the service principal or managed identity, through a bounded app id map
   (`KvStore.workloads`, 20,000 entries) learned from every workload session of the baseline
   (`ProfileStore.update` -> `KvStore.learn_ids`) and saved with it, **only when the token has no
   object id**: in a delegated token the app id is the client application, so an unknown object
   id with an app id that maps to a known service principal is by construction another principal
   (the service principal's own object id would be known); an app-only token's object id
   (`idtyp=app`) -> `sp:<oid>`; otherwise `kvcaller:<oid or appid>` (stable across runs). An access
   policy's or role assignment's principal resolves the same way (`target_entity`, and `targets`
   for every policy of a change; a `ServicePrincipal` principal type gives `sp:<oid>`). Users'
   object ids are also remembered from their Key Vault sessions (`KvStore.users`, 50,000), so a
   grant to a baseline user who did not sign in during the run still resolves.
3. **Invariance.** `SessionAgg.kv` is `{}` without Key Vault events and is left out of
   `to_dict()`; `keyvault.signals`, `tokens`, `text` and `features` run only when it is set. A
   session without Key Vault events therefore has the same fingerprint text, tokens, vector and
   signals as before (`test_non_kv_sessions_are_unchanged`: the same sign-ins and audit records
   with and without the Key Vault records). Its scores are kept close to those of a baseline
   without Key Vault by `kvr`: each stored row (hashing embedder) keeps the ratio of its raw
   vector's norm to its norm without Key Vault tokens (`HashingEmbedder.kv_ratio`), and
   `NumpyStore.search` / `SparseStore.search` take `kv_free` (the queries without Key Vault tokens)
   and score those against `row × kvr`, capped at 1: the row's non-Key-Vault part as if the row had
   none. This is exact for the cosine with the non-Key-Vault part, so types and verdicts follow;
   Milvus ignores it. It cannot undo session boundaries: a workload that polls Key Vault all day
   has no sign-in-only baseline session, so a run without its Key Vault records can score its
   sign-in sessions as outliers (`test_signin_only_scores_ignore_kv_in_the_baseline`). What is computed over all sessions is NOT invariant: archetypes are built with the Key Vault sessions (ids, labels and
   assignments of other sessions can change), neighbour lists and the nearest-neighbour score can
   change when the nearest baseline session holds Key Vault activity, and a sign-in-only session
   of the run without Key Vault records can be absorbed into a Key Vault session of the same
   identity (by design: decision 1; the test checks each one is). `cfg.kv=False` gives the report
   of a run without Key Vault records. An old baseline has no Key Vault history (`profiles.json`
   without `"kv"`, or `history` false): history-based novelty and silence are suppressed; the
   `kv:` tokens and the `kv_*` signal tokens are left out of the vector (the baseline has no
   session with them, so every Key Vault session would otherwise be an outlier); pace signals
   relative to the identity's history are capped at severity 2; and the session's features, text
   and the block say "the baseline has no Key Vault history: rebuild it". The first Key Vault
   session of a baseline being built is fingerprinted before the store has history, so it too
   lacks the Key Vault tokens. History is `kv.history and kv_vectors` (`keyvault.history`):
   `kv_vectors` is written to profiles.json by `baseline` (true when it saw Key Vault records) and
   is false when a baseline without Key Vault is extended with `detect --learn`, which adds the
   run's Key Vault profiles but would otherwise switch novelty and Key Vault tokens on for a
   baseline whose stored vectors have none. Only a rebuild sets it.
4. **Baseline profiles** (`KvStore`, `ProfileStore.kv`, `profiles.json` under `"kv"`, updated on
   `build_baseline`, `extend_baseline` and `--learn` through `ProfileStore.update`): per identity
   the vaults (last use), objects (first use, last use, read; at most 1,000, the least recently
   used evicted), operation classes, `vault|class` pairs, the largest distinct-read burst,
   list-then-read and vault breadth, largest session, crypto keys and the largest crypto count,
   deletes, whether it ever purged, clients, Key Vault IPs (64), hours and Activity Log change
   kinds; per vault its callers, events, active hours (for silence), first and last use,
   certificates (for backing-secret reads), subscription and resource group; the tenant's
   authenticated Key Vault IPs (for the bearer-challenge rule). Per identity, vaults (500), crypto
   keys (500) and `vault|class` pairs (2,000) are capped too, least recently used evicted. Every
   cap counts what it dropped (`KvStore.dropped`). Eviction forgets: an evicted object, vault or
   key read again later is "new" for `kv_new_object`, `kv_coverage_growth`, `kv_new_vault` and
   `kv_crypto_unusual` (only identities past the caps are affected). Per vault or parent scope
   (`KvStore.config`, 5,000; 1,024 principals each) the last seen configuration fields of a vault
   write, the access policies (an add merges, a remove drops, a full vault definition replaces and
   marks the set complete) and the role holders, so that changes are judged as transitions
   (below). Low and slow is objects first read within `kv_coverage_days`.
5. **Configuration** (`Config`, defaults from the document): `kv` (on), `kv_bulk_distinct` 20 /
   `kv_bulk_window` 300 s, `kv_enum_reads` 10 / `kv_enum_window` 600 s, `kv_grant_window` 1800 s,
   `kv_denied_min` 5 / `kv_denied_window` 900 s, `kv_cross_vaults` 3 / `kv_cross_window` 900 s,
   `kv_first_critical_days` 30, `kv_coverage_days` 7 / `kv_coverage_new` 8, `kv_delete_min` 3 /
   `kv_delete_window` 600 s, `kv_crypto_factor` 5 / `kv_crypto_min` 20, `kv_throttle_min` 10,
   `kv_silence_gap` 10800 s / `kv_silence_min_expected` 10 / `kv_silence_active` 0.5,
   `kv_unauth_min` 10, `kv_critical` (globs or `re:` regexes on the name or `vault/name`),
   `kv_approved` (vault -> approved callers), `kv_hash_names` (off; `h:` + 6-byte BLAKE2b,
   criticality decided before hashing). `Config.from_dict` ignores unknown keys, so old baselines
   load with the defaults.
6. **Operation classes** (`config.KV_OP_CLASSES`, case-insensitive, `entraprint kv ops`): read,
   meta, list, crypto, write, backup, restore, delete, purge, recover, vault, auth, system; an
   unlisted name is classed by its suffix. **Outcome** from `httpStatusCode` (number or string),
   `resultSignature` and `resultType`: `ok`, `unauth` (401), `denied` (403), `firewall` (403 with
   "Client address is not authorized", `ForbiddenByFirewall`), `throttled` (429), `notfound`,
   `failed`. Event Grid notifications are counted and ignored.
7. **Signals** (`keyvault.signals` returns tuples that `fingerprint.py` wraps in `Signal`; ATT&CK in
   `analyst._TECHNIQUES`, catalogue ids in `catalogue.KV_SIGNAL_IDS`, priorities in
   `catalogue.KV_TITLES`): `kv_bulk_read` (T1555.006), `kv_enum_then_read` (T1555.006),
   `kv_new_vault`, `kv_new_object`, `kv_coverage_growth`, `kv_first_critical` (T1555.006),
   `kv_cross_vault` (T1580), `kv_cert_key_read` (T1552.004), `kv_denied_then_success` (T1078.004),
   `kv_access_probing` (T1580), `kv_firewall_denied`, `kv_from_new_ip` (weak, T1078.004),
   `kv_new_client` (T1059.009), `kv_crypto_unusual` (T1553.002), `kv_tamper` (T1565.001),
   `kv_backup` (T1530), `kv_delete_burst` and `kv_purge` (T1485), `kv_recover_ctrl` (T1490),
   `kv_access_grant` and `kv_grant_then_use` (T1098.003), `kv_rbac_model_change` (T1098),
   `kv_network_weakened` (T1562.007), `kv_private_endpoint_change` (T1599),
   `kv_logging_disabled` (T1562.008), `kv_flood` (T1499.003); run-level `kv_silence` (T1562.008),
   `kv_unauth_probing` (T1595.003), `kv_unapproved_caller`. A severity-3 Key Vault signal adds the
   anomaly type **KEYVAULT** (`engine.detect`, like CISA): a workload's session holds a day of
   routine polling, so one burst of reads barely moves its vector. An identity's first sessions
   (no sign-in history, no Key Vault profile) are learning: no "never did this" signals and
   doubled pace thresholds, as sign-in novelty waits for `min_history`. A principal the baseline
   never saw (no sign-in profile and no Key Vault profile) is not spared the first-use signals:
   `kv_first_critical` (severity 3) and `kv_new_vault` ("a principal the baseline never saw")
   cover KV-005 and KV-028. Rows that need sources entraprint lacks are "not covered" in
   `catalogue.KV_COVERAGE` and the block's `not_covered`.

   Control-plane changes are transitions, not presence (an ARM/Bicep/Terraform apply re-sends the
   whole definition): `kv_rbac_model_change` (3) when `enableRbacAuthorization` flips,
   `kv_network_weakened` (3) for Disabled -> Enabled, Deny -> Allow or a new broad IP rule,
   `kv_recover_ctrl` (2) for soft delete turned off, purge protection true -> false (an attempt)
   or retention reduced; with no remembered value 1 (2 for an open network) and "previous value
   unknown". `keyvault.grant_targets` classes each principal of an access policy, role assignment
   or vault write as new, extended, unchanged (a re-apply: not a grant) or unknown (no remembered
   policies; an absent principal is "new" only when the vault's full policy set is known from a
   vault definition, and a vault write with unknown policies is never counted as a grant).
   `kv_access_grant` is 3 for a grant to oneself or to a principal with positive evidence of being
   new (created in the run's AuditLogs before the grant: `link_grants` marks the change
   `created`; or first seen by the baseline less than 7 days earlier), 2 for a group or a
   principal entraprint cannot resolve, 2 (1 when the caller routinely makes such changes) for a
   known principal, 1 for a re-apply. `kv_grant_then_use` is 3 only when the grantee had never
   used that vault (the baseline's profile or earlier in the run); otherwise 1, and a grant whose
   state is unknown to a grantee already using the vault (a likely re-apply) is not linked.
   `kv_purge` is 1 or 2 when the identity purged in the same vaults before and deletes no more
   than its usual (ephemeral environments); 3 for a first purge, a purge in a new vault, or a
   denied purge by a non-maintenance identity. `kv_first_critical` is about secrets (a
   certificate's backing secret included); a first `KeyGet` or `CertificateGet` of a critical
   object is severity 1 with what it does not mean (nothing at all for a caller that already uses
   the key for crypto), and the first crypto use of a critical key by a new caller is
   `kv_crypto_unusual` 3.
8. **Interpretation in severity and text** (`config.KV_CLASS_NOTES`, the signal texts, the
   analyst's `CONTEXT["KEYVAULT"]`): a `KeyGet` is never treated as a key export (reads of keys
   are not counted as secret reads; crypto is its own class); a certificate get is not private-key
   theft, its backing secret is (`kv_cert_key_read`, severity 2, "if the key is exportable");
   `kv_backup` is severity 2 and says protected blob; a purge attempt says whether purge protection
   stopped it, and `kv_recover_ctrl` says that purge protection cannot be turned off once on;
   AuditLogs do not record vault configuration, so the Activity Log is a source of its own.

9. **Activity Log context is context** (`parser.KvContext`, `record_to_kv_context`; kvreport.py).
   `Security` (Defender alerts), `ServiceHealth`, `ResourceHealth` and `Policy` records
   (`config.KV_CONTEXT_CATEGORIES`) that concern Key Vault are kept, bounded per kind
   (`CONTEXT_KIND_MAX`: 500 Defender, 500 Service Health, 500 Resource Health, newest kept, so a
   flood early in the run never pushes out the health event that explains a silence at its end;
   1,000 policy results, one per vault, definition and assignment; `context_dropped` beyond, also
   when `merge_kv_stats` drops one), de-duplicated (every record of one Defender alert is one entry
   with the newest status, keyed on the alert id alone), in the parse counters under `parser.CONTEXT_KEY`: every
   path that carries `kv_stats` (`engine.Records`, the CLI through `parser.merge_kv_stats`, collected
   datasets, `enrich.Context`) carries them without a new field to thread through, and
   `Records.kv_context` / `Context.kv_context` read them. They are never `KvEvent`s: no session,
   no signal, no token, no type, no verdict (`test_context_records_alone_never_make_sessions_or_anomalies`
   compares the live day with and without them). What they do: a Defender alert is listed and put
   on its vault and on the sessions it names (`kv_defender`, display only; the analyst runs before
   the POST steps and does not read it): `kvreport.SessionIndex`, built once, links a session that
   overlaps the alert's time (`DEFENDER_WINDOW_S` 2 h either side) and whose principal the alert
   names or that made Key Vault requests to the alert's vault from an address it names; a session
   that only shares the address (NAT) is not linked, nor any to a dismissed alert. A health event
   explains a silence only when Azure reports an outage that covers it (`kvreport.health_windows`,
   `health_for`): a Service Health `Incident` (or `ServiceIssue`; `Maintenance` only with its impact
   window; advisories never) grouped by `trackingId`, from its impact start to its Resolved record
   or `impactMitigationTime`; a Resource Health window of the vault from Unavailable or Degraded to
   its next Available record. It covers the gap when it starts no later than an hour (or a quarter
   of the gap) after the last request, not more than an hour (Resource Health) or
   `HEALTH_LOOKBACK_S` 6 h (Service Health) before it, and lasts until an hour (or a quarter of the
   gap) before the end. Then a severity-2 `kv_silence` drops to 1 with its name, because the
   platform, not telemetry loss, explains it. A severity-3 silence (callers still signing in, or a
   diagnostic-settings change, which may be a redirect that only this finding reports) is never
   downgraded: the event is named as context (`health_context`). An incident about latency only,
   one that does not cover the gap, or one in a region when the vault's region is unknown is named
   in the text and not used. `kv_logging_disabled` is a recorded change and keeps its severity. A
   vault's region (`parser.REGIONS_KEY`) is its definition's `location`, else the first
   Administrative or Resource Health `location` (not `global`) of the vault; a Defender alert's
   location is Defender's (`Microsoft.Security/locations/...`) and a policy evaluation's is not the
   vault's, so neither is used. A NonCompliant policy on a vault is listed, and a recovery-control
   definition (soft delete, purge or deletion protection, judged on the definition's name or
   built-in id, never on the assignment's name) is the finding `kv_policy_recovery` (severity 1,
   KV-026. Defender alerts come in three shapes (`parser._defender_body`): the Activity Log record
   Microsoft documents (learn.microsoft.com/azure/defender-for-cloud/alerts-schemas, Azure Activity
   Log tab: the `resourceId` is the alert, `Microsoft.Security/locations/<loc>/alerts/<systemAlertId>`;
   `compromisedEntity` the vault's name; the title in `eventName`; no `alertType`; status always
   Active), continuous export (flat PascalCase, no category: `parser.kv_category` routes it as
   `security` in the parser, `engine.Records.add` and the Event Hub sink) and the alerts API. A Key
   Vault alert has a `KV_` type (every documented Defender for Key Vault type: alerts-azure-key-vault),
   an `attackedResourceType` of Key Vault, a vault resource id, or (naming no other resource type) a
   display name or description naming Key Vault; the vault is never taken from the alert's own
   resource id. The lifecycle is keyed on the alert id (systemAlertId, the `.../alerts/<id>` segment,
   operationId or correlationId): a dismiss / resolve record, which names only the alert id
   [unverified: community reports], is kept by the sink whatever its alert, and sets the status of
   the matching Key Vault alert whichever comes first (`_kv_defender_status` in the parse counters,
   applied by `_ctx_insert` and `merge_kv_stats`). Rejected: making a Defender alert a signal
   (it would make a session anomalous on someone else's verdict, and its field names are
   [unverified]); suppressing a silence on any Service Health event of the subscription (regions
   matter: a Key Vault incident in Southeast Asia says nothing about a vault in Australia East).

### Shapes

```python
@dataclass(slots=True)
class KvContext:          # parser.py; kind: defender | service_health | resource_health | policy
    ts: float; id: str; kind: str; op: str = ""; vault: str = ""; sub: str = ""; rg: str = ""
    regions: tuple = (); title: str = ""; status: str = ""; previous: str = ""; severity: str = ""; text: str = ""
    alert_type: str = ""; compromised: str = ""; ips: tuple = (); principals: tuple = ()      # Defender
    updated: float = 0.0      # Defender: time of the newest dismiss / resolve record applied
    text_only: bool = False   # Defender: Key Vault only in the alert's text: no vault unless compromisedEntity
                              # is a vault of the run or baseline (kvreport.vault_by_name); else no session links
    policy: str = ""; assignment: str = ""; recovery: bool = False                            # Policy
    tracking: str = ""; start: float = 0.0; end: float = 0.0                                  # health
    itype: str = ""; impact_known: bool = False               # Service Health incidentType, impactStartTime given
    # .bad: an outage (Resource Health unavailable / degraded; a Service Health Incident not resolved);
    # .resolved: a Service Health record closing its trackingId; .latency_only; .recovered: Resource
    # Health available again; .closed / .dismissed: a Defender alert resolved or dismissed
```

* Context records **[unverified]**: the key names a Defender for Key Vault alert gives the caller
  (Microsoft documents only that it names the object id and the UPN or IP address:
  defender-for-key-vault-introduction), whether the Event Hubs export nests an alert's properties
  under `properties.eventProperties` or keeps them flat (activity-log-schema's mapping table says
  nested, with top-level category Administrative; its Event Hubs example is flat: both are read), the
  dismiss / resolve operations (community reports; such a record only ever sets the status of its
  alert, and up to 5,000 ids of alerts not read yet wait for their alert, the oldest dropped first), and
  whether an Activity Log alert record ever carries an `alertType`. Confirmed by Microsoft's
  documentation: the `KV_` alert type prefix (alerts-azure-key-vault), the Activity Log alert record's
  shape (alerts-schemas) and the entity shapes (sentinel entities-reference). Also [unverified]:
  the built-in recovery policy definition ids, Service Health's
  `impactedServices` JSON string and `stage` / `impactStartTime` / `impactMitigationTime`, a
  Policy record's `policies` JSON string, and that an `audit` / `deny` evaluation without a
  `complianceState` means non-compliance. Counters: `context_events`, `context_<kind>`,
  `context_duplicates`, `context_dropped`, `context_bad_time`, `context_policy_compliant`,
  `context_rejected_<kind>`, `context_defender_status` (dismiss / resolve records read).
* Block additions (kvreport.py): `defender` (each with the `sessions` it names), `health`,
  `policy` (at most `CONTEXT_ROWS_MAX` 100 each), `totals.defender` / `health` / `policy`; per vault
  `region`, `defender`, `health` (its own and its region's Service Health events), `policy` (at most
  5 each); `silence.health` and the finding's `health` when explained (`health_context` when named
  on a severity-3 silence); the newest records of each list are kept; per session row
  `kv_defender` (at most 5: `{ts, vault, title, alert_type, severity, status, match}`).

```python
@dataclass(slots=True)
class KvEvent:            # parser.py; source "kv" (AuditEvent) or "activity" (Activity Log)
    ts: float; id: str; source: str; op: str; cls: str; outcome: str; status: int; vault: str
    sub: str = ""; rg: str = ""; ip: str = ""; oid: str = ""; upn: str = ""; appid: str = ""; idtyp: str = ""
    obj_kind: str = ""; obj: str = ""; version: str = ""; client: str = ""   # version: 12 chars
    target: str = ""; target_type: str = ""; scope: str = ""; detail: tuple = ()
    target_entity: str = ""; pending: str = ""; targets: tuple = ()   # ((oid, entity, perms), ...)
    entity: str = ""; kind: str = ""; display: str = ""
```

* `record_to_kv(rec, stats)`: routing by `category` (`AuditEvent`; `Administrative` and the legacy
  `Write`/`Delete`/`Action`), cheap rejects counted in `stats` (`kv_rejected_resource`,
  `kv_bad_time`, `activity_rejected_category`, `activity_rejected_operation`,
  `activity_rejected_role`, `activity_intermediate`). `Records.add` sends only those categories
  to it, and never to the sign-in or audit parsers (so the CISA matcher never sees them).
* Activity Log: the result record (`Success`/`Failure`) is kept, the `Start`/`Accept` record is
  not; its `properties.requestbody` (a JSON string) is held, bounded (5,000), under the
  correlation id, the operation name and the resource id (`parser._pending_key`: an ARM or Bicep
  deployment gives every resource operation the deployment's correlation id)
  (`stats["_activity_bodies"]`, hidden by `kv_stats_view`). A result record parsed
  first is marked `pending` and gets its details in `parser.apply_activity_bodies`
  (`kv_from_records`, `Records.resolve_kv`), so any record order works (Splunk returns newest first).
  **[unverified]**: that the body is on the Start record and the shape of `requestbody` for
  access policies (`properties.accessPolicies[].objectId/permissions`), vault properties
  (`enableRbacAuthorization`, `publicNetworkAccess`, `networkAcls`, `enableSoftDelete`,
  `enablePurgeProtection`, `softDeleteRetentionInDays`), role assignments
  (`properties.roleDefinitionId/principalId/principalType`) and diagnostic settings
  (`properties.logs[].category/categoryGroup/enabled`, destinations). The supplied samples have
  no request bodies; without one the change is still reported, without its details. When there is
  no `requestbody`, `properties.responseBody` (the created resource, same `properties` shape for
  role assignments) is read instead (`parser._record_body`) **[unverified]**: that Event Hub
  exports carry it. A role assignment or removal on a parent scope (resource group, subscription,
  or management group: `sub = "mg:<name>"`, kind `management_group`) is kept only with a known Key
  Vault role: one whose role stays unknown once the bodies are applied (the record had no
  correlation id, or no record of the operation had a body) is dropped
  (`activity_rejected_unknown_role`). `entraprint consume` keeps body-less parent-scope role
  records, as the role is decided at read time. `Failed.Conflict` style result signatures take the
  last dotted part (409). A 403 whose description says the object is disabled is the outcome
  `disabled`. Deleted-vault resource ids (`deletedVaults`, `deletedManagedHsms`) name the vault.
* **[unverified] operation names**: `KeyRelease`, `KeyExport` (class `export`, signal
  `kv_key_release`), `KeyRandom` (meta), `SecurityDomainDownload` (backup),
  `SecurityDomainUpload` (restore) and the Managed HSM local RBAC operations
  (`RoleAssignment*`, `RoleDefinition*`, `SecurityDomainStatus`: vault configuration, not judged
  as grants; the report's not-covered list says so). None is in the supplied samples.
* `SessionAgg.kv` (`keyvault.aggregate_kv`): events, activity, system, first, last, ops by
  class, outcomes, by_op, vaults (n, ok, sub, rg, ops, active hour buckets), objects (300; vault,
  kind, name, ops, ok, bad, first, crit), secrets_read, read_burst, list_then_read, lists,
  vault_burst, denied_then_ok, denied_objects, crypto per key, deletes, delete_burst, purges,
  writes, backups, restores, recovers, firewall_ips, ips (16), clients, hours, changes (50; each
  with `targets` and, when its principal was created in the run, `created`), granted_before
  (`keyvault.link_grants`; each with `state` and `prior`), oids (the caller's object ids, 4),
  dropped.
* Report block `keyvault` (`kvreport.py`, POST step after `ipstats`; `version`, `available`,
  `history`, `baseline`, `window`, `totals`, `findings` (kind, severity, text, catalogue,
  technique, vault / ip / session_id), `vaults`, `principals`, `changes`, `probing`, `notes`,
  `not_covered`, `parse`, `caps`). Written only when the run has Key Vault events or the baseline
  has Key Vault history. Each anomaly and result with Key Vault events gets `keyvault`
  (`kvreport.compact`). `enrich.Context` has `kv` (the run's resolved events) and `kv_stats`.

### Seams for later work

* **Patterns, campaigns, classify, ipstats, archetypes** use Key Vault: see "How the features use
  Key Vault" below. They read `SessionAgg.kv`, the `kv_*` signal kinds (`catalogue.KV_SIGNAL_IDS`),
  `report["blocks"]["keyvault"]` and `Context.kv` (every event, callers resolved).
* **Splunk**: `Records` parses Key Vault records collected by `entraprintcollect` (datasets keep
  `kv` and `kv_stats`; older datasets load with none). The engine's searches and the page read
  `entraprint_data` = (`entraprint_base`) OR (`entraprint_kv`). `entraprint_base` is index and
  sourcetype only, so with everything in one index it already returns the Key Vault records (the
  raw terms then help only the alerts); `entraprint_kv` can point at an index of its own, which
  `entraprint_data` adds. Memory is bounded: `Records` keeps at most `Config.kv_max_events` data-plane
  requests (the rest counted as `kv_stats["kv_dropped"]`, with a summary warning; Activity Log
  changes, few, are always kept), and with `Config.kv` off (`entraprintstate action=set kv=f`,
  read from the named baseline by detect, ipscan and collect; Build keeps it) skips Key Vault
  records unparsed (`kv_skipped_off`). Progress lines and `entraprintcollect` report `kv_events` /
  `kv_changes` / `kv_dropped` (`datasets.kv_counts`: what `Records` kept, per source, duplicates
  never kept, the same numbers as the dataset summary). The SPL detections are `spl_kv.py` (`KvBuilder`): claims by
  `rex` on `_raw` (claim key names vary), outcome and class `case()`s generated from `parser` and
  `config.KV_OP_CLASSES`, so the searches and the engine agree; config values only reach the
  search through `lit()` (quotes and backslashes escaped) or as numbers. Ids SPL cannot express
  are `catalogue.KV_NO_SPL`. `splunk_app.ENGINE_MODULES` ships `keyvault` and `kvreport`.
* **The page**: the block arrives as the `_x:keyvault` row (`uidata.block_rows`), the session
  aggregate as `keyvault` on result rows. See [Key Vault on the page](#key-vault-on-the-page).

### What differs from webprint, and why

webprint (DESIGN 13.9) reads Key Vault `AuditEvent` as an optional correlation source: read and
list operations only, reduced to per-(vault, actor, IP) episodes that feed the kill chain, never
sessionized or fingerprinted. entraprint's unit is the identity session, and the caller of a Key
Vault request is an identity entraprint already profiles, so Key Vault requests join that session
and are judged against that identity's history: every operation class is kept (writes, deletes,
purges and crypto are attacks of their own here), the Activity Log is read for the control plane,
and the app id map ties app-id-only claims to the service principal. Shared with webprint: the
claim names and their long forms, the `/VAULTS/` resource test, object names hashed on request,
versions and values never kept.

### How the features use Key Vault

Release 0.7.0 also brings Key Vault into the features that read the sessions. The rule for all of
them: a session without Key Vault events keeps its vector, scores, signals, pattern matches,
class, archetype and archetype label (tested in `tests/test_kv_features.py`:
`test_sessions_without_key_vault_match_as_before`, and
`test_sessions_without_key_vault_keep_verdict_class_and_archetype`, which compares with the same
window run without any Key Vault record). What can change for such a session is its campaign:
Key Vault evidence only adds links, so a campaign of the run without Key Vault is still within one
campaign, possibly larger, with a new id when it gained Key Vault members. A campaign without
Key Vault members has no `keyvault` key at all.

* **Known patterns** (`patterns.py`). `KV_FEATURES` (`kv_events`, `kv_secrets_read`, `kv_read_burst`,
  `kv_list_then_read`, `kv_deletes`, `kv_purges`, `kv_grants`, `kv_logging_changes`, `kv_history`
  from the identity's Key Vault profile, `kv_strong_signals`, ...) are pattern features, all 0
  without Key Vault, and the `kv_*` signal kinds are known to the validator. There are 14 `kv_`
  patterns, as data. The attack ones are: secret harvesting (with a risky sign-in or a new network
  as support), a managed identity or service principal in a vault it never used, a grant then its
  use, logging disabled then destruction, destruction, permission probing, low-and-slow coverage
  growth, signing-key abuse, secret tampering, backup exfiltration, a targeted secret and weakened
  protection. The last three are capped at medium. The benign ones are: a workload reading its own
  secrets, a rotation job, a deployment pipeline's burst, and infrastructure as code re-applying a
  vault. Each cites ATT&CK and the KV catalogue (`KV-001`...). Every benign Key Vault pattern needs
  Key Vault history (`kv_history` >= 3 baseline sessions): with none, a write is not explained as a
  rotation job, a burst not as a pipeline, a vault change not as infrastructure as code (and
  keyvault.py's `kv_tamper` fires for writes by a principal the baseline never saw). In the other
  direction, `kv_no_history` (1 when the baseline holds no Key Vault history at all: an old baseline,
  or none) is an `against` of weight 3 on secret harvesting, whose breadth signals cannot be
  compared with the identity's routine then: a pipeline reading its vault every run is not called a
  harvest, and a real harvest still matches through its sign-in signals (replayed session, hosting
  network, new network). The benign user patterns
  (`interactive_user`, `office_egress`, `traveller`, `new_device_or_tool`) get an `against` on
  `kv_strong_signals`, so a user who also harvested a vault is not explained away as a commuter.
  The library version hash covers the new patterns.
* **Campaigns and the kill chain** (`campaigns.py`). Key Vault evidence has source `keyvault`
  (data plane) or `activity` (Activity Log). Successful secret reads go to credential access
  (T1555.006), with the vaults, the distinct objects and the critical hits, when a read signal says
  they are not the identity's routine or the identity was compromised from a campaign IP; lists are
  context in that evidence ("right after listing the vault"), not evidence of their own. Reads
  across several vaults (`kv_cross_vault`) are credential access with T1555.006 too (analyst.py
  names T1580 for the signal alone). Decrypt and unwrap go to credential access. Signing goes to
  defense evasion (T1553.002, a signature the vault vouches for, not a credential). Grants go to
  privilege escalation (a self-grant) or persistence. Logging turned off goes to defense evasion
  (T1562.008), and so does a weakened network, one evidence item per vault and setting. Object
  deletes and a key vault deleted (Activity Log `VAULTS/DELETE` or data-plane `VaultDelete`) go to
  impact (T1485), purges (objects or a deleted vault) to impact (T1490, they remove the recovery).
  Tampering (`kv_tamper`: a secret, key or certificate written by an unusual identity) goes to
  impact with T1565.001 Stored Data Manipulation, an Impact technique: the applications that read
  the substituted value next are what it acts on (the pattern also cites T1098.001 for the
  credential-substitution reading). The links are the principal's object id plus the vault plus
  time (`kv_vault`). The IP is a weak link, as everywhere. A grant
  links the granter's session to the grantee's first use (`kv_grant`). That pair is a campaign
  even with no shared IP, because a grant then its use is the scenario. A Key Vault session of an
  identity whose earlier session was compromised (a token replayed later, from elsewhere, with no
  sign-in) joins that campaign within the kill-chain window (`kv_identity`). A campaign with Key
  Vault members gets a `keyvault` summary (sessions, events, vaults including those known only from
  the Activity Log, secrets read, critical secrets read, deletes counting deleted vaults, purges
  counting purged vaults, changes, stages). A campaign is keyed (`kvp:<entity>`, for continuing it
  across runs) by its likely-malicious Key Vault principals only, so a grantor or workload that was
  merely in one campaign does not make a later, unrelated one its continuation.
* **Classification** (`classify_rules.py` v3). Successful Key Vault secret reads, writes, deletes,
  purges, crypto, backups, restores, recoveries and Activity Log changes are actions: a session that
  made them "succeeded and acted" (`o_kv_acted`). A secret read counts on purpose: the secret is
  exposed, whoever read it, so routine workloads that poll their secrets are "acted" too; the
  intent axis (automation) is what separates them from a harvest. Only successful requests count
  (a denied delete or write is no action, from keyvault.aggregate_kv's outcome-aware lists and each
  object's `okops`), while `kv_destructive` counts purge attempts whatever their outcome. That holds for a Key Vault-only session too, whose why says the token was cached.
  Lists alone mean succeeded (`o_kv_succeeded`), and only refusals mean blocked (`o_kv_blocked`).
  Grants, logging off, purges and delete bursts are abuse signals. Probing and firewall refusals
  are attempt signals. A service principal or managed identity whose session matches a benign Key
  Vault pattern is automation (`i_kv_automation`).
* **Threat IPs** (`ipstats.py`). Each row whose IP made Key Vault requests gets `keyvault`: requests
  by class, refused, firewall-refused, unauthenticated (401), throttled, distinct secrets read
  (counted, never named), vaults, callers, and `malicious_reads` (successful secret reads from the
  IP inside likely-malicious sessions of that caller, which get a `flag`). Every Key Vault IP without
  a row in the output is listed in `blocks.ips.keyvault.kv_only` (at most `KV_ONLY_MAX`, malicious
  reads first), with `sign_ins` false for an IP with no sign-in and true for one whose sign-in row
  was cut by `ips_top`, so no Key Vault IP disappears. Key Vault requests do not change a row's
  verdict or which rows are kept. The tallies are bounded (`KV_IPS_MAX` IPs, `KV_CALLERS_MAX`
  callers and `KV_VAULTS_MAX` vaults per IP) and what is dropped is counted in
  `blocks.ips.keyvault.dropped`.
* **Archetypes**: a session with Key Vault events gets up to two `kvop:<class>` and two
  `kvvault:<name>` readable features, plus `kvop:change`. Other sessions' features are unchanged,
  and an archetype's label names a `kvop` or `kvvault` feature only when every member has it, so
  an archetype with members without Key Vault keeps the label it had.
* **Search** (`lookup.py`, `lookup.js`): `kv_vaults` and `kv_objects` (`vault/kind/name`, with the
  name an `h:` hash when `kv_hash_names` is on; `entraprint kv hash NAME` prints it). The Key Vault
  caller IPs join `ips`, and the caller object ids join `object_ids`.
* **Export**: the Report JSON keeps `blocks.keyvault`, `blocks.ips.keyvault`, the campaigns'
  `keyvault` and the sessions' `keyvault`. The results CSV adds `kv_ops`, `kv_vaults`,
  `kv_distinct_objects` and `kv_signals`.
* **The analyst's prompt** (`analyst.kv_evidence`): the evidence gets `keyvault` (operation classes,
  outcomes, vaults, up to 20 objects, reads, crypto, deletes, purges, changes, grants before use,
  and the `kv_*` signals), and the context gets the Key Vault interpretation points. The system
  prompt says Key Vault requests are the same identity's activity, often with no sign-in nearby.

## Key Vault on the page

The page reads two things and computes the rest: the run's `keyvault` block (`run.x.keyvault`,
kvreport.py) and each result row's `keyvault` entry (`kvreport.compact`, at most 50 objects). The
model is `splunk/ui/src/app/keyvault.js` (pure functions, unit-tested in `test/keyvault.test.mjs`);
`src/ui/views/keyvault.jsx` is the tab, `src/ui/keyvault.jsx` the shared pieces (row indicator,
session section, an IP's Key Vault calls, the IP scan line).

### Decisions

* **A tab after Campaigns.** Key Vault is a source with its own objects (vaults, principals,
  changes, probing addresses) that no other tab lists. Tiles first (as Threat IPs and Campaigns),
  then the run findings (what no session holds), vaults, principals, Activity Log changes,
  probing and the catalogue coverage. The silent-vaults and principals tiles are filters.
* **The vault drawer is built on the page** from the sessions: callers come from the block, but
  object coverage and the vault's sessions are the union of the sessions' entries (`vaultObjects`,
  `vaultSessions`), so the block does not repeat what the sessions already carry. Coverage is
  therefore bounded by the 50 objects each session lists; the drawer says how many the sessions
  left out. Callers are shown by display name (the principals' rows), the entity in the title.
* **Small engine additions, for the page only.** kvreport adds `coverage` (the 31 catalogue rows
  from `catalogue.KV_TITLES` / `KV_COVERAGE`, the signal kinds behind each and how many of the
  run's sessions and findings hit it: one table, not a copy in JavaScript), each vault's
  `timeline` (`[[epoch hour, {class: n}]]`, the newest 336 distinct hours: an hour past the cap
  drops the oldest one, its requests counted in the row's `timeline_dropped` and `caps.timeline`,
  because an attack or a silence shows at the end of a run) and
  each principal's `objects`, `read_burst` and `baseline` (`breadth`, `objects`, `vaults`,
  `sessions` of its Key Vault profile, or null). None changes a session, a signal or a verdict.
  A block without them (an older report) still renders: the coverage card and the timeline say so.
* **Activity Log context on the page**: the tab's *Microsoft Defender alerts*, *Azure Policy
  findings* and *Azure health events* cards (after the run findings; none for a block without the
  fields), vault tags (`Defender alert`, `recovery policy` / `policy`, `health event`) and an
  *Azure context* vault filter, the drawer's context sections and the silence's "Explained by
  Azure" line, and the session section's Defender line (`kv_defender`; a session without Key Vault
  activity that an alert names gets a section with that line only). `kvContext`, `vaultContext`,
  `sessionDefender`, `healthText` (keyvault.js) read them defensively; the tiles do not count them.
* **Breadth against the normal**: "25 objects · burst 25 (usual 3)" is the run's distinct objects,
  the largest number of distinct secrets read within `kv_bulk_window`, and the identity's largest
  burst in the baseline; "new to Key Vault" when the baseline has Key Vault history but no profile
  for it. With `history: false` the engine gives every principal `baseline: null` and holds novelty
  back, so the page does too: `breadth(p, block.history)` says "no Key Vault history" and never
  marks the breadth as wide. A Key Vault session without a Key Vault signal says "matched the
  identity's history" only when there is one; under the old-baseline note it says novelty is off.
  The session panel takes "no history" from the run's block (`detail.kvHistory`, from
  `run.x.keyvault.history`), not from the session's notes: the engine writes features (and so the
  note) for anomalous sessions only, and a normal Key Vault session must show the rebuild banner
  too. The notes are the fallback when the run has no block.
  Principals without an anomalous session are clickable too (their first session opens).
* **Indicator without a column.** The engine already adds the `KEYVAULT` type (a purple square in
  the Type badge). The Top signal cell gets one more line, `KV 3 sig · 26 req` (truncated at
  128 px, the request, change and signal texts in its title), as the pattern line does: a column
  pushed the table out of its card at 1024 px. The signal count comes first (`KV 3 sig · 7 req
  +2 chg`), so the truncation never hides it. The Anomalies filter (*with Key Vault activity* /
  *with Key Vault signals*) and a `KEYVAULT` option in the Type buttons appear only when the run
  has the block. The tab's "Open in Anomalies" links set `focus.anKv` (and the all-sessions
  scope), which presets that filter once; the filter itself is local state, not in the URL.
* **Session panel order**: triage, class, known patterns, CISA, **Key Vault**, then campaign and
  ES context. Key Vault is the session's own activity (as patterns and CISA are judgments of it);
  campaign and ES context are context from outside it. The section lists classes and outcomes,
  vaults (each opens its drawer), objects with critical flags, list then read, denied then
  success, purges, backups (with "protected blobs: movement, not plaintext"), grants used, the
  Activity Log changes the session made, its notes (the old-baseline note) and its Key Vault
  signals with their texts.
* **Graph**: a fifth node kind `vault` (purple square, `--vault-node`), drawn only with
  *Show: vaults* (`NO_FILTER.showVaults`, a structural key, so Dim mode keeps it): a graph without
  it is exactly the graph of before, and the README's Dim line stays true. Links `kv` go from a
  session to each vault it called (requests, failed) or changed (Activity Log). The session filter
  `keyvault` ("activity" / "signals") and the text filter (vault names) pick sessions; the preset
  *Key Vault activity* sets both `keyvault: "activity"` and `showVaults`. The Table view names
  vault nodes "key vault" and their links "used vault" / "changed vault" (requests in the
  Sign-ins column).
* **Threat IPs and IP scan, read defensively.** `kvForIp` prefers a Threat IPs row's own
  `keyvault` field (ipstats.py `kv_ip_rows`: {requests, changes, ok, denied, firewall, unauth,
  throttled, ops, secrets_read, vaults: [name], callers, malicious_reads, flag}; an older
  {events, identities, vaults: {name: n}, ops, outcomes, unauthenticated} shape is still read).
  The drawer shows the requests, the callers, the outcomes, the distinct secrets read and the
  malicious-reads flag. Without the field, it derives the calls from the sessions' entries
  (requests per IP are not split by vault there, so the vaults are those of the sessions that
  called from the IP) and the block's probing rows. The tab's card *Key Vault callers not in the
  table* lists `blocks.ips.keyvault.kv_only` (no sign-in from the IP, or its row was not kept;
  `sign_ins` says which), each with a Scan button, and what the tallies' caps dropped
  (`keyvault.dropped`). The IP scan shows a Key Vault line when the scan (`scan.keyvault`) or its
  sessions (`keyvault`) carry one; entraprintipscan adds neither yet.
* **Campaigns**: the campaign detail has a *Key Vault* line from the campaign's `keyvault`
  summary (campaigns.py `_kv_summary`: member sessions with Key Vault, requests, secrets and
  critical objects read, deletes, purges, Activity Log changes, the stages reached through Key
  Vault or the Activity Log), its vaults opening the vault drawer. Campaigns without Key Vault
  members have no `keyvault` key and no line.
* **Search**: `lookup` matches a session on its vaults (lookup.py's `kv_vaults`, the session's
  `keyvault.vaults` and its changes' vaults) and objects (`kv_objects`, `vault/kind/name`, the
  name an `h:` hash with `kv_hash_names`), and lists the block's vaults the query
  names (`findVaults`: by name, subscription or resource group; for an address or range, the
  vaults called from it). A row opens the vault drawer (`openVault`, `focus.kvVault`).
* **Timeline**: requests per hour by class, stacked, one validated categorical slot per class in
  a fixed order (read, list, crypto, write, backup, restore, delete, purge: `--kv-1`..`--kv-8`,
  light and dark, checked with the dataviz palette validator), unauthenticated (401) in the dark
  neutral and recover, metadata, vault config and system folded into a light-neutral *other* (the
  drawer's *By class* line lists them all). The axis runs to the end of the run (`block.window.last`),
  so a silent vault's empty hours show, and keeps the last 336 hours like the engine; what was
  left out is said under the chart.
* **Empty states**: no block (an old report, or no Key Vault records and no Key Vault history):
  "No Key Vault records in this run" with what to collect (AuditEvent diagnostic logs and the
  Activity Log to the Event Hub). A block with `history: false`: the rebuild note, on the tab and
  in each session section whose notes carry it.

### Tests

`test/keyvault.test.mjs`: the Activity Log context (an older block without it, vault flags and the
context filter, a session's Defender alerts), filters, indicator, tiles, vault flags and filters, breadth, a vault's
sessions, objects, timeline and changes, the session view, an IP's calls (both sources), the
search, coverage counts, and the graph's vault nodes, links, columns, table rows, filter counts,
preset and Dim mode. `demo_site.cjs` drives the tab (tiles against the block, every vault and
principal, findings, coverage and its filter, two drawers), the Anomalies filter and indicator (the
table fits at 1440 and 1024 px), the session section and its position, the graph preset, the
Threat IPs drawer, the search box, the Defender, policy and health cards, the context filter and
drawers (kv-finance's alert, kv-dev's policy, kv-reports' explained silence), Jane's Defender line,
an imported report without the block (empty state), one without the context fields, and one with
`history: false` (rebuild note), in light and dark. `splunk/docker/page.cjs` checks the tab
or its empty state, the drawer, the filter, the section and the preset in a real Splunk.
`tests/test_keyvault.py::test_keyvault_block_for_the_page` checks the engine additions.


## Azure Storage

Release 0.8.0 adds Azure Storage resource logs (`StorageRead`, `StorageWrite`, `StorageDelete` of the
blob, file, queue and table services), the storage relevant part of the Azure Activity Log and the
Defender for Storage context to the engine (`parser.py` Storage section, `storage.py`, `streport.py`,
`synth_st.py`). The source material is `docs/Azure-Storage-Attacks-Behaviours-Patterns.md` (40
behaviours, ST-001..ST-040, their priorities and thresholds), `docs/Azure-Storage-EventHub-Schema.md`
and `docs/Azure-Storage-EventHub-Samples.md`. The architecture is Key Vault's (above), reused where it
fits: the identity map and resolution order (`keyvault.IdMap`), the Activity Log body handling (Start
records hold the request body for their result record), the context machinery (`parser.KvContext`:
Defender alerts, health, policy; never a verdict), the per-session block pattern, the scaling of
baseline rows for sessions without the source's tokens, and the "no history: rebuild" note.

### Decisions

1. **OAuth requests are activity of their identity.** A request with `identity.requester` (object id,
   UPN or app id) resolves like a Key Vault caller and its buckets join the identity's sessions
   (`sessionize(signins, cfg, kv, st)`: one timeline per entity, the same idle-gap rules). Storage-only
   sessions exist (a token is cached for an hour). An object id nobody knows is `kvcaller:<oid>`, the
   same entity as in Key Vault, shown as "Azure caller <oid>".
2. **No principal: the credential is the caller.** `stcred:<account>:<type>:<hash8>`: type from
   `identity.type` (accountkey, sas, delegationsas, kerberos, localuser), `hash8` the first 8 hex of
   the **signing key's** hash in `identity.tokenHash` (`keyN(...)`: the account key, or the key a
   service / account SAS is signed with; only the hash prefix is kept, never a key or a query string).
   The SAS signature (`SasSignature(...)`) is an attribute, not the caller: an application that mints
   a SAS per download is one credential, not one per request (which would make a session per request
   and spend `st_max_buckets`); the session counts its distinct signatures (`sas_count`, the smallest
   eight kept as `sas`) and `st_new_sas` notes a credential that always used one SAS presenting
   another. A user delegation SAS (no key part) is keyed by its delegating principal (`skoid` in the
   URL); without a token hash, a hash of account, type and client family. A credential the baseline
   never saw (a rotated key) is judged with the pace maxima and addresses of its client family
   (`StStore.families`: account | auth | client family), so a job does not turn into a bulk reader the
   night its key is rotated. **Anonymous** is
   `stanon:<account>`, one caller per account: an anonymous caller has no identity, the question an
   analyst asks is who reads this account anonymously, and per-IP entities would make one session per
   CDN visitor; blob hunting is tracked per IP inside the entity (`hunt`). Credential and anonymous
   callers are entity kinds `cred` and `anon` with their own sessions and baselines; they count as
   users for `Config.kinds`.
3. **Streaming, bounded.** `engine.Records` routes storage records to `storage.StRun` as they are read
   (`parser.st_category`): each request becomes a slotted `StEvent` and is folded at once into a
   `StBucket` per (caller, `st_bucket` window of 5 min). Distinct objects (read, written, deleted) are
   sets of 64-bit hashes under a run-wide budget of 400,000 (`StRun.kept`): exact while it lasts; past
   it the run raises its sample level and every set keeps only the hashes of a **coordinated**
   1-in-2^level sample (bits the HyperLogLog rank does not use) plus a 256-register HyperLogLog of
   everything it saw for counts. Because every set samples the same objects, read and write sets still
   intersect, so `overwrite_burst` (ST-023) is the sample's intersection scaled up instead of 0 once
   routine traffic has spent the budget; the raise is counted (`st_exact_budget_exhausted`,
   `st_sample_level`, the block's caps). The final level is the smallest at which the sample fits, so
   it does not depend on record order. Redeliveries are dropped by request id (two generations of
   262,144 hashes). `st_max_events` (2,000,000 folded requests) caps the run, counted (`st_dropped`).
   `st_max_buckets` (40,000) is not first come, first served: when a new bucket would pass it,
   `StRun._widen` sets a per-caller allowance (4,096, then halved) and every caller holding more
   buckets than that is raised a **level** (`StRun.levels`, `_raise_caller`): its buckets are merged in
   pairs (`StBucket.merge`, `_union` for the distinct sets, which returns the merged set's hashes to the
   budget), so its bucket index becomes `(ts // st_bucket >> level) << level` (10, 20 ... 1,280 minutes
   at `ST_LEVEL_MAX` 8). Always-on callers (a job active all day, a 30-day baseline) widen, bursty
   callers keep their 5-minute buckets and nothing is lost; the levels are a function of how many
   buckets each caller would hold, so the aggregate is the same in any record order (tests: 300
   callers over 24 h both ways, and 30 days). A caller with buckets that still cannot fit widens its own
   until the request lands in one (`_absorb`); only a new caller when every caller holds one bucket is
   dropped (`st_dropped_buckets`). A widened caller's bursts are measured over its wider buckets
   (`st_widened_callers`, `st_bucket_level_max` in the stats and the block's caps). **Memory**, measured
   with the cap filled by single-bucket callers: about 6 KB a bucket folded, about 16 KB with its
   session (`Records.aggs`) and about 60 KB through detection (`detect(detail=True)`), so about 650 MB
   and 2.5 GB at 40,000 (tests check the cost per bucket at a smaller cap). Each account's tallies still
   see every request. The kept
   sets past their caps are **bottom-k by hash** (addresses: 64 per bucket and 256 per session, the 16
   busiest shown; networks, containers, listed containers, client families, anonymous sources and
   their paths), and the small lists (user agents, keys, token and SAS hashes, skoids) keep their
   smallest values: the kept members are a function of the set and their counts are complete, so the
   aggregate is order independent (tests reverse the records with more than 16 addresses and 64
   containers per bucket, and with callers widened past `st_max_buckets`; a set past the exact budget
   is the coordinated sample and its HyperLogLog, both functions of the set). Samples (the first names read, written, deleted) are the earliest by time.
   With the baseline loaded (`Records.prime(state)`, `StRun.prime`: the CLI's detect, ipscan and the
   demo), each bucket also keeps up to 16 addresses outside every address and network of the
   baseline's Storage history, which no known address can displace; novelty (`st_cred_new_network`,
   the listKeys link) and learning read every kept address (`_ips_ok`), not only the shown ones.
   `st_categories` / `st_services` filter while parsing. 500,000 records with a SAS minted per request:
   under 256 MiB peak (tests).
4. **Invariance.** A session without storage events gets no storage token, signal or feature: its
   fingerprint, vector, types and verdict are the same with and without storage records (tests compare
   the full tenant with the tenant minus its storage records, and `generate(st=False)` is the tenant of
   0.7.1 byte for byte). Each row with storage tokens keeps `str` (its norm over its norm without them)
   and the store scales per query by mode (`ax`: no Key Vault and no storage tokens, rows scaled by
   `axr`; `kvr`: storage only; `str`: Key Vault only), as Key Vault's `kvr`. **Storage-only** baseline
   rows (a session with storage events and no sign-in, audit or Key Vault event: meta `sto`,
   `storage.storage_only`) are left out of the searches of queries without storage tokens: they did not
   exist without the storage records, and their few remaining dimensions made them the nearest
   neighbour of unrelated sign-in sessions. The tests pin the nearest session and its score as well,
   with one tolerance: a neighbour whose own session mixes sign-ins and storage events is scored on its
   non-storage part through the `axr` ratio, which the storage events can still nudge (a longer
   session, hashing collisions between storage and other tokens), so such a score may drift by a few
   hundredths (in the demo a probe's best match, a service principal's mixed session, went from 0.248
   to 0.258); verdicts and types do not move. The auto-tuned outlier threshold (`tune` runs over every
   baseline row, storage ones included) can move slightly too. A storage Activity Log or context record that Key Vault also reads
   (a parent-scope role assignment with a role both care about) still goes to the Key Vault parser, so
   the Key Vault block and counters are identical with storage on, off, or absent (tests). A baseline
   without storage history (`profiles.json` without `st`): novelty is suppressed, pace capped at 2,
   the pace rows keep their starting thresholds (`lfp` is 1 without history: the doubled thresholds
   of a learning caller would hide a SAS deleting 150 blobs), storage tokens stay out of the vectors
   until a rebuild, and each storage session carries `storage.NO_HISTORY_NOTE`.
5. **Baselines** per identity or credential (`StStore.identities`: sessions, accounts, containers,
   operation mix, auth types, the maxima of each windowed burst, addresses, /24 networks, clients,
   hours, the last days' read coverage, the change kinds made) and per account (`StStore.accounts`:
   callers, auth types, anonymous successes, Shared Key use, requests per hour for silence, services,
   public flag), plus peer accounts seen in copies and replication and the last known configuration per
   account. Persisted in `profiles.json` under `st` (only when non-empty: a baseline without storage
   records writes the same file as before), updated by `--learn` like the rest. Profiles are capped
   (oldest evicted).
6. **Configuration** (`Config.st_*`): on/off, categories, services, the catalogue thresholds,
   `st_critical`, `st_hash_names`, `st_internal_agents` (object replication, Defender's data scanner,
   trusted services: counted per account, never a session), and the caps.
7. **Signals and context.** `st_*` signals (storage.signals) carry ATT&CK techniques
   (`analyst._TECHNIQUES`) and catalogue ids; a severity-3 signal adds the `STORAGE` anomaly type.
   Learning sessions (a caller new to the baseline) do not get relative pace or "first anonymous read"
   signals: the first session of a workload is how it learns, except that past the warm-up a caller or
   credential new to an account, or reading from a network new for it, gets the catalogue's
   first-seen thresholds (ST-013: `st_bulk_new_objects`, `st_bulk_new_bytes`; with a new network,
   `st_cred_new_network` is raised one severity). Burst windows (`_window_max`) hold the buckets whose
   index is less than window / `st_bucket` after the first: never more than the window of requests (a
   burst straddling a bucket boundary is seen in part). Silence (`st_silence`) is judged only when the
   run's storage records span `st_silence_gap` and all three categories are read, never for an account
   whose services the configuration leaves out; an account absent from the run is silent for the
   run's whole storage span. `st_internal_agents` user agent patterns exempt a request only with an
   Entra identity acting for an Azure resource (`delegatedResource`), from a private address, or an
   OAuth request with no requester at all (object replication's reads, from public Azure addresses:
   the schema's sample 10.9; a client cannot present a token naming no principal): a key, SAS or
   anonymous caller, or an OAuth one naming a principal, choosing the user agent "ObjectReplication/"
   is judged. Defender for Storage alerts and malware
   scanning results are display-only: listed in the block and on the sessions they name (`st_defender`:
   a Defender alert by principal or by an address the session used on that account, within two hours; a
   malware result by the blob the session uploaded). The block's findings for them carry the alert's
   own severity (`streport.DEFENDER_SEV`: High 3, Medium 2, Low and Informational 1) and `context`
   (the page marks them); a malware finding is made only for a Malicious result, and a scan that
   failed or was not scanned is a context row, counted (`context_malware_scan_failed`).

   **Configuration changes are transitions** (as Key Vault's): `storage.config_values` flattens a
   change's details into keys (account fields, `<container>.<field>`, `lifecycle.<field>`,
   `diag:<setting>.<field>`); `link` gives each change `prev`, the value before it (the baseline's
   last known configuration of the account, `StStore.config`, newest value per key, then the run's
   earlier changes in time order), and `_transition` says "new" (a known weaker value became weak),
   "unknown" (no earlier value: at most severity 2, at most 1 when the value comes from the record's
   response body, which carries the whole resource on any write) or nothing. Public access is 2
   (critical accounts 3); `st_public_accounts` and `st_iac_callers` lower to 1. Protection removed is
   2 for one control, 3 for two or when the session also deletes, overwrites or deletes the account.
   Lifecycle (ST-021): the parser records the policy's hash and the shortest delete age of its
   account-wide base-blob, prefix-scoped and snapshot / version rules (disabled rules skipped); a
   re-applied policy says nothing, an account-wide base-blob delete at 0-1 days is 3, a caller that
   never wrote a lifecycle policy or an account-wide rule 2, the rest 1. Logging
   (`_logging_signal`): a diagnostic setting that stops StorageRead, or all three, is 3; StorageWrite or
   StorageDelete 2; the destination (workspace, event hub, storage account, partner) changed 2; the
   `audit` and `allLogs` groups count as all three categories. The block's findings use the same
   transitions; the account flags still show the current state.

   **Deletion, copies and encryption by copy.** `DeleteContainer` (and shares, file systems, tables,
   queues) is counted per container (`container_deletes`, `container_delete_burst`) with its own pace
   (`dconts_max`): reaching `st_delete_containers` is critical, two or a critical container high.
   Objects deleted across containers need twice the caller's usual containers and more objects than
   its usual deletes. A copy source row with no destination counts as a read and as a copy out to an
   unknown peer (`copy_unknown_burst`, `st_copy_external` 2). `rename_burst` (objects read, written
   under another name and the originals deleted: min(read and deleted, written not read)) joins
   `rewrite_burst` in `overwrite_burst`; a mass SetBlobTier (`st_tier_min`) is `st_overwrite_burst`
   2. An overwrite without a read first is not seen (the log does not say whether a write replaced
   an object): ST-023 is partial. listKeys then use (ST-002) joins the account key and SAS signed with
   that key, and leaves out the lister's own address; `st_cred_spread` also runs over 24 h across a
   credential's sessions (an account key from `st_spread_ips` addresses 3, a SAS from
   `st_sas_networks` public networks 2).
8. **Report.** `streport.py` is a POST enrich step after `kvreport` (`enrich.STEP_MODULES`); it writes
   `report["blocks"]["storage"]` when the run has storage records or the baseline has storage history,
   never otherwise, and a compact `storage` entry on each storage session's row. The catalogue's
   storage rows (`catalogue.ST_TITLES`, `ST_COVERAGE`, `ST_SIGNAL_IDS`) give the coverage table
   (docs/CATALOGUE.md) and the block's coverage card. `splunk_app.ENGINE_MODULES` ships `storage` and
   `streport`.

### Shapes

* `parser.StEvent` (slots): ts, id, source ("st" | "activity"), op, cls (operation class:
  `config.ST_OP_CLASSES`, `entraprint st ops`), outcome (ok, denied, network, notfound, throttled,
  conflict, range, failed), status, account, service, sub, rg, container, obj, ip, auth, key (key1 /
  key2), token (the signing key's hash8), sas (the SAS signature's hash8), oid, upn, appid, tenant,
  sid (hashed), delegated, ua (IPv4-mapped IPv6 addresses become IPv4; a float or string status code
  is read as an int), bytes_in, bytes_out,
  flags ("s" snapshot or version, "d" delegation SAS), skoid, peer and peer_dir (copies), protocol;
  for Activity Log changes scope, detail (a few "field=value" strings), target, target_type,
  pending; resolved: entity, kind, display.
* `SessionAgg.st` (`storage.aggregate_st`): requests, activity, first, last, accounts, subs,
  services, auth, ops, ok_ops, outcomes, bytes_in / bytes_out, objects_read / written / deleted
  (estimates past the exact caps, `objects_exact`), containers (per container: requests, read,
  write, delete, list), the windowed bursts (read_burst, bytes_burst, cont_burst, list_burst,
  list_then_read, acct_burst, delete_burst, overwrite_burst, copy_burst), copies (peer accounts),
  denied, denied_then_success, snapshot_deletes, acl_writes, config_writes, web_writes, exe_uploads and
  exe_names, udk, throttled, ips (the 16 busiest), ip_count, ips_more, `_ips_ok` (every kept address
  with a success: novelty and learning), networks, clients, keys, tokens, sas and sas_count, skoids,
  delegated, hunt, samples, hours, changes (up to 50), linked (cross-session links, set by
  `storage.link`), objects_hashes_more (object hashes over `st_session_objects`, counted in the
  block's caps), sample_level, `_rh` (working state).
* `report["blocks"]["storage"]`: version, history, notes, totals, accounts, principals, changes,
  anonymous, findings, defender, malware, health, policy, coverage, not_covered, parse, caps
  (`streport.build`).

### Where the rest is

The page's Storage tab is described in *Storage on the page* below (it reads the block and the
per-session entries of `--ui-report`). The Splunk searches for the ST catalogue (`spl_st.py`) and the `entraprint_storage` macro
are in "Storage in Splunk" below. The features that read the sessions (patterns, classes, campaigns,
Threat IPs, archetypes, search, export, the prompt) use storage since release 0.8.0: next section.

### How the features use storage

The rule is Key Vault's: a session without storage events keeps its signals, pattern matches, class,
verdict and archetype, Threat IPs rows keep their figures, and the Key Vault outputs are the same
(tested in `tests/test_st_features.py`, `test_sessions_without_storage_keep_patterns_class_archetype_and_campaigns`,
against the same window run without any storage record). Storage only adds campaign links and
sessions, so a campaign of the run without storage is still within one campaign, with a new id when it
gained storage members; a campaign without storage members has no `storage` key, a run without storage
has no `ips.storage` block and no `st_*` search caps.

* **Known patterns** (`patterns.py`). `ST_FEATURES` (`st_requests`, `st_ok`, `st_accounts`,
  `st_containers`, `st_objects_read` / `written` / `deleted`, `st_mib_out` / `in`, the bursts,
  `st_lists`, `st_list_then_read`, `st_snapshot_deletes`, `st_copies_out`, `st_denied`,
  `st_denied_then_success`, `st_anonymous`, `st_anon_ok`, `st_key_requests`, `st_sas_requests`,
  `st_exe_uploads`, the Activity Log change counts by group: `st_list_keys`, `st_sas_issued`,
  `st_grants`, `st_logging_changes`, `st_protection_changes`, `st_config_changes`,
  `st_account_deletes`; `st_history` from the caller's storage profile, `st_strong_signals`,
  `st_no_history`; `st_hunt_requests` / `st_hunt_ok`, the requests and successes of an anonymous
  session's blob-hunting sources alone) are all 0 without storage, and the session-level `st_*` signals are known to the
  validator (not the run-level findings `st_silence`, `st_malware`). The pattern kinds gain `cred`
  and `anon`. 18 `st_` patterns, as data, each requiring storage evidence: attacks -- exfiltration
  after a risky sign-in (T1530), a leaked credential bulk download (cred, from a new network; a
  credential the baseline never saw has every network new, so it needs the download itself: it
  scores only with a bulk read, listing then reads or many objects), account
  keys listed then used (`st_key_listed_then_used`), cloud ransomware (overwrite / delete / snapshot
  delete bursts, with recovery disabled as support), mass deletion (a delete burst beyond the
  caller's own most, or snapshot deletes: T1485 / T1490, so a wipe of the backups with the backup key
  is an attack, not the backup job), defences weakened (logging, firewall, soft
  delete, Shared Key, public access), public exposure then anonymous reads, blob hunting (anon),
  permission probing (denied then success), transfer to an external account (copy out,
  replication: T1537), the SFTP backdoor (T1098.001), a role grant then its use, low and slow
  (coverage growth); benign -- a workload reading its own blobs, the backup job (writes and deletes
  with history, from known networks, and no delete burst: a burst is relative to the caller's own
  most, so retention deletes never raise it), analytics bulk read (with history, no coverage growth or
  probing), the partner's SAS upload and the public CDN container. `st_strong_signals` is evidence
  against the generic benign patterns (interactive user, office egress, traveller, new device),
  which a session without storage never has.
* **Classes** (`classify_rules.py`, `RULES_VERSION` 4: every class's rules hash moves, as with Key
  Vault's bump to 3). Features `st_acted`, `st_refused`, `st_destructive`; compromise signals
  `st_cred_new_network`, `st_cred_spread`, `st_key_listed_then_used`; abuse signals for the bulk read,
  copies out, replication, delete burst, logging / network / protection / public / Shared Key changes,
  grants, lifecycle deletes, listKeys and SAS issued; novelty for new accounts, containers, clients
  and SAS; attempt for blob hunting. Rules `i_st_automation` (a storage automation pattern),
  `i_st_credential` (a key, SAS or local user with nothing flagged and no attack pattern at 0.75 or
  more is automation; with one, `i_unflagged_attack`), `o_st_destroyed` (a flagged session that
  deleted, rewrote in place or removed recovery: `st_destructive`), `o_st_acted`, `o_st_succeeded`,
  `o_st_blocked`, `o_st_attempted`. A successful Activity Log change is an action on its own
  (`o_st_acted` and `o_kv_acted` accept `st_changes` / `kv_changes`): an ARM token is cached, so a
  session of changes alone (diagnostic setting deleted, soft delete off) is `acted`, not "no
  successful sign-in". An anonymous session whose finding is blob hunting (not anonymous access new
  for the account or made public just before) is classified on the hunting sources' own requests
  (`storage.aggregate_st` "hunt"), as Threat IPs counts them: a hunter that got nothing is
  `attempted` even when CDN visitors read in the same session. The facts say what the session did in storage
  ("read 400 objects (3.2 GiB) from stdatalake01", refusals, the credential used).
* **Campaigns** (`campaigns.py`). Links: `st_account` (two sessions of one principal or credential
  on one account within the link window, `sta:` keys), `st_key` (an identity listed or regenerated
  an account's keys, enabled SFTP or created a local user, then a credential of that account was used
  within the window: the credential joins the identity's campaign), `st_grant` (a role assignment on
  the account, then the grantee's storage session), `st_public` (public access enabled, then the
  account's anonymous session), `st_identity` (the storage sessions of a compromised identity).
  A likely-malicious storage caller not otherwise in a campaign starts one (`stp:` key). Activity Log
  evidence is dated at the first successful change of the kinds its signal is raised for. Kill-chain
  evidence: reads -- `lateral_movement` with T1530 (collection); copies and replication out --
  T1537 in the same stage, each item carrying `"tactic": "TA0010 Exfiltration"`; deletes, snapshot
  deletes, overwrites -- `impact` (T1485, T1486, T1490); logging off -- `defense_evasion`
  (T1562.008); keys listed -- `credential_access` (T1552); SFTP and local users, key regeneration --
  `persistence` (T1098.001). **Decision: no exfiltration stage.** The eight stages are the page's
  (`splunk/ui/src/app/campaigns.js`) and the Splunk app's; a ninth would move every kill chain and
  the page's layout for runs without storage. Exfiltration is shown in the collection stage, named
  by its tactic. The campaign's `storage` key sums its members: sessions, requests, accounts,
  credentials, objects read, bytes out, objects deleted, overwritten, copied out, changes, stages.
* **Threat IPs** (`ipstats.st_ip_rows`). Storage records are not kept, so per IP the figures come
  from the run's 5-minute caller buckets: requests and successes per IP are exact while the bucket kept
  every address (`storage.IPS_KEEP`, 64 per bucket; the addresses beyond and their requests are counted
  in `storage.dropped` as `bucket_ips` / `bucket_requests`, and the block's `totals_complete` is
  false: a key used from hundreds of addresses at once), bucket-level
  operation classes, bytes, refusals and throttling are shared out by the IP's share (exact when the
  IP is alone in its bucket, else `estimated`), anonymous requests are exact. A row gets `storage`
  (requests, ok, denied, throttled, anonymous and failed, bytes out / in, ops, accounts, callers,
  sessions and their worst verdict, `malicious_reads` / `malicious_bytes_out` and a `flag`); the
  block's `storage` lists the IPs without a row (`st_only`: a key, SAS or anonymous caller with no
  sign-in) and the totals. An anonymous session counts for an IP only when the IP hunted or when the
  session's finding is about every reader, so a CDN visitor is not implicated by a hunter. Storage
  never changes a row's verdict or which rows are kept. Caps: `ST_IPS_MAX`, `ST_CALLERS_MAX`,
  `ST_ACCOUNTS_MAX`, `ST_ONLY_MAX`, drops counted.
* **Archetypes** (`archetypes.session_features`): `stop:<class>` (top 2 operation classes, and
  `stop:change` with Activity Log changes), `stacct:<account>` (top 2), `stauth:<type>` (the main
  authentication type), only for a session with storage; like Key Vault's they name an archetype
  only when every member has them. Kinds `cred` and `anon` read "storage credential" and
  "anonymous storage access" in a label (the graph's kind filter lists them as "storage credentials"
  and "anonymous storage").
* **Search** (`lookup.py`, `lookup.js`): `st_accounts`, `st_containers` ("account/container"),
  `st_objects` (SAMPLE paths only, hashed with `st_hash_names`: the objects read, written or deleted
  beyond the samples are counted in `st_objects_more`, so a search for another object reports the
  session as possibly incomplete) and `st_credentials` (the 8-hex hashes of keys and SAS signatures,
  never a key; `st_credentials_more`), capped (`ST_CAPS`, in the block only when the run has
  storage); the session's storage IPs join `ips`. The page says why: "storage account", "storage
  container", "storage object", "storage key or SAS hash".
* **Export**: the report JSON keeps the `storage` block and entries; the results CSV
  (`transfer.js`) gains `st_ops`, `st_accounts`, `st_objects` (read + written + deleted),
  `st_bytes_out`, `st_signals`, empty for a session without storage.
* **Prompt** (`analyst.build_prompt`): the storage evidence (`st_evidence`) and the storage
  interpretation points, with the session's known patterns, the storage ones included.

### Storage in Splunk

* **Macro.** `entraprint_storage` = index, sourcetype and `spl_st.ST_TERMS`: one parenthesised group of
  raw terms, each Activity Log or context category ANDed with its own (the three resource-log
  categories by name; `Administrative` with `storageaccounts` or `roleassignments`; `Policy` /
  `ResourceHealth` with `storageaccounts`; `Security` / `SystemAlertId` with Storage names; alert
  dismiss and resolve; `ServiceHealth` naming Storage; `malwarescanningresult`). Every record
  `parser.st_category` keeps has the terms (a test over the samples, the schema doc and the demo).
  `--st-index` / `--st-sourcetype` point it at a separate index (Storage is 10 to 1000 times the
  sign-in volume). `entraprint_data` adds it; `--no-st-data` writes `entraprint_data` without the
  resource logs, `entraprintstate action=set st=f` is the engine's off switch (Build keeps it).
* **Searches** (`spl_st.StBuilder`, `build_st`): one normalisation (`fields()`) shared by all, mirroring
  `parser.record_to_st` (account from the resource id or `accountName`, auth, outcome `case()` in
  `st_outcome`'s order, the address without its port, the object key split, the signing key and SAS
  hashes from `tokenHash`, skoid, the acting resource) and `storage.caller_key`, except where the engine
  hashes with blake2b (a key without `tokenHash`, a user delegation SAS, a local user, the client
  family): there the search keeps the readable value. The address is in `parser.st_ip`'s form (IPv6 lower
  case and compressed as Python writes it, in eval: expand `::`, drop leading zeros, compress the longest zero
  run) and `net` is `storage.network`'s /24 or /48, so one IPv6 client is one network. The operation class is a `case()` generated from
  `config.ST_OP_CLASSES` and `storage.op_class`'s prefix rules; `st_internal_agents` become the same
  rule as `storage.internal`, through `lit()`; private ranges are one regex (no literal address in the
  app). Activity Log changes carry the Start record's body to the result (as `spl_kv`) and compare with
  the scope's previous logged value (`streamstats current=f last()`). An ARM PATCH carries only what
  changes, so a weakening value with no earlier write in the look-back is reported too ("previous value not
  logged": shared key allowed, public network access enabled, firewall default Allow, TLS 1.0 / 1.1,
  HTTPS-only off); only the bypass needs an earlier value. Denied then success (ST-033) counts
  authorization and firewall (`AuthorizationFailure`) refusals per credential, whatever the object, as the
  engine does. Usual volume (bulk read, deletion, coverage) is the credential's most per slot over 8 days
  before the last 80 minutes.
* **Volume.** Storage logs are 10 to 1000 times the sign-in volume, and eventstats, sort and streamstats
  hold every row on the search head. Every search that reads days of requests reduces them first with
  `stats` (which Splunk runs on the indexers): `StBuilder.usual` to one row per credential and slot,
  `StBuilder.compact` to one row per key (credential and address, credential and operation class, account,
  copy destination ...) for the rows before the last hour (they serve only first-seen times), keeping the
  last hour one row per event (`md5(_raw)`); coverage (ST-014) to one row per credential and day; a grant
  then use (ST-028) to one row per principal (its first use); a new country or network (ST-034) to one row per
  credential, address and client before `iplocation`. What stays held is the last 80 minutes of the
  operation class and a few rows per key, so the cost is the scan (the `TUNE` comments say how to move the
  history into a summary index or lookup), not search-head memory; a test checks that stats comes first.
* **ST-034** (a credential from a new country, network or client family) uses Splunk's `iplocation`; ASNs and
  Tor exits need a lookup the user adds (TUNE). Ids SPL cannot express are `catalogue.ST_NO_SPL` (the Search
  column of CATALOGUE.md): ST-029 and ST-039 (the engine's alone), ST-036 to ST-038 (not covered).
* **Counts.** `splunk_commands.kv_counts` adds `datasets.st_counts` to every progress note and to the
  baseline and collect rows; entraprintdetect loads the baseline before the first chunk and calls
  `Records.prime` (the storage fold then keeps the addresses the baseline never saw), reusing that state;
  `entraprintcollect purpose=live` primes with the baseline's profiles alone (no vectors), so the page's
  Analyse (`entraprintstate action=detect` on what it saved) gives the alert's and the CLI's storage
  signals (a test compares them on the demo).
* **Tests.** `tests/spl_mini.py` is a small SPL interpreter (the commands and eval functions the Storage
  searches use, Splunk's null and multivalue rules); `test_st_searches_find_the_planted_scenarios_hour_by_hour`
  runs every Storage search over the demo tenant at each hour of the live day and compares with
  `splunk/docker/test_app.py`'s `st_expected` (from the engine's own parse), and requires what each search
  reports to be exactly the planted scenarios (by credential, account or address). Crafted records set off
  each search the demo does not (ST-003, 004, 005, 011, 019, 021, 022, 025, 026, 028, 030, 031, 034, 035,
  040), with a negative just under its threshold or for an unchanged setting each. The Docker test checks
  the oracle and the overview's Storage panel in Splunk.

## Storage on the page

The page reads what Key Vault's page reads, for Storage: the run's `storage` block (`run.x.storage`,
streport.py), each result row's `storage` entry (`streport.compact`), `features.storage` on
anomalous sessions (notes, `storage_only`) and `st_defender` on the sessions a Defender for Storage
alert or malware result names. The model is `splunk/ui/src/app/storage.js` (pure functions,
unit-tested in `test/storage.test.mjs`); `src/ui/views/storage.jsx` is the tab and the account
drawer, `src/ui/storage.jsx` the shared pieces (row indicator, session section, an IP's Storage
requests, the IP scan line). The Key Vault code is untouched apart from shared helpers it already
exported (`coverageSummary`, `spanText`, `entityNames`).

### Decisions

* **A tab after Key Vault**, laid out like it: tiles (accounts, principals, credentials, reads,
  bytes out, writes, deletes, denied, anonymous, config changes, silent accounts), a link to the
  run's Storage sessions on Anomalies, run findings, the Defender, malware and health cards (only
  when the block has rows), the accounts table, principals and credentials, Activity Log changes,
  anonymous access and the catalogue coverage. The principals, credentials, anonymous and silent
  tiles are filters.
* **Three kinds of caller.** An Entra identity is a principal as in Key Vault. An account key, a
  SAS or a local user is a credential entity (`stcred:<account>:<type>:<hash8>`, kind `cred`, shown
  as "SAS 5a5a3c3c on stdatalake01"), and anonymous requests are one entity per account
  (`stanon:<account>`, kind `anon`). The table's type filter and the session panel's caller line
  say which: a credential is never called an identity, and the graph's kind filters grow *storage
  credential* and *anonymous storage* only when the run has them.
* **Account flags** come from the block and its findings: public (blob public access, a container
  made public, or anonymous reads), shared key (a key or SAS in use, or Shared Key re-enabled),
  recovery off, silent, logging disabled, Defender alert, malware. Defender and malware are
  context: they never change a verdict, and the session section says so.
* **Small engine additions, for the page only** (none changes a session, a signal or a verdict):
  - each account's `timeline` (`[[epoch hour, {class: n}]]`, the newest 336 distinct hours, added
    order-independently by `storage.timeline_add`; what the cap drops is `timeline_dropped`). The
    run holds at most `storage.TIMELINE_RUN_HOURS_MAX` (50,000) account-hours of timeline in all,
    about 11 MB, whatever the number of accounts (`RUN_ACCOUNTS_MAX` is 5,000 while the block shows
    200): an hour past that budget is counted in the account's `timeline_dropped` and the run's
    `st_timeline_dropped`, never kept;
  - a row for a silent account with no request in the whole run (requests 0, its `silence`, its
    baseline), so the Silent tile, the Silent filter and the drawer agree; for a block from before,
    the page makes the row from the `st_silence` finding (`blockAccounts`);
  - the principal row's `bytes_burst` and the totals' `identity_sessions` and
    `identity_anomalous` (the Principals tile counts the sessions of Entra identities only);
  - the search index (`lookup.py`): a session's kept storage caller addresses join `lookup.ips`
    (`st_ips` says how many) and the rest of its distinct addresses count in `ips_more`;
  - each account's `recovery` (the recovery controls a successful Activity Log change turned off:
    soft delete, container or share soft delete, versioning, change feed, point-in-time restore, and
    immutability, legal hold or lock removals; `streport.recovery_off`), with the *recovery controls
    off* flag;
  - `kind` ("defender" | "malware") on an account's own context list;
  - the block's `window` (first and last event of the run), so a silent account's timeline runs to
    the end of the run and shows its empty hours.

  A block without them (an older report) still renders: the page works out recovery from the
  account's changes (`recoveryOff`), tells malware from a Defender alert by its title, and the drawer
  says there is no timeline.
* **The account drawer is built on the page** from the sessions, as the vault drawer is: callers by
  auth type come from the block; containers and the account's sessions are the union of the
  sessions' entries (each lists its 20 busiest containers; the drawer says *up to* how many were
  left out, since a session on several accounts does not say on which its other containers were).
  A session's ops and outcomes are per session, not per account, so the sessions table shows ops,
  and the graph's link shows a failed count, only for a session on one account (on more, the
  failed count is "–", never a share made up from the session's). "Show in graph" filters the graph to the exact account (`stAccount`).
* **Volume against the normal**, not breadth, and like for like: the baseline's `read_max` and
  `bytes_max` are the largest `Config.st_bulk_window` of any past session, so only the run's
  largest burst (`read_burst`, `bytes_burst`) is compared with them and can mark the volume wide.
  The run's totals are shown beside it ("480 objects · 960.0 MB this run · largest burst 20 · 40.0
  MB (usual burst ≤ 20 · 40.0 MB)"): a backup reading its usual amount in 24 sessions is not wide.
  A block from before `bytes_burst` compares objects only. Without Storage history in the baseline
  the page says so and never calls a caller new or marks the volume wide, as the engine holds
  novelty back.
* **Everywhere else the compact entry is enough**: the Anomalies filter (*with Storage activity*,
  *with Storage signals*) and STORAGE type, the row indicator (`ST n sig · requests · bytes`), the
  session section after Key Vault's, the graph's account nodes (rounded squares in `--st-node`, a
  dark amber that stays apart from the vault purple and the verdict colours in both themes; the
  *Show: storage* toggle and the *Storage activity* preset), the Threat IPs drawer (the row's own
  `storage` field, `ipstats.st_ip_rows`: requests, outcomes from its ok / denied / throttled counts,
  operations, bytes, and *estimated* when the IP shared its 5-minute caller buckets; for a report
  without it, the sessions' 16 busiest addresses and the block's anonymous hunting sources), the
  *Azure Storage callers not in the table* card (`blocks.ips.storage.st_only`, as Key Vault's),
  a campaign's Storage line (`campaigns.storage`, with links to the accounts), the IP scan line, and the search box (an account, resource
  group or container name, or an address or range, finds the accounts; IP search also reaches
  storage-only sessions through every address the session kept, 256 and more, via the search
  index, and says the search may be incomplete when the session had more than it kept, or, for an
  index from before, more than its 16 busiest). Every reader is defensive: a missing field is
  an empty list, never an error.

### Tests

`test/storage.test.mjs` covers the pure logic (callers, tiles, flags and the recovery fallback,
filters, the timeline with its cap and the run's end, volume with and without history, the
session view from a compact entry or features alone, IPs, scans, search, and the graph's account
nodes, filter, counts, preset and Dim mode, and that a run without Storage draws the same graph).
`demo_site.cjs` drives the demo: the tab, every card, the flags and filters, two drawers, a
session's section and Defender line, the Anomalies filter and type, the graph preset, the Threat IPs
drawer, the search box, light and dark at 1440 and 1024 px, a report without Storage (the empty
state, no filter, no preset), a block from before the page fields and a baseline without Storage
history. `splunk/docker/page.cjs` checks the tab or its empty state on a real Splunk.
