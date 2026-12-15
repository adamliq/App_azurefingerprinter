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
  `properties`. Records of other categories (AuditLogs, ...) are skipped. Records in the Graph
  `auditLogs/signIns` shape, which has no envelope, are accepted too.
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
| Structure | `ca_not_applied`      | User: a successful sign-in no CA policy evaluated, for an identity whose successes always had CA applied |
| Structure | `ca_gap_client`       | User: first sign-in to Microsoft Authentication Broker or Intune Company Portal from an unmanaged device. Severity 3 |
| Structure | `ca_report_only`      | A report-only policy would have blocked or challenged the sign-in, new for the identity. Severity 1 (corroboration) |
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
carries `user_enumeration`, the scripted client and the hosting network. Probes get no
per-identity novelty: they never succeed, so they never build a history, and judging novelty
against an empty history would fire every novelty signal at once. (An early version did exactly
that. Ordinary username typos then became the nearest neighbour of real attacks, and raised
their scores by up to 0.23.) The real accounts the agent finds fail with 50126 under their own
names, and form a cluster.

**Consent phishing.** A user is persuaded to grant an app registered in the attacker's tenant
(often posing as an AI assistant or note-taker) access to their mail or files. The app then
signs in with its *own* credentials, from wherever its publisher hosts it. Two halves appear:

* the user signs in to an app nobody in the tenant has used (`rare_app`);
* a workload identity owned by another tenant signs in for the first time (`external_app`).

Both are flagged, and `detect` links them in the report (`related`): the app lists the users
who signed in to it before it started on its own, and the user points to the app's session.
Both deliberately stay at *suspicious* (4/10). Sign-in logs cannot tell a malicious app from a
sanctioned one being set up, which produces exactly the same two halves. Telling them apart
needs the consent itself: the permissions granted, the publisher, and whether it is verified.
These are in AuditLogs, and the recommended actions point there.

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
  Entra logs only requests that match existing accounts. If your tenant doesn't log them, `probe:`
  sessions never appear. The real accounts an agent finds still fail with 50126 under their own
  names and still form a cluster, as in the demo. Check your own logs: try a made-up name against
  your tenant and see whether a 50034 row arrives on the Event Hub.
* Enumeration through endpoints that don't create sign-ins (`GetCredentialType`, Autodiscover,
  OneDrive URL probing). Many tools prefer these because they are silent.
* What an external app does with the permissions it was granted. That needs AuditLogs (the
  consent) and Microsoft Graph activity logs (the calls).

Across six seeds (7, 1 to 5) every outside attack was flagged. The benign baseline traffic
(typos, the sanctioned app, the guest's normal days) was never flagged. Seed 3 has two false
positives: users signing in from their home ISP for the first time, having been in the office
throughout the baseline. Each scored 2/10 *benign* on `novel_network` alone, not on any of the
outside-the-tenant or Conditional Access signals. The consent-phishing user
is among the weakest detections (NN about 0.78), because the rest of her day is normal.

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

## 8. Detection

The rules are fortiprint's (see its DESIGN.md, section 4), applied to identities:

* **Outlier.** The nearest-neighbour score across the whole baseline is below
  `outlier_threshold`. The default is 0.90. On the demo tenant, across six seeds, every planted
  attack scores ≤0.80, every benign session ≥0.93 apart from the two false positives described
  in section 6 (0.73 and 0.89), and `tune` picks 0.86 to 0.90. Run `tune --apply` on your own baseline.
* **Cluster.** Sessions of **different identities** reach similarity ≥0.97. The cluster needs
  ≥3 identities, each member must carry a signal of severity ≥2, and no member may have a
  near-exact baseline match (≥0.98). This is the password-spray and phishing-campaign pattern.
  Identical *benign* days, such as forty people opening Teams and Outlook from the office, carry
  no signals, and they match the baseline.
* **Learning.** `detect --learn` folds unflagged sessions into the baseline, in time order.
  Flagged sessions are never learned automatically.

## 9. AI analyst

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
    locations. If a workload secret got past CA, rotate it now.

## 10. Deployment notes and limitations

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
* **Not ported (yet).** fortiprint's browser-only Splunk app. The aggregate format
  (`entraprint export`) is the intended interface for a Sentinel/KQL or browser front end.
