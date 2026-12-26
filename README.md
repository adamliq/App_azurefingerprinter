# App_azurefingerprinter: entraprint

Entraprint flags identity sessions that may come from stolen credentials, replayed tokens or
abused service principals. It works from the **Microsoft Entra ID sign-in logs** that a
diagnostic setting streams to **Azure Event Hubs**: interactive and non-interactive user
sign-ins, service principal sign-ins and managed identity sign-ins.

It is the cloud-identity counterpart of [fortiprint](https://github.com/adamliq/App_fingerprinter),
which applies Splunk's PLoB (*Post-Logon Behaviour Fingerprinting and Detection*) to FortiGate
traffic. Entraprint keeps the same pipeline and swaps the network semantics for identity ones.
It cuts each identity's sign-ins into activity sessions and builds a fingerprint of each session,
with the key signals first. It then embeds the fingerprints and hunts for two things:

* **Outliers:** sessions unlike anything in the baseline, such as a replayed session cookie, an
  autonomous AI attack agent (ARTEX-style) working through a stolen password and token, or a
  service principal used with a new secret from a new network.
* **Clusters:** near-identical sessions across several identities, such as a password spray or a
  phishing kit working through a user list.
* **CISA ARTEX indicators:** sign-ins and audit events that match CISA's Sigma rule 261455
  (ARTEX framework IOCs, TLP:CLEAR): listed addresses, ARTEX user agents, probe account names.
  A strong or medium hit makes a **CISA** anomaly; a weak one (a listed address alone) is context.
  See [CISA ARTEX indicators](#cisa-artex-indicators).
* **Azure Key Vault:** Key Vault data-plane requests (diagnostic category `AuditEvent`) and Key
  Vault changes in the Azure Activity Log, from the same event hub, join the session of the
  identity that made them. Bulk or enumerated secret reads, first access to a vault or a critical
  secret, grants followed by use, logging turned off, deletes and purges, signing by a key
  manager, and vaults that fall silent become signals, a **KEYVAULT** anomaly type and a report
  block. See [Azure Key Vault](#azure-key-vault).
* **Two-axis classification:** every session also gets an *intent* (attack, abuse, automation,
  benign but unusual, benign) and an *outcome* (attempted, blocked, partial, succeeded, succeeded
  and acted), from versioned rules that say which rule decided and why. It never changes a
  verdict. See [Two-axis classification](#two-axis-classification).

It also follows attacks from **outside the tenant**: account-name enumeration, applications
registered in another tenant (consent phishing), and B2B guests. It also follows attacks on
**Conditional Access**: hunting for a policy gap after a refusal, sign-ins no policy evaluated,
compliance-bypass clients, MFA skipped from a trusted location, and report-only policies that
would have stopped a session. And it follows what the
[research report](<reports/AI attacks on Entra from outside.md>) found AI-driven attackers doing:
credential checks spread one per account across many accounts (grouped per source network),
spoofed client ids, device-code phishing that ends in a registered device, one sign-in session
replayed from a second network, and changes in AuditLogs (consents, new app credentials, new MFA
methods) joined to the session that made them.

Each finding then gets a context-aware AI triage. See **[DESIGN.md](DESIGN.md)** for the full
design.

**Demo:** [adamliq.github.io/App_azurefingerprinter](https://adamliq.github.io/App_azurefingerprinter/)
is the Splunk app's page, served by GitHub Pages from [`docs/`](docs/index.html), on a synthetic
tenant. It holds one detection run that entraprint computed ahead of time (`entraprint demo-site`).
In it you can browse the anomalies and their triage, the identity graph, the embedding map and
the vector store. Building baselines and running detection need Splunk.

![The entraprint page on the synthetic tenant](splunk/app/entraprint_page.png)

## Quick start

```bash
pip install -e .                    # numpy only; add [eventhub] for the consumer, [claude] for the Claude analyst
entraprint synth --out sample_data  # demo tenant: 10 normal days + 1 live day with 24 planted scenarios

entraprint baseline sample_data/baseline.jsonl --state state
entraprint tune --state state --apply           # optional: threshold from the baseline's own distribution
entraprint detect sample_data/live.jsonl --state state --report live.report.json
```

The demo files hold Event Hub message bodies (`{"records": [...]}`) in exactly the shape of the
sign-in samples in [`tests/fixtures/`](tests/fixtures/), including a few redelivered messages.
The demo's AuditLogs records use the same envelope as the AuditLogs sample there, but simpler
targets (a real record often has `displayName: null` and names things in `modifiedProperties`).
Expected result after `tune --apply` (168 live sessions, 91 flagged, no ordinary session
flagged; one line per finding kind, signals trimmed):

```
[OUTLIER] Sign-in attempts from AS13335 [probe:AS13335] @2026-12-14 14:40:00Z  nn=0.2633  risk=10/10 LIKELY_MALICIOUS
    - [pace] Credentials tested against 14 accounts from one network; the password was right for 2 (...), stopped only by MFA, Conditional Access or the client id
    - [structure] 14 client ids the tenant doesn't know (unnamed, or 700016): random app ids to test passwords past app-scoped Conditional Access
[OUTLIER+CLUSTER] ethan.wright@contoso.com.au @2026-12-14 14:40:00Z  nn=0.5962 cluster=C1(14 identities)  risk=10/10 LIKELY_MALICIOUS
    ...                                     (+13 more accounts of the same thin spray)
[OUTLIER] Sign-in attempts from AS24940 [probe:AS24940] @2026-12-14 15:30:00Z  nn=0.2962  risk=10/10 LIKELY_MALICIOUS
    - [pace] Sign-in attempts for 34 account names that don't exist in the tenant (...)
    - [pace] 11 sign-ins within 30s: machine speed
[OUTLIER+CLUSTER] zoe.ryan@contoso.com.au @2026-12-14 15:30:05Z  nn=0.5386 cluster=C2(6 identities)  risk=10/10 LIKELY_MALICIOUS
[OUTLIER] Sign-in attempts from AS20473 [probe:AS20473] @2026-12-14 16:10:00Z  nn=0.2369  risk=10/10 LIKELY_MALICIOUS
[OUTLIER+CLUSTER] olivia.smith@contoso.com.au @2026-12-14 16:10:00Z  nn=0.5673 cluster=C3(8 identities)  risk=10/10 LIKELY_MALICIOUS
[OUTLIER] ruby.kelly@contoso.com.au @2026-12-14 21:20:00Z  nn=0.458  risk=10/10 LIKELY_MALICIOUS
    - [structure] Tokens from a device-code sign-in redeemed from 192.0.2.30, an IP this identity never used (device-code phishing)
    - [structure] Token for device registration: Device Registration Service from 192.0.2.30. A registered device gets a Primary Refresh Token that survives session revocation
    - [structure] Changes this identity never made before: Register device (DESKTOP-7Q2M4XK)
[OUTLIER] james.king@contoso.com.au @2026-12-14 21:25:00Z  nn=0.5746  risk=10/10 LIKELY_MALICIOUS
    - [structure] Got past Conditional Access by changing the sign-in: OfficeHome on Windows10/Edge refused, then Microsoft Intune Company Portal on Linux/Chrome got in from the same IP 198.51.100.244 (+2 more)
[OUTLIER] jane.citizen@contoso.com.au @2026-12-14 21:40:00Z  nn=0.4864  risk=10/10 LIKELY_MALICIOUS
    - [structure] One sign-in session used from 2 networks (AS1221, AS9009 M247), AS9009 M247 new for this identity: session or token replay
    - [structure] Changes this identity never made before: Update application – Certificates and secrets management (svc-payroll-sync)
[OUTLIER] isla.johnson@contoso.com.au @2026-12-14 21:50:00Z  nn=0.5091  risk=10/10 LIKELY_MALICIOUS
    - [pace] Sign-in method cycling from 198.51.100.231: 3 methods tried (...), then one succeeded
[OUTLIER+CISA] Sign-in attempts from AS212238 [probe:AS212238] @2026-12-14 18:10:00Z  nn=0.2799  risk=10/10 LIKELY_MALICIOUS
    - [structure] CISA ARTEX indicators (strong, rule 261455): account x3, ip x4, string x4, ua x4; the sign-in address is listed
[OUTLIER+CISA] xavier.mitchell@contoso.com.au @2026-12-14 18:10:13Z  nn=0.4677  risk=10/10 LIKELY_MALICIOUS
[OUTLIER] Acme Meeting Rooms [sp:4e3d2c1b-...] @2026-12-14 16:05:23Z  nn=0.585  risk=10/10 LIKELY_MALICIOUS
    - [novelty] First sign-in from countries: DE
[OUTLIER] svc-hr-connector [sp:5a4b3c2d-...] @2026-12-14 17:15:00Z  nn=0.4921  risk=10/10 LIKELY_MALICIOUS
    - [structure] Changes this identity never made before: Add user (svc-sync-7f3a@contoso.com.au)
[OUTLIER] svc-sync-7f3a@contoso.com.au @2026-12-14 17:15:13Z  nn=0.3562  risk=10/10 LIKELY_MALICIOUS
    - [structure] Got past Conditional Access by changing the sign-in: Microsoft Azure PowerShell on none/curl refused, then Microsoft Graph Command Line Tools ...
[OUTLIER] grace.thomas@contoso.com.au @2026-12-14 21:10:00Z  nn=0.5488  risk=10/10 LIKELY_MALICIOUS
    - [structure] One sign-in session used from 2 networks (AS1221, AS16509 Amazon AWS), AS16509 Amazon AWS new for this identity: session or token replay
[OUTLIER] svc-payroll-sync [sp:9f8e7d6c-...] @2026-12-15 03:30:00Z  nn=0.4686  risk=10/10 LIKELY_MALICIOUS
[OUTLIER] svc-monitoring [sp:2b3c4d5e-...] @2026-12-15 05:04:47Z  nn=0.4813  risk=10/10 LIKELY_MALICIOUS
[OUTLIER] dan.kowalski@fabrikam-supplies.com @2026-12-15 12:30:00Z  nn=0.5748  risk=10/10 LIKELY_MALICIOUS
[OUTLIER] sophie.davis@contoso.com.au @2026-12-14 15:30:00Z  nn=0.7961  risk=7/10 LIKELY_MALICIOUS
[OUTLIER] mia.martin@contoso.com.au @2026-12-14 21:35:00Z  nn=0.7801  risk=7/10 LIKELY_MALICIOUS
    - [structure] Changes this identity never made before: Consent to application (MeetingMind AI Notetaker)
[OUTLIER] Sign-in attempts from AS51167 [probe:AS51167] @2026-12-14 16:05:00Z  nn=0.4907  risk=7/10 LIKELY_MALICIOUS
    - [pace] Credentials tested against 3 accounts from one network (3 of them apps, with client secrets: svc-github-deploy, svc-monitoring, svc-payroll-sync)
[OUTLIER] ben.nguyen@contoso.com.au @2026-12-14 19:30:17Z  nn=0.7324  risk=6/10 SUSPICIOUS
[OUTLIER] Sign-in attempts from AS38285 [probe:AS38285] @2026-12-14 20:00:00Z  nn=0.4394  risk=6/10 SUSPICIOUS
    - [pace] One of 12 networks that each tried a wrong password for one or two accounts within 24h (12 accounts in all, none signing in from that network): a spray spread over residential proxies
    ...                                     (+11 more sources of the same spray)
[OUTLIER] max.murphy@contoso.com.au @2026-12-14 21:00:00Z  nn=0.7095  risk=6/10 SUSPICIOUS
[OUTLIER] sienna.baker@contoso.com.au @2026-12-14 21:15:00Z  nn=0.7176  risk=6/10 SUSPICIOUS
[OUTLIER] cooper.scott@contoso.com.au @2026-12-14 21:05:00Z  nn=0.8003  risk=5/10 SUSPICIOUS
[OUTLIER] MeetingMind AI Notetaker [sp:0d9c8b7a-...] @2026-12-14 23:20:00Z  nn=0.4766  risk=4/10 SUSPICIOUS
    ...  (+ the source sessions of the agent's and the leaked secret's refused attempts)
```

The planted scenarios are:

* an adversary-in-the-middle session replay against Jane, from a hosting network with a
  scripted client;
* a ROPC password spray against 8 users, one of whose passwords was right (error 50076);
* a secret added to `svc-payroll-sync` and used to reach Key Vault and Azure Resource Manager;
* an autonomous AI attack agent (ARTEX-style) with Isla's password and stolen refresh token. It
  works through a residential proxy in her own city during her working day, and touches only
  apps she uses. It is caught by how it behaves: it switches sign-in methods after each refusal,
  and changes from `python-httpx` to a spoofed browser user agent. See DESIGN.md, section 5;
* three attacks **from outside the tenant** (DESIGN.md, section 6):
  * an agent on a hosting network guessing 40 account names at machine speed. All 40 attempts
    become one `probe:` session for the network; the 6 real accounts also form a cluster;
  * consent phishing: Mia signs in to a "MeetingMind AI Notetaker" registered in the attacker's
    tenant, and the app then reads mail with its own secret. Both halves are flagged and linked;
  * a supplier's breached B2B guest account, driven from a VPS at night;
* three attacks on **Conditional Access** (DESIGN.md, section 7). The demo tenant has realistic
  policies: MFA for everyone (excluding a trusted branch office and Intune Company Portal),
  compliant devices on Windows and macOS, legacy authentication blocked, two report-only
  policies, and a location policy for one workload identity. The attacks are:
  * James's stolen session hunts for a gap. It is refused as Windows and as macOS (device not
    compliant), then gets in as Linux through Company Portal, and swaps the token for Office,
    Exchange and SharePoint (FOCI);
  * a sprayed password is used at 02:30 from the trusted branch network, where MFA is skipped;
  * `svc-monitoring`'s secret, leaked on GitHub, is tried by an agent from Linode. Conditional
    Access for workload identities blocks it, so the agent moves to an Azure VM in Australia
    and gets in to Key Vault;
* two attacks taken from the research report (DESIGN.md, section 8):
  * AI-personalised **device-code phishing** (Storm-2372 / EvilTokens style). Ruby enters the
    attacker's code; a Node.js poller on AWS redeems it for the Authentication Broker,
    registers a device, and uses that device's Primary Refresh Token;
  * a **thin client-id spoofing spray** from Cloudflare: one ROPC attempt per account for 14
    accounts, each with a random app id. Two passwords are right (700016). No single account
    looks attacked; the source network's session does;
* a user who works a day from Auckland on his usual laptop. This is a benign case, and it stays
  *suspicious* even though a report-only location policy also hits it;
* a third round (DESIGN.md, section 9) of five attacks:
  * **ConsentFix**: Grace's Azure CLI authorisation code, phished and redeemed from AWS;
  * **leaked secrets** from a repository, tried from Contabo: three apps' secrets are wrong, and
    the vendor app's works and reads mail;
  * **a disposable user** (AntiFox): the HR connector's stolen credential creates a user that
    signs in by ROPC, cycles clients past Conditional Access, and is disabled minutes later;
  * **a quiet session replay**: Cooper's cookie replayed from a residential proxy in Australia.
    Only the session id gives it away, so it stays *suspicious*;
  * **a residential-proxy spray**: one wrong password per account for 12 accounts, each from a
    different Australian ISP. No single source stands out; `distributed_spray` looks across them;
* and three benign look-alikes: Sienna's new laptop (device registration), Max's first Azure
  CLI sign-in, and Liam's browser session continuing on café Wi-Fi. They are flagged
  *suspicious* at most, never *likely malicious*;
* scenarios from the **Entra ID detection catalogue** (DESIGN.md, section 10):
  * **help-desk vishing**: a cloned voice calls as Emily, who is on leave. The help desk resets
    her password and issues a Temporary Access Pass, as it does most weeks. The caller signs in
    from a VPN and registers an authenticator (COR-002);
  * its benign twin: Jacob really lost his phone. He gets the same reset and pass, then signs in
    from where he works. This is not flagged;
  * changes to the attacks above: Jane's attacker excludes her from the MFA policy (AUD-026,
    COR-007). Grace's attacker deletes six accounts (AUD-007). The disposable account is tried
    again after it is disabled (SIN-008). The secret added to `svc-payroll-sync` is linked to its
    first use (COR-012).

The baseline also contains the ordinary versions of these: mistyped user names, a sanctioned
third-party app registered in its publisher's tenant, the supplier's guest working normally, and
Melbourne staff signing in without MFA at the trusted branch office, and admins' routine
directory changes (app credentials, new users, group membership) in AuditLogs.
None of them is flagged.

`detect` exits with status 2 when it finds anomalies, so scripts can act on the result.

## Connecting to Event Hub

1. **Stream the logs.** In the Entra admin center, open *Monitoring & health > Diagnostic
   settings > Add diagnostic setting*. Tick `SignInLogs`, `NonInteractiveUserSignInLogs`,
   `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs` and `AuditLogs`, and choose
   *Stream to an event hub*. AuditLogs is optional but recommended: consents, new app
   credentials, registered devices and new MFA methods then join the sessions that made them. The user sign-in categories need Entra ID P1 or P2. Non-interactive logs are high
   volume, so size the event hub's throughput units for them.
2. **Give entraprint its own consumer group** on the event hub, for example `entraprint`.
3. **Grant read access.** Give the identity that runs entraprint the *Azure Event Hubs Data
   Receiver* role on the event hub. A managed identity is best; a Listen-only shared access
   policy also works. For durable checkpoints, also give it *Storage Blob Data Contributor* on a
   blob container.
4. **Run the consumer:**

   ```bash
   pip install -e .[eventhub]
   entraprint consume --namespace mynamespace.servicebus.windows.net --eventhub entra-signins \
       --consumer-group entraprint --out signins \
       --checkpoint-account-url https://mystorage.blob.core.windows.net --checkpoint-container entraprint
   ```

   Authentication uses `DefaultAzureCredential` (managed identity, workload identity,
   `az login`...). Alternatively, set `EVENTHUB_CONNECTION_STRING` and leave out `--namespace`.
   Records are appended to hourly files (`signins/signins-YYYYMMDDTHH.jsonl`) keyed on the
   sign-in time. Each batch is flushed to disk before it is checkpointed, so a crash can replay
   a batch but never loses one. The reader de-duplicates on sign-in id.
5. **Build a baseline** from 2 to 4 weeks of files, then run `detect` on new files on a schedule:

   ```bash
   entraprint baseline signins/signins-202611*.jsonl --state state
   entraprint detect signins/signins-20261215T*.jsonl --state state --report today.report.json --learn
   ```

   Both commands also accept a directory, a `.gz` file, a Storage-account archive of the same
   diagnostic setting, or a Microsoft Graph `auditLogs/signIns` export. `--learn` adds sessions
   that weren't flagged to the baseline. Sessions end after 2 hours without sign-ins, so run
   `detect` over whole days, or over windows that end in a quiet period, to avoid cutting a
   session in two.

## Other options

* `--kinds user|sp` fingerprints only users, or only service principals and managed
  identities. `--idle-gap` and `--window` control sessionization (see DESIGN.md, section 1).
* `--hosting-asn 12345` (repeatable) adds hosting or VPN networks that matter in your region to
  the built-in list.
* Watch lists, for `baseline` or `detect`:
  * `--break-glass UPN` flags every sign-in of an emergency-access account (SIN-009);
  * `--privileged UPN` makes an identity's signals weigh more in triage (SIN-005);
  * `--threat-ips FILE` takes one IP or CIDR per line (SIN-010).
* `entraprint spl --out splunk` writes Splunk searches for all 120 catalogue scenarios:
  one `.spl` file each, plus [`splunk/DETECTIONS.md`](splunk/DETECTIONS.md) with severity,
  MITRE technique, telemetry, logic, triage and assurance for each. The searches are generated
  from entraprint's own mapping and thresholds. `--index` and `--sourcetype` match your
  ingestion. The watch-list and `--hosting-asn` options, or `--state` (a baseline's
  configuration), are written into the searches. Each search is self-contained and judges
  "unusual" against the identity's own last 30 days, as entraprint does. All 120 searches have been
  run in Splunk 10.6 against the demo tenant, with no errors. [`splunk/docker/`](splunk/docker/README.md)
  repeats that in a throwaway container (`splunk/docker/run.sh`). It names 50 of the 52 planted
  identities. Still check the searches against your own data before you enable them.
* `entraprint splunk-app --out splunk/app` packages the same searches as an installable Splunk app,
  [`splunk/app/entraprint-<version>.spl`](splunk/app/README.md). It holds:
  * 120 scheduled alerts, shipped disabled, which run hourly and trigger on rows;
  * entraprint's own anomaly detection, as custom search commands, `entraprintbaseline`,
    `entraprintdetect`, `entraprintcollect` and `entraprintstate`. They run the engine in Splunk's Python without NumPy
    and give the same results as the CLI. A nightly baseline search and an hourly anomaly alert use them;
  * the app's home page: fortiprint's page (overview, anomalies, identity graph, embedding map,
    vector store, light and dark) on those commands, so the baseline stays on the search head.
    It is used the same way: Search Splunk, then Build baseline (or Append); Search Splunk,
    then Analyse (or Re-score, or fold the clean sessions into the baseline). An IP scan tab
    looks at one address, or up to 16 addresses and CIDR ranges, with or without the baseline
    (`entraprintipscan`; on files, `entraprint ipscan LOG... --ip X [--ip Y/24 ...] [--state DIR]`),
    and the identity graph has filters and
    exports as a high-definition PNG or JPEG. A Threat IPs tab ranks every client IP of the
    run, with its metrics and a time lapse (see [Threat IPs](#threat-ips) below), and a Campaigns
    tab groups the run's suspicious sessions into campaigns with their kill chain from sign-ins
    and AuditLogs (see [Campaigns](#campaigns) below). While each runs,
    the page shows the engine's step, count, rate and time left, and how long each step took.
    Its source is [`splunk/ui/`](splunk/ui/README.md);
  * a search box in the page's header and an IP scan of up to 16 addresses and ranges (see
    [Search box and IP scan over ranges](#search-box-and-ip-scan-over-ranges));
  * an `entraprint_base` macro for your index and sourcetype, an `entraprint_kv` macro for the
    Azure Key Vault records, and `entraprint_data` (both) for the engine
    ([Key Vault in Splunk](#key-vault-in-splunk));
  * an overview dashboard;
  * **Splunk ES context** (off by default): what Enterprise Security knows about the run's IPs
    and users (notables, the risk index, threat matches, the `ip_intel` lookup), in the page;
    only `ip_intel` can change a verdict, for one run ([below](#splunk-es-context)).
  * identity graph **Dim mode, presets, a filters panel and a Table view**: filtered-out nodes are
    hidden or greyed in place, one-click presets (Likely malicious, Suspicious or worse, Anomalous,
    CLUSTER members, Failed sign-ins, Workload identities, Campaign members, Intent: attack, Known
    pattern matched), per-option counts, and a table of the
    shown nodes or links with CSV download ([below](#identity-graph-dim-presets-and-table-view)).

  It passes AppInspect, including the Splunk Cloud checks. `splunk/docker/test_app.sh` installs it in
  a fresh Splunk and tests it end to end ([results](splunk/docker/APP_RESULTS.md)).
* `entraprint demo-site --out docs` writes the static demo of the page (`docs/index.html`,
  `docs/demo/`): the built page, and the answers the search commands give on the synthetic tenant
  (seed 7) in `data.json`. To publish it, set *Settings → Pages → Build and deployment* to
  *Deploy from a branch*, with the branch and the `/docs` folder.
  `splunk/ui/test/demo_site.cjs` checks it in headless Chromium.
* `entraprint catalogue` prints how each of the 120 scenarios of the Entra ID detection catalogue
  is covered (see [`docs/CATALOGUE.md`](docs/CATALOGUE.md); the catalogue itself is
  [`docs/Entra-ID-Detection-Catalogue.md`](docs/Entra-ID-Detection-Catalogue.md)). Each finding in a report lists the
  catalogue ids of its signals.
* `--analyst claude` runs the triage on Claude (`pip install -e .[claude]`, then `ant auth login`
  or set `ANTHROPIC_API_KEY`). This sends the fingerprints, which include UPNs, IPs and
  locations, to the API.
* **Known patterns:** every session is also scored against a library of 28 named Entra ID
  behaviours (password spray, MFA fatigue, AiTM token replay, device-code and consent phishing,
  workload credential abuse, privileged role changes, and benign ones such as a scheduled
  workload), with evidence lines, ATT&CK ids and catalogue ids. `entraprint patterns list
  [--json]` prints the library; `--patterns FILE` on `detect` (or `baseline`) adds or overrides
  patterns. See [Known patterns](#known-patterns) below.
* `entraprint show LOGS --state state --entity jane.citizen@contoso.com.au` prints fingerprints.
* `entraprint graph LOGS --out g.cypher` exports a Neo4j graph:
  Identity → Session → Resource, and Session → IP.
* `entraprint export LOGS --out aggs.json` writes the session aggregates. `detect` and
  `baseline` accept that file in place of raw logs. It holds no sign-in records, so a `detect`
  on it has no Threat IPs (it says so) and links only the audit events joined to sessions into
  campaigns: run `detect` on the raw logs for those.
* A run's enrich steps (CISA, known patterns, classes, Threat IPs, campaigns, archetypes, ES
  context) are isolated: one that fails loses only its own report block, and
  `blocks.step_errors` names the step and the error, so the rest of the run still arrives.
  `ENTRAPRINT_STRICT_STEPS=1` raises the error instead (the test suite sets it).
* `--no-cisa` (for `baseline` and `detect`) turns off CISA ARTEX indicator matching;
  `entraprint cisa check|list|show ID|test FILE...` checks the vendored rule and the compiled table.
* **Export and import** on the page's Data tab: the open run as Report JSON, Results JSONL or
  CSV, the baseline (statistics and session list) and the configuration as JSON; an exported
  report reopens read-only, and a config JSON is compared and its safe keys applied.
  `entraprint detect LOGS --state state --ui-report run.json` writes the same Report JSON from
  the CLI (at most the page's 64 MB: a larger run leaves out the session vectors, non-anomalous
  sessions first, and says so). See [Export and import](#export-and-import).
* **Archetypes**: unsupervised behaviour kinds. The baseline's sessions are grouped by their
  vectors, with no labels, into archetypes named from their features ("service principal, client
  secret, AS8075 Microsoft Azure, svc-monitoring, Log Analytics API"). Each run reports what is
  **emerging** (a new group of similar sessions from several identities, or an archetype far above
  its baseline rate), what **vanished** (an archetype with enough expected sessions and none) and
  what **drifted** (an archetype whose centre moved, with the features that moved). See
  [Archetypes](#archetypes).

### CISA ARTEX indicators

Entraprint vendors CISA's Sigma rule 261455, *Detects ARTEX Framework IOCs and TTPs* (TLP:CLEAR),
byte for byte in [`rules/sigma/cisa/261455/`](rules/sigma/cisa/261455/), with its provenance
(source, retrieval date, sha256) and the reviewed overrides. `entraprint/cisa_compile.py`
(ported from webprint) compiles it into a table, `entraprint/cisa_c261455.py`, restricted to what
Entra sign-in and audit logs can show: 454 indicators (209 addresses, 48 account names, 7 user
agents, tool names, strings, domains, hashes, ...). `entraprint cisa check` (needs PyYAML) checks
the rule's sha256 and that a recompile gives the same table, byte for byte.

* The matcher reads each **raw** record before the parser drops fields: the sign-in's UPN,
  display names, user agent, app, resource, device details and IP addresses; the audit event's
  initiator, targets and details. A sign-in or audit event keeps only the ids of the indicators
  it matched (`c261455:280@a`: indicator 280, the sign-in address), never the matched text.
* Each session sums its ids into a strength: **strong** (a high-confidence indicator, or the
  rule's strong clause), **medium**, or **weak** (low-confidence indicators only, such as a listed
  address that is not shared egress). Strong and medium sessions get the `cisa_ioc` signal at
  severity 3 or 2 and the **CISA** anomaly type; a weak hit is a severity-1 signal that never
  makes an anomaly on its own and does not move the session's fingerprint.
* The analyst cites it: a risk factor (+4 strong; a medium hit +2 when another signal of the
  session corroborates it, else +1; a listed sign-in address +2), ATT&CK techniques, and actions
  (rule out an authorized ARTEX test, revoke the sessions, block the address, hunt the same ids
  across the tenant). A weak or medium match with no behavioural signal to corroborate it (an
  address-only or low-confidence hit) caps the session at suspicious (6/10), so a listed address
  alone never makes a session likely malicious. The report has a
  `cisa` block (the table's tag and digest; hits by strength, category and indicator; the
  sessions, IPs and identities) and each session a `cisa` block; the IP scan's profile and findings
  include the address's hits.
* The page shows a CISA badge and filter on Anomalies, the CISA block in the session panel
  (strength, categories, ids, a link to the rule's source), the hits in an IP scan, and a Settings
  card with the table's provenance, sha256, TLP, digest, counts by kind and whether matching is on.
* It is on by default. `--no-cisa`, or `| entraprintstate action=set cisa=f` on a baseline, turns
  it off. The synthetic tenant plants one ARTEX scenario in the live day: an agent on a listed
  address, with ARTEX's user agent, trying the rule's probe account names and then one real account.
  See [NOTICE](NOTICE) for the rule's attribution.

### Known patterns

PLoB says a session is *different*; the known-pattern library says *what it is*. Every session of
a page run (the page's Analyse, `entraprintdetect output=ui`, `entraprint detect --ui-report`),
flagged or not, is matched against 28 patterns written as data
([`entraprint/patterns.py`](entraprint/patterns.py)): 23 attack and abuse patterns (password spray,
spray over residential proxies, brute force, account enumeration, leaked workload secrets, MFA
fatigue, AiTM / token replay, impossible travel, device-code phishing, consent phishing,
legacy-protocol abuse, ROPC / scripted sign-in, sign-in from hosting networks, workload credential
abuse, Conditional Access gap hunting, adaptive agents, privileged role change, persistence after
an unusual sign-in, account changed then used, dormant or disabled accounts, mass deletion,
security settings weakened, compromised B2B guest) and 5 benign ones (scheduled workload,
ordinary interactive user, corporate VPN / office egress, travelling user on a known device, new
device or tool from a usual network), so an analyst also sees why something is normal.

A pattern names the signals and session features it requires, those that support it and those
that argue against it, each with a weight; the score (0 to 1) is the weight of the evidence found
over the weight it could have found. Each session keeps its best three matches at score ≥ 0.5,
with a confidence (low, medium, high) and the evidence lines (`because`, `against`, `missing`).
The heuristic analyst names the top attack pattern and adds its ATT&CK techniques; it does not
change the risk score. On the demo tenant the planted scenarios get their own pattern (Ruby:
device-code phishing; Mia and the MeetingMind app: consent phishing; the 12 residential sources:
spray over residential proxies; Jane's stolen token: Key Vault secret harvesting).
84 of the 91 anomalies match an attack or abuse pattern, and 74 of the 77 sessions nobody flagged
match a benign one. The Key Vault patterns (14, `kv_` ids, citing the KV catalogue) need a session
with Key Vault requests. The benign ones (a workload reading its own secrets, a rotation job, a
deployment pipeline's burst, infrastructure as code re-applying a vault) keep routine Key Vault work
out of the attack families, but only for identities with Key Vault history in the baseline. With
an old baseline (no Key Vault history: rebuild it), routine bursts are not called a harvest either.
A session without Key Vault requests matches exactly as before.

```bash
entraprint patterns list                         # the library, with ATT&CK and catalogue ids
entraprint patterns list --json > patterns.json  # the definitions: edit, keep the ones you change
entraprint detect live.jsonl --state state --patterns patterns.json   # this run with your patterns
entraprint baseline logs/ --state state --patterns patterns.json      # saved with the baseline
```

A pattern file is a JSON list of patterns (or `{"patterns": [...]}`, as `--json` writes it). A
pattern with an id already in the library replaces it; a new id is added. Every field is
validated (a bad or missing file stops `detect`, `baseline` or `patterns list` with a message,
not a traceback), and the report records the library version (a hash of its definitions). The report's
`blocks.patterns` counts, per pattern, the sessions, identities and anomalies it matched and lists
the best 100 sessions. Its `scope` says which sessions were scored: `sessions` (every session:
`--ui-report`, `output=ui`, the page) or `anomalies` (only the anomalies: the JSON report of a
plain `entraprint detect --report`, and `entraprintdetect output=alert`), so a CLI report's
counts are anomaly-only unless `--ui-report` is given in the same run. In Splunk, `entraprintdetect` rows carry `top_pattern` and `patterns`,
`| entraprintstate action=patterns` lists the library a baseline uses, and the page has a
**Patterns** tab.

### Two-axis classification

A verdict says how worried to be; the class says *who or what* was behind a session and *how far
it got*, on two separate axes:

| intent | | outcome | |
|---|---|---|---|
| `attack` | someone else using or trying the identity | `attempted` | sign-ins failed (bad password, unknown account), none succeeded |
| `abuse` | the identity's own holder misusing it (bulk deletes, weakened settings, a dormant or break-glass account) | `blocked` | stopped by a control: lockout (50053), disabled account (50057), Conditional Access (53000-53004), MFA denied (500121), with no password confirmed |
| `automation` | a workload or a script doing its job | `partial` | the password was right but no token: MFA prompted (50072, 50074, 50076, 50079) or another interrupt that only follows a right password (50055, 50125, 50140, 50158, 50199), or a password the engine saw confirmed, even when a control then blocked it (rule `o_blocked_confirmed`: reset that password) |
| `benign_unusual` | new or odd, flagged or not, with nothing pointing to an attacker (travel, a new device) | `succeeded` | a token was issued |
| `benign` | ordinary | `acted` | succeeded, then made changes in AuditLogs that succeeded (only denied changes: `succeeded`) |

The rules are data ([`entraprint/classify_rules.py`](entraprint/classify_rules.py), 26 rules, 17
for intent and 9 for outcome): per axis the first rule that holds decides, and the last one always
holds. A rule tests the session's signals, features, error codes, known patterns, its kind, its
anomaly types, its CISA strength and the triage verdict; it carries a confidence and a sentence
that names the evidence. Each session keeps `class`: `{intent, outcome, rule, why, confidence}`
(the rule ids of both axes, one sentence per axis, the lower of the two confidences). The report's
`blocks.classes` holds the intent × outcome matrix for the sessions classified and for the
anomalies, and per cell the counts and up to 200 session ids, anomalies first. As for patterns,
its `scope` is `sessions` for a page run (`--ui-report`, `output=ui`, the page) and `anomalies`
for a plain `detect --report` or `output=alert`, whose "all sessions" matrix then holds only the
anomalies. An IP scan classifies its sessions too.
The class never changes a verdict, a risk score or an anomaly type.

On the demo tenant the spray probes are attack / attempted, or attack / partial when they found a
right password (the probe whose correct password Conditional Access then blocked included), the
user whose password the spray guessed is attack / partial (stopped by MFA), the device-code, consent-phishing and AiTM
victims are attack / acted, the leaked workload secret refused first is attack / succeeded, the
scheduled workload identities (managed identities and service principals) are automation / succeeded, and the travelling and new-device users
are benign_unusual.

```bash
entraprint classify rules             # the rules in order, per axis
entraprint classify rules --json      # the rules as data, with their version (a hash)
```

`entraprint detect` prints each anomaly's class and the matrix. In Splunk, `entraprintdetect` rows
have `class_intent`, `class_outcome`, `class_rule`, `class_confidence` and `class_why`; the page
has a matrix card on the Overview (a cell, a row or a column filters Anomalies, kept in the URL),
an intent and outcome filter and the class chip on Anomalies, the class and its explanation in the
session panel, the class on IP scan sessions and the graph's filters, and a `class` column in the
CSV export.

### Threat IPs

Every detection run on raw sign-in logs (CLI `detect` on log files, `entraprintdetect`, the page's
Analyse) also writes a report block `ips`: one row per client IP of the window, from the raw
sign-ins. A CLI `detect` on an aggregate file (`entraprint export` output) has no sign-ins, so
its block is `{"available": false}`.

* **Per IP:** sign-ins, successes, failures, interrupts; the identities and their kinds, and the
  unknown account names tried; first and last seen, active days and hours; the networks,
  locations, error codes, apps, resources and clients (legacy ones counted); the threat-list hit.
* **Against the baseline:** *new*, *new in a known network* (its /24 or /48 was seen) or
  *returning*. The baseline keeps a bounded IP history for this (`ext/ipseen.json`, 50,000 IPs
  and 20,000 networks, oldest dropped first); a baseline built before it falls back to the
  identities' successful IPs, and its first Append or learning run seeds the history from them.
  A learning run gives the same classes as a run without learning (the window's own sessions
  never count as history for it).
* **Threat:** the IP's own verdict and score, computed exactly as the IP scan computes them,
  and the worst verdict and highest risk of the anomalous sessions it brought (a session counts
  unless the identity's history already has that IP). Its ATT&CK techniques and catalogue ids,
  and whether it sprays (failures for 5 or more identities or names), is shared (5 or more
  identities succeed: an office, VPN or proxy) or is focused.
* **Response:** when entraprint (the first sign-in carrying a signal in a flagged session),
  Identity Protection or the threat list first flagged it (time to detect), when Entra first
  blocked it (50053 lockout, 50057 disabled, 53003 and the other Conditional Access blocks; time
  to block), and the successful sign-ins after a block by an identity that was itself blocked
  (an Entra block refuses one identity's sign-in, not the IP; the IP-wide count is kept too).
  The totals also count the blocks that came after a right password (`blocked_after_password`,
  and `malicious_blocked_after_password` for likely-malicious IPs): Conditional Access stopped
  those sign-ins, but the password is known and should be reset. An MFA denial stays an `mfa`
  failure, and the `blocked` counts keep the same codes as before, so they compare over time.
* **Time lapse:** each listed IP's sign-ins by outcome and error class, per bucket of 1 minute
  to 1 day (at most 400 buckets), with the sessions active and the anomalous ones starting.

The window has totals, per-hour or per-day series, and the change between its halves (or, for
a window over a day and a half, the last 24 hours and the 24 before them). The rows are every
anomalous IP (up to 2,000) plus the `Config.ips_top` (200) busiest others; the rest are summed as
*other*. An IPv4-mapped IPv6 address (`::ffff:192.0.2.7`) is the IPv4 address, here and in the
IP scan, the search box and ES context.

* CLI: `entraprint detect` prints the top threat IPs; the block is in the JSON report.
* Splunk: `entraprintdetect output=ips [min_risk=N] [recent=SECONDS]` returns one row per IP (flat
  fields plus the whole row in `json`); `recent=` keeps the IPs whose last sign-in is that recent,
  as it keeps recent sessions for `output=alert` and recent campaigns for `output=campaigns`.
* Page: the **Threat IPs** tab, after Anomalies. Tiles, series charts and a sortable,
  filterable table of the IPs; a row opens a drawer with the IP's metrics and its time lapse
  (chart with a cursor, Play, Step, a scrubber, bucket size, a table view and a CSV download),
  and buttons **Scan this IP** (the IP scan tab, pre-filled) and **Show in graph** (the graph on
  all identities, filtered to that address: a whole address in the graph's text filter matches
  that address only). The IP scan result shows the same time lapse.

### Campaigns

Every detection run also writes a report block `campaigns` (`entraprint/campaigns.py`, a POST
enrich step). It groups the run's **suspicious and likely-malicious** sessions into campaigns
by shared evidence, and builds each campaign's **kill chain** from its sign-ins and AuditLogs.

* **Linking** (a bounded union-find; every link names its reason). Two sessions are linked when
  the later one starts within 6 hours of the end of the earlier and they share a *strong* key:
  the same IP on the same ASN, the same CLUSTER, the same spray (`distributed_spray` network),
  a consent (the app session of a user's consent), or a **change**: one member's AuditLogs
  change of another identity (a new secret on an app, a reset, a created account) followed by
  that identity's sign-in within 24 hours. Weaker traits (the /24 or /48 with its ASN, a
  hosting ASN, a targeted identity, the client family, the known pattern, a CISA hit) link only
  two at a time (the same network *and* the same pattern, say), so one cloud provider or one
  browser never joins unrelated attackers.
* **Which groups are campaigns:** two or more sessions with a likely-malicious one, three or
  more sessions, or a single likely-malicious session whose kill chain has two stages or more.
  The other suspicious sessions are counted as *not in a campaign*.
* **Kill chain:** eight stages: Reconnaissance (enumeration), Initial access (sprays, valid
  accounts, a successful sign-in from the campaign's IPs), Credential access (MFA fatigue,
  token replay, a confirmed password), Persistence (AuditLogs: app credentials and owners, MFA
  methods, devices, consents, federation, created accounts, password resets), Privilege escalation (AuditLogs:
  a role assignment, only for a privileged role: `catalogue.privileged_role`, which knows the
  built-in roles Microsoft labels privileged by name or role template id; a PIM activation, an
  eligible admin using a role, is no assignment and counts as valid-account use, T1078.004), Defense
  evasion (Conditional Access and authentication-method changes, CA gap hunting, disabling an
  account the campaign created), Lateral movement / collection (sensitive resources reached,
  an app used after its credentials changed) and Impact (deletions, disabled accounts, bulk
  resets). An
  AuditLogs change is tied to a campaign when its actor is an identity the campaign
  compromised (within 24 hours after), it came from one of the campaign's IPs, it was joined
  to a member session, or it targeted a compromised identity just before the compromise (a
  help-desk reset, a Temporary Access Pass). Each stage has its first time, its evidence
  (source: sign-in, known pattern or AuditLogs) and its ATT&CK techniques; the progression
  is the order the stages were first reached.
* **Per campaign:** a stable id (`K-` and a hash of its IPs and compromised identities), first
  and last seen, the member sessions (at most 50 listed), the identities targeted, compromised
  and with a confirmed password, the IPs, networks, ASNs and clients, the known patterns, CISA
  strength, the worst verdict, the highest risk, ATT&CK and the link reasons. Each member
  session carries `campaign` (its id), and its triage cites the campaign with a factor of +0:
  the campaign never changes a verdict.
* **New or continuing:** a learning run (`--learn`, `learn=t`) saves the campaigns with the
  baseline (`ext/campaigns.json`, at most 5,000, each kept 90 days after it was last seen). A
  later run whose campaign shares a key with one saved before its window reads as
  **continuing**, keeps the saved id and shows when it was first seen; the others are **new**.
  A run without learning saves nothing. Unlinked AuditLogs changes of a kill-chain stage are
  listed apart (often routine administration).

* CLI: `entraprint detect` prints the campaigns; the block is in the JSON report.
* Splunk: `entraprintdetect output=campaigns [min_risk=N]` returns one row per campaign (flat
  fields plus the campaign in `json`); `entraprintstate action=campaigns` lists the campaigns
  the baseline remembers. The alert rows carry `campaign`.
* Page: the **Campaigns** tab, after Threat IPs. Tiles, filters (new or continuing, verdict,
  reached stage, text) and a table with each campaign's stage chips, members, worst verdict,
  risk and first and last seen. A campaign opens its kill chain (the eight stages left to right
  with their times, then each stage's evidence), its member sessions (a row opens the session
  panel), its IPs (to the Threat IPs drawer or the IP scan), identities and link reasons, and
  **Show in graph** filters the identity graph to its members. The session panel names a
  session's campaign. The static demo shows a few dozen campaigns (Key Vault and Storage ones
  included); the AiTM replay has five stages, two of them from AuditLogs.

### Search box and IP scan over ranges

There are two ways to ask "what do we know about this address?":

* **Search** looks it up in the run that is open in the page. It computes nothing new. Type
  into the box in the header (`/` focuses it, `Escape` clears it) and press `Enter`: an IPv4
  or IPv6 address, a CIDR range (`192.0.2.0/24`, `2001:db8::/48`), a UPN or display name, a
  user's object id, a service principal or app id, a session id or an application name. The
  **Search** tab lists the matching sessions with their verdicts and risk, the addresses seen
  in a range and, for an address, the sessions of the same /24 (/64). From there a session
  opens in the session panel, **Show in graph** opens the identity graph filtered on the
  address, **Raw events in Search** opens the raw events in Splunk Search, and **Scan this
  IP** opens the IP scan tab with the address filled in. Each session row shows its type, CISA
  strength and two-axis class, and its best known pattern under the verdict, as on Anomalies; the
  *Identities* tile counts real identities and the probes (sign-in attempts for names that do
  not exist) apart, as Campaigns and Threat IPs do. The last query is kept in the URL
  (`#search?q=…`, and `#anomalies?class=…&scope=…` for the Anomalies class filter); such a link
  applies when the page opens and when it is pasted or edited in an open page.
* **IP scan** (`entraprintipscan`) searches Splunk for one address, or up to 16 addresses and
  CIDR ranges separated by commas (IPv4 /16 or narrower, IPv6 /48 or narrower), over any
  range, with or without the baseline. Several targets add a combined verdict and a breakdown
  per range and per address seen (sign-ins, identities, sessions, verdict). A banner says what
  was targeted and what a targeted scan does not evaluate: it reads only the records of the
  target's addresses and identities, so clusters and sprays across the rest of the tenant are
  partial, and it never learns. The Splunk search is narrowed with raw-term prefixes before
  `cidrmatch`: one `TERM(a.b.c.*)` per /24 for a /17 to /23 (up to 256 terms a scan), the /16 for
  a wider range. A long result arrives as numbered parts of one `_ipscan` row; `output=summary`
  returns only the scan's summary row, without the per-session list.

On files:

```bash
entraprint ipscan sample_data/live.jsonl --ip 192.0.2.140 --ip 192.0.2.160/30 --state state
```

In the demo, the Search tab works on any query; the IP scan tab answers the three scans the
demo holds (`192.0.2.140, 192.0.2.160/30` and `192.0.2.140` with the baseline,
`192.0.2.160/30` without), and Splunk runs any other.

### Splunk ES context

Inside Splunk the page can show, for the IPs and user identities of a run, what Enterprise
Security already knows about them. It is off by default: turn it on in **Settings → Splunk ES
context** and press **Check now** to see what your role can read. The app installs nothing and
declares no dependency on ES.

1. **Only threat intel is scored.** In feed mode (the default once it is on), **Analyse** first
   lists the collected window's IPs (`| entraprintstate action=ips`), looks them up in the ES
   `ip_intel` lookup, and passes the entries that pass the guard to `| entraprintstate
   action=detect threat_ips="…"`. They join the baseline's threat-intelligence list for that run
   only (the `threat_intel_ip` signal, SIN-010) and are never saved; a run that learns gets no
   feed. Notables, the risk index and threat matches are display only.
2. **The guard.** An entry must be global, enabled and weigh at least the minimum (1); an exact
   listing must equal an address of the window, a range must be at least /16 (IPv6 /32) and may
   cover at most max(16, 5 %) of the window's addresses; if the ranges together would cover more
   than max(64, 10 %), or the range list was cut, no range is fed. At most 1000 entries a run.
3. **What is shown.** An *ES context* column in Anomalies, and a *Splunk ES context* panel in the
   session detail and the IP scan: notables (rule, urgency, open, closed or unknown, owner as
   *unassigned*, *you* or *assigned*, never a name, an Incident Review link), ES risk, threat
   matches and `ip_intel` entries. A source your role cannot read shows "not available" with the
   reason, never 0, and a notable search cut at its row limit reads "N+ notables" or "notables:
   incomplete", never "no notables". The static demo shows "not available" for every source.
4. **What is searched.** The run's IPs and users, the anomalous ones first (at most 500 IPs and
   250 users in the run's scope, `report.blocks.escontext`; the page's limits default to 250 and
   100), over the look-back (90 days), in chunks, as you: the values appear in your search history
   and `_audit`. The notable search uses the `notable` macro when it resolves to `index=notable`
   (so the review status and owner are known), else `index=notable` directly. Only validated
   addresses and user principal names are written into SPL. No other host is contacted.

`entraprintdetect threat_ips="a,b,c/24"` takes the same run-scoped list in a search. The
section "Splunk ES context" of DESIGN.md has the design.

### Identity graph: Dim, presets and Table view

The identity graph's filters work in two modes. **Hide** (the default) draws and lays out only
the matching sessions. **Dim** draws the whole scope and greys what the filter does not match, so
nothing moves; the status line above the graph says "Highlighting 188 of 354 nodes and 390 of 774
links · 63 of 149 sessions match" (on the demo with *Likely malicious*). A session matches the
filter; its identity and the IPs and apps it used light up with it.

Presets set one part of the filter and leave the rest: **Likely malicious** and **Suspicious or
worse** (the heuristic verdict), **Anomalous**, **CLUSTER members**, **Failed sign-ins**, **Workload
identities** (service principals and managed identities), **Campaign members** (sessions in any
campaign), **Intent: attack** (the two-axis class) and **Known pattern matched** (a session whose
known-pattern matches include an attack or abuse pattern), and **Clear**. Press one again to undo it.
The text filter (*Contains*) matches part of an IP, app, resource, location, network (`AS…`),
identity or session id; a whole IP address matches that address only, so `192.0.2.1` is not
`192.0.2.10`.
**Filters (n active)** opens the full panel, with the number of sessions in scope for each session
type, identity kind, verdict and signal.

**View: Table** lists the shown nodes (kind, label, identity kind, session type, verdict, risk,
start, links) or, with *Links*, the shown links (from, to, kind, sign-ins, failed), and *Download
CSV* saves them. In Dim mode *list dimmed nodes too* adds the rest with a Shown column. The table
is always available; it opens first when the browser has no WebGL2 (the canvas then cannot be
drawn) or forced colours are on. *Export image* in Dim mode keeps the greying, and its caption
carries the status line and a "Filtered out (dimmed)" legend entry.

### Export and import

The **Export and import** card on the Data tab (also in the static demo) saves:

* the open run as **Report JSON**: everything the page holds for it (the run summary, every
  session with its triage, signals, sign-ins, neighbours and vector, and the report blocks of the
  enrich steps), in a versioned envelope `{format: "entraprint-run", version: 1, engine,
  exported_at, run: {meta, blocks, results}}`; as **Results JSONL** (one session per line); or as
  **CSV** (one row per session: start, end, identity, kind, types, verdict, risk, NN score,
  triage summary, signals, catalogue ids, ATT&CK techniques, IPs). Text a spreadsheet would run as
  a formula is prefixed with `'`. The Anomalies tab's *Export JSON* writes the same Report JSON;
  its *Export CSV* writes the rows its table shows, with its filters;
* the baseline: `entraprintstate action=info` and the session list of `action=sessions`, as one
  JSON file (for reading and audit; a baseline is moved as its state directory);
* the configuration: the baseline's effective settings and thresholds, and the page's
  preferences.

Drop a file on the card (or choose it):

* a **Report JSON** (from this page, another Splunk, or `entraprint detect --ui-report FILE`) is
  checked (format, version, at most 64 MB, the fields the page reads) and opens as the run on every
  tab, **read-only**. A banner on each tab reads *Imported report (read-only): <file>, analysed
  <date>, baseline <name>* with a button to leave it; Search Splunk, Build, Analyse, Re-score,
  Auto-tune, IP scan and saving thresholds are off until then, and the run open before comes back.
  A report made before a feature opens too: that tab says the run has none (the Patterns tab still
  lists the library, without counts);
* a **config JSON** shows a diff against what is in use. Only the two thresholds (written with
  `entraprintstate action=set`, admin only) and the page's time ranges are applied; every other
  key is listed with the reason it is not (built into the baseline, a watch list set with the CLI,
  a base search, which is SPL and is never saved from a file).

### Archetypes

The known-pattern library names what someone thought of; archetypes find what the tenant
actually does. `entraprint baseline` (and `entraprintbaseline`, and the page's Build) groups every
baseline session vector into at most `archetype_max` (64) archetypes by leader clustering with a
cosine threshold (`archetype_sim`, 0.6), fitted on a hashed sample of at most `archetype_sample`
(5,000) sessions and then applied to all (a session like no centre is unassigned; once the 64 are
taken it joins its nearest, counted in `overflow`). Each archetype keeps a centroid sketch (its top 160
dimensions), its size and share, the share of its sessions with each readable feature (identity
kind, signals, apps, resources, client or credential type, platform, network, protocol, errors),
its identity kinds, an hour-of-week histogram of its start times, five example sessions and the
library pattern its examples match best, in the
baseline directory as `ext/archetypes.json`. Its label is the identity kind and its most
distinctive features. A learning run (`--learn`, `learn=t`) or an append folds the new clean
sessions in (new archetypes when they fit none), after the run has been compared with the
archetypes as they were.

At detection each session goes to the archetype whose centre it is most similar to. Sessions less
than `emerging_weak_sim` (0.7) like their archetype are linked at `emerging_link` (0.9) into
groups; one with at least `emerging_min_sessions` (3) sessions from `emerging_min_identities` (3)
identities is a **new** archetype (`N1`, `N2`, ...). A baseline archetype is **grown** with at least
`emerging_growth` (3) times its expected live sessions and z >= `emerging_z` (3); **vanished** with
at least `vanished_min_expected` (5) expected, at most `vanished_max_ratio` (20%) of them seen, in a
window of at least `vanished_min_hours` (4) covering at least `vanished_min_active_hours` (2) of the
archetype's active hours; and
**drift** when, with at least `drift_min_sessions` (5) live sessions, its live centre is less than
`drift_max_cos` (0.9) similar to its baseline centre. Emerging archetypes are reported, not
flagged. Expected sessions follow the time of day: they add up, over the window's hours, the
archetype's baseline sessions in that hour of the week (baseline of 14 days or more) or of the day
(1 day or more), per baseline hour covered, so an overnight window expects night-time volume and
does not report the office-hours archetypes as vanished (the block's `baseline.profile` says
which). On the demo tenant the four new groups are the planted client-id spray (14 accounts), the
residential-proxy spray (12 source networks), the ROPC spray (8) and the external recon hits (6).

The report block `archetypes` holds the emerging, vanished and drift lists, every baseline
archetype with its live numbers (sessions, identities, expected, share baseline and live, anomaly
share, nearest pattern, top features baseline vs live, the features that moved) and counters for
every cap; every session has `archetype` (id, label, status, emerging). In Splunk,
`entraprintdetect` rows carry `archetype`, `archetype_label` and `archetype_emerging` (1 / 0), so
`| search archetype_emerging=1` lists the sessions of emerging archetypes; the page's CSV export has
the same columns. The CLI prints a summary;
the page's Patterns tab has the sections Emerging, Vanished and Drift: select an archetype to see
its features and sessions (each opens the session panel, which shows its archetype) and *Show in
graph* (the graph's Archetype filter). On every tab the session panel's archetype is a link that
opens it in its section of the Patterns tab. A baseline saved before archetypes still works: the run says
so, and a learning run or an append fits them from the stored vectors. Those know only each old
session's kind and signals, so the labels stay coarse ("user (like Jane Citizen)") until the
baseline is rebuilt from the logs.

### Azure Key Vault

Entraprint reads Key Vault activity as activity of an identity. A Key Vault request
(`AuditEvent`) or a Key Vault change in the Azure Activity Log starts or extends its caller's
session under the same idle-gap rules as a sign-in, so a session can hold sign-ins, AuditLogs
changes and Key Vault requests, or Key Vault requests alone (a token issued earlier). Sessions
without Key Vault events are fingerprinted as before: same fingerprint, signals and vector. Their
scores are taken against the baseline rows with the Key Vault part of each row discounted (each
stored row keeps `kvr`, the ratio of its full vector's norm to its norm without Key Vault tokens,
and a session without Key Vault tokens compares with `row × kvr`, capped at 1), so a baseline
built with Key Vault scores them as a baseline without it would (except a workload that polls Key
Vault all day: none of its baseline sessions is sign-ins only, so a run without its Key Vault
records can make its sessions outliers, and the vault's silence says why). What is computed over all
sessions can differ: archetypes, neighbour lists
(and what follows from them), and the few sign-in-only sessions that a Key Vault event now joins
to a session of the same identity.

**What to collect.** Send these to the event hub entraprint reads (or to the same Splunk index):

1. **Key Vault `AuditEvent`.** On each vault: *Diagnostic settings > Add diagnostic setting*,
   tick `AuditEvent` (or the `audit` / `allLogs` category group) and *Stream to an event hub*. For
   every vault at once, assign Azure Policy's built-in *Deploy Diagnostic Settings for Key Vault to
   Event Hub* (DeployIfNotExists) at the management group or subscription, and run a remediation
   task for existing vaults. Managed HSM has its own `AuditEvent` setting.
2. **The Azure Activity Log.** On each subscription: *Activity log > Export Activity Logs > Add
   diagnostic setting*, tick `Administrative` and stream to the event hub (Azure Policy has a
   built-in that does this for every subscription; check its name in your tenant). Vault
   configuration, access policies, role assignments, private endpoints and diagnostic-setting
   changes are only here: Entra ID AuditLogs do not record them. Entraprint keeps the Key Vault
   relevant records (`Microsoft.KeyVault/*`, role assignments on a vault, role assignments and
   removals on a parent scope (resource group, subscription or management group) with a known Key
   Vault role, diagnostic settings of a vault) and counts the rest as cheap rejects. The role of a
   parent-scope assignment is read from `properties.requestbody`, else `properties.responseBody`;
   one whose role stays unknown (no body on any record of the operation) is dropped
   (`activity_rejected_unknown_role`). The `entraprint consume` sink stores the relevant records
   and keeps body-less parent-scope role records, whose role is only known later.

   Tick `Security`, `ServiceHealth`, `ResourceHealth` and `Policy` too for the **Key Vault
   context** (below): Defender for Key Vault alerts, Azure health events and Azure Policy results.
   Only the records that concern Key Vault are kept (the sink too); the rest are counted as cheap
   rejects (`context_rejected_<kind>`).
3. **The sign-in logs** as before, including `ServicePrincipalSignInLogs` and
   `ManagedIdentitySignInLogs`: they tell entraprint which service principal or managed identity
   an app id belongs to.

`entraprint baseline` and `entraprint detect` read all of it from the same files (`{"records":
[...]}` bodies, an outer array of them, or bare records). Keys are read case-insensitively and
status codes as numbers or strings. Request URIs keep their path only (no query string), and no
secret value is ever stored. Object names are kept as names unless `kv_hash_names` is on.

**Who called.** The caller's claims are resolved in this order: an object id (long or short claim)
that the run's or the baseline's sign-ins know (a user, a service principal, a managed identity);
the UPN; the app id, through a map learned from service principal and managed identity sign-ins
and kept in the baseline, but only when the token has no object id (in a delegated token the app
id is the client application, not the caller); an app-only token's object id as `sp:<oid>`;
otherwise a stable `kvcaller:<oid or appid>`. Requests with no identity (the 401 `Authentication` records) belong to
no one: the run's Key Vault block counts them per IP. The Key Vault SDKs send one unauthenticated
request before each authenticated one (the bearer challenge), so a 401 followed within 10 s by an
authenticated request to the same vault and object is not counted as probing (the block counts
them as `bearer_challenges`), and records with no caller address are never probing. When one
caller's object id appears with a UPN in some records and without one in others, the run's records
map the object id to the UPN (and its `idtyp` to a user or service principal), so the requests stay
in one session.

**What is detected.** Signals on the session (with ATT&CK and catalogue ids `KV-001`...`KV-031`),
judged against a per-identity Key Vault profile in the baseline (vaults, objects with first and
last use, operation classes, largest bursts, crypto keys, clients, IPs, hours):

* pace: `kv_bulk_read` (`kv_bulk_distinct` 20 distinct secrets in `kv_bulk_window` 5 min),
  `kv_enum_then_read` (a list, then `kv_enum_reads` 10 reads in `kv_enum_window` 10 min),
  `kv_cross_vault` (`kv_cross_vaults` 3 vaults in 15 min), `kv_delete_burst`, `kv_purge` (any purge
  attempt, successful or denied, and any vault purge), `kv_denied_then_success` (`kv_denied_min` 5
  refusals then success in 15 min; severity 2, "role propagation delay?", when a grant to the
  caller came just before), `kv_access_probing` (refusals across objects, and name probing:
  `kv_probe_names` 10 distinct names refused or not found in `kv_probe_window` 10 min; a 403 on a
  disabled object is the outcome `disabled`, not a refusal), `kv_flood` (throttling);
* novelty: `kv_new_vault`, `kv_new_object`, `kv_first_critical` (a `kv_critical` object read for
  the first time in `kv_first_critical_days` 30 days), `kv_coverage_growth` (low and slow:
  `kv_coverage_new` 8 objects first read in `kv_coverage_days` 7 days, over at least two days, and
  not with a bulk or enumeration signal; objects created in the same window by the caller are not
  counted), `kv_cert_key_read`,
  `kv_from_new_ip` (weak: workloads share NAT), `kv_new_client`, `kv_firewall_denied`;
* structure: `kv_crypto_unusual` (signing by an identity that only managed keys, crypto volume),
  `kv_tamper`, `kv_backup` (backups, and restores into a vault that never had one),
  `kv_key_release` (Managed HSM / Premium key release or export; [unverified] operation names), and
  from the Activity Log `kv_access_grant` (also at management-group scope), `kv_grant_then_use` (a
  grant, then the grantee's first use within `kv_grant_window` 30 min, matched by entity or object
  id; severity 2 when the grant's state was unknown), `kv_rbac_model_change`,
  `kv_network_weakened`, `kv_private_endpoint_change`, `kv_recover_ctrl`, `kv_logging_disabled`.

A severity-3 Key Vault signal makes the session a **KEYVAULT** anomaly wherever it scores (a
workload's session holds a day of routine polling, so one burst barely moves its vector). An
identity's first sessions are learning: no "never did this" signals, and doubled pace thresholds.
A principal the baseline never saw at all (no sign-in, no Key Vault history: a new or stolen
service principal) is not spared: no doubled thresholds, `kv_first_critical` is severity 3 for it,
and `kv_new_vault` says it is a principal nobody saw (severity 3 when it also read
`kv_bulk_distinct` secrets). `kv_first_critical` looks back from the earlier of the session start
and the baseline's last record, and says so when the baseline is stale. Key release / export and
security-domain download and upload are classes (`export`, `backup`, `restore`); Managed HSM local
RBAC (role assignments inside the HSM) is read as vault configuration and is not judged as a grant.

Changes are judged as changes, not as the fields a request carries. An infrastructure-as-code
apply re-sends the whole vault definition every time, so the baseline remembers per vault the last
configuration fields, access policies and role holders (`KvStore.config`), and
`kv_rbac_model_change`, `kv_network_weakened` and `kv_recover_ctrl` fire on a transition (RBAC
flipped, public access or the firewall's default action opened, a new broad IP rule, retention
cut); with no remembered value they are severity 1 (2 for an open network) and say "previous value
unknown". Only new or extended access is a grant: a re-applied access policy or role assignment
is not, and a grantee that already used the vault makes `kv_grant_then_use` informational.
`kv_access_grant` is severity 3 only on evidence that the principal is new (created in the run's
AuditLogs, or first seen less than 7 days ago) or for a grant to oneself; a group or a principal
entraprint does not know is severity 2. A purge in a vault where the identity routinely deletes
and purges (ephemeral environments) is severity 1 or 2; a first purge, or a denied one, stays 3.
The texts say what the records cannot: a `KeyGet` returns public key material, not the key; a
certificate get is not private-key theft (its backing secret is, if the key is exportable); a
backup is a protected blob; purge protection cannot be turned off once on.

`kv` (on by default) switches all of it off; `kv_critical` holds globs (or `re:` regexes) on object
names or `vault/name`; `kv_approved` maps a vault to its approved callers (object ids, app ids or
entities). `entraprint kv ops` lists the operation classes.

**The report block** `keyvault` (`detect --report`, `--ui-report`, the page's `run.x.keyvault`):
per vault (subscription and resource group, callers, operations by class and outcome, anomalous
sessions, silence), per principal, the Activity Log changes with their sessions, unauthenticated
probing per IP, findings (`kv_silence`: a busy vault with no request for `kv_silence_gap` 3 h at
the end of the run, severity 2, or 3 while its callers keep signing in or after its logging
changed; a severity-2 silence is downgraded to 1 when an Azure outage covers it; the end is the last Key Vault record
read, also one over the `kv_max_events` cap, which is counted as `kv_dropped` and noted;
`kv_logging_disabled`; `kv_unauth_probing`; `kv_unapproved_caller`; `kv_logging_disabled` when a
diagnostic setting turns the Key Vault logs off, not when it changes metrics only or other
categories; `kv_policy_recovery`), the context (`defender`, `health`, `policy`; on each vault row
with its `region` when known), what is not covered, the catalogue's 31 rows with this run's hits
(`coverage`), each vault's hourly timeline by class, each principal's distinct objects and its
baseline breadth, the parse counters and the caps. Every anomaly with Key Vault events carries its
compact Key Vault aggregate (`keyvault`), and every session a Defender alert names its
`kv_defender`. The CLI prints a summary.

**Key Vault context from the Activity Log.** Four more Activity Log categories are read as
*context*: they join no session, add no signal, change no vector, type or verdict, and alone never
make anything anomalous (`parser.KvContext`, kept in the parse counters and on
`enrich.Context.kv_context`, bounded per kind: 500 Defender alerts, 500 Service Health and 500
Resource Health records, keeping the newest, so a flood early in the run never pushes out the
health event that explains a silence at its end; 1,000 policy results, one per vault, definition
and assignment, the newest evaluation kept; the rest counted as `context_dropped`). Keys are read in any letter case, `properties` as an object or a
JSON string, the time from `time` or `eventTimestamp`. A record whose top-level `category` is
`Administrative` but whose `properties.eventCategory` names one of these categories is read as that
category: Microsoft's Event Hubs mapping table gives the top-level category as "Always Administrative"
and the real one in `properties.eventCategory`
([Activity log schema](https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log-schema),
storage and Event Hubs section).

* **Microsoft Defender alerts.** Three shapes are read. (1) The Activity Log record of an alert
  (`Security`, `Microsoft.Security/locations/alerts/activate/action`), as Microsoft documents it
  ([Alerts schemas](https://learn.microsoft.com/azure/defender-for-cloud/alerts-schemas), Azure
  Activity Log tab): its `resourceId` is the alert itself
  (`.../providers/Microsoft.Security/locations/<location>/alerts/<systemAlertId>`), never the vault;
  `compromisedEntity` is "the name of the compromised resource" (for a Key Vault alert, the vault's
  name); the display name is `eventName` (`properties.eventName` through Event Hubs) and the
  description `description` (`resultDescription` through Event Hubs); `properties` carries
  `severity`, `compromisedEntity`, `remediationSteps`, `intent` and alert-specific keys such as
  `attackedResourceType`, and no `alertType`; the status is `Active` (the Activity Log schema's
  Security table also lists `Resolved` among common status values). Through Event Hubs, Microsoft's
  mapping table puts the REST record's `properties` under `properties.eventProperties` (and gives the
  top-level `category` as Administrative), while the same page's Event Hubs example has flat
  `properties`: both shapes are **[unverified]** for alerts, and both are read. (2) Defender for Cloud continuous export to Event Hubs: one flat PascalCase object per alert
  with no category (`AlertType`, `SystemAlertId`, `AzureResourceId`, `CompromisedEntity`,
  `Entities`, `ExtendedProperties`, `Status`, `TimeGenerated`, `StartTimeUtc`; the shape of the
  SecurityAlert table, as real exports have it, though Microsoft says the export uses the alerts API
  schema). (3) The alerts REST API shape (`type` `Microsoft.Security/Locations/alerts`, the alert
  under `properties`). An alert is a Key Vault one when its alert type starts with `KV_` (every
  documented Defender for Key Vault alert type does, for example `KV_SuspiciousIPAccess`; Microsoft
  notes that recent alerts may be undocumented, so any `KV_` type counts:
  [Alerts for Azure Key Vault](https://learn.microsoft.com/azure/defender-for-cloud/alerts-azure-key-vault)),
  or its `attackedResourceType` is Key Vault, or a resource id it names is a vault (`AzureResourceId`,
  `resourceIdentifiers`, an `azure-resource` entity, a vault URL or resource id as
  `compromisedEntity`, or, in older samples, a `resourceId` that is the vault), or, when it names no
  other resource type and no alert type, its display name or description names Key Vault. The vault
  is the one a resource id names, else `compromisedEntity` as a bare vault name (3-24 letters, digits
  and hyphens). An alert that is Key Vault only by its text (a Resource Manager alert about key
  vaults, a VM alert whose description mentions one) is listed, but its `compromisedEntity` is its
  vault only when that is a vault of the run or the baseline; otherwise it has no vault and is linked
  to no session (the page says "not linked"). The subscription and resource group come from the vault's
  resource id, else from the alert's own resource id when it has them (the Activity Log schema's
  Security sample has no resource group), else `subscriptionId` and `resourceGroupName`. The alert's `location` is Defender's, never shown as the vault's region.
  Every record of one alert is one entry with the newest status, keyed by its alert id alone
  (`systemAlertId`, else the last segment of an `.../alerts/<id>` resource id, else `operationId` or
  `correlationId`, which Microsoft documents as the alert id). Alerts-schemas documents only the
  Activate record (status `Active`); a dismissal is reported as a
  `Microsoft.Security/locations/alerts/dismiss/action` record that names only the alert id
  **[unverified: community reports]**, so a dismiss or resolve record whose alert id matches a Key
  Vault alert (read before or after it) sets that alert's status (a dismiss or resolve record is only
  ever a status, even when it carries the alert's properties; the ids of alerts not read yet are kept
  up to 5,000, the oldest dropped first), and continuous export's later
  records of an alert (`Status` `Resolved`, `Dismissed`) do the same. The block lists them (`defender`), each
  vault row and drawer shows its own, and a session gets them as `kv_defender` (the session panel's
  Key Vault section says why) when it overlaps the alert's time (two hours either side) and either
  its principal is one the alert names or it made Key Vault requests to the alert's vault from an
  address the alert names. A session that only shares the address (NAT, a shared egress) is not
  linked, nor is any session to a dismissed alert. Microsoft documents that a Key Vault alert names
  the caller's object id and user principal name or IP address
  ([Defender for Key Vault](https://learn.microsoft.com/azure/defender-for-cloud/defender-for-key-vault-introduction)),
  not the keys: the addresses (IPv4 and IPv6) and principals are read by key name from the alert's
  properties and `extendedProperties` **[unverified]** (`Client IP address`, `Client principal
  name`, `Object ID` ...), and from its entities in the documented entity shapes (`ip` with
  `Address`; `account` with `Name` + `UPNSuffix` and `AadUserId`; `$ref` back-references resolved:
  [entities reference](https://learn.microsoft.com/azure/sentinel/entities-reference)).
* **Service Health and Resource Health** (`ServiceHealth`: `properties.service` or
  `impactedServices` naming Key Vault, with its regions **[unverified]** shape; `ResourceHealth` of a
  vault: `currentHealthStatus`, `previousHealthStatus`). Only an outage counts: a Service Health
  `incidentType` (or `eventType`) `Incident` or `ServiceIssue` until its `Resolved` (Mitigated,
  RCA) record of the same `trackingId` or its `impactMitigationTime`; `Maintenance` only with its
  impact window; advisories (`ActionRequired`, `Informational`, `Security`) never. A Resource Health
  window runs from an `Unavailable` or `Degraded` record of the vault to its next `Available` one.
  The outage explains a silence when it covers the gap (it starts no later than an hour, or a
  quarter of the gap, after the vault's last request, and lasts until an hour, or a quarter of the
  gap, before the end) in that vault, or in the vault's region (and subscription). A severity-2
  `kv_silence` finding is then downgraded to 1 and names the event. A severity-3 one (callers still
  signing in, or a diagnostic-settings change) keeps its severity and names the event as context
  (`health_context`) only. An incident about latency or performance only, one that does not cover
  the gap, or one in a region when the vault's region is unknown is named in the text, not used. A
  vault's region comes from its own records: a vault definition's `location` first, else the first
  Administrative or Resource Health `location` other than `global` (never a Defender alert's or a
  policy evaluation's). `kv_logging_disabled` is a recorded change and is never downgraded.
* **Azure Policy** (`Policy`, a vault's `complianceState` `NonCompliant`, or an `audit` / `deny`
  evaluation **[unverified]** that it means non-compliance; `policyDefinitionName` or the
  `policies` JSON string **[unverified]**): listed in the block (`policy`) and on the vault; a
  definition about soft delete, purge or deletion protection (by its name or display name, or the
  built-in definition id **[unverified]**; never by the assignment's name) is the run finding
  `kv_policy_recovery` (severity 1, KV-026). Compliant results are counted, not kept.

**On the page.** The **Key Vault** tab (after Campaigns) has tiles (vaults, principals, reads,
lists, crypto, denied, firewall-denied, unauthenticated, destructive, configuration changes, silent
vaults), the run findings, the vaults (flags: silent, logging disabled or changed, new) with a
drawer per vault (callers, object coverage with critical flags, requests per hour by class,
Activity Log changes, sessions; its Defender alerts, Azure Policy results and health events), the
Microsoft Defender alerts (with the sessions they name), the Azure Policy findings and the Azure
health events (each explained silence named), an *Azure context* vault filter, the principals
(distinct objects against their normal breadth, Key Vault signals, worst verdict), the Activity Log
changes, unauthenticated probing and the catalogue coverage. A report from before the context has
none of these fields and renders without them. A run without Key Vault records says what to collect; a baseline without Key
Vault history says to rebuild it (in the tab and in every session panel). The session panel has a Key Vault section (after CISA), Anomalies
a Key Vault filter and a `KV … req` line under the top signal, the identity graph a *Show: vaults*
toggle and a *Key Vault activity* preset (on runs with Key Vault records; a vault drawer's *Show in
graph* filters on that vault exactly), the Threat IPs drawer the Key Vault calls from the IP
(outcomes, distinct secrets read, the malicious-reads flag) and the tab a card of the Key Vault
callers without a row (`kv_only`), the campaign detail its members' Key Vault activity, and the
search box finds vaults and objects by name (and the vaults an address called).

**Upgrading.** A baseline built before Key Vault support (or without the Key Vault records) has
no Key Vault history. Until it is rebuilt: novelty and silence are suppressed; Key Vault stays out
of the session vectors (no `kv:` or `kv_*` signal tokens, so a workload's Key Vault polling does
not make every one of its sessions an outlier); pace signals that compare with the identity's
own history (`kv_bulk_read`, `kv_enum_then_read`, `kv_cross_vault`, `kv_delete_burst`) are capped
at severity 2; and the sessions and the run say "the baseline has no Key Vault history: rebuild
it". What needs no history (logging turned off, grants, denied then success, purges) still
fires. `detect --learn` does not turn Key Vault history on: it adds the run's Key Vault profiles,
but vectors and novelty stay off until `entraprint baseline` (the `kv_vectors` flag in
profiles.json). Rebuild the baseline with the Key Vault records to get all of it.

On the demo tenant the planted Key Vault attacks are: Jane's stolen token listing and reading 25
secrets in four minutes; a web app's managed identity reading a vault it never used; an access
policy granted to a new service principal that reads secrets ten minutes later; an automation
account turning logging off, deleting six secrets and trying to purge one (and the vault whose
logging it turned off falls silent); a sync account refused six times and then let in; a developer
reading the production database password; a key manager signing 60 times; 40 unauthenticated
requests to three vaults; and a low-and-slow reader. The routine workloads around them (polling,
rotation, a deployment pipeline's list-and-read burst, code signing with app-id-only claims) are
not flagged. The context: Defender raises "Access from a suspicious IP address to a key vault" (an
Activity Log record in Microsoft's documented shape) on kv-finance during
Jane's harvest (shown on the vault and her session, her verdict unchanged); kv-reports falls silent
while Resource Health reports it unavailable (a low finding naming the event, not a raised one);
Azure Policy reports kv-dev without deletion protection (`kv_policy_recovery`) and kv-deploy with
public network access; a Key Vault incident in another region explains nothing.

**In the other features.** Key Vault feeds the rest of the engine; DESIGN.md, "How the features
use Key Vault", has the details. A session without Key Vault events keeps its scores, signals,
patterns, class and archetype; only its campaign can grow, when Key Vault evidence links it to
more sessions.

* **Known patterns:** 14 `kv_` patterns. The attack ones are secret harvesting, an identity in a
  new vault, a grant then its use, logging disabled then destruction, permission probing,
  low-and-slow, signing-key abuse, secret tampering, backup exfiltration and others. The benign ones
  are a workload reading its own secrets, a rotation job, a deployment pipeline's burst and
  infrastructure as code. On the demo tenant, Jane's harvest matches `kv_secret_harvest` and the
  release pipeline matches `kv_pipeline_burst`, which is not an anomaly.
* **Campaigns:** Key Vault steps join the kill chain. Unusual secret reads go to credential access
  (T1555.006), with the vault and the number of objects. Logging turned off goes to defense evasion
  (T1562.008), one line per vault, and deletes and purges (of objects or of a whole vault, from the
  Activity Log too) go to impact (T1485, T1490). Grants go to persistence or
  privilege escalation, and signing goes to defense evasion (T1553.002). A grant and its use form
  one campaign. A later Key Vault-only session of a compromised identity joins that identity's
  campaign.
* **Classification:** successful Key Vault secret reads, writes, deletes and changes after a sign-in
  (or on a cached token) are "succeeded and acted"; a refused delete or write is no action. Refusals only mean blocked. Automation that matches a benign
  Key Vault pattern is "automation".
* **Threat IPs:** each IP's Key Vault requests (by class, refused, firewall, unauthenticated,
  throttled). Successful secret reads from that IP in likely-malicious sessions are flagged:
  rotate those secrets. Key Vault IPs without a row (no sign-in, or a row beyond `ips_top`) are
  listed apart, malicious reads first.
* **Search:** the vault and object names (or their `h:` hashes; `entraprint kv hash NAME`) find
  the sessions.
* **Export:** the Report JSON keeps every Key Vault block. The CSV adds `kv_ops`, `kv_vaults`,
  `kv_distinct_objects` and `kv_signals`.
* **The analyst's prompt:** it includes the session's Key Vault evidence.

Coverage of the 31 behaviours of [the Key Vault catalogue](docs/Azure-Key-Vault-Attacks-Behaviours-Patterns.md)
(also in [docs/CATALOGUE.md](docs/CATALOGUE.md)):

| ID | Behaviour | Priority | Covered | By |
|---|---|---|---|---|
| KV-001 | Stolen credentials used to access a vault | Critical | yes | `kv_from_new_ip`, `kv_new_vault`, `kv_new_object` |
| KV-002 | Compromised managed identity | Critical | yes | `kv_new_vault`, `kv_new_object`, `kv_from_new_ip` |
| KV-003 | Secret enumeration | High | yes | `kv_enum_then_read`, `kv_cross_vault` |
| KV-004 | Bulk secret extraction | Critical | yes | `kv_bulk_read` |
| KV-005 | Targeted credential theft | Critical | yes | `kv_first_critical` |
| KV-006 | Low-and-slow extraction | High | yes | `kv_coverage_growth` |
| KV-007 | Cross-vault discovery and extraction | High | yes | `kv_cross_vault` |
| KV-008 | Access probing / permission discovery | High | yes | `kv_denied_then_success`, `kv_access_probing`, unauthenticated probing (block) |
| KV-009 | Network restriction probing | Medium-High | yes | `kv_firewall_denied` |
| KV-010 | Privilege escalation through Azure RBAC | Critical | yes | `kv_access_grant`, `kv_grant_then_use` |
| KV-011 | Abuse of vault access policies | Critical | yes | `kv_access_grant`, `kv_grant_then_use` |
| KV-012 | Access-control model changed | Critical | partly | `kv_rbac_model_change` |
| KV-013 | Public exposure / network controls weakened | High | partly | `kv_network_weakened` |
| KV-014 | Unauthorised private endpoint changes | High | partly | `kv_private_endpoint_change` |
| KV-015 | Logging disabled or redirected | Critical | yes | `kv_logging_disabled`, vault silence (block) |
| KV-016 | Secret tampering / credential substitution | Critical | partly | `kv_tamper` |
| KV-017 | Secret availability disrupted | High | partly | `kv_delete_burst`, `kv_tamper` |
| KV-018 | Cryptographic key misuse | Critical | yes | `kv_crypto_unusual` |
| KV-019 | Signing service abuse | Critical | partly | `kv_crypto_unusual` |
| KV-020 | Key replacement or tampering | Critical | yes | `kv_tamper` |
| KV-021 | Backup / restore abuse | High | yes | `kv_backup` |
| KV-022 | Certificate or private-key theft | Critical | partly | `kv_cert_key_read` |
| KV-023 | Certificate substitution | High | yes | `kv_tamper` |
| KV-024 | Destructive deletion | Critical | yes | `kv_delete_burst` |
| KV-025 | Permanent destruction / purge attempts | Critical | yes | `kv_purge` |
| KV-026 | Recovery-control changes | High | partly | `kv_recover_ctrl`, `kv_policy_recovery` (block: Azure Policy) |
| KV-027 | Persistence through identity credentials | Critical | yes | `changed_then_used`, `novel_credential` |
| KV-028 | New identity granted vault access | Critical | yes | `kv_access_grant`, `kv_grant_then_use`, `new_identity` |
| KV-029 | Secret used for lateral movement | Critical | no | needs the destinations' authentication logs |
| KV-030 | Request flooding / resource exhaustion | High | partly | `kv_flood` |
| KV-031 | Automation or tooling changes | Medium-High | yes | `kv_new_client`, `kv_enum_then_read`, name probing (block) |

Not covered without other sources: a secret's use after the read (KV-029: the destinations'
authentication logs), application failures after a change (application telemetry), latency and
service-side metrics (Azure Monitor metrics), certificate exportability, criticality and approved
callers beyond `kv_critical` / `kv_approved` (an inventory), effective permissions after an
access-model change (configuration snapshots), and Microsoft Defender for Key Vault alerts that
reach only Defender XDR or Sentinel (those in the Activity Log's Security category and from
Defender for Cloud continuous export to the event hub are read, as context).

#### Key Vault in Splunk

**Getting the records into Splunk.** The diagnostic settings above stream to an event hub; the
Splunk Add-on for Microsoft Cloud Services indexes them with an *Azure Event Hub* input
(sourcetype `mscs:azure:eventhub`, one record per event, as for the Entra ID logs):

1. On each vault, or with the Azure Policy assignment above: category `AuditEvent` (or the
   `audit` group) to the event hub. On each subscription, Activity Log export: category
   `Administrative` to an event hub. Using the Entra ID event hub keeps one input; a separate hub
   (or a consumer group of its own) keeps a noisy Activity Log from delaying sign-ins.
2. One add-on input per event hub. With a separate input you can send Key Vault and Activity Log
   records to their own index (say `azure_kv`) with their own retention; Activity Log volume from
   busy subscriptions is mostly not Key Vault and is cheap to keep short.
3. Point the app's `entraprint_kv` macro there (*Settings > Advanced search > Search macros*), or
   build the app with `entraprint splunk-app --kv-index azure_kv [--kv-sourcetype ...]` (and the
   plain searches with `entraprint spl --kv-index ...`). By default it is the `entraprint_base`
   index and sourcetype.

**Collection stays cheap.** `entraprint_kv` is `index=... sourcetype=... (((AuditEvent OR
Administrative) (keyvault OR roleassignments)) OR ((Policy OR ResourceHealth) keyvault) OR
((Security OR SystemAlertId) (keyvault OR keyvaults OR azurekeyvault OR KV_* OR "key vault" OR
"key vaults" OR "vault.azure.net" OR "managedhsm.azure.net")) OR (Security alerts (dismiss OR
resolve)) OR (ServiceHealth ("Key Vault" OR "key vaults" OR keyvault OR keyvaults)))`: raw terms that the index's lexicon answers before a
record is read (`keyvault` is a segment of `MICROSOFT.KEYVAULT` in every Key Vault resource id and
operation; a Defender alert's Activity Log record has the alert as its resource and names the vault
only by name, so it is selected by "Key Vault" in its `attackedResourceType` or "key vault" in its
display name, or by a `KV_` alert type or a vault URL where it has one; a dismiss or resolve record
names only the alert id, so every one is selected; a continuous-export alert has no category and is
selected by its `SystemAlertId` key with the same terms; `roleassignments` keeps role assignments
made at a parent scope, which may hold a Key Vault role; a Service Health event names the service
"Key Vault" or KeyVault). The Splunk Add-on for Microsoft Cloud Services may give Defender alerts
from the event hub the sourcetype `mscs:azure:security:alert` (its index-time rules are not
documented, so this is **[unverified]**): if yours does, give `--kv-sourcetype` both, comma
separated (`mscs:azure:eventhub,mscs:azure:security:alert` makes `sourcetype IN (...)`), or edit the
macro. Each
context category is ANDed with its own term, so a busy subscription's other Security, Policy and
health records are not read. Other Activity Log records are not read by the Key Vault alerts, and
the alerts never read the context records. The engine
(`entraprintbaseline`, `entraprintdetect`, `entraprintcollect`, `entraprintipscan` and the page's
Search Splunk) reads `entraprint_data` = `` (`entraprint_base`) OR (`entraprint_kv`) ``. Note that
`entraprint_base` is the index and sourcetype only: with Key Vault and the Activity Log in the
Entra ID index and sourcetype, it already returns those records, so `entraprint_data` reads the same
records as before and the raw terms help the alerts, not the engine's searches. With Key Vault in
an index of its own, `entraprint_data` adds that index's Key Vault records through the raw terms.
The engine keeps only Key Vault relevant Activity Log records and counts the rest, and keeps at
most `kv_max_events` (200,000) Key Vault requests per run, about 1 KB each once parsed: the rest
are counted (`kv_dropped`) with a warning, so shorten the time range of a busy tenant's baseline.
The progress lines (search.log, the page) and `entraprintcollect`'s row and summary show the Key
Vault requests and Activity Log changes kept (`kv_events`, `kv_changes`, `kv_vaults`,
`kv_dropped`).

**Turning it off.** Run `| entraprintstate action=set kv=f`: the baseline's commands
(`entraprintdetect`, `entraprintipscan`, `entraprintcollect` and the page's Build) then skip Key
Vault records without parsing them (counted as `kv_skipped_off`), and a rebuild with the page's
Build keeps the setting; `kv=t` turns it back on. With Key Vault in an index of its own, also set
`entraprint_data` to `` `entraprint_base` `` so the search does not return those records at all;
with everything in one index and sourcetype that edit changes nothing (`entraprint_base` already
returns them), and `kv=f` is the off switch.

**The searches.** `entraprint spl` and the app add a search for each Key Vault behaviour that SPL
can express (28 of the 31; KV-017, KV-027 and KV-029 need what Splunk alone does not have, and
[docs/CATALOGUE.md](docs/CATALOGUE.md) says why), as scheduled alerts shipped disabled like the
others, with severities up to critical (`alert.severity` 6). They read the same fields as the
engine: the caller's claims (long and short claim names, `claim` or `claims`), the vault from the
resource id, the object from the request URI, the outcome from the status code and the firewall
messages, and for Activity Log changes the request body of the `Start` record (its shape is
[unverified] on real tenants, as for the engine). Thresholds are the engine's (`kv_bulk_distinct`,
`kv_bulk_window`, `kv_enum_reads`, `kv_denied_min`, `kv_cross_vaults`, `kv_delete_min`,
`kv_grant_window`, `kv_throttle_min`, `kv_unauth_min`, ...), written into the search when it is
generated, as are `kv_critical` (as one case-insensitive regex) and `kv_approved`, quoted and
escaped. Searches that judge "new" look back 30 days (8 for grant-then-use); the others look at the
last 80 minutes and report what reached the threshold in the last hour. See
[splunk/DETECTIONS.md](splunk/DETECTIONS.md) for each search, its false positives and triage.
They have not yet been run on a real tenant's records, nor in Splunk: `splunk/docker/test_app.py
--demo` has checks that KV-001, KV-004, KV-008, KV-011, KV-015, KV-024 and KV-025 find what the demo
tenant planted (and that KV-001 reports no routine workload), but those checks have not been run
yet. Config transitions (KV-012, KV-013, KV-026) are reported against the vault's previous write
in the search's look-back only: a vault's first logged write there is not reported.

### Azure Storage

Entraprint reads Azure Storage activity the way it reads Key Vault: a storage request made with an
Entra identity (OAuth, `identity.requester` object id, UPN or app id) is activity of that identity
and starts or extends its session under the same idle-gap rules, resolved with the Key Vault
resolution order and the shared app id map. A request without an identity is activity of its
**credential**: `stcred:<account>:<type>:<hash8>` (type `accountkey`, `sas`, `delegationsas`,
`kerberos`, `localuser`; `hash8` the first 8 hex characters of the signing key's hash in
`identity.tokenHash`: the account key, or the key a service or account SAS is signed with, so every
SAS minted with key1 is one credential however many are issued, each SAS signature being counted as
its attribute; a user delegation SAS is keyed by its delegating principal, `skoid`; else a hash of
account, type and client family), shown as "Account key 7c1e4a9b on stbackup01", "SAS 5a5a3c3c on
stdatalake01". A credential the baseline never saw (a rotated key) is judged with its client
family's pace and addresses (account, type and client). Anonymous requests are one caller per
account, `stanon:<account>` ("Anonymous access to stappdata01"): an anonymous caller has no
identity, and the question is who reads this account anonymously (the sources hunting for blobs are
tracked per IP inside it). Credential and anonymous callers have their own sessions (kinds `cred`
and `anon`) and baselines. Microsoft internal callers (object replication, Defender's malware
scanner, trusted Azure services: `st_internal_agents`) are counted per account, never judged. The
user agent is the client's choice, so a user agent pattern alone exempts nothing: it also needs an
Entra identity acting for an Azure resource (`identity.delegatedResource`), a private source
address, or an OAuth request with no requester at all (object replication logs its reads that way
from public Azure addresses; a client cannot send an OAuth request whose token names no principal);
`rp:` patterns match the delegated resource's provider and `app:` an Entra app id. A key, SAS or
anonymous request, or an OAuth one naming a principal, is always judged.

Storage logs are 10 to 1000 times the sign-in volume, so the records are never kept: each request
is folded as it is read into a 5-minute bucket per caller (counters, bytes, distinct objects,
containers, addresses, clients). Distinct objects are exact while the run's budget of 400,000 object
hashes lasts; past it every set keeps the same 1-in-2^n sample of objects (so a read set and a write
set still intersect: read-then-overwrite survives the volume) and an estimate of its size, and the
run says so (`st_exact_budget_exhausted`). Addresses, networks, containers and clients past their
per-bucket caps are kept by smallest hash, so the aggregate does not depend on the order of the
records (Splunk returns the newest first), and with the baseline loaded (`detect`) every address
the baseline never saw is kept on top, so a new network cannot hide behind a workload spread over
many addresses. Memory stays bounded whatever the volume (500,000 records, a SAS minted per request,
in under 256 MiB in the tests). `st_max_buckets` (40,000) and `st_max_events` cap a run. Past
`st_max_buckets` nothing is dropped first come, first served: the callers holding the most buckets
get wider ones (10, 20, 40 ... minutes, up to about 21 h), a level at a time, until the run fits,
so 300 callers active all day, or a 30-day baseline, keep every request (tests), bursty callers keep
their 5-minute buckets, and the levels depend on the records, not their order. A widened caller's
bursts are measured over its wider buckets (the run's `st_widened_callers` and
`st_bucket_level_max` say how far). Only when every caller holds a single bucket (tens of thousands
of distinct callers) is a new caller's request dropped, counted (`st_dropped_buckets`) and noted on
the run. **Bounded memory, measured:** about 6 KB a bucket folded, about 16 KB with the sessions
built from them (`Records.aggs`), and about 60 KB a session through detection (as for any session):
at the cap with 40,000 single-bucket callers that is about 650 MB before detection and about 2.5 GB
with it (tests check the cost per bucket with the cap filled); lower `st_max_buckets` on a small
search head. Event Hub redeliveries are dropped by request id.

Sessions without storage events are fingerprinted and judged as before (tests pin it: the same
fingerprint, signals, vector, types and verdict, the same Key Vault block, and the same nearest
baseline session and score, except that a score against a baseline session mixing sign-ins and
storage events can drift by a few hundredths). Storage tokens are in the vectors of storage sessions only; a session without
them compares with the baseline rows' storage part discounted (`str`, as Key Vault's `kvr`) and
never with a storage-only baseline session (one with no sign-in, audit or Key Vault event), which
did not exist before. The auto-tuned outlier threshold is computed over the whole baseline, storage
sessions included, so it can move slightly when storage records are added. With a baseline built before Storage
support, storage novelty (new account, container, network, anonymous access) is suppressed, pace is
capped at 2 (the critical pace rows, bulk read, mass deletion and overwrite, keep their starting
thresholds rather than the doubled ones of a caller still learning) and each storage session says
"the baseline has no Azure Storage history: rebuild it with the Storage records".

**What to collect.** Send these to the event hub entraprint reads (or the same Splunk index):

1. **Storage resource logs.** On each storage account, for each service you use (blob, file, queue,
   table): *Diagnostic settings > Add diagnostic setting*, tick `StorageRead`, `StorageWrite` and
   `StorageDelete` and *Stream to an event hub* (Azure Policy has built-ins that deploy these per
   service). `st_categories` and `st_services` limit what is read.
2. **The Azure Activity Log** (`Administrative`, as for Key Vault): listKeys, key regeneration,
   SAS issued through ARM, account and service settings (public access, Shared Key, network rules,
   TLS, SFTP and local users, soft delete, versioning, immutability, lifecycle, object replication,
   encryption), container access, diagnostic settings and role assignments with a storage role.
   Tick `Security` for **Defender for Storage** alerts, and route the malware scanning results
   (Event Grid `Microsoft.Security.MalwareScanningResult`) to the event hub too: both are context
   in the run's Storage block and on the sessions they name, never a verdict.

`entraprint consume` keeps the storage categories and the storage relevant Activity Log and context
records (`--no-storage` drops them). `baseline` and `detect` read them from the same files and print
an "Azure Storage" summary; `--no-storage` (Config `st` false) skips them unparsed.
`entraprint st ops` lists the operation classes; `entraprint st hash NAME` prints the hash kept for a
name with `st_hash_names`.

**Signals** (`st_*`, each with its ATT&CK technique and the catalogue ids ST-001..ST-040 of
[docs/Azure-Storage-Attacks-Behaviours-Patterns.md](docs/Azure-Storage-Attacks-Behaviours-Patterns.md);
the coverage table is in [docs/CATALOGUE.md](docs/CATALOGUE.md)):

* volume and breadth against the caller's own history: `st_bulk_read` (objects, bytes or containers
  in `st_bulk_window`), `st_enum` / `st_enum_then_read`, `st_cross_account`, `st_coverage_growth`
  (low and slow over 24 h), `st_copy_external` (server-side copies to an account outside the run
  and the baseline; a burst of copies out whose destination the record does not name, severity 2,
  its objects counted as reads), `st_delete_burst` (objects, containers deleted from, or whole
  containers / shares deleted), `st_snapshot_delete`, `st_overwrite_burst` (read then rewritten in
  place, or read, written under a new name and deleted: ransomware; also a mass SetBlobTier),
  `st_denied_then_success`, `st_flood`;
* credentials: `st_cred_new_network` (a key or SAS from a network new for it and for the account),
  `st_cred_spread`, `st_new_sas` (a credential that always used one SAS presents another),
  `st_new_client` (AzCopy, Storage Explorer, rclone, scripts), `st_new_account`,
  `st_new_container`; linked across sessions: `st_key_listed_then_used` (listKeys, then the account
  key, or a SAS signed with it, from an address new for it and not the lister's own within
  `st_listkeys_window`, on both sessions), `st_cred_spread` over 24 h across a key's or SAS's
  sessions, `st_grant_then_use`,
  `st_public_then_read`, `st_sftp_local_user` (a local user created, then used);
* anonymous access: `st_anonymous` (anonymous reads of an account with none in the baseline),
  `st_blob_hunting` (many guessed paths, mostly 404);
* configuration (Activity Log): `st_list_keys`, `st_regenerate_key`, `st_sas_issued`,
  `st_public_access`, `st_shared_key_enabled`, `st_network_weakened`, `st_protection_removed`,
  `st_lifecycle_delete`, `st_replication`, `st_encryption_change`, `st_logging_disabled`,
  `st_account_deleted`, `st_access_grant`, `st_failover`, `st_change_denied`, and on the data plane
  `st_executable_upload`, `st_static_website`. A configuration signal fires on a **change** to the
  weaker value: each field is compared with its value before (the baseline's last known
  configuration of the account, then the run's earlier changes), so a template re-applied every day,
  or a tags-only write whose record carries the whole resource in its response body, says nothing; a
  weak value whose earlier value is unknown is at most severity 2 (1 for a response body).
  `st_public_accounts` (accounts meant to be public) and `st_iac_callers` (deployment pipelines) lower
  those signals to severity 1. Logging (`st_logging_disabled`) is judged per storage category: a
  setting that stops exporting StorageRead is critical (it hides a bulk download), StorageWrite or
  StorageDelete high, and logs sent to another destination high (the audit and allLogs category
  groups hold all three). Lifecycle rules: an account-wide base-blob delete rule at 0-1 days is
  critical, any delete rule written by a caller that never wrote one (or an account-wide one) high,
  the usual caller's prefix and snapshot rules medium, the same policy written again nothing. One
  data protection control removed is high; two, or a deletion or overwrite after it in the session,
  critical. Each signal names its own catalogue rows (a key or SAS from a new network is ST-034,
  and ST-006 for a SAS; ST-002 needs the listKeys before it).

A severity-3 storage signal makes the session a `STORAGE` anomaly (as `KEYVAULT`). Thresholds come
from the catalogue and are in `Config` (`st_bulk_objects` 200, `st_bulk_bytes` 1 GB,
`st_bulk_window` 15 min, `st_bulk_factor` 5, `st_delete_min` 100, `st_overwrite_min` 50,
`st_copy_min` 50, `st_denied_min` 10, `st_hunt_paths` 10, `st_silence_gap` 3 h ...); a caller or
credential new to an account, or reading from a network new for it, uses the first-seen thresholds
(`st_bulk_new_objects` 50, `st_bulk_new_bytes` 100 MB) once the baseline is past its warm-up. Burst
windows are exactly their length, counted in whole 5-minute buckets (a burst straddling a bucket
boundary is seen in part); `st_critical`
names critical accounts or containers (globs, or `re:` regexes), `st_hash_names` keeps container
and blob names as hashes.

**The Storage block** (`report["blocks"]["storage"]`, also in `detect --ui-report` and the demo):
per account its subscription and resource group, services, callers by authentication type,
operations by class and outcome, bytes, anomalous sessions, internal traffic, Activity Log changes,
public-access and Shared Key flags, Defender alerts and malware results, and **silence** (an
account the baseline saw busy with no request for `st_silence_gap` at the end of the run, or none
in the whole run: telemetry loss, ST-027; judged only when the run's storage records span at least
`st_silence_gap`, and not for an account whose services or categories the configuration leaves
out); per
principal or credential what it did and its worst verdict; the changes of the run with their
session; anonymous access per account; findings (`st_silence`, `st_logging_disabled`,
`st_public_access`, `st_shared_key_enabled`, `st_defender_alert`, `st_malware`); the catalogue
coverage with hits; what the block cannot see; the parse counters and the caps. Each storage
session's row carries a compact `storage` entry, and `st_defender` when a Defender alert or a
malware result names it.

The demo tenant (`synth_st.py`) has four accounts with routine workloads that are not flagged
(a web app's managed identity, nightly backups with an account key, an analytics service, a
partner's SAS, a public CDN container) and planted attacks: Jane's stolen token enumerating and bulk
reading; a leaked partner SAS used from a new network; listKeys then the key used from a new
place; ransomware (logging off, soft delete off, snapshots deleted, mass overwrite and delete); an
account opened to public access then read anonymously; a server-side copy to an unknown account;
an object replication policy to an outside account; SFTP enabled and a new local user used; low
and slow reading with denials then success; blob hunting; a malicious upload (malware scanning)
and a Defender for Storage alert.

**In the features** (release 0.8.0; DESIGN.md, "How the features use storage"). Storage sessions are
matched against 18 storage patterns (62 in the library): exfiltration after a risky sign-in, a leaked SAS bulk download,
account keys listed then used, cloud ransomware, mass deletion, defences weakened, public exposure then anonymous
reads, blob hunting, permission probing, transfer to an external account, an SFTP backdoor, a grant
then its use, low and slow; and the benign ones -- a workload reading its own blobs, a backup job,
an analytics bulk read, a partner's SAS upload, a public CDN container. The classification says what
a session did in storage (acted, refused, destructive) and treats a key or SAS with nothing flagged
as automation. Campaigns link a credential used right after its keys were listed (or SFTP enabled)
to the identity that listed them, anonymous reads to whoever opened the account to public access, a
grantee to the grant; the kill chain shows reads (T1530) and copies out (T1537, marked as
Exfiltration) in the collection stage, deletes and overwrites in Impact, logging off in Defence
evasion, keys and SFTP in Persistence -- there is no separate exfiltration stage. Threat IPs shows
per IP its storage requests, operations, bytes read, anonymous and refused requests, callers and
what was read in likely-malicious sessions, and lists the addresses with storage requests but no
sign-in (a stolen key from an unknown host). Archetypes use the operation classes, accounts and
authentication type; the search box finds storage accounts, containers, the sample objects (only a
few per session: a search says when other objects were not indexed) and the hash of a key or SAS; the results CSV has `st_ops`, `st_accounts`, `st_objects`, `st_bytes_out`,
`st_signals`; the analyst's prompt carries the storage evidence. A session without storage events
is matched, classified and grouped exactly as before.

**On the page** (DESIGN.md, "Storage on the page"). The **Storage** tab (after Key Vault) has tiles
(accounts, principals, credentials, reads, bytes out, writes, deletes, denied, anonymous, config
changes, silent accounts; the principals, credentials, anonymous and silent tiles filter), the run
findings, the Defender for Storage alerts and malware scanning results (context: they never change a
verdict), the accounts table with its flags (public, Shared Key, recovery off, silent, logging
disabled, Defender, malware) and a drawer per account (callers by authentication type, containers,
an hourly timeline, changes, sessions), principals and credentials with their volume against the
baseline (the run's largest burst against the usual burst), Activity Log changes, anonymous access
and the catalogue coverage. Elsewhere: an Anomalies filter and row indicator, the session panel's
Storage section, the graph's account nodes (amber squares) and *Storage activity* preset, the
Threat IPs drawer's Storage requests from the IP (the engine's per-IP figures) and a card of the
Storage callers with no row in the table (a key, SAS or anonymous caller with no sign-in), a
campaign's Storage line, the IP scan, and the search box.

#### Storage in Splunk

**Getting the records into Splunk.** Storage diagnostic settings stream to an event hub like the
others; the Splunk Add-on for Microsoft Cloud Services indexes them with an *Azure Event Hub* input
(sourcetype `mscs:azure:eventhub`, one record per event):

1. On each storage account, a diagnostic setting per service you use (*blobServices*,
   *fileServices*, *queueServices*, *tableServices*): categories `StorageRead`, `StorageWrite` and
   `StorageDelete` to an event hub (Azure Policy's built-ins deploy them at scale). The subscription's
   Activity Log export (`Administrative`, and `Security`, `ServiceHealth`, `ResourceHealth`, `Policy`
   for the context) is the one Key Vault uses.
2. Storage logs are 10 to 1000 times the sign-in volume: give them an event hub, an add-on input
   (*Azure Event Hub*, the MSCS input) and an index of their own (say `azure_storage`) with its own
   retention, so they never delay sign-ins or crowd the Entra ID index.
3. Point the app's `entraprint_storage` macro there, or build the app with `entraprint splunk-app
   --st-index azure_storage [--st-sourcetype ...]` (and the plain searches with `entraprint spl
   --st-index ...`). By default it is the `entraprint_base` index and sourcetype.

**Collection stays cheap.** `entraprint_storage` is `index=... sourcetype=...` and raw terms: the
three resource-log categories by name; `Administrative` with `storageaccounts` (Microsoft.Storage
operations, and diagnostic settings, role assignments and locks on an account) or `roleassignments`
(a storage data role granted at a parent scope names no account); `Policy` or `ResourceHealth` with
`storageaccounts`; Defender for Storage alerts (`Security` or a continuous-export `SystemAlertId` with
`storage`, `storageaccount(s)`, `azurestorage`, `blobstorage` or "azure files"), every alert dismiss or
resolve record; `ServiceHealth` naming Storage; malware scanning results. A test runs the parser over
the supplied samples, Microsoft's documented shapes and the demo tenant and checks that every record
the engine keeps has the terms (`tests/test_spl_st.py`). The engine reads `entraprint_data` =
`` (`entraprint_base`) OR (`entraprint_kv`) OR (`entraprint_storage`) ``. Requests are judged per
credential: the requester for OAuth, else the credential (`stcred:<account>:<auth>:<first 8 hex of
the signing key's hash>` for an account key or a key-signed SAS, as the engine names them when the
record has `identity.tokenHash`; `stanon:<account>` for anonymous requests). Where the engine names a
credential by a hash Splunk cannot compute (a key without `tokenHash`, a user delegation SAS, an SFTP
local user, the client family), the searches use the readable value instead
(`stcred:<account>:accountkey:key1`, `stcred:<account>:sas:azure-storage`): the user's three sample
records have no `tokenHash`, so on such data the search rows do not join the engine's credential
entities by name. Microsoft internal callers
(`st_internal_agents`: object replication, Defender's malware scanner, Backup, Data Factory,
Purview ...) are left out by the engine's rule. The progress lines and `entraprintcollect`'s row and
summary show the Storage requests and changes kept (`st_requests`, `st_changes`, `st_dropped`; the
summary also `st_accounts`).

**Turning it off.** `| entraprintstate action=set st=f` makes the baseline's commands skip Storage
records unparsed (a rebuild with the page's Build keeps it; `st=t` turns it back on). To stop
searching them at all, set `entraprint_data` to `` (`entraprint_base` NOT (StorageRead OR StorageWrite
OR StorageDelete)) OR (`entraprint_kv`) `` (what `entraprint splunk-app --no-st-data` writes); the
Storage alerts keep reading `entraprint_storage`. `--no-storage` leaves the Storage searches out.

**The searches.** `entraprint spl` and the app add a search for each Storage behaviour SPL can
express (35 of the 40: ST-029 and ST-039 are the engine's alone, ST-036 to ST-038 are not
covered, and [docs/CATALOGUE.md](docs/CATALOGUE.md)'s Search column says why), as hourly alerts shipped
disabled, severities from the catalogue priorities. Thresholds are the engine's (`st_bulk_objects`,
`st_bulk_bytes`, `st_bulk_window`, `st_bulk_factor`, `st_bulk_new_objects`, `st_enum_lists`,
`st_enum_containers`, `st_delete_min`, `st_overwrite_min`, `st_denied_min`, `st_listkeys_window`,
`st_copy_min`, `st_public_window`, `st_hunt_paths`, `st_spread_ips`, `st_sas_networks`,
`st_coverage_factor`, `st_throttle_min`, ...), written into each search. Novelty looks back 30 days;
comparisons with a credential's usual volume (bulk read, mass deletion, low and slow) read 8 days of
the operation class. Storage logs are high volume, so every search that reads days of requests first
reduces them with `stats` on the indexers (one row per credential and 15-minute slot, per credential
and day, per key and address ...) and keeps only the last hour one row per event: the search head holds
the last hour, not the look-back, and the cost is the scan (a TUNE comment in each says how to move the
history into a summary index or lookup). Activity Log changes are read from the `Start` record's
request body and judged against the scope's previous logged value ([unverified], as for Key Vault); a
weakening the body sets with no earlier write in the look-back (shared key allowed, public network
access, firewall default Allow) is reported as "previous value not logged". ST-033 counts
authorization and firewall refusals per credential, as the engine does; ST-034 (new country, network or
client for a credential) uses Splunk's `iplocation` (ASN and Tor: add a lookup). Addresses are in the
parser's form (IPv6 compressed) and networks are /24 or /48. `tests/test_spl_st.py` runs every Storage
search with a small SPL interpreter (`tests/spl_mini.py`) over the demo tenant, hour by hour as the
scheduler would: what each reports must be exactly the planted scenarios (and what
`splunk/docker/test_app.py`'s `st_expected` says was planted), never the routine workloads; crafted
records set off each search the demo does not (with a negative just under its threshold each).
`test_app.py --demo` checks the same in Splunk, but has not been run with the Storage searches yet.

## Tests

```bash
pip install -e .[dev] && pytest -q
```

The tests parse the two supplied Event Hub samples, check that both are normal for the demo
tenant, run the full demo end to end, and test the Event Hub sink and consumer loop against a
fake client. Nothing in the suite talks to Azure.
