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

It also follows attacks from **outside the tenant**: account-name enumeration, applications
registered in another tenant (consent phishing), and B2B guests. It also follows attacks on
**Conditional Access**: hunting for a policy gap after a refusal, sign-ins no policy evaluated,
compliance-bypass clients, MFA skipped from a trusted location, and report-only policies that
would have stopped a session.

Each finding then gets a context-aware AI triage. See **[DESIGN.md](DESIGN.md)** for the full
design.

## Quick start

```bash
pip install -e .                    # numpy only; add [eventhub] for the consumer, [claude] for the Claude analyst
entraprint synth --out sample_data  # demo tenant: 10 normal days + 1 live day with 11 planted scenarios

entraprint baseline sample_data/baseline.jsonl --state state
entraprint tune --state state --apply           # optional: threshold from the baseline's own distribution
entraprint detect sample_data/live.jsonl --state state --report live.report.json
```

The demo files hold Event Hub message bodies (`{"records": [...]}`) in exactly the shape of the
two samples in [`tests/fixtures/`](tests/fixtures/), including a few redelivered messages.
Expected result after `tune --apply` (82 live sessions, no false positives; signals trimmed):

```
[OUTLIER] Unknown account names from AS24940 [probe:AS24940] @2026-12-14 15:30:00Z  nn=0.2996  risk=10/10 LIKELY_MALICIOUS
    - [pace] Sign-in attempts for 34 account names that don't exist in the tenant (e.g. adam.lee@..., +31 more)
    - [novelty] User sign-ins from hosting/VPS networks: Hetzner
[OUTLIER+CLUSTER] zoe.ryan@contoso.com.au @2026-12-14 15:31:08Z  nn=0.4807 cluster=C1(6 identities)  risk=10/10 LIKELY_MALICIOUS
    - [novelty] First sign-in attempt from countries: DE (failed attempts only)
    ...                                     (+5 more real accounts the same agent found)
[OUTLIER+CLUSTER] olivia.smith@contoso.com.au @2026-12-14 16:10:00Z  nn=0.5402 cluster=C2(8 identities)  risk=10/10 LIKELY_MALICIOUS
    - [novelty] Networks new for this identity: AS20473 Vultr
    ...                                     (+7 more identities in the same password-spray cluster)
[OUTLIER] james.king@contoso.com.au @2026-12-14 21:25:00Z  nn=0.5784  risk=10/10 LIKELY_MALICIOUS
    - [structure] Got past Conditional Access by changing the sign-in: OfficeHome on Windows10/Edge refused, then Microsoft Intune Company Portal on Linux/Chrome got in from the same IP 198.51.100.244 (+2 more)
    - [structure] First sign-in to Microsoft Intune Company Portal from an unmanaged device (device-compliance bypass / device registration for a PRT)
[OUTLIER] jane.citizen@contoso.com.au @2026-12-14 21:40:00Z  nn=0.5405  risk=10/10 LIKELY_MALICIOUS
    - [pace] Impossible travel: Sydney, AU (203.0.113.45) to Amsterdam, NL (192.0.2.77), 16643 km in 2 min ...
[OUTLIER] isla.johnson@contoso.com.au @2026-12-14 21:50:00Z  nn=0.5292  risk=10/10 LIKELY_MALICIOUS
    - [pace] Sign-in method cycling from 198.51.100.231: 3 methods tried (...), then one succeeded
    - [structure] Client changed mid-session on a new IP (user-agent spoofing): 198.51.100.231: none/python-httpx -> Windows10/Edge
[OUTLIER] svc-payroll-sync [sp:9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a] @2026-12-15 03:30:00Z  nn=0.5314  risk=10/10 LIKELY_MALICIOUS
    - [novelty] Credential never used before by this identity: 8d7c6b5a-4f3e-4d2c-9b1a-0f9e8d7c6b5a
[OUTLIER] svc-monitoring [sp:2b3c4d5e-6f70-4812-9a3b-4c5d6e7f8091] @2026-12-15 05:00:01Z  nn=0.4813  risk=10/10 LIKELY_MALICIOUS
    - [structure] Got past Conditional Access by changing the sign-in: Microsoft Graph via clientSecret refused from 192.0.2.60, then Azure Key Vault via clientSecret got in from 20.70.14.9 (+3 more)
[OUTLIER] dan.kowalski@fabrikam-supplies.com @2026-12-15 12:30:00Z  nn=0.546  risk=10/10 LIKELY_MALICIOUS
    - [novelty] First sign-in from countries: FR
    - [novelty] Networks new for this identity: AS16276 OVH
[OUTLIER] sophie.davis@contoso.com.au @2026-12-14 15:30:00Z  nn=0.8003  risk=7/10 LIKELY_MALICIOUS
    - [structure] Signed in without any Conditional Access policy applying, which this identity never did before: ...
    - [structure] Password-only sign-in allowed because the IP is in a trusted location, from an IP this identity never used: 203.0.113.90
[OUTLIER] ben.nguyen@contoso.com.au @2026-12-14 19:48:53Z  nn=0.7575  risk=6/10 SUSPICIOUS
    - [novelty] First sign-in from countries: NZ
    - [structure] Report-only Conditional Access policies would have stopped this: CA040 - Block sign-ins outside Australia (report-only)
[OUTLIER] mia.martin@contoso.com.au @2026-12-14 21:35:00Z  nn=0.7848  risk=4/10 SUSPICIOUS
    - [novelty] Applications no other identity in the tenant has used: MeetingMind AI Notetaker
[OUTLIER] MeetingMind AI Notetaker [sp:0d9c8b7a-6f5e-4d4c-a3b2-c1d0e9f8a7b6] @2026-12-14 23:20:00Z  nn=0.4766  risk=4/10 SUSPICIOUS
    - [structure] First sign-in of an application registered in another tenant (a9b8c7d6-...), to Microsoft Graph, ...: a new consent?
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
  * an agent on a hosting network guessing 40 account names at machine speed. The 34 that
    don't exist become one `probe:` session for the network; the 6 real ones form a cluster;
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
* a user who works a day from Auckland on his usual laptop. This is a benign case, and it stays
  *suspicious* even though a report-only location policy also hits it.

The baseline also contains the ordinary versions of these: mistyped user names, a sanctioned
third-party app registered in its publisher's tenant, the supplier's guest working normally, and
Melbourne staff signing in without MFA at the trusted branch office.
None of them is flagged.

`detect` exits with status 2 when it finds anomalies, so scripts can act on the result.

## Connecting to Event Hub

1. **Stream the logs.** In the Entra admin center, open *Monitoring & health > Diagnostic
   settings > Add diagnostic setting*. Tick `SignInLogs`, `NonInteractiveUserSignInLogs`,
   `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs`, and choose *Stream to an event
   hub*. The user sign-in categories need Entra ID P1 or P2. Non-interactive logs are high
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
* `--analyst claude` runs the triage on Claude (`pip install -e .[claude]`, then `ant auth login`
  or set `ANTHROPIC_API_KEY`). This sends the fingerprints, which include UPNs, IPs and
  locations, to the API.
* `entraprint show LOGS --state state --entity jane.citizen@contoso.com.au` prints fingerprints.
* `entraprint graph LOGS --out g.cypher` exports a Neo4j graph:
  Identity → Session → Resource, and Session → IP.
* `entraprint export LOGS --out aggs.json` writes the session aggregates. `detect` and
  `baseline` accept that file in place of raw logs.

## Tests

```bash
pip install -e .[dev] && pytest -q
```

The tests parse the two supplied Event Hub samples, check that both are normal for the demo
tenant, run the full demo end to end, and test the Event Hub sink and consumer loop against a
fake client. Nothing in the suite talks to Azure.
