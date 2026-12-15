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

Each finding then gets a context-aware AI triage. See **[DESIGN.md](DESIGN.md)** for the full
design.

## Quick start

```bash
pip install -e .                    # numpy only; add [eventhub] for the consumer, [claude] for the Claude analyst
entraprint synth --out sample_data  # demo tenant: 10 normal days + 1 live day with 5 planted scenarios

entraprint baseline sample_data/baseline.jsonl --state state
entraprint tune --state state --apply           # optional: threshold from the baseline's own distribution
entraprint detect sample_data/live.jsonl --state state --report live.report.json
```

The demo files hold Event Hub message bodies (`{"records": [...]}`) in exactly the shape of the
two samples in [`tests/fixtures/`](tests/fixtures/), including a few redelivered messages.
Expected result (74 live sessions, no false positives):

```
[OUTLIER+CLUSTER] olivia.smith@contoso.com.au @2026-12-14 16:10:00Z  nn=0.5707 cluster=C1(8 identities)  risk=10/10 LIKELY_MALICIOUS
    - [novelty] Resources new for this identity: Windows Azure Active Directory
    - [novelty] First sign-in attempt from countries: US (failed attempts only)
    - [novelty] Networks new for this identity: AS20473 Vultr
    ...                                     (+7 more identities in the same password-spray cluster)
[OUTLIER] jane.citizen@contoso.com.au @2026-12-14 21:40:00Z  nn=0.5029  risk=10/10 LIKELY_MALICIOUS
    - [novelty] First sign-in from countries: NL
    - [novelty] Resources new for this identity: Azure Key Vault, Azure Resource Manager, Windows Azure Active Directory
    - [pace] Impossible travel: Sydney, AU (203.0.113.45) to Amsterdam, NL (192.0.2.77), 16643 km in 2 min ...
    - [novelty] Networks new for this identity: AS9009 M247
[OUTLIER] isla.johnson@contoso.com.au @2026-12-14 21:50:00Z  nn=0.5247  risk=10/10 LIKELY_MALICIOUS
    - [pace] Sign-in method cycling from 198.51.100.231: 3 methods tried (Mobile Apps and Desktop clients via ropc (refused), Exchange ActiveSync (refused), Mobile Apps and Desktop clients), then one succeeded
    - [structure] Client changed mid-session on a new IP (user-agent spoofing): 198.51.100.231: none/python-httpx -> Windows10/Edge
    - [novelty] Networks new for this identity: AS4804
[OUTLIER] svc-payroll-sync [sp:9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a] @2026-12-15 03:30:00Z  nn=0.5314  risk=10/10 LIKELY_MALICIOUS
    - [novelty] First sign-in from countries: US
    - [novelty] Resources new for this identity: Azure Key Vault, Azure Resource Manager
    - [novelty] Credential never used before by this identity: 8d7c6b5a-4f3e-4d2c-9b1a-0f9e8d7c6b5a
    - [novelty] Networks new for this identity: AS14061 DigitalOcean
[OUTLIER] ben.nguyen@contoso.com.au @2026-12-14 19:44:01Z  nn=0.7744  risk=6/10 SUSPICIOUS
    - [novelty] First sign-in from countries: NZ
    - [novelty] Networks new for this identity: AS9500
```

The five planted scenarios are:

* an adversary-in-the-middle session replay against Jane, from a hosting network with a
  scripted client;
* a ROPC password spray against 8 users, one of whose passwords was right (error 50076);
* a secret added to `svc-payroll-sync` and used to reach Key Vault and Azure Resource Manager;
* an autonomous AI attack agent (ARTEX-style) with Isla's password and stolen refresh token. It
  works through a residential proxy in her own city during her working day, and touches only
  apps she uses. It is caught by how it behaves: it switches sign-in methods after each refusal,
  and changes from `python-httpx` to a spoofed browser user agent. See DESIGN.md, section 5;
* a user who works a day from Auckland on his usual laptop. This is the benign case, and it
  scores lowest.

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
