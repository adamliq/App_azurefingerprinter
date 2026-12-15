# AI-assisted / AI-driven external attacks on Entra ID / Microsoft 365 identities (2025-2026): campaign catalogue

Scope note: research ran to about 17 tool calls. Primary sources fetched in full: Microsoft ARTEX blog (Nov 25, 2026), GTIG "ARTEX and Friends" (Oct 30, 2026), FBI IC3 PSA I-120526-PSA (Dec 5, 2026), and Phoenix Security's ARTEX roundup (a secondary aggregator). Everything else is from search snippets and secondary coverage and is marked as such. Current date: December 2026.

## Q1. What have major vendors and governments reported about threat actors using AI against Entra/M365 identities in 2025-2026?

### Takeaway
2025 reporting is about AI as a force multiplier for phishing that harvests credentials (Microsoft SVG campaign, Lovable-hosted Tycoon pages, the MDDR click-rate figures, GTIG's APT42 report). In H2 2026 the picture changed: Microsoft, GTIG/Mandiant, CrowdStrike, FBI and CISA all documented agentic offensive frameworks, led by ARTEX, being used in real intrusions since August 2026. Microsoft and the FBI explicitly describe Entra/M365 identity techniques: password spray, service principal and app credential abuse, consent grants, and app self-assigning Global Admin.

### Cited Findings

**A. ARTEX agentic framework: multi-actor abuse (Aug-Dec 2026). Main Entra-relevant cluster.**
- What it is: an AI-driven pentest framework. A Go backend coordinates LLM agents (goals, planner, worker, reporter), with an embedded Next.js UI and PostgreSQL. Published July 2026 by GitHub user Autumn-27 with a Chinese-language UI. The original repo was removed in Oct 2026 but forks persist. ThreatBook claimed ownership in Nov 2026 and sells "ARTEX Pro". — [Microsoft Security Blog, Nov 25 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- Actors Microsoft ties to ARTEX use: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet (DPRK), Crystal Typhoon, Salt Typhoon (PRC). Linked Microsoft reports: Storm-0940 (Oct 21, 2026), Onyx/Pearl Sleet (Oct 29, 2026), Storm-3358 (Nov 6, 2026). — [Microsoft, Nov 25 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- **Storm-0940 password spray against M365:** "more than 151,000 failed sign-ins, peaking at 2,900 failures per minute". Privileged access came "less than three hours after initial targeting". In one case an AI agent went from searching GitHub for client secrets to reading Azure Key Vault data in five minutes. — [Microsoft, Nov 25 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- Secondary detail (not verified against a Microsoft primary): Oct 10-14, 2026; source IP 144.172.64[.]99; automated cross-tenant spray against 327 accounts across 8 organizations; >151,000 failed logons; reportedly no successful authentication in that campaign. Also reported: Microsoft links Storm-0940 to ARTEX and to a ConnectWise Cloud Backup supply-chain incident. — [AIWeekly](https://aiweekly.co/alerts/microsoft-ties-storm-0940-to-artex-driven-connectwise-hack); [SecNews.gr](https://www.secnews.gr/en/742559/storm-0940-artex-ai-connectwise-supply-chain/) (aggregators, lower quality)
- Background: Storm-0940 already did password spray in 2024, through the CovertNetwork-1658 / Quad7 compromised-router botnet. That spraying was low and slow and was not attributed to AI. — [Microsoft, Oct 31 2024](https://microsoft.com/en-us/security/blog/2024/10/31/chinese-threat-actor-storm-0940-uses-credentials-from-password-spray-attacks-from-a-covert-network) (background, pre-2025)
- Cloud identity techniques Microsoft documents under ARTEX:
  - M365 password spray
  - authentication with stolen application credentials, including a third-party app whose consent was reused to reach downstream tenants (T1199, trusted relationship)
  - adding credentials to applications
  - an application self-assigning the Global Administrator role
  - Microsoft Graph recon and permission mapping
  - manipulated OAuth callbacks and unsigned tokens
  - a compromised OAuth app running scripts on Azure VMs
  - IMDS access via XXE, and Kudu access

  On-prem/network techniques also appear: nmap, web shells, Kerberoasting, DCSync, and SSH/WinRM reuse. — [Microsoft, Nov 25 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- **GTIG/Mandiant UNC7228** (overlaps Microsoft Storm-0940; PRC-nexus; active since at least Aug 2026). Time from first compromised account to deep access was ~4 hours, and 15 minutes in one case. Other ARTEX users GTIG reports (none named): financially motivated data-theft extortion groups, suspected espionage operators, and "additional suspected PRC-nexus clusters". GTIG's observed behaviour centres on Azure SAS tokens, service principal secrets, Kudu creds, storage keys, AWS IAM, and on-prem AD (Kerberoasting, DCSync including cloud AD-sync credentials, AD CS). **The GTIG post does not describe Entra password spray, OAuth or M365 token abuse as observed behaviour. Entra ID appears only in its recommendations.** — [GTIG, "ARTEX and Friends", Oct 30 2026](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- Wiz (as summarized in secondary coverage) linked ARTEX-associated activity to attacks on IT/software vendors "through identity services and application interfaces, including Okta, Entra, Cognito and Microsoft 365 integrations". Not verified against Wiz primary. — [Neoteo summary](https://www.neoteo.com/en/google-and-mandiant-report-agentic-ai-tools-in-intrusions)
- **CrowdStrike:**
  - VAPOR PANDA (PRC-linked): 200+ organizations targeted in under two weeks from Oct 17, 2026.
  - Unattributed actor used ARTEX against at least 7 South Korean financial institutions (late Sept to early Oct 2026). IP 38.244.50[.]120 hosted the instance.
  - Planning agents used ~1.4 billion input tokens in one intrusion.

  All of this comes via Phoenix Security's secondary roundup, citing CrowdStrike/iTnews/Yonhap. — [Phoenix Security](https://phoenix.security/artex-agentic-offensive-frameworks-machine-speed-intrusions/) (aggregator)
- Zscaler, "Threat Actor Abuses Agentic AI Pentesting Framework to Target South Korean Financial Institutions" (Oct 14, 2026). Cited as footnote in the FBI PSA. — [FBI IC3 PSA I-120526-PSA](https://www.ic3.gov/PSA/2026/PSA261205)
- **FBI:**
  - TLP:CLEAR FLASH on ARTEX, Nov 13, 2026 (cited by Phoenix as FLASH-20261113-001).
  - PSA I-120526-PSA, Dec 5, 2026: activity since at least Oct 2026 against government, law enforcement, critical infrastructure, self-service portals, cloud and partner systems. No named groups.
  - Identity techniques listed in the PSA: password spraying and credential validation through proxies; ADFS probing and auth endpoint discovery; testing of Azure AD and Azure AD B2C authentication flows; Exchange/EWS auth testing; CSRF token harvesting and scripted logins (Playwright); service principal credential additions, consent grants, application-only activity; unusual certificate enrollment; non-human identity hijacking.
  - LLM gateway tooling named in the PSA: CLIProxyAPI, New API.

  — [FBI IC3 PSA261205](https://www.ic3.gov/PSA/2026/PSA261205)
- CISA uses the term "agentic offensive frameworks (AOFs)" and names ARTEX, Cairn, PentAGI, HexStrike, Cyber Strike AI (secondary summary). — [WebSearch summary of FBI/CISA coverage; e.g. TechJack Solutions](https://techjacksolutions.com/scc-intel/fbi-and-cisa-warn-agentic-ai-frameworks-are-accelerating-attacks-on-government-and-critical-infrastructure/) (secondary; CISA primary not opened)

**B. Microsoft: AI-obfuscated SVG credential phishing (Aug 2025).**
- Detected Aug 18, 2025.
  - Delivery: sent from a compromised small-business mailbox, self-addressed with targets in BCC. The attachment was an SVG disguised as a PDF ("23mb - PDF- 6 pages.svg").
  - AI involvement: the code was hidden in business-themed language, which Microsoft assessed as likely LLM-generated.
  - Intended outcome: redirect to a fake sign-in page for credential harvest, with session tracking and browser fingerprinting.
  - Scale: Microsoft called it "limited in scope and effectively blocked", targeting mostly US organizations.

  — [Microsoft Security Blog, Sept 24 2025](https://microsoft.com/en-us/security/blog/2025/09/24/ai-vs-ai-detecting-an-ai-obfuscated-phishing-campaign); [The Hacker News](https://thehackernews.com/2025/09/microsoft-flags-ai-driven-phishing-llm.html)

**C. Microsoft Digital Defense Report 2025 (FY25, Jul 2024 to Jun 2025).**
- AI-automated phishing emails got a 54% click-through rate vs ~12% for non-AI phishing ("450% increase in effectiveness"). Microsoft also says AI can make phishing up to 50x more profitable. — [Microsoft On the Issues, Oct 16 2025](https://blogs.microsoft.com/on-the-issues/2025/10/16/mddr-2025/); [The Register](https://www.theregister.com/2025/10/16/ai_makes_phishing_45x_more_effective); [Microsoft EMEA](https://news.microsoft.com/source/emea/2025/11/ai-agents-deepfakes-and-digital-twinning-microsofts-latest-threat-report-puts-africa-on-high-alert)
- Identity attacks rose 32% in H1 2025. >97% of identity attacks are password attacks, mostly bulk guessing with leaked credentials. Phishing-resistant MFA blocks >99%. These figures are not attributed to AI. — [Microsoft On the Issues](https://blogs.microsoft.com/on-the-issues/2025/10/16/mddr-2025/)

**D. Proofpoint: Lovable (AI site builder) hosting Tycoon MFA-phishing pages for Microsoft (Feb-Aug 2025).**
- Lovable.app pages showed a math CAPTCHA, then redirected to a Tycoon AiTM fake Microsoft sign-in page. One Feb 2025 campaign hit >5,000 organizations. A June 2025 wave used an HR/benefits theme. Proofpoint sees "tens of thousands" of Lovable URLs per month in email threat data since Feb 2025. — [Proofpoint, Aug 2025](https://www.proofpoint.com/us/blog/threat-insight/cybercriminals-abuse-ai-website-creation-app-phishing); [SecurityMEA](https://securitymea.com/2025/08/21/cybercriminals-exploit-ai-website-creation-app-for-phishing/)
- Claim that pages also mimicked Azure AD and Okta portals appears only in a secondary summary. — [TMCnet](https://blog.tmcnet.com/blog/rich-tehrani/?p=24887) (unconfirmed)

**E. GTIG adversarial misuse of Gemini (2025-2026).**
- Jan 2025: government-backed actors used Gemini for productivity. Attempts to use it for Gmail phishing and bypassing account protections failed, and no novel capability was observed. — [TechTarget on GTIG](https://www.techtarget.com/cybersecurity/news/366618357/Google-details-adversarial-AI-activity-on-Gemini?amp=1)
- Nov 2025: APT42 (Iran) used Gemini to craft phishing, including attempts at fake software-update instructions to harvest credentials. — [iTnews on GTIG](https://www.itnews.com.au/news/state-sponsored-threat-actors-abuse-gemini-ai-google-says-621523?edate=20251106&eid=1). Not Entra-specific.

**F. Anthropic GTG-1002 (mid-Sept 2025).**
- Chinese state-sponsored actor used Claude Code to orchestrate intrusions against ~30 organizations (tech, finance, chemical, government). Anthropic claims 80-90% of tactical operations were AI-run, and credential harvesting was one stage. MITRE tracks the campaign as C0062. — [Anthropic report PDF](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf); autonomy claims disputed — [BleepingComputer](https://www.bleepingcomputer.com/news/security/anthropic-claims-of-claude-ai-automated-cyberattacks-met-with-doubt/amp/). The sources found do not say which cloud identity platforms (if any were Entra) were targeted.

**G. Help desk / vishing.**
- Unit 42 "Spring Ring" (Jan-Apr 2026): external Microsoft Teams accounts impersonating IT help desk; one variant escalated to NTLM relay against a DC. No AI/deepfake component is stated in the snippet. — [Unit 42](https://unit42.paloaltonetworks.com/spring-ring-voice-phishing-campaigns/)
- Deepfake-voice help desk MFA reset is widely discussed. The evidence found is red-team case studies and vendor explainers (e.g. Scattered Spider help desk resets, which are not shown to use AI voice). — [TechTarget red team case](https://www.techtarget.com/searchsecurity/tip/Real-world-AI-voice-cloning-attack-A-red-teaming-case-study); [TechTarget CISO feature](https://www.techtarget.com/cybersecurity/feature/Help-desk-deepfakes-Why-CISOs-must-rethink-verification?amp=1)

### Inferences
- The AI phase change for Entra arrives with agentic frameworks in H2 2026. Before that, AI shows up mainly in lure generation and phishing-page hosting. The underlying Entra techniques stayed conventional: password spray, AiTM credential/token phishing, app credential abuse. What changed is speed and volume.
- Microsoft's and the FBI's accounts are more Entra-specific than GTIG's. GTIG's IR caseload skews to Azure resource keys, AWS and on-prem AD. A defender of Entra should rely on the Microsoft blog and the FBI PSA for sign-in-log indicators.

### Gaps
- Could not retrieve Microsoft's individual Storm-0940 (Oct 21), Onyx/Pearl Sleet (Oct 29) and Storm-3358 (Nov 6, 2026) posts. The IP 144.172.64[.]99 and the 327 accounts / 8 orgs figures are aggregator-sourced.
- CrowdStrike Global Threat Report 2025/2026, Okta, Huntress, Red Canary and Elastic were not reached within the budget. No Entra-specific AI findings from them are recorded here.
- Primary CISA AOF alert not opened.

## Q2. Which campaigns used AI-generated phishing, deepfake vishing, AI-scaled spraying, or autonomous agents?

### Takeaway
- **AI-generated lure/code:** Microsoft SVG campaign (Aug 2025); APT42/Gemini (2025).
- **AI-built phishing infrastructure:** Lovable-hosted Tycoon pages (2025).
- **AI-scaled spraying:** Storm-0940 via ARTEX (Oct 2026); FBI PSA spray via proxies.
- **Autonomous agents:** ARTEX/PentAGI/CAIRN/HexStrike in multiple actors' intrusions (Aug-Dec 2026); Anthropic GTG-1002 (2025).
- **Deepfake help desk vishing against Entra:** no confirmed in-the-wild campaign was found.

### Cited Findings
- AI-obfuscated SVG credential phishing. — [Microsoft, Sept 2025](https://microsoft.com/en-us/security/blog/2025/09/24/ai-vs-ai-detecting-an-ai-obfuscated-phishing-campaign)
- Lovable AI site builder abused to host Microsoft credential phishing (Tycoon). — [Proofpoint](https://www.proofpoint.com/us/blog/threat-insight/cybercriminals-abuse-ai-website-creation-app-phishing)
- ARTEX-driven M365 spray: 151k+ failures at up to 2,900/min. — [Microsoft, Nov 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- Password spraying, ADFS probing, Azure AD / B2C flow testing, EWS auth testing, Playwright-scripted logins. — [FBI PSA](https://www.ic3.gov/PSA/2026/PSA261205)
- Spring Ring Teams help desk impersonation (AI not stated). — [Unit 42](https://unit42.paloaltonetworks.com/spring-ring-voice-phishing-campaigns/)

### Inferences
- The best-evidenced AI-at-scale Entra attack is ARTEX-driven password spraying and app/service principal abuse. Deepfake vishing against Entra help desks is plausible and much discussed, but the evidence found remains anecdotal or red-team only.

### Gaps
- No primary source found quantifying deepfake voice use in Entra/M365 MFA-reset attacks in 2025-2026.
- No confirmed AI-generated device-code phishing campaign found. Device code appears only as a Defender detection name in the ARTEX blog ("Anomalous OAuth device code authentication activity").

## Q3. ARTEX and similar agentic frameworks: cloud identity / Entra vs network/on-prem

### Takeaway
ARTEX is the only framework with documented Entra-specific use (Microsoft, FBI). PentAGI, CAIRN, HexStrike and Cyber Strike AI are named by GTIG and CISA, but the reporting found describes their use as scanning, network and web exploitation, or unspecified IR sightings. No Entra-specific evidence was found for them. Villager and XBOW-style tools: no in-the-wild Entra reporting was found.

### Cited Findings
- ARTEX cloud identity (per Microsoft): M365 spray; stolen app credentials; cross-tenant consent reuse; app credential addition; app self-assigned Global Admin; Graph recon. On-prem: Kerberoasting, DCSync, web shells. — [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- GTIG on ARTEX: cloud abuse centred on Azure resource credentials (SAS, service principal secrets, Kudu, storage keys) and AWS. DCSync pulled "cloud AD-sync credentials", a pivot from on-prem to Entra. Entra/Okta spray and OAuth were not described as observed.
  - PentAGI: runs in Kali sandboxes, supports a dozen-plus LLM backends, mostly WHOIS/vuln scanning. Targets were Asian system integrators, telcos and aerospace (late Aug to early Oct 2026).
  - CAIRN and HexStrike: seen in IR with no detail.
  - AgentZero / ZeroHollow: actor experimentation.

  — [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- ThreatDefence's GitHub repo lists experimental detections and Entra/M365 decoys for ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI, Strix, Hermes Agent, Agent Zero, RedAmon, Xalgorix and Pentest Swarm AI. It describes password spraying against Okta and Entra in 20-60 minute bursts. This is vendor detection content, not incident reporting. — [ThreatDefence GitHub](https://github.com/ThreatDefence/agentic-attack-detections) (vendor, rules self-described as experimental)
- Lab539 notes an ARTEX agent could exploit a vulnerable web app without ever authenticating to Entra, so Conditional Access named-location blocking is partial. — [Lab539](https://lab539.com/guides/how-to-defend-against-artex-and-other-agentic-offensive-frameworks) (vendor)
- Exposure: Censys counted 1,465 exposed ARTEX consoles (~815 distinct deployments) as of Nov 4, 2026. AhnLab counted ~600 hosting IPs (hosting, not confirmed attacks). — [Phoenix Security](https://phoenix.security/artex-agentic-offensive-frameworks-machine-speed-intrusions/) (aggregator)

### Inferences
- For an Entra-focused tool, ARTEX hits identity in three places: the front door (spray, ADFS/AAD flow probing), app and service principal secrets leaked externally (GitHub, then client-secret auth, then Graph/Key Vault), and an on-prem pivot (DCSync of the Entra Connect sync account).

### Gaps
- No in-the-wild reporting found for Villager, XBOW-style or CyberStrike AI against Entra. Cyber Strike AI appears only in CISA's list (secondary).

## Q4. Scale and speed changes attributed to AI

### Takeaway
Quantified speed data exists only for agentic frameworks, H2 2026. Volume data exists for AI-related phishing (MDDR click rates; Proofpoint Lovable URL volume).

### Cited Findings
- Storm-0940/ARTEX spray: >151,000 failed sign-ins at a peak of 2,900/min. Privileged access in <3 hours. GitHub secret to Key Vault data in 5 minutes. — [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- UNC7228: ~4 hours (15 minutes in one case) from first compromised account to deep access.
  - Bursts of 2-25 seconds; 27 events in 23 seconds.
  - Blob write/delete in ~330-400 ms; ARM validate sweep across 11 resource types in 8 seconds.
  - 110,000+ AD objects enumerated.

  — [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- ~1.4 billion LLM input tokens used in one intrusion (CrowdStrike). VAPOR PANDA hit 200+ organizations in under 2 weeks. Detection at three Korean banks took ~15-68 hours (Akamai). — [Phoenix Security](https://phoenix.security/artex-agentic-offensive-frameworks-machine-speed-intrusions/) (aggregator)
- AI phishing click-through 54% vs 12%. — [Microsoft MDDR 2025](https://blogs.microsoft.com/on-the-issues/2025/10/16/mddr-2025/)
- FBI says human-in-the-loop containment may be impractical and recommends automatic credential revocation and isolation. — [FBI PSA](https://www.ic3.gov/PSA/2026/PSA261205); [Dark Reading](https://darkreading.com/identity-access-management-security/fbi-artex-human-speed-containment-measures)

### Inferences
- A spray rate of 2,900 failures/min from a small number of IPs is the opposite of the 2024 Storm-0940 low-and-slow botnet spray. Agentic spraying, at least in this case, traded stealth for speed, which GTIG also states.

### Gaps
- No longitudinal data comparing the same actor's time-to-compromise before and after AI adoption.

## Q5. Abuse of AI-branded OAuth apps or AI agent platforms (Copilot Studio, AI notetakers) for consent phishing or token theft

### Takeaway
CoPhish (Datadog, Oct 2025) is a researched technique: an attacker-tenant Copilot Studio agent, hosted on Microsoft's demo-site domain, sends victims to OAuth consent and exfiltrates the token. No confirmed in-the-wild campaign was found. No reporting was found of AI-notetaker-branded OAuth apps used for consent phishing.

### Cited Findings
- CoPhish: an attacker builds a Copilot Studio agent in their own Entra tenant. The agent's "Login" topic redirects to an OAuth consent URL, and an HTTP action forwards the resulting token to attacker infrastructure. It is published via the Copilot Studio demo website, so the lure sits on a Microsoft domain. Microsoft said it is "evaluating additional safeguards". — [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/cophish-using-microsoft-copilot-studio-as-a-wrapper); [BleepingComputer](https://bleepingcomputer.com/news/security/new-cophish-attack-steals-oauth-tokens-via-copilot-studio-agents)
- ARTEX intrusions involved consent reuse of a compromised third-party app to reach downstream tenants, and a compromised OAuth app. These were not AI-branded apps. — [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- The FBI PSA flags consent grants and application-only activity as indicators, and advises keeping affected third-party app connections disabled and not deleting enterprise app registrations as a first step. — [FBI PSA](https://www.ic3.gov/PSA/2026/PSA261205)

### Inferences
- The consent/app abuse risk from AI is currently twofold: agent frameworks exploiting existing app trust, and research PoCs on agent platforms. AI-branded malicious apps are not documented here.

### Gaps
- No primary reporting found on AI-notetaker or "AI assistant"-branded malicious OAuth apps against M365 in 2025-2026. A dedicated search is needed (e.g. Proofpoint or Huntress OAuth reports).

## Appendix: published Entra sign-in / audit indicators (all sources)

| Indicator | Detail | Source |
|---|---|---|
| User agents | `artex-enrich/*`, `norma/*` (mutable); Sentinel query also flags curl, Wget, python-requests, Python-urllib, Go-http-client, HeadlessChrome, Nmap | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| User agents | Strings containing "artex", e.g. `artex-auth-pentest`; spoofed UAs using "authorized" / "security-scan" or copying the target's domain names | [FBI PSA](https://www.ic3.gov/PSA/2026/PSA261205) |
| Error codes | AADSTS 7000215 / 7000222 (invalid or expired client secret): service principal secret probing | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| Sign-in pattern | Service principal sign-ins for several apps from one IP (EntraIdSpnSignInEvents, P2) | Microsoft (same) |
| Audit | App credential added plus role assignment by same identity; app self-assigns Global Admin; SP adds app role assignments to itself | Microsoft (same) |
| Response text | "Access to this resource is protected. Please sign in" captured in tool output | [FBI PSA](https://www.ic3.gov/PSA/2026/PSA261205) |
| IPs | 144.172.64[.]99 (Storm-0940 spray, aggregator-sourced); 38.244.50[.]120 (Korean finance ARTEX instance); FBI lists >100 historical IPs | [AIWeekly](https://aiweekly.co/alerts/microsoft-ties-storm-0940-to-artex-driven-connectwise-hack); [Phoenix](https://phoenix.security/artex-agentic-offensive-frameworks-machine-speed-intrusions/); [FBI](https://www.ic3.gov/PSA/2026/PSA261205) |
| ASNs / client IDs | None published in the sources reviewed | Microsoft, FBI |
| Naming | `ArtexProbe` accounts, `artex-probe-NNNNN` files, incrementing numeric suffixes | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| Entra ID Protection detections | "Verified threat actor IP", "Password spray", "Leaked credentials" | Microsoft (same) |
