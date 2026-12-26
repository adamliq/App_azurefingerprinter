"""Tunable settings and Entra ID reference data. Everything in Config can be overridden from the CLI."""
from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field

# ----------------------------------------------------------------- reference data

# Diagnostic-settings categories that carry sign-ins, and the identity kind each one describes.
SIGNIN_CATEGORIES = {
    "SignInLogs": "user",
    "NonInteractiveUserSignInLogs": "user",
    "ServicePrincipalSignInLogs": "sp",  # "probe" (unknown account names) is derived, see parser
    "ManagedIdentitySignInLogs": "mi",
}

# Sign-ins for account names that don't exist in the tenant. They are keyed on the source network
# ("probe:AS20473") instead of the made-up name, so an enumeration run becomes one session.
# NB: the evidence (reports/AI attacks on Entra from outside.md) says Entra has not written these
# rows to the tenant's log since about April 2022. They are handled if they arrive, but the probe
# view is built mainly from the codes below, which *are* logged.
UNKNOWN_ACCOUNT_CODES = {50034}

# Failures that say something about a credential, whoever owns the account. Besides its own
# identity session, each such sign-in is also put in the "probe:AS<n>" session of its source
# network, so credential validation spread thinly over many accounts (one attempt per account)
# is seen as one run. Value: what the attacker learned.
VALIDATION_CODES = {
    50126: "wrong", 50053: "wrong",            # wrong password / locked out (or malicious-IP block)
    53000: "correct", 53001: "correct", 53002: "correct", 53003: "correct", 530032: "correct",
    700016: "correct",                         # unknown client id: checked *after* the password
    7000215: "wrong", 7000222: "wrong",        # invalid / expired client secret (service principals)
    50034: "unknown",
}
# MFA-required interrupts mean "password correct" too, but people hit them every day. They only
# count when ROPC asked for them (ROPC can't do MFA: only a script sends a password that way).
MFA_INTERRUPT_CODES = {50074, 50076, 50079}

# Tenants that own Microsoft's first-party applications.
MICROSOFT_TENANTS = {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}

# Error codes that interrupt a sign-in (the user is asked for more) rather than fail it.
# They are neither a success nor a failure; an attacker who sees 50076 has a valid password.
INTERRUPT_CODES = {
    50055, 50058, 50072, 50074, 50076, 50079, 50097, 50125, 50140, 50143, 50158,
    50199, 81010, 81012, 81016, 16000, 16001, 16003, 530034,
}
MFA_FAILURE_CODES = {500121, 500122, 50088}           # MFA denied / failed / timed out
CA_BLOCK_CODES = {53000, 53001, 53002, 53003, 53004, 530032}
# appliedConditionalAccessPolicies[].result of a report-only policy that *would* have blocked or
# challenged the sign-in had it been enforced.
CA_REPORT_ONLY_HITS = {"reportOnlyFailure", "reportOnlyInterrupted"}
# networkLocationDetails[].networkType of a location Conditional Access treats as trusted.
TRUSTED_NETWORK_TYPES = {"trustedNamedLocation", "trusted"}
# First-party clients that researchers have used to get tokens past device-compliance policies
# (Intune Company Portal) or to register a device and mint a Primary Refresh Token
# (Authentication Broker: Storm-2372 device-code phishing). A user who never used them before,
# signing in to one from an unmanaged device, is worth a look.
CA_GAP_CLIENTS = {
    "29d9ed98-a469-4536-ade2-f981bc1d605e": "Microsoft Authentication Broker",
    "9ba1a5c7-f17a-4de9-a1f1-6178c8d51223": "Microsoft Intune Company Portal",
}
# Microsoft first-party public clients that attack tooling borrows (ROADtools, TokenTactics,
# GraphRunner, ConsentFix, AiTM relays): trusted everywhere, consented everywhere, FOCI members.
# Ordinary staff rarely use them. Check the ids against your tenant's sign-ins before relying
# on the less common ones.
DEV_TOOL_CLIENTS = {
    "04b07795-8ddb-461a-bbee-02f9e1bf7b46": "Microsoft Azure CLI",
    "1950a258-227b-4e31-a9cf-717495945fc2": "Microsoft Azure PowerShell",
    "1b730954-1685-4b74-9bfa-dec9592fb8fe": "Azure Active Directory PowerShell",
    "14d82eec-204b-4c2f-b7e8-296a70dab67e": "Microsoft Graph Command Line Tools",
    "aebc6443-996d-45c2-90f0-388ff96faa56": "Visual Studio Code",
    "cf36b471-5b44-428c-9ce7-313bf84528de": "Microsoft Bing Search",
    "74658136-14ec-4630-ad9b-26e160ff0fc6": "ADIbizaUX (Azure portal)",
}
# Resources whose tokens create persistence: a registered device (and with it a Primary Refresh
# Token that survives session revocation), or an Intune enrollment.
DEVICE_REGISTRATION_RESOURCES = {
    "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9": "Device Registration Service",
    "d4ebce55-015a-49b5-a083-c84d1797ae8c": "Microsoft Intune Enrollment",
}

# AuditLogs activities that turn a sign-in into persistence or access for someone else. Matched
# on activityDisplayName, case-insensitively, as a prefix. Severity of a first occurrence for an
# identity.
AUDIT_CATEGORIES = {"AuditLogs"}
# The AuditLogs activities watched, their severities and the catalogue ids: see catalogue.py.
from .catalogue import AUDIT_RULES, SELF_SERVICE_AUDIT  # noqa: E402

RISKY_AUDIT_ACTIVITIES = {k: v[0] for k, v in AUDIT_RULES.items()}
ERROR_NAMES = {
    50126: "invalid username or password", 50053: "account locked (smart lockout)",
    50034: "user does not exist", 50057: "account disabled", 50076: "MFA required",
    50074: "strong authentication required", 500121: "MFA failed or denied",
    53003: "blocked by Conditional Access", 53000: "device not compliant (Conditional Access)",
    53001: "device not domain-joined (Conditional Access)", 530032: "blocked by security policy", 7000215: "invalid client secret",
    7000222: "expired client secret", 700016: "application not found in tenant",
    50173: "grant revoked", 70043: "refresh token expired",
}

# Clients that do not support modern authentication (or ROPC-style legacy flows).
LEGACY_CLIENTS = {
    "Exchange ActiveSync", "IMAP4", "POP3", "SMTP", "Authenticated SMTP", "Exchange Web Services",
    "MAPI Over HTTP", "Offline Address Book", "Outlook Anywhere (RPC over HTTP)",
    "Exchange Online PowerShell", "AutoDiscover", "Other clients", "Universal Outlook",
}

# authenticationProtocol values that phishing kits and password sprayers favour.
RISKY_PROTOCOLS = {"deviceCode": 3, "ropc": 2}

# Resources where a *new* consumer deserves a strong signal.
SENSITIVE_RESOURCES = {
    "00000003-0000-0000-c000-000000000000": "Microsoft Graph",
    "00000002-0000-0000-c000-000000000000": "Azure AD Graph",
    "797f4846-ba00-4fd7-ba43-dac1f8f63013": "Azure Resource Manager",
    "cfa8b339-82a2-471a-a3c9-0fc0be7a4093": "Azure Key Vault",
    "e406a681-f3d4-42a8-90b6-c2b029497af1": "Azure Storage",
    "fc780465-2017-40d4-a0c5-307022471b92": "Microsoft Defender for Endpoint",
}

# Hosting / VPS networks. A *user* signing in from one of these, when it is new for them, is
# typical of adversary-in-the-middle kits, VPN exit nodes and password sprayers. Extend for
# your estate with --hosting-asn.
HOSTING_ASNS = {
    14061: "DigitalOcean", 16509: "Amazon AWS", 14618: "Amazon AWS", 15169: "Google",
    396982: "Google Cloud", 8075: "Microsoft Azure", 20473: "Vultr", 24940: "Hetzner",
    16276: "OVH", 63949: "Akamai Linode", 9009: "M247", 60068: "Datacamp", 212238: "Datacamp",
    51167: "Contabo", 36352: "ColoCrossing", 53667: "FranTech", 13335: "Cloudflare",
    45102: "Alibaba Cloud", 132203: "Tencent Cloud", 31898: "Oracle Cloud", 62240: "Clouvider",
}

# User agents of HTTP libraries, AI SDKs and attack tooling: a person does not sign in with these.
# Matched as a token anywhere in the user agent ("Python/3.11 aiohttp/3.9.5"), not only at the start.
# Agentic frameworks (ARTEX and similar) drive Python HTTP stacks: httpx underlies the OpenAI and
# Anthropic SDKs, aiohttp and requests most agent tool wrappers.
SCRIPTED_UA = re.compile(
    r"(?:^|[\s(;,])("
    r"python-requests|python-httpx|python-urllib|httpx|aiohttp|requests|urllib3|"
    r"axios|node-fetch|undici|got|okhttp|go-http-client|reqwest|curl|wget|libwww-perl|"
    r"java-http-client|apache-httpclient|powershell|windowspowershell|"
    r"openai|anthropic|langchain|llamaindex|"
    r"roadtools|roadrecon|aadinternals|graphrunner|tokentactics|msal-python|bav2ropc|"
    r"node|headlesschrome|playwright|puppeteer|teamfiltration|artex(?:-[\w-]+)?|norma"
    r")(?=[/\s;)]|$)", re.I)

_BROWSERS = [("Teams", "Teams"), ("Edg", "Edge"), ("OPR", "Opera"), ("Firefox", "Firefox"), ("Chrome", "Chrome"),
             ("CriOS", "Chrome"), ("Safari", "Safari")]


def ua_family(ua: str, browser: str = "") -> str:
    """A version-free client family: 'Edge', 'python-requests', 'Outlook-iOS', ...

    A tool token in the user agent wins over Entra's own browser field, which reads
    'Chrome 131' for HeadlessChrome and Playwright."""
    ua = (ua or "").strip()
    if "Teams/1.3.00.30866" in ua and "Electron/8.5.1" in ua:
        return "teamfiltration"  # TeamFiltration's hard-coded (years-old) Teams desktop user agent
    m = SCRIPTED_UA.search(ua)
    if m:
        return m.group(1).lower()
    if browser:
        b = re.sub(r"[\s/]*[\d.]+$", "", browser.strip())
        if b and b.lower() not in ("unknown", "rich client"):
            return b
    if not ua:
        return "none"
    if ua.startswith("Mozilla/"):
        for marker, name in _BROWSERS:
            if f"{marker}/" in ua:
                return name
        return "Mozilla"
    return re.split(r"[/\s(;]", ua, maxsplit=1)[0] or "other"


def is_scripted(family: str) -> bool:
    return bool(SCRIPTED_UA.search(family))


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(min(1.0, a)))


@dataclass
class Config:
    # --- sessionization: the "post-logon" analogue ---------------------------
    idle_gap: float = 7200.0       # seconds without sign-ins that end an identity session
    window: float = 0.0            # analyse only the first N seconds of a session (0 = whole session)
    max_session: float = 86400.0   # always-on identities (service principals) start a new session daily
    min_events: int = 1            # a single client-credential grant is a session
    kinds: str = "all"             # identities to fingerprint: all | user | sp (sp includes managed identities)

    # --- key-signal thresholds (the three pillars) ---------------------------
    min_history: int = 3           # sessions needed before novelty is meaningful for an identity
    rare_asn_max_identities: int = 1  # an ASN used by <= N *other* baseline identities is "rare"
    burst_window: float = 60.0     # seconds
    resource_burst: int = 5        # distinct resources within burst_window => token enumeration
    failure_burst: int = 10        # failed sign-ins in one session => brute force / guessing
    failure_ratio: float = 0.30    # failed/total sign-ins (with >= 5 sign-ins)
    mfa_failures: int = 3          # MFA denials in one session => MFA fatigue
    travel_kmh: float = 900.0      # faster than an airliner between successful sign-ins...
    travel_min_km: float = 500.0   # ...over more than this distance => impossible travel
    max_ips_user: int = 6          # distinct IPs with successful sign-ins in one user session
    cycling_methods: int = 3       # distinct sign-in methods tried from one new IP, after a failure
    enum_names: int = 5            # account names that don't exist, tried from one network => enumeration
    ca_probe_attempts: int = 3     # distinct sign-in combinations CA refused = gap hunting
    sources: bool = True           # also group credential-validating failures per source network
    validation_accounts: int = 5   # accounts tested from one network = credential validation
    validation_apps: int = 3       # apps whose secrets were tried from one network (ARTEX: >=3 an hour)
    spoofed_client_ids: int = 10   # distinct unknown client ids (700016) from one network
    tempo_window: float = 30.0     # seconds
    tempo_events: int = 8          # interactive/failed sign-ins within tempo_window = machine speed
    spray_sources: int = 6         # stray wrong-password sources (each few accounts) within spray_window
    spray_max_accounts: int = 2    #   ... a stray source tries at most this many accounts
    spray_window: float = 86400.0  #   = distributed (residential proxy) spray; 0 sources turns it off
    link_window: float = 86400.0   # a change made *to* an identity links to its sign-ins this long after
    bulk_changes: int = 5          # one identity deleting / resetting this many accounts in a session
    dormant_days: float = 30.0     # an identity not seen for this long is dormant (needs a long baseline)
    volume_factor: float = 5.0     # a service principal session with this many times its largest
    volume_min: int = 50           #   baseline session's sign-ins (and at least volume_min) is a spike
    break_glass: list[str] = field(default_factory=list)  # emergency-access UPNs: every sign-in is flagged
    privileged: list[str] = field(default_factory=list)   # UPNs / sp:<id> whose signals weigh more
    threat_ips: list[str] = field(default_factory=list)   # IPs or CIDRs from threat intelligence
    audit_after: float = 7200.0    # AuditLogs changes up to this long after a session belong to it
    warmup_days: float = 3.0       # identities/apps first seen this early in the baseline already existed
    hosting_asns: list[int] = field(default_factory=list)  # extra hosting/VPS ASNs for your region
    cisa: bool = True              # match CISA rule 261455 (ARTEX) indicators (cisa.py); False turns it off

    # --- detection ------------------------------------------------------------
    # NN cosine similarity below this => OUTLIER. On the demo tenant (seeds 1-5, 7) every planted
    # attack scores <= 0.84 and every ordinary benign session >= 0.96 (DESIGN.md, section 11);
    # `tune` picks 0.82-0.89.
    # Re-run `tune` on your own baseline.
    outlier_threshold: float = 0.90
    cluster_threshold: float = 0.97   # cross-identity similarity above this => CLUSTER member
    cluster_min_identities: int = 3   # distinct identities needed to call a cluster
    cluster_require_signals: bool = True  # identical *benign* sessions are not interesting
    cluster_max_nn: float = 0.98      # a member's best baseline match must be below this

    # --- known-pattern library (patterns.py, patternrun.py) ---------------------
    pattern_file: str = ""            # JSON patterns that override / extend the built-in library
    pattern_min_score: float = 0.5    # a session's match is kept from this score
    pattern_top_k: int = 3            # matches kept per session
    # --- Threat IPs (ipstats.py) ----------------------------------------------
    ips_top: int = 200                # non-anomalous IPs listed by sign-ins (every anomalous IP is listed, up to ipstats.IPS_ANOMALOUS_MAX, 2,000)
    # --- archetypes (archetypes.py): unsupervised behaviour kinds, emerging / vanished / drift ----
    archetype_sim: float = 0.6        # a session belongs to an archetype whose centre it is this similar to (cosine)
    archetype_max: int = 64           # archetypes kept (when full, a baseline session that fits none joins its
    #                                   nearest, counted in "overflow"; one sharing no dimension stays unassigned)
    archetype_sample: int = 5000      # baseline sessions the centres are fitted on (hashed sample); all are assigned
    emerging_weak_sim: float = 0.7    # a live session less similar than this to its archetype may start a new one
    emerging_link: float = 0.9        # such sessions this similar to each other form one emerging group
    emerging_min_sessions: int = 3    # an emerging group needs this many sessions...
    emerging_min_identities: int = 3  #   ... from this many identities
    emerging_growth: float = 3.0      # a baseline archetype with >= this x its expected live sessions grew...
    emerging_z: float = 3.0           #   ... and (observed - expected) / sqrt(expected + 1) >= this
    vanished_min_expected: float = 5.0  # vanished: at least this many live sessions expected (from the
    #                                     archetype's baseline sessions by hour of week / of day: a night window
    #                                     does not expect office-hour volume)...
    vanished_max_ratio: float = 0.2   #   ... and at most this share of them seen...
    vanished_min_hours: float = 4.0   #   ... in a live window at least this long...
    vanished_min_active_hours: float = 2.0  # ... covering at least this many of the archetype's active hours
    drift_min_sessions: int = 5       # drift is measured for archetypes with this many live sessions:
    drift_max_cos: float = 0.9        #   live centre less similar than this to the baseline centre = drift
    # --- Azure Key Vault (keyvault.py, kvreport.py): AuditEvent data plane + Activity Log ------
    # Defaults are the starting thresholds of docs/Azure-Key-Vault-Attacks-Behaviours-Patterns.md
    # ("Detection measures and initial thresholds"): tune them to your workloads.
    kv: bool = True                   # read Key Vault AuditEvent and Activity Log records (False: ignore them)
    kv_bulk_distinct: int = 20        # distinct secrets read by one principal within kv_bulk_window...
    kv_bulk_window: float = 300.0     #   ... = bulk extraction (above the identity's own usual breadth)
    kv_enum_reads: int = 10           # a list operation followed by reads of this many distinct secrets...
    kv_enum_window: float = 600.0     #   ... within this many seconds = enumeration then extraction
    kv_grant_window: float = 1800.0   # an access-policy / role grant followed by the grantee's use within this
    kv_denied_min: int = 5            # denied requests followed by success on the same vault/object...
    kv_denied_window: float = 900.0   #   ... within this many seconds = permission probing that got through
    kv_cross_vaults: int = 3          # vaults one principal touches within kv_cross_window...
    kv_cross_window: float = 900.0    #   ... outside its approved inventory (kv_approved) and its own history
    kv_first_critical_days: float = 30.0  # a critical object (kv_critical) not read by the principal for this long
    kv_coverage_days: float = 7.0     # low-and-slow: objects first read by a principal within this many days...
    kv_coverage_new: int = 8          #   ... reaching this many (this session's included)
    kv_delete_min: int = 3            # distinct objects deleted within kv_delete_window = a delete burst
    kv_delete_window: float = 600.0
    kv_crypto_factor: float = 5.0     # decrypt/unwrap/sign in a session > this x the principal's largest...
    kv_crypto_min: int = 20           #   ... baseline session, and at least this many = unusual crypto volume
    kv_throttle_min: int = 10         # throttled (429) requests in one session = flooding
    kv_silence_gap: float = 10800.0   # a vault silent for this long at the end of a run (seconds)...
    kv_silence_min_expected: float = 10.0  # ... that the baseline expected at least this many events in = silence
    kv_silence_active: float = 0.5    #   ... for a vault active in at least this share of its baseline hours
    kv_unauth_min: int = 10           # unauthenticated (401, no identity) requests from one IP = probing
    kv_probe_names: int = 10          # distinct object names refused (403) or not found (404) for one principal...
    kv_probe_window: float = 600.0    #   ... within this many seconds = authenticated object-name probing
    # bounded memory: data-plane requests kept per run (about 1 KB each parsed); the rest are counted
    # (kv_dropped) and reported, not kept. Activity Log changes are few and always kept.
    kv_max_events: int = 200_000
    # critical secrets, keys and certificates: globs (fnmatch, case-insensitive) on the object name or on
    # "<vault>/<name>"; a pattern starting with "re:" is a regular expression. A first read of one is a strong signal.
    kv_critical: list[str] = field(default_factory=lambda: ["*prod-db*", "*signing*", "*codesign*", "*root-ca*",
                                                            "*master-key*"])
    # approved callers per vault (optional inventory): {"<vault>": ["<entity>|<appid>|<object id>", ...]}
    kv_approved: dict[str, list[str]] = field(default_factory=dict)
    kv_hash_names: bool = False       # keep object names only as short hashes in aggregates, baselines and reports
    # --- Azure Storage (storage.py, streport.py): StorageRead / StorageWrite / StorageDelete + Activity Log
    # Defaults are the starting thresholds of docs/Azure-Storage-Attacks-Behaviours-Patterns.md ("Detection
    # measures and initial thresholds"): tune them to your workloads.
    st: bool = True                   # read Azure Storage resource logs and Storage Activity Log records
    st_categories: list[str] = field(default_factory=lambda: ["StorageRead", "StorageWrite", "StorageDelete"])
    st_services: list[str] = field(default_factory=lambda: ["blob", "file", "queue", "table"])
    st_bucket: float = 300.0          # requests are folded, as they are read, into buckets of this many seconds
    #                                   per caller (the windows below are measured on these buckets)
    st_bulk_objects: int = 200        # distinct objects read by one caller within st_bulk_window...
    st_bulk_bytes: float = 1e9        #   ... or this many bytes returned...
    st_bulk_containers: int = 3       #   ... or reads from this many containers...
    st_bulk_window: float = 900.0     #   ... within this window, and st_bulk_factor x its usual = bulk read (ST-013)
    st_bulk_factor: float = 5.0
    st_bulk_new_objects: int = 50     # a credential or caller new to the account: this many objects...
    st_bulk_new_bytes: float = 1e8    #   ... or bytes is already a bulk read (high, not critical)
    st_enum_lists: int = 20           # list calls within st_enum_window (or st_enum_containers containers listed)...
    st_enum_containers: int = 5
    st_enum_window: float = 600.0     #   ... above 3x the caller's usual = discovery burst (ST-012)
    st_enum_reads: int = 20           # a discovery burst followed by reads of this many objects = enumeration then reads
    st_cross_accounts: int = 3        # accounts one caller reads or lists within st_cross_window (ST-012)
    st_cross_window: float = 900.0
    st_delete_min: int = 100          # distinct objects deleted within st_delete_window (or st_delete_containers
    st_delete_containers: int = 3     #   containers / shares deleted from), above st_bulk_factor x usual = mass
    st_delete_window: float = 600.0   #   deletion (ST-018)
    st_overwrite_min: int = 50        # distinct objects read then rewritten within st_overwrite_window (ST-023)
    st_overwrite_window: float = 900.0
    st_tier_min: int = 100            # objects moved to another access tier (SetBlobTier) in a session (ST-023)
    st_copy_min: int = 50             # server-side copies to an account outside the run's and baseline's within
    st_copy_window: float = 900.0     #   st_copy_window = copy out (ST-016); fewer: high
    st_denied_min: int = 10           # authorization / authentication failures then a success within st_denied_window
    st_denied_window: float = 900.0   #   (ST-033)
    st_listkeys_window: float = 3600.0   # listKeys then the account key from a new address within this (ST-002)
    st_grant_window: float = 1800.0   # a storage data role granted, then the grantee's first data access (ST-028)
    st_public_window: float = 86400.0  # public access opened, then anonymous reads within this (ST-009)
    st_spread_ips: int = 50           # one account key from this many addresses in a session (ST-004)
    st_sas_networks: int = 3          # one SAS from this many /24 networks in a session (ST-005)
    st_coverage_factor: float = 10.0  # distinct objects read by an identity over 24 h above this x its usual day...
    st_coverage_min: int = 100        #   ... and at least this many = low-and-slow coverage (ST-014)
    st_hunt_paths: int = 10           # anonymous: distinct paths from one IP with more than half failing (ST-007)
    st_throttle_min: int = 50         # throttled requests (429 / 503 ServerBusy) in one session = flooding (ST-040)
    st_silence_gap: float = 10800.0   # an account silent for this long at the end of a run...
    st_silence_min_expected: float = 20.0  # ... where the baseline expected at least this many requests...
    st_silence_active: float = 0.5    #   ... for an account active in at least this share of its baseline hours
    # bounded memory: requests folded per run, and caller buckets kept; the rest are counted (st_dropped)
    st_max_events: int = 2_000_000
    # a bucket is about 6 KB, and at the cap the sessions built from them about as much again: see README
    # ("Bounded memory") for the measured peak. Past the cap the busiest callers get wider buckets (storage.StRun)
    st_max_buckets: int = 40_000
    st_session_objects: int = 2000    # object hashes kept exactly per session (beyond: an estimate, counted)
    # critical accounts and containers: globs (or "re:" regexes) on "<account>" or "<account>/<container>"
    st_critical: list[str] = field(default_factory=list)
    st_hash_names: bool = False       # keep blob / file names only as short hashes
    # accounts meant to be public (static websites, public downloads: globs on the account name): opening them to
    # public access or a static website is severity 1
    st_public_accounts: list[str] = field(default_factory=list)
    # deployment pipelines (globs on the caller's entity or display name): their Activity Log configuration
    # changes (public access, Shared Key, network, protection, lifecycle, logging ...) are severity 1
    st_iac_callers: list[str] = field(default_factory=list)
    # callers counted but not judged (Microsoft internal and trusted services): substrings of the user agent,
    # or "app:<appid>", "rp:<resource provider of identity.delegatedResource>"
    st_internal_agents: list[str] = field(default_factory=lambda: [
        "ObjectReplication/", "rp:microsoft.security/datascanners", "rp:microsoft.recoveryservices",
        "rp:microsoft.datafactory", "rp:microsoft.purview", "rp:microsoft.eventgrid", "rp:microsoft.insights"])

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)


# ----------------------------------------------------------------- Azure Key Vault reference data
# Diagnostic category of Key Vault resource logs (data plane). Only records whose resourceId names a
# vault (/VAULTS/) or a Managed HSM (/MANAGEDHSMS/, [unverified]) are kept.
KV_CATEGORIES = {"auditevent"}
# Azure Activity Log categories read for Key Vault relevant control-plane changes. Diagnostic-settings
# export writes "Administrative"; the legacy log-profile export writes Write / Delete / Action.
ACTIVITY_CATEGORIES = {"administrative", "write", "delete", "action"}
# Azure Activity Log categories read as Key Vault CONTEXT (parser.KvContext): Microsoft Defender alerts
# (Security), Azure Service Health and Resource Health, and Azure Policy evaluations, kept only when
# they concern Key Vault. Context never makes a session anomalous: it is shown with the vaults and
# sessions, explains a vault's silence (health) and reports recovery-control policy findings.
KV_CONTEXT_CATEGORIES = {"security", "servicehealth", "resourcehealth", "policy"}

# operationName (lower case) -> operation class. The documented AuditEvent operation names; a name
# not listed falls back on its suffix (keyvault.op_class). Classes:
#   read     SecretGet returns the secret's value. KeyGet returns only the public part of a key (it
#            does NOT export private key material); CertificateGet returns the public certificate
#            (the private key, when exportable, is read through the certificate's backing secret).
#   meta     metadata: vault, policies, contacts, issuers, deleted-object details
#   list     enumeration of names and versions
#   crypto   cryptographic use of a key held in the vault (no key material leaves it)
#   write    new or changed secrets, keys, certificates and their policies (tampering, substitution)
#   backup / restore / delete / purge / recover
#   vault    vault configuration through the data-plane log (VaultPut/Patch/Delete/Recover)
#   auth     a request without a valid token (Authentication, 401)
#   system   Event Grid near-expiry / expired / policy-changed notifications: counted, never behaviour
KV_OP_CLASSES: dict[str, str] = {
    **{k: "read" for k in ("secretget", "keyget", "certificateget")},
    **{k: "meta" for k in ("vaultget", "secretgetdeleted", "keygetdeleted", "certificategetdeleted",
                           "certificatepolicyget", "certificatecontactsget", "certificateissuerget",
                           "certificatependingget", "keyrotationpolicyget")},
    **{k: "list" for k in ("secretlist", "secretlistversions", "secretlistdeleted", "keylist", "keylistversions",
                           "keylistdeleted", "certificatelist", "certificatelistversions",
                           "certificatelistdeleted", "certificateissuerslist")},
    **{k: "crypto" for k in ("keydecrypt", "keyunwrap", "keysign", "keyverify", "keyencrypt", "keywrap")},
    **{k: "write" for k in ("secretset", "secretupdate", "keycreate", "keyimport", "keyupdate", "keyrotate",
                            "keyrotateifdue", "keyrotationpolicyset", "certificatecreate", "certificateimport",
                            "certificateupdate", "certificatepolicyset", "certificatepolicyupdate",
                            "certificateissuerset", "certificateissuerupdate", "certificateissuerdelete",
                            "certificatecontactsset", "certificatecontactsdelete", "certificateenroll",
                            "certificaterenew", "certificatependingmerge", "certificatependingupdate",
                            "certificatependingdelete")},
    **{k: "backup" for k in ("secretbackup", "keybackup", "certificatebackup")},
    **{k: "restore" for k in ("secretrestore", "keyrestore", "certificaterestore")},
    **{k: "delete" for k in ("secretdelete", "keydelete", "certificatedelete")},
    **{k: "purge" for k in ("secretpurge", "keypurge", "certificatepurge")},
    **{k: "recover" for k in ("secretrecover", "keyrecover", "certificaterecover")},
    **{k: "vault" for k in ("vaultput", "vaultpatch", "vaultdelete", "vaultrecover")},
    # Secure Key Release and key export: private key material handed out of the vault (to an attested
    # environment) [unverified operation names: check them against Microsoft's Key Vault / Managed HSM
    # logging documentation]
    **{k: "export" for k in ("keyrelease", "keyexport")},
    "keyrandom": "meta",
    # Managed HSM ("hsm:<name>") [unverified names]: the security domain is the HSM's own protected
    # backup; local RBAC role assignments and definitions are HSM configuration (grants inside an HSM
    # are not followed by kv_access_grant / kv_grant_then_use: not covered)
    "securitydomaindownload": "backup", "securitydomainupload": "restore",
    **{k: "vault" for k in ("roleassignmentcreate", "roleassignmentdelete", "roleassignmentget",
                            "roleassignmentlist", "roledefinitionset", "roledefinitiondelete", "roledefinitionget",
                            "roledefinitionlist", "securitydomainstatus")},
    "authentication": "auth",
}
KV_OP_CLASS_ORDER = ("read", "list", "crypto", "write", "export", "backup", "restore", "delete", "purge", "recover",
                     "meta", "vault", "auth", "system", "other")
KV_CLASS_NOTES = {
    "read": "SecretGet returns a secret's value; KeyGet only a key's public part (no private key export); "
            "CertificateGet the public certificate (its private key, if exportable, is in the backing secret)",
    "meta": "metadata only (vault, policies, contacts, issuers, deleted-object details)",
    "list": "names and versions, no values",
    "crypto": "the key is used inside the vault: no key material leaves it, but the operation itself can be abuse "
              "(decrypting data, signing code or tokens)",
    "write": "new or changed secrets, keys and certificates (tampering, credential or certificate substitution)",
    "export": "Secure Key Release / key export: private key material leaves the vault (to an attested "
              "environment): the one operation that exports a key",
    "backup": "a protected blob that only restores into a vault of the same geography and tenant: movement of "
              "protected material, not plaintext extraction",
    "restore": "restore of a backup blob",
    "delete": "soft delete (recoverable while soft-delete retention lasts)",
    "purge": "permanent destruction; impossible while purge protection is on (and purge protection, once on, "
             "cannot be turned off)",
    "recover": "recovery of a soft-deleted object",
    "vault": "vault configuration as the data-plane log sees it; the Azure Activity Log has the details",
    "auth": "no valid token: the SDKs' challenge round trip (one 401 before every authenticated call) or probing",
    "system": "Event Grid notifications (near expiry, expired, access policy changed): counted only",
    "other": "an operation name not in the table",
}

# Azure built-in role definition ids that grant Key Vault access (data plane, or access policies),
# and the generic roles that can grant themselves access. Check the ids against your tenant.
KV_ROLES = {
    "00482a5a-887f-4fb3-b363-3b7fe8e74483": "Key Vault Administrator",
    "8b54135c-b56d-4d72-a534-26097cfdc8d8": "Key Vault Data Access Administrator",
    "4633458b-17de-408a-b874-0445c86b69e6": "Key Vault Secrets User",
    "b86a8fe4-44ce-4948-aee5-eccb2c155cd7": "Key Vault Secrets Officer",
    "14b46e9e-c2b7-41b4-b07b-48a6ebf60603": "Key Vault Crypto Officer",
    "12338af0-0e69-4776-bea7-57ae8d297424": "Key Vault Crypto User",
    "e147488a-f6f5-4113-8e2d-b22465e65bf6": "Key Vault Crypto Service Encryption User",
    "a4417e6f-fecd-4de8-b567-7b0420556985": "Key Vault Certificates Officer",
    "db79e9a7-68ee-4b58-9aeb-b90e7c24fcba": "Key Vault Certificate User",
    "21090545-7ca7-4776-b22c-e363652d74d2": "Key Vault Reader",
    "f25e0fa2-a7c8-4377-a976-54943a77a395": "Key Vault Contributor",
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "18d7d88d-d35e-4fb5-a5c3-7773c6a72d9d": "User Access Administrator",
}
# roles above that give data-plane access to secrets, keys or certificates (the others manage the vault
# or can grant access, which "grant then use" still follows)
KV_DATA_ROLES = {"00482a5a-887f-4fb3-b363-3b7fe8e74483", "4633458b-17de-408a-b874-0445c86b69e6",
                 "b86a8fe4-44ce-4948-aee5-eccb2c155cd7", "14b46e9e-c2b7-41b4-b07b-48a6ebf60603",
                 "12338af0-0e69-4776-bea7-57ae8d297424", "e147488a-f6f5-4113-8e2d-b22465e65bf6",
                 "a4417e6f-fecd-4de8-b567-7b0420556985", "db79e9a7-68ee-4b58-9aeb-b90e7c24fcba"}


# ----------------------------------------------------------------- Azure Storage reference data
# Diagnostic categories of Azure Storage resource logs (data plane), lower case. Each service (blob, file,
# queue, table) has its own diagnostic setting with these three (Azure-Storage-EventHub-Schema.md section 1).
ST_CATEGORIES = {"storageread", "storagewrite", "storagedelete"}
# operationName (lower case) -> operation class (Azure-Storage-EventHub-Schema.md section 6, from Microsoft's
# "Storage Analytics logged operations"). A name not listed falls back on its prefix / suffix (storage.op_class).
ST_OP_CLASSES: dict[str, str] = {
    **{k: "read" for k in ("getblob", "querycontents", "queryblobcontents", "getblocklist", "getpageranges",
                           "getpagerangesdiff", "readfile", "getfile", "read", "getmessage", "getmessages",
                           "getmessagewrite", "peekmessage", "peekmessages", "queryentity", "queryentities",
                           "getfilerangelist")},
    **{k: "list" for k in ("listblobs", "listcontainers", "findblobsbytags", "listfilesystems", "listfilesystemdir",
                           "listfilesystemfile", "listfiles", "listshares", "listhandles", "listfileranges",
                           "querydirectory", "listqueues", "querytable", "querytables")},
    **{k: "meta" for k in ("getblobproperties", "getblobmetadata", "getblobtags", "getcontainerproperties",
                           "getcontainermetadata", "getaccountinformation", "getblobservicestats", "getpathstatus",
                           "getfileproperties", "getfilemetadata", "getdirectoryproperties", "getdirectorymetadata",
                           "getshareproperties", "getsharemetadata", "getsharestats", "queryinfo", "getqueuemetadata",
                           "getmessageread", "getblobserviceproperties", "getfileserviceproperties",
                           "getqueueserviceproperties", "gettableserviceproperties", "getqueueservicestats",
                           "gettableservicestats", "getfilesharestats")},
    **{k: "write" for k in ("putblob", "putblock", "putblocklist", "appendblock", "putpage", "clearpage",
                            "createcontainer", "setblobmetadata", "setblobproperties", "setblobtags", "setblobexpiry",
                            "createfilesystem", "createpathfile", "createpathdir", "appendfile", "flushfile",
                            "renamepathfile", "renamepathdir", "createfile", "createdirectory", "createshare",
                            "putrange", "clearrange", "setfilemetadata", "setfileproperties", "create", "write",
                            "setinfo", "putmessage", "updatemessage", "createqueue", "setqueuemetadata",
                            "insertentity", "insertormergeentity", "insertorreplaceentity", "updateentity",
                            "mergeentity", "createtable", "entitygrouptransaction", "setcontainermetadata",
                            "setdirectorymetadata", "setsharemetadata", "setdirectoryproperties", "renamefile",
                            "renamedirectory")},
    **{k: "config" for k in ("setblobserviceproperties", "setfileserviceproperties", "setshareproperties",
                             "setqueueserviceproperties", "settableserviceproperties")},
    **{k: "acl" for k in ("getcontaineracl", "setcontaineracl", "setpathaccesscontrol", "getpathaccesscontrol",
                          "getshareacl", "setshareacl", "putfilepermission", "getfilepermission", "gettableacl",
                          "settableacl", "getqueueacl", "setqueueacl", "setpathaccesscontrolrecursive")},
    **{k: "copy" for k in ("copyblob", "copyblobsource", "copyblobdestination", "incrementalcopyblob",
                           "abortcopyblob", "putblockfromurl", "putblobfromurl", "copyfile", "copyfilesource",
                           "copyfiledestination", "abortcopyfile", "putrangefromurl", "appendblockfromurl",
                           "putpagefromurl")},
    **{k: "lease" for k in ("acquirebloblease", "renewbloblease", "releasebloblease", "breakbloblease",
                            "changebloblease", "acquirecontainerlease", "renewcontainerlease",
                            "releasecontainerlease", "breakcontainerlease", "changecontainerlease", "leasefile",
                            "acquirefilelease", "breakfilelease", "changefilelease", "releasefilelease", "lock",
                            "acquiresharelease", "releasesharelease", "renewsharelease", "breaksharelease",
                            "changesharelease")},
    "setblobtier": "tier",
    **{k: "snapshot" for k in ("snapshotblob", "snapshotshare", "createfilesnapshot")},
    **{k: "delete" for k in ("deleteblob", "deletecontainer", "deletefilesystem", "deletefile", "deletedirectory",
                             "deleteshare", "deletemessage", "clearmessages", "deletequeue", "deleteentity",
                             "deletetable", "deletepath", "deletepathfile", "deletepathdir")},
    **{k: "undelete" for k in ("undeleteblob", "undeletecontainer", "restorecontainer", "undeleteshare",
                               "restoreshare")},
    **{k: "credential" for k in ("getuserdelegationkey", "getencryptionkey")},
    **{k: "session" for k in ("blobpreflightrequest", "filepreflightrequest", "queuepreflightrequest",
                              "tablepreflightrequest", "filesessionconnect", "negotiate", "sessionsetup",
                              "treeconnect", "treedisconnect", "logoff", "close", "echo", "cancel", "changenotify",
                              "flush", "ioctl", "oplockbreak")},
}
ST_OP_CLASS_ORDER = ("read", "list", "meta", "write", "copy", "delete", "undelete", "snapshot", "tier", "acl",
                     "config", "lease", "credential", "session", "other")
ST_CLASS_NOTES = {
    "read": "object content returned (GetBlob, GetFile, SMB Read, messages, entities): responseBodySize is the bytes "
            "returned, not the object's size (ranged reads of one object are one object)",
    "list": "enumeration of containers, blobs, shares, files, queues, tables",
    "meta": "properties, metadata, tags, service properties and statistics: no content",
    "write": "uploads, blocks, appends, renames, metadata and tags written, containers / shares / queues / tables created",
    "copy": "server-side copies (CopyBlob, PutBlockFromURL ...): the data moves between accounts without the client",
    "delete": "blobs, containers, files, shares, messages, queues, entities and tables deleted",
    "undelete": "soft-deleted blobs, containers or shares restored",
    "snapshot": "snapshots taken",
    "tier": "access tier changed (a mass move to Archive makes data unavailable for hours)",
    "acl": "container / share / path access control read or written (SetContainerACL can make a container public; "
           "the value set is not logged)",
    "config": "service properties written: static website, CORS, soft delete (the values are not logged)",
    "lease": "leases and locks",
    "credential": "a user delegation key minted (GetUserDelegationKey): the key that signs user delegation SAS",
    "session": "SMB session set-up and preflight (CORS) requests",
    "other": "an operation name not in the table",
}
# Azure built-in roles that give access to Azure Storage data (directly, or through listKeys), by role
# definition id (Azure-Storage-EventHub-Schema.md section 8). Owner and Contributor are Key Vault roles too.
ST_ROLES = {
    "b7e6dc6d-f1e8-4753-8033-0f276bb0955b": "Storage Blob Data Owner",
    "ba92f5b4-2d11-453d-a403-e96b0029c9fe": "Storage Blob Data Contributor",
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1": "Storage Blob Data Reader",
    "db58b8e5-c6ad-4a2a-8342-4190687cbf4a": "Storage Blob Delegator",
    "17d1049b-9a84-46fb-8f53-869881c3d3ab": "Storage Account Contributor",
    "81a9662b-bebf-436f-a333-f67b29880f12": "Storage Account Key Operator Service Role",
    "c12c1c16-33a1-487b-954d-41c89c60f349": "Reader and Data Access",
    "1e7ca9b1-60d1-4db8-a914-f2ca1ff27c40": "Defender for Storage Data Scanner",
    "0c867c2a-1d8c-454a-a3db-ab2ea1bdc8bb": "Storage File Data SMB Share Contributor",
    "aba4ae5f-2193-4029-9191-0cb91df5e314": "Storage File Data SMB Share Reader",
    "a7264617-510b-434b-a828-9731dc254ea7": "Storage File Data SMB Share Elevated Contributor",
    "974c5e8b-45b9-4653-ba55-5f855dd0fb88": "Storage Queue Data Contributor",
    "19e7f393-937e-4f77-808e-94535e297925": "Storage Queue Data Reader",
    "0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3": "Storage Table Data Contributor",
    "76199698-9eea-4c19-bc75-cec21354c6b6": "Storage Table Data Reader",
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
}
# roles above that can read the account keys (listKeys) and so every object of the account
ST_KEY_ROLES = {"17d1049b-9a84-46fb-8f53-869881c3d3ab", "81a9662b-bebf-436f-a333-f67b29880f12",
                "c12c1c16-33a1-487b-954d-41c89c60f349", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
                "b24988ac-6180-42a0-ab88-20f7382dd24c"}
# generic roles: a storage change only at a storage account's own scope (at a parent scope they are Key
# Vault's and everything else's; the Key Vault block reports them)
ST_GENERIC_ROLES = {"8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "b24988ac-6180-42a0-ab88-20f7382dd24c"}
