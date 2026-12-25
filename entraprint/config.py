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

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)
