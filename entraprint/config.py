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
UNKNOWN_ACCOUNT_CODES = {50034}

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
    r"roadtools|roadrecon|aadinternals|graphrunner|tokentactics|msal-python|bav2ropc"
    r")(?=[/\s;)]|$)", re.I)

_BROWSERS = [("Teams", "Teams"), ("Edg", "Edge"), ("OPR", "Opera"), ("Firefox", "Firefox"), ("Chrome", "Chrome"),
             ("CriOS", "Chrome"), ("Safari", "Safari")]


def ua_family(ua: str, browser: str = "") -> str:
    """A version-free client family: 'Edge', 'python-requests', 'Outlook-iOS', ..."""
    if browser:
        b = re.sub(r"[\s/]*[\d.]+$", "", browser.strip())
        if b and b.lower() not in ("unknown", "rich client"):
            return b
    ua = (ua or "").strip()
    if not ua:
        return "none"
    m = SCRIPTED_UA.search(ua)
    if m:
        return m.group(1).lower()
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
    warmup_days: float = 3.0       # identities/apps first seen this early in the baseline already existed
    hosting_asns: list[int] = field(default_factory=list)  # extra hosting/VPS ASNs for your region

    # --- detection ------------------------------------------------------------
    # NN cosine similarity below this => OUTLIER. On the demo tenant (seeds 1-5, 7) every planted
    # attack scores <= 0.80 and every benign session >= 0.93 but two (DESIGN.md, sections 6 and 8);
    # `tune` picks 0.86-0.90.
    # Re-run `tune` on your own baseline.
    outlier_threshold: float = 0.90
    cluster_threshold: float = 0.97   # cross-identity similarity above this => CLUSTER member
    cluster_min_identities: int = 3   # distinct identities needed to call a cluster
    cluster_require_signals: bool = True  # identical *benign* sessions are not interesting
    cluster_max_nn: float = 0.98      # a member's best baseline match must be below this

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)
