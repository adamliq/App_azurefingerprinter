"""Campaigns and the audit-log kill chain: a POST step of ``enrich.finish`` (DESIGN.md, "Campaigns
and the kill chain").

A campaign is one operation seen as several sessions: a spray across many accounts, a phishing
kit replaying stolen sessions, an attacker who signs in, adds a secret to an application and
then uses it. The step groups the run's suspicious and likely-malicious sessions by the evidence
they share, then builds each group's kill chain from the sessions' signals and known patterns and
from the AuditLogs changes the group made.

**Candidates.** Every anomaly the analyst judged suspicious or likely malicious (at most
``CAND_MAX``, riskiest first; ``candidates_cut`` counts the rest).

**Links** (a bounded union-find over the candidates in time order; each key remembers the last
session that had it, so linking is O(candidates x keys)). Two sessions link only when the later
one starts within ``LINK_WINDOW`` of the earlier one's end. Strong evidence links on its own:

* the same source IP (with its ASN), when the IP is new for the identity (an identity's own
  office or home IP links nothing);
* the same CLUSTER (engine.detect: near-identical sessions of different identities);
* one distributed spray (aggregate.mark_spray: the source networks of one low-and-slow spray);
* a consent grant (engine._link_external_apps: the user who consented and the app that then
  signed in on its own), within ``KILLCHAIN_WINDOW``;
* a change one member made to another (AuditLogs: a user created, a secret added to an app, a
  password reset), within ``KILLCHAIN_WINDOW`` after the change.

Weak evidence links only in pairs, so one generic trait never merges two operations: the /24
(IPv4) or /48 (IPv6) network with its ASN, a hosting ASN, a scripted client family, the top attack
pattern, a targeted identity and a CISA ARTEX indicator (``WEAK_VALUES_MAX`` values of each kind,
``WEAK_KEYS_MAX`` pair keys per session, shallowest values first, both counted). A pair of two different weak kinds is one
key, except network + hosting ASN (one fact twice) and pattern + client (every Python spray
shares them).

**Campaigns.** A group of 2 or more sessions with a likely-malicious member, a group of 3 or more
suspicious ones, or one likely-malicious session whose kill chain has 2 or more stages. Its id is
``K-`` and 8 hex digits of a hash of its keys, so the same window gives the same ids; a campaign the
baseline already holds keeps its id. An id is never handed out twice in a run: when two groups have
the same keys (one IP in two bursts more than ``LINK_WINDOW`` apart), the later one hashes its keys
with its first session.

**The kill chain** maps evidence to eight stages (``STAGES``): signals and known patterns of the
member sessions, passwords a probe confirmed, successful sign-ins from the campaign's IPs
(compromise), sensitive resources reached from them, and AuditLogs events. An audit event ties to
the campaign when its actor is an identity the campaign compromised (a successful sign-in from a
campaign IP) and it came within ``KILLCHAIN_WINDOW`` after that, when it came from a campaign IP,
or when the engine already joined it to a member session (aggregate.attach_audits). A role
assignment, role definition or PIM role setting is privilege escalation only when its targets name a
privileged role of catalogue.PRIVILEGED_ROLES (catalogue.role_ids).

**State.** ``state.ext["campaigns"]`` keeps the campaigns of earlier runs (``STATE_MAX``, ``STATE_TTL``,
``STATE_KEYS_MAX`` keys each) so a campaign seen again keeps its id and first_seen and reads as
*continuing*. It is written only when the run learns (``ctx.learn``) in a full run; a campaign
first seen in this same window (a re-score after a learning run) still reads as *new*. A record
remembers the windows it was counted in, so re-learning a window adds no run and no session, and
the block's ``state.saved`` (``ctx.data["campaigns_changed"]``) is true only when a record changed.

**Azure Key Vault** (DESIGN.md, "How the features use Key Vault"). A member session's Key Vault
requests and Activity Log changes (``SessionAgg.kv``) are kill-chain evidence of their own
(``source`` "keyvault", or "activity" for the Activity Log): successful secret reads -> credential
access (T1555.006, with the vaults, the distinct objects and the critical ones; lists are context
of that line, not evidence of their own), reads across vaults -> credential access (T1555.006),
signing -> defense evasion (T1553.002) and decrypt / unwrap -> credential access, grants ->
privilege escalation (to oneself) or persistence (to another principal), logging, network and
private-endpoint changes -> defense evasion (one item per vault), object deletes and deleted
vaults -> impact (T1485), purges (objects or vaults) and recovery-control changes -> impact
(T1490), tampering (T1565.001 Stored Data Manipulation) and flooding -> impact, backups ->
collection. They link by principal, vault and time (IP is weak): a Key Vault session of
an identity the campaign compromised joins it (``kv_identity``), a grant joins the grantor's and the
grantee's sessions (``kv_grant``), and two sessions of one principal on one vault within
``LINK_WINDOW`` link (``kv_vault``). A campaign is keyed by its likely-malicious Key Vault
principals (``kvp:``) only.

**Azure Storage** (DESIGN.md, "Azure Storage"). A member session's storage aggregate (``SessionAgg.st``:
its data-plane requests and Activity Log changes; the session of an Entra identity, of a credential -- an
account key, a SAS's signing key, a local user -- or of an account's anonymous callers) is kill-chain
evidence of its own (``source`` "storage", or "activity" for the Activity Log; ``ST_SIG_MIN``):
discovery (enumeration, blob hunting, permission probing) -> reconnaissance (T1619); a key or SAS used
from a new place -> initial access (T1550.001 / T1078.004); keys listed -> credential access (T1552);
keys regenerated, SAS or user delegation keys issued, SFTP local users -> persistence (T1098.001); a
storage role granted -> privilege escalation or persistence (T1098.003); logging, network, Shared Key,
public access and recovery settings -> defense evasion (T1562.008, T1562.007, T1556, T1098); objects read
in bulk, read coverage, anonymous reads -> collection (T1530); copies and replication to an outside
account -> exfiltration (T1537, tactic TA0010, shown in the "Lateral movement / collection" stage: the
eight stages are shared with the page); deletes, snapshot / version deletes, lifecycle deletes and deleted
accounts -> impact (T1485 / T1490); overwrites in place and encryption changes -> impact (T1486). They link
by principal or credential, account and time (an IP is weak): two sessions of one caller on one account
within ``LINK_WINDOW`` (``st_account``); a session that listed an account's keys (or issued a SAS, or
created a local user) and the credential session that used it within ``KILLCHAIN_WINDOW`` (``st_key``);
a storage role grant and the grantee's session (``st_grant``); public access opened and the account's
anonymous reads (``st_public``); and a storage session of an identity the campaign compromised
(``st_identity``). A campaign is keyed by its likely-malicious storage callers (``stp:``) too.

Everything is pure Python, bounded and JSON-ready: every cap has a counter.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict

from .analyst import _TECHNIQUES as SIGNAL_TECHNIQUES
from .catalogue import PRIVILEGED_ROLES, is_pim_activation, privileged_role, role_ids
from .config import HOSTING_ASNS, SENSITIVE_RESOURCES, is_scripted
from .enrich import step
from .ipstats import net_of, norm
from .keyvault import obj_ok
from .storage import CHANGE_KINDS, _detail_value

CAMPAIGNS_VERSION = 1
CAND_MAX = 5000              # candidate sessions (riskiest first)
LINK_WINDOW = 6 * 3600       # a later session links when it starts within this of the earlier one's end
KILLCHAIN_WINDOW = 24 * 3600  # changes and consents after a compromise / change
CAMPAIGNS_MAX = 200          # campaigns in the block
MEMBERS_MAX = 50             # member sessions listed per campaign
LIST_MAX = 20                # IPs, identities, link reasons ... per campaign
EVIDENCE_MAX = 8             # evidence lines per kill-chain stage
WEAK_VALUES_MAX = 8          # values per weak kind and session used for linking
WEAK_KEYS_MAX = 64           # weak pair keys per session (shallowest values first)
UNLINKED_MAX = 20            # staged audit events that joined no campaign, listed
STATE_MAX = 5000             # campaigns remembered by the baseline (oldest last_seen dropped first)
STATE_TTL = 90 * 86400       # campaigns not seen for this long are dropped
STATE_KEYS_MAX = 32          # keys remembered per campaign
WINDOWS_MAX = 8              # run windows remembered per campaign (a re-scored window is not counted twice)

STAGES = (
    ("recon", "Reconnaissance", "TA0043"),
    ("initial_access", "Initial access", "TA0001"),
    ("credential_access", "Credential access", "TA0006"),
    ("persistence", "Persistence", "TA0003"),
    ("privilege_escalation", "Privilege escalation", "TA0004"),
    ("defense_evasion", "Defense evasion", "TA0005"),
    ("lateral_movement", "Lateral movement / collection", "TA0008 / TA0009"),
    ("impact", "Impact", "TA0040"),
)
STAGE_ORDER = {s: i for i, (s, _, _) in enumerate(STAGES)}
STAGE_LABEL = {s: label for s, label, _ in STAGES}

# signal kind (fingerprint.py) -> stage
SIGNAL_STAGE = {
    "user_enumeration": "recon",
    "failure_burst": "initial_access", "high_failure_ratio": "initial_access",
    "credential_validation": "initial_access", "distributed_spray": "initial_access",
    "client_id_spoofing": "initial_access", "machine_tempo": "initial_access", "legacy_auth": "initial_access",
    "risky_protocol": "initial_access", "device_code_lineage": "initial_access", "external_app": "initial_access",
    "novel_access_path": "initial_access", "auth_cycling": "initial_access", "cisa_ioc": "initial_access",
    "threat_intel_ip": "initial_access", "disabled_account": "initial_access", "dormant_identity": "initial_access",
    "mfa_fatigue": "credential_access", "session_multi_network": "credential_access",
    "impossible_travel": "credential_access", "new_device_prt": "credential_access",
    "device_registration": "persistence", "novel_credential": "persistence",
    "ca_evasion": "defense_evasion", "ca_gap_client": "defense_evasion", "client_switch": "defense_evasion",
    "resource_burst": "lateral_movement",
    "bulk_change": "impact",
}
SIGNAL_TECHNIQUES = {**SIGNAL_TECHNIQUES, "cisa_ioc": "T1078.004 Valid Accounts: Cloud Accounts (CISA ARTEX indicators)"}

# known pattern (patterns.py) -> stage; any other attack pattern: initial access
PATTERN_STAGE = {
    "kv_secret_harvest": "credential_access", "kv_identity_new_vault": "credential_access",
    "kv_low_and_slow": "credential_access", "kv_targeted_secret": "credential_access",
    "kv_permission_probing": "recon", "kv_grant_then_use": "privilege_escalation",
    "kv_logging_then_destruction": "impact", "kv_destruction": "impact", "kv_secret_tampering": "impact",
    "kv_signing_abuse": "defense_evasion", "kv_backup_exfiltration": "lateral_movement",
    "kv_protection_weakened": "defense_evasion",
    # Azure Storage (patterns.py st_*): collection and exfiltration are the "lateral_movement" stage
    "st_exfil_after_sign_in": "lateral_movement", "st_leaked_credential_download": "initial_access",
    "st_key_theft_then_use": "credential_access", "st_ransomware": "impact", "st_defenses_weakened": "defense_evasion",
    "st_public_exposure": "lateral_movement", "st_blob_hunting": "recon", "st_permission_probing": "recon",
    "st_external_transfer": "lateral_movement", "st_sftp_backdoor": "persistence",
    "st_grant_then_use": "privilege_escalation", "st_low_and_slow": "lateral_movement",
    "account_enumeration": "recon",
    "mfa_fatigue": "credential_access", "aitm_token_replay": "credential_access",
    "persistence_after_sign_in": "persistence",
    "privileged_role_change": "privilege_escalation",
    "ca_policy_gap": "defense_evasion", "security_weakening": "defense_evasion",
    "mass_destruction": "impact",
}

# AuditLogs activity (lower-case prefix, longest first) -> (stage, ATT&CK technique)
_APP_CRED = "T1098.001 Account Manipulation: Additional Cloud Credentials"
_MFA = "T1556.006 Modify Authentication Process: Multi-Factor Authentication"
_CONSENT = "T1528 Steal Application Access Token (consent grant)"
_TRUST = "T1484.002 Domain or Tenant Policy Modification: Trust Modification"
_CA = "T1556.009 Modify Authentication Process: Conditional Access Policies"
_ROLE = "T1098.003 Account Manipulation: Additional Cloud Roles"
_REMOVE = "T1531 Account Access Removal"
_ISSUED = "T1098 Account Manipulation (credential issued)"
_PIM_USE = "T1078.004 Valid Accounts: Cloud Accounts (eligible role activated)"
AUDIT_STAGES: tuple[tuple[str, str, str], ...] = tuple(sorted((
    ("add service principal credentials", "persistence", _APP_CRED),
    ("update application – certificates and secrets management", "persistence", _APP_CRED),
    ("update application - certificates and secrets management", "persistence", _APP_CRED),
    ("add owner to application", "persistence", "T1098 Account Manipulation"),
    ("add owner to service principal", "persistence", "T1098 Account Manipulation"),
    ("add service principal", "persistence", "T1098 Account Manipulation"),
    ("add application", "persistence", "T1098 Account Manipulation"),
    ("user registered security info", "persistence", _MFA),
    ("user registered all required security info", "persistence", _MFA),
    ("admin registered security info", "persistence", _MFA),
    ("admin updated security info", "persistence", _MFA),
    ("user changed default security info", "persistence", _MFA),
    ("add passkey", "persistence", _MFA),
    ("admin registered temporary access pass", "persistence", _MFA),
    ("create temporary access pass", "persistence", _MFA),
    ("register device", "persistence", "T1098.005 Account Manipulation: Device Registration"),
    ("add registered owner to device", "persistence", "T1098.005 Account Manipulation: Device Registration"),
    ("add registered users to device", "persistence", "T1098.005 Account Manipulation: Device Registration"),
    ("consent to application", "persistence", _CONSENT),
    ("add delegated permission grant", "persistence", _CONSENT),
    ("add app role assignment to service principal", "persistence", _ROLE),
    ("set federation settings on domain", "persistence", _TRUST),
    ("set domain authentication", "persistence", _TRUST),
    ("add verified domain", "persistence", _TRUST),
    ("add unverified domain", "persistence", _TRUST),
    ("verify domain", "persistence", _TRUST),
    ("add a partner to cross-tenant access setting", "persistence", _TRUST),
    ("update a partner cross-tenant", "persistence", _TRUST),
    ("update the company default cross-tenant", "persistence", _TRUST),
    ("add user", "persistence", "T1136.003 Create Account: Cloud Account"),
    ("invite external user", "persistence", "T1136.003 Create Account: Cloud Account"),
    ("enable account", "persistence", "T1098 Account Manipulation"),
    ("add member to role", "privilege_escalation", _ROLE),
    ("add eligible member to role", "privilege_escalation", _ROLE),
    ("add role definition", "privilege_escalation", _ROLE),
    ("update role definition", "privilege_escalation", _ROLE),
    ("update role setting in pim", "privilege_escalation", _ROLE),
    ("add conditional access policy", "defense_evasion", _CA),
    ("update conditional access policy", "defense_evasion", _CA),
    ("delete conditional access policy", "defense_evasion", _CA),
    ("add named location", "defense_evasion", _CA),
    ("update named location", "defense_evasion", _CA),
    ("delete named location", "defense_evasion", _CA),
    ("update authentication methods policy", "defense_evasion", "T1556 Modify Authentication Process"),
    ("authentication methods policy update", "defense_evasion", "T1556 Modify Authentication Process"),
    ("update authentication strength", "defense_evasion", "T1556 Modify Authentication Process"),
    ("update sspr settings", "defense_evasion", "T1556 Modify Authentication Process"),
    ("set password policy", "defense_evasion", "T1556 Modify Authentication Process"),
    ("update password policy", "defense_evasion", "T1556 Modify Authentication Process"),
    ("update authorization policy", "defense_evasion", "T1562 Impair Defenses"),
    ("update security defaults", "defense_evasion", "T1562 Impair Defenses"),
    ("update diagnostic setting", "defense_evasion", "T1562.008 Impair Defenses: Disable or Modify Cloud Logs"),
    ("delete diagnostic setting", "defense_evasion", "T1562.008 Impair Defenses: Disable or Modify Cloud Logs"),
    ("delete user", "impact", _REMOVE),
    ("hard delete user", "impact", _REMOVE),
    ("disable account", "impact", _REMOVE),
    # a reset issues a credential (persistence when an attacker does it); bulk resets are the
    # bulk_change signal (impact), and deletes and disables remove access
    ("reset user password", "persistence", _ISSUED),
    ("reset password (by admin)", "persistence", _ISSUED),
), key=lambda r: -len(r[0])))

# what a member reached from a campaign IP that counts as collection
COLLECTION_RESOURCES = {
    **SENSITIVE_RESOURCES,
    "00000002-0000-0ff1-ce00-000000000000": "Exchange Online",
    "00000003-0000-0ff1-ce00-000000000000": "SharePoint Online",
}
_COLLECT_TECH = {"Exchange Online": "T1114.002 Email Collection: Remote Email Collection",
                 "SharePoint Online": "T1213.002 Data from Information Repositories: SharePoint",
                 "Azure Key Vault": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"}
_COLLECT_RANK = {"Exchange Online": 0, "Azure Key Vault": 1, "SharePoint Online": 2}

# Azure Key Vault (keyvault.py signals of severity >= KV_SIG_MIN, and SessionAgg.kv)
KV_SIG_MIN = 2
_KV_CRED = "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"
KV_SIGNAL_STAGE = {
    "kv_first_critical": "credential_access", "kv_coverage_growth": "credential_access",
    "kv_cert_key_read": "credential_access", "kv_cross_vault": "credential_access",
    "kv_key_release": "credential_access",
    "kv_access_probing": "recon", "kv_denied_then_success": "recon", "kv_firewall_denied": "recon",
    "kv_grant_then_use": "privilege_escalation", "kv_rbac_model_change": "privilege_escalation",
    "kv_network_weakened": "defense_evasion", "kv_private_endpoint_change": "defense_evasion",
    "kv_logging_disabled": "defense_evasion",
    "kv_tamper": "impact", "kv_recover_ctrl": "impact", "kv_flood": "impact",
    "kv_backup": "lateral_movement",
}
# the read signals that make a member's secret reads evidence (or a compromise from a campaign IP)
_KV_READ_SIGNALS = ("kv_bulk_read", "kv_enum_then_read", "kv_new_vault", "kv_new_object", "kv_first_critical",
                    "kv_coverage_growth", "kv_cross_vault", "kv_cert_key_read", "kv_key_release", "kv_denied_then_success",
                    "kv_grant_then_use")
# Key Vault change signals (Activity Log): one evidence item per signal, so a session that turns
# logging off on two vaults shows both
_KV_CHANGE_SIGNALS = ("kv_rbac_model_change", "kv_network_weakened", "kv_private_endpoint_change",
                      "kv_logging_disabled", "kv_recover_ctrl")
# techniques of a signal in its kill-chain stage, where the stage needs another than analyst's:
# reads across several vaults are credential access (T1555.006), not discovery
KV_SIGNAL_TECH = {"kv_cross_vault": _KV_CRED}
KV_STAGE_TECH = {
    "recon": "T1580 Cloud Infrastructure Discovery",
    "privilege_escalation": "T1098.003 Account Manipulation: Additional Cloud Roles",
    "persistence": "T1098.003 Account Manipulation: Additional Cloud Roles",
}

# Azure Storage (storage.py signals of severity >= ST_SIG_MIN, and SessionAgg.st)
ST_SIG_MIN = 2
_ST_COLLECT = "T1530 Data from Cloud Storage"
_ST_EXFIL = "T1537 Transfer Data to Cloud Account"
ST_SIGNAL_STAGE = {
    "st_enum": "recon", "st_cross_account": "recon", "st_blob_hunting": "recon",
    "st_denied_then_success": "recon", "st_change_denied": "recon",
    "st_cred_new_network": "initial_access", "st_cred_spread": "initial_access", "st_new_sas": "initial_access",
    "st_list_keys": "credential_access", "st_key_listed_then_used": "credential_access",
    "st_regenerate_key": "persistence", "st_sas_issued": "persistence", "st_sftp_local_user": "persistence",
    "st_grant_then_use": "privilege_escalation",
    "st_logging_disabled": "defense_evasion", "st_network_weakened": "defense_evasion",
    "st_shared_key_enabled": "defense_evasion", "st_public_access": "defense_evasion",
    "st_protection_removed": "defense_evasion",
    "st_anonymous": "lateral_movement", "st_public_then_read": "lateral_movement",
    "st_coverage_growth": "lateral_movement", "st_static_website": "lateral_movement",
    "st_replication": "lateral_movement",
    "st_lifecycle_delete": "impact", "st_account_deleted": "impact", "st_encryption_change": "impact",
    "st_flood": "impact", "st_failover": "impact",
}
# the read signals that make a member's object reads evidence (or a compromise from a campaign IP)
_ST_READ_SIGNALS = ("st_bulk_read", "st_enum_then_read", "st_new_account", "st_new_container", "st_coverage_growth",
                    "st_cred_new_network", "st_cred_spread", "st_key_listed_then_used", "st_anonymous",
                    "st_public_then_read", "st_grant_then_use", "st_denied_then_success", "st_sftp_local_user")
# Activity Log signals: one evidence item per signal (one per account or setting)
_ST_CHANGE_SIGNALS = ("st_list_keys", "st_regenerate_key", "st_sas_issued", "st_logging_disabled",
                      "st_network_weakened", "st_shared_key_enabled", "st_public_access", "st_protection_removed",
                      "st_lifecycle_delete", "st_replication", "st_account_deleted", "st_encryption_change",
                      "st_static_website", "st_failover")
# the Activity Log change kinds (storage.CHANGE_KINDS) each change signal is raised for: its kill-chain
# evidence is dated at the first successful change of those kinds
_ST_CHANGE_SIGNAL_KINDS = {
    "st_list_keys": ("list_keys",), "st_regenerate_key": ("regenerate_key",),
    "st_sas_issued": ("sas_issued", "udk_issued"),
    "st_logging_disabled": ("diag_write", "diag_delete", "defender_settings"),
    "st_network_weakened": ("account_write", "private_endpoint"), "st_shared_key_enabled": ("account_write",),
    "st_public_access": ("account_write", "container_write"),
    "st_protection_removed": ("service_write", "immutability_removed", "legal_hold_cleared", "lock_removed",
                              "account_write", "immutability"),
    "st_lifecycle_delete": ("lifecycle",), "st_replication": ("replication",), "st_account_deleted": ("account_delete",),
    "st_encryption_change": ("encryption", "account_write"), "st_static_website": ("service_write",),
    "st_failover": ("failover",)}
# techniques of a signal in its kill-chain stage, where the stage needs another than analyst's
ST_SIGNAL_TECH = {"st_cross_account": "T1619 Cloud Storage Object Discovery",
                  "st_denied_then_success": "T1619 Cloud Storage Object Discovery",
                  "st_change_denied": "T1580 Cloud Infrastructure Discovery",
                  "st_list_keys": "T1552 Unsecured Credentials",
                  "st_key_listed_then_used": "T1552 Unsecured Credentials",
                  "st_sas_issued": "T1098.001 Account Manipulation: Additional Cloud Credentials",
                  "st_sftp_local_user": "T1098.001 Account Manipulation: Additional Cloud Credentials",
                  "st_cred_new_network": "T1550.001 Use Alternate Authentication Material: Application Access Token",
                  "st_static_website": _ST_COLLECT, "st_replication": _ST_EXFIL,
                  "st_coverage_growth": _ST_COLLECT, "st_public_access": "T1098 Account Manipulation"}
# credential entities a change hands out: (change kind, credential types it gives)
_ST_CRED_CHANGES = {"list_keys": ("accountkey", "sas"), "regenerate_key": ("accountkey", "sas"),
                    "sas_issued": ("sas",), "udk_issued": ("delegationsas", "sas"), "local_user": ("localuser",)}

WEAK_KINDS = ("net", "hasn", "ua", "pattern", "ident", "cisa")
_WEAK_PAIRS = tuple((a, b) for i, a in enumerate(WEAK_KINDS) for b in WEAK_KINDS[i + 1:]
                    if {a, b} not in ({"net", "hasn"}, {"ua", "pattern"}))
WEAK_LABEL = {"net": "network", "hasn": "hosting network", "ua": "client", "pattern": "known pattern",
              "ident": "targeted identity", "cisa": "CISA ARTEX indicator"}
LINK_LABEL = {"ip": "same source IP", "cluster": "near-identical sessions (CLUSTER)",
              "spray": "one distributed spray", "consent": "consent grant, then the app signed in",
              "change": "a change one member made to another",
              "kv_grant": "Key Vault access granted by one member to another",
              "kv_identity": "Key Vault requests of an identity the campaign compromised",
              "kv_vault": "same principal on the same key vault",
              "st_account": "same caller on the same storage account",
              "st_key": "a storage credential handed out by one member and used by another",
              "st_grant": "a storage role granted by one member to another",
              "st_public": "a storage account opened to public access, then read anonymously",
              "st_identity": "storage requests of an identity the campaign compromised"}
_VRANK = {"benign": 0, "suspicious": 1, "likely_malicious": 2}


def audit_stage(activity: str, targets=(), finding_ids=()) -> tuple[str, str] | None:
    """(stage, technique) of an AuditLogs activity, or None. Every privilege-escalation activity (a
    role assignment, a role definition, a PIM role setting) counts only when its targets name a
    privileged role (catalogue.role_ids, catalogue.PRIVILEGED_ROLES): a custom help-desk role or a
    Reports Reader setting is no escalation."""
    act = (activity or "").lower()
    if is_pim_activation(act):
        # an eligible admin using a role (time-bound, expires on its own): no new assignment. In a
        # campaign the actor is a compromised identity using a role it was eligible for.
        return ("privilege_escalation", _PIM_USE) if privileged_role(targets) else None
    for prefix, stage, tech in AUDIT_STAGES:
        if act.startswith(prefix):
            if stage == "privilege_escalation" and not privileged_role(targets):
                return None
            return stage, tech
    if "AUD-016" in (finding_ids or ()):
        return "persistence", _MFA  # "Update user" setting StrongAuthentication* (an admin's MFA change)
    return None


def _ok(result: str) -> bool:
    return (result or "").lower() in ("", "success", "0")


class _UF:
    def __init__(self, n: int) -> None:
        self.p = list(range(n))
        self.why: list[Counter] = [Counter() for _ in range(n)]

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int, reason: tuple[str, str]) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if rb < ra:
                ra, rb = rb, ra
            self.p[rb] = ra
            self.why[ra].update(self.why[rb])
            self.why[rb] = Counter()
        self.why[ra][reason] += 1


def _net(ip: str) -> str:
    """ipstats.net_of, with a fast path for a normalised dotted IPv4 address (ipaddress is slow
    at 40,000 addresses)."""
    p = ip.split(".")
    if len(p) == 4 and all(x.isdigit() and len(x) <= 3 and (x == "0" or x[0] != "0") and int(x) < 256 for x in p):
        return "" if ip == "0.0.0.0" or p[0] == "127" else f"{p[0]}.{p[1]}.{p[2]}.0/24"
    return net_of(ip)


def _hosting(cfg) -> dict:
    return {**HOSTING_ASNS, **{int(a): "hosting (configured)" for a in getattr(cfg, "hosting_asns", ())}}


def _asn_label(asn: int, hosting: dict) -> str:
    return f"AS{asn} {hosting[asn]}" if asn in hosting else f"AS{asn}" if asn else "no ASN"


def _audits(ctx) -> tuple[list[dict], str]:
    """The run's audit events as dicts: from the parsed records, else (a run on aggregates) from
    the sessions they were joined to."""
    if ctx.audits:
        return [{"ts": a.ts, "id": a.id, "activity": a.activity, "actor": a.actor, "ip": norm(a.ip),
                 "targets": list(a.targets), "target_keys": list(a.target_keys), "result": a.result,
                 "findings": [f.get("text", "") for f in a.findings],
                 "finding_ids": sorted({i for f in a.findings for i in f.get("ids") or ()})} for a in ctx.audits], "records"
    seen, out = set(), []
    for g in ctx.aggs:
        for d in g.audits:
            k = (d.get("ts"), d.get("activity"), d.get("actor"), tuple(d.get("targets") or ()))
            if k not in seen:
                seen.add(k)
                out.append({"ts": d.get("ts") or 0.0, "id": "", "activity": d.get("activity") or "",
                            "actor": d.get("actor") or g.entity, "ip": norm(d.get("ip") or ""),
                            "targets": list(d.get("targets") or ()), "target_keys": [], "result": d.get("result") or "",
                            "findings": [f.get("text", "") for f in d.get("findings") or ()],
                            "finding_ids": sorted({i for f in d.get("findings") or () for i in f.get("ids") or ()})})
    out.sort(key=lambda d: (d["ts"], d["activity"]))
    return out, "sessions" if out else "none"


def _top_attack_pattern(a: dict) -> dict | None:
    for m in a.get("patterns") or ():
        if m.get("family") in ("attack", "abuse") and m.get("confidence") in ("medium", "high"):
            return m
    return None


class _Cand:
    __slots__ = ("i", "a", "g", "sid", "entity", "kind", "start", "end", "verdict", "risk", "ips", "ok_ips",
                 "weak", "pattern", "targets", "confirmed", "t0")


def _candidates(report: dict, ctx, hosting: dict) -> tuple[list[_Cand], int, int, int]:
    aggs = {g.session_id: g for g in ctx.aggs}
    profiles = getattr(ctx.state, "profiles", None) if ctx.state is not None else None
    known_entities = {g.entity for g in ctx.aggs if g.kind != "probe"}
    sus = [a for a in report.get("anomalies", [])
           if (a.get("analysis") or {}).get("verdict") in ("suspicious", "likely_malicious")]
    sus.sort(key=lambda a: (-(a["analysis"].get("risk_score") or 0), a["start"], a["session_id"]))
    cut = max(0, len(sus) - CAND_MAX)
    out, no_agg, weak_cut = [], 0, 0
    for a in sus[:CAND_MAX]:
        g = aggs.get(a["session_id"])
        if g is None:
            no_agg += 1
            continue
        c = _Cand()
        c.a, c.g, c.sid, c.entity, c.kind = a, g, g.session_id, g.entity, g.kind
        c.start, c.end = g.start, g.end
        c.verdict, c.risk = a["analysis"]["verdict"], int(a["analysis"].get("risk_score") or 0)
        prof = profiles.get(g.entity) if profiles is not None and g.kind != "probe" else None
        own = {norm(x) for x in prof.ips} if prof else set()
        c.ips, c.ok_ips, c.t0 = {}, {}, None
        for e in sorted(g.edges, key=lambda e: e.first):
            ip = norm(e.ip)
            if not ip or ip in own:
                continue
            c.ips.setdefault(ip, e.asn)
            c.t0 = e.first if c.t0 is None else min(c.t0, e.first)
            if e.successes:
                c.ok_ips[ip] = min(c.ok_ips.get(ip, e.first), e.first)
        c.t0 = max(g.start, c.t0) if c.t0 is not None else g.start  # when the campaign's IPs appear
        c.pattern = _top_attack_pattern(a)
        tg = {t for t, v in (g.outcomes or {}).items() if v != "unknown" and t in known_entities}
        if g.kind != "probe":
            tg.add(g.entity)
        c.targets = tg
        c.confirmed = sorted(t for t, v in (g.outcomes or {}).items() if v == "correct")
        uas = sorted({p.split("/", 1)[-1] for p in g.platforms} - {"none", "other"})
        cisa = a.get("cisa") or {}
        weak = {
            "net": sorted({f"{n}|AS{asn}" for ip, asn in c.ips.items() if (n := _net(ip))}),
            "hasn": sorted({f"AS{asn}" for asn in c.ips.values() if asn in hosting}),
            "ua": [u for u in uas if is_scripted(u)],
            "pattern": [c.pattern["id"]] if c.pattern else [],
            "ident": sorted(tg),
            "cisa": sorted(cisa.get("ids") or ()) if cisa.get("strength") in ("strong", "medium") else [],
        }
        weak_cut += sum(len(v) - WEAK_VALUES_MAX for v in weak.values() if len(v) > WEAK_VALUES_MAX)
        c.weak = {k: v[:WEAK_VALUES_MAX] for k, v in weak.items()}
        out.append(c)
    out.sort(key=lambda c: (c.start, c.sid))
    for i, c in enumerate(out):
        c.i = i
    return out, cut, no_agg, weak_cut


def _weak_keys(w: dict[str, list[str]]):
    """The weak pair keys of one candidate, shallowest values first (the first value of each kind
    in every pair before any second value), at most WEAK_KEYS_MAX; returns (keys, cut)."""
    total = sum(len(w[a]) * len(w[b]) for a, b in _WEAK_PAIRS)
    out = []
    pairs = [(k1, w[k1], k2, w[k2]) for k1, k2 in _WEAK_PAIRS if w[k1] and w[k2]]
    d = 0
    while pairs and len(out) < WEAK_KEYS_MAX:
        for k1, x1, k2, x2 in pairs:
            ij = [(d, j) for j in range(min(d + 1, len(x2)))] if d < len(x1) else []
            ij += [(i, d) for i in range(min(d, len(x1)))] if d < len(x2) else []
            for i, j in ij:
                if len(out) >= WEAK_KEYS_MAX:
                    break
                out.append((k1, x1[i], k2, x2[j]))
        d += 1
        pairs = [p for p in pairs if d < len(p[1]) or d < len(p[3])]
    return out, total - len(out)


def _link(cands: list[_Cand], audits: list[dict], hosting: dict) -> tuple[_UF, int]:
    uf = _UF(len(cands))
    last: dict[str, tuple[int, float]] = {}
    keys_cut = 0

    def key(c: _Cand, k: str, reason) -> None:
        prev = last.get(k)
        if prev is not None and c.start - prev[1] <= LINK_WINDOW:
            uf.union(prev[0], c.i, reason() if callable(reason) else reason)
            last[k] = (c.i, max(c.end, prev[1]))
        else:
            last[k] = (c.i, c.end)

    for c in cands:
        for ip, asn in c.ips.items():
            key(c, f"ip:{ip}|{asn}", ("ip", f"{ip} ({_asn_label(asn, hosting)})"))
        cl = (c.a.get("cluster") or {}).get("id")
        if cl:
            key(c, f"cluster:{cl}", ("cluster", cl))
        if c.g.spray:
            for net in c.g.spray.get("networks") or ():
                key(c, f"spray:{net}", ("spray", f"{c.g.spray.get('sources')} networks, "
                                                 f"{c.g.spray.get('accounts')} accounts"))
        kv = getattr(c.g, "kv", None) or {}
        for v, x in sorted((kv.get("vaults") or {}).items()):
            if v and x.get("ok"):   # principal + vault + time (an attacker's Key Vault sessions split by idle gaps)
                key(c, f"kvv:{c.entity}|{v}", ("kv_vault", f"{c.a.get('display') or c.entity} on {v}"))
        st = getattr(c.g, "st", None) or {}
        if st and (st.get("outcomes") or {}).get("ok"):
            for acct in sorted(a for a in st.get("accounts") or () if a):
                # caller (identity or credential) + account + time: an attacker's storage sessions split by idle gaps
                key(c, f"sta:{c.entity}|{acct}", ("st_account", f"{c.a.get('display') or c.entity} on {acct}"))
        wk, wcut = _weak_keys(c.weak)
        keys_cut += wcut
        for k1, v1, k2, v2 in wk:
            key(c, f"{k1}={v1}&{k2}={v2}",
                lambda k1=k1, v1=v1, k2=k2, v2=v2: (f"{k1}+{k2}", f"{_weak_text(k1, v1)} + {_weak_text(k2, v2)}"))

    by_sid = {c.sid: c for c in cands}
    # consent: the user who signed in to the app first, and the app signing in on its own
    for c in cands:
        for other in (c.a.get("related") or {}).get("app_sessions") or ():
            o = by_sid.get(other)
            if o is not None and abs(o.start - c.end) <= KILLCHAIN_WINDOW:
                uf.union(c.i, o.i, ("consent", f"{c.a.get('display') or c.entity} -> {o.a.get('display') or o.entity}"))
    # a change one member made to another
    by_entity: dict[str, list[_Cand]] = defaultdict(list)
    for c in cands:
        by_entity[c.entity].append(c)
        if c.kind in ("sp", "mi") and c.a.get("display"):
            by_entity[f"app:{str(c.a['display']).lower()}"].append(c)
    for ev in audits:
        if not _ok(ev["result"]) or not ev["target_keys"]:
            continue
        actors = [c for c in by_entity.get(ev["actor"], ()) if c.start <= ev["ts"] <= c.end + LINK_WINDOW]
        if not actors:
            continue
        for tk in ev["target_keys"]:
            for t in by_entity.get(tk, ()):
                if t.entity != ev["actor"] and t.end >= ev["ts"] and t.start <= ev["ts"] + KILLCHAIN_WINDOW:
                    uf.union(actors[-1].i, t.i, ("change", f"{ev['activity']}: {', '.join(ev['targets'][:2])}"))
    _link_kv(cands, by_entity, uf)
    _link_st(cands, by_entity, uf)
    return uf, keys_cut


def _link_kv(cands: list[_Cand], by_entity: dict, uf: _UF) -> None:
    """Key Vault links by principal and time (keyvault.py; IP alone is weak): a grant joins the
    grantor's session to the grantee's session that used it, and a Key Vault session of an identity
    the campaign compromised (a successful sign-in from an IP new to it) joins that compromise."""
    def name(c):
        return c.a.get("display") or c.entity
    for c in cands:
        kv = getattr(c.g, "kv", None) or {}
        for ch in kv.get("changes") or ():
            if ch.get("outcome") != "ok" or ch.get("kind") not in ("access_policy", "role_assignment", "vault_write"):
                continue
            ents = {t[1] for t in ch.get("targets") or () if len(t) > 1 and t[1]} | ({ch["target_entity"]} if ch.get("target_entity") else set())
            for ent in sorted(ents - {c.entity}):
                for o in by_entity.get(ent, ()):
                    if o.end >= ch["ts"] and o.start <= ch["ts"] + KILLCHAIN_WINDOW:
                        uf.union(c.i, o.i, ("kv_grant", f"{ch['kind'].replace('_', ' ')} on {ch.get('vault') or ch.get('scope') or '?'}: "
                                                        f"{name(c)} -> {name(o)}"))
        for g in kv.get("granted_before") or ():
            for o in by_entity.get(g.get("by_entity") or "", ()):
                if o.entity != c.entity and o.start <= g["ts"] <= o.end + 60:
                    uf.union(o.i, c.i, ("kv_grant", f"{g['kind'].replace('_', ' ')} on {g.get('vault') or g.get('scope') or '?'}: "
                                                    f"{name(o)} -> {name(c)}"))
    for c in cands:
        if c.kind == "probe" or not c.ok_ips:
            continue
        comp = min(c.ok_ips.values())
        for o in by_entity.get(c.entity, ()):
            if o is not c and getattr(o.g, "kv", None) and comp <= o.start <= comp + KILLCHAIN_WINDOW:
                uf.union(c.i, o.i, ("kv_identity", f"{name(o)}'s Key Vault requests after its compromise "
                                                   f"from {min(c.ok_ips, key=c.ok_ips.get)}"))


def _link_st(cands: list[_Cand], by_entity: dict, uf: _UF) -> None:
    """Azure Storage links by principal, credential, account and time (storage.py; an IP is weak): a session
    that listed an account's keys (or regenerated them, issued a SAS or a user delegation key, created a local
    user) joins the credential session of that account that was used within KILLCHAIN_WINDOW after it; a
    storage role grant joins the grantee's storage session; public access opened joins the account's
    anonymous session that read; and a storage session of an identity the campaign compromised joins that
    compromise."""
    def name(c):
        return c.a.get("display") or c.entity
    st_c = [c for c in cands if getattr(c.g, "st", None)]
    for c in st_c:
        for ch in c.g.st.get("changes") or ():
            if ch.get("outcome") != "ok" or not ch.get("account"):
                continue
            k, acct, ts = ch.get("kind"), ch["account"], ch.get("ts") or 0.0
            if k in _ST_CRED_CHANGES:
                pref = tuple(f"stcred:{acct}:{t}:" for t in _ST_CRED_CHANGES[k])
                for o in st_c:
                    if o is not c and o.entity.startswith(pref) and o.end >= ts and o.start <= ts + KILLCHAIN_WINDOW:
                        uf.union(c.i, o.i, ("st_key", f"{CHANGE_KINDS.get(k, k)} on {acct}: {name(c)} -> {name(o)}"))
            elif k == "role_assignment" and ch.get("target_entity"):
                for o in by_entity.get(ch["target_entity"], ()):
                    if o is not c and getattr(o.g, "st", None) and o.end >= ts and o.start <= ts + KILLCHAIN_WINDOW:
                        uf.union(c.i, o.i, ("st_grant", f"role assignment on {acct}: {name(c)} -> {name(o)}"))
            elif (k == "account_write" and str(_detail_value(ch.get("detail"), "allowBlobPublicAccess")).lower() == "true") \
                    or (k == "container_write" and str(_detail_value(ch.get("detail"), "publicAccess") or "none").lower()
                        not in ("none", "")):   # as storage.link reads them
                for o in st_c:
                    if o.entity == f"stanon:{acct}" and o.end >= ts and o.start <= ts + KILLCHAIN_WINDOW:
                        uf.union(c.i, o.i, ("st_public", f"{acct} opened to public access by {name(c)}, then read "
                                                         "anonymously"))
    for c in cands:
        if c.kind == "probe" or not c.ok_ips:
            continue
        comp = min(c.ok_ips.values())
        for o in by_entity.get(c.entity, ()):
            if o is not c and getattr(o.g, "st", None) and comp <= o.start <= comp + KILLCHAIN_WINDOW:
                uf.union(c.i, o.i, ("st_identity", f"{name(o)}'s storage requests after its compromise "
                                                   f"from {min(c.ok_ips, key=c.ok_ips.get)}"))


def _weak_text(kind: str, v: str) -> str:
    if kind == "net":
        net, asn = v.split("|", 1)
        return f"{net} {asn}"
    if kind == "pattern":
        return f"pattern {v}"
    return v


def _kc_add(kc: dict, stage: str, ev: dict) -> None:
    kc.setdefault(stage, []).append(ev)


def _evidence_of(c: _Cand, ips: set, names: dict | None = None) -> list[tuple[str, dict]]:
    """(stage, evidence) of one member session: its signals, known pattern, confirmed passwords,
    successful sign-ins from the campaign's IPs and what they reached."""
    a, g = c.a, c.g
    who = a.get("display") or c.entity
    out = []
    seen = set()
    for s in a.get("signals") or ():
        st = SIGNAL_STAGE.get(s["kind"])
        if st and (st, s["kind"]) not in seen:
            seen.add((st, s["kind"]))
            out.append((st, {"ts": c.t0, "source": "sign-in", "session_id": c.sid, "entity": c.entity,
                             "text": f"{who}: {s['text']}"[:240], "technique": SIGNAL_TECHNIQUES.get(s["kind"], ""),
                             "signal": s["kind"]}))
    if c.pattern:
        p = c.pattern
        st = PATTERN_STAGE.get(p["id"], "initial_access")
        out.append((st, {"ts": c.t0, "source": "pattern", "session_id": c.sid, "entity": c.entity,
                         "text": f"{who}: known pattern {p['name']} ({p['score']:.2f}, {p['confidence']})",
                         "technique": (p.get("mitre") or [""])[0], "pattern": p["id"]}))
    if c.confirmed:
        out.append(("credential_access", {
            "ts": c.t0, "source": "sign-in", "session_id": c.sid, "entity": c.entity,
            "text": f"{who}: the password was right for {len(c.confirmed)} account(s) "
                    f"({', '.join(c.confirmed[:3])}{' ...' if len(c.confirmed) > 3 else ''}), stopped only by MFA, "
                    "Conditional Access or the client id",
            "technique": "T1110.003 Brute Force: Password Spraying"}))
    if c.kind != "probe":
        for ip, ts in sorted(c.ok_ips.items(), key=lambda kv: kv[1]):
            if ip in ips:
                out.append(("initial_access", {
                    "ts": ts, "source": "sign-in", "session_id": c.sid, "entity": c.entity,
                    "text": f"{who} signed in successfully from {ip}", "technique": "T1078.004 Valid Accounts: Cloud Accounts",
                    "compromise": True}))
        reached = {}
        for e in g.edges:
            name = COLLECTION_RESOURCES.get(e.resource_id) or (e.resource if e.resource in COLLECTION_RESOURCES.values() else None)
            if name and e.successes and norm(e.ip) in c.ok_ips:
                reached.setdefault(name, e.first)
        if reached:
            first = min(reached.values())
            # the most specific technique first: mail, then secrets, then SharePoint, then cloud storage
            names = sorted(reached, key=lambda n: (_COLLECT_RANK.get(n, len(_COLLECT_RANK)), n))
            techs = list(dict.fromkeys(_COLLECT_TECH.get(n, "T1530 Data from Cloud Storage") for n in names))
            out.append(("lateral_movement", {
                "ts": first, "source": "sign-in", "session_id": c.sid, "entity": c.entity,
                "text": f"{who} reached {', '.join(names[:4])}{' ...' if len(names) > 4 else ''} from the campaign's IPs",
                "technique": techs[0], "techniques": techs}))
        out.extend(_kv_evidence(c, who, names or {}))
        out.extend(_st_evidence(c, who, names or {}))
        if c.kind in ("sp", "mi") and any(s["kind"] == "changed_then_used" for s in a.get("signals") or ()):
            out.append(("lateral_movement", {
                "ts": c.t0, "source": "sign-in", "session_id": c.sid, "entity": c.entity,
                "text": f"{who} signed in after its credentials or owners were changed",
                "technique": "T1550.001 Use Alternate Authentication Material: Application Access Token"}))
        elif any(s["kind"] == "changed_then_used" for s in a.get("signals") or ()):
            out.append(("initial_access", {
                "ts": c.t0, "source": "sign-in", "session_id": c.sid, "entity": c.entity,
                "text": f"{who} signed in unusually soon after a reset or new credential (help-desk or admin change)",
                "technique": "T1078.004 Valid Accounts: Cloud Accounts"}))
    return out


def _kv_short(xs, n: int = 3) -> str:
    xs = list(xs)
    return ", ".join(str(x) for x in xs[:n]) + (f" (+{len(xs) - n})" if len(xs) > n else "")


def _kv_evidence(c: _Cand, who: str, names: dict) -> list[tuple[str, dict]]:
    """(stage, evidence) of a member's Key Vault activity (SessionAgg.kv): see the module docstring.
    Reads count when a read signal (severity >= KV_SIG_MIN) or a compromise from a campaign IP says
    they are not the identity's routine; the other classes when their signal says so."""
    kv = getattr(c.g, "kv", None) or {}
    if not kv:
        return []
    sev: dict[str, int] = {}
    text: dict[str, str] = {}
    for s in c.a.get("signals") or ():
        k = s.get("kind", "")
        if k.startswith("kv_") and int(s.get("severity", 1) or 1) > sev.get(k, 0):
            sev[k], text[k] = int(s.get("severity", 1) or 1), s.get("text", "")
    strong = {k for k, v in sev.items() if v >= KV_SIG_MIN}
    base = {"source": "keyvault", "session_id": c.sid, "entity": c.entity}
    out: list[tuple[str, dict]] = []
    objs = list((kv.get("objects") or {}).values())
    reads = [o for o in objs if o.get("kind") == "secrets" and obj_ok(o, "read")]
    if reads and (strong & set(_KV_READ_SIGNALS) or c.ok_ips):
        vaults = sorted({o["vault"] for o in reads})
        crit = sorted(o["name"] for o in reads if o.get("crit"))
        how = []
        if kv.get("list_then_read"):
            how.append(f"{kv['list_then_read']} right after listing the vault")
        if kv.get("read_burst", 0) >= 5:
            how.append(f"{kv['read_burst']} within minutes")
        out.append(("credential_access", {
            **base, "ts": min(o["first"] for o in reads),
            "text": f"{who} read {len(reads)} distinct secret(s) from Key Vault {_kv_short(vaults)}"
                    + (f" ({'; '.join(how)})" if how else "")
                    + (f"; {len(crit)} critical: {_kv_short(crit)}" if crit else ""),
            "technique": _KV_CRED, "vaults": vaults[:LIST_MAX], "objects": len(reads), "critical": len(crit)}))
    crypto = kv.get("crypto") or {}
    if crypto and "kv_crypto_unusual" in strong:
        signs = sum(x.get("sign", 0) for x in crypto.values())
        other = sum(sum(x.values()) for x in crypto.values()) - signs
        keys = sorted(k.rsplit("/", 1)[-1] for k in crypto)
        if signs:
            out.append(("defense_evasion", {**base, "ts": kv["first"],
                                            "text": f"{who} signed {signs} time(s) with Key Vault key {_kv_short(keys)}",
                                            "technique": "T1553.002 Subvert Trust Controls: Code Signing",
                                            "keys": keys[:LIST_MAX]}))
        if other:
            out.append(("credential_access", {**base, "ts": kv["first"],
                                              "text": f"{who} decrypted or unwrapped {other} time(s) with Key Vault key "
                                                      f"{_kv_short(keys)}",
                                              "technique": _KV_CRED, "keys": keys[:LIST_MAX]}))
    deletes = kv.get("deletes") or ()
    if deletes and "kv_delete_burst" in strong:
        out.append(("impact", {**base, "ts": kv["first"],
                               "text": f"{who} deleted {len(deletes)} Key Vault object(s): {_kv_short(deletes)}",
                               "technique": "T1485 Data Destruction", "objects": len(deletes)}))
    purges = kv.get("purges") or ()
    if purges and "kv_purge" in strong:
        ok = [p for p in purges if p.get("outcome") == "ok"]
        out.append(("impact", {**base, "ts": min(p["ts"] for p in purges),
                               "text": f"{who} {'purged' if ok else 'tried to purge'} {_kv_short([p['obj'] for p in purges])}"
                                       + ("" if ok else f" ({purges[0].get('outcome')}: purge protection or permissions "
                                                        "stopped it)"),
                               "technique": "T1490 Inhibit System Recovery", "objects": len(purges)}))
    # a key vault deleted or purged (Activity Log VAULTS/DELETE, a vault purge, or the data-plane
    # VaultDelete): impact, one item per vault
    for ch in kv.get("changes") or ():
        if ch.get("outcome") != "ok" or ch.get("kind") not in ("vault_delete", "vault_purge"):
            continue
        purge = ch["kind"] == "vault_purge"
        where = ch.get("vault") or ch.get("rg") or ch.get("scope") or "?"
        out.append(("impact", {**base, "source": "keyvault" if "data plane" in (ch.get("detail") or ()) else "activity",
                               "ts": ch["ts"], "text": f"{who} {'purged' if purge else 'deleted'} key vault {where}",
                               "technique": "T1490 Inhibit System Recovery" if purge else "T1485 Data Destruction",
                               "vault": ch.get("vault") or ""}))
    if "kv_access_grant" in strong:
        for ch in kv.get("changes") or ():
            if ch.get("outcome") != "ok" or ch.get("kind") not in ("access_policy", "role_assignment"):
                continue
            ents = [t[1] for t in ch.get("targets") or () if len(t) > 1 and t[1]] or [ch.get("target_entity") or ""]
            to_self = c.entity in ents
            st = "privilege_escalation" if to_self else "persistence"
            perms = "; ".join(t[2] for t in ch.get("targets") or () if len(t) > 2 and t[2])[:80]
            out.append((st, {**base, "source": "activity", "ts": ch["ts"],
                             "text": f"{who}: {ch['kind'].replace('_', ' ')} on {ch.get('vault') or ch.get('scope') or '?'} "
                                     f"granted to {'itself' if to_self else _kv_short([names.get(e, e) for e in ents if e])}"
                                     + (f" ({perms})" if perms else ""),
                             "technique": KV_STAGE_TECH[st], "vault": ch.get("vault") or ""}))
    chg_ts = min((ch["ts"] for ch in kv.get("changes") or ()), default=kv["first"])
    for k in sorted(strong & set(KV_SIGNAL_STAGE)):
        st = KV_SIGNAL_STAGE[k]
        tech = KV_SIGNAL_TECH.get(k) or SIGNAL_TECHNIQUES.get(k, "")
        if k in _KV_CHANGE_SIGNALS:
            # every signal of the kind (one per vault or setting), not only the strongest
            seen = set()
            for s in c.a.get("signals") or ():
                t = s.get("text", "")
                if s.get("kind") != k or int(s.get("severity", 1) or 1) < KV_SIG_MIN or t in seen:
                    continue
                seen.add(t)
                out.append((st, {**base, "source": "activity", "ts": chg_ts, "text": f"{who}: {t}"[:240],
                                 "technique": tech, "signal": k}))
            continue
        out.append((st, {**base, "source": "keyvault", "ts": kv["first"], "text": f"{who}: {text[k]}"[:240],
                         "technique": tech, "signal": k}))
    return out


def _mib(n: float) -> str:
    return f"{n / 1048576:.0f} MiB" if n >= 1048576 else f"{n / 1024:.0f} KiB"


def _st_evidence(c: _Cand, who: str, names: dict) -> list[tuple[str, dict]]:
    """(stage, evidence) of a member's Azure Storage activity (SessionAgg.st): see the module docstring.
    Object reads count when a read signal (severity >= ST_SIG_MIN) or a compromise from a campaign IP says
    they are not the caller's routine; deletes, overwrites and copies out when their signal says so; Activity
    Log signals one item each. A credential or anonymous session counts too (no sign-in: its own signals)."""
    st = getattr(c.g, "st", None) or {}
    if not st:
        return []
    sev: dict[str, int] = {}
    text: dict[str, str] = {}
    for s in c.a.get("signals") or ():
        k = s.get("kind", "")
        if k.startswith("st_") and int(s.get("severity", 1) or 1) > sev.get(k, 0):
            sev[k], text[k] = int(s.get("severity", 1) or 1), s.get("text", "")
    strong = {k for k, v in sev.items() if v >= ST_SIG_MIN}
    base = {"source": "storage", "session_id": c.sid, "entity": c.entity}
    out: list[tuple[str, dict]] = []
    accts = [a for a in st.get("accounts") or () if a]
    t0 = st.get("first") or c.start
    reads = int(st.get("objects_read", 0) or 0)
    if reads and (strong & set(_ST_READ_SIGNALS) or c.ok_ips):
        how = []
        if st.get("list_then_read"):
            how.append(f"{st['list_then_read']} right after listing the containers")
        if st.get("read_burst", 0) >= 50:
            how.append(f"{st['read_burst']} within minutes")
        conts = [k for k, v in (st.get("containers") or {}).items() if v.get("read")]
        out.append(("lateral_movement", {
            **base, "ts": st.get("read_burst_at") or t0,
            "text": f"{who} read {reads} distinct object(s), {_mib(st.get('bytes_out', 0) or 0)}, from storage "
                    f"{_kv_short(conts or accts)}" + (f" ({'; '.join(how)})" if how else ""),
            "technique": _ST_COLLECT, "accounts": accts[:LIST_MAX], "objects": reads,
            "bytes_out": st.get("bytes_out", 0)}))
    out_copies = {k[4:]: n for k, n in (st.get("copies") or {}).items() if str(k).startswith("out:")}
    if out_copies and "st_copy_external" in strong:
        out.append(("lateral_movement", {
            **base, "ts": t0, "text": f"{who} copied {sum(out_copies.values())} object(s) server-side to "
                                      f"{_kv_short(sorted(out_copies))} (outside the tenant's accounts)",
            "technique": _ST_EXFIL, "tactic": "TA0010 Exfiltration", "peers": sorted(out_copies)[:LIST_MAX]}))
    if st.get("objects_deleted") and "st_delete_burst" in strong:
        out.append(("impact", {**base, "ts": t0,
                               "text": f"{who} deleted {st['objects_deleted']} object(s) from {_kv_short(accts)}"
                                       + (f" ({st['delete_burst']} within minutes)" if st.get("delete_burst") else ""),
                               "technique": "T1485 Data Destruction", "objects": st["objects_deleted"]}))
    if st.get("snapshot_deletes") and "st_snapshot_delete" in strong:
        out.append(("impact", {**base, "ts": t0,
                               "text": f"{who} deleted {st['snapshot_deletes']} snapshot(s) or version(s) on "
                                       f"{_kv_short(accts)}",
                               "technique": "T1490 Inhibit System Recovery", "objects": st["snapshot_deletes"]}))
    if st.get("overwrite_burst") and "st_overwrite_burst" in strong:
        out.append(("impact", {**base, "ts": t0,
                               "text": f"{who} read and rewrote {st['overwrite_burst']} object(s) in place on "
                                       f"{_kv_short(accts)} (encryption for impact)",
                               "technique": "T1486 Data Encrypted for Impact", "objects": st["overwrite_burst"]}))
    if "st_access_grant" in strong:
        for ch in st.get("changes") or ():
            if ch.get("outcome") != "ok" or ch.get("kind") != "role_assignment":
                continue
            ent = ch.get("target_entity") or ""
            to_self = ent == c.entity
            stg = "privilege_escalation" if to_self else "persistence"
            out.append((stg, {**base, "source": "activity", "ts": ch["ts"],
                              "text": f"{who}: storage role assignment on {ch.get('account') or ch.get('scope') or '?'} "
                                      f"granted to {'itself' if to_self else names.get(ent, ent or ch.get('target') or '?')}",
                              "technique": "T1098.003 Account Manipulation: Additional Cloud Roles",
                              "account": ch.get("account") or ""}))
    chg_ts = min((ch["ts"] for ch in st.get("changes") or ()), default=t0)
    ok_chg = [ch for ch in st.get("changes") or () if ch.get("outcome") == "ok" and ch.get("ts") is not None]

    def sig_ts(k: str) -> float:
        """When the change behind signal k was made: its first successful change of the kinds it is
        raised for, else the first successful change, else the session's first change."""
        kinds = _ST_CHANGE_SIGNAL_KINDS.get(k, ())
        return min((ch["ts"] for ch in ok_chg if ch.get("kind") in kinds),
                   default=min((ch["ts"] for ch in ok_chg), default=chg_ts))
    for k in sorted(strong & set(ST_SIGNAL_STAGE)):
        stg = ST_SIGNAL_STAGE[k]
        tech = ST_SIGNAL_TECH.get(k) or SIGNAL_TECHNIQUES.get(k, "")
        extra = {"tactic": "TA0010 Exfiltration"} if tech == _ST_EXFIL else {}
        if k in _ST_CHANGE_SIGNALS:
            seen = set()
            for s in c.a.get("signals") or ():
                t = s.get("text", "")
                if s.get("kind") != k or int(s.get("severity", 1) or 1) < ST_SIG_MIN or t in seen:
                    continue
                seen.add(t)
                out.append((stg, {**base, "source": "activity", "ts": sig_ts(k), "text": f"{who}: {t}"[:240],
                                  "technique": tech, "signal": k, **extra}))
            continue
        out.append((stg, {**base, "ts": t0, "text": f"{who}: {text[k]}"[:240], "technique": tech, "signal": k,
                          **extra}))
    return out


def _chain(evs: dict[str, list[dict]]) -> dict:
    stages = []
    for st, _, tactic in STAGES:
        xs = evs.get(st)
        if not xs:
            continue
        uniq, seen = [], set()
        for e in sorted(xs, key=lambda e: (e["ts"], e["text"])):
            k = e["text"]
            if k not in seen:
                seen.add(k)
                uniq.append(e)
        techs = list(dict.fromkeys(t for e in uniq for t in (e.get("techniques") or [e.get("technique")]) if t))
        stages.append({"stage": st, "label": STAGE_LABEL[st], "tactic": tactic, "ts": uniq[0]["ts"],
                       "last": uniq[-1]["ts"], "evidence": uniq[:EVIDENCE_MAX],
                       "evidence_more": max(0, len(uniq) - EVIDENCE_MAX),
                       "sources": sorted({e["source"] for e in uniq}), "attack": techs[:8],
                       "attack_more": max(0, len(techs) - 8)})
    prog = sorted(stages, key=lambda s: (s["ts"], STAGE_ORDER[s["stage"]]))
    first = prog[0]["ts"] if prog else None
    return {"stages": stages, "progression": [s["stage"] for s in prog],
            "first": first, "last": max((s["last"] for s in stages), default=None),
            "elapsed_s": round(max(s["ts"] for s in stages) - first, 1) if stages else 0,
            "in_order": [s["stage"] for s in prog] == [s["stage"] for s in stages],
            "audit_stages": sorted({s["stage"] for s in stages if "audit" in s["sources"]}, key=STAGE_ORDER.get)}


def _capped(xs: list, n: int = LIST_MAX) -> tuple[list, int]:
    return xs[:n], max(0, len(xs) - n)


def build(report: dict, ctx) -> dict:
    """The "campaigns" block (sets each member's ``campaign`` key): see the module docstring."""
    cfg = ctx.cfg
    hosting = _hosting(cfg)
    audits, audit_source = _audits(ctx)
    cands, cut, no_agg, weak_cut = _candidates(report, ctx, hosting)
    uf, weak_keys_cut = _link(cands, audits, hosting)
    groups: dict[int, list[_Cand]] = defaultdict(list)
    for c in cands:
        groups[uf.find(c.i)].append(c)

    # audit events by the member sessions the engine joined them to
    joined: dict[str, set] = defaultdict(set)
    for g in ctx.aggs:
        for d in g.audits:
            joined[g.session_id].add((d.get("ts"), d.get("activity"), d.get("actor")))
    staged = [(ev, audit_stage(ev["activity"], ev["targets"], ev.get("finding_ids"))) for ev in audits if _ok(ev["result"])]
    staged = [(ev, st) for ev, st in staged if st is not None]

    camps, tied_any = [], set()
    names = {c.entity: c.a.get("display") or c.entity for c in cands}
    for root, ms in groups.items():
        ms.sort(key=lambda c: (c.start, c.sid))
        ips = {ip for c in ms for ip in c.ips}
        evs: dict[str, list[dict]] = {}
        for c in ms:
            for st, e in _evidence_of(c, ips, names):
                _kc_add(evs, st, e)
        compromised = {}
        for c in ms:
            if c.kind == "probe":
                continue
            for ip, ts in c.ok_ips.items():
                if ts < compromised.get(c.entity, (float("inf"),))[0]:
                    compromised[c.entity] = (ts, ip)
        lo, hi = min(c.start for c in ms), max(c.end for c in ms)
        member_audits = set().union(*(joined.get(c.sid, set()) for c in ms))
        created = set()
        n_tied = 0
        name = {c.entity: c.a.get("display") or c.entity for c in ms}.get   # entity keys read as names
        for j, (ev, (st, tech)) in enumerate(staged):
            why = None
            comp = compromised.get(ev["actor"])
            if comp and comp[0] <= ev["ts"] <= comp[0] + KILLCHAIN_WINDOW:
                why = f"by {name(ev['actor'], ev['actor'])}, compromised from {comp[1]}"
            elif ev["ip"] and ev["ip"] in ips and lo <= ev["ts"] <= hi + KILLCHAIN_WINDOW:
                why = f"from campaign IP {ev['ip']}"
            elif (ev["ts"], ev["activity"], ev["actor"]) in member_audits:
                why = f"in a member session of {name(ev['actor'], ev['actor'])}"
            else:
                # a reset, a new credential or a new MFA method for an identity the campaign then took over
                for tk in ev["target_keys"]:
                    tc = compromised.get(tk)
                    if tc and tc[0] - KILLCHAIN_WINDOW <= ev["ts"] <= tc[0] and tk != ev["actor"]:
                        why = f"changed {name(tk, tk)} before it was taken over from {tc[1]}"
                        st, tech = "initial_access", "T1078.004 Valid Accounts: Cloud Accounts (a credential issued, then used by the attacker)"
                        break
            if why is None:
                continue
            n_tied += 1
            tied_any.add(j)
            act = ev["activity"].lower()
            if act.startswith("add user") or act.startswith("invite external user"):
                created.update(t.lower() for t in ev["targets"])
            if act.startswith("disable account") and any(t.lower() in created for t in ev["targets"]):
                st, tech = "defense_evasion", "T1070 Indicator Removal (disabled an account the campaign created)"
            findings = [f for f in ev["findings"] if f][:2]
            text = f"{ev['activity']}: {', '.join(ev['targets'][:3]) or '?'}" + (f" ({'; '.join(findings)})" if findings else "")
            _kc_add(evs, st, {"ts": ev["ts"], "source": "audit", "entity": ev["actor"], "ip": ev["ip"],
                              "text": f"{name(ev['actor'], ev['actor'])}: {text}"[:240], "technique": tech, "activity": ev["activity"],
                              "join": why})
            hi = max(hi, ev["ts"])
        kc = _chain(evs)
        likely = any(c.verdict == "likely_malicious" for c in ms)
        # a Key Vault grant used by its grantee (the document's first implementation priority) is a
        # campaign of two suspicious sessions too
        granted = len(ms) >= 2 and any(k[0] in ("kv_grant", "st_key", "st_grant", "st_public") for k in uf.why[root])
        if not ((len(ms) >= 2 and (likely or granted)) or len(ms) >= 3
                or (len(ms) == 1 and likely and len(kc["stages"]) >= 2)):
            continue
        camps.append(_campaign(ms, kc, uf.why[root], compromised, hosting, lo, hi, n_tied, ctx))

    # new or continuing, against the campaigns the baseline remembers
    window_lo = min((g.start for g in ctx.aggs), default=0.0)
    stored = _stored(ctx)
    index: dict[str, str] = {}
    for rec in stored.values():
        for k in rec.get("keys") or ():
            index.setdefault(k, rec["id"])
    used = set()
    for cp in sorted(camps, key=lambda c: (c["first_seen"], c["id"])):
        hits = {index[k] for k in cp["_keys"] if k in index} - used
        if hits:
            old = min((stored[h] for h in hits), key=lambda r: (r["first_seen"], r["id"]))
            used.add(old["id"])
            cp["id"] = old["id"]
            cp["prior"] = {"first_seen": old["first_seen"], "last_seen": old["last_seen"], "runs": old.get("runs", 0)}
            cp["status"] = "continuing" if old["first_seen"] < window_lo else "new"
            cp["first_seen_ever"] = min(old["first_seen"], cp["first_seen"])
        else:
            cp["status"], cp["prior"], cp["first_seen_ever"] = "new", None, cp["first_seen"]
            if cp["id"] in used or cp["id"] in stored:
                # the same keys in two bursts more than LINK_WINDOW apart (one IP used twice), or a
                # remembered campaign that an earlier group of this run already continues: never
                # hand out an id twice, rehash with the group's first session
                cp["id"] = _cid(cp["_keys"] + [f"sess:{cp['_sids'][0]}"])
            used.add(cp["id"])
    saved, evicted = False, 0
    window_hi = max((g.end for g in ctx.aggs), default=0.0)
    if ctx.learn and ctx.mode == "full" and ctx.state is not None:
        before = json.dumps(ctx.state.ext.get("campaigns"), sort_keys=True)
        evicted = _remember(ctx.state, camps, stored, (window_lo, window_hi))
        # saved: the remembered campaigns changed (a re-scored window that was already folded in
        # changes nothing, and the Splunk path then does not rewrite the baseline)
        saved = json.dumps(ctx.state.ext.get("campaigns"), sort_keys=True) != before
        ctx.data["campaigns_changed"] = saved

    # the per-session key, and a reason the analyst cites (no score change)
    by_sid = {}
    for cp in camps:
        for sid in cp.pop("_sids"):
            by_sid[sid] = cp
        cp.pop("_keys")
    for a in report.get("anomalies", []):
        cp = by_sid.get(a["session_id"])
        if cp is None:
            continue
        a["campaign"] = cp["id"]
        an = a.get("analysis")
        if isinstance(an, dict) and isinstance(an.get("risk_factors"), list):
            an["risk_factors"].append({"score_modifier": 0, "explanation": (
                f"Part of campaign {cp['id']} ({cp['label']}): {cp['sessions']} sessions, "
                f"{cp['identities']['targeted_total']} identities; kill chain "
                + (" -> ".join(STAGE_LABEL[s] for s in cp["kill_chain"]["progression"]) or "none"))})
    for r in report.get("results") or ():
        cp = by_sid.get(r["session_id"])
        if cp is not None:
            r["campaign"] = cp["id"]

    camps.sort(key=lambda c: (-_VRANK.get(c["worst_verdict"], 0), -c["max_risk"], -len(c["kill_chain"]["stages"]),
                              -c["sessions"], c["first_seen"], c["id"]))
    unl = [(ev, st) for j, (ev, st) in enumerate(staged) if j not in tied_any]
    unl.sort(key=lambda x: (-STAGE_ORDER[x[1][0]], x[0]["ts"]))
    in_camp = sum(c["sessions"] for c in camps)
    return {
        "version": CAMPAIGNS_VERSION, "available": True, "mode": ctx.mode,
        "window": [window_lo, window_hi],
        "candidates": len(cands), "candidates_cut": cut, "candidates_without_session": no_agg,
        "groups": len(groups), "campaigns_total": len(camps), "campaigns": camps[:CAMPAIGNS_MAX],
        "campaigns_more": max(0, len(camps) - CAMPAIGNS_MAX),
        "sessions_in_campaigns": in_camp, "not_in_campaign": len(cands) - in_camp,
        "stages": [{"stage": s, "label": label, "tactic": t} for s, label, t in STAGES],
        "state": {"source": "baseline" if ctx.state is not None else None, "known": len(stored),
                  "new": sum(1 for c in camps if c["status"] == "new"),
                  "continuing": sum(1 for c in camps if c["status"] == "continuing"),
                  "learn": bool(ctx.learn), "saved": saved, "evicted": evicted},
        "audits": {"source": audit_source, "total": len(audits), "staged": len(staged), "tied": len(tied_any)},
        "unlinked": [{"ts": ev["ts"], "stage": st, "stage_label": STAGE_LABEL[st], "activity": ev["activity"],
                      "actor": ev["actor"], "ip": ev["ip"], "targets": ev["targets"][:3], "technique": tech}
                     for ev, (st, tech) in unl[:UNLINKED_MAX]],
        "unlinked_more": max(0, len(unl) - UNLINKED_MAX),
        "params": {"link_window": LINK_WINDOW, "killchain_window": KILLCHAIN_WINDOW},
        "caps": {"candidates": CAND_MAX, "campaigns": CAMPAIGNS_MAX, "members": MEMBERS_MAX, "list": LIST_MAX,
                 "evidence": EVIDENCE_MAX, "weak_values": WEAK_VALUES_MAX, "weak_values_cut": weak_cut,
                 "weak_keys": WEAK_KEYS_MAX, "weak_keys_cut": weak_keys_cut,
                 "state": STATE_MAX, "state_ttl_days": STATE_TTL // 86400, "state_keys": STATE_KEYS_MAX},
    }


def _cid(keys) -> str:
    return "K-" + hashlib.sha1("\n".join(keys).encode()).hexdigest()[:8].upper()


def _campaign(ms: list[_Cand], kc: dict, why: Counter, compromised: dict, hosting: dict, lo: float, hi: float,
              n_tied: int, ctx) -> dict:
    disp = {c.entity: c.a.get("display") or c.entity for c in ms}
    ip_n: Counter = Counter()
    asn_of = {}
    for c in ms:
        for ip, asn in c.ips.items():
            ip_n[ip] += 1
            asn_of[ip] = asn
    ips = [{"ip": ip, "asn": asn_of[ip], "network": _net(ip), "asn_name": hosting.get(asn_of[ip], ""),
            "hosting": asn_of[ip] in hosting, "sessions": n,
            "compromised": [{"entity": e, "display": disp.get(e, e)}
                            for e in sorted(e for e, (_, cip) in compromised.items() if cip == ip)[:5]]}
           for ip, n in sorted(ip_n.items(), key=lambda kv: (-kv[1], kv[0]))]
    asns = Counter(asn_of.values())
    targeted = sorted({t for c in ms for t in c.targets})
    confirmed = sorted({t for c in ms for t in c.confirmed})
    comp = sorted(({"entity": e, "display": disp.get(e, e), "at": ts, "ip": ip} for e, (ts, ip) in compromised.items()), key=lambda d: d["at"])
    pats = Counter((c.pattern["id"], c.pattern["name"]) for c in ms if c.pattern)
    uas = Counter(u for c in ms for u in c.weak["ua"])
    cisa = max((c.a.get("cisa") for c in ms if isinstance(c.a.get("cisa"), dict)),
               key=lambda x: {"strong": 3, "medium": 2, "weak": 1}.get(x.get("strength"), 0), default=None)
    worst = max(ms, key=lambda c: (_VRANK.get(c.verdict, 0), c.risk))
    attack = sorted({t for c in ms for t in (c.a["analysis"].get("attack_techniques") or ())}
                    | {t for s in kc["stages"] for t in s["attack"]})
    links = []
    for (kind, value), n in sorted(why.items(), key=lambda kv: (-kv[1], kv[0])):
        lab = LINK_LABEL.get(kind) or "same " + " and same ".join(WEAK_LABEL[k] for k in kind.split("+"))
        links.append({"kind": kind, "label": lab, "value": value, "links": n})
    links_l, links_more = _capped(links)
    members = [{"session_id": c.sid, "entity": c.entity, "display": c.a.get("display") or c.entity, "kind": c.kind,
                "start": c.start, "end": c.end, "verdict": c.verdict, "risk": c.risk, "types": list(c.a.get("types") or ()),
                "ips": list(c.ips)[:3], "pattern": c.pattern["name"] if c.pattern else None,
                "compromised": c.entity in compromised} for c in ms]
    members.sort(key=lambda m: (-_VRANK.get(m["verdict"], 0), -m["risk"], m["start"]))
    top_pat = pats.most_common(1)[0][0][1] if pats else None
    top_net = None
    if asns:
        a0 = asns.most_common(1)[0][0]
        top_net = _asn_label(a0, hosting) if len(asns) == 1 else f"{len(asns)} networks"
    first_stage = kc["progression"][0] if kc["progression"] else None
    label = " · ".join(x for x in (top_pat or (STAGE_LABEL[first_stage] if first_stage else None),
                                   top_net or (ms[0].a.get("display") if len(ms) == 1 else None)) if x) or "campaign"
    kvm = [c for c in ms if getattr(c.g, "kv", None)]
    # Key Vault principals: a campaign seen again through the same principal keeps its id
    # (only a likely-malicious Key Vault principal: a grantor or a workload that was merely in a
    # campaign once must not make every later campaign of it a continuation; comp: covers the
    # identities the campaign compromised)
    kv_keys = {f"kvp:{c.entity}" for c in kvm
               if c.kind != "probe" and c.verdict == "likely_malicious" and c.entity not in compromised}
    stm = [c for c in ms if getattr(c.g, "st", None)]
    # Azure Storage callers (identities and credentials), on the same terms as Key Vault principals
    st_keys = {f"stp:{c.entity}" for c in stm
               if c.kind != "probe" and c.verdict == "likely_malicious" and c.entity not in compromised}
    keys = sorted({f"ip:{ip}|{asn_of[ip]}" for ip in ip_n} | {f"comp:{e}" for e in compromised} | kv_keys | st_keys
                  | ({f"sess:{ms[0].sid}"} if not ip_n and not compromised and not kv_keys and not st_keys else set()))
    cid = _cid(keys)
    ent_cut = _capped(targeted, 30)
    return {
        "id": cid, "label": label, "first_seen": lo, "last_seen": hi,
        "sessions": len(ms), "members": members[:MEMBERS_MAX], "members_more": max(0, len(ms) - MEMBERS_MAX),
        "kinds": dict(Counter(c.kind for c in ms)),
        "identities": {"targeted": ent_cut[0], "targeted_more": ent_cut[1], "targeted_total": len(targeted),
                       "compromised": comp[:LIST_MAX], "compromised_more": max(0, len(comp) - LIST_MAX),
                       "credentials_confirmed": confirmed[:LIST_MAX],
                       "credentials_confirmed_more": max(0, len(confirmed) - LIST_MAX)},
        "ips": ips[:LIST_MAX], "ips_more": max(0, len(ips) - LIST_MAX), "ips_total": len(ips),
        "networks": sorted({x["network"] for x in ips if x["network"]})[:LIST_MAX],
        "asns": [{"asn": a, "name": hosting.get(a, ""), "hosting": a in hosting, "ips": n}
                 for a, n in asns.most_common(LIST_MAX)],
        "user_agents": [u for u, _ in uas.most_common(8)],
        "patterns": [[pid, name, n] for (pid, name), n in pats.most_common(8)],
        "cisa": {"strength": cisa.get("strength"), "ids": list(cisa.get("ids") or ())[:8]} if cisa else None,
        "worst_verdict": worst.verdict, "max_risk": max(c.risk for c in ms),
        "attack": attack[:16], "attack_more": max(0, len(attack) - 16),
        "links": links_l, "links_more": links_more,
        "kill_chain": {**kc, "audits_tied": n_tied},
        # only for a campaign with Key Vault members: every other campaign keeps its keys as before
        **({"keyvault": _kv_summary(kvm, kc)} if kvm else {}),
        **({"storage": _st_summary(stm, kc)} if stm else {}),
        "_keys": keys, "_sids": [c.sid for c in ms],
    }


def _kv_summary(kvm: list[_Cand], kc: dict) -> dict:
    """The campaign's Key Vault activity: its members' vaults, secrets read, critical objects,
    deletes, purges and Activity Log changes (SessionAgg.kv), and the stages it reached."""
    vaults: Counter = Counter()
    secrets = crit = deletes = purges = changes = events = 0
    for c in kvm:
        kv = c.g.kv
        events += kv.get("events", 0)
        for v, x in (kv.get("vaults") or {}).items():
            if v:
                vaults[v] += x.get("n", 0)
        ok_chg = [ch for ch in kv.get("changes") or () if ch.get("outcome") == "ok"]
        for ch in ok_chg:   # vaults known only from the Activity Log (a vault deleted, logging off)
            if ch.get("vault"):
                vaults[ch["vault"]] += 0
        secrets += kv.get("secrets_read", 0)
        crit += sum(1 for o in (kv.get("objects") or {}).values() if o.get("crit") and obj_ok(o, "read"))
        # objects deleted plus vaults deleted; purge attempts plus vaults purged
        deletes += len(kv.get("deletes") or ()) + sum(1 for ch in ok_chg if ch.get("kind") == "vault_delete")
        purges += len(kv.get("purges") or ()) + sum(1 for ch in ok_chg if ch.get("kind") == "vault_purge")
        changes += len(ok_chg)
    stages = sorted({s["stage"] for s in kc["stages"] if {"keyvault", "activity"} & set(s["sources"])}, key=STAGE_ORDER.get)
    return {"sessions": len(kvm), "events": events, "vaults": [v for v, _ in vaults.most_common(LIST_MAX)],
            "vaults_more": max(0, len(vaults) - LIST_MAX), "secrets_read": secrets, "critical": crit,
            "deletes": deletes, "purges": purges, "changes": changes, "stages": stages}


def _st_summary(stm: list[_Cand], kc: dict) -> dict:
    """The campaign's Azure Storage activity: its members' accounts, callers by kind (identities, credentials,
    anonymous), objects read, bytes out, deletes, overwrites, copies out and Activity Log changes
    (SessionAgg.st), and the stages it reached."""
    accts: Counter = Counter()
    reads = bout = deletes = overwrites = copies = changes = requests = 0
    creds = set()
    for c in stm:
        st = c.g.st
        requests += st.get("requests", 0)
        for a, n in (st.get("accounts") or {}).items():
            if a:
                accts[a] += n
        ok_chg = [ch for ch in st.get("changes") or () if ch.get("outcome") == "ok"]
        for ch in ok_chg:   # accounts known only from the Activity Log
            if ch.get("account"):
                accts[ch["account"]] += 0
        reads += st.get("objects_read", 0)
        bout += st.get("bytes_out", 0)
        deletes += st.get("objects_deleted", 0)
        overwrites += st.get("overwrite_burst", 0)
        copies += sum(n for k, n in (st.get("copies") or {}).items() if str(k).startswith("out:"))
        changes += len(ok_chg)
        if c.kind in ("cred", "anon"):
            creds.add(c.entity)
    stages = sorted({s["stage"] for s in kc["stages"] if {"storage", "activity"} & set(s["sources"])},
                    key=STAGE_ORDER.get)
    return {"sessions": len(stm), "requests": requests, "accounts": [a for a, _ in accts.most_common(LIST_MAX)],
            "accounts_more": max(0, len(accts) - LIST_MAX), "credentials": sorted(creds)[:LIST_MAX],
            "objects_read": reads, "bytes_out": bout, "objects_deleted": deletes, "overwritten": overwrites,
            "copied_out": copies, "changes": changes, "stages": stages}


# ---- across runs (state.ext["campaigns"]) --------------------------------------------------------

def _stored(ctx) -> dict[str, dict]:
    st = ctx.state
    ext = (getattr(st, "ext", None) or {}).get("campaigns") if st is not None else None
    if not isinstance(ext, dict) or ext.get("version") != CAMPAIGNS_VERSION:
        return {}
    return {c["id"]: c for c in ext.get("campaigns") or () if isinstance(c, dict) and c.get("id")}


def _remember(state, camps: list[dict], stored: dict[str, dict], window: tuple[float, float]) -> int:
    """Fold this run's campaigns into state.ext["campaigns"]; returns how many were evicted.

    Each record keeps the windows it was counted in (``WINDOWS_MAX``, ``windows_more``): a run whose
    window overlaps one already counted (a re-scored or overlapping range) adds no run and only
    the sessions that window did not have yet, so re-learning a window changes nothing."""
    recs = {k: dict(v) for k, v in stored.items()}
    wlo, whi = window
    for cp in camps:
        r = recs.get(cp["id"]) or {"id": cp["id"], "first_seen": cp["first_seen"], "last_seen": cp["last_seen"],
                                   "keys": [], "runs": 0, "sessions": 0}
        wins = [list(w) for w in r.get("windows") or ()]
        hit = next((w for w in wins if wlo <= w[1] and whi >= w[0]), None)
        if hit is not None:
            add_runs, add_sessions = 0, max(0, cp["sessions"] - hit[2])
            hit[0], hit[1], hit[2] = min(hit[0], wlo), max(hit[1], whi), max(hit[2], cp["sessions"])
        else:
            add_runs, add_sessions = 1, cp["sessions"]
            wins.append([wlo, whi, cp["sessions"]])
            if len(wins) > WINDOWS_MAX:
                wins.sort(key=lambda w: (w[1], w[0]))
                r["windows_more"] = r.get("windows_more", 0) + len(wins) - WINDOWS_MAX
                wins = wins[-WINDOWS_MAX:]
        r["first_seen"] = min(r["first_seen"], cp["first_seen"])
        r["last_seen"] = max(r["last_seen"], cp["last_seen"])
        keys = list(r.get("keys") or ())
        have = set(keys)
        for k in cp["_keys"]:
            if k not in have and len(keys) < STATE_KEYS_MAX:
                keys.append(k)
                have.add(k)
            elif k not in have and hit is None:   # counted once per window
                r["keys_more"] = r.get("keys_more", 0) + 1
        r.update({"keys": keys, "runs": r.get("runs", 0) + add_runs, "sessions": r.get("sessions", 0) + add_sessions,
                  "windows": wins,
                  "label": cp["label"], "worst_verdict": cp["worst_verdict"],
                  "max_risk": max(r.get("max_risk", 0), cp["max_risk"]),
                  "stages": sorted(set(r.get("stages") or ()) | set(cp["kill_chain"]["progression"]), key=STAGE_ORDER.get)})
        recs[cp["id"]] = r
    newest = max((r["last_seen"] for r in recs.values()), default=0.0)
    old = state.ext.get("campaigns") if isinstance(state.ext.get("campaigns"), dict) else {}
    evicted = 0
    for k in [k for k, r in recs.items() if r["last_seen"] < newest - STATE_TTL]:
        del recs[k]
        evicted += 1
    if len(recs) > STATE_MAX:
        drop = sorted(recs, key=lambda k: (recs[k]["last_seen"], k))[:len(recs) - STATE_MAX]
        for k in drop:
            del recs[k]
        evicted += len(drop)
    state.ext["campaigns"] = {"version": CAMPAIGNS_VERSION,
                              "campaigns": sorted(recs.values(), key=lambda r: (r["first_seen"], r["id"])),
                              "evicted": (old.get("evicted", 0) if old.get("version") == CAMPAIGNS_VERSION else 0) + evicted,
                              "caps": {"campaigns": STATE_MAX, "ttl_days": STATE_TTL // 86400, "keys": STATE_KEYS_MAX,
                                       "windows": WINDOWS_MAX}}
    return evicted


def stored_rows(state) -> list[dict]:
    """The campaigns a baseline remembers, newest first (entraprintstate action=campaigns)."""
    ext = (getattr(state, "ext", None) or {}).get("campaigns") or {}
    return sorted(ext.get("campaigns") or (), key=lambda r: (-r.get("last_seen", 0), r.get("id", "")))


@step("post", "campaigns")
def campaigns_step(report: dict, ctx) -> None:
    if ctx.prog is not None:
        ctx.prog.step("campaigns", "Grouping anomalies into campaigns and building their kill chains")
    report["blocks"]["campaigns"] = build(report, ctx)


def summary_lines(block: dict, n: int = 10) -> list[str]:
    """A short text summary of the block for the CLI."""
    if not block or not block.get("available") or not block.get("campaigns_total"):
        return []
    st = block["state"]
    out = [f"{block['campaigns_total']} campaigns from {block['sessions_in_campaigns']} of {block['candidates']} "
           f"suspicious sessions ({st['new']} new, {st['continuing']} continuing)"]
    if (block.get("audits") or {}).get("source") == "sessions":
        out.append("  (session aggregates: only the audit events joined to sessions are linked; "
                   "the raw logs link more of the kill chain)")
    for c in block["campaigns"][:n]:
        chain = " > ".join(STAGE_LABEL[s] for s in c["kill_chain"]["progression"])
        out.append(f"  {c['id']} {c['status']:<10} risk={c['max_risk']:>2} {c['worst_verdict'].upper():<16} "
                   f"sessions={c['sessions']:<3} {c['label']}")
        out.append(f"      {chain}")
    return out
