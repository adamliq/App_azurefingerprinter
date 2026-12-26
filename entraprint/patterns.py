"""The known-pattern library: which named behaviour a session is (DESIGN.md, "Known-pattern library").

PLoB says a session is *different*; the library says *what it is*: a password spray, MFA fatigue,
an adversary-in-the-middle replay, device-code phishing, a consent grab, or (just as useful to an
analyst) a scheduled workload or an ordinary person at their desk.

Every pattern is **data**: a ``PatternDef`` of plain strings and numbers, so the library
round-trips through JSON (``entraprint patterns list --json``), an operator can add or override
patterns with ``--patterns FILE`` (``Config.pattern_file``), and the page shows the very same
definitions. No pattern is a Python function, and pattern ids are never embedding tokens, so
editing the library never invalidates a baseline.

A pattern is evaluated against a ``PatternView``: the session's signals (kind -> highest
severity), a flat dict of ``PATTERN_FEATURES`` computed from its ``SessionAgg`` (plus the
identity's history in the baseline), and its identity kind. Everything is pure Python and
bounded: one view per session, a few dozen predicate tests, the top ``pattern_top_k`` matches
kept. Adapted from webprint's ``patterns.py`` (its section 13.4); what differs and why is in
DESIGN.md, "Known-pattern library".
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Sequence

from .catalogue import PRIVILEGED_ROLES, ST_SIGNAL_IDS, is_pim_activation, privileged_role
from .config import HOSTING_ASNS, LEGACY_CLIENTS, SENSITIVE_RESOURCES, Config, is_scripted
from .keyvault import obj_ok

FAMILIES = ("attack", "abuse", "benign")
FAMILY_ORDER = {f: i for i, f in enumerate(FAMILIES)}
CONFIDENCES = ("low", "medium", "high")
PRED_KINDS = ("sig", "f", "kind")
OPS = (">=", "<=", "==")
# "cred" / "anon": an Azure Storage credential (account key, SAS, local user) or anonymous caller
# (storage.py; sessions of their own, no sign-in)
KINDS = ("user", "sp", "mi", "probe", "cred", "anon")

# Every signal kind fingerprint.py emits (a predicate naming another kind is a typo).
SIGNAL_KINDS = (
    "new_identity", "novel_country", "novel_network", "novel_ip", "novel_app", "novel_resource", "novel_client",
    "novel_platform", "novel_credential", "unusual_hour", "rare_network", "novel_access_path", "rare_app",
    "external_app", "hosting_network", "impossible_travel", "resource_burst", "failure_burst", "user_enumeration",
    "credential_validation", "distributed_spray", "client_id_spoofing", "machine_tempo", "mfa_fatigue",
    "auth_cycling", "legacy_auth", "risky_protocol", "risky_sign_in", "ca_failure", "ca_evasion", "ca_probing",
    "ca_not_applied", "ca_gap_client", "ca_report_only", "session_multi_network", "device_code_lineage",
    "device_registration", "new_device_prt", "dev_tool_client", "risky_change", "config_weakening",
    "bulk_change", "trusted_location_mfa_skip", "scripted_client", "client_switch", "ip_churn",
    "high_failure_ratio", "disabled_account", "break_glass_use", "threat_intel_ip", "dormant_identity",
    "volume_spike", "changed_then_used",
    # Azure Key Vault (keyvault.py; catalogue.KV_SIGNAL_IDS)
    "kv_bulk_read", "kv_enum_then_read", "kv_new_vault", "kv_new_object", "kv_coverage_growth", "kv_first_critical",
    "kv_cross_vault", "kv_cert_key_read", "kv_denied_then_success", "kv_access_probing", "kv_firewall_denied",
    "kv_from_new_ip", "kv_new_client", "kv_crypto_unusual", "kv_tamper", "kv_backup", "kv_delete_burst", "kv_purge",
    "kv_recover_ctrl", "kv_access_grant", "kv_grant_then_use", "kv_rbac_model_change", "kv_network_weakened",
    "kv_private_endpoint_change", "kv_logging_disabled", "kv_flood", "kv_key_release",
)
KV_SIGNAL_KINDS = tuple(k for k in SIGNAL_KINDS if k.startswith("kv_"))
# Azure Storage (storage.py; catalogue.ST_SIGNAL_IDS, less the run-level findings of streport.py)
ST_SIGNAL_KINDS = tuple(k for k in ST_SIGNAL_IDS if k not in ("st_silence", "st_malware"))
SIGNAL_KINDS = SIGNAL_KINDS + ST_SIGNAL_KINDS

# The features a predicate "f" can test, computed by ``features()`` from the SessionAgg. Stable
# names; shares are over the session's sign-ins.
PATTERN_FEATURES: tuple[str, ...] = (
    "sign_ins", "successes", "failures", "interrupts", "interactive", "failure_ratio", "duration_s",
    "distinct_ips", "ok_ips", "distinct_asns", "countries", "distinct_apps", "distinct_resources",
    "sensitive_resources", "hosting_share", "scripted_share", "browser_share",
    "ropc", "device_code", "legacy", "mfa", "single_factor", "mfa_failures",
    "ca_failures", "ca_blocks", "ca_evasions", "trusted_ips", "report_only",
    "accounts_tried", "unknown_names", "accounts_tested", "passwords_confirmed", "app_targets",
    "spoofed_ids", "tempo", "spray_sources", "resource_burst", "cred_keys", "devices", "known_devices",
    "guest", "external", "agents", "disabled_attempts", "changed_before",
    "audits", "role_changes", "privileged_role_changes", "consents", "admin_consents", "app_credentials", "mfa_changes",
    "ca_changes", "user_changes", "accounts_created", "deletions", "device_changes",
    "history", "signals", "strong_signals", "cluster_identities",
)
# Azure Key Vault features (``kv_features``: 0 for a session without Key Vault events, so a pattern
# that needs one never applies to it). Counts are over the session's data-plane requests and its
# Activity Log changes; ``kv_history`` is the identity's Key Vault sessions in the baseline and
# ``kv_no_history`` is 1 when the baseline holds no Key Vault history at all (an old baseline, or
# none): breadth and novelty cannot be compared, so attack patterns that rest on them hold back.
KV_FEATURES: tuple[str, ...] = (
    "kv_events", "kv_ok", "kv_vaults", "kv_objects", "kv_secrets_read", "kv_read_burst", "kv_lists",
    "kv_list_then_read", "kv_vault_burst", "kv_critical", "kv_crypto", "kv_sign", "kv_writes", "kv_deletes",
    "kv_delete_burst", "kv_purges", "kv_backups", "kv_restores", "kv_denied", "kv_firewall", "kv_throttled",
    "kv_changes", "kv_grants", "kv_logging_changes", "kv_config_changes", "kv_granted_before", "kv_history",
    "kv_strong_signals", "kv_no_history",
)
# Azure Storage features (``st_features``: 0 for a session without storage events, so a pattern that
# needs one never applies to it). Counts are over the session's storage aggregate (SessionAgg.st:
# data-plane requests folded per caller and window, and its Activity Log changes); sizes in MiB;
# ``st_history`` is the caller's storage sessions in the baseline (an identity or a credential:
# storage.StStore) and ``st_no_history`` is 1 when the baseline holds no storage history at all.
# ``st_hunt_requests`` / ``st_hunt_ok``: the requests and successes of the anonymous blob-hunting sources
# alone (storage.aggregate_st "hunt"): an account's anonymous callers share one session, so st_anon_ok
# counts every reader, the CDN visitors included.
ST_FEATURES: tuple[str, ...] = (
    "st_requests", "st_ok", "st_accounts", "st_containers", "st_objects_read", "st_objects_written",
    "st_objects_deleted", "st_mib_out", "st_mib_in", "st_read_burst", "st_mib_burst", "st_lists",
    "st_list_then_read", "st_acct_burst", "st_delete_burst", "st_overwrite_burst", "st_snapshot_deletes",
    "st_copies_out", "st_denied", "st_denied_then_success", "st_anonymous", "st_anon_ok", "st_key_requests",
    "st_sas_requests", "st_exe_uploads", "st_changes", "st_list_keys", "st_sas_issued", "st_grants",
    "st_logging_changes", "st_protection_changes", "st_config_changes", "st_account_deletes", "st_history",
    "st_strong_signals", "st_no_history", "st_hunt_requests", "st_hunt_ok",
)
PATTERN_FEATURES = PATTERN_FEATURES + KV_FEATURES + ST_FEATURES
FSET = frozenset(PATTERN_FEATURES)
# features that need AuditLogs in the run (coverage, see Matcher.match)
AUDIT_FEATURES = frozenset({"audits", "role_changes", "privileged_role_changes", "consents", "admin_consents", "app_credentials", "mfa_changes", "ca_changes",
                            "user_changes", "accounts_created", "deletions", "device_changes",
                            "changed_before"})
AUDIT_SIGNALS = frozenset({"risky_change", "config_weakening", "bulk_change", "changed_then_used"})

_ID_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_")


# ============================================================================ definitions

def _jnum(x) -> float | int:
    x = float(x)
    return int(x) if x == int(x) else x


@dataclass(frozen=True)
class Pred:
    """One test. ``sig``: the signal ``arg`` with a highest severity ``op value`` (absent = 0,
    so ``op="<=", value=0`` means "no such signal"); ``f``: the feature ``arg`` ``op value``;
    ``kind``: the identity kind is one of ``arg`` (comma-separated)."""
    what: str
    arg: str
    op: str = ">="
    value: float = 1.0
    weight: float = 1.0
    text: str = ""           # explanation; "{v}" is replaced by the observed value

    def to_dict(self) -> dict:
        d = {"what": self.what, "arg": self.arg}
        if self.op != ">=":
            d["op"] = self.op
        if self.value != 1.0:
            d["value"] = _jnum(self.value)
        if self.weight != 1.0:
            d["weight"] = _jnum(self.weight)
        if self.text:
            d["text"] = self.text
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Pred":
        if not isinstance(d, dict):
            raise ValueError(f"a predicate must be an object, got {d!r}")
        unknown = set(d) - {"what", "arg", "op", "value", "weight", "text"}
        if unknown:
            raise ValueError(f"predicate: unknown keys {sorted(unknown)}")
        try:
            p = cls(str(d.get("what", "")), str(d.get("arg", "")), str(d.get("op", ">=")),
                    float(d.get("value", 1.0)), float(d.get("weight", 1.0)), str(d.get("text", "")))
        except (TypeError, ValueError) as e:
            raise ValueError(f"predicate {d!r}: {e}") from None
        p.validate()
        return p

    def validate(self) -> None:
        if self.what not in PRED_KINDS:
            raise ValueError(f"predicate kind {self.what!r} is not one of {PRED_KINDS}")
        if self.op not in OPS:
            raise ValueError(f"predicate op {self.op!r} is not one of {OPS}")
        if self.what == "f" and self.arg not in FSET:
            raise ValueError(f"unknown pattern feature {self.arg!r}")
        if self.what == "sig" and self.arg not in SIGNAL_KINDS:
            raise ValueError(f"unknown signal kind {self.arg!r}")
        if self.what == "kind" and not (self.arg and set(self.arg.split(",")) <= set(KINDS)):
            raise ValueError(f"unknown identity kinds {self.arg!r}")
        if self.weight < 0:
            raise ValueError(f"predicate {self.arg!r}: negative weight")


@dataclass(frozen=True)
class PatternDef:
    id: str                          # "password_spray"; lower-case [a-z0-9_]+
    name: str
    family: str                      # attack | abuse | benign
    kinds: tuple[str, ...]           # identity kinds it can describe
    require: tuple[Pred, ...] = ()   # all must hold
    any_of: tuple[Pred, ...] = ()    # at least one must hold (when non-empty)
    support: tuple[Pred, ...] = ()   # weighted evidence for
    against: tuple[Pred, ...] = ()   # weighted evidence against
    mitre: tuple[str, ...] = ()
    catalogue: tuple[str, ...] = ()  # Entra ID detection catalogue ids (catalogue.py)
    max_confidence: str = "high"     # "medium" when sign-in logs cannot prove the pattern
    note: str = ""                   # one plain sentence for the analyst

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "family": self.family, "kinds": list(self.kinds),
                "require": [p.to_dict() for p in self.require], "any_of": [p.to_dict() for p in self.any_of],
                "support": [p.to_dict() for p in self.support], "against": [p.to_dict() for p in self.against],
                "mitre": list(self.mitre), "catalogue": list(self.catalogue),
                "max_confidence": self.max_confidence, "note": self.note}

    @classmethod
    def from_dict(cls, d: dict) -> "PatternDef":
        """Validates every field; unknown keys are rejected."""
        if not isinstance(d, dict):
            raise ValueError("a pattern must be a JSON object")
        unknown = set(d) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"pattern {d.get('id')!r}: unknown keys {sorted(unknown)}")
        for k in ("id", "name", "family", "kinds"):
            if k not in d:
                raise ValueError(f"pattern {d.get('id')!r}: missing {k!r}")

        def preds(k):
            v = d.get(k, ())
            if not isinstance(v, (list, tuple)):
                raise ValueError(f"pattern {d.get('id')!r}: {k} must be a list")
            return tuple(Pred.from_dict(x) for x in v)

        def strs(k):
            v = d.get(k, ())
            if isinstance(v, str) or not isinstance(v, (list, tuple)):
                raise ValueError(f"pattern {d.get('id')!r}: {k} must be a list of strings")
            return tuple(str(x) for x in v)
        p = cls(id=str(d["id"]), name=str(d["name"]), family=str(d["family"]), kinds=strs("kinds"),
                require=preds("require"), any_of=preds("any_of"), support=preds("support"),
                against=preds("against"), mitre=strs("mitre"), catalogue=strs("catalogue"),
                max_confidence=str(d.get("max_confidence", "high")), note=str(d.get("note", "")))
        p.validate()
        return p

    def validate(self) -> None:
        if not self.id or not set(self.id) <= _ID_CHARS:
            raise ValueError(f"pattern id {self.id!r}: lower-case [a-z0-9_]+ only")
        if not self.name:
            raise ValueError(f"pattern {self.id}: empty name")
        if self.family not in FAMILIES:
            raise ValueError(f"pattern {self.id}: family {self.family!r} not in {FAMILIES}")
        if not self.kinds or not set(self.kinds) <= set(KINDS):
            raise ValueError(f"pattern {self.id}: kinds {self.kinds!r} (allowed: {KINDS})")
        if self.max_confidence not in CONFIDENCES:
            raise ValueError(f"pattern {self.id}: max_confidence {self.max_confidence!r}")
        if not (self.require or self.any_of):
            raise ValueError(f"pattern {self.id}: needs at least one require or any_of predicate")
        for p in self.require + self.any_of + self.support + self.against:
            p.validate()


# --- library helpers (data only: each returns a Pred) ----------------------------------------

def _s(kind: str, w: float = 1.0, sev: float = 1.0, text: str = "") -> Pred:
    return Pred("sig", kind, ">=", sev, w, text)


def _no(kind: str, w: float = 1.0, text: str = "") -> Pred:
    return Pred("sig", kind, "<=", 0, w, text)


def _f(name: str, op: str, value: float, w: float = 1.0, text: str = "") -> Pred:
    return Pred("f", name, op, value, w, text)


VALID = "T1078.004 Valid Accounts: Cloud Accounts"
SPRAY = "T1110.003 Brute Force: Password Spraying"
_NOT_PERSON = "a scripted HTTP client"
_ROLE_IDS = tuple(sorted(set(PRIVILEGED_ROLES.values())))

LIBRARY: tuple[PatternDef, ...] = (
    # ------------------------------------------------------------------ credential attacks
    PatternDef(
        "password_spray", "Password spray", "attack", ("probe", "user"),
        any_of=(_s("credential_validation", 4, text="credentials tested against many accounts from one network"),
                _f("cluster_identities", ">=", 3, 4, "one of {v:.0f} identities with near-identical sessions (CLUSTER)")),
        support=(_f("accounts_tested", ">=", 10, text="{v:.0f} accounts tested"),
                 _f("failure_ratio", ">=", 0.8, text="{v:.0%} of attempts failed"),
                 _f("passwords_confirmed", ">=", 1, 2, "the password was right for {v:.0f} account(s)"),
                 _s("client_id_spoofing", text="random client ids (past app-scoped Conditional Access)"),
                 _f("ropc", ">=", 1, text="ROPC (password sent by a script)"),
                 _f("hosting_share", ">=", 0.5, text="from a hosting network")),
        against=(_f("app_targets", ">=", 3, 1, "mostly app secrets (the secret-testing pattern describes it)"),
                 _f("failure_ratio", "<=", 0.2, 2, "most sign-ins succeeded")),
        mitre=(SPRAY,), catalogue=("SIN-001", "SIN-003"),
        note="One network tries a password or two against many accounts; a 50076/50079 means the password was right."),
    PatternDef(
        "distributed_spray", "Spray over residential proxies", "attack", ("probe",),
        require=(_s("distributed_spray", 3, text="one of many networks each trying one or two accounts"),),
        support=(_f("sign_ins", "<=", 3, text="only {v:.0f} attempt(s) from this network"),
                 _f("hosting_share", "<=", 0, text="a residential/ISP network, not hosting"),
                 _f("failure_ratio", ">=", 0.9, text="{v:.0%} failed")),
        mitre=(SPRAY, "T1090.002 Proxy: External Proxy"), catalogue=("SIN-001",),
        note="A spray spread thin over residential proxies: no single source stands out, so blocking networks won't help."),
    PatternDef(
        "brute_force", "Brute force / password guessing", "attack", ("user", "probe"),
        any_of=(_s("failure_burst", 2, text="a burst of failed sign-ins"),
                _s("high_failure_ratio", 2, text="most sign-ins failed")),
        support=(_f("failures", ">=", 20, text="{v:.0f} failures"),
                 _s("machine_tempo", text="machine speed"),
                 _f("scripted_share", ">=", 0.5, text=_NOT_PERSON),
                 _f("successes", ">=", 1, text="then a sign-in succeeded")),
        against=(_f("accounts_tested", ">=", 5, 2, "many accounts (the spray pattern describes it)"),
                 _s("user_enumeration", 2, text="made-up names (the enumeration pattern describes it)")),
        mitre=("T1110.001 Brute Force: Password Guessing", "T1110.004 Brute Force: Credential Stuffing"),
        catalogue=("SIN-002",),
        note="Many wrong passwords for one account, or many accounts tried with different passwords."),
    PatternDef(
        "account_enumeration", "Account enumeration", "attack", ("probe",),
        require=(_s("user_enumeration", 3, text="sign-in attempts for account names that don't exist"),),
        support=(_f("unknown_names", ">=", 20, text="{v:.0f} made-up account names"),
                 _s("machine_tempo", text="machine speed"),
                 _f("scripted_share", ">=", 0.5, text=_NOT_PERSON),
                 _f("hosting_share", ">=", 0.5, text="from a hosting network"),
                 _f("accounts_tested", ">=", 1, text="real accounts among them ({v:.0f})")),
        mitre=("T1589.002 Gather Victim Identity Information: Email Addresses", "T1087.004 Account Discovery: Cloud Account"),
        catalogue=("SIN-001",),
        note="Guessing which account names exist before spraying them."),
    PatternDef(
        "secret_testing", "Leaked workload secrets tried", "attack", ("probe",),
        require=(_f("app_targets", ">=", 1, 2, "client secrets of {v:.0f} app(s) tried"),),
        any_of=(_s("credential_validation", 1, text="credentials tested from one network"),
                _s("ca_failure", 1, text="refused by Conditional Access for workload identities")),
        support=(_f("app_targets", ">=", 3, 2, "{v:.0f} apps' secrets from one network"),
                 _f("hosting_share", ">=", 0.5, text="from a hosting network")),
        mitre=("T1552.001 Unsecured Credentials: Credentials In Files", "T1078.004 Valid Accounts: Cloud Accounts"),
        catalogue=("SPI-003", "SIN-003"),
        note="App secrets leaked from a repository, CI log or AI tooling, tried one after another."),
    PatternDef(
        "mfa_fatigue", "MFA fatigue", "attack", ("user",),
        require=(_s("mfa_fatigue", 3, text="repeated MFA denials"),),
        support=(_f("mfa_failures", ">=", 5, text="{v:.0f} MFA denials or timeouts"),
                 _f("successes", ">=", 1, 2, "then a sign-in succeeded"),
                 _s("novel_network", text="from a network new for this identity"),
                 _s("unusual_hour", text="at an unusual hour")),
        mitre=("T1621 Multi-Factor Authentication Request Generation",), catalogue=("SIN-019",),
        note="Push after push until the user approves one: the password is already known."),
    # ------------------------------------------------------------------ sessions and tokens
    PatternDef(
        "aitm_token_replay", "Adversary-in-the-middle / token replay", "attack", ("user",),
        any_of=(_s("session_multi_network", 4, 3, text="one sign-in session used from two networks"),
                _s("impossible_travel", 3, text="impossible travel between successful sign-ins")),
        support=(_s("hosting_network", 2, text="from a hosting network"),
                 _s("novel_network", text="a network new for this identity"),
                 _s("scripted_client", text=_NOT_PERSON),
                 _s("risky_sign_in", text="Identity Protection risk"),
                 _s("risky_change", text="then a change this identity never made")),
        against=(_s("device_code_lineage", 2, text="a device-code flow (the device-code pattern describes it)"),),
        mitre=("T1557 Adversary-in-the-Middle", "T1539 Steal Web Session Cookie",
               "T1550.004 Use Alternate Authentication Material: Web Session Cookie"),
        catalogue=("SIN-020", "SIN-011"), max_confidence="medium",
        note="A phished session cookie or refresh token replayed from the attacker's network; tokens are never logged, "
             "so the replay is inferred."),
    PatternDef(
        "impossible_travel", "Impossible travel", "attack", ("user",),
        require=(_s("impossible_travel", 3, text="impossible travel between successful sign-ins"),),
        support=(_s("novel_country", text="a country new for this identity"),
                 _s("hosting_network", text="from a hosting network"),
                 _s("novel_network", text="a network new for this identity")),
        against=(_s("session_multi_network", 1, text="the same sign-in session (the replay pattern describes it)"),),
        mitre=(VALID,), catalogue=("SIN-011",), max_confidence="medium",
        note="Two successful sign-ins too far apart for the time between them; VPNs and mobile carriers can cause it."),
    PatternDef(
        "device_code_phishing", "Device-code phishing", "attack", ("user",),
        any_of=(_s("device_code_lineage", 3, text="device-code tokens redeemed from a new IP"),
                _f("device_code", ">=", 1, 1, "a device-code sign-in")),
        support=(_s("device_registration", 2, text="then a device registration (a PRT that survives revocation)"),
                 _s("new_device_prt", 2, text="a new device's Primary Refresh Token"),
                 _s("ca_gap_client", text="the Authentication Broker from an unmanaged device"),
                 _s("hosting_network", text="from a hosting network"),
                 _s("novel_country", text="from a new country")),
        mitre=("T1566.002 Phishing: Spearphishing Link", "T1528 Steal Application Access Token",
               "T1098.005 Account Manipulation: Device Registration"),
        catalogue=("SIN-020", "AUD-069"),
        note="The user typed the attacker's code; the attacker's poller got the tokens (Storm-2372 / EvilTokens style)."),
    PatternDef(
        "consent_phishing", "Consent phishing (illicit consent grant)", "attack", ("user", "sp"),
        any_of=(_s("external_app", 5, text="first sign-in of an app registered in another tenant"),
                _f("consents", ">=", 1, 3, "consent granted to an application")),
        support=(_s("rare_app", 2, text="an app nobody else in the tenant uses"),
                 _s("risky_change", text="a change this identity never made before"),
                 _s("novel_app", text="an app new for this identity"),
                 _f("sensitive_resources", ">=", 1, text="tokens for Graph or another sensitive resource")),
        # what tells administration from phishing: a user's own consent to a foreign app, from
        # somewhere new. An administrator's tenant-wide consent from a network they use is the job.
        against=(_f("admin_consents", ">=", 1, 2, "an administrator's tenant-wide consent"),
                 _no("novel_network", 1, "from a network this identity uses")),
        mitre=("T1528 Steal Application Access Token", "T1566.002 Phishing: Spearphishing Link"),
        catalogue=("AUD-045", "AUD-046"),
        note="A user consents to an 'AI assistant' registered in the attacker's tenant; the app then reads mail with its own secret."),
    PatternDef(
        "legacy_protocol_abuse", "Legacy-protocol abuse", "attack", ("user", "probe"),
        require=(_f("legacy", ">=", 1, 2, "{v:.0f} legacy-protocol sign-in(s)"),),
        support=(_s("legacy_auth", text="legacy authentication (no MFA possible)"),
                 _f("failures", ">=", 1, text="{v:.0f} failed"),
                 _s("scripted_client", text=_NOT_PERSON),
                 _s("ca_failure", text="refused by Conditional Access"),
                 _f("hosting_share", ">=", 0.5, text="from a hosting network")),
        against=(_s("auth_cycling", 2, text="method cycling (the adaptive-agent pattern describes it)"),),
        mitre=(VALID, "T1110 Brute Force"), catalogue=("SIN-018",),
        note="IMAP, POP, SMTP AUTH or ActiveSync: a password alone gets in, so sprayers and agents try them."),
    PatternDef(
        "ropc_scripted_sign_in", "ROPC / scripted sign-in", "attack", ("user",),
        any_of=(_f("ropc", ">=", 1, 2, "{v:.0f} ROPC sign-in(s): a password sent by a script"),
                _s("scripted_client", 1, text="user sign-ins from a scripted HTTP client")),
        support=(_s("hosting_network", text="from a hosting network"),
                 _s("novel_network", text="a network new for this identity"),
                 _s("dev_tool_client", text="admin/developer tools this user never used"),
                 _f("failures", ">=", 1, text="{v:.0f} failed attempts"),
                 _s("ca_failure", text="refused by Conditional Access")),
        against=(_s("auth_cycling", 2, text="method cycling (the adaptive-agent pattern describes it)"),
                 _f("cluster_identities", ">=", 3, 2, "a CLUSTER across identities (the spray pattern describes it)")),
        mitre=("T1059.009 Command and Scripting Interpreter: Cloud API", VALID), catalogue=("SIN-018",),
        note="A person signs in with a browser or an Office app; ROPC and HTTP libraries are scripts."),
    PatternDef(
        "hosting_sign_in", "Sign-in from a hosting network", "attack", ("user",),
        require=(_s("hosting_network", 2, text="user sign-ins from a hosting/VPS network"),
                 _f("successes", ">=", 1, 0, "{v:.0f} succeeded")),
        support=(_s("risky_sign_in", 2, text="Identity Protection risk"),
                 _s("novel_country", text="a country new for this identity"),
                 _s("rare_network", text="a network no other identity uses"),
                 _s("scripted_client", text=_NOT_PERSON)),
        mitre=(VALID,), catalogue=("SIN-013",), max_confidence="medium",
        note="People sign in from ISPs and offices; a VPS is where phishing kits and sprayers run (unless it is your VPN)."),
    PatternDef(
        "sp_credential_abuse", "Workload credential abuse", "attack", ("sp", "mi"),
        any_of=(_s("novel_credential", 3, text="a credential this identity never used"),
                _s("ca_evasion", 3, text="refused by Conditional Access, then in from another network"),
                _s("novel_network", 2, text="a network new for this workload")),
        support=(_s("novel_resource", 2, text="resources new for this workload"),
                 _f("sensitive_resources", ">=", 1, text="Key Vault, ARM or Graph"),
                 _s("changed_then_used", 2, text="used right after its credentials changed"),
                 _s("novel_country", text="a country new for this workload"),
                 _s("rare_network", text="a network no other identity uses"),
                 _s("novel_ip", text="IPs new for this workload")),
        against=(_s("external_app", 2, text="a third-party app (the consent pattern describes it)"),),
        mitre=(VALID, "T1098.001 Account Manipulation: Additional Cloud Credentials"),
        catalogue=("SPI-001", "SPI-002", "SPI-006", "COR-012"),
        note="A new or leaked secret used from where the workload never runs."),
    # ------------------------------------------------------------------ evasion and agents
    PatternDef(
        "ca_policy_gap", "Conditional Access gap hunting", "attack", ("user", "sp"),
        any_of=(_s("ca_evasion", 3, text="got past Conditional Access by changing the sign-in"),
                _s("ca_probing", 2, text="Conditional Access refused several combinations"),
                _s("ca_gap_client", 2, text="a compliance-bypass client from an unmanaged device"),
                _s("trusted_location_mfa_skip", 3, text="MFA skipped thanks to a trusted location")),
        support=(_s("ca_failure", text="refusals first"),
                 _s("unusual_hour", text="at an unusual hour"),
                 _s("ca_not_applied", text="no policy applied"),
                 _s("novel_platform", text="a device platform new for this identity"),
                 _s("ca_report_only", text="a report-only policy would have stopped it")),
        # no policy is changed here (that is T1556.009, the security_weakening pattern and the CA
        # changes of the kill chain): valid credentials used where the policies leave a gap
        mitre=(VALID, "T1550.001 Use Alternate Authentication Material: Application Access Token"),
        catalogue=("SIN-004", "SIN-016", "SIN-017"),
        note="After a refusal, the platform, client or network is changed until a combination no policy covers gets in."),
    PatternDef(
        "adaptive_agent", "Adaptive automated attack (agent)", "attack", ("user", "probe"),
        any_of=(_s("auth_cycling", 4, text="sign-in methods cycled after refusals"),
                _s("client_switch", 4, text="client changed mid-session (user-agent spoofing)")),
        support=(_s("ca_evasion", text="then past Conditional Access"),
                 _s("scripted_client", text=_NOT_PERSON),
                 _s("legacy_auth", text="legacy protocols tried"),
                 _f("ropc", ">=", 1, text="ROPC tried"),
                 _s("machine_tempo", text="machine speed"),
                 _f("agents", ">=", 1, text="an AI agent identity")),
        mitre=("T1110 Brute Force", "T1036 Masquerading",
               "T1550.001 Use Alternate Authentication Material: Application Access Token"),
        catalogue=("SIN-004",),
        note="An agent (ARTEX-style) adapts after each refusal: people retry the same way, agents switch methods."),
    # ------------------------------------------------------------------ changes (AuditLogs)
    PatternDef(
        "privileged_role_change", "Privileged role change after sign-in", "attack", ("user", "sp"),
        require=(_f("privileged_role_changes", ">=", 1, 3, "{v:.0f} privileged role assignment(s)"),),
        support=(_s("risky_change", 2, text="a change this identity never made before"),
                 _f("role_changes", ">=", 2, text="{v:.0f} role changes in the session"),
                 _s("novel_network", text="from a network new for this identity"),
                 _s("hosting_network", text="from a hosting network"),
                 _s("session_multi_network", text="in a replayed session"),
                 _s("dev_tool_client", text="through admin/developer tools"),
                 _s("unusual_hour", text="at an unusual hour")),
        against=(_f("strong_signals", "<=", 0, 2, "otherwise a routine session"),),
        mitre=("T1098.003 Account Manipulation: Additional Cloud Roles",),
        catalogue=_ROLE_IDS + ("AUD-056", "AUD-057", "AUD-058"),
        note="Roles outlive a password reset: an attacker who gets in adds an admin role to keep access."),
    PatternDef(
        "persistence_after_sign_in", "Persistence after an unusual sign-in", "attack", ("user", "sp"),
        require=(_s("risky_change", 2, text="a change this identity never made before"),),
        any_of=(_f("mfa_changes", ">=", 1, 2, "a new MFA method"),
                _f("app_credentials", ">=", 1, 2, "a new app credential"),
                _f("device_changes", ">=", 1, 2, "a registered device"),
                _f("accounts_created", ">=", 1, 2, "an account created or re-enabled")),
        support=(_s("novel_network", text="from a network new for this identity"),
                 _s("novel_country", text="from a country new for this identity"),
                 _s("hosting_network", 2, text="from a hosting network"),
                 _s("session_multi_network", 2, text="in a replayed session"),
                 _s("changed_then_used", text="right after a help-desk change")),
        mitre=("T1098.005 Account Manipulation: Device Registration",
               "T1556.006 Modify Authentication Process: Multi-Factor Authentication",
               "T1098.001 Account Manipulation: Additional Cloud Credentials"),
        catalogue=("AUD-001", "AUD-013", "AUD-037", "AUD-069"),
        note="An MFA method, app secret or device added from where this identity never works outlives a password reset."),
    PatternDef(
        "changed_then_used", "Account changed, then used unusually", "attack", ("user", "sp"),
        require=(_s("changed_then_used", 4, text="unusual sign-in right after a change made to this identity"),),
        support=(_s("hosting_network", text="from a hosting network"),
                 _s("novel_network", text="a network new for this identity"),
                 _s("risky_change", text="then a change this identity never made")),
        mitre=(VALID, "T1098 Account Manipulation", "T1656 Impersonation"),
        catalogue=("COR-001", "COR-002", "COR-003", "COR-004", "COR-012"),
        note="A help-desk reset, a Temporary Access Pass, a new secret or a new account, then a sign-in unlike the identity: "
             "a vished help desk, or an attacker using what it just created."),
    PatternDef(
        "dormant_reactivation", "Dormant or disabled account used", "abuse", ("user", "sp", "mi"),
        any_of=(_s("dormant_identity", 2, text="first activity after a long silence"),
                _s("disabled_account", 2, text="sign-ins to a disabled account")),
        support=(_s("novel_network", text="from a network new for this identity"),
                 _s("hosting_network", text="from a hosting network"),
                 _f("successes", ">=", 1, text="it got in")),
        mitre=(VALID,), catalogue=("SIN-007", "SPI-007", "SIN-008"),
        note="Forgotten and disabled accounts are tried because nobody watches them."),
    PatternDef(
        "mass_destruction", "Mass deletion or reset", "attack", ("user", "sp"),
        require=(_s("bulk_change", 3, text="many accounts deleted, disabled or reset in one session"),),
        support=(_s("session_multi_network", text="in a replayed session"),
                 _s("novel_network", text="from a network new for this identity")),
        mitre=("T1531 Account Access Removal", "T1485 Data Destruction"), catalogue=("AUD-007", "AUD-011"),
        note="Deleting or resetting many accounts at once: sabotage, or cover for a takeover."),
    PatternDef(
        "security_weakening", "Security settings weakened", "attack", ("user", "sp"),
        require=(_s("config_weakening", 2, text="Conditional Access, app exposure or user type weakened"),),
        support=(_f("ca_changes", ">=", 1, text="a Conditional Access policy changed"),
                 _s("session_multi_network", text="in a replayed session"),
                 _s("novel_network", text="from a network new for this identity")),
        mitre=("T1556.009 Modify Authentication Process: Conditional Access Policies", "T1562 Impair Defenses"),
        catalogue=("AUD-024", "AUD-025", "AUD-026", "AUD-027", "AUD-028"),
        note="An exclusion added to the MFA policy, a policy set to report-only: the door left open for later."),
    PatternDef(
        "guest_compromise", "Compromised B2B guest", "attack", ("user",),
        require=(_f("guest", ">=", 1, 1, "a B2B guest account"),),
        any_of=(_s("novel_country", 2, text="a country new for this guest"),
                _s("hosting_network", 2, text="from a hosting network"),
                _s("novel_network", 1, text="a network new for this guest")),
        support=(_s("novel_resource", text="resources new for this guest"),
                 _s("scripted_client", text=_NOT_PERSON),
                 _s("unusual_hour", text="at an unusual hour")),
        mitre=("T1199 Trusted Relationship", VALID), catalogue=("SIN-012",),
        note="A supplier's account behaving unlike its history: the supplier was breached."),
    # ------------------------------------------------------------------ Azure Key Vault (keyvault.py)
    # Key Vault requests are part of the caller's session (sessionize.py): these read the session's
    # Key Vault features and kv_* signals, with its sign-in signals as support. Catalogue ids are
    # catalogue.KV_TITLES (KV-001 ... KV-031). Every one requires a Key Vault feature or signal, so a
    # session without Key Vault events matches none of them.
    PatternDef(
        "kv_secret_harvest", "Secret harvesting after a risky sign-in", "attack", ("user", "sp", "mi"),
        require=(_f("kv_secrets_read", ">=", 1, 1, "{v:.0f} distinct secrets read"),),
        any_of=(_s("kv_bulk_read", 4, 2, "many distinct secrets read in minutes (bulk extraction)"),
                _s("kv_enum_then_read", 4, 2, "secrets listed, then read one after the other"),
                _s("kv_cross_vault", 3, 2, "secrets listed or read across several vaults")),
        support=(_s("kv_enum_then_read", 1, 2, "a list first, then the reads"),
                 _s("kv_new_vault", 1, 2, "a vault new for this identity"),
                 _s("session_multi_network", 2, text="in a replayed session (stolen token)"),
                 _s("hosting_network", 1, text="sign-ins from a hosting network"),
                 _s("novel_network", 1, text="sign-ins from a network new for this identity"),
                 _s("impossible_travel", 1, text="impossible travel")),
        against=(_f("kv_history", ">=", 5, 1, "this identity reads Key Vault routinely ({v:.0f} sessions)"),
                 # an old baseline cannot say whether this breadth is the identity's routine (a
                 # pipeline reads its whole vault every run): only sign-in evidence accuses then
                 _f("kv_no_history", ">=", 1, 3, "the baseline has no Key Vault history to compare this breadth with "
                                                 "(rebuild it)")),
        mitre=("T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores", VALID),
        catalogue=("KV-001", "KV-003", "KV-004", "KV-007"),
        note="Stolen credentials or a stolen token used to list a vault and read its secrets in a burst: "
             "every secret read must be treated as exposed and rotated."),
    PatternDef(
        "kv_identity_new_vault", "Compromised managed identity reading a new vault", "attack", ("mi", "sp"),
        require=(_s("kv_new_vault", 3, 2, "a vault this workload never used"),
                 _f("kv_ok", ">=", 1, 1, "{v:.0f} successful Key Vault request(s)")),
        support=(_f("kv_secrets_read", ">=", 1, 2, "{v:.0f} secret(s) read in it"),
                 _s("kv_new_object", 1, text="objects this workload never read"),
                 _f("kv_lists", ">=", 1, 1, "the vault was listed first"),
                 _f("kv_history", ">=", 3, 1, "a workload with a Key Vault routine ({v:.0f} sessions)"),
                 _s("kv_from_new_ip", 1, text="from an IP this workload never used"),
                 _s("novel_network", 1, text="sign-ins from a network new for this workload")),
        mitre=("T1078.004 Valid Accounts: Cloud Accounts",
               "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"),
        catalogue=("KV-002", "KV-001"),
        note="A workload's token is only as safe as its host: a VM, Function or App Service that is compromised "
             "lets its managed identity read every vault it can reach, from its usual address."),
    PatternDef(
        "kv_grant_then_use", "Grant then use (access policy / RBAC)", "attack", ("user", "sp", "mi"),
        any_of=(_s("kv_grant_then_use", 4, 2, "used Key Vault access granted minutes earlier"),
                _s("kv_access_grant", 3, 3, "granted vault access to itself or to a principal with no history")),
        support=(_s("kv_new_vault", 1, text="a vault new for this identity"),
                 _f("kv_secrets_read", ">=", 1, 1, "{v:.0f} secret(s) read"),
                 _f("kv_grants", ">=", 1, 1, "{v:.0f} grant(s) made in this session"),
                 _s("risky_change", 1, text="a change this identity never made before (AuditLogs)"),
                 _s("new_identity", 1, text="an identity the baseline never saw")),
        mitre=("T1098.003 Account Manipulation: Additional Cloud Roles",
               "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"),
        catalogue=("KV-010", "KV-011", "KV-028"),
        note="An access policy or role assignment that gives a principal secret access, used within minutes: "
             "privilege escalation through the vault's access model (the Activity Log has the grant)."),
    PatternDef(
        "kv_logging_then_destruction", "Logging disabled then destruction", "attack", ("user", "sp", "mi"),
        require=(_s("kv_logging_disabled", 3, 2, "Key Vault diagnostic settings deleted or audit logging turned off"),),
        any_of=(_s("kv_delete_burst", 3, 2, "Key Vault objects deleted"),
                _s("kv_purge", 3, 2, "a purge attempted (permanent destruction)"),
                _f("kv_deletes", ">=", 1, 2, "{v:.0f} object(s) deleted")),
        support=(_s("kv_purge", 2, 2, "a purge attempted after the deletes"),
                 _s("hosting_network", 1, text="from a hosting network"),
                 _s("novel_network", 1, text="from a network new for this identity"),
                 _s("kv_new_client", 1, text="a Key Vault client new for this identity"),
                 _s("kv_recover_ctrl", 1, text="recovery settings weakened")),
        mitre=("T1562.008 Impair Defenses: Disable or Modify Cloud Logs", "T1485 Data Destruction",
               "T1490 Inhibit System Recovery"),
        catalogue=("KV-015", "KV-024", "KV-025", "KV-026"),
        note="Audit logging turned off first, then secrets deleted and purged: sabotage or ransom. Purge "
             "protection, once on, cannot be turned off and stops the purge."),
    PatternDef(
        "kv_destruction", "Secret destruction (delete / purge)", "attack", ("user", "sp", "mi"),
        any_of=(_s("kv_delete_burst", 3, 2, "Key Vault objects deleted in a burst or by a non-maintenance identity"),
                _s("kv_purge", 3, 3, "a purge attempt by an identity that never purged")),
        support=(_f("kv_deletes", ">=", 3, 1, "{v:.0f} objects deleted"),
                 _f("kv_purges", ">=", 1, 1, "{v:.0f} purge attempt(s)"),
                 _s("novel_network", 1, text="from a network new for this identity"),
                 _s("hosting_network", 1, text="from a hosting network")),
        against=(_s("kv_logging_disabled", 2, 2, "logging turned off first (the logging-then-destruction pattern "
                                                 "describes it)"),),
        mitre=("T1485 Data Destruction", "T1490 Inhibit System Recovery"),
        catalogue=("KV-024", "KV-025", "KV-017"),
        note="Deleting or purging secrets, keys or certificates breaks every application that uses them; a "
             "soft-deleted object can be recovered until it is purged."),
    PatternDef(
        "kv_permission_probing", "Permission probing (denied then success)", "attack", ("user", "sp", "mi"),
        any_of=(_s("kv_denied_then_success", 4, 2, "refused several times, then granted on the same object"),
                _s("kv_access_probing", 3, 2, "refused on many objects (permission discovery)")),
        support=(_f("kv_denied", ">=", 5, 1, "{v:.0f} refused requests"),
                 _s("kv_new_vault", 1, 2, "a vault new for this identity"),
                 _s("kv_new_object", 1, text="objects this identity never read"),
                 _s("kv_firewall_denied", 1, text="firewall refusals too")),
        mitre=("T1580 Cloud Infrastructure Discovery", "T1078.004 Valid Accounts: Cloud Accounts"),
        catalogue=("KV-008", "KV-009"),
        note="Repeated 403s on a vault or object, then a success: someone tried until a permission arrived (or "
             "was granted to them) - check who changed the vault's access in the meantime."),
    PatternDef(
        "kv_low_and_slow", "Low-and-slow secret collection", "attack", ("user", "sp", "mi"),
        require=(_s("kv_coverage_growth", 3, 2, "objects first read on several days, growing coverage"),),
        support=(_s("kv_new_object", 1, text="more objects this identity never read"),
                 _f("kv_secrets_read", ">=", 3, 1, "{v:.0f} secrets read in this session"),
                 _f("kv_history", ">=", 3, 1, "an identity with a Key Vault routine ({v:.0f} sessions)")),
        mitre=("T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",),
        catalogue=("KV-006",),
        note="A few new secrets a day stay under every burst threshold; the identity's growing coverage of the "
             "vault across runs is what gives it away."),
    PatternDef(
        "kv_signing_abuse", "Signing key abuse", "attack", ("user", "sp", "mi"),
        require=(_s("kv_crypto_unusual", 3, 2, "unusual Key Vault crypto use (a new caller, a new key or unusual volume)"),
                 _f("kv_crypto", ">=", 1, 1, "{v:.0f} crypto operation(s)")),
        support=(_f("kv_sign", ">=", 1, 2, "{v:.0f} sign operation(s)"),
                 _s("kv_new_client", 1, text="a Key Vault client new for this identity"),
                 _s("kv_from_new_ip", 1, text="from an IP this identity never used"),
                 _s("novel_network", 1, text="sign-ins from a network new for this identity")),
        mitre=("T1553.002 Subvert Trust Controls: Code Signing",
               "T1588.003 Obtain Capabilities: Code Signing Certificates"),
        catalogue=("KV-018", "KV-019"),
        note="The private key never leaves the vault, so an attacker signs or decrypts through it instead: "
             "malware signed with the release key, or data unwrapped with the application's key."),
    PatternDef(
        "kv_secret_tampering", "Secret tampering / credential substitution", "attack", ("user", "sp", "mi"),
        require=(_s("kv_tamper", 3, 2, "secrets, keys or certificates written by an identity that never wrote to the vault"),),
        support=(_f("kv_writes", ">=", 2, 1, "{v:.0f} objects written"),
                 _s("kv_new_vault", 1, text="a vault new for this identity"),
                 _s("novel_network", 1, text="from a network new for this identity"),
                 _s("kv_from_new_ip", 1, text="from an IP this identity never used"),
                 _s("hosting_network", 1, text="from a hosting network")),
        mitre=("T1565.001 Data Manipulation: Stored Data Manipulation",
               "T1098.001 Account Manipulation: Additional Cloud Credentials"),
        catalogue=("KV-016", "KV-020", "KV-023"),
        note="A new secret version, key or certificate set by an unusual identity: applications that read it next "
             "use the attacker's credential, key or certificate (application logs show which)."),
    PatternDef(
        "kv_backup_exfiltration", "Backup exfiltration of protected material", "attack", ("user", "sp", "mi"),
        require=(_s("kv_backup", 3, 2, "Key Vault backups by an identity that never made one"),),
        support=(_f("kv_backups", ">=", 3, 1, "{v:.0f} objects backed up"),
                 _f("kv_restores", ">=", 1, 1, "{v:.0f} restore(s)"),
                 _s("kv_new_vault", 1, text="a vault new for this identity"),
                 _s("novel_network", 1, text="from a network new for this identity"),
                 _s("kv_from_new_ip", 1, text="from an IP this identity never used")),
        mitre=("T1530 Data from Cloud Storage",),
        catalogue=("KV-021", "KV-022"),
        max_confidence="medium",
        note="A backup blob is encrypted and restores only into a vault of the same tenant and geography: this is "
             "movement of protected material, not plaintext theft (watch for a restore elsewhere)."),
    PatternDef(
        "kv_targeted_secret", "Targeted read of a critical secret", "attack", ("user", "sp", "mi"),
        any_of=(_s("kv_first_critical", 4, 3, "a critical secret read for the first time"),
                _s("kv_cert_key_read", 3, 2, "a certificate's backing secret (its private key) read")),
        support=(_s("kv_new_vault", 1, text="a vault new for this identity"),
                 _s("kv_new_object", 1, text="objects this identity never read"),
                 _s("kv_from_new_ip", 1, text="from an IP this identity never used"),
                 _s("novel_network", 1, text="sign-ins from a network new for this identity"),
                 _s("kv_new_client", 1, text="a Key Vault client new for this identity")),
        mitre=("T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
               "T1552.004 Unsecured Credentials: Private Keys"),
        catalogue=("KV-005", "KV-022"),
        max_confidence="medium",
        note="Even one read of a production password or signing credential matters; confirm with the identity's "
             "owner that the read was needed, and rotate the secret if not."),
    PatternDef(
        "kv_protection_weakened", "Vault protections weakened", "attack", ("user", "sp", "mi"),
        any_of=(_s("kv_network_weakened", 3, 2, "public access or the vault firewall opened"),
                _s("kv_rbac_model_change", 3, 2, "the vault's access model switched (RBAC / access policies)"),
                _s("kv_recover_ctrl", 3, 2, "soft delete or purge protection weakened"),
                _s("kv_logging_disabled", 3, 3, "Key Vault audit logging turned off"),
                _s("kv_private_endpoint_change", 2, 2, "a private endpoint connection changed")),
        support=(_f("kv_config_changes", ">=", 2, 1, "{v:.0f} vault configuration changes"),
                 _s("novel_network", 1, text="from a network new for this identity"),
                 _s("hosting_network", 1, text="from a hosting network"),
                 _s("kv_grant_then_use", 1, text="followed by new access")),
        mitre=("T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
               "T1562.008 Impair Defenses: Disable or Modify Cloud Logs", "T1490 Inhibit System Recovery"),
        catalogue=("KV-012", "KV-013", "KV-014", "KV-015", "KV-026"),
        max_confidence="medium",
        note="Network, access-model, logging or recovery settings loosened on a vault (from the Activity Log): the "
             "door opened before secrets are read or destroyed."),
    # ------------------------------------------------------------------ Azure Storage (storage.py)
    # Storage requests of an Entra principal are part of its session (sessionize.py); requests with no
    # principal are sessions of their credential ("cred": an account key, a SAS's signing key, a local
    # user) or of the account's anonymous caller ("anon"). These read the session's storage features and
    # st_* signals, with its sign-in signals as support. Catalogue ids are catalogue.ST_TITLES (ST-001 ...
    # ST-040). Every one requires a storage feature or signal, so a session without storage events
    # matches none of them.
    PatternDef(
        "st_exfil_after_sign_in", "Storage exfiltration after a risky sign-in", "attack", ("user", "sp", "mi"),
        require=(_f("st_objects_read", ">=", 1, 1, "{v:.0f} distinct storage objects read"),),
        any_of=(_s("st_bulk_read", 4, 2, "a bulk download: many objects or bytes in minutes"),
                _s("st_enum_then_read", 4, 2, "containers listed, then their objects read"),
                _s("st_cross_account", 3, 2, "objects listed or read across several storage accounts")),
        support=(_s("session_multi_network", 2, text="in a replayed session (stolen token)"),
                 _s("impossible_travel", 1, text="impossible travel"),
                 _s("risky_sign_in", 1, text="a risky sign-in (Identity Protection)"),
                 _s("hosting_network", 1, text="sign-ins from a hosting network"),
                 _s("novel_network", 1, text="sign-ins from a network new for this identity"),
                 _s("st_new_account", 1, 2, "a storage account new for this identity"),
                 _s("st_new_container", 1, 2, "containers new for this identity"),
                 _s("st_cred_new_network", 1, 2, "storage requests from a network new for it")),
        against=(_f("st_history", ">=", 5, 1, "this identity reads storage routinely ({v:.0f} sessions)"),
                 _f("st_no_history", ">=", 1, 3, "the baseline has no Azure Storage history to compare this volume "
                                                 "with (rebuild it)")),
        mitre=("T1530 Data from Cloud Storage", VALID),
        catalogue=("ST-013", "ST-012", "ST-034"),
        note="A stolen session or credential used to list containers and download their objects in bulk: "
             "find what was read (the session's samples and containers) and who owns it."),
    PatternDef(
        "st_leaked_credential_download", "Leaked SAS or account key: bulk download", "attack", ("cred",),
        require=(_f("st_ok", ">=", 1, 1, "{v:.0f} successful storage request(s) with the credential"),),
        any_of=(_s("st_cred_new_network", 4, 2, "the credential used from a network it never came from"),
                _s("st_cred_spread", 4, 2, "the credential used from many addresses or networks at once"),
                _s("st_new_sas", 2, 2, "a SAS this credential never presented")),
        support=(_s("st_bulk_read", 3, 2, "a bulk download"),
                 _s("st_enum_then_read", 1, 2, "containers listed, then read"),
                 _f("st_objects_read", ">=", 50, 1, "{v:.0f} distinct objects read"),
                 _s("st_new_client", 1, text="a storage client new for the credential"),
                 _f("st_sas_requests", ">=", 1, 1, "a SAS (shared and easily leaked)")),
        against=(_f("st_history", ">=", 10, 1, "a credential with a long routine ({v:.0f} sessions)"),
                 # every network is new to a credential the baseline never saw: alone that is no leak, only
                 # with a download (st_bulk_read, listing then reads, many objects) does it score
                 _f("st_history", "<=", 0, 3, "a credential the baseline never saw (every network is new to it)"),
                 _s("st_key_listed_then_used", 1, text="the keys were listed just before (key theft describes it)"),
                 _f("st_no_history", ">=", 1, 3, "the baseline has no Azure Storage history (rebuild it)")),
        mitre=("T1550.001 Use Alternate Authentication Material: Application Access Token",
               "T1530 Data from Cloud Storage"),
        catalogue=("ST-005", "ST-006", "ST-034", "ST-004", "ST-013"),
        note="A SAS or an account key copied out of a script, a URL or a repository and used from somewhere it "
             "never came from: revoke it (rotate the signing key, or the user delegation keys) and check "
             "what was read."),
    PatternDef(
        "st_key_theft_then_use", "Account keys listed, then used", "attack", ("user", "sp", "mi", "cred"),
        require=(_s("st_key_listed_then_used", 6, 2, "the account keys listed, then the key used from a new address"),),
        support=(_s("st_list_keys", 2, 2, "listKeys by a caller that never listed keys"),
                 _s("st_cred_new_network", 1, 2, "the key used from a network it never came from"),
                 _s("st_bulk_read", 1, 2, "a bulk download with the key"),
                 _f("st_key_requests", ">=", 1, 1, "{v:.0f} request(s) with the account key"),
                 _s("hosting_network", 1, text="sign-ins from a hosting network"),
                 _s("novel_network", 1, text="sign-ins from a network new for this identity"),
                 _s("st_regenerate_key", 1, text="a key regenerated too")),
        mitre=("T1552 Unsecured Credentials", VALID, "T1530 Data from Cloud Storage"),
        catalogue=("ST-001", "ST-002"),
        note="An identity with Microsoft.Storage/storageAccounts/listKeys/action reads the account keys, and the "
             "key then works from anywhere, with no identity in the logs: rotate both keys and disable Shared Key "
             "where the applications allow it."),
    PatternDef(
        "st_ransomware", "Cloud ransomware: recovery disabled, then overwrite or delete", "attack",
        ("user", "sp", "mi", "cred"),
        any_of=(_s("st_overwrite_burst", 4, 2, "objects read and rewritten in place in a burst (encryption)"),
                _s("st_delete_burst", 3, 2, "objects deleted in a burst"),
                _s("st_snapshot_delete", 3, 2, "snapshots or versions deleted"),
                _s("st_encryption_change", 3, 2, "the account's encryption key or scopes changed")),
        support=(_s("st_protection_removed", 3, 2, "soft delete, versioning or immutability turned off first"),
                 _s("st_logging_disabled", 2, 2, "storage logging turned off"),
                 _s("st_lifecycle_delete", 1, 2, "a lifecycle rule that deletes"),
                 _s("st_snapshot_delete", 1, 2, "snapshots or versions deleted"),
                 _f("st_objects_deleted", ">=", 50, 1, "{v:.0f} objects deleted"),
                 _s("hosting_network", 1, text="from a hosting network"),
                 _s("unusual_hour", 1, text="at an unusual hour")),
        against=(_f("st_history", ">=", 5, 1, "a caller with a storage routine ({v:.0f} sessions)"),),
        mitre=("T1486 Data Encrypted for Impact", "T1485 Data Destruction", "T1490 Inhibit System Recovery"),
        catalogue=("ST-018", "ST-020", "ST-023", "ST-021", "ST-022"),
        note="Recovery switched off, then the data rewritten in place or deleted: restore from a copy outside "
             "the account (point-in-time restore and versions only help while they are on)."),
    PatternDef(
        "st_mass_deletion", "Storage mass deletion (data destruction)", "attack", ("user", "sp", "mi", "cred"),
        any_of=(_s("st_delete_burst", 4, 2, "far more objects deleted in a burst than any of the caller's runs"),
                _s("st_snapshot_delete", 3, 2, "snapshots or versions deleted beyond the caller's usual")),
        support=(_f("st_objects_deleted", ">=", 100, 1, "{v:.0f} objects deleted"),
                 _s("st_delete_burst", 1, 3, "a deletion far beyond the caller's most"),
                 _s("st_protection_removed", 1, 2, "soft delete, versioning or immutability turned off"),
                 _s("st_logging_disabled", 1, 2, "storage logging turned off"),
                 _s("unusual_hour", 1, text="at an unusual hour")),
        against=(_s("st_overwrite_burst", 4, 2, "objects rewritten in place (the ransomware pattern describes it)"),
                 _f("st_no_history", ">=", 1, 3, "the baseline has no Azure Storage history to compare these deletes "
                                                 "with (rebuild it)")),
        mitre=("T1485 Data Destruction", "T1490 Inhibit System Recovery"),
        catalogue=("ST-018", "ST-020"),
        note="A caller (a key, a job's identity) deleting many times what it deletes in any run: with the "
             "backup key or from the backup host this wipes the copies a recovery needs. Check soft delete "
             "and versions, and restore what they still hold."),
    PatternDef(
        "st_defenses_weakened", "Storage protections weakened", "attack", ("user", "sp", "mi"),
        any_of=(_s("st_logging_disabled", 3, 3, "storage diagnostic settings or Defender for Storage turned off"),
                _s("st_network_weakened", 3, 2, "the account's network rules opened"),
                _s("st_shared_key_enabled", 3, 2, "Shared Key (account key) authorization re-enabled"),
                _s("st_protection_removed", 3, 2, "soft delete, versioning or immutability turned off"),
                _s("st_public_access", 2, 2, "public blob access allowed")),
        support=(_f("st_config_changes", ">=", 2, 1, "{v:.0f} storage configuration changes"),
                 _s("hosting_network", 1, text="from a hosting network"),
                 _s("unusual_hour", 1, text="at an unusual hour"),
                 _s("novel_network", 1, text="from a network new for this identity")),
        mitre=("T1562.008 Impair Defenses: Disable or Modify Cloud Logs",
               "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall", "T1490 Inhibit System Recovery"),
        catalogue=("ST-027", "ST-026", "ST-011", "ST-020", "ST-009"),
        max_confidence="medium",
        note="Logging, network, authorization or recovery settings loosened on a storage account (from the "
             "Activity Log): the door opened before data is read or destroyed."),
    PatternDef(
        "st_public_exposure", "Public exposure, then anonymous reads", "attack", ("user", "sp", "mi", "anon"),
        any_of=(_s("st_public_then_read", 4, 2, "anonymous reads right after the account or container was made public"),
                _s("st_public_access", 3, 2, "public blob access allowed on an account or container"),
                _s("st_static_website", 2, 2, "a static website enabled")),
        support=(_s("st_anonymous", 2, 2, "anonymous reads of an account that never had any"),
                 _f("st_anon_ok", ">=", 10, 1, "{v:.0f} anonymous reads"),
                 _s("st_shared_key_enabled", 1, text="Shared Key re-enabled too"),
                 _s("unusual_hour", 1, text="at an unusual hour")),
        against=(_f("st_history", ">=", 10, 1, "anonymous reads are this account's routine ({v:.0f} sessions)"),),
        mitre=("T1530 Data from Cloud Storage", "T1098 Account Manipulation"),
        catalogue=("ST-009", "ST-010", "ST-008", "ST-025"),
        note="A container made public (allowBlobPublicAccess, a container access level) and then read by "
             "anyone: turn public access off and find what was read and from where."),
    PatternDef(
        "st_blob_hunting", "Anonymous blob hunting", "attack", ("anon",),
        require=(_s("st_blob_hunting", 4, 2, "one source guessing many container and blob names, most of them failing"),),
        support=(_f("st_denied", ">=", 10, 1, "{v:.0f} refused requests"),
                 _f("st_hunt_ok", ">=", 1, 1, "{v:.0f} of the hunting source's requests succeeded")),
        mitre=("T1619 Cloud Storage Object Discovery", "T1530 Data from Cloud Storage"),
        catalogue=("ST-007",),
        max_confidence="medium",
        note="Scanners walking public storage endpoints for readable names: harmless while nothing sensitive is "
             "public; check what succeeded."),
    PatternDef(
        "st_permission_probing", "Storage permission probing (denied, then success)", "attack",
        ("user", "sp", "mi", "cred"),
        any_of=(_s("st_denied_then_success", 4, 2, "refused several times, then granted"),
                _s("st_change_denied", 2, 1, "storage changes refused (listKeys, logging, role assignments)")),
        support=(_f("st_denied", ">=", 5, 1, "{v:.0f} refused requests"),
                 _s("st_new_account", 1, 2, "a storage account new for this caller"),
                 _s("st_new_container", 1, 2, "containers new for this caller"),
                 _s("st_enum", 1, 2, "a discovery burst")),
        mitre=("T1619 Cloud Storage Object Discovery", VALID),
        catalogue=("ST-033", "ST-012"),
        max_confidence="medium",
        note="A caller trying containers or changes it has no right to, then finding one that works: who "
             "granted the access, and is the caller still who it says it is?"),
    PatternDef(
        "st_external_transfer", "Transfer to an external storage account", "attack", ("user", "sp", "mi", "cred"),
        any_of=(_s("st_copy_external", 4, 2, "server-side copies to an account outside the tenant's"),
                _s("st_replication", 4, 2, "object or cross-tenant replication to an account the baseline never saw")),
        support=(_f("st_copies_out", ">=", 10, 1, "{v:.0f} objects copied out"),
                 _s("st_bulk_read", 1, 2, "a bulk read too"),
                 _s("unusual_hour", 1, text="at an unusual hour"),
                 _s("hosting_network", 1, text="from a hosting network")),
        mitre=("T1537 Transfer Data to Cloud Account",),
        catalogue=("ST-016", "ST-017"),
        note="Data copied straight from the tenant's storage to someone else's (CopyBlob from URL, object "
             "replication): the bytes never pass the attacker's network, so egress monitoring misses them."),
    PatternDef(
        "st_sftp_backdoor", "SFTP / local user backdoor", "attack", ("user", "sp", "mi", "cred"),
        require=(_s("st_sftp_local_user", 4, 2, "SFTP or a local user enabled, or a local user's access right after"),),
        support=(_s("st_cred_new_network", 2, 2, "the local user signing in from a new network"),
                 _s("st_bulk_read", 2, 2, "a bulk download by the local user"),
                 _s("new_identity", 1, text="a credential the baseline never saw"),
                 _s("st_public_access", 1, 2, "public access opened too")),
        mitre=("T1098.001 Account Manipulation: Additional Cloud Credentials",
               "T1136.003 Create Account: Cloud Account"),
        catalogue=("ST-032",),
        note="A local user is a password or SSH key outside Entra ID, Conditional Access and MFA: delete it and "
             "turn SFTP off unless it is a documented integration."),
    PatternDef(
        "st_grant_then_use", "Storage role granted, then used", "attack", ("user", "sp", "mi"),
        any_of=(_s("st_grant_then_use", 4, 2, "storage data used within minutes of a role grant"),
                _s("st_access_grant", 3, 2, "a storage data role granted")),
        support=(_s("st_new_account", 1, 2, "an account new for this identity"),
                 _s("st_bulk_read", 1, 2, "a bulk read after the grant"),
                 _f("st_grants", ">=", 1, 1, "{v:.0f} grant(s) made in this session")),
        mitre=("T1098.003 Account Manipulation: Additional Cloud Roles", "T1530 Data from Cloud Storage"),
        catalogue=("ST-028",),
        note="Storage Blob Data Reader / Owner granted, then used at once: was the grant approved?"),
    PatternDef(
        "st_low_and_slow", "Low-and-slow storage collection", "attack", ("user", "sp", "mi", "cred"),
        require=(_s("st_coverage_growth", 3, 2, "objects read over a day far beyond the caller's most"),),
        support=(_s("st_new_container", 1, text="containers this caller never read"),
                 _s("st_denied_then_success", 1, text="probing too"),
                 _f("st_history", ">=", 3, 1, "a caller with a storage routine ({v:.0f} sessions)")),
        mitre=("T1530 Data from Cloud Storage",),
        catalogue=("ST-014",),
        note="Collection paced below every burst threshold, visible only as read coverage growing over a day."),
    # ------------------------------------------------------------------ benign
    PatternDef(
        "scheduled_workload", "Scheduled workload identity", "benign", ("sp", "mi"),
        require=(_f("history", ">=", 3, 1, "{v:.0f} baseline sessions"),
                 _f("strong_signals", "<=", 0, 2, "no key signal of severity 2 or more")),
        support=(_f("distinct_asns", "<=", 1, text="one network"),
                 _f("failures", "<=", 0, text="no failures"),
                 _f("distinct_resources", "<=", 3, text="{v:.0f} resource(s)")),
        against=(_s("novel_credential", 3, text="a new credential"), _s("novel_ip", 1, text="a new IP")),
        note="An app or managed identity doing what it does every day."),
    PatternDef(
        "interactive_user", "Ordinary interactive user", "benign", ("user",),
        require=(_f("interactive", ">=", 1, 1, "{v:.0f} interactive sign-in(s)"),
                 _f("browser_share", ">=", 0.5, 1, "browsers and Office apps")),
        support=(_f("history", ">=", 3, text="known identity ({v:.0f} baseline sessions)"),
                 _f("mfa", ">=", 1, text="MFA satisfied"),
                 _f("failure_ratio", "<=", 0.1, text="few failures"),
                 _f("strong_signals", "<=", 0, 2, "no key signal of severity 2 or more")),
        against=(_f("kv_strong_signals", ">=", 1, 3, "{v:.0f} Key Vault signal(s) of severity 2 or more"),
                 _f("st_strong_signals", ">=", 1, 3, "{v:.0f} Azure Storage signal(s) of severity 2 or more"),
                 _s("hosting_network", 2, text="a hosting network"), _s("scripted_client", 2, text=_NOT_PERSON),
                 _s("session_multi_network", 3, text="one session from two networks"),
                 _s("impossible_travel", 3, text="impossible travel"),
                 _s("trusted_location_mfa_skip", 2, text="MFA skipped from an IP this identity never used"),
                 _s("risky_change", 3, 3, text="a high-risk change this identity never made")),
        note="A person at their usual device doing their usual work."),
    PatternDef(
        "office_egress", "Corporate VPN / office egress", "benign", ("user",),
        require=(_f("history", ">=", 3, 1, "known identity"),
                 _no("novel_network", 2, "no network new for this identity")),
        any_of=(_f("trusted_ips", ">=", 1, 1, "a trusted named location"),
                _f("distinct_asns", "<=", 1, 1, "one network")),
        support=(_no("hosting_network", text="not a hosting network (or a known one)"),
                 _no("rare_network", text="a network others in the tenant use"),
                 _f("failure_ratio", "<=", 0.1, text="few failures")),
        against=(_f("kv_strong_signals", ">=", 1, 3, "{v:.0f} Key Vault signal(s) of severity 2 or more"),
                 _f("st_strong_signals", ">=", 1, 3, "{v:.0f} Azure Storage signal(s) of severity 2 or more"),
                 _s("trusted_location_mfa_skip", 4, text="but from an IP of that location this identity never used"),
                 _s("session_multi_network", 3, text="one session from two networks"),
                 _f("strong_signals", ">=", 2, 2, "{v:.0f} key signals of severity 2 or more"),
                 _s("risky_change", 3, 3, text="a high-risk change this identity never made")),
        note="Sign-ins from the networks this identity and its colleagues always use."),
    PatternDef(
        "traveller", "Travelling user on a known device", "benign", ("user",),
        require=(_s("novel_country", 2, text="a country new for this identity"),),
        support=(_f("known_devices", ">=", 1, 2, "a device this identity used before"),
                 _f("mfa", ">=", 1, text="MFA satisfied"),
                 _f("browser_share", ">=", 0.8, text="browsers and Office apps")),
        against=(_f("kv_strong_signals", ">=", 1, 3, "{v:.0f} Key Vault signal(s) of severity 2 or more"),
                 _f("st_strong_signals", ">=", 1, 3, "{v:.0f} Azure Storage signal(s) of severity 2 or more"),
                 _s("hosting_network", 3, text="a hosting network"), _s("scripted_client", 2, text=_NOT_PERSON),
                 _s("session_multi_network", 3, text="one session from two networks"),
                 _s("risky_change", 2, text="a change this identity never made"),
                 _s("impossible_travel", 1, text="impossible travel")),
        max_confidence="medium",
        note="A new country from a device the identity already uses: usually travel; confirm with the user."),
    PatternDef(
        "new_device_or_tool", "New device or tool from a usual network", "benign", ("user",),
        any_of=(_f("device_changes", ">=", 1, 1, "a device registered"),
                _s("dev_tool_client", 1, text="a developer tool used for the first time"),
                _s("novel_app", 1, text="an app new for this identity")),
        require=(_no("novel_network", 1, "from a network this identity uses"),),
        support=(_f("history", ">=", 3, text="known identity"),
                 _no("hosting_network", text="not a hosting network"),
                 _f("mfa", ">=", 1, text="MFA satisfied")),
        against=(_f("kv_strong_signals", ">=", 1, 3, "{v:.0f} Key Vault signal(s) of severity 2 or more"),
                 _f("st_strong_signals", ">=", 1, 3, "{v:.0f} Azure Storage signal(s) of severity 2 or more"),
                 _s("session_multi_network", 3, text="one session from two networks"),
                 _s("device_code_lineage", 3, text="device-code tokens redeemed elsewhere"),
                 _s("risky_protocol", 2, text="device-code or ROPC flows"),
                 _s("risky_change", 3, 3, text="a high-risk change this identity never made"),
                 _f("consents", ">=", 1, 3, "a consent granted to an application")),
        max_confidence="medium",
        note="A new laptop or a first Azure CLI sign-in from the office: everyday churn."),
    PatternDef(
        "kv_workload_own_secrets", "Workload reading its own secrets", "benign", ("sp", "mi"),
        require=(_f("kv_ok", ">=", 1, 1, "{v:.0f} successful Key Vault request(s)"),
                 _f("kv_history", ">=", 3, 1, "{v:.0f} Key Vault sessions in the baseline"),
                 _f("strong_signals", "<=", 0, 2, "no key signal of severity 2 or more")),
        support=(_no("kv_new_vault", 1, "only vaults it always uses"),
                 _no("kv_new_object", 1, "only secrets it always reads"),
                 _f("kv_denied", "<=", 0, text="nothing refused"),
                 _f("kv_vaults", "<=", 2, text="{v:.0f} vault(s)")),
        against=(_s("kv_bulk_read", 3, text="a bulk read"), _s("kv_first_critical", 3, 3, text="a critical secret read for the first time"),
                 _s("kv_grant_then_use", 2, 2, text="access granted just before")),
        catalogue=("KV-001", "KV-002"),
        note="An application or managed identity fetching the secrets it always fetches, from the vault it always "
             "uses: tokens are cached, so most of these calls have no sign-in nearby."),
    PatternDef(
        "kv_rotation_job", "Secret rotation job", "benign", ("sp", "mi", "user"),
        require=(_f("kv_writes", ">=", 1, 1, "{v:.0f} secret(s) written"),
                 _f("kv_history", ">=", 3, 1, "{v:.0f} Key Vault sessions in the baseline"),
                 _no("kv_tamper", 2, "no write new for this identity")),
        support=(_f("kv_lists", ">=", 1, text="a list first"),
                 _f("strong_signals", "<=", 0, 1, "no key signal of severity 2 or more"),
                 _f("kv_deletes", "<=", 0, text="nothing deleted")),
        against=(_s("kv_purge", 3, text="a purge"), _s("kv_delete_burst", 2, text="deletes"),
                 _s("kv_bulk_read", 2, text="a bulk read"),
                 _s("kv_new_vault", 3, text="a vault new for this identity"),
                 _s("new_identity", 3, text="an identity the baseline never saw")),
        catalogue=("KV-016", "KV-020"),
        note="A scheduled rotation lists a vault and sets new versions of the same secrets every run."),
    PatternDef(
        "kv_pipeline_burst", "Deployment pipeline burst", "benign", ("sp", "mi", "user"),
        require=(_f("kv_history", ">=", 3, 1, "{v:.0f} Key Vault sessions in the baseline"),
                 _no("kv_new_vault", 2, "a vault it always reads"),
                 _no("kv_bulk_read", 2, "no more secrets than its usual runs")),
        any_of=(_f("kv_list_then_read", ">=", 5, 2, "a list, then {v:.0f} secrets read (as every run)"),
                _f("kv_read_burst", ">=", 8, 2, "{v:.0f} secrets read within minutes (as every run)")),
        support=(_no("kv_new_object", 1, "only secrets it always reads"),
                 _no("kv_first_critical", 1, "no critical secret new to it"),
                 _f("kv_denied", "<=", 0, text="nothing refused")),
        against=(_s("kv_enum_then_read", 3, text="more secrets than any of its runs"),
                 _s("session_multi_network", 3, text="a replayed session"),
                 _s("kv_cross_vault", 2, 2, text="several vaults at once")),
        catalogue=("KV-003", "KV-004"),
        note="A CI/CD pipeline lists its vault and reads every deployment secret at each run, often from a new "
             "hosted runner address: the burst is its shape, not an extraction."),
    PatternDef(
        "kv_iac_reapply", "Infrastructure as code re-applying vault settings", "benign", ("user", "sp", "mi"),
        require=(_f("kv_changes", ">=", 1, 1, "{v:.0f} Activity Log change(s) to vaults"),
                 _f("kv_history", ">=", 3, 1, "{v:.0f} Key Vault sessions in the baseline"),
                 _f("strong_signals", "<=", 0, 2, "no key signal of severity 2 or more")),
        support=(_f("history", ">=", 3, text="known identity ({v:.0f} baseline sessions)"),
                 _no("kv_access_grant", 1, "no grant beyond what the vault already had")),
        against=(_s("new_identity", 3, text="an identity the baseline never saw"),
                 _s("kv_logging_disabled", 3, text="logging turned off"), _s("kv_network_weakened", 3, text="the network opened"),
                 _s("kv_rbac_model_change", 3, text="the access model changed"),
                 _s("kv_access_grant", 2, 2, text="a new grant")),
        catalogue=("KV-010", "KV-011"),
        max_confidence="medium",
        note="Terraform, Bicep or ARM re-send a vault's whole definition and its access policies on every apply: "
             "only a change from what the vault already had is a grant or a weakening."),
    PatternDef(
        "st_workload_own_blobs", "Workload reading its own blobs", "benign", ("sp", "mi"),
        require=(_f("st_ok", ">=", 1, 1, "{v:.0f} successful storage request(s)"),
                 _f("st_history", ">=", 3, 1, "{v:.0f} storage sessions in the baseline"),
                 _f("strong_signals", "<=", 0, 2, "no key signal of severity 2 or more")),
        support=(_no("st_new_account", 1, "only accounts it always uses"),
                 _no("st_new_container", 1, "only containers it always uses"),
                 _f("st_denied", "<=", 0, text="nothing refused"),
                 _f("st_accounts", "<=", 2, text="{v:.0f} account(s)")),
        against=(_s("st_bulk_read", 3, text="a bulk read"), _s("st_cred_new_network", 3, 2, "from a new network"),
                 _s("st_copy_external", 3, text="copies to an outside account")),
        catalogue=("ST-013",),
        note="An application or managed identity reading and writing the containers it always uses, at its "
             "usual pace: tokens are cached, so most of these requests have no sign-in nearby."),
    PatternDef(
        "st_backup_job", "Backup job", "benign", ("cred", "sp", "mi"),
        require=(_f("st_objects_written", ">=", 1, 1, "{v:.0f} object(s) written"),
                 _f("st_objects_deleted", ">=", 1, 1, "{v:.0f} old object(s) deleted (retention)"),
                 _f("st_history", ">=", 3, 1, "{v:.0f} storage sessions in the baseline"),
                 _no("st_cred_new_network", 2, "from the networks it always uses"),
                 # st_delete_burst is relative to the caller's own most (storage: del_max): retention deletes
                 # never raise it, a wipe of the backups does, and that is no backup job (st_mass_deletion)
                 _no("st_delete_burst", 1, "no more deletes than its usual runs")),
        support=(_f("st_objects_read", "<=", 0, text="nothing read back"),
                 _f("strong_signals", "<=", 0, 1, "no key signal of severity 2 or more")),
        against=(_s("st_overwrite_burst", 3, text="objects rewritten in place"),
                 _s("st_protection_removed", 3, text="protection turned off"),
                 _s("st_bulk_read", 3, text="a bulk read"), _s("st_snapshot_delete", 2, 2, "snapshots deleted"),
                 _s("st_key_listed_then_used", 3, text="the key listed just before"),
                 _s("st_copy_external", 3, text="copies to an outside account")),
        catalogue=("ST-018", "ST-004"),
        note="A nightly job writing its backup files with the account key or its identity and deleting the "
             "oldest: the same networks, pace and retention every night."),
    PatternDef(
        "st_analytics_bulk_read", "Analytics bulk read", "benign", ("sp", "mi", "user"),
        require=(_f("st_history", ">=", 3, 1, "{v:.0f} storage sessions in the baseline"),
                 _f("st_objects_read", ">=", 50, 1, "{v:.0f} objects read (as every run)"),
                 _no("st_bulk_read", 2, "no more than its usual runs")),
        support=(_no("st_new_container", 1, "only containers it always reads"),
                 _no("st_new_account", 1, "only accounts it always reads"),
                 _f("st_denied", "<=", 0, text="nothing refused")),
        against=(_s("st_enum_then_read", 3, text="a discovery burst first"),
                 _s("st_copy_external", 3, text="copies to an outside account"),
                 _s("st_cross_account", 2, 2, "several accounts at once"),
                 _s("st_coverage_growth", 3, 2, "read coverage far beyond its usual day"),
                 _s("st_denied_then_success", 2, 2, "refused, then granted"),
                 _s("session_multi_network", 3, text="a replayed session")),
        catalogue=("ST-013",),
        note="A data platform reading thousands of objects of the same curated containers every run: the volume "
             "is its shape, not an extraction."),
    PatternDef(
        "st_partner_sas_upload", "Partner SAS upload", "benign", ("cred",),
        require=(_f("st_sas_requests", ">=", 1, 1, "{v:.0f} request(s) with a SAS"),
                 _f("st_objects_written", ">=", 1, 1, "{v:.0f} file(s) uploaded"),
                 _f("st_history", ">=", 3, 1, "{v:.0f} sessions in the baseline"),
                 _no("st_cred_new_network", 2, "from the partner's usual network")),
        support=(_f("st_objects_read", "<=", 0, text="nothing downloaded"),
                 _no("st_new_client", 1, "its usual client"),
                 _f("st_denied", "<=", 0, text="nothing refused")),
        against=(_s("st_bulk_read", 3, text="a bulk download"), _s("st_enum_then_read", 3, text="listing, then reads"),
                 _s("st_cred_spread", 3, text="from many places"),
                 _s("st_executable_upload", 2, 2, "an executable or archive uploaded")),
        catalogue=("ST-005", "ST-006"),
        note="An external partner dropping files into its inbox container with the SAS it was given, from its "
             "own network: the expected use of a SAS."),
    PatternDef(
        "st_public_cdn", "Public CDN container", "benign", ("anon",),
        require=(_f("st_anon_ok", ">=", 1, 1, "{v:.0f} anonymous read(s)"),
                 _f("st_history", ">=", 3, 1, "anonymous reads in {v:.0f} baseline sessions"),
                 _no("st_anonymous", 2, "an account that is always read anonymously")),
        support=(_no("st_public_then_read", 2, "no public access change before"),
                 _f("st_containers", "<=", 3, text="{v:.0f} container(s)")),
        against=(_s("st_blob_hunting", 3, text="blob hunting from one source"),
                 _s("st_public_then_read", 3, text="made public just before")),
        catalogue=("ST-008",),
        note="A container that is public by design (web assets, downloads), read by anyone, from anywhere."),
)


def canonical_json(defs: Sequence[PatternDef]) -> str:
    return json.dumps([d.to_dict() for d in defs], sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def library_version(defs: Sequence[PatternDef]) -> str:
    """sha1 of the canonical JSON of the library (12 hex digits)."""
    return hashlib.sha1(canonical_json(defs).encode("utf-8")).hexdigest()[:12]


LIBRARY_VERSION = library_version(LIBRARY)


def _check_unique(defs: Sequence[PatternDef]) -> None:
    seen = set()
    for d in defs:
        if d.id in seen:
            raise ValueError(f"pattern id {d.id!r} defined twice")
        seen.add(d.id)


_check_unique(LIBRARY)


def read_pattern_file(path) -> list[PatternDef]:
    """A JSON list of pattern objects, or {"patterns": [...]}. Every entry is validated."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("patterns")
    if not isinstance(raw, list):
        raise ValueError(f"{path}: expected a JSON list of patterns (or an object with \"patterns\")")
    out = [PatternDef.from_dict(x) for x in raw]
    _check_unique(out)
    return out


def load_library(cfg: Config | None = None) -> tuple[PatternDef, ...]:
    """LIBRARY plus ``cfg.pattern_file``: an id already in the library is replaced in place, a new
    id is appended."""
    defs = list(LIBRARY)
    if cfg is not None and getattr(cfg, "pattern_file", ""):
        pos = {d.id: i for i, d in enumerate(defs)}
        for p in read_pattern_file(cfg.pattern_file):
            if p.id in pos:
                defs[pos[p.id]] = p
            else:
                pos[p.id] = len(defs)
                defs.append(p)
    return tuple(defs)


# ================================================================================= the view

# role assignments and definitions ("Update role setting in PIM" is a PIM configuration change, AUD-059,
# not an assignment: fingerprint.py reports it as a risky change on its own)
_ROLE_ACTS = ("add member to role", "add eligible member to role", "add role definition", "update role definition")
# consent and application-permission grants. Not "Add app role assignment grant to user": that assigns a
# user or group to an enterprise app, routine admin work (catalogue.py keys only the service-principal one)
_CONSENT_ACTS = ("consent to application", "add delegated permission grant",
                 "add app role assignment to service principal")
_APPCRED_ACTS = ("add service principal credentials", "update application – certificates and secrets",
                 "update application - certificates and secrets")
_MFA_ACTS = ("user registered security info", "user registered all required security info",
             "admin registered security info", "add passkey", "user changed default security info",
             "admin updated security info", "admin registered temporary access pass", "create temporary access pass")
_CA_ACTS = ("add conditional access policy", "update conditional access policy", "delete conditional access policy",
            "add named location", "update named location", "delete named location")
_USER_ACTS = ("add user", "invite external user", "enable account", "reset user password", "reset password (by admin)",
              "disable account", "restore user")
_CREATE_ACTS = ("add user", "invite external user", "enable account", "restore user")
_DELETE_ACTS = ("delete user", "hard delete user")
_DEVICE_ACTS = ("register device", "add registered owner to device", "add registered users to device")


def _count(acts: list[str], prefixes: tuple[str, ...]) -> int:
    return sum(1 for a in acts if a.startswith(prefixes))


@dataclass
class PatternView:
    """What a pattern is evaluated against: identity kind, features, signals (kind -> severity)."""
    kind: str
    feats: dict[str, float]
    sigs: dict[str, int]
    audit: bool = True      # AuditLogs were in the run (audit predicates are observable)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "feats": self.feats, "sigs": self.sigs, "audit": self.audit}


_KV_LOG_KINDS = ("diag_write", "diag_delete")
_KV_GRANT_KINDS = ("access_policy", "role_assignment")
_KV_CONFIG_KINDS = ("vault_write", "private_endpoint", "vault_delete", "vault_purge", "vault_other", "role_removal")


KV_NO_HISTORY = {"sessions": 0, "no_history": True}


def kv_profile(state, entity: str) -> dict | None:
    """The identity's Key Vault profile in the baseline (keyvault.KvStore), or None when the
    baseline has Key Vault history but not for this identity. With no baseline, or a baseline
    without Key Vault history, ``KV_NO_HISTORY`` (sessions 0, no_history True)."""
    profiles = getattr(state, "profiles", None) if state is not None else None
    store = getattr(profiles, "kv", None) if profiles is not None else None
    if store is None or not getattr(store, "history", False):
        return KV_NO_HISTORY
    return store.identities.get(entity)


def kv_features(agg, kv_prof: dict | None = None, signals: Sequence[dict] = ()) -> dict[str, float]:
    """The KV_FEATURES of one SessionAgg (every one 0 without Key Vault events)."""
    kv = getattr(agg, "kv", None) or {}
    if not kv:
        return dict.fromkeys(KV_FEATURES, 0)
    outs = kv.get("outcomes") or {}
    ok_changes = [c for c in kv.get("changes") or () if c.get("outcome") == "ok"]
    crypto = kv.get("crypto") or {}
    return {
        "kv_events": kv.get("events", 0), "kv_ok": outs.get("ok", 0),
        "kv_vaults": len([v for v in kv.get("vaults") or () if v]),
        "kv_objects": len(kv.get("objects") or ()), "kv_secrets_read": kv.get("secrets_read", 0),
        "kv_read_burst": kv.get("read_burst", 0), "kv_lists": kv.get("lists", 0),
        "kv_list_then_read": kv.get("list_then_read", 0), "kv_vault_burst": kv.get("vault_burst", 0),
        "kv_critical": sum(1 for o in (kv.get("objects") or {}).values() if o.get("crit") and obj_ok(o, "read")),
        "kv_crypto": sum(sum(x.values()) for x in crypto.values()),
        "kv_sign": sum(x.get("sign", 0) for x in crypto.values()),
        "kv_writes": len(kv.get("writes") or ()), "kv_deletes": len(kv.get("deletes") or ()),
        "kv_delete_burst": kv.get("delete_burst", 0), "kv_purges": len(kv.get("purges") or ()),
        "kv_backups": len(kv.get("backups") or ()), "kv_restores": kv.get("restores", 0),
        "kv_denied": outs.get("denied", 0), "kv_firewall": outs.get("firewall", 0),
        "kv_throttled": outs.get("throttled", 0),
        "kv_changes": len(ok_changes),
        "kv_grants": sum(1 for c in ok_changes if c.get("kind") in _KV_GRANT_KINDS),
        "kv_logging_changes": sum(1 for c in ok_changes if c.get("kind") in _KV_LOG_KINDS),
        "kv_config_changes": sum(1 for c in ok_changes if c.get("kind") in _KV_CONFIG_KINDS),
        "kv_granted_before": len(kv.get("granted_before") or ()),
        "kv_history": int((kv_prof or {}).get("sessions", 0) or 0),
        "kv_strong_signals": sum(1 for x in signals if str(x.get("kind", "")).startswith("kv_")
                                 and int(x.get("severity", 1) or 1) >= 2),
        "kv_no_history": 1 if (kv_prof or {}).get("no_history") else 0,
    }


# Azure Storage Activity Log change kinds (storage.CHANGE_KINDS) per feature
_ST_LOG_KINDS = ("diag_write", "diag_delete", "defender_settings")
_ST_PROTECT_KINDS = ("immutability_removed", "legal_hold_cleared", "lock_removed", "lifecycle")
_ST_CONFIG_KINDS = ("account_write", "container_write", "service_write", "replication", "replication_removed",
                    "local_user", "encryption", "private_endpoint", "inventory", "failover", "immutability",
                    "account_other")
_MIB = 1048576.0

ST_NO_HISTORY = {"sessions": 0, "no_history": True}


def st_profile(state, entity: str) -> dict | None:
    """The caller's Azure Storage profile in the baseline (storage.StStore: an identity or a
    credential), or None when the baseline has storage history but not for this caller. With no
    baseline, or a baseline without storage history, ``ST_NO_HISTORY`` (sessions 0, no_history True)."""
    profiles = getattr(state, "profiles", None) if state is not None else None
    store = getattr(profiles, "st", None) if profiles is not None else None
    if store is None or not getattr(store, "history", False):
        return ST_NO_HISTORY
    return store.identities.get(entity)


def st_features(agg, st_prof: dict | None = None, signals: Sequence[dict] = ()) -> dict[str, float]:
    """The ST_FEATURES of one SessionAgg (every one 0 without storage events)."""
    st = getattr(agg, "st", None) or {}
    if not st:
        return dict.fromkeys(ST_FEATURES, 0)
    outs = st.get("outcomes") or {}
    auth = st.get("auth") or {}
    ok_changes = [c for c in st.get("changes") or () if c.get("outcome") == "ok"]
    # [paths, failures, requests] of each blob-hunting source (anonymous sessions only)
    hunt = [x for x in (st.get("hunt") or {}).values() if isinstance(x, (list, tuple)) and len(x) >= 3]

    def chg(kinds) -> int:
        return sum(1 for c in ok_changes if c.get("kind") in kinds)

    return {
        "st_requests": st.get("requests", 0), "st_ok": outs.get("ok", 0),
        "st_accounts": len([a for a in st.get("accounts") or () if a]),
        "st_containers": len(st.get("containers") or ()) + int(st.get("containers_more", 0) or 0),
        "st_objects_read": st.get("objects_read", 0), "st_objects_written": st.get("objects_written", 0),
        "st_objects_deleted": st.get("objects_deleted", 0),
        "st_mib_out": round(st.get("bytes_out", 0) / _MIB, 2), "st_mib_in": round(st.get("bytes_in", 0) / _MIB, 2),
        "st_read_burst": st.get("read_burst", 0), "st_mib_burst": round(st.get("bytes_burst", 0) / _MIB, 2),
        "st_lists": (st.get("ops") or {}).get("list", 0), "st_list_then_read": st.get("list_then_read", 0),
        "st_acct_burst": st.get("acct_burst", 0), "st_delete_burst": st.get("delete_burst", 0),
        "st_overwrite_burst": st.get("overwrite_burst", 0), "st_snapshot_deletes": st.get("snapshot_deletes", 0),
        "st_copies_out": sum(n for k, n in (st.get("copies") or {}).items() if str(k).startswith("out:")),
        "st_denied": st.get("denied", 0), "st_denied_then_success": st.get("denied_then_success", 0),
        "st_anonymous": auth.get("anonymous", 0),
        "st_anon_ok": outs.get("ok", 0) if auth.get("anonymous") and len(auth) == 1 else 0,
        "st_key_requests": auth.get("accountkey", 0),
        "st_sas_requests": auth.get("sas", 0) + auth.get("delegationsas", 0),
        "st_exe_uploads": st.get("exe_uploads", 0),
        "st_changes": len(ok_changes), "st_list_keys": chg(("list_keys",)),
        "st_sas_issued": chg(("sas_issued", "udk_issued")), "st_grants": chg(("role_assignment",)),
        "st_logging_changes": chg(_ST_LOG_KINDS), "st_protection_changes": chg(_ST_PROTECT_KINDS),
        "st_config_changes": chg(_ST_CONFIG_KINDS), "st_account_deletes": chg(("account_delete",)),
        "st_history": int((st_prof or {}).get("sessions", 0) or 0),
        "st_strong_signals": sum(1 for x in signals if str(x.get("kind", "")).startswith("st_")
                                 and int(x.get("severity", 1) or 1) >= 2),
        "st_no_history": 1 if (st_prof or {}).get("no_history") else 0,
        "st_hunt_requests": sum(int(x[2]) for x in hunt), "st_hunt_ok": sum(max(0, int(x[2]) - int(x[1])) for x in hunt),
    }


def features(agg, cfg: Config, profile=None, signals: Sequence[dict] = (), kv_prof: dict | None = None,
             st_prof: dict | None = None) -> dict[str, float]:
    """PATTERN_FEATURES of one SessionAgg; ``profile`` is the identity's baseline profile (or None),
    ``signals`` its report signals (dicts with kind and severity), ``kv_prof`` its Key Vault
    profile in the baseline (``kv_profile``, or None), ``st_prof`` its Azure Storage profile
    (``st_profile``, or None)."""
    hosting = set(HOSTING_ASNS) | {int(a) for a in cfg.hosting_asns}
    n = agg.events or 0
    succ = fail = inter = interactive = host = legacy = 0
    ips, ok_ips, asns, countries, apps, res = set(), set(), set(), set(), set(), set()
    for e in agg.edges:
        succ += e.successes
        fail += e.failures
        inter += e.interrupts
        interactive += e.interactive
        ips.add(e.ip)
        if e.successes:
            ok_ips.add(e.ip)
        asns.add(e.asn)
        if e.country:
            countries.add(e.country)
        apps.add(e.app_id)
        res.add(e.resource_id)
        if e.asn in hosting:
            host += e.events
        if e.client in LEGACY_CLIENTS:
            legacy += e.events
    plat_n = sum(agg.platforms.values()) or 0
    scripted = browser = 0
    for p, c in agg.platforms.items():
        fam = p.split("/", 1)[1] if "/" in p else p
        if is_scripted(fam):
            scripted += c
        elif fam not in ("none", "other", ""):
            browser += c
    # a PIM activation (an eligible admin using a role, time-bound) is no role change
    acts = [str(a.get("activity", "")).lower() for a in agg.audits]
    role_audits = [a for a, act in zip(agg.audits, acts) if act.startswith(_ROLE_ACTS) and not is_pim_activation(act)]
    # role changes whose target is a privileged role (catalogue.privileged_role: AUD-051..055 and
    # the other built-in roles Microsoft labels privileged)
    priv_roles = sum(1 for a in role_audits if privileged_role(a.get("targets") or ()))
    # one consent writes up to three records (Consent to application, Add delegated permission
    # grant, Add app role assignment to service principal): count grants, not records
    consents = max(_count(acts, (c,)) for c in _CONSENT_ACTS)
    # an administrator's tenant-wide consent (ConsentContext.IsAdminConsent true: catalogue AUD-046)
    admin_consents = sum(1 for a in agg.audits for f in a.get("findings") or () if "AUD-046" in (f.get("ids") or ()))
    known_dev = len([d for d in agg.ok_devices if profile is not None and d in profile.devices])
    strong = sum(1 for s in signals if s.get("severity", 0) >= 2 and s.get("kind") != "new_identity")
    f = {
        "sign_ins": n, "successes": succ, "failures": fail, "interrupts": inter, "interactive": interactive,
        "failure_ratio": round(fail / n, 4) if n else 0.0, "duration_s": round(max(0.0, agg.end - agg.start), 1),
        "distinct_ips": len(ips), "ok_ips": len(ok_ips), "distinct_asns": len(asns), "countries": len(countries),
        "distinct_apps": len(apps), "distinct_resources": len(res),
        "sensitive_resources": len(res & set(SENSITIVE_RESOURCES)),
        "hosting_share": round(host / n, 4) if n else 0.0,
        "scripted_share": round(scripted / plat_n, 4) if plat_n else 0.0,
        "browser_share": round(browser / plat_n, 4) if plat_n else 0.0,
        "ropc": agg.protocols.get("ropc", 0), "device_code": agg.protocols.get("deviceCode", 0), "legacy": legacy,
        "mfa": agg.auth_requirements.get("multiFactorAuthentication", 0),
        "single_factor": agg.auth_requirements.get("singleFactorAuthentication", 0),
        "mfa_failures": agg.mfa_failures, "ca_failures": agg.ca_failures, "ca_blocks": len(agg.ca_blocks),
        "ca_evasions": len(agg.ca_evasions), "trusted_ips": len(agg.trusted_single_factor),
        "report_only": len(agg.report_only),
        "accounts_tried": len(agg.targets), "unknown_names": sum(v == "unknown" for v in agg.outcomes.values()),
        "accounts_tested": sum(v in ("correct", "wrong") for v in agg.outcomes.values()),
        "passwords_confirmed": sum(v == "correct" for v in agg.outcomes.values()),
        "app_targets": len(agg.app_targets), "spoofed_ids": len(agg.spoofed_apps), "tempo": agg.tempo,
        "spray_sources": int((agg.spray or {}).get("sources", 0)), "resource_burst": agg.resource_burst,
        "cred_keys": len(agg.cred_keys), "devices": len(agg.devices), "known_devices": known_dev,
        "guest": 1 if agg.guest_home else 0, "external": 1 if agg.external_owner else 0,
        "agents": len(agg.agent_types), "disabled_attempts": agg.disabled_attempts,
        "changed_before": len(agg.changed_before),
        "audits": len(acts), "role_changes": len(role_audits),
        "privileged_role_changes": priv_roles, "consents": consents, "admin_consents": admin_consents,
        "app_credentials": _count(acts, _APPCRED_ACTS), "mfa_changes": _count(acts, _MFA_ACTS),
        "ca_changes": _count(acts, _CA_ACTS), "user_changes": _count(acts, _USER_ACTS),
        "accounts_created": _count(acts, _CREATE_ACTS), "deletions": _count(acts, _DELETE_ACTS), "device_changes": _count(acts, _DEVICE_ACTS),
        "history": profile.sessions if profile is not None else 0,
        "signals": sum(1 for s in signals if s.get("kind") != "new_identity"), "strong_signals": strong,
        "cluster_identities": 0,   # set by the caller from the report (a CLUSTER's identities)
    }
    f.update(kv_features(agg, kv_prof, signals))
    f.update(st_features(agg, st_prof, signals))
    return f


def build_view(agg, cfg: Config, profile=None, signals: Sequence[dict] = (), audit: bool = True,
               extra: dict | None = None, kv_prof: dict | None = None, st_prof: dict | None = None) -> PatternView:
    """``extra``: features that come from the report rather than the aggregate
    (``cluster_identities``); ``kv_prof``: the identity's Key Vault profile (``kv_profile``);
    ``st_prof``: the caller's Azure Storage profile (``st_profile``)."""
    sigs: dict[str, int] = {}
    for s in signals:
        k = s.get("kind")
        if k:
            sigs[k] = max(sigs.get(k, 0), int(s.get("severity", 1) or 1))
    f = features(agg, cfg, profile, signals, kv_prof, st_prof)
    for k, x in (extra or {}).items():
        if k in FSET:
            f[k] = x
    return PatternView(agg.kind, f, sigs, audit)


# ================================================================================= matching

@dataclass
class PatternMatch:
    id: str
    name: str
    family: str
    score: float
    confidence: str
    coverage: float
    margin: float
    because: list[str]
    against: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    catalogue: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _num(x: float) -> str:
    return str(int(x)) if float(x) == int(x) else f"{x:.2f}"


def _test(p: Pred, v: PatternView) -> tuple[bool, float]:
    if p.what == "kind":
        return v.kind in p.arg.split(","), 0.0
    x = float(v.sigs.get(p.arg, 0)) if p.what == "sig" else float(v.feats.get(p.arg, 0.0))
    t = p.value
    return (x >= t if p.op == ">=" else x <= t if p.op == "<=" else x == t), x


def _observable(p: Pred, v: PatternView) -> bool:
    if v.audit:
        return True
    return not ((p.what == "f" and p.arg in AUDIT_FEATURES) or (p.what == "sig" and p.arg in AUDIT_SIGNALS))


def _text(p: Pred, x: float) -> str:
    t = p.text
    if not t:
        if p.what == "f":
            return f"{p.arg} {p.op} {_num(p.value)} (observed {_num(x)})"
        if p.what == "sig":
            return f"no {p.arg} signal" if p.op == "<=" and p.value == 0 else f"signal {p.arg}"
        return f"kind {p.arg}"
    if "{v" in t:
        try:
            return t.format(v=x)
        except (ValueError, IndexError, KeyError):
            return t
    return t


def _missing_text(p: Pred, x: float) -> str:
    """What a support predicate that did not hold wanted, against what was seen: "accounts tested:
    at least 10 needed, observed 8" (not the positive text, which reads as a contradiction)."""
    if p.what == "kind":
        return f"not a {p.arg.replace(',', ' or ')} identity"
    if p.what == "sig":
        if p.op == "<=":
            return f"{p.arg} signal present (severity {_num(x)})"
        if x <= 0:
            return f"no {p.arg} signal"
        return f"{p.arg} signal at severity {_num(x)}, {_num(p.value)} needed"
    need = {">=": "at least", "<=": "at most"}.get(p.op, "exactly")
    return f"{p.arg.replace('_', ' ')}: {need} {_num(p.value)} needed, observed {_num(x)}"


MAX_BECAUSE, MAX_AGAINST, MAX_MISSING = 6, 4, 3


class Matcher:
    """The library, ready to score sessions. ``match`` is pure and deterministic."""

    def __init__(self, defs: Sequence[PatternDef], min_score: float = 0.5, top_k: int = 3) -> None:
        self.defs = tuple(defs)
        self.min_score = min_score
        self.top_k = max(1, int(top_k))
        self.version = library_version(self.defs)

    def evaluate(self, d: PatternDef, v: PatternView):
        """(score, coverage, because, against, missing) or None when the pattern does not apply
        (kind, require, any_of)."""
        if v.kind not in d.kinds:
            return None
        because: list[tuple[float, str]] = []
        base = tot = 1.0
        cov_w = cov_ok = 0.0
        for p in d.require:
            ok, x = _test(p, v)
            if not ok:
                return None
            base += p.weight
            tot += p.weight
            because.append((100 + p.weight, _text(p, x)))
        if d.any_of:
            hit = None
            for p in d.any_of:  # the strongest that holds
                ok, x = _test(p, v)
                if ok and (hit is None or p.weight > hit[0].weight):
                    hit = (p, x)
            if hit is None:
                return None
            base += hit[0].weight
            tot += max(p.weight for p in d.any_of)
            because.append((99 + hit[0].weight, _text(*hit)))
        for p in d.require + d.any_of:
            cov_w += p.weight
            cov_ok += p.weight if _observable(p, v) else 0.0
        S = base
        missing: list[tuple[float, str]] = []
        for p in d.support:
            ok, x = _test(p, v)
            tot += p.weight
            obs = _observable(p, v)
            cov_w += p.weight
            cov_ok += p.weight if obs else 0.0
            if ok:
                S += p.weight
                because.append((p.weight, _text(p, x)))
            elif obs:
                missing.append((p.weight, _missing_text(p, x)))
        A = 0.0
        against = []
        for p in d.against:
            ok, x = _test(p, v)
            if ok:
                A += p.weight
                against.append(_text(p, x))
        score = round(max(0.0, S - A) / tot, 3) if tot else 0.0
        because.sort(key=lambda t: -t[0])
        missing.sort(key=lambda t: -t[0])
        return (score, round(cov_ok / cov_w, 3) if cov_w else 1.0, [b for _, b in because[:MAX_BECAUSE]],
                against[:MAX_AGAINST], [m for _, m in missing[:MAX_MISSING]])

    def match(self, v: PatternView, keep_all: bool = False) -> list[PatternMatch]:
        """The top ``top_k`` matches with score >= ``min_score``, by (-score, family, id); with
        keep_all every applicable pattern, whatever its score (for tests and tooling)."""
        res = []
        for i, d in enumerate(self.defs):
            r = self.evaluate(d, v)
            if r is None or (not keep_all and r[0] < self.min_score):
                continue
            res.append((d, r))
        if not res:
            return []
        best: dict[str, float] = {}
        for d, r in res:
            best[d.family] = max(best.get(d.family, -1.0), r[0])
        res.sort(key=lambda t: (-t[1][0], FAMILY_ORDER[t[0].family], t[0].id))
        out = []
        for d, (score, cov, because, against, missing) in (res if keep_all else res[:self.top_k]):
            other = max((s for f, s in best.items() if f != d.family), default=0.0)
            margin = round(score - other, 3)
            if score >= 0.75 and cov >= 0.8 and margin >= 0.1:
                conf = "high"
            elif score >= 0.6 and cov >= 0.5:
                conf = "medium"
            else:
                conf = "low"
            if CONFIDENCES.index(conf) > CONFIDENCES.index(d.max_confidence):
                conf = d.max_confidence
            out.append(PatternMatch(d.id, d.name, d.family, score, conf, cov, margin, because, against, missing,
                                    list(d.mitre), list(d.catalogue)))
        return out


def top_attack(matches: Sequence[dict]) -> dict | None:
    """The best attack/abuse match of a session's ``patterns`` list (the analyst's), or None."""
    return next((m for m in matches if m.get("family") in ("attack", "abuse")), None)
