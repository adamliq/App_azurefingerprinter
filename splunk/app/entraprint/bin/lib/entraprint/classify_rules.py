"""The two-axis classification's rules, as **data** (DESIGN.md, "Two-axis classification").

``entraprint.classify`` interprets this table; ``entraprint classify rules --json`` prints it, and
the report's ``blocks.classes.version`` is a hash of it, so a report says which rules made its
classes. No rule is a Python function.

Two axes, each decided by the **first** rule of its axis that holds (the rules are in priority
order):

* **intent** (who / why): ``attack``, ``abuse`` (a legitimate identity misusing its access),
  ``automation`` (workload identities, scripts), ``benign_unusual`` (travel, a new device or
  tool, a new network) and ``benign``;
* **outcome** (how far it got): ``attempted`` (failures only), ``blocked`` (an Entra control
  stopped it: smart lockout, a disabled account, Conditional Access, MFA denied; or Key Vault
  refused every request), ``partial`` (the password was right but no token: MFA asked for, or the
  sign-in interrupted), ``succeeded`` (a token was issued, or a Key Vault request succeeded with a
  cached one) and ``acted`` (it succeeded and then made changes that AuditLogs recorded, or used
  Key Vault: secrets read, keys used, objects written, deleted or purged, access or vault settings
  changed in the Activity Log; or used Azure Storage: objects read, written, deleted or copied out,
  storage settings changed in the Activity Log). A storage credential (an account key, a SAS, a local
  user) or an anonymous caller has no sign-in: its storage requests alone say how far it got
  (``o_st_*`` rules; Azure Storage refusing every request is ``blocked``).

A rule::

    {"id": "i_cisa", "axis": "intent", "class": "attack", "confidence": "high",
     "all": [pred, ...],    # every one must hold
     "any": [pred, ...],    # at least one must hold (when non-empty)
     "none": [pred, ...],   # none may hold
     "why": "CISA ARTEX indicators ({cisa}) ..."}   # the explanation; {name} fields, see classify.facts

A predicate ``{"what": w, "arg": a, "op": ">=", "value": 1}`` (op one of ``>= <= ==``):

* ``sig``: the highest severity of the signal kinds ``a`` (comma-separated; absent = 0);
* ``f``: a feature of the session (``patterns.PATTERN_FEATURES`` plus ``CLASS_FEATURES``);
* ``err``: how many sign-ins ended with one of the error codes ``a``;
* ``pattern``: one of the pattern ids ``a`` matched with a score of at least ``value``;
* ``family``: a match of one of the families ``a`` with a score of at least ``value``;
* ``top``: the session's best match is of one of the families ``a``;
* ``verdict``: the analyst's verdict is one of ``a`` (``none``: the analyst did not triage it: a
  session nobody flagged; the IP scan triages every session, so there it is ``benign``);
* ``kind``: the identity kind is one of ``a``;
* ``type``: an anomaly type in ``a`` (``any``: any anomaly);
* ``cisa``: the CISA ARTEX strength is one of ``a``.
"""
from __future__ import annotations

RULES_VERSION = 4

INTENTS = (("attack", "Attack"), ("abuse", "Abuse"), ("automation", "Automation"),
           ("benign_unusual", "Benign, unusual"), ("benign", "Benign"))
OUTCOMES = (("attempted", "Attempted"), ("blocked", "Blocked"), ("partial", "Partial"),
            ("succeeded", "Succeeded"), ("acted", "Succeeded and acted"))
CONFIDENCES = ("low", "medium", "high")
AXES = {"intent": tuple(k for k, _ in INTENTS), "outcome": tuple(k for k, _ in OUTCOMES)}
PRED_KINDS = ("sig", "f", "err", "pattern", "family", "top", "verdict", "kind", "type", "cisa")
OPS = (">=", "<=", "==")

# Features a rule can test besides patterns.PATTERN_FEATURES (classify.view computes them).
CLASS_FEATURES = (
    "anomaly",        # 1 when detect flagged the session (any type)
    "risk",           # the analyst's risk score (0 when not triaged)
    "blocks",         # sign-ins an Entra control refused (BLOCK_CODES)
    "lockouts",       # 50053 smart lockout
    "disabled",       # 50057 account disabled
    "ca_block_codes", # 53000-53004, 530032 Conditional Access
    "mfa_denied",     # 500121, 500122, 50088
    "mfa_prompts",    # 50074, 50076, 50079: the password was right, MFA was asked for
    "pw_interrupts",  # PW_INTERRUPT_CODES: interrupted after the password was checked
    "audits_ok",      # AuditLogs changes the session made that succeeded
    "audits_failed",  # AuditLogs changes the session tried that failed (denied, error)
    "kv_acted",       # Key Vault actions that succeeded: distinct secrets read (a secret read is an
                      # action: the secret is exposed), keys used for crypto, objects written, backed up
                      # or deleted, restores, recoveries, successful purges, Activity Log changes
    "kv_refused",     # Key Vault requests refused: 403 denied and firewall refusals
    "kv_destructive", # Key Vault objects deleted or purged (any outcome for a purge), vaults deleted
    "st_acted",       # Azure Storage actions that succeeded: distinct objects read (exposed), written,
                      # deleted or copied to another account, Activity Log changes (classify._st_acts)
    "st_refused",     # Azure Storage requests refused: 403 (authorization, network rules)
    "st_destructive", # objects deleted, snapshots / versions deleted, objects rewritten in place,
                      # accounts deleted and recovery switched off (ST_DESTRUCTIVE_CHANGES)
)
# Azure Storage Activity Log changes (storage.CHANGE_KINDS) that destroy data or its recovery
ST_DESTRUCTIVE_CHANGES = ("account_delete", "container_delete", "immutability_removed", "legal_hold_cleared",
                          "lock_removed")
# the storage signals that say a session destroyed data or its recovery beyond the caller's usual
ST_DESTRUCTIVE_SIGNALS = ("st_delete_burst", "st_snapshot_delete", "st_overwrite_burst", "st_account_deleted",
                          "st_protection_removed")
# Key Vault operation classes (config.KV_OP_CLASSES) counted as actions besides secret reads, which
# count too (a read secret is exposed: "succeeded and acted"); lists and metadata gets do not
KV_ACT_CLASSES = ("crypto", "write", "backup", "restore", "delete", "purge", "recover")

# The codes of the "blocked" outcome: an Entra control refused the sign-in (not a wrong password).
LOCKOUT_CODES = (50053,)
DISABLED_CODES = (50057,)
CA_CODES = (53000, 53001, 53002, 53003, 53004, 530032)
MFA_DENIED_CODES = (500121, 500122, 50088)
MFA_PROMPT_CODES = (50074, 50076, 50079)
# Interrupts that come only after a correct password: MFA asked for (50072, 50074, 50076, 50079),
# password expired (50055) or to be reset/registered (50125), keep-me-signed-in / consent prompts
# (50140, 50199), an external security challenge (50158). Not the other INTERRUPT_CODES (50058 silent
# SSO without a session, 16000-16003 account picker, 81010-81016 Seamless SSO, 50097 device auth,
# 50143, 530034): they say nothing about a password.
PW_INTERRUPT_CODES = (50055, 50072, 50074, 50076, 50079, 50125, 50140, 50158, 50199)
BLOCK_CODES = LOCKOUT_CODES + DISABLED_CODES + CA_CODES + MFA_DENIED_CODES

# Signals that say a credential, token or session is in someone else's hands.
COMPROMISE_SIGNALS = ("session_multi_network", "impossible_travel", "novel_credential", "device_code_lineage",
                      "ca_evasion", "mfa_fatigue", "threat_intel_ip", "risky_sign_in", "changed_then_used",
                      "external_app", "cisa_ioc",
                      # Azure Storage: a key or SAS used from where it never came from, or right after
                      # someone listed the keys
                      "st_cred_new_network", "st_cred_spread", "st_key_listed_then_used")
# Signals of an attack being attempted (probing, spraying, guessing), which prove nothing was taken.
ATTEMPT_SIGNALS = ("hosting_network", "ca_probing", "auth_cycling", "client_switch", "credential_validation",
                   "distributed_spray", "user_enumeration", "client_id_spoofing", "failure_burst",
                   "kv_access_probing", "kv_firewall_denied", "st_blob_hunting")
# What rules an insider's abuse out: a stolen credential, or attack activity. A hosting network
# alone does not (an insider on a cloud VM or a VPN).
NOT_INSIDER_SIGNALS = COMPROMISE_SIGNALS + tuple(s for s in ATTEMPT_SIGNALS if s != "hosting_network")
# What a legitimate identity can do wrong without a stolen credential.
ABUSE_SIGNALS = ("bulk_change", "config_weakening", "break_glass_use", "dormant_identity", "disabled_account",
                 "ca_gap_client", "trusted_location_mfa_skip",
                 # Key Vault: destructive or grant actions an insider can make with their own access
                 "kv_delete_burst", "kv_purge", "kv_access_grant", "kv_logging_disabled", "kv_network_weakened",
                 "kv_rbac_model_change", "kv_recover_ctrl",
                 # Azure Storage: what an insider can do with their own storage access
                 "st_bulk_read", "st_copy_external", "st_replication", "st_delete_burst", "st_logging_disabled",
                 "st_network_weakened", "st_protection_removed", "st_public_access", "st_shared_key_enabled",
                 "st_access_grant", "st_lifecycle_delete", "st_list_keys", "st_sas_issued")
# Something new for the identity, with nothing that says attack.
NOVELTY_SIGNALS = ("novel_country", "novel_network", "novel_ip", "novel_app", "novel_resource", "novel_client",
                   "novel_platform", "rare_network", "rare_app", "unusual_hour", "novel_access_path",
                   "device_registration", "new_device_prt", "dev_tool_client", "volume_spike", "risky_change",
                   "kv_new_vault", "kv_new_object", "kv_from_new_ip", "kv_new_client",
                   "st_new_account", "st_new_container", "st_new_client", "st_new_sas")
BENIGN_UNUSUAL_PATTERNS = ("traveller", "new_device_or_tool")
# Key Vault automation (patterns.py benign Key Vault patterns)
KV_AUTOMATION_PATTERNS = ("kv_workload_own_secrets", "kv_rotation_job", "kv_pipeline_burst", "kv_iac_reapply")
# Azure Storage automation (patterns.py benign storage patterns of workloads and credentials)
ST_AUTOMATION_PATTERNS = ("st_workload_own_blobs", "st_backup_job", "st_analytics_bulk_read", "st_partner_sas_upload")


def _p(what: str, arg: str, op: str = ">=", value: float = 1) -> dict:
    d = {"what": what, "arg": arg}
    if op != ">=":
        d["op"] = op
    if value != 1:
        d["value"] = value
    return d


def _sig(kinds, sev: int = 1) -> dict:
    return _p("sig", kinds if isinstance(kinds, str) else ",".join(kinds), ">=", sev)


def _f(name: str, op: str, value: float) -> dict:
    return _p("f", name, op, value)


def _r(id_: str, axis: str, cls: str, confidence: str, why: str, all_=(), any_=(), none=()) -> dict:
    return {"id": id_, "axis": axis, "class": cls, "confidence": confidence,
            "all": list(all_), "any": list(any_), "none": list(none), "why": why}


_MAL = _p("verdict", "likely_malicious")
_FLAGGED = _p("verdict", "likely_malicious,suspicious")

RULES: tuple[dict, ...] = (
    # ------------------------------------------------------------------------------ intent
    _r("i_cisa", "intent", "attack", "high",
       "CISA ARTEX indicators ({cisa}) on its sign-ins or changes",
       all_=(_p("cisa", "strong,medium"),)),
    _r("i_malicious_pattern", "intent", "attack", "high",
       "Triaged likely malicious (risk {risk}) and matches the attack pattern {attack_pattern}",
       all_=(_MAL, _p("family", "attack", ">=", 0.5))),
    _r("i_abuse_pattern", "intent", "abuse", "medium",
       "Triaged {verdict} (risk {risk}); its best pattern is the abuse pattern {abuse_pattern}",
       all_=(_FLAGGED, _p("top", "abuse"))),
    _r("i_malicious_compromise", "intent", "attack", "medium",
       "Triaged likely malicious (risk {risk}) with signs of a stolen credential or session: {compromise}",
       all_=(_MAL,), any_=(_sig(COMPROMISE_SIGNALS), _p("type", "CLUSTER"))),
    _r("i_malicious_attempt", "intent", "attack", "medium",
       "Triaged likely malicious (risk {risk}) with attack activity: {attempts}",
       all_=(_MAL,), any_=(_sig(ATTEMPT_SIGNALS),)),
    _r("i_insider_abuse", "intent", "abuse", "medium",
       "Triaged {verdict} (risk {risk}) with no sign of a stolen credential, but: {abuse}",
       all_=(_FLAGGED, _p("kind", "user,sp,mi")), any_=(_sig(ABUSE_SIGNALS), _sig("risky_change", 2)),
       none=(_sig(NOT_INSIDER_SIGNALS), _p("family", "attack", ">=", 0.6))),
    _r("i_probe", "intent", "attack", "medium",
       "Sign-in attempts from an outside network: {accounts} account name(s) tried, {failures} failed",
       all_=(_p("kind", "probe"), _FLAGGED)),
    _r("i_suspicious_pattern", "intent", "attack", "medium",
       "Triaged suspicious (risk {risk}); its best pattern is the attack pattern {attack_pattern}",
       all_=(_p("verdict", "suspicious"), _p("top", "attack"))),
    _r("i_malicious_other", "intent", "attack", "low",
       "Triaged likely malicious (risk {risk}); no attack pattern names it",
       all_=(_MAL,)),
    _r("i_scheduled", "intent", "automation", "high",
       "{benign_pattern}: a workload identity doing what it does every day",
       all_=(_p("pattern", "scheduled_workload", ">=", 0.5),)),
    _r("i_kv_automation", "intent", "automation", "high",
       "{benign_pattern}: Key Vault automation doing what it does every run",
       all_=(_p("pattern", ",".join(KV_AUTOMATION_PATTERNS), ">=", 0.5), _p("kind", "sp,mi")), none=(_p("type", "any"),)),
    _r("i_st_automation", "intent", "automation", "high",
       "{benign_pattern}: storage automation doing what it does every run",
       all_=(_p("pattern", ",".join(ST_AUTOMATION_PATTERNS), ">=", 0.5), _p("kind", "sp,mi,cred")),
       none=(_p("type", "any"),)),
    _r("i_workload", "intent", "automation", "medium",
       "A workload identity ({kind}): an application or managed identity, not a person",
       all_=(_p("kind", "sp,mi"),)),
    _r("i_st_credential", "intent", "automation", "medium",
       "A {kind}: software holding a key, SAS or password, not a person",
       all_=(_p("kind", "cred"),),
       none=(_p("type", "any"), _p("verdict", "likely_malicious,suspicious"), _p("family", "attack", ">=", 0.75))),
    _r("i_unflagged_attack", "intent", "attack", "low",
       "Not flagged, but it matches the attack pattern {attack_pattern} strongly",
       all_=(_p("verdict", "none,benign"), _p("family", "attack", ">=", 0.75)), none=(_p("type", "any"),)),
    _r("i_unusual_flagged", "intent", "benign_unusual", "medium",
       "Flagged ({types}) and triaged {verdict} (risk {risk}), with no attack or abuse pattern{benign_suffix}",
       any_=(_p("type", "any"), _p("verdict", "likely_malicious,suspicious"))),
    _r("i_unusual_pattern", "intent", "benign_unusual", "medium",
       "{benign_pattern}",
       all_=(_p("pattern", ",".join(BENIGN_UNUSUAL_PATTERNS), ">=", 0.5),)),
    _r("i_script_user", "intent", "automation", "low",
       "User sign-ins from a script ({scripted} scripted clients, {ropc} ROPC)",
       all_=(_p("kind", "user"),), any_=(_f("scripted_share", ">=", 0.8), _f("ropc", ">=", 1))),
    _r("i_novel", "intent", "benign_unusual", "low",
       "Not flagged; new for this identity: {novelty}",
       any_=(_sig(NOVELTY_SIGNALS),)),
    _r("i_benign_pattern", "intent", "benign", "high",
       "Not flagged, nothing new for this identity; {benign_pattern}",
       all_=(_p("family", "benign", ">=", 0.5),)),
    _r("i_benign", "intent", "benign", "medium",
       "Not flagged and nothing new for this identity"),
    # ------------------------------------------------------------------------------ outcome
    _r("o_acted", "outcome", "acted", "high",
       "{successes} successful sign-in(s), then {audits} change(s) in AuditLogs: {acts}",
       all_=(_f("successes", ">=", 1), _f("audits_ok", ">=", 1))),
    # a successful Activity Log change is an action on its own: an ARM token is cached like any other
    # (a workload, a script), so a session of changes alone may have no sign-in and no data-plane request
    _r("o_kv_acted", "outcome", "acted", "high",
       "{kv_token}, then used Key Vault: {kv_acts}",
       any_=(_f("successes", ">=", 1), _f("kv_ok", ">=", 1), _f("kv_changes", ">=", 1)),
       all_=(_f("kv_acted", ">=", 1),)),
    # destructive (deletes, snapshot deletes, rewrites in place, recovery removed) with a destruction signal
    # (beyond the caller's own most); a routine job's retention deletes, a single delete, are o_st_acted
    _r("o_st_destroyed", "outcome", "acted", "high",
       "{st_token}, then destroyed data or its recovery in Azure Storage ({st_destructive} object(s) or "
       "setting(s)): {st_acts}",
       any_=(_f("successes", ">=", 1), _f("st_ok", ">=", 1), _f("st_changes", ">=", 1)),
       all_=(_f("st_acted", ">=", 1), _f("st_destructive", ">=", 1), _sig(ST_DESTRUCTIVE_SIGNALS, 2))),
    _r("o_st_acted", "outcome", "acted", "high",
       "{st_token}, then used Azure Storage: {st_acts}",
       any_=(_f("successes", ">=", 1), _f("st_ok", ">=", 1), _f("st_changes", ">=", 1)),
       all_=(_f("st_acted", ">=", 1),)),
    _r("o_succeeded_denied", "outcome", "succeeded", "high",
       "{successes} successful sign-in(s); its {denied} change(s) in AuditLogs failed: {denied_acts}",
       all_=(_f("successes", ">=", 1), _f("audits_failed", ">=", 1))),
    _r("o_succeeded_after_block", "outcome", "succeeded", "high",
       "Refused first ({blocks}), then {successes} successful sign-in(s): a token was issued",
       all_=(_f("successes", ">=", 1),), any_=(_f("blocks", ">=", 1), _sig("ca_evasion"))),
    _r("o_succeeded", "outcome", "succeeded", "high",
       "{successes} of {sign_ins} sign-in(s) succeeded: a token was issued",
       all_=(_f("successes", ">=", 1),)),
    _r("o_kv_succeeded", "outcome", "succeeded", "high",
       "{kv_ok} Key Vault request(s) succeeded with a cached token (no sign-in in the session): {kv_looks}",
       all_=(_f("kv_ok", ">=", 1),)),
    _r("o_st_succeeded", "outcome", "succeeded", "high",
       "{st_token} succeeded, looks only: {st_looks}",
       all_=(_f("st_ok", ">=", 1),)),
    # a probe that confirmed a password and was then stopped by Conditional Access or MFA: the
    # password is known to the attacker, so this is partial (DESIGN: "the engine's passwords_confirmed"),
    # not a defensive win
    _r("o_blocked_confirmed", "outcome", "partial", "high",
       "No token, but the password was right for {confirmed} account(s); stopped only by {blocks}: reset it",
       all_=(_f("passwords_confirmed", ">=", 1), _f("blocks", ">=", 1))),
    _r("o_blocked", "outcome", "blocked", "high",
       "No sign-in succeeded; stopped by {blocks}",
       all_=(_f("blocks", ">=", 1),)),
    _r("o_partial_mfa", "outcome", "partial", "high",
       "No token: the password was right but the sign-in was interrupted ({prompts})",
       any_=(_f("mfa_prompts", ">=", 1), _f("pw_interrupts", ">=", 1))),
    _r("o_partial_confirmed", "outcome", "partial", "medium",
       "No token, but the password was right for {confirmed} account(s) ({fails})",
       all_=(_f("passwords_confirmed", ">=", 1),)),
    _r("o_kv_blocked", "outcome", "blocked", "high",
       "Key Vault refused every request ({kv_refusals})",
       all_=(_f("kv_refused", ">=", 1), _f("kv_ok", "<=", 0), _f("successes", "<=", 0))),
    _r("o_st_blocked", "outcome", "blocked", "high",
       "Azure Storage refused every request ({st_refusals})",
       all_=(_f("st_refused", ">=", 1), _f("st_ok", "<=", 0), _f("successes", "<=", 0), _f("kv_ok", "<=", 0))),
    _r("o_attempted", "outcome", "attempted", "high",
       "{failures} failed sign-in(s), none succeeded ({fails})",
       all_=(_f("failures", ">=", 1),)),
    _r("o_st_attempted", "outcome", "attempted", "high",
       "{st_requests} storage request(s), none succeeded ({st_refusals})",
       all_=(_f("st_requests", ">=", 1), _f("st_ok", "<=", 0))),
    _r("o_none", "outcome", "attempted", "low",
       "No successful sign-in"),
)
