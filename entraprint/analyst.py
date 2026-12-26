"""Context-aware AI analyst.

As in PLoB, the instructions depend on *why* a session was flagged: an
OUTLIER asks "what makes this unique?", a CLUSTER asks "is this a campaign?".

Backends:
* ``heuristic`` - offline, deterministic scoring from the key signals.
* ``claude``    - Claude via the Anthropic SDK with a JSON-schema response.
"""
from __future__ import annotations

import json

from . import cisa as _cisa

SYSTEM_PROMPT = """You are a senior SOC analyst triaging behavioural anomalies detected in \
Microsoft Entra ID sign-in logs (interactive and non-interactive user sign-ins, service \
principal and managed identity sign-ins). You have sign-in metadata only: identity, \
application, resource, client type, IP, network (ASN), geolocation, device platform, \
authentication requirement and method, Conditional Access outcome, Entra ID Protection risk \
and error codes. There are no mailbox, audit or resource-level logs, so reason about what \
the sign-in pattern implies and be explicit about what cannot be known from sign-ins alone \
(for example, whether a token was used to read mail). Typical benign explanations include \
travel, VPNs, new devices, new apps rolled out by IT, and automation owned by the tenant. \
Typical malicious explanations include adversary-in-the-middle phishing and session-token \
replay, password spraying and brute force, MFA fatigue, device-code phishing, legacy \
authentication abuse, stolen or newly added service principal credentials, and autonomous \
AI attack agents (ARTEX and similar), which work at machine speed, retry refused sign-ins \
with other methods and may switch to a spoofed browser user agent after reconnaissance. \
Attacks from outside the tenant show up as sign-in attempts for account names that do not \
exist (enumeration), applications registered in another tenant signing in for the first time \
(consent phishing, often disguised as AI assistants or note-takers), and B2B guests or \
partner access paths behaving unlike their history (a compromised supplier). When the \
evidence includes Azure Key Vault requests (AuditEvent) or Azure Activity Log changes to vaults, \
they are the same identity's activity in the session (tokens are cached, so they often come \
without a sign-in nearby): judge them as secret access, tampering, destruction or defence \
evasion against the identity's own history. Score risk \
from 0 (benign) to 10 (confirmed compromise); risk_score must equal the sum of the \
risk_factors score_modifiers, clamped to 0-10."""

CONTEXT = {
    "OUTLIER": (
        "CONTEXT FOR THIS ANALYSIS: You are analysing an OUTLIER. This identity session is less "
        "similar to anything in the historical baseline than the outlier threshold. Your primary "
        "goal is to determine WHY this session is so unique. Focus on never-before-seen countries, "
        "networks and hosting providers, impossible travel, scripted clients, new applications and "
        "sensitive resources (Graph, Azure Resource Manager, Key Vault), new service principal "
        "credentials, legacy or device-code flows, risk detections and failures."
    ),
    "CLUSTER": (
        "CONTEXT FOR THIS ANALYSIS: You are analysing a session from a CLUSTER of near-identical "
        "sessions belonging to DIFFERENT identities. Your primary goal is to determine whether this "
        "is a coordinated attack (password spray, phishing campaign, token-replay kit, a set of "
        "compromised service principals) versus sanctioned activity (an IT rollout, a migration, "
        "sibling automation accounts). Focus on shared source networks and clients, the lack of "
        "variation, the timing and order of attempts, and the error codes returned."
    ),
}

# an anomaly whose only type is CISA: a strong or medium indicator match (engine.detect)
CONTEXT["CISA"] = (
    "CONTEXT FOR THIS ANALYSIS: This session was flagged because its raw sign-in or audit records "
    "matched indicators of CISA's ARTEX rule, not because it is unlike the baseline. Your primary "
    "goal is to judge whether the match is an attack, an authorized test, or a coincidence. Focus "
    "on what corroborates it: new networks, scripted clients, refusals and retries, and changes "
    "made in the session.")

# an anomaly flagged for a strong Azure Storage signal (engine.detect, storage.py)
CONTEXT["STORAGE"] = (
    "CONTEXT FOR THIS ANALYSIS: This session was flagged because of its Azure Storage activity "
    "(StorageRead / StorageWrite / StorageDelete resource logs and Activity Log changes, joined to the "
    "identity's session, or to an account key, SAS, local user or anonymous caller when there is no "
    "identity), not only because it is unlike the baseline. Judge whether it is exfiltration, "
    "destruction (ransomware), credential misuse or defence evasion versus sanctioned workloads (backups, "
    "ETL, CDN, replication). Interpret carefully: listKeys is the account-key read (anyone holding a key "
    "has full data access, without an identity in the logs); a SAS or account key request names only the "
    "key or SAS hash, not who used it; anonymous reads are expected only on deliberately public "
    "containers; Microsoft trusted services and replication are not callers to judge. Focus on volume and "
    "breadth against the caller's own history, first use of an account or network, server-side copies to "
    "unknown accounts, protection or logging removed before deletes or overwrites, and grants or key "
    "listings followed by use.")

# an anomaly flagged for a strong Key Vault signal (engine.detect, keyvault.py)
CONTEXT["KEYVAULT"] = (
    "CONTEXT FOR THIS ANALYSIS: This session was flagged because of its Azure Key Vault activity "
    "(AuditEvent data-plane requests and Activity Log changes joined to the identity's session), "
    "not only because it is unlike the baseline. Judge whether it is secret extraction, tampering, "
    "destruction or defence evasion versus sanctioned automation (deployments, rotation, backups). "
    "Interpret carefully: a KeyGet returns public key material and is not a key export; a "
    "certificate get is not private-key theft unless the certificate's backing secret is read and "
    "its key is exportable; a backup is a protected blob only restorable into the same geography "
    "and tenant; purge protection cannot be disabled once enabled, so an attempt to purge a "
    "protected object fails; Entra ID AuditLogs do not record vault configuration changes (the "
    "Activity Log does). Focus on breadth and pace of reads, first access to vaults and critical "
    "objects, grants followed by use, refused requests that then succeed, and logging changes.")

RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "verdict": {"type": "string", "enum": ["benign", "suspicious", "likely_malicious"]},
        "risk_factors": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"score_modifier": {"type": "integer"}, "explanation": {"type": "string"}},
                "required": ["score_modifier", "explanation"],
                "additionalProperties": False,
            },
        },
        "risk_score": {"type": "integer"},
        "attack_techniques": {"type": "array", "items": {"type": "string"},
                              "description": "MITRE ATT&CK technique IDs and names suggested by the pattern"},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "verdict", "risk_factors", "risk_score", "attack_techniques", "recommended_actions"],
    "additionalProperties": False,
}

_TECHNIQUES = {
    "config_weakening": "T1556.009 Modify Authentication Process: Conditional Access Policies",
    "bulk_change": "T1531 Account Access Removal",
    "changed_then_used": "T1098 Account Manipulation",
    "disabled_account": "T1078.004 Valid Accounts: Cloud Accounts",
    "break_glass_use": "T1078.004 Valid Accounts: Cloud Accounts",
    "threat_intel_ip": "T1078.004 Valid Accounts: Cloud Accounts",
    "dormant_identity": "T1078.004 Valid Accounts: Cloud Accounts",
    "volume_spike": "T1530 Data from Cloud Storage",
    "impossible_travel": "T1550.001 Use Alternate Authentication Material: Application Access Token",
    "novel_country": "T1078.004 Valid Accounts: Cloud Accounts",
    "hosting_network": "T1078.004 Valid Accounts: Cloud Accounts",
    "rare_network": "T1078.004 Valid Accounts: Cloud Accounts",
    "scripted_client": "T1059.009 Command and Scripting Interpreter: Cloud API",
    "resource_burst": "T1526 Cloud Service Discovery",
    "failure_burst": "T1110.001 Brute Force: Password Guessing",
    "high_failure_ratio": "T1110 Brute Force",
    "mfa_fatigue": "T1621 Multi-Factor Authentication Request Generation",
    "legacy_auth": "T1078.004 Valid Accounts: Cloud Accounts (legacy protocol)",
    "risky_protocol": "T1528 Steal Application Access Token",
    "novel_credential": "T1098.001 Account Manipulation: Additional Cloud Credentials",
    "risky_sign_in": "T1078.004 Valid Accounts: Cloud Accounts",
    "client_switch": "T1036 Masquerading (user-agent spoofing)",
    "auth_cycling": "T1550.001 Use Alternate Authentication Material: Application Access Token",
    "user_enumeration": "T1589.002 Gather Victim Identity Information: Email Addresses",
    "rare_app": "T1528 Steal Application Access Token (illicit consent grant)",
    "external_app": "T1528 Steal Application Access Token (illicit consent grant)",
    "novel_access_path": "T1199 Trusted Relationship",
    "ca_evasion": "T1556 Modify Authentication Process (Conditional Access policy gap)",
    "ca_probing": "T1556 Modify Authentication Process (Conditional Access policy gap)",
    "ca_gap_client": "T1550.001 Use Alternate Authentication Material: Application Access Token",
    "ca_not_applied": "T1078.004 Valid Accounts: Cloud Accounts",
    "trusted_location_mfa_skip": "T1078.004 Valid Accounts: Cloud Accounts",
    "credential_validation": "T1110.003 Brute Force: Password Spraying",
    "distributed_spray": "T1110.003 Brute Force: Password Spraying",
    "client_id_spoofing": "T1110.003 Brute Force: Password Spraying (spoofed client ids)",
    "machine_tempo": "T1110 Brute Force",
    "session_multi_network": "T1550.004 Use Alternate Authentication Material: Web Session Cookie",
    "device_code_lineage": "T1528 Steal Application Access Token (device-code phishing)",
    "device_registration": "T1098.005 Account Manipulation: Device Registration",
    "new_device_prt": "T1550.001 Use Alternate Authentication Material: Application Access Token",
    "dev_tool_client": "T1059.009 Command and Scripting Interpreter: Cloud API",
    "risky_change": "T1098 Account Manipulation",
    # Azure Key Vault (keyvault.py)
    "kv_bulk_read": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_enum_then_read": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_new_vault": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_new_object": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_coverage_growth": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_first_critical": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_cross_vault": "T1580 Cloud Infrastructure Discovery",
    "kv_cert_key_read": "T1552.004 Unsecured Credentials: Private Keys",
    "kv_denied_then_success": "T1078.004 Valid Accounts: Cloud Accounts",
    "kv_access_probing": "T1580 Cloud Infrastructure Discovery",
    "kv_firewall_denied": "T1580 Cloud Infrastructure Discovery",
    "kv_from_new_ip": "T1078.004 Valid Accounts: Cloud Accounts",
    "kv_new_client": "T1059.009 Command and Scripting Interpreter: Cloud API",
    # decrypt / unwrap volume and new keys; signing abuse is T1553.002 (signal_techniques)
    "kv_crypto_unusual": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_key_release": "T1552.004 Unsecured Credentials: Private Keys",
    "kv_tamper": "T1565.001 Data Manipulation: Stored Data Manipulation",
    "kv_backup": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",
    "kv_delete_burst": "T1485 Data Destruction",
    "kv_purge": "T1485 Data Destruction",
    "kv_recover_ctrl": "T1490 Inhibit System Recovery",
    "kv_access_grant": "T1098.003 Account Manipulation: Additional Cloud Roles",
    "kv_grant_then_use": "T1098.003 Account Manipulation: Additional Cloud Roles",
    "kv_rbac_model_change": "T1098 Account Manipulation",
    "kv_network_weakened": "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
    "kv_private_endpoint_change": "T1599 Network Boundary Bridging",
    "kv_logging_disabled": "T1562.008 Impair Defenses: Disable or Modify Cloud Logs",
    "kv_flood": "T1499.003 Endpoint Denial of Service: Application Exhaustion Flood",
    # Azure Storage (storage.py; catalogue ST-001 ... ST-040)
    "st_bulk_read": "T1530 Data from Cloud Storage",
    "st_enum": "T1619 Cloud Storage Object Discovery",
    "st_enum_then_read": "T1530 Data from Cloud Storage",
    "st_cross_account": "T1619 Cloud Storage Object Discovery",
    "st_new_account": "T1530 Data from Cloud Storage",
    "st_new_container": "T1530 Data from Cloud Storage",
    "st_coverage_growth": "T1530 Data from Cloud Storage",
    "st_cred_new_network": "T1078.004 Valid Accounts: Cloud Accounts",
    "st_cred_spread": "T1078.004 Valid Accounts: Cloud Accounts",
    "st_new_sas": "T1078.004 Valid Accounts: Cloud Accounts",
    "st_new_client": "T1567 Exfiltration Over Web Service",
    "st_anonymous": "T1530 Data from Cloud Storage",
    "st_blob_hunting": "T1619 Cloud Storage Object Discovery",
    "st_public_then_read": "T1530 Data from Cloud Storage",
    "st_list_keys": "T1552 Unsecured Credentials",
    "st_key_listed_then_used": "T1078.004 Valid Accounts: Cloud Accounts",
    "st_regenerate_key": "T1098 Account Manipulation",
    "st_sas_issued": "T1528 Steal Application Access Token",
    "st_public_access": "T1562 Impair Defenses",
    "st_shared_key_enabled": "T1562 Impair Defenses",
    "st_network_weakened": "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
    "st_protection_removed": "T1490 Inhibit System Recovery",
    "st_lifecycle_delete": "T1485.001 Data Destruction: Lifecycle-Triggered Deletion",
    "st_replication": "T1537 Transfer Data to Cloud Account",
    "st_sftp_local_user": "T1136.003 Create Account: Cloud Account",
    "st_logging_disabled": "T1562.008 Impair Defenses: Disable or Modify Cloud Logs",
    "st_account_deleted": "T1485 Data Destruction",
    "st_encryption_change": "T1486 Data Encrypted for Impact",
    "st_access_grant": "T1098.003 Account Manipulation: Additional Cloud Roles",
    "st_grant_then_use": "T1098.003 Account Manipulation: Additional Cloud Roles",
    "st_delete_burst": "T1485 Data Destruction",
    "st_snapshot_delete": "T1490 Inhibit System Recovery",
    "st_overwrite_burst": "T1486 Data Encrypted for Impact",
    "st_denied_then_success": "T1078.004 Valid Accounts: Cloud Accounts",
    "st_change_denied": "T1078.004 Valid Accounts: Cloud Accounts",
    "st_copy_external": "T1537 Transfer Data to Cloud Account",
    "st_static_website": "T1583.006 Acquire Infrastructure: Web Services",
    "st_executable_upload": "T1105 Ingress Tool Transfer",
    "st_flood": "T1499.003 Endpoint Denial of Service: Application Exhaustion Flood",
    "st_failover": "T1530 Data from Cloud Storage",
}
# a second technique for some signals (the same as the Splunk search of their catalogue row, spl_kv.py /
# spl_st.py; tests/test_storage.py checks every Storage signal's techniques against its rows)
_TECHNIQUES_MORE = {"kv_purge": ("T1490 Inhibit System Recovery",),
                    "st_cred_new_network": ("T1550 Use Alternate Authentication Material",),
                    "st_overwrite_burst": ("T1565.001 Data Manipulation: Stored Data Manipulation",),
                    "st_public_access": ("T1530 Data from Cloud Storage",),
                    "st_regenerate_key": ("T1531 Account Access Removal",)}
_CODE_SIGNING = "T1553.002 Subvert Trust Controls: Code Signing"


def signal_techniques(s: dict) -> set[str]:
    """The ATT&CK techniques of one signal ({kind, text, ...}): _TECHNIQUES, plus _TECHNIQUES_MORE;
    Key Vault crypto misuse is code signing only when the operations are signing."""
    k = s.get("kind", "")
    if k == "kv_crypto_unusual" and "sign" in str(s.get("text", "")).lower():
        return {_CODE_SIGNING}
    out = {_TECHNIQUES[k]} if k in _TECHNIQUES else set()
    return out | set(_TECHNIQUES_MORE.get(k, ()))


_TAKEOVER = {"impossible_travel", "novel_country", "hosting_network", "rare_network", "scripted_client",
             "resource_burst", "risky_protocol", "risky_sign_in", "legacy_auth", "client_switch",
             "auth_cycling", "ca_evasion", "ca_gap_client", "trusted_location_mfa_skip", "session_multi_network",
             "device_code_lineage", "device_registration", "new_device_prt", "risky_change"}


def build_prompt(anomaly: dict, anomaly_type: str) -> str:
    evidence = {k: anomaly[k] for k in (
        "session_id", "entity", "display", "kind", "types", "nn_score", "own_history_score", "cluster",
        "related", "signals", "fingerprint", "features", "edges") if k in anomaly}
    context = CONTEXT.get(anomaly_type, CONTEXT["OUTLIER"])
    if anomaly.get("patterns"):   # known-pattern matches (patterns.py): names and evidence, a hint to weigh
        evidence["known_patterns"] = [{k: p.get(k) for k in ("name", "family", "score", "confidence", "because", "against")}
                                      for p in anomaly["patterns"]]
    if isinstance(anomaly.get("cisa"), dict):   # ids, categories and confidence only, never values
        evidence["cisa"] = _cisa.evidence(anomaly["cisa"])
        context += "\n\n" + _cisa.CONTEXT
    kv = kv_evidence(anomaly)
    if kv:   # Azure Key Vault: what the session did in Key Vault, never a secret value
        evidence["keyvault"] = kv
        if anomaly_type != "KEYVAULT":
            context += "\n\n" + CONTEXT["KEYVAULT"].replace(
                "This session was flagged because of its Azure Key Vault activity", "This session includes Azure Key Vault activity", 1)
    st = st_evidence(anomaly)
    if st:   # Azure Storage: what the session did in storage (object names hashed with Config.st_hash_names)
        evidence["storage"] = st
        if anomaly_type != "STORAGE":
            context += "\n\n" + CONTEXT["STORAGE"].replace(
                "This session was flagged because of its Azure Storage activity", "This session includes Azure Storage activity", 1)
    return (f"{context}\n\nSESSION EVIDENCE (JSON):\n"
            f"{json.dumps(evidence, indent=1, default=str)}\n\n"
            "Return your assessment in the required JSON format.")


def kv_evidence(anomaly: dict) -> dict | None:
    """The session's Key Vault evidence for the prompt: the aggregate kvreport.py attaches
    (``keyvault``: operation classes, outcomes, vaults, objects (names, or hashes with
    Config.kv_hash_names), reads, crypto, deletes, purges, Activity Log changes, grants before use)
    or, before that step ran, the fingerprint's Key Vault features; and the kv_* signals. Bounded;
    never a secret value (the logs carry none)."""
    kv = anomaly.get("keyvault") or ((anomaly.get("features") or {}).get("keyvault"))
    if not isinstance(kv, dict) or not kv:
        return None
    out = {k: kv[k] for k in ("events", "activity", "ops", "outcomes", "vaults", "secrets_read", "read_burst",
                              "list_then_read", "vault_burst", "crypto", "deletes", "purges", "writes", "backups",
                              "clients", "changes", "granted_before", "notes") if k in kv and kv[k] not in (None, [], {})}
    if isinstance(kv.get("objects"), list):
        out["objects"] = kv["objects"][:20]
        out["objects_more"] = max(0, len(kv["objects"]) - 20) + int(kv.get("objects_more", 0) or 0)
    elif kv.get("objects") is not None:
        out["objects"] = kv["objects"]
    if isinstance(kv.get("ips"), dict):
        out["ips"] = dict(list(kv["ips"].items())[:8])
    elif kv.get("ips"):
        out["ips"] = list(kv["ips"])[:8]
    sigs = [{k: s.get(k) for k in ("kind", "severity", "text", "catalogue")} for s in anomaly.get("signals") or ()
            if str(s.get("kind", "")).startswith("kv_")]
    if sigs:
        out["signals"] = sigs
    return out


def st_evidence(anomaly: dict) -> dict | None:
    """The session's Azure Storage evidence for the prompt: the aggregate streport.py attaches (``storage``)
    or, before that step ran, the fingerprint's storage features; and the st_* signals. Bounded; never a key,
    SAS or token (the parser keeps an 8-hex hash)."""
    st = anomaly.get("storage") or ((anomaly.get("features") or {}).get("storage"))
    if not isinstance(st, dict) or not st:
        return None
    out = {k: st[k] for k in ("requests", "activity", "accounts", "services", "auth", "ops", "outcomes", "bytes_in",
                              "bytes_out", "objects_read", "objects_written", "objects_deleted", "read_burst",
                              "bytes_burst", "list_then_read", "delete_burst", "overwrite_burst", "copies", "denied",
                              "denied_then_success", "exe_uploads", "clients", "keys", "tokens", "hunt", "linked")
           if k in st and st[k] not in (None, [], {}, 0)}
    if isinstance(st.get("containers"), dict):
        out["containers"] = dict(list(st["containers"].items())[:10])
    if isinstance(st.get("samples"), list):
        out["samples"] = st["samples"][:10]
    if isinstance(st.get("changes"), list) and st["changes"]:
        out["changes"] = st["changes"][:10]
    if isinstance(st.get("ips"), dict):
        out["ips"] = dict(list(st["ips"].items())[:8])
    elif st.get("ips"):
        out["ips"] = list(st["ips"])[:8]
    sigs = [{k: s.get(k) for k in ("kind", "severity", "text", "catalogue")} for s in anomaly.get("signals") or ()
            if str(s.get("kind", "")).startswith("st_")]
    if sigs:
        out["signals"] = sigs
    return out


_CHURN = {"novel_app", "novel_resource", "rare_app", "novel_client", "novel_platform", "dev_tool_client",
          "unusual_hour", "risky_change", "new_identity"}


def heuristic_analysis(anomaly: dict, anomaly_type: str) -> dict:
    factors = []
    present = {s["kind"] for s in anomaly["signals"]}
    cisa_cap = False
    for s in anomaly["signals"]:
        if s["kind"] == "new_identity":
            continue
        if s["kind"] == "cisa_ioc" and isinstance(anomaly.get("cisa"), dict):
            cf, cisa_cap = _cisa.factors(anomaly, _CHURN)
            factors.extend(cf)
            continue
        # A report-only location policy hitting a session from a new country restates novel_country.
        redundant = s["kind"] == "ca_report_only" and "novel_country" in present
        factors.append({"score_modifier": 0 if redundant else s["severity"], "explanation": s["text"]})
    if anomaly_type == "CLUSTER" and anomaly.get("cluster"):
        c = anomaly["cluster"]
        factors.append({"score_modifier": 2, "explanation":
                        f"Near-identical behaviour from {len(c['identities'])} identities "
                        f"(similarity {c['min_similarity']}-{c['max_similarity']}) suggests a coordinated campaign"})
    if anomaly.get("privileged") and any(s["severity"] >= 2 for s in anomaly["signals"]):
        factors.append({"score_modifier": 1, "explanation": "A privileged identity (Config.privileged)"})
    if anomaly.get("nn_score") is not None and anomaly["nn_score"] < 0.5:
        factors.append({"score_modifier": 1,
                        "explanation": f"Very low similarity to any baseline session ({anomaly['nn_score']})"})
    score = max(0, min(10, sum(f["score_modifier"] for f in factors)))
    # New apps, resources and devices from a known network are everyday churn (a new laptop, a first
    # Azure CLI login): on their own they can make a session suspicious but never likely malicious.
    if anomaly_type != "CLUSTER" and anomaly["signals"] and all(
            s["kind"] in _CHURN and (s["kind"] != "risky_change" or s["severity"] <= 1)
            for s in anomaly["signals"]):
        if score > 6:
            factors.append({"score_modifier": 6 - score, "explanation":
                            "Only new apps, resources or self-service changes from known networks: capped at suspicious"})
            score = 6
    if cisa_cap and score > 6:   # a weak or medium CISA match without corroboration
        factors.append({"score_modifier": 6 - score, "explanation":
                        "CISA: IP-only or low-confidence match without behavioural corroboration: capped at suspicious"})
        score = 6
    verdict = "likely_malicious" if score >= 7 else "suspicious" if score >= 3 else "benign"
    kinds = {s["kind"] for s in anomaly["signals"]}
    techniques = {t for s in anomaly["signals"] for t in signal_techniques(s)}
    if "cisa_ioc" in kinds and isinstance(anomaly.get("cisa"), dict):
        techniques |= _cisa.techniques(anomaly)
    pattern = _pattern_factor(anomaly, factors, techniques)
    feats = anomaly.get("features") or {}
    if "CLUSTER" in anomaly["types"] and feats.get("failures"):
        techniques.add("T1110.003 Brute Force: Password Spraying")
    who = anomaly.get("display") or anomaly["entity"]
    return {
        "summary": f"{'Session' if anomaly_type == 'IP' else anomaly_type + ' session'} for {who}: "
                   + ("; ".join(s["text"] for s in anomaly["signals"][:3]) or "no strong key signals"),
        "verdict": verdict,
        "risk_factors": factors,
        "risk_score": score,
        "attack_techniques": sorted(techniques),
        "catalogue": sorted({i for s in anomaly["signals"] for i in s.get("catalogue", ())}),
        "recommended_actions": _actions(kinds, anomaly),
        **({"pattern": pattern} if pattern else {}),
    }


def _pattern_factor(anomaly: dict, factors: list, techniques: set) -> dict | None:
    """The known-pattern library (patternrun.py, a PRE step) names the session: the top attack
    match at medium or high confidence adds its ATT&CK techniques and a reason (modifier 0: the
    signals already carry the score); a benign match that beats every attack match is noted too."""
    ms = anomaly.get("patterns") or []
    att = next((m for m in ms if m.get("family") in ("attack", "abuse")), None)
    if att and att.get("confidence") in ("medium", "high"):
        have = {t.split(" ", 1)[0] for t in techniques}
        techniques.update(m for m in att.get("mitre") or () if m.split(" ", 1)[0] not in have)
        factors.append({"score_modifier": 0, "explanation":
                        f"Known pattern: {att['name']} (score {att['score']:.2f}, {att['confidence']} confidence): "
                        + "; ".join((att.get("because") or [])[:3])})
        return {k: att.get(k) for k in ("id", "name", "family", "score", "confidence")}
    ben = ms[0] if ms and ms[0].get("family") == "benign" else None
    if ben and ben.get("confidence") in ("medium", "high"):
        factors.append({"score_modifier": 0, "explanation":
                        f"Looks like a benign pattern: {ben['name']} (score {ben['score']:.2f}): "
                        + "; ".join((ben.get("because") or [])[:3])})
        return {k: ben.get(k) for k in ("id", "name", "family", "score", "confidence")}
    return None


def _actions(kinds: set[str], a: dict) -> list[str]:
    who = a.get("display") or a["entity"]
    feats = a.get("features") or {}
    acts = []
    kind = a.get("kind", "user")
    if kind == "probe":
        if feats.get("unknown_account_names"):
            acts.append("Nobody here owns the made-up names: block the source network with a Conditional Access "
                        "named location or at the edge")
        if feats.get("passwords_confirmed"):
            acts.append(f"The password was right for {feats['passwords_confirmed']} account(s) (refused only by MFA, "
                        "Conditional Access or an unknown client id): reset those passwords now and check each "
                        "account for sign-ins from other networks")
        if feats.get("accounts_tested"):
            acts.append("Tell the tested users their password is being sprayed; enforce phishing-resistant MFA and "
                        "block legacy authentication and ROPC for them first")
        if "distributed_spray" in kinds:
            acts.append("One source of a spray spread over many residential networks: blocking networks won't help. "
                        "List every account the spray tried (the other sources), reset any that later sign in from "
                        "an unusual network, and require phishing-resistant MFA for them")
        if "client_id_spoofing" in kinds:
            acts.append("Random client ids get past app-scoped Conditional Access: make sure an 'All resources' "
                        "policy covers every sign-in")
        acts.append("Expect follow-up: look for sign-ins to real accounts from the same networks and user agents")
    elif kind == "user":
        acts.append(f"Confirm the sign-ins with {who} (or their manager) out of band")
        if "rare_app" in kinds:
            acts.append("Check Enterprise applications for a consent granted by this user to the new app: who "
                        "registered it (publisher, owner tenant), which delegated permissions it holds; revoke "
                        "the grant and disable the service principal if it is not sanctioned, and restrict "
                        "user consent to verified publishers")
        if kinds & {"novel_access_path"} or (a.get("features") or {}).get("guest_home"):
            acts.append("For a guest or cross-tenant path: contact the partner's security team, review cross-tenant "
                        "access settings (inbound trust of their MFA and device claims), and limit the guest's access")
        if feats.get("successes", 0) and kinds & _TAKEOVER:
            acts.append("If not confirmed: revoke refresh tokens and sessions (revokeSignInSessions), reset the "
                        "password, remove recently registered MFA methods, and review inbox rules, OAuth "
                        "consents and app registrations created since the session started")
        if feats.get("failures", 0) or feats.get("interrupts", 0):
            acts.append("Block the source networks with a Conditional Access named location, confirm legacy "
                        "authentication is blocked, and check for attempts that returned 50076/50074 (the "
                        "password was correct and only MFA stopped the sign-in)")
        if kinds & {"auth_cycling", "client_switch"}:
            acts.append("Treat as a possible autonomous/agentic intrusion: the source adapted after being refused. "
                        "Revoke the identity's refresh tokens now rather than after confirmation, and look for "
                        "where its password or token was taken from (developer machines, scripts, config files)")
        if kinds & {"device_code_lineage", "device_registration", "new_device_prt"}:
            acts.append("Device-code phishing / device registration: revoking sessions is not enough. Delete the "
                        "device registered from the attacker's network (it holds a Primary Refresh Token), revoke "
                        "refresh tokens, and block the device-code flow with Conditional Access (authentication "
                        "flows) for everyone who doesn't need it")
        if "session_multi_network" in kinds:
            acts.append("The same sign-in session was used from another network: treat the session cookie or "
                        "refresh token as stolen (AiTM proxy or infostealer). Revoke sessions, and consider Token "
                        "Protection for Exchange, SharePoint and Teams on Windows")
        if "risky_change" in kinds:
            acts.append("Review the changes listed (AuditLogs) and undo them before anything else: consents, new "
                        "app credentials, registered devices and MFA methods outlive a password reset")
        if "dev_tool_client" in kinds:
            acts.append("Restrict who can use Azure CLI, Azure/Graph PowerShell and other developer clients "
                        "(assignment required, or Conditional Access on those apps)")
        if "mfa_fatigue" in kinds:
            acts.append("Enable number matching and additional context for Authenticator push notifications")
        if kinds & {"ca_evasion", "ca_probing", "ca_not_applied", "ca_gap_client"}:
            acts.append("Close the Conditional Access gap this session found: open each sign-in's 'Conditional "
                        "Access' tab and use the What If tool with the same app, platform and location; block "
                        "unknown/unsupported device platforms (the platform comes from the user agent and is not "
                        "verified), remove app exclusions such as Intune Company Portal from MFA policies, and "
                        "require a compliant device or phishing-resistant MFA for all resources")
        if "trusted_location_mfa_skip" in kinds:
            acts.append("Stop skipping MFA for trusted named locations (a VPN or branch network an attacker can reach "
                        "is not proof of identity) and check the devices on that network")
        if "ca_report_only" in kinds:
            acts.append("A report-only policy would have stopped this session: review its impact and enforce it")
    else:
        acts.append(f"Ask the owner of {who} whether this activity, network and credential are expected")
        rel = (a.get("related") or {}).get("signed_in_to_this_app_first")
        if "external_app" in kinds and rel:
            acts.append(f"Ask {', '.join(rel)} what they consented to and why; consent phishing usually poses as an "
                        "AI assistant, note-taker or document tool")
        if "external_app" in kinds:
            acts.append("An app registered in another tenant is using its own credentials here: find the consent "
                        "(AuditLogs 'Consent to application', 'Add app role assignment to service principal'), "
                        "review its application permissions (Mail.Read, Files.Read.All...), and disable the service "
                        "principal until the publisher is verified")
        if kinds & {"novel_credential", "novel_network", "novel_ip", "rare_network", "novel_resource"}:
            acts.append("Review AuditLogs for 'Add service principal credentials' and 'Update application' on "
                        "this app; remove unknown secrets or certificates, rotate the rest, and review its API "
                        "permissions and Azure role assignments")
            acts.append("Restrict the workload identity to its known networks with Conditional Access for "
                        "workload identities, and review Graph and Azure activity logs for the session window")
        if "ca_evasion" in kinds:
            acts.append("The credential was refused by Conditional Access and then used from an allowed network: "
                        "the secret is in an attacker's hands. Rotate it now, find where it leaked (code "
                        "repositories, CI logs, AI tooling), and narrow the allowed locations (any Azure IP is "
                        "reachable by anyone with a subscription)")
    if "CLUSTER" in a["types"]:
        acts.append("Pivot on the shared networks, clients and user agents across the clustered identities to "
                    "scope the campaign and find other targeted identities")
    if "config_weakening" in kinds:
        acts.append("Revert the weakened settings (Conditional Access, app exposure, user type) from the audit "
                    "record's old values, then check what signed in while they were weak")
    if "changed_then_used" in kinds:
        acts.append("Ask whoever made the change (password reset, new secret, role, new account) who requested "
                    "it: help-desk resets and new credentials followed by unusual sign-ins are the takeover pattern")
    if "bulk_change" in kinds:
        acts.append("Stop the deletions or resets: revoke this identity's sessions, restore deleted users from the "
                    "recycle bin within 30 days")
    if "break_glass_use" in kinds:
        acts.append("Confirm the emergency with whoever holds the break-glass credentials; if none, rotate them")
    if "threat_intel_ip" in kinds:
        acts.append("Block the listed IPs and review everything else signed in from them")
    if "cisa_ioc" in kinds and isinstance(a.get("cisa"), dict):
        acts.extend(_cisa.actions(a))
    if any(k.startswith("kv_") for k in kinds):
        acts.extend(_kv_actions(kinds, a))
    if any(k.startswith("st_") for k in kinds):
        acts.extend(_st_actions(kinds, a))
    return acts


def _st_actions(kinds: set[str], a: dict) -> list[str]:
    """Azure Storage response (storage.py signals): specific, never a key or SAS value."""
    st = a.get("storage") or (a.get("features") or {}).get("storage") or {}
    accts = ", ".join(list(st.get("accounts") or ())[:3]) or "the accounts listed"
    acts = []
    cred = a.get("kind") in ("cred", "anon") or str(a.get("entity", "")).startswith(("stcred:", "stanon:"))
    if kinds & {"st_bulk_read", "st_enum_then_read", "st_new_account", "st_coverage_growth", "st_copy_external",
                "st_cross_account", "st_public_then_read", "st_replication"}:
        acts.append(f"Treat the data read from {accts} as exposed: list the containers and objects (the session's "
                    "storage samples and containers) and their owners, and check the destinations of any copies or "
                    "replication policies")
    if cred or kinds & {"st_cred_new_network", "st_cred_spread", "st_new_sas", "st_key_listed_then_used", "st_list_keys"}:
        acts.append(f"Rotate the account keys of {accts} (regenerate key1 and key2 in turn) and revoke SAS tokens "
                    "(rotate the key that signed them, or delete the stored access policy; for a user delegation "
                    "SAS revoke the delegation keys); then disable Shared Key authorization where workloads allow")
    if kinds & {"st_anonymous", "st_blob_hunting", "st_public_access", "st_public_then_read"}:
        acts.append("Turn off anonymous access: allowBlobPublicAccess false on the account (Azure Policy can deny it), "
                    "container access level Private, and review what the public paths exposed")
    if kinds & {"st_delete_burst", "st_overwrite_burst", "st_snapshot_delete", "st_protection_removed",
                "st_lifecycle_delete", "st_account_deleted", "st_encryption_change"}:
        acts.append("Stop the impact: revoke the caller's sessions and keys, restore soft delete, versioning and "
                    "point-in-time restore, remove destructive lifecycle rules, then recover deleted and overwritten "
                    "blobs from soft delete, versions or snapshots (and a deleted account within 14 days)")
    if kinds & {"st_logging_disabled", "st_network_weakened", "st_shared_key_enabled"}:
        acts.append("Revert the configuration change from the Activity Log (diagnostic setting, firewall, public "
                    "network access, Shared Key) and treat the time it was weak as unmonitored")
    if kinds & {"st_access_grant", "st_grant_then_use", "st_sftp_local_user", "st_sas_issued", "st_regenerate_key"}:
        acts.append("Review who granted the role, local user or SAS and why; remove it unless a change request "
                    "covers it")
    if kinds & {"st_executable_upload", "st_static_website"}:
        acts.append("Check the uploaded files with Defender for Storage malware scanning and remove them if "
                    "malicious; disable the static website unless it is sanctioned")
    if "st_flood" in kinds:
        acts.append("Block the source addresses with the account's firewall and check the workloads that were "
                    "throttled")
    return acts


def _kv_actions(kinds: set[str], a: dict) -> list[str]:
    """Key Vault response (keyvault.py signals): modest, specific, never a secret value."""
    kv = (a.get("features") or {}).get("keyvault") or {}
    vaults = ", ".join(list(kv.get("vaults") or ())[:3]) or "the vaults listed"
    acts = []
    if kinds & {"kv_bulk_read", "kv_enum_then_read", "kv_new_vault", "kv_first_critical", "kv_cross_vault",
                "kv_coverage_growth", "kv_denied_then_success", "kv_grant_then_use", "kv_cert_key_read",
                "kv_key_release"}:
        acts.append(f"Treat the secrets read in {vaults} as exposed: rotate them (the session's Key Vault objects "
                    "list names them), starting with credentials to production data stores, and look for their use "
                    "from new places in the destinations' own logs")
        acts.append("Remove access this identity does not need (Key Vault access policies or Key Vault Secrets User "
                    "role assignments), and limit the vault's network access to private endpoints")
    if kinds & {"kv_access_grant", "kv_grant_then_use", "kv_rbac_model_change"}:
        acts.append("Review the access change in the Activity Log (who, which principal, which permissions) and "
                    "revert it unless a change request covers it")
    if "kv_logging_disabled" in kinds:
        acts.append("Restore the vault's diagnostic setting (AuditEvent to the Event Hub; an Azure Policy "
                    "DeployIfNotExists assignment re-creates it) and treat the gap as unmonitored access")
    if kinds & {"kv_delete_burst", "kv_purge", "kv_recover_ctrl"}:
        acts.append("Recover deleted objects while they are soft-deleted (Recover...), confirm purge protection is "
                    "on (it cannot be turned off once on), and stop the identity's sessions")
    if "kv_crypto_unusual" in kinds:
        acts.append("Find what was signed or decrypted with the key in this session; if code signing, consider the "
                    "signatures untrusted and rotate the key")
    if "kv_tamper" in kinds:
        acts.append("Compare the written secret, key or certificate versions with the previous ones and restore the "
                    "previous version if the change is not expected")
    if "kv_backup" in kinds:
        acts.append("A backup is a protected blob, restorable only in the same Azure geography and tenant: check "
                    "where it was taken and whether it was restored elsewhere")
    return acts


class ClaudeAnalyst:
    def __init__(self, model: str = "claude-opus-5-5", effort: str = "medium"):
        import anthropic  # optional dependency: pip install anthropic
        self.client = anthropic.Anthropic()
        self.model, self.effort = model, effort

    def analyse(self, anomaly: dict, anomaly_type: str) -> dict:
        resp = self.client.beta.messages.create(
            model=self.model,
            max_tokens=16000,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",  # re-run on a fallback model if the request is declined
            system=SYSTEM_PROMPT,
            output_config={"effort": self.effort,
                           "format": {"type": "json_schema", "schema": RESPONSE_SCHEMA}},
            messages=[{"role": "user", "content": build_prompt(anomaly, anomaly_type)}],
        )
        if resp.stop_reason == "refusal":
            raise RuntimeError(f"model declined the analysis: {resp.stop_details}")
        text = next(b.text for b in resp.content if b.type == "text")
        return json.loads(text)


def atype_of(types) -> str:
    """The anomaly type the analyst reads a session as: CLUSTER, else OUTLIER, else the first
    type (e.g. CISA), else "IP" (a session the IP scan triages that is not an anomaly)."""
    types = list(types or ())
    if "CLUSTER" in types:
        return "CLUSTER"
    if "OUTLIER" in types:
        return "OUTLIER"
    return types[0] if types else "IP"


def analyse_all(report: dict, backend: str = "heuristic", model: str | None = None) -> dict:
    llm = None
    if backend == "claude":
        try:
            llm = ClaudeAnalyst(model=model or "claude-opus-5-5")
        except Exception as e:  # SDK missing / no credentials: degrade to heuristic
            report["analyst_error"] = f"Claude analyst unavailable ({e!r}); used heuristic analyst"
            print(f"warning: {report['analyst_error']}")
    for a in report["anomalies"]:
        atype = atype_of(a["types"])
        if llm:
            try:
                a["analysis"] = {"backend": "claude", **llm.analyse(a, atype)}
                continue
            except Exception as e:  # fall back so one failure doesn't lose the report
                a["analysis_error"] = repr(e)
        a["analysis"] = {"backend": "heuristic", **heuristic_analysis(a, atype)}
    report["anomalies"].sort(key=lambda a: -a["analysis"]["risk_score"])
    return report
