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
partner access paths behaving unlike their history (a compromised supplier). Score risk \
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
}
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
    return (f"{context}\n\nSESSION EVIDENCE (JSON):\n"
            f"{json.dumps(evidence, indent=1, default=str)}\n\n"
            "Return your assessment in the required JSON format.")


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
    techniques = {_TECHNIQUES[k] for k in kinds if k in _TECHNIQUES}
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
