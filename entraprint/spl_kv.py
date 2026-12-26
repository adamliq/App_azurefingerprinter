"""Splunk searches for the Azure Key Vault behaviours (KV-001 ... KV-031 of catalogue.KV_TITLES), from
Key Vault ``AuditEvent`` records and Key Vault relevant Azure Activity Log records, with the user's
starting thresholds (Config.kv_*). spl.build appends them to the 120 Entra ID searches; `entraprint
spl` writes them to spl/KV-0NN.spl and the app ships them as alerts reading the `entraprint_kv` macro.

Conventions (as spl.py's, plus)
* Data: the same Event Hub records, one record per Splunk event. ``KV_TERMS`` are raw terms that
  select Key Vault records cheaply from the lexicon (no post-filter on every event): data-plane
  ``AuditEvent`` records name ``MICROSOFT.KEYVAULT`` in their resourceId, and the Activity Log
  records entraprint reads are ``Administrative`` ones about Key Vault resources, role assignments
  or a vault's diagnostic settings. The searches then test ``category``.
* Who: ``principal`` is the caller's object id, else its application id (app-id-only claims), lower
  case; ``caller`` adds the UPN for people. The claim keys come in a long form
  (``http://schemas.microsoft.com/identity/claims/objectidentifier``) and a short one (``oid``),
  under ``identity.claim`` (AuditEvent) or ``identity.claims`` (Activity Log): they are read from
  _raw with rex, which needs no field extraction of keys with slashes and colons.
* Activity Log request bodies (``properties.requestbody``, a JSON string) are on the ``Start``
  record [unverified: Microsoft's documented schema, no sample was supplied]; the searches carry
  them to the result record with the same correlation id, operation and resource, and keep only
  results.
* Look-backs: novelty ("first time in 30 days") reads the look-back in the search, like spl.py.
  Key Vault logs are high volume: those searches pre-filter on operation-name terms where they can;
  the ones that cannot (KV-002, KV-006, KV-031) say so in a TUNE comment.
* Nothing user-supplied reaches a search unescaped: Config.kv_critical and Config.kv_approved go
  through ``lit`` (an SPL string literal) and ``glob_regex``.
"""
from __future__ import annotations

import re

from .catalogue import KV_COVERAGE, KV_NO_SPL, KV_TITLES
from .config import KV_OP_CLASSES, KV_ROLES, Config
from .parser import _FIREWALL, _SIGNATURE_STATUS

KV_TERMS = "(AuditEvent OR Administrative) (keyvault OR roleassignments)"
RECENT = '"-65m@m"'
LOOKBACK = "-30d@d"
PRIOR = "-8d@d"   # prior use of a vault before a grant (TUNE: longer for rarely used vaults)
SIGNIN_CATS = ("SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs")
# catalogue ids without a search here: covered by the engine only, or not at all (catalogue.KV_NO_SPL)
ENGINE_ONLY = KV_NO_SPL


def lit(s) -> str:
    """An SPL string literal: backslashes and quotes escaped, so any text stays one literal."""
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def q(xs) -> str:
    return ", ".join(lit(x) for x in xs)


def glob_regex(p: str) -> str | None:
    """A Config.kv_critical pattern -> a PCRE (case-insensitive by the caller); None if invalid."""
    p = str(p)
    if p.startswith("re:"):
        try:
            re.compile(p[3:])
        except re.error:
            return None
        return p[3:]
    # fnmatch's rules (* any run, ? one character), written out so the output does not depend on
    # the Python version's fnmatch.translate; [sets] are taken literally
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in p.lower())
    return "^" + rx + "$"


def critical_terms(patterns) -> list[str]:
    """Raw search terms that every object matching one of the patterns contains, or [] when one
    pattern has none (a regex, or a wildcard inside the name): then no pre-filter is possible."""
    out = []
    for p in patterns or ():
        p = str(p)
        if p.startswith("re:"):
            return []
        core = p.rsplit("/", 1)[-1].strip("*")
        if not core or any(c in core for c in "*?[]"):
            return []
        out.append(core)
    return sorted(set(out))


def _op_class_expr() -> str:
    """eval case() of the operation class, from config.KV_OP_CLASSES and parser.kv_op_class's suffixes."""
    by: dict[str, list[str]] = {}
    for op, c in KV_OP_CLASSES.items():
        by.setdefault(c, []).append(op)
    parts = [f"in(op, {q(sorted(ops))}), {lit(c)}" for c, ops in by.items()]
    parts.append('match(op, "eventgridnotification$"), "system"')
    for rx, c in (("purge$", "purge"), ("recover$", "recover"), ("backup$", "backup"), ("restore$", "restore"),
                  ("delete$", "delete"), ("list(deleted|versions)?$", "list"), ("get(deleted)?$", "meta"),
                  ("(set|update|create|import)$", "write"), ("(decrypt|unwrap|sign|encrypt|wrap|verify)$", "crypto")):
        parts.append(f"match(op, {lit(rx)}), {lit(c)}")
    return "case(" + ", ".join(parts) + ', true(), "other")'


def _sig_status_expr() -> str:
    return "case(" + ", ".join(f"sig={lit(k)}, {v}" for k, v in _SIGNATURE_STATUS.items()) + ")"


FIREWALL_RE = "|".join(re.escape(x).replace("\\ ", " ") for x in _FIREWALL)
# the claim keys: http://schemas.microsoft.com/identity/claims/objectidentifier or oid, ...claims/upn or upn
# (a key ending in the claim's name, so a JSON writer that escapes "/" as "\/" still matches), appid
CLAIMS = (
    '| rex field=_raw "\\"(?:[^\\"]*/objectidentifier|oid)\\"\\s*:\\s*\\"(?<caller_oid>[^\\"]+)\\""\n'
    '| rex field=_raw "\\"(?:[^\\"]*/upn|upn)\\"\\s*:\\s*\\"(?<caller_upn>[^\\"@]+@[^\\"]+)\\""\n'
    '| rex field=_raw "\\"appid\\"\\s*:\\s*\\"(?<caller_app>[^\\"]+)\\""')


class KvBuilder:
    """Building blocks. ``kv`` selects Key Vault records (index, sourcetype and KV_TERMS, or the
    `entraprint_kv` macro); ``base`` selects Entra ID records (spl.Builder.base)."""

    def __init__(self, cfg: Config, kv: str, base: str, hosting: str, legacy: str):
        self.cfg, self.kv, self.base, self.hosting, self.legacy = cfg, kv, base, hosting, legacy

    # ------------------------------------------------------------------ normalisation
    @staticmethod
    def fields() -> str:
        """Normalise a Key Vault record (AuditEvent, or an Activity Log result) to: principal, caller,
        vault, op, cls, status, outcome, ip, client, obj_kind, obj, objkey."""
        return (CLAIMS + "\n"
                "| eval rid=lower(coalesce(resourceId, 'identity.authorization.scope')), op=lower(operationName),\n"
                "       rt=lower(resultType), sig=lower(replace(resultSignature, \"[\\s_.-]\", \"\"))\n"
                '| rex field=rid "/providers/microsoft\\.keyvault/(?:vaults|managedhsms)/(?<vault>[^/]+)"\n'
                "| eval principal=lower(coalesce(caller_oid, caller_app)), caller=lower(coalesce(caller_upn, caller_oid, "
                "caller_app)),\n"
                '       ip=if(match(callerIpAddress, "^[0-9.]+:[0-9]+$"), replace(callerIpAddress, ":[0-9]+$", ""), '
                "callerIpAddress),\n"
                "       uri=coalesce('properties.id', 'properties.requestUri'), client='properties.clientInfo',\n"
                f"       status=coalesce(tonumber('properties.httpStatusCode'), {_sig_status_expr()})\n"
                '| rex field=uri "(?i)^https?://[^/]+/(?<obj_kind>secrets|keys|certificates)/(?<obj>[^/?#]+)"\n'
                '| eval obj_kind=lower(obj_kind), objkey=vault."/".obj_kind."/".obj,\n'
                f"       cls={_op_class_expr()},\n"
                f'       outcome=case(match(lower(coalesce(resultDescription, "")), {lit(FIREWALL_RE)}), "firewall",\n'
                '                    status=401 OR op="authentication", "unauth", status=403, "denied", '
                'status=429, "throttled",\n'
                '                    status=404, "notfound", status>=200 AND status<400, "ok",\n'
                '                    isnull(status) AND in(rt, "success", "succeeded"), "ok", true(), "failed")')

    def data(self, terms: str = "", earliest: str = "-65m@m") -> str:
        """Key Vault data-plane requests (AuditEvent), normalised."""
        return (f"{self.kv} category=AuditEvent {terms} earliest={earliest} latest=now\n".replace("  ", " ")
                + self.fields() + "\n| where isnotnull(vault)")

    def activity(self, terms: str, op_cond: str, earliest: str = "-65m@m") -> str:
        """Activity Log results (Success / Failure) about Key Vault, each with the request body of its
        Start record (``body``); ``op_cond`` selects the operations."""
        return (f"{self.kv} category=Administrative {terms} earliest={earliest} latest=now\n"
                + self.fields() + "\n"
                "| eval corr=lower(correlationId), body='properties.requestbody'\n"
                "``` the request body is on the Start record [unverified]: carry it to the result ```\n"
                "| eventstats values(body) as body by corr op rid\n"
                f'| where NOT in(coalesce(rt, ""), "start", "started", "accept", "accepted") AND {op_cond}\n'
                "| eval body=mvindex(body, 0)")

    @staticmethod
    def window(field: str = "first") -> str:
        return f"| where {field}>=relative_time(now(), {RECENT})"

    def approved_cond(self) -> str:
        """NOT (approved caller of the vault), from Config.kv_approved; "" without an inventory."""
        parts = []
        for vault, callers in sorted((self.cfg.kv_approved or {}).items()):
            cs = sorted({str(c).lower().removeprefix("sp:") for c in callers if str(c).strip()})
            if cs:
                parts.append(f"(vault={lit(str(vault).lower())} AND (in(principal, {q(cs)}) OR in(caller, {q(cs)})))")
        return f" AND NOT ({' OR '.join(parts)})" if parts else ""

    def critical_cond(self) -> str:
        rxs = [r for r in (glob_regex(p) for p in self.cfg.kv_critical or ()) if r]
        if not rxs:
            return "false()"
        rx = "(?i)" + "|".join(f"(?:{r})" for r in rxs)
        return f"(match(lower(obj), {lit(rx)}) OR match(lower(vault.\"/\".obj), {lit(rx)}))"

    # ------------------------------------------------------------------ shapes
    def new_for(self, by: str, what: str = "", identity_known: bool = False) -> str:
        """First seen in the look-back, in the last hour (as spl.Builder.new_for)."""
        keep = " AND identity_first<first_seen-86400" if identity_known else ""
        return ((f"| eventstats min(_time) as identity_first by {by.split()[0]}\n" if identity_known else "")
                + f"| stats min(_time) as first_seen max(_time) as last_seen count values(caller) as caller "
                  f"values(ip) as src_ips {what} by {by}"
                + ("" if not identity_known else " identity_first") + "\n"
                f"| where first_seen>=relative_time(now(), {RECENT}){keep}\n"
                "| convert ctime(first_seen) ctime(last_seen)")

    def first_ops(self, ops, by: str = "principal vault", identity_known: bool = False) -> str:
        """Operations (exact names, case-insensitive) a principal performed on a vault for the first
        time in the look-back."""
        terms = "(" + " OR ".join(ops) + ")"
        low = [o.lower() for o in ops]
        return (self.data(terms, LOOKBACK) + "\n"
                f'| where outcome="ok" AND isnotnull(principal) AND in(op, {q(low)})\n'
                + self.new_for(by, "values(op) as operations values(obj) as objects", identity_known))

    def burst(self, where: str, count: str, n: int, seconds: float, by: str, extra: str = "",
              terms: str = "", earliest: str = "-80m@m") -> str:
        """``count`` (a streamstats function) over a sliding ``seconds`` window reaches ``n``."""
        return (self.data(terms, earliest) + "\n" + f"| where {where}\n" + (extra + "\n" if extra else "")
                + "| sort 0 _time\n"
                f"| streamstats time_window={int(seconds)}s {count} as reached by {by}\n"
                f"| where reached>={n}\n"
                f"| stats max(reached) as reached min(_time) as first max(_time) as last values(caller) as caller "
                f"values(ip) as src_ips values(client) as clients by {by}\n"
                + self.window("last") + "\n| convert ctime(first) ctime(last)")

    def grant_then_use(self, cid: str, ops_terms: str, op_cond: str, created: bool) -> str:
        """An access-policy or role grant to a principal, then that principal's first Key Vault use
        (read, backup, crypto) within Config.kv_grant_window, with no use before the grant in the
        look-back. ``created``: the principal was also created (AuditLogs) within 24 hours before."""
        w = int(self.cfg.kv_grant_window)
        roles = q(sorted(KV_ROLES))
        audit = (f" OR ({self.base} category=AuditLogs (\"Add service principal\" OR \"Add application\" OR "
                 "\"Add user\" OR \"Add managed identity\")) OR "
                 f"({self.base} (category=ServicePrincipalSignInLogs OR category=ManagedIdentitySignInLogs))"
                 if created else "")
        return (f"(({self.kv} category=Administrative {ops_terms}) OR ({self.kv} category=AuditEvent){audit}) "
                f"earliest={PRIOR} latest=now\n"
                + self.fields() + "\n"
                '| eval src=case(category="AuditEvent", "kv", category="Administrative", "act", '
                'category="AuditLogs", "audit", true(), "sp"),\n'
                "       corr=lower(correlationId), body=if(src=\"act\", 'properties.requestbody', null())\n"
                "| eventstats values(body) as body by corr op rid\n"
                f'| where src!="act" OR (in(rt, "success", "succeeded") AND {op_cond})\n'
                "| eval body=mvindex(body, 0)\n"
                "| spath input=body path=properties.principalId output=ra_oid\n"
                "| spath input=body path=properties.roleDefinitionId output=ra_role\n"
                "| spath input=body path=properties.accessPolicies{}.objectId output=ap_oid\n"
                '| eval role_id=lower(replace(ra_role, "^.*/", "")), granted=coalesce(ra_oid, ap_oid)\n'
                "``` a role at a parent scope counts when it grants Key Vault access ```\n"
                f'| where src!="act" OR isnotnull(vault) OR in(role_id, {roles})\n'
                "| eval who=case(src=\"act\", granted, src=\"kv\", principal, src=\"audit\", "
                "mvindex('properties.targetResources{}.id', 0),\n"
                "                true(), coalesce('properties.servicePrincipalId', 'properties.appId'))\n"
                "| mvexpand who\n"
                "| eval who=lower(who)\n"
                + ("| eval name=lower(case(src=\"audit\", mvindex('properties.targetResources{}.displayName', 0), "
                   "src=\"sp\", 'properties.servicePrincipalName'))\n"
                   '| eval created_t=if(src="audit" AND lower(\'properties.result\')="success", _time, null())\n'
                   "``` created: AuditLogs names the new principal by id or, for a service principal, by name ```\n"
                   "| eventstats min(created_t) as created_by_name by name\n"
                   "| eventstats min(created_t) as created_by_id min(created_by_name) as created_by_sp by who\n"
                   "| eval created=case(isnull(created_by_id), created_by_sp, isnull(created_by_sp), created_by_id, "
                   "true(), min(created_by_id, created_by_sp))\n" if created else "")
                + '| eval grant_t=if(src="act", _time, null()),\n'
                '       use_t=if(src="kv" AND outcome="ok" AND in(cls, "read", "backup", "crypto"), _time, null()),\n'
                '       grant=if(src="act", op." on ".coalesce(vault, rid)." by ".caller.if(isnotnull(role_id), '
                '" (role ".role_id.")", ""), null())\n'
                "| stats max(grant_t) as grant_time values(grant) as grants values(use_t) as uses "
                + ("min(created) as created " if created else "")
                + 'values(eval(if(src="kv", vault, null()))) as vaults_used '
                  'values(eval(if(src="kv", ip, null()))) as src_ips by who\n'
                f"| eval follow=mvmap(uses, if(uses>=grant_time AND uses<=grant_time+{w}, uses, null())),\n"
                "       prior=mvmap(uses, if(uses<grant_time, uses, null()))\n"
                "``` the grantee's first Key Vault use in the look-back: routine re-applies of a grant to a "
                "principal that already uses the vault are not reported ```\n"
                "| where isnotnull(grant_time) AND isnotnull(follow) AND isnull(prior)"
                + (" AND created<=grant_time AND created>=grant_time-86400" if created else "") + "\n"
                "| eval first_use=tonumber(mvindex(mvsort(follow), 0)), minutes_after=round((first_use-grant_time)/60)\n"
                + self.window("first_use") + "\n"
                + f'| eval catalogue="{cid}"\n'
                + ("| convert ctime(created) " if created else "| convert ")
                + "ctime(grant_time) ctime(first_use)\n"
                "| table who grants grant_time first_use minutes_after vaults_used src_ips "
                + ("created " if created else "") + "catalogue")

    def config_change(self, spaths: list[tuple[str, str]], evals: str, change: str) -> str:
        """Vault writes whose request body changes a setting against the vault's previous write in
        the look-back (``prev_<field>``; unknown when the look-back has none)."""
        return (self.activity('"MICROSOFT.KEYVAULT/VAULTS/WRITE"', 'op="microsoft.keyvault/vaults/write"', LOOKBACK)
                + "\n" + "\n".join(f"| spath input=body path={p} output={o}" for p, o in spaths) + "\n"
                + evals + "\n"
                "| sort 0 _time\n"
                "| streamstats current=f " + " ".join(f"last({o}) as prev_{o}" for _, o in spaths) + " by vault\n"
                f"| eval change={change}\n"
                "| where isnotnull(change)\n" + self.window("_time") + "\n"
                "| table _time caller principal ip vault change " + " ".join(
                    f"{o} prev_{o}" for _, o in spaths))


def build_kv(cfg: Config, kv: str, base: str, hosting: str, legacy: str, suspicious: str) -> list[tuple]:
    """(id, severity, mitre, spl, window, false positives, investigate, telemetry) for each Key Vault
    behaviour that SPL can express. ``suspicious`` is spl.Builder.suspicious() (sign-in red flags)."""
    b = KvBuilder(cfg, kv, base, hosting, legacy)
    out: list[tuple] = []
    LB = "hourly; 30-day look-back in the search"
    T1555 = "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"

    def add(cid, sev, mitre, spl, window="hourly, last 65 minutes", fp="", inv="", tel=""):
        assert cid in KV_TITLES and KV_COVERAGE[cid][0] != "no", cid
        out.append((cid, sev, mitre, spl, window, fp, inv, tel))

    reads = ("SecretGet",)
    # ------------------------------------------------------------------ identity
    cats = " OR ".join(f"category={c}" for c in SIGNIN_CATS)
    add("KV-001", "critical", "T1078.004 Valid Accounts: Cloud Accounts; " + T1555,
        f"(({kv} category=AuditEvent) OR ({base} ({cats}))) earliest=-26h latest=now\n"
        + b.fields() + "\n"
        '| eval src=if(category="AuditEvent", "kv", "signin")\n'
        "| eval who=if(src=\"kv\", lower(caller_oid), lower(coalesce('properties.userId', "
        "'properties.servicePrincipalId'))),\n"
        "       sip=if(src=\"kv\", ip, 'properties.ipAddress'), asn='properties.autonomousSystemNumber',\n"
        "       client_app='properties.clientAppUsed', protocol='properties.authenticationProtocol',\n"
        "       risk='properties.riskLevelDuringSignIn', risk_agg='properties.riskLevelAggregated',\n"
        "       risk_events=mvjoin('properties.riskEventTypes_v2{}', \",\")\n"
        + suspicious + "\n"
        "``` correlate by principal object id and address: IP alone is weak (shared NAT) ```\n"
        '| eval bad=if(src="signin" AND suspicious=1, _time, null()),\n'
        f'       used=if(src="kv" AND outcome="ok" AND _time>=relative_time(now(), {RECENT}), _time, null())\n'
        "| where isnotnull(who) AND isnotnull(sip)\n"
        "| stats min(bad) as suspicious_signin values(eval(if(isnotnull(bad), asn, null()))) as signin_asns "
        "count(used) as kv_requests min(used) as first_kv\n"
        "        values(eval(if(isnotnull(used), vault, null()))) as vaults "
        "values(eval(if(isnotnull(used), op, null()))) as operations\n"
        "        values(eval(if(src=\"kv\", caller, null()))) as caller by who sip\n"
        "| where kv_requests>0 AND isnotnull(suspicious_signin) AND suspicious_signin<=first_kv\n"
        "| convert ctime(suspicious_signin) ctime(first_kv)\n"
        "| table who caller sip suspicious_signin signin_asns first_kv kv_requests vaults operations",
        "hourly, last 26 hours", "A person on a flagged network (travel, a VPN in a hosting range) using Key Vault "
        "tools as usual.",
        "Revoke the identity's sessions and refresh tokens; list what was read (objects) and rotate it; the "
        "sign-in's red flags say why it was suspicious.")
    add("KV-002", "critical", "T1078.004 Valid Accounts: Cloud Accounts; " + T1555,
        f"(({kv} category=AuditEvent) OR ({base} category=ManagedIdentitySignInLogs)) earliest={LOOKBACK} "
        "latest=now\n"
        "``` TUNE: 30 days of Key Vault requests; on busy vaults shorten the look-back or keep it in a "
        "summary index ```\n"
        + b.fields() + "\n"
        '| eval src=if(category="AuditEvent", "kv", "mi"),\n'
        "       who=if(src=\"kv\", principal, lower('properties.servicePrincipalId')), mi=if(src=\"mi\", 1, 0)\n"
        "| eventstats max(mi) as managed_identity by who\n"
        '| where src="kv" AND managed_identity=1 AND outcome="ok" AND in(cls, "read", "list", "crypto", "backup")\n'
        + b.new_for("who vault", "values(op) as operations values(obj) as objects", identity_known=True),
        LB, "A managed identity given a new vault by a deployment.",
        "Which workload runs as the identity (VM, Function, App Service)? Was it changed or compromised? "
        "Rotate what it read.")
    # ------------------------------------------------------------------ extraction
    add("KV-003", "high", T1555,
        b.data("(" + " OR ".join(sorted({o for o, c in KV_OP_CLASSES.items() if c == "list" and o.startswith("secret")}
                                        | {"secretget"})) + ")", "-80m@m") + "\n"
        '| where outcome="ok" AND isnotnull(principal) AND (cls="list" OR (cls="read" AND obj_kind="secrets"))\n'
        "| sort 0 _time\n"
        '| eval list_t=if(cls="list", _time, null())\n'
        "| streamstats last(list_t) as listed_at by principal vault\n"
        f'| where cls="read" AND _time-listed_at<={int(cfg.kv_enum_window)}\n'
        "| stats dc(obj) as secrets_read min(_time) as first_read max(_time) as last_read values(caller) as caller "
        "values(ip) as src_ips values(client) as clients by principal vault listed_at\n"
        f"| where secrets_read>={cfg.kv_enum_reads}  ``` entraprint kv_enum_reads={cfg.kv_enum_reads} within "
        f"kv_enum_window={int(cfg.kv_enum_window)} s ```\n"
        + b.window("last_read") + "\n| convert ctime(listed_at) ctime(first_read) ctime(last_read)",
        "hourly, last 80 minutes", "Deployment pipelines and secret-sync tools list, then read what they need.",
        "Was the caller a known pipeline? List the secrets read and rotate them if not.")
    add("KV-004", "critical", T1555,
        b.burst('cls="read" AND obj_kind="secrets" AND outcome="ok" AND isnotnull(principal)', "dc(obj)",
                cfg.kv_bulk_distinct, cfg.kv_bulk_window, "principal vault", terms="SecretGet")
        .replace("| where reached>=",
                 f"``` entraprint kv_bulk_distinct={cfg.kv_bulk_distinct} within kv_bulk_window="
                 f"{int(cfg.kv_bulk_window)} s (TUNE: sync tools, pipelines, restarts) ```\n| where reached>=", 1)
        .replace("max(reached) as reached", "max(reached) as distinct_secrets", 1),
        "hourly, last 80 minutes", "Secret synchronisation, deployment pipelines and application restarts read "
        "many secrets at once.",
        "Compare with the principal's usual breadth (the engine's kv_bulk_read does); rotate every secret read.")
    crit = critical_terms(cfg.kv_critical)
    add("KV-005", "critical", T1555,
        b.data("SecretGet" + (" (" + " OR ".join(lit(t) for t in crit) + ")" if crit else ""),
               f"-{int(cfg.kv_first_critical_days)}d@d") + "\n"
        f"``` critical objects: entraprint kv_critical ({len(cfg.kv_critical)} patterns, TUNE) ```\n"
        f'| where cls="read" AND obj_kind="secrets" AND outcome="ok" AND isnotnull(principal) AND {b.critical_cond()}\n'
        + b.new_for("principal objkey", "values(op) as operations"),
        f"hourly; {int(cfg.kv_first_critical_days)}-day look-back in the search",
        "A new engineer or a new service reading a production credential for the first time.",
        "Even one read of a critical secret matters: confirm with the owner, rotate the secret if unexpected. "
        "KeyGet and CertificateGet are not reported (they return no private key).")
    add("KV-006", "high", T1555,
        b.data("SecretGet", LOOKBACK) + "\n"
        "``` TUNE: 30 days of SecretGet; on busy vaults keep the first-seen dates in a summary index ```\n"
        '| where cls="read" AND obj_kind="secrets" AND outcome="ok" AND isnotnull(principal)\n'
        "| stats min(_time) as first_seen values(caller) as caller by principal objkey\n"
        "| eventstats min(first_seen) as principal_first by principal\n"
        f'| where first_seen>=relative_time(now(), "-{int(cfg.kv_coverage_days)}d")\n'
        "| eval day=strftime(first_seen, \"%Y-%m-%d\")\n"
        "| stats count as new_objects dc(day) as days max(first_seen) as latest_new min(principal_first) as "
        "principal_first values(objkey) as objects values(caller) as caller by principal\n"
        f"| where new_objects>={cfg.kv_coverage_new} AND principal_first<relative_time(now(), "
        f"\"-{int(cfg.kv_coverage_days)}d\")  ``` entraprint kv_coverage_new={cfg.kv_coverage_new} in "
        f"kv_coverage_days={cfg.kv_coverage_days:g} ```\n"
        + b.window("latest_new") + "\n| convert ctime(latest_new) ctime(principal_first)",
        LB, "A workload that grows legitimately (new features, new tenants).",
        "Which new secrets does the principal read each day, and why? Low-and-slow coverage growth is "
        "extraction that stays under burst thresholds.")
    add("KV-007", "high", T1555 + "; T1526 Cloud Service Discovery",
        b.burst('outcome="ok" AND isnotnull(principal) AND in(cls, "read", "list", "crypto", "backup", "write", '
                '"delete", "purge")' + b.approved_cond(), "dc(vault)", cfg.kv_cross_vaults, cfg.kv_cross_window,
                "principal", extra="``` outside the approved inventory: entraprint kv_approved (TUNE) ```")
        .replace("max(reached) as reached", "max(reached) as vaults values(vault) as vault_list", 1),
        "hourly, last 80 minutes", "Platform automation that touches every vault (backups, policy, inventory).",
        "List the principal's approved vaults (kv_approved); what did it read in each?")
    # ------------------------------------------------------------------ probing
    add("KV-008", "high", "T1580 Cloud Infrastructure Discovery; T1595.003 Active Scanning: Wordlist Scanning",
        b.data("", "-80m@m") + "\n"
        '| eval who=coalesce(principal, "ip:".ip), denied=if(outcome="denied", 1, 0), '
        'unauth=if(outcome="unauth" AND isnull(principal), 1, 0),\n'
        "       authenticated=if(isnotnull(principal), 1, 0)\n"
        '| where who!="ip:"\n'
        "``` the SDKs send one unauthenticated request before each authenticated one: an address that also "
        "authenticates is not probing ```\n"
        "| eventstats sum(authenticated) as ip_authenticated by ip\n"
        "| sort 0 _time\n"
        f"| streamstats time_window={int(cfg.kv_denied_window)}s sum(denied) as denied_before by who vault\n"
        f'| eval got_in=if(outcome="ok" AND isnotnull(principal) AND denied_before>={cfg.kv_denied_min}, _time, null())\n'
        "| stats sum(denied) as denied sum(unauth) as unauthenticated min(got_in) as success_after_denied "
        "max(ip_authenticated) as ip_authenticated\n"
        "        dc(obj) as names_tried values(vault) as vaults dc(vault) as vault_count max(_time) as last "
        "values(caller) as caller values(ip) as src_ips by who\n"
        "| eval finding=case(isnotnull(success_after_denied), \"denied then success\",\n"
        f'                    like(who, "ip:%") AND ip_authenticated=0 AND (unauthenticated>={cfg.kv_unauth_min} OR '
        f"(vault_count>=2 AND unauthenticated>={max(1, cfg.kv_unauth_min // 2)})), \"unauthenticated probing\")\n"
        f"| where isnotnull(finding)  ``` entraprint kv_denied_min={cfg.kv_denied_min} within "
        f"{int(cfg.kv_denied_window)} s; kv_unauth_min={cfg.kv_unauth_min} ```\n"
        + b.window("last") + "\n| convert ctime(success_after_denied) ctime(last)",
        "hourly, last 80 minutes", "A new deployment whose permission arrives a few minutes after it starts "
        "retrying; scanners on a public vault endpoint.",
        "Denied then success: was a permission granted in between (KV-010, KV-011)? Probing: block the address "
        "at the vault firewall.")
    add("KV-009", "medium", "T1580 Cloud Infrastructure Discovery",
        b.data("", "-65m@m") + "\n"
        '| eval who=coalesce(principal, "ip:".ip), fw=if(outcome="firewall", 1, 0), '
        'fw_t=if(outcome="firewall", _time, null()), ok_t=if(outcome="ok", _time, null())\n'
        "| stats sum(fw) as firewall_denials min(fw_t) as first_denied max(ok_t) as last_ok "
        "values(eval(if(fw=1, ip, null()))) as denied_ips\n"
        '        values(eval(if(outcome="ok", ip, null()))) as ok_ips values(caller) as caller by who vault\n'
        "| where firewall_denials>0\n"
        '| eval then_succeeded=if(last_ok>first_denied, "yes", "no")\n'
        "| convert ctime(first_denied) ctime(last_ok)",
        fp="Callers whose address changed (a new NAT, a laptop off the VPN).",
        inv="Who is the caller, and is the address one of yours? Success from another address right after is "
            "the stronger sign.")
    # ------------------------------------------------------------------ access control
    pol_terms = '(accesspolicies OR "MICROSOFT.KEYVAULT/VAULTS/WRITE")'
    pol_cond = '(match(op, "^microsoft\\.keyvault/vaults/accesspolicies/") OR op="microsoft.keyvault/vaults/write")'
    role_cond = 'op="microsoft.authorization/roleassignments/write"'
    g = f"hourly; {PRIOR.strip('-').split('d')[0]}-day look-back in the search"
    add("KV-010", "critical", "T1098.003 Account Manipulation: Additional Cloud Roles",
        b.grant_then_use("KV-010", "roleassignments", role_cond, False), g,
        "Access granted for a new workload that starts at once.",
        "Who granted the role, from where? A self-grant or a grant to a fresh principal is critical.")
    add("KV-011", "critical", "T1098 Account Manipulation",
        b.grant_then_use("KV-011", pol_terms, pol_cond, False), g,
        "Access policies added for a new workload that starts at once.",
        "Which permissions (get, list, decrypt, sign, backup, purge)? Remove the policy if unexpected.")
    add("KV-012", "critical", "T1098 Account Manipulation",
        b.config_change([("properties.enableRbacAuthorization", "rbac")],
                        "| eval rbac=lower(rbac)",
                        'if(isnotnull(rbac) AND rbac!=coalesce(prev_rbac, ""), "enableRbacAuthorization "'
                        '.coalesce(prev_rbac, "unknown")." -> ".rbac, null())'),
        LB, "A planned migration from access policies to Azure RBAC.",
        "Evaluate the effective permissions after the change: the other model's grants stop or start applying.")
    add("KV-013", "high", "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
        b.config_change([("properties.publicNetworkAccess", "pna"), ("properties.networkAcls.defaultAction", "acl"),
                         ("properties.networkAcls.ipRules{}.value", "rules"), ("properties.networkAcls.bypass", "bypass")],
                        '| eval pna=lower(pna), acl=lower(acl), bypass=lower(bypass), '
                        'broad=mvfilter(match(rules, "^0\\.0\\.0\\.0|/([0-9]|1[0-5])$")), rules=mvjoin(mvsort(rules), ",")',
                        'mvappend(if(pna="enabled" AND coalesce(prev_pna, "")!="enabled", "public network access '
                        'enabled (was ".coalesce(prev_pna, "unknown").")", null()),\n'
                        '                   if(acl="allow" AND coalesce(prev_acl, "")!="allow", "firewall default '
                        'action Allow (was ".coalesce(prev_acl, "unknown").")", null()),\n'
                        '                   if(isnotnull(broad) AND rules!=coalesce(prev_rules, ""), "broad IP rule: "'
                        '.mvjoin(broad, ", "), null()),\n'
                        '                   if(isnotnull(prev_bypass) AND bypass!=prev_bypass, "bypass ".prev_bypass.'
                        '" -> ".bypass, null()))'),
        LB, "A vault opened on purpose for a partner; Azure's default (public access Enabled) on a vault's first "
        "logged write reads as \"was unknown\".",
        "Who changed it, from where? Restore the restriction, then look for access from new addresses.")
    add("KV-014", "high", "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
        b.activity("privateendpointconnections", 'match(op, "privateendpointconnections")', "-70m@m") + "\n"
        + b.window("_time") + "\n"
        "| eval connection=replace(rid, \"^.*/privateendpointconnections/\", \"\")\n"
        "| table _time caller principal ip vault op connection outcome",
        fp="Network changes by the platform team.",
        inv="Is the private endpoint's network (subscription, virtual network) one of yours?")
    add("KV-015", "critical", "T1562.008 Impair Defenses: Disable or Modify Cloud Logs",
        b.activity("diagnosticsettings", 'match(op, "^microsoft\\.insights/diagnosticsettings/") AND isnotnull(vault)',
                   "-70m@m") + "\n"
        + b.window("_time") + "\n"
        "| spath input=body path=properties.logs{} output=logs\n"
        '| eval setting=replace(rid, "^.*/diagnosticsettings/", ""),\n'
        '       audit_on=mvfilter(match(logs, "(?i)\\"(category|categoryGroup)\\"\\s*:\\s*\\"(AuditEvent|audit|allLogs)\\"") '
        'AND match(logs, "(?i)\\"enabled\\"\\s*:\\s*true"))\n'
        '| eval change=case(match(op, "/delete$"), "diagnostic setting deleted",\n'
        '                   isnull(body), "diagnostic setting changed (request body not logged)",\n'
        '                   isnull(audit_on), "AuditEvent no longer exported")\n'
        "| where isnotnull(change)\n"
        "| table _time caller principal ip vault setting change outcome",
        fp="A destination being replaced (a new workspace or Event Hub) by the platform team.",
        inv="Restore the setting; the vault's activity since the change was not logged there: check the other "
            "destinations, and Key Vault silence in the engine (kv_silence).")
    # ------------------------------------------------------------------ tampering
    sec_w = ["SecretSet", "SecretUpdate", "SecretRestore"]
    key_w = ["KeyCreate", "KeyImport", "KeyUpdate", "KeyRotate", "KeyRestore", "KeyRotationPolicySet"]
    cert_w = ["CertificateCreate", "CertificateImport", "CertificateUpdate", "CertificatePolicySet",
              "CertificatePolicyUpdate", "CertificateIssuerSet", "CertificateIssuerUpdate", "CertificateContactsSet"]
    add("KV-016", "critical", "T1565.001 Data Manipulation: Stored Data Manipulation", b.first_ops(sec_w), LB,
        "A new rotation job or a new owner of the secrets.",
        "Which secrets got new versions? Is the application now reading a value the attacker chose?")
    add("KV-018", "critical", T1555 + "; T1553.002 Subvert Trust Controls: Code Signing",
        b.data("(KeyDecrypt OR KeyUnwrap OR KeySign)", LOOKBACK) + "\n"
        '| where in(op, "keydecrypt", "keyunwrap", "keysign") AND outcome="ok" AND isnotnull(principal)\n'
        "| eval hour=floor(_time/3600)*3600\n"
        "| stats count as n max(_time) as last values(op) as operations values(caller) as caller values(ip) as src_ips "
        "by hour principal objkey\n"
        "| eventstats min(hour) as key_first by principal objkey\n"
        f'| eventstats max(eval(if(last<relative_time(now(), {RECENT}), n, null()))) as usual_max by principal objkey\n'
        f"| where last>=relative_time(now(), {RECENT}) AND (key_first=hour OR (n>={cfg.kv_crypto_min} AND "
        f"n>{cfg.kv_crypto_factor:g}*coalesce(usual_max, 0)))\n"
        '| eval why=if(key_first=hour, "key new for the caller in the look-back", "volume ".n." per hour, usually at '
        'most ".coalesce(usual_max, 0))\n'
        "| convert ctime(hour) ctime(last)",
        LB, "A new service using a key it was granted; a busy hour.",
        "The key never leaves the vault: what was decrypted or signed with it? Check the caller's other activity.")
    add("KV-019", "critical", "T1553.002 Subvert Trust Controls: Code Signing",
        b.data("(KeySign OR " + " OR ".join(key_w) + ")", LOOKBACK) + "\n"
        '| where outcome="ok" AND isnotnull(principal)\n'
        '| eval app=lower(caller_app), manages=if(cls="write" OR cls="restore", 1, 0)\n'
        "| eventstats max(manages) as managed_by_principal by principal\n"
        "| eventstats max(manages) as managed_by_app by app\n"
        '| where op="keysign"\n'
        "| stats min(_time) as first_sign max(_time) as last_sign count as signs values(objkey) as keys "
        "max(managed_by_principal) as mp max(managed_by_app) as ma values(caller) as caller values(ip) as src_ips "
        "by principal\n"
        + b.window("first_sign") + "\n"
        '| eval manages_keys=if(mp=1 OR ma=1, "yes: an identity that manages keys now signs", "no")\n'
        "| convert ctime(first_sign) ctime(last_sign)\n"
        "| table principal caller first_sign last_sign signs keys manages_keys src_ips",
        LB, "A new release pipeline.",
        "Signing outside release windows or by a key administrator is the pattern: what was signed?")
    add("KV-020", "critical", "T1565.001 Data Manipulation: Stored Data Manipulation", b.first_ops(key_w), LB,
        "Planned key rotation by a new automation.", "Which applications use the key? Did they start using the new "
        "version? KeyGet alone exports no private key.")
    add("KV-021", "high", T1555,
        b.first_ops(["SecretBackup", "KeyBackup", "CertificateBackup", "SecretRestore", "KeyRestore",
                     "CertificateRestore"]), LB,
        "Backup tooling, vault migrations.",
        "Backups are protected blobs that restore only into the same geography and tenant: movement of "
        "protected material, not plaintext. Where was it restored?")
    add("KV-022", "critical", "T1552.004 Unsecured Credentials: Private Keys; " + T1555,
        b.data("(SecretGet OR CertificateGet OR CertificateCreate OR CertificateImport OR CertificateList OR "
               "CertificateUpdate)", LOOKBACK) + "\n"
        '| eval name=vault."/".lower(obj), cert=if(obj_kind="certificates", 1, 0)\n'
        "``` a certificate's private key is read through its backing secret, which has the certificate's name ```\n"
        "| eventstats max(cert) as is_certificate by name\n"
        '| where op="secretget" AND obj_kind="secrets" AND outcome="ok" AND is_certificate=1 AND isnotnull(principal)\n'
        + b.new_for("principal name"),
        LB, "A web server or gateway loading its certificate's private key (TUNE: its identity).",
        "Is the certificate's key exportable? A new reader of the backing secret holds the private key.")
    add("KV-023", "high", "T1565.001 Data Manipulation: Stored Data Manipulation", b.first_ops(cert_w), LB,
        "Certificate renewals by a new automation.", "Which certificate changed, and which applications trust it?")
    # ------------------------------------------------------------------ destruction
    add("KV-024", "critical", "T1485 Data Destruction",
        f"{kv} ((category=AuditEvent (SecretDelete OR KeyDelete OR CertificateDelete OR VaultDelete)) OR "
        '(category=Administrative "MICROSOFT.KEYVAULT/VAULTS/DELETE")) earliest=-80m@m latest=now\n'
        + b.fields() + "\n"
        '| where (cls="delete" OR op="vaultdelete") AND outcome="ok" AND isnotnull(principal) AND isnotnull(vault)\n'
        '| eval target=coalesce(objkey, "vault ".vault), vault_deleted=if(isnull(obj), 1, 0)\n'
        "| sort 0 _time\n"
        f"| streamstats time_window={int(cfg.kv_delete_window)}s dc(target) as deleted by principal\n"
        "| stats max(deleted) as objects_deleted max(vault_deleted) as vault_deleted min(_time) as first "
        "max(_time) as last values(target) as targets values(caller) as caller values(ip) as src_ips by principal\n"
        f"| where objects_deleted>={cfg.kv_delete_min} OR vault_deleted=1  ``` entraprint kv_delete_min="
        f"{cfg.kv_delete_min} within kv_delete_window={int(cfg.kv_delete_window)} s ```\n"
        + b.window("last") + "\n| convert ctime(first) ctime(last)",
        "hourly, last 80 minutes", "Clean-up of a retired application's secrets.",
        "Recover the objects while soft delete lasts; then look for purge attempts (KV-025).")
    add("KV-025", "critical", "T1485 Data Destruction; T1490 Inhibit System Recovery",
        f"{kv} ((category=AuditEvent (SecretPurge OR KeyPurge OR CertificatePurge OR SecretDelete OR KeyDelete OR "
        "CertificateDelete)) OR (category=Administrative purge)) earliest=-80m@m latest=now\n"
        + b.fields() + "\n"
        '| where NOT in(coalesce(rt, ""), "start", "started", "accept", "accepted")\n'
        '| eval purge=if(cls="purge" OR match(op, "purge"), 1, 0), deleted_t=if(cls="delete" AND outcome="ok", '
        "_time, null())\n"
        "| eventstats min(deleted_t) as deleted_before by principal\n"
        "| where purge=1\n" + b.window("_time") + "\n"
        '| eval delete_then_purge=if(deleted_before<=_time, "yes", "no"),\n'
        '       note=if(outcome="ok", "purged: permanent", "attempt ".outcome." (purge protection, once on, cannot be '
        'turned off)")\n'
        "| table _time caller principal ip vault objkey op outcome status delete_then_purge note",
        fp="Ephemeral test vaults purged by their pipeline (TUNE: exclude them).",
        inv="Any purge attempt, successful or denied, is reported: who, and was it after a delete burst? A denied "
            "purge is an attempt to destroy.")
    add("KV-026", "high", "T1490 Inhibit System Recovery",
        b.config_change([("properties.enableSoftDelete", "soft"), ("properties.enablePurgeProtection", "purge"),
                         ("properties.softDeleteRetentionInDays", "days")],
                        "| eval soft=lower(soft), purge=lower(purge), days=tonumber(days)",
                        'mvappend(if(soft="false" AND coalesce(prev_soft, "")!="false", "soft delete off (was "'
                        '.coalesce(prev_soft, "unknown").")", null()),\n'
                        '                   if(purge="false" AND coalesce(prev_purge, "")!="false", "purge protection '
                        'off or missing (was ".coalesce(prev_purge, "unknown")."; once on it cannot be turned off)", '
                        'null()),\n'
                        '                   if(isnotnull(days) AND days<coalesce(prev_days, 91), "soft-delete retention '
                        '".coalesce(prev_days, "unknown")." -> ".days." days", null()))'),
        LB, "New development vaults created without purge protection on purpose.",
        "Production vaults should have purge protection; enable it (it cannot be turned off again).")
    add("KV-028", "critical", "T1136.003 Create Account: Cloud Account; T1098.003 Account Manipulation: Additional "
        "Cloud Roles",
        b.grant_then_use("KV-028", f"(roleassignments OR {pol_terms})", f"({role_cond} OR {pol_cond})", True), g,
        "A new workload deployed with its identity and permissions in one pipeline run.",
        "Created, granted and used within the hour: who created it (AuditLogs actor), from where? Disable it if "
        "unknown and rotate what it read.")
    # ------------------------------------------------------------------ availability and tooling
    add("KV-030", "high", "T1499.003 Endpoint Denial of Service: Application Exhaustion Flood",
        b.data("", "-65m@m") + "\n"
        '| eval who=coalesce(principal, "ip:".ip), throttled=if(outcome="throttled", 1, 0)\n'
        "| eventstats count as vault_requests by vault\n"
        "| stats count as requests sum(throttled) as throttled max(vault_requests) as vault_requests "
        "values(caller) as caller values(ip) as src_ips by who vault\n"
        "| eval share=round(100*requests/vault_requests, 1)\n"
        f"| where throttled>={cfg.kv_throttle_min}  ``` entraprint kv_throttle_min={cfg.kv_throttle_min} ```",
        fp="A batch job without retry back-off.",
        inv="One caller dominating a vault (share) while others are throttled is the pattern; latency and "
            "failure metrics are in Azure Monitor, not in these logs.")
    add("KV-031", "medium", "T1059.009 Command and Scripting Interpreter: Cloud API",
        b.data("", LOOKBACK) + "\n"
        "``` TUNE: 30 days of Key Vault requests; on busy vaults keep the client families in a summary index ```\n"
        '| where outcome="ok" AND isnotnull(principal) AND isnotnull(client) AND client!="Unknown"\n'
        '| eval client_family=lower(replace(client, "[/\\s(;].*$", "")),\n'
        '       scripted=if(match(client_family, "(?i)^(python|curl|go-http|okhttp|axios|node|powershell|wget|java)"), '
        '"yes", "no")\n'
        + b.new_for("principal client_family", "values(client) as clients values(scripted) as scripted "
                    "values(vault) as vaults", identity_known=True),
        LB, "SDK or CLI upgrades that change the client name.",
        "A scripted client (python-requests, curl) on an identity that used the SDK is the pattern: who runs it?")
    return out
