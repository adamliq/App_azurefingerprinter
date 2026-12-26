"""Splunk searches for the Azure Storage behaviours (ST-001 ... ST-040 of catalogue.ST_TITLES), from the
Storage resource logs (``StorageRead``, ``StorageWrite``, ``StorageDelete``) and the Storage relevant Azure
Activity Log records, with the user's starting thresholds (Config.st_*). spl.build appends them after the
Key Vault ones; `entraprint spl` writes them to spl/ST-0NN.spl and the app ships them as alerts reading the
`entraprint_storage` macro.

Conventions (as spl.py's and spl_kv.py's, plus)
* Data: the same Event Hub records, one record per Splunk event. ``ST_TERMS`` are raw terms that select
  Storage records cheaply from the lexicon: the three resource-log categories by name; ``Administrative``
  Activity Log records naming ``storageAccounts`` (Microsoft.Storage operations, and diagnostic settings,
  role assignments, locks and Defender for Storage settings on a storage account) and every role
  assignment (a storage data role at a parent scope names no account); the Activity Log's Storage context
  (``Policy`` and ``ResourceHealth`` records of a storage account; Defender for Storage alerts: ``Security``
  records or continuous-export alerts (``SystemAlertId``) naming Storage, their dismiss and resolve records;
  ``ServiceHealth`` events naming Storage); and Defender's malware scanning results
  (``Microsoft.Security.MalwareScanningResult``). The searches test ``category`` and never read the context.
  Storage logs are 10 to 1000 times the sign-in volume: point the macro at an index of their own.
* Who (``credential``): an Entra principal's object id (``identity.requester.objectId``), else its UPN or
  application id, lower case, as the engine's identities; without a principal, the credential the engine
  names (storage.caller_key): ``stcred:<account>:<auth>:<first 8 hex of the signing key's hash>`` (an
  account key, or the key a service or account SAS is signed with: every SAS of that key is one credential,
  the SAS signature is the attribute ``sas``), ``stcred:<account>:<auth>:<key1|key2>`` for an account key
  without ``tokenHash``, the delegating principal (``skoid``) of a user delegation SAS, the client family
  otherwise (where the engine hashes, the searches keep the readable value); ``stanon:<account>`` for
  anonymous requests (the address is ``ip``). An address alone is weak (NAT, Azure service ranges).
* Microsoft internal and trusted callers (Config.st_internal_agents: object replication, Defender's malware
  scanner, Backup, Data Factory, Purview ...) are counted by the engine and never judged: the searches drop
  them with the engine's rule (an "app:" or "rp:" pattern, or a user agent pattern on an Entra identity
  acting for an Azure resource or from a private address; a key, SAS or anonymous request is never exempt).
* Activity Log request bodies are on the ``Start`` record [unverified: constructed from Microsoft's
  documented schema]: as in spl_kv, the searches carry them to the result record with the same
  correlation id, operation and resource, read them with case-insensitive rex by key name, and report
  settings against the scope's previous logged value (``prev_<field>``).
* Look-backs: novelty ("first time in 30 days") reads the look-back in the search. Storage data-plane
  look-backs pre-filter on operation names, auth types or user agents (raw terms), and say what they still
  read in a TUNE comment; where the engine compares with a credential's usual volume (bulk read, mass
  deletion, low and slow) the search reads 8 days of the operation class. Before any eventstats, sort or
  streamstats (which hold every row on the search head) a long look-back is reduced with stats, which
  Splunk runs on the indexers (``StBuilder.usual``, ``StBuilder.compact``): the search head then holds the
  last hour's requests and a few rows per key (TUNE: keep the history in a summary index or lookup).
* Addresses are in parser.st_ip's form (IPv6 lower case and compressed); ``net`` is storage.network's /24
  or /48.
* Nothing user-supplied reaches a search unescaped: Config.st_internal_agents goes through ``lit``.
"""
from __future__ import annotations

import re

from .catalogue import ST_COVERAGE, ST_NO_SPL, ST_TITLES
from .config import ST_GENERIC_ROLES, ST_OP_CLASSES, ST_ROLES, Config
from .parser import ST_EXECUTABLE
from .spl_kv import CLAIMS, body_rex, lit, q

# One parenthesised group (the searches append terms to it). Each category is ANDed with its own terms, so
# the macro stays a lexicon lookup. "storage" is a whole token of a Storage.* alert type, of an attacked
# resource type "Storage" and of "Azure Storage" in a title; StorageAccount(s), AzureStorage and BlobStorage
# are single tokens (parser._ST_RESOURCE_TYPES); "Azure Files" is parser._STORAGE_NAMED's other name.
ST_TERMS = ('((StorageRead OR StorageWrite OR StorageDelete) OR '
            '(Administrative (storageaccounts OR roleassignments)) OR '
            '((Policy OR ResourceHealth) storageaccounts) OR '
            '((Security OR SystemAlertId) (storage OR storageaccount OR storageaccounts OR azurestorage OR blobstorage OR '
            '"azure files")) OR '
            '(Security alerts (dismiss OR resolve)) OR '
            '(ServiceHealth (storage OR "azure files")) OR '
            'malwarescanningresult)')
DATA_CATS = ("StorageRead", "StorageWrite", "StorageDelete")
RECENT = '"-65m@m"'
LOOKBACK = "-30d@d"
PRIOR = "-8d@d"   # the credential's usual volume (TUNE: a summary index of 15-minute and daily counts)
# raw terms of identity.type values (parser.st_auth: "SAS Key" / "SAS", "Account Key" / "AccountKey" ...)
AUTH_TERMS = {"accountkey": '(AccountKey OR "Account Key" OR SharedKey)', "sas": "(SAS OR DelegationSas)",
              "anonymous": "(Anonymous OR AnonymousPreflight)", "oauth": "(OAuth OR Bearer)", "localuser": "LocalUser"}
ACCOUNT_WRITE = '"MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE"'
OP_ACCOUNT_WRITE = 'op="microsoft.storage/storageaccounts/write"'
# private and Azure-internal source addresses (storage._PRIVATE)
# (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, fc00::/7, fe80::/10, ::1) as one regex: the app holds
# no literal address (AppInspect's check_hostnames_and_ips)
PRIVATE = ('match(lower(ip), "^(10|127)\\.[0-9]+\\.[0-9]+\\.[0-9]+$|^192\\.168\\.|^172\\.(1[6-9]|2[0-9]|3[01])\\.|'
           '^169\\.254\\.|^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.|^(f[cd]|fe[89ab])[0-9a-f]*:|^::1$")')
# catalogue ids without a search here (catalogue.ST_NO_SPL)
ENGINE_ONLY = ST_NO_SPL


def op_terms(*classes: str) -> str:
    """Raw terms for the operations of these classes (config.ST_OP_CLASSES): an operationName value is a
    whole indexed token. Names the table does not list (storage.op_class's prefix rules) are not selected."""
    return "(" + " OR ".join(sorted(o for o, c in ST_OP_CLASSES.items() if c in classes)) + ")"


def _op_class_expr() -> str:
    """eval case() of the operation class: config.ST_OP_CLASSES, then storage.op_class's prefix rules."""
    by: dict[str, list[str]] = {}
    for op, c in ST_OP_CLASSES.items():
        by.setdefault(c, []).append(op)
    parts = [f"in(op, {q(sorted(ops))}), {lit(c)}" for c, ops in by.items()]
    for rx, c in (("^list|^query.*s$", "list"), ("^delete", "delete"), ("^copy|fromurl$", "copy"),
                  ("^get.*(propert|metadata|stats)", "meta"), ("^(get|read)", "read"),
                  ("^(put|set|create|append|insert|update|merge|rename)", "write")):
        parts.append(f"match(op, {lit(rx)}), {lit(c)}")
    return "case(" + ", ".join(parts) + ', true(), "other")'


def internal_expr(patterns) -> str:
    """storage.internal as an eval condition (1 = a Microsoft internal or trusted caller, counted, not judged)."""
    conds = []
    for p in patterns or ():
        p = str(p)
        if p.startswith("app:"):
            conds.append(f'(appid={lit(p[4:].lower())} AND in(auth, "oauth", "kerberos"))')
        elif p.startswith("rp:"):
            conds.append(f"match(delegated, {lit('^' + re.escape(p[3:].lower()))})")
        elif p:
            # an OAuth request with no requester at all is Azure's own (object replication from public Azure
            # addresses): a client cannot send one without a token naming its principal
            conds.append(f'(match(ua, {lit(re.escape(p))}) AND in(auth, "oauth", "kerberos") AND '
                         f'(isnotnull(delegated) OR {PRIVATE} OR (auth="oauth" AND isnull(oid) AND isnull(upn) AND '
                         "isnull(appid))))")
    return "if(" + (" OR ".join(conds) or "false()") + ", 1, 0)"


def _v6_compress(src: str, dst: str) -> str:
    """eval assignments: ``dst`` = the 8-group IPv6 address in ``src`` (groups without leading zeros) in
    Python's ipaddress form: the longest run of two or more zero groups (the first on a tie) as "::"."""
    w = f"{dst}_w"
    cases = ", ".join(f'match({w}, ":(0:){{{k}}}"), replace({w}, "^(.*?):(0:){{{k}}}(.*)$", "\\1::\\3")'
                      for k in range(8, 1, -1))
    return (f'{w}=":".{src}.":", {w}=case({cases}, true(), {w}),\n'
            f'       {dst}=replace(replace({w}, "^:([^:])", "\\1"), "([^:]):$", "\\1")')


# callerIpAddress as parser.st_ip leaves it: an IPv6 address lower case and compressed (Python's form), so one
# address is one value; ``net``: its /24 (IPv4) or /48 (IPv6), as storage.network
IP_CANON = (
    "``` IPv6 in the parser's form (lower case, compressed); net: the /24 or /48 (storage.network) ```\n"
    '| eval v6=if(match(ip, ":") AND match(ip, "^[0-9A-Fa-f:]+$") AND NOT match(ip, "::.*::|:::"), lower(ip), null()),\n'
    '       v6_l=if(match(v6, "::"), replace(v6, "::.*$", ""), v6), v6_r=if(match(v6, "::"), replace(v6, "^.*::", ""), ""),\n'
    '       v6_fill=8-if(v6_l="", 0, mvcount(split(v6_l, ":")))-if(v6_r="", 0, mvcount(split(v6_r, ":"))),\n'
    '       v6=case(isnull(v6), null(), v6_fill<0 OR (v6_fill>0 AND NOT match(v6, "::")) OR (v6_fill=0 AND match(v6, '
    '"::")), null(),\n'
    '               true(), mvjoin(mvappend(if(v6_l="", null(), v6_l), if(v6_fill>0, substr("0:0:0:0:0:0:0:0", 1, '
    '2*v6_fill-1), null()), if(v6_r="", null(), v6_r)), ":")),\n'
    '       v6=if(match(v6, "^([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$"), replace(v6, "(^|:)0+([0-9a-f])", "\\1\\2"), null()),\n'
    '       v6_n=replace(v6, "^([^:]+:[^:]+:[^:]+):.*$", "\\1:0:0:0:0:0"),\n'
    "       " + _v6_compress("v6", "v6_c") + ",\n"
    "       " + _v6_compress("v6_n", "v6_nc") + ",\n"
    "       ip=coalesce(v6_c, ip),\n"
    '       net=case(match(ip, "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$"), replace(ip, "\\.[0-9]+$", ".0/24"), '
    'isnotnull(v6_nc), v6_nc."/48")')


EXT_RE = "\\.(" + "|".join(x.lstrip(".") for x in ST_EXECUTABLE) + ")$"


class StBuilder:
    """Building blocks. ``st`` selects Storage records (index, sourcetype and ST_TERMS, or the
    `entraprint_storage` macro); ``base`` selects Entra ID records (spl.Builder.base)."""

    def __init__(self, cfg: Config, st: str, base: str):
        self.cfg, self.st, self.base = cfg, st, base

    # ------------------------------------------------------------------ normalisation
    def fields(self) -> str:
        """Normalise a Storage record (a resource-log request, or an Activity Log record) to: account, service,
        op, cls, status, outcome, auth, ip, ua, principal, caller, credential, container, obj, objkey,
        bytes_in, bytes_out, key_slot, key_hash, sas, skoid, delegated, internal; Activity Log: rt, corr, rid,
        sub. Every field is optional, as in the parser (storage resource logs: parser.record_to_st)."""
        return (CLAIMS + "\n"
                "| eval rid=lower(coalesce(resourceId, 'identity.authorization.scope')), op=lower(operationName),\n"
                "       rt=lower(resultType), corr=lower(correlationId), ua=substr('properties.userAgentHeader', 1, 120),\n"
                "       auth=lower(replace('identity.type', \"[\\s_-]\", \"\")),\n"
                '       auth=case(in(auth, "saskey", "sas"), "sas", in(auth, "accountkey", "sharedkey", "key"), "accountkey",\n'
                '                 in(auth, "anonymous", "anonymouspreflight"), "anonymous", in(auth, "oauth", "bearer", "aad",\n'
                '                 "entra"), "oauth", isnull(auth) OR auth="", null(), true(), auth),\n'
                "       tokenhash='identity.tokenHash', url=coalesce('properties.url', 'properties.requestUrl', uri),\n"
                "       drid='identity.delegatedResource.resourceId'\n"
                '| rex field=rid "/subscriptions/(?<sub>[^/]+)"\n'
                '| rex field=rid "/providers/microsoft\\.storage/storageaccounts/(?<account>[^/]+)(?:/(?<svc_seg>blob|file|queue|'
                'table)services)?"\n'
                "``` the signing key (an account key, or the key a SAS is signed with) and the SAS: first 8 hex only ```\n"
                '| rex field=tokenhash "(?i)key(?<key_slot>[12])\\((?<key_hash>[0-9a-f]{8})"\n'
                '| rex field=tokenhash "(?i)sassignature\\((?<sas>[0-9a-f]{8})"\n'
                '| rex field=url "(?i)[?&]skoid=(?<skoid>[0-9a-f-]{36})"\n'
                '| rex field=drid "(?i)^.*/providers/(?<delegated>[^/]+/[^/]+)"\n'
                "| eval account=coalesce(account, lower('properties.accountName')), st=lower('properties.serviceType'),\n"
                '       service=case(st="files", "file", isnotnull(st), st, true(), svc_seg), delegated=lower(delegated),\n'
                "       key_hash=lower(key_hash), sas=lower(sas),\n"
                "       status=coalesce(tonumber(statusCode), 0), text=lower(coalesce(statusText, \"\")),\n"
                "       metric=lower(coalesce('properties.metricResponseType', 'identity.properties.metricResponseType', \"\")),\n"
                "       ip=callerIpAddress,\n"
                '       ip=case(match(ip, "^\\["), replace(ip, "^\\[([^]]+)\\].*$", "\\1"), match(ip, "^[^:]+:[0-9]+$"),\n'
                '               replace(ip, ":[0-9]+$", ""), true(), ip),\n'
                '       ip=replace(ip, "(?i)^::ffff:([0-9.]+)(:[0-9]{1,5})?$", "\\1"),\n'
                "       oid=lower('identity.requester.objectId'), upn=lower('identity.requester.upn'),\n"
                "       appid=lower('identity.requester.appId'), local_user=lower('identity.requester.userName'),\n"
                '       principal=coalesce(oid, if(match(upn, "@"), upn, null()), appid, lower(caller_oid), lower(caller_app)),\n'
                "       caller=lower(coalesce(upn, caller_upn, principal)), bytes_in=coalesce(tonumber('properties.requestBodySize'), 0),\n"
                "       bytes_out=coalesce(tonumber('properties.responseBodySize'), 0)\n"
                + IP_CANON + "\n"
                "``` outcome as parser.st_outcome: statusCode, then the error code (statusText) and metricResponseType ```\n"
                '| eval err=text."|".metric,\n'
                '       outcome=case(match(err, "throttl|serverbusy") OR in(status, 429, 503), "throttled",\n'
                '                    text="authorizationfailure" OR match(err, "networkerror"), "network",\n'
                '                    in(status, 401, 403) OR match(err, "authoriz|authenticat|insufficientaccountpermissions|'
                'noauthenticationinformation"), "denied",\n'
                '                    status=404 OR match(text, "notfound$"), "notfound", status=409, "conflict", status=416, "range",\n'
                '                    status>=100 AND status<400, "ok",\n'
                '                    status=0 AND (match(metric, "^success") OR in(text, "success", "anonymoussuccess", '
                '"sassuccess")), "ok", true(), "failed")\n'
                "``` an Activity Log record: its resultType ```\n"
                '| eval outcome=if(lower(category)="administrative", case(in(rt, "success", "succeeded"), "ok", in(rt, "start", '
                '"started", "accept", "accepted"), "start", true(), "failed"), outcome)\n'
                "``` objectKey /<account>/<container>/<path> (the account is optional) ```\n"
                '| eval okey=replace(\'properties.objectKey\', "^/+", "")\n'
                '| rex field=okey "^(?<k1>[^/]*)(?:/(?<k2>[^/]*))?(?:/(?<k3>.*))?$"\n'
                '| rex field=url "^(?:https?://)?[^/]+/(?<url_container>[^/?]+)"\n'
                "| eval first_is_account=if(lower(k1)=account, 1, 0),\n"
                '       container=coalesce(nullif(if(first_is_account=1, k2, k1), ""), url_container),\n'
                '       obj=nullif(if(first_is_account=1, k3, if(isnotnull(k3), k2."/".k3, k2)), ""),\n'
                '       objkey=account."/".container.if(isnotnull(obj), "/".obj, ""),\n'
                "       client_family=lower(replace(ua, \"[/\\s(;].*$\", \"\")),\n"
                f"       cls={_op_class_expr()}\n"
                "``` the credential: the principal; else the signing key, a user delegation SAS's principal, the key slot,\n"
                "    the client family (storage.caller_key) ```\n"
                '| eval credential=case(isnotnull(principal), principal, auth="anonymous", "stanon:".account,\n'
                '                       isnotnull(key_hash) AND auth!="oauth", "stcred:".account.":".auth.":".key_hash,\n'
                '                       auth="accountkey", "stcred:".account.":accountkey:key".coalesce(key_slot, ""),\n'
                '                       isnotnull(skoid), "stcred:".account.":".auth.":".lower(skoid),\n'
                '                       isnotnull(local_user), "stcred:".account.":".auth.":".local_user,\n'
                '                       true(), "stcred:".account.":".coalesce(auth, "other").":".coalesce(client_family, "-")),\n'
                f"       internal={internal_expr(self.cfg.st_internal_agents)}")

    def data(self, terms: str = "", earliest: str = "-65m@m", cats=DATA_CATS) -> str:
        """Storage resource-log requests (``cats``), normalised, Microsoft internal callers left out."""
        c = " OR ".join(f"category={x}" for x in cats)
        return (f"{self.st} ({c}) {terms} earliest={earliest} latest=now\n".replace("  ", " ")
                + self.fields() + "\n| where isnotnull(account) AND internal=0")

    def activity(self, terms: str, op_cond: str, earliest: str = "-65m@m") -> str:
        """Activity Log results (Success / Failure) about storage accounts, each with the request body of its
        Start record (``body``); ``op_cond`` selects the operations."""
        return (f"{self.st} category=Administrative {terms} earliest={earliest} latest=now\n"
                + self.fields() + "\n"
                "| eval body=coalesce('properties.requestbody', 'properties.responseBody')\n"
                "``` the request body is on the Start record [unverified]: carry it to the result ```\n"
                "| eventstats values(body) as body by corr op rid\n"
                f'| where NOT in(coalesce(rt, ""), "start", "started", "accept", "accepted") AND {op_cond}\n'
                "| eval body=mvindex(body, 0)")

    @staticmethod
    def window(field: str = "first") -> str:
        return f"| where {field}>=relative_time(now(), {RECENT})"

    @staticmethod
    def nested_rex(parent: str, key: str, out: str) -> str:
        """``"parent": {..., "key": value}`` in a request body, any letter case (one level of nesting)."""
        return (f'| rex field=body "(?i)\\"{parent}\\"\\s*:\\s*\\{{[^{{}}]*\\"{key}\\"\\s*:\\s*\\"?'
                f'(?<{out}>[^]\\",}}\\s]+)"')

    def new_for(self, by: str, what: str = "") -> str:
        """First seen in the look-back, in the last hour."""
        return (f"| stats min(_time) as first_seen max(_time) as last_seen count values(caller) as caller "
                f"values(ip) as src_ips {what} by {by}\n"
                f"| where first_seen>=relative_time(now(), {RECENT})\n"
                "| convert ctime(first_seen) ctime(last_seen)")

    def burst(self, count: str, by: str, seconds: float) -> str:
        return ("| sort 0 _time\n"
                f"| streamstats time_window={int(seconds)}s {count} by {by}")

    @staticmethod
    def compact(cut: str, keys, carry=(), keep: str = "") -> str:
        """Bounded look-backs: the rows before ``cut`` (an eval time) collapse to one per ``keys`` (their first
        time, ``events`` and the ``carry`` fields' values) with stats, which Splunk runs on the indexers; the
        rows from ``cut`` on (and those ``keep`` selects) stay one per event (``md5(_raw)``). What follows
        (eventstats, sort, streamstats) then holds the recent rows and a few per key, not days of events. The
        searches use the old rows only for first-seen times and keys."""
        k = '."|".'.join(f'coalesce({x}, "")' for x in keys)
        recent = f"_time>={cut}" + (f" OR {keep}" if keep else "")
        fields = " ".join([*(f"values({f}) as {f}" for f in keys),
                           *(f'values(eval(if(match(ck, "^r:"), {f}, null()))) as {f}' for f in carry if f not in keys)])
        return (f'| eval ck=if({recent}, "r:".md5(_raw), "o:".{k})\n'
                f"| stats min(_time) as _time count as events {fields} by ck")

    def usual(self, bucket: float, by: str = "credential", objects: str = "objkey", carry=(), extra=()) -> str:
        """The credential's most distinct objects and bytes in a ``bucket``-second slot of the look-back before
        the last 80 minutes (``usual_objects``, ``usual_bytes``; null for a credential new in the look-back),
        then the last 80 minutes' requests (one row each, with ``carry``). The look-back is first reduced to
        one row per credential and slot with stats (no eventstats over days of requests)."""
        b = int(bucket)
        fields = " ".join(f'values(eval(if(recent=1, {f}, null()))) as {f}' for f in dict.fromkeys([objects, *carry]))
        # ``extra``: (field, name) pairs: the credential's most distinct values of field in a slot, as usual_<name>
        xs = "".join(f" dc({f}) as slot_{n}" for f, n in extra)
        xu = "".join(f" max(eval(if(recent=0, slot_{n}, null()))) as usual_{n}" for f, n in extra)
        return ('| eval recent=if(_time>=relative_time(now(), "-80m@m"), 1, 0), slot=floor(_time/' + str(b) + ")\n"
                f'| eval ck=if(recent=1, "r:".md5(_raw), "o:".{by}."|".slot)\n'
                f"| stats min(_time) as _time dc({objects}) as slot_objects sum(bytes_out) as bytes_out values({by}) as {by} "
                f"max(recent) as recent{xs} {fields} by ck\n"
                "| eventstats max(eval(if(recent=0, slot_objects, null()))) as usual_objects "
                f"max(eval(if(recent=0, bytes_out, null()))) as usual_bytes{xu} by {by}\n"
                "| where recent=1")

    def change(self, terms: str, op_cond: str, reads: str, evals: str, change: str, scope: str = "account",
               extra: str = "") -> str:
        """Activity Log writes whose request body sets a value against the scope's previous logged value in the
        look-back (``reads``: rex of the body into fields; ``change``: the mvappend of what changed)."""
        return (self.activity(terms, op_cond, LOOKBACK) + "\n" + reads + "\n" + evals + "\n"
                f"| eval scope={scope}\n"
                "| sort 0 _time\n"
                "| streamstats current=f " + extra + " by scope\n"
                f"| eval change={change}\n"
                "| where isnotnull(change)\n" + self.window("_time") + "\n"
                "| table _time caller principal ip account rid change")

    def grant_then_use(self) -> str:
        """A storage data role (config.ST_ROLES: at the account, or a storage role at a parent scope) granted to
        a principal, then its first OAuth storage request within Config.st_grant_window, with no use before
        the grant in the look-back. The look-back's requests are reduced on the indexers to one row per
        principal (its first use) with stats, not held as events."""
        w = int(self.cfg.st_grant_window)
        roles = q(sorted(ST_ROLES))
        generic = q(sorted(ST_GENERIC_ROLES))
        return (f"(({self.st} category=Administrative roleassignments) OR ({self.st} "
                f"(category=StorageRead OR category=StorageWrite OR category=StorageDelete) {AUTH_TERMS['oauth']})) "
                f"earliest={PRIOR} latest=now\n"
                "``` TUNE: reads 8 days of OAuth storage requests (the grantee's prior use), reduced on the indexers to "
                "one row per principal; on busy accounts keep first-use dates in a summary index ```\n"
                + self.fields() + "\n"
                '| eval src=if(category="Administrative", "act", "data")\n'
                '| where src="act" OR (internal=0 AND auth="oauth" AND outcome="ok" AND isnotnull(oid))\n'
                "``` an Activity Log operation (its Start record holds the body), or a principal's requests ```\n"
                '| eval gk=if(src="act", "a|".coalesce(corr, "")."|".op."|".coalesce(rid, ""), "d|".oid),\n'
                "       body=if(src=\"act\", coalesce('properties.requestbody', 'properties.responseBody'), null()),\n"
                '       grant_t=if(src="act" AND in(rt, "success", "succeeded") AND '
                'op="microsoft.authorization/roleassignments/write", _time, null())\n'
                "| stats values(src) as src values(body) as body max(grant_t) as grant_t min(_time) as first_use "
                "values(oid) as oid values(account) as account values(rid) as rid values(caller) as caller values(ip) as "
                "src_ips by gk\n"
                '| where src="data" OR isnotnull(grant_t)\n'
                "| eval body=mvindex(body, 0)\n"
                + body_rex("principalId", "ra_oid") + "\n"
                + body_rex("roleDefinitionId", "ra_role") + "\n"
                '| eval role_id=lower(replace(ra_role, "^.*/", ""))\n'
                "``` a storage role at the account, or a storage role that is not Owner / Contributor at a parent scope ```\n"
                f'| where src="data" OR (in(role_id, {roles}) AND (isnotnull(account) OR NOT in(role_id, {generic})))\n'
                '| eval who=if(src="act", lower(ra_oid), oid), first_use=if(src="data", first_use, null()),\n'
                '       accounts_used=if(src="data", account, null()), src_ips=if(src="data", src_ips, null()),\n'
                '       grant=if(src="act", "role ".role_id." on ".coalesce(account, rid)." by ".caller, null())\n'
                "| stats max(grant_t) as grant_time values(grant) as grants min(first_use) as first_use "
                "values(accounts_used) as accounts_used values(src_ips) as src_ips by who\n"
                "``` the principal's first request in the look-back follows the grant within the window (none before) ```\n"
                f"| where isnotnull(grant_time) AND first_use>=grant_time AND first_use<=grant_time+{w}\n"
                "| eval minutes_after=round((first_use-grant_time)/60)\n"
                + self.window("first_use") + "\n"
                "| convert ctime(grant_time) ctime(first_use)\n"
                "| table who grants grant_time first_use minutes_after accounts_used src_ips")

def build_st(cfg: Config, st: str, base: str) -> list[tuple]:
    """(id, severity, mitre, spl, window, false positives, investigate, telemetry) for each Azure Storage
    behaviour that SPL can express."""
    b = StBuilder(cfg, st, base)
    out: list[tuple] = []
    LB = "hourly; 30-day look-back in the search"
    P8 = "hourly; 8-day look-back in the search"
    sev = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low"}

    def add(cid, mitre, spl, window="hourly, last 65 minutes", fp="", inv="", severity=None, tel=""):
        assert cid in ST_TITLES and ST_COVERAGE[cid][0] != "no" and cid not in ST_NO_SPL, cid
        out.append((cid, severity or sev[ST_TITLES[cid][1]], mitre, spl, window, fp, inv, tel))

    reads_cls = 'cls="read"'
    # ------------------------------------------------------------------ credentials (control plane)
    add("ST-001", "T1552 Unsecured Credentials; T1528 Steal Application Access Token",
        f"{st} category=Administrative listkeys earliest={LOOKBACK} latest=now\n"
        + b.fields() + "\n"
        '| where op="microsoft.storage/storageaccounts/listkeys/action" AND isnotnull(account) AND '
        'NOT in(coalesce(rt, ""), "failure", "failed")\n'
        '| eval who=coalesce(principal, "ip:".ip), corr=coalesce(corr, op.":"._time)\n'
        "``` one row per call: listKeys may be logged as its Start record only ```\n"
        "| stats min(_time) as _time values(ip) as ip values(caller) as caller by corr who account\n"
        + b.burst("dc(account) as accounts_in_window", "who", cfg.st_cross_window) + "\n"
        "| eventstats min(_time) as first_seen by who account\n"
        + b.window("_time") + "\n"
        "| stats min(first_seen) as first_seen max(_time) as last count as calls max(accounts_in_window) as "
        "accounts_in_window values(ip) as src_ips values(caller) as caller by who account\n"
        f"| where first_seen>=relative_time(now(), {RECENT}) OR accounts_in_window>={cfg.st_cross_accounts}  "
        f"``` entraprint st_cross_accounts={cfg.st_cross_accounts} within st_cross_window={int(cfg.st_cross_window)} s ```\n"
        f'| eval finding=if(accounts_in_window>={cfg.st_cross_accounts}, "keys of ".accounts_in_window." accounts listed '
        'within the window", "first listKeys of this account by the caller in 30 days")\n'
        "| convert ctime(first_seen) ctime(last)",
        LB, "The portal's Access keys blade, Storage Explorer, Function and Logic App deployments, Terraform and "
        "Bicep, backup and CSPM products.",
        "Who listed the key, from where? Anything with the key reads every object of the account: look for "
        "account-key requests from new addresses (ST-002) and rotate the key if unexpected.")
    add("ST-002", "T1078.004 Valid Accounts: Cloud Accounts; T1530 Data from Cloud Storage",
        f"(({st} category=Administrative listkeys) OR ({st} (category=StorageRead OR category=StorageWrite OR "
        f"category=StorageDelete) ({AUTH_TERMS['accountkey']} OR {AUTH_TERMS['sas']}))) earliest={PRIOR} latest=now\n"
        "``` TUNE: reads 8 days of account-key requests (each key's known addresses), reduced on the indexers to one "
        "row per key and address; on busy accounts keep them in a lookup ```\n"
        + b.fields() + "\n"
        '| eval src=if(category="Administrative", "act", "data")\n'
        '| where (src="act" AND op="microsoft.storage/storageaccounts/listkeys/action" AND NOT in(coalesce(rt, ""), '
        '"failure", "failed")) OR (src="data" AND internal=0 AND in(auth, "accountkey", "sas") AND outcome="ok")\n'
        "``` the account key, or a service / account SAS signed with it (a user delegation SAS is not) ```\n"
        '| eval list_t=if(src="act", _time, null()), lister=if(src="act", caller, null()), lister_ip=if(src="act", ip, '
        "null())\n"
        "``` requests before the last hour: one row per key, address and account (an address's first use) ```\n"
        + b.compact(f"relative_time(now(), {RECENT})", ("src", "credential", "ip", "account"),
                    ("list_t", "lister", "lister_ip", "objkey", "bytes_out", "client_family"), keep='src="act"') + "\n"
        '| eventstats min(eval(if(src="data", _time, null()))) as ip_first by credential ip\n'
        "| sort 0 _time\n"
        "| streamstats last(list_t) as listed_at last(lister) as listed_by last(lister_ip) as listed_from by account\n"
        "``` the key from an address it was never used from before the listing, within the window; the lister's own\n"
        "    address is not reported (an admin who lists and uses the key on one workstation) ```\n"
        f'| where src="data" AND _time-listed_at<={int(cfg.st_listkeys_window)} AND ip_first>=listed_at AND '
        "ip!=coalesce(listed_from, \"\")  "
        f"``` entraprint st_listkeys_window={int(cfg.st_listkeys_window)} s ```\n"
        "| stats min(_time) as first_use max(_time) as last_use count as requests dc(objkey) as objects sum(bytes_out) as "
        "bytes_out values(ip) as src_ips values(client_family) as clients by credential account listed_at listed_by "
        "listed_from\n"
        + b.window("first_use") + "\n"
        "| eval minutes_after=round((first_use-listed_at)/60)\n"
        "| convert ctime(listed_at) ctime(first_use) ctime(last_use)",
        P8, "An admin who lists a key and hands it to a new workload at once.",
        "Who listed the key (listed_by) and who used it from where? Regenerate the key, then review what was read "
        "(objects, bytes_out).")
    add("ST-003", "T1098 Account Manipulation; T1531 Account Access Removal",
        b.activity("regeneratekey", 'op="microsoft.storage/storageaccounts/regeneratekey/action"', LOOKBACK) + "\n"
        + body_rex("keyName", "key_name") + "\n"
        '| eval who=coalesce(principal, "ip:".ip)\n'
        + b.new_for("who account", "values(key_name) as keys values(outcome) as outcomes"),
        LB, "Key Vault managed rotation and scheduled rotation automation (their first rotation in the look-back).",
        "Was a rotation declared? A regeneration by a new caller can lock the applications out, or hide a key "
        "the attacker now holds.")
    add("ST-004", "T1552.001 Unsecured Credentials: Credentials In Files; T1078.004 Valid Accounts: Cloud Accounts",
        b.data(AUTH_TERMS["accountkey"], "-24h") + "\n"
        "``` TUNE: 24 hours of account-key requests ```\n"
        '| where auth="accountkey" AND outcome="ok"\n'
        f'| eval before=if(_time<relative_time(now(), {RECENT}), ip, null())\n'
        "| stats dc(ip) as addresses dc(before) as addresses_before max(_time) as last count as requests "
        "values(client_family) as clients by credential account\n"
        "``` reported in the hour the key reaches the threshold (not every hour after) ```\n"
        f"| where addresses>={cfg.st_spread_ips} AND addresses_before<{cfg.st_spread_ips}  ``` entraprint "
        f"st_spread_ips={cfg.st_spread_ips} in 24 h; countries: add an iplocation of ip (TUNE) ```\n"
        + b.window("last") + "\n| convert ctime(last)",
        "hourly, last 24 hours", "A key distributed in a client application (the leak itself is the finding).",
        "Regenerate the key; find where it is embedded (Defender alert Storage.AccountKey_PubliclyLeaked).")
    add("ST-005", "T1550 Use Alternate Authentication Material; T1078.004 Valid Accounts: Cloud Accounts",
        b.data(AUTH_TERMS["sas"], "-24h") + "\n"
        "``` TUNE: 24 hours of SAS requests ```\n"
        '| where in(auth, "sas", "delegationsas") AND outcome="ok"\n'
        '| eval sas_id=coalesce(sas, credential), net=coalesce(net, ip),\n'
        f"       before=if(_time<relative_time(now(), {RECENT}), net, null())\n"
        "| stats dc(net) as networks dc(before) as networks_before values(net) as nets max(_time) as last count as "
        "requests values(credential) as credential by sas_id account\n"
        f"| where networks>={cfg.st_sas_networks} AND networks_before<{cfg.st_sas_networks}  ``` entraprint "
        f"st_sas_networks={cfg.st_sas_networks} /24 or /48 networks in 24 h ```\n"
        + b.window("last") + "\n| convert ctime(last)",
        "hourly, last 24 hours", "CDN origin pulls, apps with distributed users, partner share links.",
        "Who was the SAS given to? Revoke it (rotate the signing key, or the stored access policy).")
    add("ST-006", "T1078.004 Valid Accounts: Cloud Accounts; T1537 Transfer Data to Cloud Account",
        b.data(AUTH_TERMS["sas"], PRIOR) + "\n"
        "``` TUNE: reads 8 days of SAS requests (each SAS credential's addresses and operations), reduced on the "
        "indexers to one row per credential, operation class and kind of address ```\n"
        '| where in(auth, "sas", "delegationsas") AND outcome="ok"\n'
        f'| eval private=if({PRIVATE}, 1, 0)\n'
        + b.compact(f"relative_time(now(), {RECENT})", ("credential", "cls", "private"),
                    ("ip", "account", "objkey", "client_family")) + "\n"
        f'| eval recent=if(_time>=relative_time(now(), {RECENT}), 1, 0)\n'
        "| eventstats min(_time) as cred_first max(eval(if(recent=0 AND private=0, 1, 0))) as public_before by credential\n"
        "| eventstats min(_time) as class_first by credential cls\n"
        "``` a credential known for a day: its first public address, or an operation class it never used ```\n"
        f"| where recent=1 AND cred_first<relative_time(now(), {RECENT})-86400\n"
        '| eval new_public=if(private=0 AND public_before=0, ip, null()), new_class=if(class_first>=relative_time(now(), '
        f'{RECENT}), cls, null())\n'
        "| where isnotnull(new_public) OR isnotnull(new_class)\n"
        "| stats min(_time) as first max(_time) as last count as requests dc(objkey) as objects values(new_public) as "
        "first_public_addresses values(new_class) as new_operation_classes values(ip) as src_ips values(client_family) "
        "as clients by credential account\n"
        "| convert ctime(first) ctime(last)",
        P8, "Developer testing, a new partner integration, an application given a new feature.",
        "Who holds the SAS? A SAS that only uploaded and now lists and reads, from a new network, is leaked.")
    # ------------------------------------------------------------------ public exposure
    add("ST-007", "T1619 Cloud Storage Object Discovery; T1526 Cloud Service Discovery",
        b.data(AUTH_TERMS["anonymous"], "-80m@m") + "\n"
        '| where auth="anonymous"\n'
        '| eval failed=if(outcome="ok", 0, 1), ok_path=if(outcome="ok", objkey, null())\n'
        "| stats dc(objkey) as paths sum(failed) as failed count as requests dc(ok_path) as found max(_time) as last "
        "values(client_family) as clients values(account) as accounts by ip\n"
        "| eval failed_pct=round(100*failed/requests, 1)\n"
        f"| where paths>={cfg.st_hunt_paths} AND failed*2>requests  ``` entraprint st_hunt_paths={cfg.st_hunt_paths}, "
        "most failing (Microsoft's blob-hunting defaults) ```\n"
        '| eval finding=if(found>0, "blob hunting with ".found." objects found", "blob hunting")\n'
        + b.window("last") + "\n| convert ctime(last)",
        "hourly, last 80 minutes", "BlobHunter-style CSPM scans, broken links on a public site, crawlers. Failed "
        "anonymous requests to a private account are mostly not logged.",
        "Any object found is exposed: is the container meant to be public? Block the address.")
    add("ST-008", "T1530 Data from Cloud Storage",
        b.data(AUTH_TERMS["anonymous"], LOOKBACK) + "\n"
        "``` TUNE: reads 30 days of anonymous requests, reduced on the indexers to one row per account (public "
        "websites and CDNs: keep each account's first anonymous success in a lookup) ```\n"
        '| where auth="anonymous" AND outcome="ok"\n'
        + b.compact(f"relative_time(now(), {RECENT})", ("account",), ("ip", "container", "cls", "op")) + "\n"
        "| eventstats min(_time) as account_first by account\n"
        + b.window("_time") + "\n"
        '| stats min(account_first) as account_first count as requests dc(ip) as addresses values(ip) as src_ips '
        'values(container) as containers values(eval(if(cls="list", op, null()))) as lists by account\n'
        f"| where account_first>=relative_time(now(), {RECENT}) OR isnotnull(lists)\n"
        '| eval finding=case(account_first>=relative_time(now(), ' + RECENT + '), "first anonymous success on the '
        'account in 30 days", true(), "anonymous listing")\n'
        "| convert ctime(account_first)",
        LB, "Public websites, CDNs, software distribution containers, $web.",
        "Is the account meant to serve anonymous reads? What was read (containers), and since when is the "
        "container public (ST-009, ST-010)?")
    pub = body_rex("allowBlobPublicAccess", "pub")
    add("ST-009", "T1562 Impair Defenses; T1530 Data from Cloud Storage",
        f"(({st} category=Administrative {ACCOUNT_WRITE}) OR ({st} category=StorageRead {AUTH_TERMS['anonymous']})) "
        f"earliest={LOOKBACK} latest=now\n"
        "``` TUNE: 30 days of account writes (the previous setting) and anonymous reads ```\n"
        + b.fields() + "\n"
        '| eval src=if(category="Administrative", "act", "data"), body=if(src="act", '
        "coalesce('properties.requestbody', 'properties.responseBody'), null())\n"
        "| eventstats values(body) as body by corr op rid\n"
        f'| where (src="act" AND {OP_ACCOUNT_WRITE} AND in(rt, "success", "succeeded")) OR '
        '(src="data" AND auth="anonymous" AND outcome="ok")\n'
        "``` an anonymous read before the window cannot follow an opening reported now: not held ```\n"
        f'| where src="act" OR _time>=relative_time(now(), {RECENT})-{int(cfg.st_public_window)}\n'
        "| eval body=mvindex(body, 0)\n" + pub + "\n"
        "| eval pub=lower(pub)\n"
        "| sort 0 _time\n"
        "| streamstats current=f last(pub) as prev_pub by account\n"
        "``` opened: allowBlobPublicAccess true where it was not before (a PATCH carries only what changes) ```\n"
        '| eval opened=if(src="act" AND pub="true" AND coalesce(prev_pub, "")!="true", _time, null()),\n'
        "       opener=if(isnotnull(opened), caller, null())\n"
        "| streamstats last(opened) as opened_at last(opener) as opened_by by account\n"
        f'| eval anonymous_t=if(src="data" AND _time-opened_at<={int(cfg.st_public_window)}, _time, null()),\n'
        '       anonymous_ip=if(isnotnull(anonymous_t), ip, null()), opened_at=coalesce(opened, opened_at)\n'
        "| where isnotnull(opened) OR isnotnull(anonymous_t)\n"
        "| stats values(opened_by) as opened_by min(anonymous_t) as first_anonymous count(anonymous_t) as "
        "anonymous_reads dc(anonymous_ip) as anonymous_addresses values(container) as containers by account opened_at\n"
        f"| where opened_at>=relative_time(now(), {RECENT}) OR first_anonymous>=relative_time(now(), {RECENT})  "
        f"``` entraprint st_public_window={int(cfg.st_public_window)} s ```\n"
        '| eval finding=if(isnotnull(first_anonymous), "public access enabled, then anonymous reads", '
        '"public blob access enabled")\n'
        "| convert ctime(opened_at) ctime(first_anonymous)",
        LB, "Intentional public sites (allow-list their accounts).",
        "Turn allowBlobPublicAccess off again unless intended; what did the anonymous readers take?")
    pa = body_rex("publicAccess", "pa")
    add("ST-010", "T1530 Data from Cloud Storage",
        b.change("containers", 'match(op, "^microsoft\\.storage/storageaccounts/blobservices/containers/write$")', pa,
                 "| eval pa=lower(pa), container=replace(rid, \"^.*/containers/\", \"\")",
                 'if(in(pa, "blob", "container") AND coalesce(prev_pa, "none")!=pa, "container ".container." access '
                 'level ".coalesce(prev_pa, "not logged")." -> ".pa, null())', scope="rid",
                 extra="last(pa) as prev_pa"),
        LB, "Static content publishing.",
        "Was the container meant to be public? Look for anonymous reads of it (ST-008, ST-009).")
    sk = body_rex("allowSharedKeyAccess", "shared")
    add("ST-011", "T1562 Impair Defenses; T1078.004 Valid Accounts: Cloud Accounts",
        b.change(ACCOUNT_WRITE, OP_ACCOUNT_WRITE, sk, "| eval shared=lower(shared)",
                 'if(shared="true" AND coalesce(prev_shared, "")!="true", if(isnull(prev_shared), "Shared Key '
                 'authorization allowed (previous value not logged)", "Shared Key authorization re-enabled"), null())',
                 extra="last(shared) as prev_shared"),
        LB, "Legacy applications, Azure Files over SMB with a key, migrations. An ARM PATCH carries only what "
        "changes, so a write that sets it is reported even when the look-back holds no earlier value (\"previous "
        "value not logged\"); a template that restates true on every deployment is reported once in the look-back.",
        "Who re-enabled it? Account keys and SAS work again: look for their first use since (ST-002).")
    # ------------------------------------------------------------------ discovery and extraction
    add("ST-012", "T1619 Cloud Storage Object Discovery; T1580 Cloud Infrastructure Discovery",
        b.data("", "-80m@m", ("StorageRead",)) + "\n"
        '| where outcome="ok" AND in(cls, "list", "read")\n'
        '| eval list_container=if(cls="list", coalesce(container, account."/"), null()), listed=if(cls="list", 1, 0),\n'
        '       acct=if(in(cls, "list", "read"), account, null())\n'
        + b.burst(f"sum(listed) as lists dc(list_container) as containers_listed", "credential", cfg.st_enum_window) + "\n"
        f"| streamstats time_window={int(cfg.st_cross_window)}s dc(acct) as accounts by credential\n"
        f'| eval burst_t=if(cls="list" AND (lists>={cfg.st_enum_lists} OR containers_listed>={cfg.st_enum_containers}), '
        "_time, null())\n"
        "| streamstats last(burst_t) as burst_at by credential\n"
        f'| eval read_after=if(cls="read" AND _time-burst_at<={int(cfg.st_enum_window)}, objkey, null())\n'
        "| stats max(lists) as lists max(containers_listed) as containers_listed max(accounts) as accounts min(burst_t) as "
        "burst_at dc(read_after) as objects_read_after max(_time) as last values(account) as storage_accounts values(ip) as "
        "src_ips values(client_family) as clients by credential\n"
        f"| where isnotnull(burst_at) OR accounts>={cfg.st_cross_accounts}  ``` entraprint st_enum_lists="
        f"{cfg.st_enum_lists} or st_enum_containers={cfg.st_enum_containers} within st_enum_window="
        f"{int(cfg.st_enum_window)} s; st_enum_reads={cfg.st_enum_reads}; st_cross_accounts={cfg.st_cross_accounts} "
        f"within {int(cfg.st_cross_window)} s ```\n"
        f'| eval finding=case(objects_read_after>={cfg.st_enum_reads}, "enumeration then reads", '
        f'accounts>={cfg.st_cross_accounts}, "several accounts within the window", true(), "discovery burst")\n'
        + b.window("last") + "\n| convert ctime(burst_at) ctime(last)",
        "hourly, last 80 minutes", "Storage Explorer and portal browsing, inventory and backup scanners, Purview "
        "(the engine also compares with the credential's own usual listing: 3x).",
        "Enumeration followed by reads is the pattern: what was read after the listing (ST-013)?")
    add("ST-013", "T1530 Data from Cloud Storage; T1567 Exfiltration Over Web Service",
        b.data("", PRIOR, ("StorageRead",)) + "\n"
        "``` TUNE: 8 days of reads (each credential's usual 15 minutes); keep 15-minute counts in a summary index ```\n"
        f'| where outcome="ok" AND {reads_cls}\n'
        + b.usual(cfg.st_bulk_window, carry=("container", "account", "ip", "client_family")) + "\n"
        + b.burst("dc(objkey) as objects sum(bytes_out) as bytes dc(container) as containers", "credential",
                  cfg.st_bulk_window) + "\n"
        "``` a credential with history: the thresholds and st_bulk_factor x its most; new in the look-back: the\n"
        "    first-seen thresholds ```\n"
        f"| eval known=if(isnotnull(usual_objects), 1, 0),\n"
        f"       big=if(objects>={cfg.st_bulk_objects} OR bytes>={cfg.st_bulk_bytes:.0f} OR (containers>="
        f"{cfg.st_bulk_containers} AND objects>={cfg.st_bulk_new_objects}), 1, 0),\n"
        f"       above=if(objects>={cfg.st_bulk_factor:g}*coalesce(usual_objects, 0) OR bytes>={cfg.st_bulk_factor:g}"
        "*coalesce(usual_bytes, 0), 1, 0),\n"
        f"       first_seen=if(known=0 AND (objects>={cfg.st_bulk_new_objects} OR bytes>={cfg.st_bulk_new_bytes:.0f}), "
        "1, 0)\n"
        "| where (known=1 AND big=1 AND above=1) OR first_seen=1\n"
        "| stats max(objects) as objects max(bytes) as bytes_out max(containers) as containers min(_time) as first "
        "max(_time) as last max(usual_objects) as usual_objects max(known) as known values(account) as storage_accounts "
        "values(ip) as src_ips values(client_family) as clients by credential\n"
        f"``` entraprint st_bulk_objects={cfg.st_bulk_objects}, st_bulk_bytes={cfg.st_bulk_bytes:g}, st_bulk_containers="
        f"{cfg.st_bulk_containers} within st_bulk_window={int(cfg.st_bulk_window)} s and st_bulk_factor="
        f"{cfg.st_bulk_factor:g} x usual; new: st_bulk_new_objects={cfg.st_bulk_new_objects}, st_bulk_new_bytes="
        f"{cfg.st_bulk_new_bytes:g} ```\n"
        '| eval finding=if(known=1, "bulk read above the credential\'s usual", "bulk read by a credential new in the '
        'look-back"), gb=round(bytes_out/1073741824, 2)\n'
        + b.window("last") + "\n| convert ctime(first) ctime(last)",
        P8, "Backup, analytics engines, sync tools, migrations, malware scanning (internal scanners are left out).",
        "What was read (objects, bytes), by whom, from where? A credential new in the look-back reading in bulk "
        "is the strongest sign.")
    add("ST-014", "T1530 Data from Cloud Storage",
        b.data("", PRIOR, ("StorageRead",)) + "\n"
        "``` TUNE: reads 8 days of reads, counted on the indexers per credential and day (stats, no eventstats); "
        "keep daily counts in a summary index ```\n"
        f'| where outcome="ok" AND {reads_cls} AND isnotnull(obj)\n'
        "``` grp: the last 24 hours, or an earlier day; before: the last 24 hours without the last hour ```\n"
        '| eval grp=if(_time>=relative_time(now(), "-24h"), "24h", tostring(floor(_time/86400))),\n'
        f'       before=if(grp="24h" AND _time<relative_time(now(), {RECENT}), objkey, null())\n'
        "| stats dc(objkey) as n dc(before) as nb max(_time) as last values(account) as storage_accounts values(ip) as "
        "src_ips by credential grp\n"
        '| stats max(eval(if(grp="24h", n, null()))) as objects_24h max(eval(if(grp="24h", nb, null()))) as objects_before '
        'max(eval(if(grp!="24h", n, null()))) as usual_day max(last) as last values(storage_accounts) as storage_accounts '
        "values(src_ips) as src_ips by credential\n"
        "| eval objects_before=coalesce(objects_before, 0)\n"
        "``` reported in the hour the coverage crosses the threshold; credentials with history only (a new one: "
        "ST-013) ```\n"
        f"| eval limit=max({cfg.st_coverage_min}, {cfg.st_coverage_factor:g}*usual_day)\n"
        "| where isnotnull(usual_day) AND objects_24h>=limit AND objects_before<limit  ``` entraprint "
        f"st_coverage_factor={cfg.st_coverage_factor:g} x the most in a day, st_coverage_min={cfg.st_coverage_min} ```\n"
        + b.window("last") + "\n| convert ctime(last)",
        P8, "Re-indexing jobs, new analytics workloads.",
        "Which objects does the credential read now that it never read? Low-and-slow coverage growth stays under "
        "burst thresholds.")
    tools = '(AzCopy OR rclone OR "Storage Explorer")'
    add("ST-015", "T1537 Transfer Data to Cloud Account; T1567 Exfiltration Over Web Service",
        b.data(tools, LOOKBACK) + "\n"
        '| eval tool=case(match(lower(ua), "azcopy"), "azcopy", match(lower(ua), "storage explorer"), "storage explorer", '
        'match(lower(ua), "rclone"), "rclone")\n'
        '| where isnotnull(tool) AND outcome="ok"\n'
        "``` TUNE: reads 30 days of requests naming the tools, reduced on the indexers to one row per credential, "
        "tool and address ```\n"
        + b.compact(f"relative_time(now(), {RECENT})", ("credential", "tool", "ip"), ("objkey", "bytes_out", "account"))
        + "\n"
        "| eventstats min(_time) as cred_first by credential tool\n"
        "| eventstats min(_time) as ip_first by ip tool\n"
        + b.window("_time") + "\n"
        f'| eval new_for=mvappend(if(cred_first>=relative_time(now(), {RECENT}), "credential", null()), '
        f'if(ip_first>=relative_time(now(), {RECENT}), "address", null()))\n'
        "| where isnotnull(new_for)\n"
        "| stats min(_time) as first count as requests dc(objkey) as objects sum(bytes_out) as bytes_out values(new_for) "
        "as new_for values(ip) as src_ips values(account) as storage_accounts by credential tool\n"
        "| convert ctime(first)",
        LB, "Admin migrations, scheduled AzCopy jobs on a new host.",
        "Combined with a bulk read (ST-013) it is critical: who runs the tool, and where did the data go?")
    copy_ops = op_terms("copy")
    add("ST-016", "T1537 Transfer Data to Cloud Account",
        b.data(copy_ops, PRIOR, ("StorageRead", "StorageWrite")) + "\n"
        "``` TUNE: reads 8 days of server-side copies (the destinations already used); list your own accounts in a "
        "lookup ```\n"
        "| eval dst=coalesce('properties.destinationUri', 'properties.copyDestinationArmId')\n"
        '| rex field=dst "(?i)^(?:https?://)?(?<peer>[a-z0-9]{3,24})(?:-secondary)?\\.(?:blob|file|queue|table|dfs|web)'
        '\\.core\\."\n'
        '| rex field=dst "(?i)/storageaccounts/(?<peer_arm>[^/]+)"\n'
        '| eval peer=lower(coalesce(peer, peer_arm))\n'
        '| where cls="copy" AND outcome="ok" AND isnotnull(peer) AND peer!=account\n'
        "``` copies before the window: one row per destination and source account (reduced on the indexers) ```\n"
        + b.compact(f"relative_time(now(), {RECENT})-{int(cfg.st_copy_window)}", ("peer", "account"),
                    ("credential", "ip")) + "\n"
        "``` an account is known when it was a copy destination before the last hour, or copies out itself ```\n"
        f"| eventstats min(_time) as peer_first by peer\n"
        "| eventstats values(account) as own_accounts\n"
        f"| where peer_first>=relative_time(now(), {RECENT})-{int(cfg.st_copy_window)} AND isnull(mvfind(own_accounts, "
        '"^".peer."$"))\n'
        + b.burst("count as copies", "credential peer", cfg.st_copy_window) + "\n"
        "| stats max(copies) as copies min(_time) as first max(_time) as last values(account) as source_accounts "
        "values(ip) as src_ips by credential peer\n"
        f"| where copies>={cfg.st_copy_min}  ``` entraprint st_copy_min={cfg.st_copy_min} within st_copy_window="
        f"{int(cfg.st_copy_window)} s ```\n"
        + b.window("last") + "\n| convert ctime(first) ctime(last)",
        P8, "Disaster-recovery copies, data-platform staging, migrations to a new account.",
        "Whose account is the destination (peer)? The data left without passing through the caller's address.")
    add("ST-017", "T1537 Transfer Data to Cloud Account",
        b.activity(f'(objectreplicationpolicies OR {ACCOUNT_WRITE})',
                   f'(match(op, "objectreplicationpolicies/write$") OR {OP_ACCOUNT_WRITE})', LOOKBACK) + "\n"
        + body_rex("destinationAccount", "dest") + "\n"
        + body_rex("allowCrossTenantReplication", "cross") + "\n"
        '| rex field=dest "(?i)/subscriptions/(?<dest_sub>[^/]+)"\n'
        '| eval dest_account=lower(replace(dest, "^.*/", "")), dest_sub=lower(dest_sub), cross=lower(cross),\n'
        '       policy=if(match(op, "objectreplicationpolicies/write$"), 1, 0)\n'
        "| eventstats min(eval(if(policy=1, _time, null()))) as dest_first by dest_account\n"
        "| sort 0 _time\n"
        "| streamstats current=f last(cross) as prev_cross by account\n"
        + b.window("_time") + "\n"
        '| eval change=mvappend(if(policy=1 AND isnotnull(dest_account) AND dest_first>=relative_time(now(), '
        f'{RECENT}), "object replication to ".dest_account.if(isnotnull(dest_sub) AND dest_sub!=sub, " (another '
        'subscription: ".dest_sub.")", "")." new in the look-back", null()),\n'
        '                   if(cross="true" AND coalesce(prev_cross, "")!="true", "allowCrossTenantReplication enabled", '
        "null()))\n"
        "| where isnotnull(change)\n"
        "| table _time caller principal ip account change outcome",
        LB, "Planned disaster recovery across tenants (allow-list the destinations).",
        "Whose is the destination account? Delete the policy; replicated objects keep flowing until it goes.")
    # ------------------------------------------------------------------ destruction
    add("ST-018", "T1485 Data Destruction",
        b.data("", PRIOR, ("StorageDelete",)) + "\n"
        "``` TUNE: 8 days of deletes (each credential's usual 10 minutes) ```\n"
        '| where outcome="ok" AND cls="delete"\n'
        '| eval version=if(match(lower(url), "[?&](snapshot|versionid)=|deletetype=permanent"), objkey, null()),\n'
        '       cdel=if(match(lower(op), "^delete(container|share|filesystem|table|queue)$"), account."/".container, '
        "null())\n"
        "``` each credential's usual: objects, containers deleted from, and whole containers deleted per slot ```\n"
        + b.usual(cfg.st_delete_window, carry=("container", "version", "account", "ip", "client_family", "cdel"),
                  extra=(("container", "containers"), ("cdel", "cdel"))) + "\n"
        + b.burst("dc(objkey) as deleted dc(container) as containers dc(version) as versions dc(cdel) as cdeleted",
                  "credential", cfg.st_delete_window) + "\n"
        f"| where (deleted>={cfg.st_delete_min} AND deleted>{cfg.st_bulk_factor:g}*coalesce(usual_objects, 0)) OR "
        f"(containers>={cfg.st_delete_containers} AND containers>2*coalesce(usual_containers, 0) AND "
        "deleted>coalesce(usual_objects, 0)) OR (cdeleted>=2 AND cdeleted>coalesce(usual_cdel, 0))\n"
        "| stats max(deleted) as deleted max(containers) as containers max(cdeleted) as containers_deleted "
        "max(versions) as versions_or_snapshots "
        "min(_time) as first max(_time) as last max(usual_objects) as usual_deleted values(account) as storage_accounts "
        "values(ip) as src_ips values(client_family) as clients by credential\n"
        f"``` entraprint st_delete_min={cfg.st_delete_min} objects above st_bulk_factor={cfg.st_bulk_factor:g} x usual, "
        f"or st_delete_containers={cfg.st_delete_containers} containers deleted from (2 x usual), or two whole "
        f"containers deleted (above usual), within st_delete_window={int(cfg.st_delete_window)} s ```\n"
        + b.window("last") + "\n| convert ctime(first) ctime(last)",
        P8, "Cache and staging clean-up, CI retention, azcopy sync --delete-destination.",
        "Recover from soft delete or versions while they last; was protection turned off first (ST-020)?")
    add("ST-019", "T1485 Data Destruction",
        b.activity('"MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE"', 'op="microsoft.storage/storageaccounts/delete"',
                   "-125m@m") + "\n"
        '| eval who=coalesce(principal, "ip:".ip)\n'
        "| sort 0 _time\n"
        "| streamstats time_window=3600s dc(account) as accounts_in_hour by who\n"
        + b.window("_time") + "\n"
        '| eval finding=if(accounts_in_hour>=2, accounts_in_hour." accounts deleted by the caller within an hour", '
        '"storage account deleted")\n'
        "| table _time caller principal ip account outcome finding",
        "hourly, last 2 hours", "Decommissioning, IaC teardown (TUNE: exclude the IaC identities).",
        "Was the deletion planned? A deleted account can be recovered for a short time (support request).")
    ret = (b.nested_rex("deleteRetentionPolicy", "enabled", "soft") + "\n"
           + b.nested_rex("containerDeleteRetentionPolicy", "enabled", "csoft") + "\n"
           + b.nested_rex("shareDeleteRetentionPolicy", "enabled", "ssoft") + "\n"
           + b.nested_rex("changeFeed", "enabled", "feed") + "\n"
           + b.nested_rex("restorePolicy", "enabled", "pitr") + "\n"
           + body_rex("isVersioningEnabled", "versioning"))
    flags = (("soft", "blob soft delete off"), ("csoft", "container soft delete off"),
             ("ssoft", "share soft delete off"), ("versioning", "versioning off"), ("feed", "change feed off"),
             ("pitr", "point-in-time restore off"))
    add("ST-020", "T1490 Inhibit System Recovery",
        b.activity("(blobservices OR fileservices OR immutabilitypolicies OR clearlegalhold OR locks)",
                   '(match(op, "^microsoft\\.storage/storageaccounts/(blob|file)services/write$") OR '
                   'match(op, "immutabilitypolicies/delete$|clearlegalhold/action$") OR '
                   '(op="microsoft.authorization/locks/delete" AND isnotnull(account)))', LOOKBACK) + "\n"
        + ret + "\n"
        "| eval " + ", ".join(f"{f}=lower({f})" for f, _ in flags) + "\n"
        "| sort 0 _time\n"
        "| streamstats current=f " + " ".join(f"last({f}) as prev_{f}" for f, _ in flags) + " by rid\n"
        "``` a setting turned off where it was not off before (a PATCH carries only what changes) ```\n"
        "| eval change=mvappend(" + ", ".join(
            f'if({f}="false" AND coalesce(prev_{f}, "")!="false", "{label}", null())' for f, label in flags) + ",\n"
        '                   if(match(op, "immutabilitypolicies/delete$"), "immutability policy deleted", null()),\n'
        '                   if(match(op, "clearlegalhold/action$"), "legal hold cleared", null()),\n'
        '                   if(op="microsoft.authorization/locks/delete", "resource lock deleted", null()))\n'
        '| where isnotnull(change) AND outcome="ok"\n'
        '| eval who=coalesce(principal, "ip:".ip), n=mvcount(change)\n'
        "| streamstats time_window=3600s sum(n) as removals_in_hour by who\n"
        + b.window("_time") + "\n"
        "| table _time caller principal ip account rid change removals_in_hour",
        LB, "Decommissioning, cost clean-up, test environments.",
        "Two or more by one caller within an hour, or followed by mass deletion (ST-018) or an account deletion "
        "(ST-019), is the ransomware pattern: restore the protection first.")
    add("ST-021", "T1485.001 Data Destruction: Lifecycle-Triggered Deletion",
        b.activity("managementpolicies", 'match(op, "managementpolicies/write$")', LOOKBACK) + "\n"
        '| rex field=body max_match=0 "(?i)\\"delete\\"\\s*:\\s*\\{[^{}]*\\"days[a-z]*\\"\\s*:\\s*\\"?(?<del_days>[0-9.]+)"\n'
        '| rex field=body max_match=0 "(?i)\\"(?<archive>tierToArchive)\\""\n'
        '| eval short=mvfilter(tonumber(del_days)<=1), archive_rules=mvcount(archive), who=coalesce(principal, "ip:".ip)\n'
        "| eventstats min(_time) as caller_first by who account\n"
        + b.window("_time") + "\n"
        '| eval change=mvappend(if(isnotnull(short), "delete after ".mvjoin(short, ", ")." day(s)", null()),\n'
        '                   if(archive_rules>0, archive_rules." tier-to-archive rule(s)", null()),\n'
        f'                   if(caller_first>=relative_time(now(), {RECENT}), "first lifecycle change by the caller on the '
        'account in 30 days", null()))\n'
        "| where isnotnull(change)\n"
        "| table _time caller principal ip account change outcome",
        LB, "Normal retention tuning.",
        "A delete rule of a day or less deletes data within a day, as the service (not in the resource logs): "
        "restore the policy.")
    add("ST-022", "T1486 Data Encrypted for Impact",
        b.activity(f"(encryptionscopes OR {ACCOUNT_WRITE})",
                   f'(match(op, "encryptionscopes/write$") OR {OP_ACCOUNT_WRITE})', LOOKBACK) + "\n"
        + body_rex("keySource", "ks") + "\n" + body_rex("keyvaulturi", "kvuri") + "\n" + body_rex("source", "scope_src")
        + "\n"
        '| eval ks=lower(ks), kvuri=lower(kvuri), scope_src=lower(scope_src), scope=if(match(op, "encryptionscopes"), 1, 0)\n'
        "| sort 0 _time\n"
        "| streamstats current=f last(ks) as prev_ks last(kvuri) as prev_kvuri by account\n"
        + b.window("_time") + "\n"
        '| eval change=mvappend(if(scope=0 AND ks="microsoft.keyvault" AND coalesce(prev_ks, "")!="microsoft.keyvault", '
        '"customer-managed key enabled (".coalesce(kvuri, "vault not logged").")", null()),\n'
        '                   if(scope=0 AND isnotnull(kvuri) AND isnotnull(prev_kvuri) AND kvuri!=prev_kvuri, "key moved '
        'from ".prev_kvuri." to ".kvuri, null()),\n'
        '                   if(scope=1 AND scope_src="microsoft.keyvault", "encryption scope with a customer-managed key", '
        "null()))\n"
        "| where isnotnull(change)\n"
        "| table _time caller principal ip account rid change outcome",
        LB, "Planned onboarding or rotation of customer-managed keys.",
        "Whose vault holds the key? The Key Vault searches (KV-020, KV-024, KV-025) show the key's creation and "
        "deletion; deleting it makes the data unreadable.", severity="high")
    add("ST-023", "T1486 Data Encrypted for Impact; T1565.001 Data Manipulation: Stored Data Manipulation",
        b.data("", "-80m@m", ("StorageRead", "StorageWrite")) + "\n"
        f'| where outcome="ok" AND (cls="read" OR (cls="write" AND isnotnull(obj)))\n'
        '| eval read_t=if(cls="read", _time, null())\n'
        "| sort 0 _time\n"
        "| streamstats last(read_t) as read_at by credential objkey\n"
        "``` rewritten in place: a write of an object the credential read within the window ```\n"
        f'| eval rewritten=if(cls="write" AND _time-read_at<={int(cfg.st_overwrite_window)}, objkey, null())\n'
        f"| streamstats time_window={int(cfg.st_overwrite_window)}s dc(rewritten) as overwritten by credential\n"
        "| stats max(overwritten) as overwritten min(eval(if(isnotnull(rewritten), _time, null()))) as first max(_time) as "
        "last values(account) as storage_accounts values(ip) as src_ips values(client_family) as clients by credential\n"
        f"| where overwritten>={cfg.st_overwrite_min}  ``` entraprint st_overwrite_min={cfg.st_overwrite_min} within "
        f"st_overwrite_window={int(cfg.st_overwrite_window)} s ```\n"
        + b.window("last") + "\n| convert ctime(first) ctime(last)",
        "hourly, last 80 minutes", "ETL rewriting in place, image processing, Delta / Parquet compaction, AzCopy sync.",
        "Open a rewritten object: is it encrypted? Restore from versions or snapshots if they survive (ST-020).")
    ext = "(" + " OR ".join(x.lstrip(".") for x in ST_EXECUTABLE) + ")"
    add("ST-024", "T1105 Ingress Tool Transfer; T1608.001 Stage Capabilities: Upload Malware",
        b.data(ext, LOOKBACK, ("StorageWrite",)) + "\n"
        f'| where outcome="ok" AND cls="write" AND match(lower(obj), {lit(EXT_RE)})\n'
        '| eval ext=replace(lower(obj), "^.*\\.", "")\n'
        + b.new_for("credential account", "values(objkey) as objects values(ext) as extensions"),
        LB, "Software distribution, CI artefacts.",
        "Check Defender's malware scanning result for the object; who can download it (anonymous reads)?")
    add("ST-025", "T1583.006 Acquire Infrastructure: Web Services; T1608 Stage Capabilities",
        f"(({st} category=Administrative blobservices) OR ({st} category=StorageWrite web)) earliest={LOOKBACK} latest=now\n"
        "``` TUNE: 30 days of blob service writes and writes naming $web ```\n"
        + b.fields() + "\n"
        '| eval src=if(category="Administrative", "act", "data"), body=if(src="act", '
        "coalesce('properties.requestbody', 'properties.responseBody'), null())\n"
        "| eventstats values(body) as body by corr op rid\n"
        '| where (src="act" AND in(rt, "success", "succeeded") AND match(op, "^microsoft\\.storage/storageaccounts/'
        'blobservices/write$")) OR (src="data" AND internal=0 AND outcome="ok" AND container="$web" AND cls="write")\n'
        "| eval body=mvindex(body, 0)\n"
        + b.nested_rex("staticWebsite", "enabled", "web") + "\n"
        "| eval web=lower(web)\n"
        "| sort 0 _time\n"
        "| streamstats current=f last(web) as prev_web by account\n"
        '| eventstats min(eval(if(src="data", _time, null()))) as writer_first by credential account\n'
        + b.window("_time") + "\n"
        '| eval change=case(src="act" AND web="true" AND coalesce(prev_web, "")!="true", "static website enabled",\n'
        f'                  src="data" AND writer_first>=relative_time(now(), {RECENT}), "$web written by a credential new '
        'to it")\n'
        "| where isnotnull(change)\n"
        '| eval who=coalesce(caller, credential)\n'
        "| stats min(_time) as first count as events values(obj) as pages values(ip) as src_ips by who account change\n"
        "| convert ctime(first)",
        LB, "Legitimate single-page applications and documentation sites.",
        "What does the page serve (login-themed names: phishing)? Defender's Storage.Blob_PhishingContent alert "
        "is in the engine's Storage block.")
    nw = (body_rex("publicNetworkAccess", "pna") + "\n" + body_rex("defaultAction", "acl") + "\n"
          + body_rex("bypass", "bypass") + "\n" + body_rex("minimumTlsVersion", "tls") + "\n"
          + body_rex("supportsHttpsTrafficOnly", "https_only") + "\n"
          + '| rex field=body "(?i)\\"ipRules\\"\\s*:\\s*\\[(?<rules_raw>[^]]*)\\]"\n'
          + '| rex field=rules_raw max_match=0 "(?i)\\"value\\"\\s*:\\s*\\"(?<rules>[^\\"]+)\\""\n'
          + '| rex field=body "(?i)\\"resourceAccessRules\\"\\s*:\\s*\\[(?<rar>[^]]*\\{[^]]*)\\]"')
    add("ST-026", "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
        b.change(ACCOUNT_WRITE, OP_ACCOUNT_WRITE, nw,
                 '| eval pna=lower(pna), acl=lower(acl), bypass=lower(bypass), tls=lower(tls), https_only=lower(https_only), '
                 'broad=mvfilter(match(rules, "^0\\.0\\.0\\.0|/([0-9]|1[0-6])$")), rules=mvjoin(mvsort(rules), ","), '
                 'rar=if(isnotnull(rar), "added", null())\n'
                 "``` a weak value the write sets where it was not set before; an ARM PATCH carries only what changes, so\n"
                 "    a weak value with no earlier write in the look-back is reported too (\"not logged\") ```",
                 'mvappend(if(pna="enabled" AND coalesce(prev_pna, "")!="enabled", "public network access '
                 'enabled (was ".coalesce(prev_pna, "not logged").")", null()),\n'
                 '                   if(acl="allow" AND coalesce(prev_acl, "")!="allow", "firewall default '
                 'action Allow (was ".coalesce(prev_acl, "not logged").")", null()),\n'
                 '                   if(isnotnull(broad) AND coalesce(prev_rules, "")!=rules, "broad IP rule: ".mvjoin(broad, '
                 '", "), null()),\n'
                 '                   if(isnotnull(prev_bypass) AND bypass!=prev_bypass, "bypass ".prev_bypass." -> ".bypass, '
                 "null()),\n"
                 '                   if(isnotnull(rar), "resource instance rule added", null()),\n'
                 '                   if(isnotnull(prev_tls) AND tls<prev_tls, "minimum TLS ".prev_tls." -> ".tls, null()),\n'
                 '                   if(isnull(prev_tls) AND in(tls, "tls1_0", "tls1_1"), "minimum TLS ".tls." (previous value '
                 'not logged)", null()),\n'
                 '                   if(https_only="false" AND coalesce(prev_https_only, "")!="false", "HTTPS-only traffic '
                 'turned off", null()))',
                 extra="last(pna) as prev_pna last(acl) as prev_acl last(rules) as prev_rules last(bypass) as prev_bypass "
                       "last(tls) as prev_tls last(https_only) as prev_https_only"),
        LB, "Troubleshooting, IaC drift, onboarding. A template that restates a weak value on every deployment is "
        "reported once in the look-back (\"not logged\"); bypass changes need an earlier logged value.",
        "Restore the restriction; then look for data access from new public addresses within the hour.")
    add("ST-027", "T1562.008 Impair Defenses: Disable or Modify Cloud Logs; T1562.001 Impair Defenses: Disable or "
        "Modify Tools",
        b.activity("(diagnosticsettings OR defenderforstoragesettings OR advancedthreatprotectionsettings)",
                   '((match(op, "^microsoft\\.insights/diagnosticsettings/") AND isnotnull(account)) OR '
                   'match(op, "defenderforstoragesettings|advancedthreatprotectionsettings"))', LOOKBACK) + "\n"
        "``` each diagnostic setting against its own previous write (a service can have several settings) ```\n"
        '| rex field=body "(?i)\\"logs\\"\\s*:\\s*\\[(?<logs_raw>[^]]*)\\]"\n'
        '| rex field=logs_raw max_match=0 "(?<logs>\\{[^{}]*(?:\\{[^{}]*\\}[^{}]*)*\\})"\n'
        + body_rex("isEnabled", "defender_on") + "\n"
        '| eval setting=rid, defender=if(match(op, "defenderforstoragesettings|advancedthreatprotectionsettings"), 1, 0),\n'
        '       st_logs=mvfilter(match(logs, "(?i)\\"(category|categoryGroup)\\"\\s*:\\s*\\"(StorageRead|StorageWrite|'
        'StorageDelete|audit|allLogs)\\"")),\n'
        '       st_on=mvfilter(match(logs, "(?i)\\"(category|categoryGroup)\\"\\s*:\\s*\\"(StorageRead|StorageWrite|'
        'StorageDelete|audit|allLogs)\\"") AND match(logs, "(?i)\\"enabled\\"\\s*:\\s*true")),\n'
        "``` each storage category on its own (the audit and allLogs groups hold all three): turning StorageRead off\n"
        "    alone hides a bulk download ```\n"
        + "".join(f'       {v}=mvfilter(match(logs, "(?i)\\"(category|categoryGroup)\\"\\s*:\\s*\\"({c}|audit|allLogs)\\"") '
                  'AND match(logs, "(?i)\\"enabled\\"\\s*:\\s*true")),\n'
                  for v, c in (("on_r", "StorageRead"), ("on_w", "StorageWrite"), ("on_d", "StorageDelete"))) +
        '       exported=case(defender=1, null(), match(op, "/delete$"), 0, isnull(body), null(), isnotnull(st_on), 1, '
        "true(), 0),\n"
        '       lost=if(defender=1 OR isnull(body) OR match(op, "/delete$"), null(), '
        'trim(if(isnull(on_r), "StorageRead ", "").if(isnull(on_w), "StorageWrite ", "").if(isnull(on_d), '
        '"StorageDelete", "")))\n'
        + body_rex("workspaceId", "dest_ws") + "\n" + body_rex("eventHubAuthorizationRuleId", "dest_eh") + "\n"
        + body_rex("storageAccountId", "dest_sa") + "\n"
        '| eval dest=lower(coalesce(dest_ws, "")."|".coalesce(dest_eh, "")."|".coalesce(dest_sa, "")), '
        'dest=if(dest="||", null(), dest)\n'
        "| sort 0 _time\n"
        "| streamstats current=f last(exported) as prev_exported last(lost) as prev_lost last(dest) as prev_dest "
        "by setting\n"
        + b.window("_time") + "\n"
        '| eval change=case(defender=1 AND (match(op, "/delete$") OR lower(defender_on)="false"), "Defender for Storage '
        'turned off",\n'
        '                   defender=1, "Defender for Storage settings changed",\n'
        '                   match(op, "/delete$"), "diagnostic setting deleted",\n'
        '                   isnull(body), "diagnostic setting changed (request body not logged)",\n'
        '                   exported=0 AND prev_exported=1, "storage logs no longer exported by this setting",\n'
        '                   exported=0 AND isnotnull(st_logs) AND isnull(prev_exported), "storage log export turned off '
        'in this setting",\n'
        '                   lost!="" AND ((isnull(prev_lost) AND isnotnull(st_logs)) OR len(lost)>len(prev_lost)), '
        '"no longer exported: ".lost,\n'
        '                   isnotnull(prev_dest) AND dest!=prev_dest, "storage logs sent to another destination")\n'
        "| where isnotnull(change)\n"
        '| eval setting=replace(setting, "^.*/(diagnosticsettings|providers)/", "")\n'
        "| table _time caller principal ip account setting change outcome",
        LB, "A destination being replaced (a new workspace or event hub), cost reduction, policy remediation.",
        "Restore the setting: what the account did since is not logged there. The engine also reports an "
        "account that goes silent (st_silence).")
    add("ST-028", "T1098 Account Manipulation", b.grant_then_use(),
        f"hourly; 8-day look-back in the search",
        "Onboarding, PIM activation, Defender's malware scanner role (allow-list Microsoft.Security/dataScanners).",
        "Who granted the role, from where? A grant then immediate data access by a fresh principal is critical.")
    add("ST-030", "T1550 Use Alternate Authentication Material; T1528 Steal Application Access Token",
        f"(({st} (category=StorageRead OR category=StorageWrite OR category=StorageDelete) GetUserDelegationKey) OR "
        f"({st} category=Administrative generateuserdelegationkey)) earliest={LOOKBACK} latest=now\n"
        + b.fields() + "\n"
        '| where (op="getuserdelegationkey" AND outcome="ok") OR (op="microsoft.storage/storageaccounts/blobservices/'
        'generateuserdelegationkey/action" AND in(rt, "success", "succeeded"))\n'
        '| eval who=coalesce(principal, credential)\n'
        + b.new_for("who account", "values(op) as operations"),
        LB, "Applications that issue short-lived user delegation SAS (their first key in the look-back).",
        "Which SAS were signed with it? Requests with a user delegation SAS name its principal (skoid).")
    add("ST-031", "T1528 Steal Application Access Token",
        b.activity("(listaccountsas OR listservicesas)", 'match(op, "list(account|service)sas/action$")', "-65m@m")
        + "\n"
        + body_rex("signedPermission", "permissions") + "\n" + body_rex("signedExpiry", "expiry") + "\n"
        + body_rex("signedResourceTypes", "resource_types") + "\n"
        "| table _time caller principal ip account op permissions resource_types expiry outcome",
        fp="Tools that sign SAS through Azure Resource Manager.",
        inv="Long-lived SAS with write or delete permissions are the risk: who asked for it, and for how long?")
    add("ST-032", "T1136.003 Create Account: Cloud Account; T1098 Account Manipulation",
        f"(({st} category=Administrative (localusers OR {ACCOUNT_WRITE})) OR ({st} (category=StorageRead OR "
        f"category=StorageWrite OR category=StorageDelete) {AUTH_TERMS['localuser']})) earliest={LOOKBACK} latest=now\n"
        + b.fields() + "\n"
        '| eval src=if(category="Administrative", "act", "data"), body=if(src="act", '
        "coalesce('properties.requestbody', 'properties.responseBody'), null())\n"
        "| eventstats values(body) as body by corr op rid\n"
        f'| where (src="act" AND in(rt, "success", "succeeded") AND (match(op, "/localusers/") OR {OP_ACCOUNT_WRITE})) '
        'OR (src="data" AND auth="localuser")\n'
        "| eval body=mvindex(body, 0)\n"
        + body_rex("isSftpEnabled", "sftp") + "\n" + body_rex("isLocalUserEnabled", "lu") + "\n"
        '| eval sftp=lower(sftp), lu=lower(lu), local_user=coalesce(local_user, if(match(rid, "/localusers/"), '
        'replace(rid, "^.*/localusers/([^/]+).*$", "\\1"), null()))\n'
        "| sort 0 _time\n"
        "| streamstats current=f last(sftp) as prev_sftp last(lu) as prev_lu by account\n"
        '| eventstats min(eval(if(src="data", _time, null()))) as user_first by account local_user\n'
        + b.window("_time") + "\n"
        '| eval change=case(src="act" AND match(op, "/localusers/[^/]+/write$|/localusers/write$"), "local user ".local_user.'
        '" written",\n'
        '                   src="act" AND match(op, "/localusers/"), op." (".local_user.")",\n'
        '                   src="act" AND sftp="true" AND coalesce(prev_sftp, "")!="true", "SFTP enabled",\n'
        '                   src="act" AND lu="true" AND coalesce(prev_lu, "")!="true", "local users enabled",\n'
        '                   src="data" AND _time=user_first, "first request by local user ".local_user." in 30 days")\n'
        "| where isnotnull(change)\n"
        "| table _time caller ip account local_user change outcome",
        LB, "Business-to-business file-drop onboarding.",
        "Who created the local user, and who uses it from where? Local users bypass Entra ID (no conditional "
        "access, no sign-in logs).")
    add("ST-033", "T1078.004 Valid Accounts: Cloud Accounts; T1110 Brute Force",
        b.data("", "-80m@m") + "\n"
        "``` refusals: authorization (denied) and the firewall (network: AuthorizationFailure), per credential as the\n"
        "    engine counts them: probing many objects, then a success on another one, is the pattern too ```\n"
        '| eval refused=if(in(outcome, "denied", "network"), 1, 0), network=if(outcome="network", 1, 0),\n'
        '       target=coalesce(objkey, account."/".op)\n'
        "| sort 0 _time\n"
        f"| streamstats time_window={int(cfg.st_denied_window)}s sum(refused) as refused_before by credential\n"
        f'| eval got_in=if(outcome="ok" AND refused_before>={cfg.st_denied_min}, _time, null())\n'
        "| stats sum(refused) as refused sum(network) as network_refusals min(got_in) as success_after_refusals "
        "max(refused_before) as refused_before values(eval(if(refused=1, target, null()))) as refused_targets "
        "values(eval(if(isnotnull(got_in), target, null()))) as targets max(_time) as last values(ip) as src_ips by "
        "credential\n"
        f"| where isnotnull(success_after_refusals)  ``` entraprint st_denied_min={cfg.st_denied_min} within "
        f"st_denied_window={int(cfg.st_denied_window)} s ```\n"
        '| eval finding=if(network_refusals>0, "firewall refusals, then success", "refusals, then success")\n'
        + b.window("last") + "\n| convert ctime(success_after_refusals) ctime(last)",
        "hourly, last 80 minutes", "An application retrying while a new role assignment propagates; a client "
        "whose address was just added to the firewall.",
        "Was a role granted in between (ST-028)? Firewall refusals followed by a firewall change (ST-026) are "
        "the stronger sign.")
    add("ST-034", "T1078.004 Valid Accounts: Cloud Accounts; T1550 Use Alternate Authentication Material",
        b.data("", PRIOR) + "\n"
        "``` TUNE: reads 8 days of successful requests, reduced on the indexers to one row per credential, address and "
        "client; iplocation then runs on those rows. ASNs and Tor exits: add your lookup on ip (e.g. | lookup "
        "asn_lookup ip OUTPUT asn) and asn to the novelty below ```\n"
        f'| where outcome="ok" AND auth!="anonymous" AND NOT {PRIVATE}\n'
        '| eval client_family=coalesce(client_family, "-")\n'
        "| stats min(_time) as first max(_time) as last count as requests values(net) as net values(account) as accounts "
        "by credential ip client_family\n"
        "| iplocation ip\n"
        '| eval country=if(Country="" OR isnull(Country), null(), Country)\n'
        "| eventstats min(first) as cred_first by credential\n"
        "| eventstats min(first) as net_first by credential net\n"
        "| eventstats min(first) as net_any_first by net\n"
        "| eventstats min(first) as country_first by credential country\n"
        "| eventstats min(first) as client_first by credential client_family\n"
        "``` a credential known for a day before the last hour: a country, a network new to it and to every other "
        "credential (the engine's st_cred_new_network), or a client family, first seen in the last hour ```\n"
        f"| where last>=relative_time(now(), {RECENT}) AND cred_first<relative_time(now(), {RECENT})-86400\n"
        f'| eval since=relative_time(now(), {RECENT}),\n'
        '       new=mvappend(if(isnotnull(country) AND country_first>=since, "country ".country, null()),\n'
        '                    if(isnotnull(net) AND net_first>=since AND net_any_first>=since, "network ".net, null()),\n'
        '                    if(client_family!="-" AND client_first>=since, "client ".client_family, null()))\n'
        "| where isnotnull(new)\n"
        "| stats values(new) as new_for_credential min(eval(if(first>=since, first, null()))) as first max(last) as last "
        "sum(requests) as requests values(ip) as src_ips values(accounts) as storage_accounts by credential\n"
        "| convert ctime(first) ctime(last)",
        P8, "Travel, a new office or VPN egress, a workload moved to another region, a client library upgrade "
        "(a new client family).",
        "Is the credential expected there? A key or SAS used from a new country or network is the leak pattern: "
        "rotate the key (account keys) or revoke the SAS.")
    add("ST-035", "T1530 Data from Cloud Storage",
        b.activity("failover", 'match(op, "^microsoft\\.storage/storageaccounts/failover/action$")', "-65m@m") + "\n"
        "| table _time caller principal ip account outcome",
        fp="Disaster-recovery tests.", inv="Was the failover planned? Reads of the secondary endpoint follow it.")
    add("ST-040", "T1499 Endpoint Denial of Service",
        b.data("", "-65m@m") + "\n"
        '| eval throttled=if(outcome="throttled", 1, 0), slot=floor(_time/900)\n'
        "| eventstats count as account_requests sum(throttled) as account_throttled by account slot\n"
        "| stats count as requests sum(throttled) as throttled max(account_requests) as account_requests "
        "max(account_throttled) as account_throttled values(ip) as src_ips by credential account slot\n"
        "| eval caller_pct=round(100*requests/account_requests, 1), throttled_pct=round(100*account_throttled/"
        "account_requests, 1)\n"
        f"| where account_throttled>={cfg.st_throttle_min} AND throttled_pct>=5 AND caller_pct>=50  ``` entraprint "
        f"st_throttle_min={cfg.st_throttle_min}; 5% of an account's requests throttled in 15 min, one caller half of them ```\n"
        "| eval slot=strftime(slot*900, \"%F %T\")",
        fp="Batch jobs without back-off, load tests.",
        inv="One caller dominating an account while it is throttled: whose credential, and is it expected?")
    return out
