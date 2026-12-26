"""Azure Storage: the integration review's fixes (bucket widening, change-based configuration signals, mass
deletion of containers, logging, listKeys links, copies out, encryption by copy, lifecycle rules, internal
callers, old baselines, Defender context, ATT&CK alignment, catalogue ids, Storage-only Threat IPs)."""
from __future__ import annotations

import json
import re
import tracemalloc

from entraprint.config import Config
from entraprint.engine import Records, build_baseline, detect
from entraprint.enrich import Context, finish
from test_storage import DAY, SCHEMA, SAMPLES, T0, _blocks, _detect, _r, _ts

OA = lambda oid, upn="eve@contoso.com": {"type": "OAuth", "requester": {  # noqa: E731
    "objectId": oid, "upn": upn, "appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46"}}
KEY = {"type": "AccountKey", "tokenHash": "key1(AAAA1111BBBB2222)"}
SP = "bbbb0000-1111-2222-3333-444455556666"
RID = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/"


def _act(t, op, rid, body=None, resp=None, oid=SP, upn=None, ip="20.1.2.3", n=0, rt="Success"):
    props = {"eventCategory": "Administrative", "statusCode": "OK"}
    if body is not None:
        props["requestbody"] = json.dumps(body)
    if resp is not None:
        props["responseBody"] = json.dumps(resp)
    claims = {"http://schemas.microsoft.com/identity/claims/objectidentifier": oid,
              "appid": "11112222-0000-0000-0000-000000000099"}
    if upn:
        claims["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"] = upn
    return {"time": _ts(t), "resourceId": rid, "operationName": op, "category": "Administrative", "resultType": rt,
            "callerIpAddress": ip, "correlationId": f"{op[-12:]}-{t}-{n}", "identity": {"claims": claims},
            "properties": props}


def _app(t0, n=30, ident=KEY, ip="198.51.100.7:1"):
    return [_r(t0 + i * 60, obj=f"o{i % 20}", ident=ident, ip=ip) for i in range(n)]


def _full(base, live):
    """_detect, then the enrich steps (the run-level blocks)."""
    state, aggs, rep, out = _detect(base, live)
    r = Records(st=state.cfg)
    r.prime(state)
    r.add(live)
    aggs = r.aggs(state.cfg, state=state)
    rep = finish(detect(aggs, state, detail=True),
                 Context(state.cfg, state, aggs, r.signins, r.audits, kv=r.kv, kv_stats=r.kv_stats, st=r.st))
    return rep, out


def _sigs(out, who):
    return [s for k, v in out.items() if k.startswith(who) for _, s in v]


# ------------------------------------------------------------------ the bucket cap: widen, never first-come drop

def _always_on(callers, days, step, cap):
    cfg = Config()
    cfg.st_max_buckets = cap
    recs = [_r(T0 + t, obj=f"d/{(t // step) % 400}", ip=f"198.51.100.{c % 200}:1",
               ident=OA(f"{c:08x}-0000-0000-0000-000000000000", f"u{c}@contoso.com"))
            for t in range(0, int(days * DAY), step) for c in range(callers)]
    return cfg, recs


def test_bucket_cap_widens_always_on_callers_in_any_order():
    """300 callers active all day with a cap far below their 43,200 five-minute buckets: nothing is dropped, the
    whole day is kept, the busiest callers get wider buckets and the aggregate is the same in either order; a
    bursty attacker in the same run keeps 5-minute buckets and its bulk read."""
    cfg, recs = _always_on(300, 1, 600, 4000)
    me = OA("aaaaaaaa-0000-0000-0000-00000000beef", "mallory@contoso.com")
    burst = [_r(T0 + 40_000 + i, cont="hr", obj=f"p{i}.pdf", ident=me, ip="203.0.113.5:1") for i in range(400)]
    outs = []
    for rs in (recs + burst, list(reversed(recs + burst))):
        r = Records(st=cfg)
        r.add(rs)
        aggs = r.aggs(cfg)
        assert not r.st.stats.get("st_dropped_buckets") and r.st.requests == len(rs)
        assert len(r.st.buckets) <= cfg.st_max_buckets and r.st.stats["st_widened_callers"] >= 300
        assert max(a.end for a in aggs) >= T0 + DAY - 601            # the end of the day is analysed
        assert sum(a.st["requests"] for a in aggs) == len(rs)
        m, = [a for a in aggs if "mallory" in a.entity]
        assert m.st["read_burst"] == 400 and r.st.levels.get(f"o:{me['requester']['objectId']}", 0) == 0
        outs.append(sorted((a.entity, a.start, json.dumps(a.st, sort_keys=True, default=str)) for a in aggs))
    assert outs[0] == outs[1]


def test_bucket_cap_over_a_30_day_baseline():
    """A 30-day baseline of 100 always-on callers within a 4,000 bucket cap: every request is learnt."""
    cfg, recs = _always_on(100, 30, 3600, 4000)
    r = Records(st=cfg)
    r.add(recs)
    aggs = r.aggs(cfg)
    assert not r.st.stats.get("st_dropped_buckets") and r.st.requests == len(recs) == 72_000
    assert len(r.st.buckets) <= 4000 and sum(a.st["requests"] for a in aggs) == len(recs)
    state = build_baseline(aggs, cfg)
    assert len(state.profiles.st.identities) == 100


def test_bounded_memory_at_the_bucket_cap():
    """Thousands of distinct callers fill st_max_buckets (each its own bucket: nothing to widen): the rest is
    counted, and the run, its sessions and detection stay within a fixed cost per bucket (README, "Bounded
    memory": about 6 KB folded, about 16 KB with the sessions, about 60 KB through detection)."""
    cap = 1500
    cfg = Config()
    cfg.st_max_buckets = cap
    b = Records(st=cfg)
    b.add([x for d in range(5) for x in _app(T0 + d * DAY, 40)])
    state = build_baseline(b.aggs(cfg), cfg)
    tracemalloc.start()
    r = Records(st=state.cfg)
    r.prime(state)
    r.add(_r(T0 + 7 * DAY + i * 0.5, acct=f"acct{i % 3000 % 50}", obj=f"o{i}",
             ident=OA(f"{i % 3000:08x}-0000-0000-0000-000000000000", f"u{i % 3000}@contoso.com"),
             ip=f"2001:db8:{i % 3000:x}::1" if i % 2 else f"203.0.{i % 3000 // 250}.{i % 250}:1") for i in range(9000))
    _, after_add = tracemalloc.get_traced_memory()
    aggs = r.aggs(state.cfg, state=state)
    _, after_aggs = tracemalloc.get_traced_memory()
    detect(aggs, state, detail=True)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(r.st.buckets) == cap and r.st.stats["st_dropped_buckets"] == 9000 - cap * 3
    assert after_add < 10_000 * cap, after_add
    assert after_aggs < 24_000 * cap, after_aggs
    assert peak < 90_000 * cap, peak


# ------------------------------------------------------------------ old baselines keep the critical paces

def test_old_baseline_keeps_the_starting_thresholds_of_critical_paces(tmp_path):
    """A baseline without Storage history suppresses novelty but not the catalogue's critical paces: a SAS
    deleting 150 blobs in 5 minutes is st_delete_burst (capped at severity 2), not lost under doubled
    thresholds."""
    from test_storage import _run
    sas = {"type": "SAS", "tokenHash": "key1(1234ABCD),SasSignature(99)"}
    live = [_r(T0 + 12 * DAY + i * 2, op="DeleteBlob", cont="prod", obj=f"f{i}", ident=sas, ip="203.0.113.9:1")
            for i in range(150)]
    base = [x for d in range(10) for x in _app(T0 + d * DAY)]
    _, _, rep = _run(base, live, old_state=True, tmp=tmp_path)
    r, = [x for x in rep["results"] if x["entity"].startswith("stcred:stprodaudit01:sas:")]
    sig = {s["kind"]: s["severity"] for s in r["signals"]}
    assert sig.get("st_delete_burst") == 2, sig
    assert not set(sig) & {"st_cred_new_network", "st_new_account"}


# ------------------------------------------------------------------ Microsoft internal callers

def test_object_replication_sample_is_internal():
    """The schema's own object replication record (OAuth with no requester, a public Azure address, 10.9): counted
    per account, never a session; the same user agent with a key, a SAS or a named principal is judged."""
    from entraprint.parser import record_to_st
    from entraprint.storage import StRun, internal
    rec, = [x for x in _blocks(SCHEMA) if "ObjectReplication" in json.dumps(x) and x.get("category") == "StorageRead"]
    ev = record_to_st(rec, {})
    assert ev.auth == "oauth" and not (ev.oid or ev.upn or ev.appid) and not ev.delegated
    assert internal(ev, Config().st_internal_agents)
    run = StRun(Config())
    run.add_record(rec, "storage")
    assert run.requests == 0 and run.stats["st_internal"] == 1 and run.accounts[ev.account]["internal"] == 1
    for ident in (KEY, {"type": "SAS"}, OA("aaaaaaaa-0000-0000-0000-000000000009")):
        x = dict(rec, identity=ident, correlationId="other-" + json.dumps(ident))
        assert not internal(record_to_st(x, {}), Config().st_internal_agents), ident


# ------------------------------------------------------------------ private networks

def test_network_of_a_private_address_and_the_sas_spread():
    from entraprint.storage import network, public_networks
    assert network("10.1.2.3") == "10.1.2.0/24" and network("fe80::1") == "fe80::/48"   # the docstring says so
    assert public_networks(["10.1.2.0/24", "fe80::/48", "203.0.113.0/24", ""]) == ["203.0.113.0/24"]
    sas = {"type": "SAS", "tokenHash": "key1(AAAA1111),SasSignature(BBBB)"}
    live = [_r(T0 + 12 * DAY + i, obj=f"o{i}", ident=sas, ip=f"10.{i % 5}.1.9:1") for i in range(50)]
    base = [x for d in range(10) for x in _app(T0 + d * DAY, ident=sas)]
    _, _, _, out = _detect(base, live)
    assert not any("st_cred_spread" in s for s in _sigs(out, "stcred:")), out


# ------------------------------------------------------------------ configuration changes: a change, not a state

FULL = {"properties": {"allowBlobPublicAccess": True, "allowSharedKeyAccess": True, "publicNetworkAccess": "Enabled",
                       "networkAcls": {"defaultAction": "Allow", "ipRules": []}, "minimumTlsVersion": "TLS1_2"}}
CLOSED = {"properties": {"allowBlobPublicAccess": False, "allowSharedKeyAccess": False, "publicNetworkAccess": "Disabled",
                         "networkAcls": {"defaultAction": "Deny", "ipRules": []}, "minimumTlsVersion": "TLS1_2"}}
AW = "MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE"


def test_reapplied_template_is_not_a_change_and_a_flip_is():
    base = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)] + \
        [_act(T0 + d * DAY + 3 * 3600, AW, RID + "stprodaudit01", FULL, n=d) for d in range(10)]
    t0 = T0 + 12 * DAY
    # the same template again, and a tags-only write whose Success record carries the full state
    for live in (_app(t0 + 9 * 3600) + [_act(t0 + 3 * 3600, AW, RID + "stprodaudit01", FULL, n=99)],
                 _app(t0 + 9 * 3600) + [_act(t0 + 3 * 3600, AW, RID + "stprodaudit01", resp={"tags": {"x": "y"}, **FULL},
                                             n=98)]):
        rep, out = _full(base, live)
        assert not any(k.startswith("st_") for s in _sigs(out, "kvcaller:") for k in s), out
        assert not [f for f in rep["blocks"]["storage"]["findings"] if f["kind"] in
                    ("st_public_access", "st_shared_key_enabled")]
    # an account the baseline saw closed, opened in the run: a change
    base2 = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)] + \
        [_act(T0 + d * DAY + 3 * 3600, AW, RID + "stprodaudit01", CLOSED, n=d) for d in range(10)]
    _, _, _, out = _detect(base2, _app(t0 + 9 * 3600) + [_act(t0 + 3 * 3600, AW, RID + "stprodaudit01", FULL, n=97)])
    s, = _sigs(out, "kvcaller:")
    assert s.get("st_public_access") == 2 and s.get("st_shared_key_enabled") == 2 and s.get("st_network_weakened") == 2
    # a first write nobody saw before: weak values are at most high; the state alone (responseBody) at most 1
    base3 = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)]
    _, _, _, out = _detect(base3, _app(t0 + 9 * 3600) + [_act(t0 + 3 * 3600, AW, RID + "stprodaudit01", FULL, n=96)])
    s, = _sigs(out, "kvcaller:")
    assert s.get("st_public_access") == 2 and max(s.values()) <= 2
    _, _, _, out = _detect(base3, _app(t0 + 9 * 3600) + [_act(t0 + 3 * 3600, AW, RID + "stprodaudit01", resp=FULL, n=95)])
    s, = _sigs(out, "kvcaller:")
    assert s and max(s.values()) == 1, s


def test_public_and_iac_allow_lists():
    from entraprint.storage import _change_signals, StStore

    class A:
        entity, display = "sp:deploy", "github-deploy"
        st = {"changes": [{"kind": "account_write", "detail": ["allowBlobPublicAccess=true", "allowSharedKeyAccess=true"],
                           "account": "stweb01", "container": "", "scope": "account", "sub": "", "rg": "",
                           "outcome": "ok", "prev": {"allowBlobPublicAccess": "false", "allowSharedKeyAccess": "false"},
                           "target": "", "target_entity": "", "ip": ""}]}
    cfg = Config()
    got = {s[1]: s[2] for s in _change_signals(A, None, StStore(), cfg, True)}
    assert got == {"st_public_access": 2, "st_shared_key_enabled": 2}
    cfg.st_public_accounts = ["stweb*"]
    assert {s[1]: s[2] for s in _change_signals(A, None, StStore(), cfg, True)}["st_public_access"] == 1
    cfg.st_iac_callers = ["github-*"]
    assert all(s[2] == 1 for s in _change_signals(A, None, StStore(), cfg, True))


def test_protection_removed_one_is_high_two_or_a_deletion_after_it_critical():
    sw = "MICROSOFT.STORAGE/STORAGEACCOUNTS/BLOBSERVICES/WRITE"
    on = {"properties": {"deleteRetentionPolicy": {"enabled": True}, "isVersioningEnabled": True}}
    base = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)] + \
        [_act(T0 + d * DAY + 3 * 3600, sw, RID + "stprodaudit01/blobServices/default", on, n=d) for d in range(10)]
    t0 = T0 + 12 * DAY
    one = {"properties": {"deleteRetentionPolicy": {"enabled": False}}}
    _, _, _, out = _detect(base, [_act(t0, sw, RID + "stprodaudit01/blobServices/default", one, n=90)])
    assert _sigs(out, "kvcaller:")[0]["st_protection_removed"] == 2
    lock = _act(t0 + 60, "MICROSOFT.AUTHORIZATION/LOCKS/DELETE", RID + "stprodaudit01/providers/Microsoft.Authorization/locks/l",
                n=91)
    _, _, _, out = _detect(base, [_act(t0, sw, RID + "stprodaudit01/blobServices/default", one, n=90), lock])
    assert _sigs(out, "kvcaller:")[0]["st_protection_removed"] == 3


# ------------------------------------------------------------------ mass deletion of containers

def test_deleting_whole_containers_is_mass_deletion_for_a_routine_deleter():
    me = OA("aaaaaaaa-0000-0000-0000-000000000002", "ops@contoso.com")
    ip = "198.51.100.7:1"
    base = [_r(T0 + d * DAY + 9 * 3600 + i * 60, obj=f"t{d}/o{i}", cont="tmp", ident=me, ip=ip)
            for d in range(10) for i in range(20)]
    base += [_r(T0 + d * DAY + 10 * 3600 + i * 60, op="DeleteBlob", obj=f"t{d}/o{i}", cont="tmp", ident=me, ip=ip)
             for d in range(10) for i in range(2)]
    t0 = T0 + 12 * DAY + 9 * 3600
    whole = [_r(t0 + i * 30, op="DeleteContainer", obj=None, cont=f"prod{i}", ident=me, ip=ip) for i in range(6)]
    spread = [_r(t0 + i * 3, op="DeleteBlob", obj=f"f{i}", cont=f"prod{i % 5}", ident=me, ip=ip) for i in range(90)]
    two = [_r(t0 + i * 30, op="DeleteContainer", obj=None, cont=f"prod{i}", ident=me, ip=ip) for i in range(2)]
    for live, sev in ((whole, 3), (spread, 3), (two, 2)):
        _, aggs, _, out = _detect(base, live)
        s, = _sigs(out, "ops@")
        assert s.get("st_delete_burst") == sev, (len(live), s)
    a, = [x for x in aggs if x.st]
    assert a.st["container_deletes"] == ["stprodaudit01/prod0", "stprodaudit01/prod1"]


# ------------------------------------------------------------------ logging

def _diag(t, logs, n=0, ws="ws-sec"):
    rid = RID + "stprodaudit01/blobServices/default/providers/microsoft.insights/diagnosticSettings/toEH"
    body = {"properties": {"workspaceId": f"/subscriptions/1/resourceGroups/rg/providers/Microsoft.OperationalInsights/"
                                          f"workspaces/{ws}", "logs": logs}}
    return _act(t, "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE", rid, body, oid="aaaa0000-1111-2222-3333-444455556666",
                upn="mallory@contoso.com", n=n)


ALL = [{"category": c, "enabled": True} for c in ("StorageRead", "StorageWrite", "StorageDelete")]


def test_logging_a_category_off_or_elsewhere():
    base = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)]
    t0 = T0 + 12 * DAY
    cases = (
        ([{"category": "StorageRead", "enabled": False}] + ALL[1:], 3),          # reads hidden before a download
        (ALL[:2] + [{"category": "StorageDelete", "enabled": False}], 2),
        ([{"category": c["category"], "enabled": False} for c in ALL], 3),
        ([{"categoryGroup": "audit", "enabled": True}], None),                     # the group holds all three
    )
    for logs, sev in cases:
        rep, out = _full(base, _app(t0 + 9 * 3600) + [_diag(t0 + 8 * 3600, logs)])
        s = _sigs(out, "mallory")[0]
        assert s.get("st_logging_disabled") == sev, (logs, s)
        f = [x for x in rep["blocks"]["storage"]["findings"] if x["kind"] == "st_logging_disabled"]
        assert [x["severity"] for x in f] == ([sev] if sev else []), f
    # the same setting re-applied: nothing; the logs sent to another workspace: high
    base2 = base + [_diag(T0 + d * DAY + 8 * 3600, ALL, n=d) for d in range(10)]
    _, _, _, out = _detect(base2, _app(t0 + 9 * 3600) + [_diag(t0 + 8 * 3600, ALL, n=50)])
    assert "st_logging_disabled" not in _sigs(out, "mallory")[0]
    _, _, _, out = _detect(base2, _app(t0 + 9 * 3600) + [_diag(t0 + 8 * 3600, ALL, n=51, ws="ws-attacker")])
    assert _sigs(out, "mallory")[0].get("st_logging_disabled") == 2


# ------------------------------------------------------------------ listKeys then use (ST-002)

def _listkeys(t, ip="203.0.113.25"):
    return _act(t, "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", RID + "stprodaudit01", ip=ip,
                oid="aaaa0000-1111-2222-3333-444455556666", upn="analyst01@contoso.example", n=int(t))


def test_listkeys_then_use_from_the_listers_address_and_by_a_sas():
    ua = "azsdk-net-Storage.Blobs/12.19.1"
    app = lambda t0: [_r(t0 + i * 60, obj=f"o{i % 20}", ident=KEY, ip="198.51.100.7:1", ua=ua) for i in range(60)]  # noqa
    base = [x for d in range(10) for x in app(T0 + d * DAY + 9 * 3600)]
    t0 = T0 + 12 * DAY + 9 * 3600
    # the admin lists the keys and opens Storage Explorer with the key on the same workstation: not ST-002
    same = app(t0) + [_listkeys(t0 + 600)] + [_r(t0 + 700 + i * 5, obj=f"o{i}", ident=KEY, ip="203.0.113.25:1",
                                                 ua="Microsoft Azure Storage Explorer, 1.33.0") for i in range(5)]
    _, _, _, out = _detect(base, same)
    assert not any("st_key_listed_then_used" in s for s in _sigs(out, ""))
    # a SAS signed with the listed key, from a new address: linked on both sessions
    sas = {"type": "SAS", "tokenHash": "key1(AAAA1111BBBB2222),SasSignature(EEEE1234)"}
    att = app(t0) + [_listkeys(t0 + 600)] + [_r(t0 + 900 + i * 2, obj=f"sec/o{i}", cont="sec", ident=sas,
                                                ip="192.0.2.66:1", ua="AzCopy/10.26.0") for i in range(40)]
    _, _, rep, out = _detect(base, att)
    assert _sigs(out, "stcred:stprodaudit01:sas:aaaa1111")[0].get("st_key_listed_then_used") == 3
    assert _sigs(out, "analyst01")[0].get("st_key_listed_then_used") == 3


# ------------------------------------------------------------------ copies out without a destination (ST-016)

def test_copy_source_without_destination_counts_as_reads_and_a_copy_out():
    me = OA("aaaaaaaa-0000-0000-0000-000000000004", "dev@contoso.com")
    base = [_r(T0 + d * DAY + 9 * 3600 + i * 60, obj=f"o{i}", ident=me, ip="198.51.100.7:1")
            for d in range(10) for i in range(20)]
    t0 = T0 + 12 * DAY + 9 * 3600
    live = [_r(t0 + i, op="CopyBlobSource", obj=f"sec/o{i}", cont="sec", ident=me, ip="198.51.100.7:1")
            for i in range(120)]
    _, aggs, _, out = _detect(base, live)
    s = _sigs(out, "dev@")[0]
    assert s.get("st_copy_external") == 2, s
    a, = [x for x in aggs if x.st]
    assert a.st["objects_read"] == 120 and a.st["copy_unknown_burst"] == 120


# ------------------------------------------------------------------ encryption by copy, mass tiering (ST-023)

def test_read_rename_delete_and_mass_tiering():
    me = OA("aaaaaaaa-0000-0000-0000-000000000003", "etl@contoso.com")
    ip = "198.51.100.7:1"
    base = [_r(T0 + d * DAY + 9 * 3600 + i * 20, obj=f"in/o{i}", cont="data", ident=me, ip=ip)
            for d in range(10) for i in range(40)]
    base += [_r(T0 + d * DAY + 9 * 3600 + i * 20 + 5, op="PutBlob", obj=f"out/d{d}o{i}", cont="data", ident=me, ip=ip)
             for d in range(10) for i in range(40)]
    t0 = T0 + 12 * DAY + 9 * 3600
    ren = []
    for i in range(95):
        d = f"doc{i}.docx"
        ren += [_r(t0 + i * 5, obj=d, cont="finance", ident=me, ip=ip),
                _r(t0 + i * 5 + 1, op="PutBlob", obj=d + ".locked", cont="finance", ident=me, ip=ip),
                _r(t0 + i * 5 + 2, op="DeleteBlob", obj=d, cont="finance", ident=me, ip=ip)]
    _, aggs, _, out = _detect(base, ren)
    s = _sigs(out, "etl@")[0]
    assert s.get("st_overwrite_burst") == 3 and "st_delete_burst" not in s, s
    a, = [x for x in aggs if x.st]
    assert a.st["rename_burst"] == 95 and a.st["rewrite_burst"] == 0
    tier = [_r(t0 + i, op="SetBlobTier", obj=f"doc{i}", cont="finance", ident=me, ip=ip) for i in range(500)]
    _, _, _, out = _detect(base, tier)
    assert _sigs(out, "etl@")[0].get("st_overwrite_burst") == 2


# ------------------------------------------------------------------ lifecycle rules (ST-021)

def _lc(t, rules, n):
    return _act(t, "MICROSOFT.STORAGE/STORAGEACCOUNTS/MANAGEMENTPOLICIES/WRITE",
                RID + "stprodaudit01/managementPolicies/default", {"properties": {"policy": {"rules": rules}}}, n=n)


def _rule(actions, prefix=None):
    f = {"blobTypes": ["blockBlob"], **({"prefixMatch": prefix} if prefix else {})}
    return {"name": "r", "enabled": True, "type": "Lifecycle", "definition": {"filters": f, "actions": actions}}


def test_lifecycle_rules_by_scope_and_routine():
    routine = [_rule({"baseBlob": {"delete": {"daysAfterModificationGreaterThan": 1}}}, ["ci-tmp/"]),
               _rule({"snapshot": {"delete": {"daysAfterCreationGreaterThan": 0}}})]
    base = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)] + \
        [_lc(T0 + d * DAY + 3600, routine, d) for d in range(10)]
    t0 = T0 + 12 * DAY
    for rules, sev in ((routine, None),                                                              # re-applied
                       ([_rule({"baseBlob": {"delete": {"daysAfterModificationGreaterThan": 2}}})], 2),  # account-wide
                       ([_rule({"baseBlob": {"delete": {"daysAfterModificationGreaterThan": 1}}})], 3),
                       (routine + [_rule({"version": {"delete": {"daysAfterCreationGreaterThan": 3}}})], 1)):
        _, _, _, out = _detect(base, _app(t0 + 9 * 3600) + [_lc(t0 + 3600, rules, 99)])
        assert _sigs(out, "kvcaller:")[0].get("st_lifecycle_delete") == sev, (rules, _sigs(out, "kvcaller:"))
    # a caller that never wrote a lifecycle policy: high, whatever the days
    other = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)]
    _, _, _, out = _detect(other, _app(t0 + 9 * 3600) + [_lc(t0 + 3600, routine, 98)])
    assert _sigs(out, "kvcaller:")[0].get("st_lifecycle_delete") == 2


# ------------------------------------------------------------------ the 24 h spread of one key (ST-004)

def test_key_spread_over_24_hours_across_sessions():
    base = [x for d in range(10) for x in _app(T0 + d * DAY + 9 * 3600)]
    t0 = T0 + 12 * DAY
    live = [_r(t0 + b * 3 * 3600 + i * 6, obj=f"o{i}", ident=KEY, ip=f"203.0.{b}.{i}:1")
            for b in range(6) for i in range(10)]
    _, _, _, out = _detect(base, live)
    assert any(s.get("st_cred_spread") == 3 for s in _sigs(out, "stcred:")), out


# ------------------------------------------------------------------ Defender context

def test_malware_scan_failures_are_context_not_findings():
    from entraprint.parser import record_to_st_context

    def scan(res, n):
        return {"id": f"evt-{n}", "eventType": "Microsoft.Security.MalwareScanningResult", "eventTime": "2026-12-26T10:00:00Z",
                "topic": RID + "stprodaudit01", "data": {"blobUri": f"https://stprodaudit01.blob.core.windows.net/up/f{n}.zip",
                                                         "scanResultType": res, "scanFinishedTimeUtc": "2026-12-26T10:00:00Z"}}
    stats: dict = {}
    assert record_to_st_context(scan("No threats found", 0), stats) is None
    err = record_to_st_context(scan("Error", 1), stats)
    assert err is not None and stats["context_malware_scan_failed"] == 1 and err.severity == ""
    cfg = Config()
    r = Records(st=cfg)
    r.add(_app(T0, 5) + [scan("Error", 2), scan("Not Scanned", 3), scan("Malicious", 4)])
    aggs = r.aggs(cfg)
    rep = finish(detect(aggs, build_baseline(aggs, cfg), detail=True),
                 Context(cfg, build_baseline(aggs, cfg), aggs, r.signins, r.audits, kv=r.kv, kv_stats=r.kv_stats, st=r.st))
    b = rep["blocks"]["storage"]
    mal = [f for f in b["findings"] if f["kind"] == "st_malware"]
    assert len(mal) == 1 and "Malicious" in mal[0]["text"] and mal[0]["severity"] == 3 and mal[0]["context"]
    assert len(b["malware"]) == 3   # the failures stay as context rows


# ------------------------------------------------------------------ ATT&CK and catalogue ids

def test_signal_techniques_are_their_rows_techniques():
    """Each Storage signal's techniques (analyst) are among the ATT&CK techniques of its catalogue rows (the
    Splunk searches' headers, from the catalogue's ATT&CK column); a sub-technique of a listed one counts."""
    from entraprint.analyst import _TECHNIQUES, _TECHNIQUES_MORE
    from entraprint.catalogue import ST_SIGNAL_IDS
    from entraprint.spl_st import build_st
    rows = {r[0]: r[2] for r in build_st(Config(), "`st`", "`b`")}
    bad = []
    for kind, ids in ST_SIGNAL_IDS.items():
        if kind in ("st_silence", "st_malware"):
            continue
        listed = set(re.findall(r"T\d{4}(?:\.\d{3})?", " ".join(rows.get(i, "") for i in ids)))
        if not listed:
            continue
        for t in (_TECHNIQUES[kind], *_TECHNIQUES_MORE.get(kind, ())):
            tid = t.split()[0]
            if tid not in listed and tid.split(".")[0] not in listed:
                bad.append((kind, tid, sorted(listed)))
    assert not bad, bad


def test_new_network_is_not_listed_then_used():
    """The user's sample records (a SAS and an account key, no listKeys in the run) from addresses new for their
    credentials: their sessions' catalogue and the coverage never count ST-002; the key's never ST-006."""
    recs = _blocks(SAMPLES)
    ua = "Azure-Storage/12.24.0"
    base = [_r(T0 + d * DAY + 9 * 3600 + i * 60, obj=f"o{i}", ident=ident, ip="192.0.2.10:1", ua=ua)
            for d in range(10) for i in range(20) for ident in ({"type": "SAS"}, {"type": "AccountKey"})]
    cfg = Config()
    b = Records(st=cfg)
    b.add(base)
    state = build_baseline(b.aggs(cfg), cfg)
    r = Records(st=state.cfg)
    r.prime(state)
    r.add(recs)
    aggs = r.aggs(state.cfg, state=state)
    rep = finish(detect(aggs, state, detail=True),
                 Context(state.cfg, state, aggs, r.signins, r.audits, kv=r.kv, kv_stats=r.kv_stats, st=r.st))
    cats = {}
    for x in rep["results"]:
        for s in x["signals"]:
            if s["kind"] == "st_cred_new_network":
                cats[x["entity"].split(":")[2]] = set(s.get("catalogue") or ())
    assert set(cats) == {"sas", "accountkey"}, cats
    assert "ST-002" not in cats["sas"] | cats["accountkey"] and "ST-006" not in cats["accountkey"]
    assert "ST-006" in cats["sas"]
    cov = {c["id"]: c["hits"] for c in rep["blocks"]["storage"]["coverage"]}
    assert cov["ST-002"] == 0 and cov["ST-006"] == 1 and cov["ST-034"] == 2


def test_signal_text_uses_labels_and_plurals():
    sas = {"type": "SAS", "tokenHash": "key1(AAAA1111),SasSignature(BBBB2222CCCC)"}
    base = [_r(T0 + d * DAY + 9 * 3600 + i * 30, obj=f"r{i}", ident=sas, ip="198.51.100.7:1")
            for d in range(10) for i in range(20)]
    t0 = T0 + 12 * DAY + 3 * 3600
    _, _, rep, _ = _detect(base, [_r(t0 + i * 2, obj=f"hr/p{i}.pdf", cont="hr", size=1_000_000, ip="203.0.113.200:1",
                                     ident=sas) for i in range(250)])
    texts = [s["text"] for x in rep["results"] for s in x["signals"] if s["kind"].startswith("st_")]
    assert any(t.startswith("Storage SAS from a network new") for t in texts), texts
    assert any("1 container within" in t for t in texts) and not any("1 containers" in t for t in texts), texts


# ------------------------------------------------------------------ Threat IPs of a Storage-only run

def test_threat_ips_of_a_storage_only_run_list_the_storage_callers():
    cfg = Config()
    r = Records(st=cfg)
    r.add(_blocks(SAMPLES))
    aggs = r.aggs(cfg)
    state = build_baseline(aggs, cfg)
    rep = finish(detect(aggs, state, detail=True),
                 Context(cfg, state, aggs, r.signins, r.audits, kv=r.kv, kv_stats=r.kv_stats, st=r.st))
    ips = rep["blocks"]["ips"]
    assert not ips["available"] and ips["storage"]["ips"] == 2
    assert {e["ip"] for e in ips["storage"]["st_only"]} == {"198.51.100.42", "203.0.113.25"}
