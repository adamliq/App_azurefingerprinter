"""Azure Storage: parsing, credential callers, sessions, signals, baseline, invariance, the run-level block."""
from __future__ import annotations

import json
import re
import time
import tracemalloc
from pathlib import Path

import pytest

from entraprint.config import Config
from entraprint.engine import Records, State, build_baseline, detect
from entraprint.enrich import Context, finish
from entraprint.parser import iter_records, record_to_st, record_to_st_change, record_to_st_context, st_category
from entraprint.storage import NO_HISTORY_NOTE, StRun, StStore, caller_key, op_class, op_classes_table
from entraprint.synth import generate
from entraprint.synth_st import ST_ATTACKS

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "docs" / "Azure-Storage-EventHub-Samples.md"
SCHEMA = ROOT / "docs" / "Azure-Storage-EventHub-Schema.md"
RID = ("/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-storage-prod/providers/"
       "Microsoft.Storage/storageAccounts/stprodaudit01/blobServices/default")


def _blocks(path: Path) -> list[dict]:
    out = []
    for b in re.findall(r"```json\n(.*?)```", path.read_text(), re.S):
        try:
            rec = json.loads(b)
        except ValueError:
            continue
        recs = rec["records"] if isinstance(rec, dict) and "records" in rec else rec if isinstance(rec, list) else [rec]
        out.extend(r for r in recs if isinstance(r, dict))
    return out


def _req(op="GetBlob", t="2026-12-26T10:15:23.1234567Z", ip="198.51.100.42:53124", identity=None, status=200,
         key="/stprodaudit01/reports/monthly-summary.csv", corr=None, statusText=None, **props):
    p = {"accountName": "stprodaudit01", "serviceType": "blob", "objectKey": key, "responseBodySize": 1024,
         "userAgentHeader": "Azure-Storage/12.24.0",
         "url": f"https://stprodaudit01.blob.core.windows.net{key.split('stprodaudit01', 1)[-1]}?sv=2023&sig=SECRET"}
    p.update(props)
    cat = {"read": "StorageRead", "list": "StorageRead", "meta": "StorageRead", "delete": "StorageDelete"}.get(
        op_class(op), "StorageWrite")
    return {"time": t, "resourceId": RID, "category": cat, "operationName": op, "statusCode": status,
            "statusText": statusText or ("Success" if int(status) < 400 else "AuthorizationPermissionMismatch"), "callerIpAddress": ip,
            "correlationId": corr or f"c-{op}-{t}", "identity": identity or {"type": "SAS"}, "properties": p}


# ------------------------------------------------------------------ parser

def test_user_sample_records_parse_and_make_credential_callers():
    recs = _blocks(SAMPLES)
    assert len(recs) == 3
    stats: dict = {}
    evs = [record_to_st(r, stats) for r in recs]
    assert [e.op for e in evs] == ["GetBlob", "PutBlob", "DeleteBlob"]
    assert [e.cls for e in evs] == ["read", "write", "delete"]
    assert [e.auth for e in evs] == ["sas", "accountkey", "sas"]
    assert all(e.account == "stprodaudit01" and e.service == "blob" and e.container == "reports" for e in evs)
    assert evs[0].bytes_out == 18432 and evs[1].bytes_in == 4096 and evs[0].ip == "198.51.100.42"
    keys = {caller_key(e)[0] for e in evs}
    # no token hash in these records: one SAS caller and one account-key caller, by account, type and client
    assert len(keys) == 2 and all(k.startswith("stcred:stprodaudit01:") for k in keys)
    r = Records()
    r.add(recs)
    aggs = r.aggs(Config())
    assert sorted(a.kind for a in aggs) == ["cred", "cred"]
    assert sum(a.st["requests"] for a in aggs) == 3
    # Event Hub delivers at least once: the same records again change nothing
    r.add(recs)
    assert sum(a.st["requests"] for a in r.aggs(Config())) == 3 and r.st.stats["st_duplicates"] == 3


def test_schema_examples_parse():
    recs = [r for r in _blocks(SCHEMA) if r.get("time") != "..."]   # the schema's field-list skeleton
    kinds = [st_category(r) for r in recs]
    assert kinds.count("storage") >= 10 and kinds.count("activity") >= 10 and "context" in kinds
    stats: dict = {}
    for r, k in zip(recs, kinds):
        if k == "storage":
            assert record_to_st(r, stats) is not None, r["operationName"]
        elif k == "activity":
            assert record_to_st_change(r, stats) is not None, r["operationName"]
        else:
            assert record_to_st_context(r, stats) is not None


def test_no_query_strings_keys_or_tokens_kept():
    ev = record_to_st(_req(identity={"type": "AccountKey", "tokenHash": "key1(ABCDEF0123456789FFFF)"}), {})
    blob = json.dumps({s: str(getattr(ev, s)) for s in ev.__slots__})
    assert "SECRET" not in blob and "ABCDEF0123456789FFFF" not in blob
    assert ev.token == "abcdef01" and ev.auth == "accountkey"


def test_outcomes_case_and_string_codes():
    ev = record_to_st({**_req(status="403"), "operationName": "getblob", "statusText": "AuthorizationPermissionMismatch"}, {})
    assert ev.cls == "read" and ev.outcome == "denied"
    assert record_to_st(_req(status=429, statusText="ServerBusy"), {}).outcome == "throttled"
    assert record_to_st(_req(status=404, statusText="BlobNotFound"), {}).outcome == "notfound"
    # a float or a numeric string status, whatever the text says
    ev = record_to_st({**_req(), "statusCode": 403.0, "statusText": "x"}, {})
    assert ev.status == 403 and ev.outcome == "denied"
    assert record_to_st({**_req(), "statusCode": " 200 "}, {}).outcome == "ok"
    assert record_to_st({**_req(), "statusCode": "201.0"}, {}).status == 201
    assert record_to_st({**_req(), "statusCode": "Unknown", "statusText": "Success"}, {}).outcome == "ok"


def test_caller_addresses_normalised():
    from entraprint.storage import is_private, network
    for raw, ip in (("198.51.100.42:53124", "198.51.100.42"), ("[2001:db8::1]:443", "2001:db8::1"),
                    ("2001:DB8::1", "2001:db8::1"), ("::ffff:198.51.100.42", "198.51.100.42"),
                    ("[::ffff:10.1.2.3]:80", "10.1.2.3"), ("::ffff:198.51.100.42:443", "198.51.100.42"),
                    ("  198.51.100.4:1 ", "198.51.100.4"), ("fe80::1%eth0", "fe80::1")):
        assert record_to_st(_req(ip=raw), {}).ip == ip, raw
    assert network("198.51.100.42") == "198.51.100.0/24" and is_private("10.1.2.3")
    # an unbracketed v6 address with a port is a valid v6 address: kept as given (documented)
    assert record_to_st(_req(ip="2001:db8::1:443"), {}).ip == "2001:db8::1:443"


def test_ops_table():
    rows = op_classes_table()
    ops = {o for r in rows for o in r["operations"]}
    assert len(ops) > 150 and {"getblob", "listkeys", "deleteblob"} <= ops or {"getblob", "deleteblob"} <= ops
    assert op_class("CopyBlob") == "copy" and op_class("SetContainerACL") == "acl"


def test_internal_agents_counted_not_judged():
    run = StRun(Config())
    ua = "xAzure/1.0 AzureStorage/1.0 ObjectReplication/0.1"
    deleg = {"resourceId": "/subscriptions/1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/stsrc"}
    run.add_record(_req(identity={"type": "OAuth", "delegatedResource": deleg}, userAgentHeader=ua), "storage")
    assert run.requests == 0 and run.stats["st_internal"] == 1
    assert run.accounts["stprodaudit01"]["internal"] == 1
    # Defender's malware scanner: by the delegated resource's provider, whatever the user agent
    scan = {"resourceId": "/subscriptions/1/resourceGroups/rg/providers/Microsoft.Security/dataScanners/S"}
    run.add_record(_req(identity={"type": "OAuth", "delegatedResource": scan}, corr="scan"), "storage")
    assert run.requests == 0 and run.stats["st_internal"] == 2


def test_internal_user_agent_alone_exempts_nothing():
    """The user agent is the client's choice: a leaked key, a SAS or an anonymous caller sending
    "ObjectReplication/" is sessionized and judged; so is an OAuth caller from a public address without a
    delegated resource."""
    ua = "ObjectReplication/1.0 AzCopy/10.20.0"
    cfg = Config()
    for ident in ({"type": "AccountKey", "tokenHash": "key1(ABCDEF0123456789)"}, {"type": "SAS"},
                  {"type": "Anonymous"}, {"type": "OAuth", "requester": {"objectId": "0" * 8 + "-0000-0000-0000-" + "0" * 12}}):
        r = Records(st=cfg)
        r.add([_req(t=f"2026-12-26T10:{i // 60:02d}:{i % 60:02d}Z", key=f"/stprodaudit01/reports/f{i}.csv",
                    identity=ident, ip="203.0.113.9:4000", userAgentHeader=ua, corr=f"x{i}", responseBodySize=10_000_000)
               for i in range(3000)])
        aggs = r.aggs(cfg)
        assert r.st.stats.get("st_internal", 0) == 0, ident
        assert len(aggs) == 1 and aggs[0].st["read_burst"] == 900, ident   # 15 min at 1 a second


def test_categories_and_services_filters():
    cfg = Config()
    cfg.st_categories = ["StorageWrite"]
    run = StRun(cfg)
    run.add_record(_req(), "storage")
    run.add_record(_req(op="PutBlob", t="2026-12-26T10:16:00Z"), "storage")
    assert run.requests == 1 and run.stats.get("st_skipped_category") == 1
    cfg = Config()
    cfg.st_services = ["file"]
    run = StRun(cfg)
    run.add_record(_req(), "storage")
    assert run.requests == 0


# ------------------------------------------------------------------ bounded memory, speed

def _flood(n: int):
    """n storage requests: 40 SAS credentials (signing keys) over 2000 containers, n distinct blob names, and
    a SAS minted per request (a distinct signature each time: an attribute of its credential, not a caller)."""
    for i in range(n):
        t = 1_798_000_000 + i * 0.05
        yield {"time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1e7) % 10_000_000:07d}Z",
               "resourceId": RID, "category": "StorageRead", "operationName": "GetBlob", "statusCode": 200,
               "callerIpAddress": f"203.0.113.{i % 40}:5000", "correlationId": f"c{i}",
               "identity": {"type": "SAS", "tokenHash": f"key{1 + i % 2}({i % 40:08x}ABCDEF),SasSignature({i:064x})"},
               "properties": {"accountName": "stprodaudit01", "serviceType": "blob", "responseBodySize": 100,
                              "objectKey": f"/stprodaudit01/c{i % 2000}/blob-{i}.bin"}}


def test_500k_records_bounded_memory():
    """Streaming: 500,000 requests from 40 SAS callers over 2,000 containers and 500,000 distinct blobs are
    folded as they arrive; memory stays bounded (buckets, sketches), the records are never kept."""
    cfg = Config()
    r = Records(st=cfg)
    tracemalloc.start()
    r.add(_flood(500_000))
    aggs = r.aggs(cfg)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert r.st.requests == 500_000 and sum(a.st["requests"] for a in aggs) == 500_000
    assert len({a.entity for a in aggs}) == 40 and not r.st.stats.get("st_dropped_buckets")
    assert peak < 256 * 2 ** 20, f"peak {peak / 2 ** 20:.0f} MiB"
    # each session's aggregate is bounded whatever the volume
    for a in aggs:
        assert len(json.dumps(a.st, default=str)) < 200_000
    # distinct objects past the exact budget are estimated (HyperLogLog), within a few per cent
    assert abs(sum(a.st["objects_read"] for a in aggs) - 500_000) < 0.1 * 500_000


def test_parse_and_fold_speed():
    cfg = Config()
    recs = list(_flood(200_000))
    r = Records(st=cfg)
    t0 = time.perf_counter()
    r.add(recs)
    r.aggs(cfg)
    took = time.perf_counter() - t0
    assert took < 60, f"{took:.0f} s for 200,000 storage records"


def test_caps_are_counted():
    cfg = Config()
    cfg.st_max_events = 100
    r = Records(st=cfg)
    r.add(_flood(1000))
    assert r.st.requests == 100 and r.st.stats["st_dropped"] == 900
    assert r.st.accounts["stprodaudit01"]["n"] == 1000   # the account still sees every request


# ------------------------------------------------------------------ the synthetic tenant

def _without_st(path: Path) -> list[dict]:
    return [r for r in iter_records([path]) if not st_category(r)]


def _run(base_recs, live_recs, cfg=None, old_state=False, tmp=None):
    cfg = cfg or Config()
    b = Records(st=cfg if cfg.st else None)
    b.add(base_recs)
    state = build_baseline(b.aggs(cfg), cfg)
    if old_state:   # a baseline from before Storage support: profiles.json without "st"
        state.save(tmp)
        p = tmp / "profiles.json"
        d = json.loads(p.read_text())
        d.pop("st", None)
        d.pop("st_vectors", None)
        p.write_text(json.dumps(d))
        state = State.load(tmp)
    live = Records(st=state.cfg if state.cfg.st else None)
    live.prime(state)
    live.add(live_recs)
    aggs = live.aggs(state.cfg, state=state)
    rep = detect(aggs, state, detail=True)
    rep = finish(rep, Context(state.cfg, state, aggs, live.signins, live.audits, kv=live.kv, kv_stats=live.kv_stats,
                              st=live.st))
    return state, aggs, rep


@pytest.fixture(scope="module")
def tenant(tmp_path_factory):
    d = tmp_path_factory.mktemp("st")
    base, live = generate(d, seed=7)
    return base, live, _run(list(iter_records([base])), list(iter_records([live])))


def _st_rows(rep):
    an = {x["session_id"]: x for x in rep["anomalies"]}
    return [(r, an.get(r["session_id"])) for r in rep["results"] if r.get("storage")]


def _find(rep, entity, sig):
    hits = [(r, a) for r, a in _st_rows(rep)
            if (r["entity"] == entity or r["display"] == entity) and any(s["kind"] == sig for s in r["signals"])]
    if not hits:
        raise AssertionError(f"no storage session of {entity} with {sig}")
    return next(((r, a) for r, a in hits if a is not None), hits[0])


@pytest.mark.parametrize("who,sig", [
    ("jane.citizen@contoso.com.au", "st_bulk_read"),          # (a) stolen token: enumerate, then bulk read
    ("jane.citizen@contoso.com.au", "st_enum_then_read"),
    ("stcred:stdatalake01:sas:5a5a3c3c", "st_cred_new_network"),   # (b) leaked partner SAS from a new network
    ("stcred:stdatalake01:sas:5a5a3c3c", "st_bulk_read"),
    ("svc-storage-admin", "st_key_listed_then_used"),         # (c) listKeys, then the key from a new place
    ("stcred:stbackup01:accountkey:7c1e4a9b", "st_key_listed_then_used"),
    ("svc-ops-runner", "st_logging_disabled"),                # (d) ransomware: logging, protection, deletes
    ("svc-ops-runner", "st_protection_removed"),
    ("svc-ops-runner", "st_delete_burst"),
    ("svc-ops-runner", "st_overwrite_burst"),
    ("web.admin@contoso.com.au", "st_public_access"),         # (e) public access, then anonymous reads
    ("stanon:stappdata01", "st_public_then_read"),
    ("svc-lake-analytics", "st_copy_external"),               # (f) server-side copy to an unknown account
    ("web.admin@contoso.com.au", "st_replication"),           # (g) replication to an outside account
    ("stcred:stbackup01:localuser:a851358b", "st_sftp_local_user"),   # (h) SFTP local user persistence
])
def test_planted_attacks_are_anomalies(tenant, who, sig):
    _, _, (_, _, rep) = tenant
    r, a = _find(rep, who, sig)
    assert a is not None, (who, sig)
    assert a["analysis"]["verdict"] in ("suspicious", "likely_malicious")
    assert any(t.startswith("T1") for t in a["analysis"]["attack_techniques"])
    assert any(c.startswith("ST-") for c in a["analysis"]["catalogue"])


def test_copy_out_is_not_an_overwrite_in_place(tenant):
    """svc-lake-analytics copies 80 objects out to another account: they leave (reads), nothing is written in
    its own account, so the copy is not read-then-rewritten (ST-023)."""
    _, _, (_, aggs, rep) = tenant
    r, a = _find(rep, "svc-lake-analytics", "st_copy_external")
    assert not any(s["kind"] == "st_overwrite_burst" for s in r["signals"])
    st, = [x.st for x in aggs if x.session_id == r["session_id"]]
    assert st["objects_read"] == 80 and st["objects_written"] == 0 and st["overwrite_burst"] == 0


def test_low_and_slow_probing_and_hunting(tenant):
    _, _, (_, _, rep) = tenant
    r, a = _find(rep, "svc-fin-reports", "st_denied_then_success")
    assert a is not None and any(s["kind"] == "st_coverage_growth" for s in r["signals"])
    r, a = _find(rep, "stanon:stcdnweb01", "st_blob_hunting")
    assert a is not None


def test_routine_storage_workloads_are_not_anomalies(tenant):
    _, _, (_, _, rep) = tenant
    rows = _st_rows(rep)
    assert len(rows) > 15
    for r, a in rows:
        if a is not None:
            assert r["entity"] in ST_ATTACKS or "jane" in r["entity"] or "probe:" in r["entity"], r["entity"]
        if r["entity"] not in ST_ATTACKS and "jane" not in r["entity"]:
            assert not any(s["kind"].startswith("st_") and s["severity"] >= 2 for s in r["signals"]), (
                r["entity"], [(s["kind"], s["severity"]) for s in r["signals"]])


def test_storage_block(tenant):
    _, _, (_, aggs, rep) = tenant
    b = rep["blocks"]["storage"]
    assert b["history"] and b["totals"]["requests"] > 1000 and b["totals"]["accounts"] == 4
    accts = {a["account"]: a for a in b["accounts"]}
    assert accts["stappdata01"]["public"] and "anonymous reads" in accts["stappdata01"]["flags"]
    assert accts["stdatalake01"]["subscription"] and accts["stdatalake01"]["resource_group"] == "rg-analytics"
    assert accts["stdatalake01"]["callers_by_auth"]["sas"]
    kinds = {f["kind"] for f in b["findings"]}
    assert {"st_logging_disabled", "st_public_access", "st_malware", "st_defender_alert"} <= kinds
    assert len(b["coverage"]) == 40 and sum(1 for c in b["coverage"] if c["hits"]) >= 15
    assert b["defender"] and b["defender"][0]["sessions"]   # the alert names the leaked SAS's address
    from entraprint.streport import DEFENDER_SEV
    for f in b["findings"]:
        if f["kind"] == "st_defender_alert":   # the alert's own severity, marked as context
            sev = next(d["severity"] for d in b["defender"] if d["title"] in f["text"])
            assert f["context"] and f["severity"] == DEFENDER_SEV.get(sev.lower(), 1)
    assert b["malware"] and b["changes"] and b["anonymous"]
    assert any(p["entity"].startswith("stcred:") for p in b["principals"])
    # per-session compact entries, and the Defender alert on the matching session
    assert sum(1 for r in rep["results"] if r.get("storage")) == sum(1 for a in aggs if a.st)
    assert any(r.get("st_defender") for r in rep["results"])
    json.dumps(b)


def test_baseline_learns_storage_profiles(tenant, tmp_path):
    _, _, (state, _, _) = tenant
    st = state.profiles.st
    assert st.history and {"stappdata01", "stbackup01", "stdatalake01", "stcdnweb01"} <= set(st.accounts)
    assert any(k.startswith("stcred:") for k in st.identities) and any(k.startswith("stanon:") for k in st.identities)
    state.save(tmp_path)
    again = State.load(tmp_path).profiles.st
    assert again.to_dict() == StStore.from_dict(json.loads(json.dumps(st.to_dict()))).to_dict()


def test_non_storage_sessions_are_unchanged(tenant):
    """The same sign-ins, audit and Key Vault records with and without the storage records: every session
    without storage events has the same fingerprint, signals, vector, types and verdict."""
    base, live, (state_st, aggs_st, rep_st) = tenant
    _, _, rep0 = _run(_without_st(base), _without_st(live))
    with_st = {a.session_id for a in aggs_st if a.st}
    r0 = {r["session_id"]: r for r in rep0["results"]}
    a0 = {a["session_id"]: a for a in rep0["anomalies"]}
    ak = {a["session_id"]: a for a in rep_st["anomalies"]}
    same = 0
    moved = []
    sto = {m["session_id"] for m in state_st.store.meta if m.get("sto")}
    assert sto   # the tenant has storage-only baseline sessions
    for r in rep_st["results"]:
        sid = r["session_id"]
        if sid in with_st or sid not in r0:
            continue
        x = r0[sid]
        for k in ("fingerprint", "signals", "vector", "features", "types", "keyvault"):
            assert r.get(k) == x.get(k), (sid, k)
        # ... and its nearest baseline session: storage-only baseline rows are never its neighbours
        if r["nn_session"] != x["nn_session"] or abs(r["nn_score"] - x["nn_score"]) > 1e-4:
            moved.append((sid, x["nn_session"], x["nn_score"], r["nn_session"], r["nn_score"]))
        assert (sid in ak) == (sid in a0), sid
        if sid in ak:
            assert ak[sid]["analysis"]["verdict"] == a0[sid]["analysis"]["verdict"]
        same += 1
    assert same > 100
    assert not any(m[3] in sto for m in moved), moved
    # a neighbour whose own session has storage events too (sign-ins and storage in one session) is scored
    # on its non-storage part (the "axr" ratio), which the storage events can still nudge (a longer session,
    # hashing collisions): those scores may drift, never the verdicts (above); nothing else moves
    mixed = {m["session_id"] for m in state_st.store.meta if "str" in m}
    assert all(m[1] in mixed or m[3] in mixed for m in moved), moved
    assert all(abs(m[2] - m[4]) < 0.05 for m in moved), moved
    assert "storage" not in rep0["blocks"]
    # the Key Vault block is the same with the storage records
    assert rep_st["blocks"]["keyvault"] == rep0["blocks"]["keyvault"]


def test_storage_switch_off_equals_no_storage_records(tenant):
    base, live, _ = tenant
    cfg = Config()
    cfg.st = False
    _, aggs_off, rep_off = _run(list(iter_records([base])), list(iter_records([live])), cfg=cfg)
    _, aggs0, rep0 = _run(_without_st(base), _without_st(live))
    assert not any(a.st for a in aggs_off) and "storage" not in rep_off["blocks"]
    assert [a.session_id for a in aggs_off] == [a.session_id for a in aggs0]
    assert [(x["session_id"], x["types"]) for x in rep_off["anomalies"]] == \
        [(x["session_id"], x["types"]) for x in rep0["anomalies"]]


def test_synth_without_storage_is_the_old_tenant(tmp_path):
    b0, l0 = generate(tmp_path / "a", seed=3, st=False)
    b1, l1 = generate(tmp_path / "b", seed=3)
    for x, y in ((b0, b1), (l0, l1)):
        old, new = x.read_bytes(), y.read_bytes()
        assert new.startswith(old) and len(new) > len(old)


def test_old_baseline_without_storage_history(tenant, tmp_path):
    base, live, _ = tenant
    _, _, rep = _run(_without_st(base), list(iter_records([live])), old_state=True, tmp=tmp_path)
    b = rep["blocks"]["storage"]
    assert not b["history"] and NO_HISTORY_NOTE in b["notes"][0]
    assert not any(f["kind"] == "st_silence" for f in b["findings"])
    for r, _ in _st_rows(rep):
        kinds = {s["kind"] for s in r["signals"]}
        assert not kinds & {"st_new_account", "st_new_container", "st_coverage_growth", "st_anonymous"}
        assert NO_HISTORY_NOTE in r["fingerprint"]
    kinds = {s["kind"] for r, _ in _st_rows(rep) for s in r["signals"]}
    assert {"st_bulk_read", "st_logging_disabled", "st_delete_burst"} <= kinds


def test_event_hub_sink_keeps_storage_records(tmp_path):
    from entraprint.eventhub import JsonlSink
    body = json.dumps({"records": _blocks(SAMPLES) + [{"category": "SignInLogs", "time": "2026-12-26T10:00:00Z"}]})
    s = JsonlSink(tmp_path / "on")
    assert s.write_bodies([body]) == 4 and s.stats["StorageRead"] == 1
    s = JsonlSink(tmp_path / "off", storage=False)
    assert s.write_bodies([body]) == 1
    s = JsonlSink(tmp_path / "some", storage=["StorageDelete"])
    assert s.write_bodies([body]) == 2


def test_catalogue_and_techniques():
    from entraprint.analyst import _TECHNIQUES
    from entraprint.catalogue import ST_COVERAGE, ST_SIGNAL_IDS, ST_TITLES, coverage_markdown
    assert len(ST_TITLES) == 40 and set(ST_TITLES) == set(ST_COVERAGE)
    assert all(i in ST_TITLES for ids in ST_SIGNAL_IDS.values() for i in ids)
    assert all(k in _TECHNIQUES for k in ST_SIGNAL_IDS if k not in ("st_silence", "st_malware"))
    assert "## Azure Storage (ST)" in coverage_markdown()


# ------------------------------------------------------------------ review fixes (scenarios at scale)

T0 = 1_798_000_000
DAY = 86400
_RID = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Storage/" \
       "storageAccounts/{a}/blobServices/default"
_N = [0]


def _ts(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1e7) % 10_000_000:07d}Z"


def _r(t, op="GetBlob", acct="stprodaudit01", cont="reports", obj="a.csv", ip="198.51.100.42:1", ident=None,
       status=200, ua="Azure-Storage/12.24.0", size=1024):
    """One storage request of the scale tests."""
    _N[0] += 1
    c = op_class(op)
    cat = {"read": "StorageRead", "list": "StorageRead", "meta": "StorageRead", "delete": "StorageDelete"}.get(
        c, "StorageWrite")
    return {"time": _ts(t), "resourceId": _RID.format(a=acct), "category": cat, "operationName": op,
            "statusCode": status, "statusText": "Success" if status < 400 else "AuthorizationPermissionMismatch",
            "callerIpAddress": ip, "correlationId": f"t-{_N[0]}", "identity": ident or {"type": "SAS"},
            "properties": {"accountName": acct, "serviceType": "blob",
                           "objectKey": f"/{acct}/{cont}/{obj}" if obj else f"/{acct}/{cont}",
                           "responseBodySize": size if c == "read" else 0,
                           "requestBodySize": size if c == "write" else 0, "userAgentHeader": ua}}


def _detect(base, live, prime=True):
    cfg = Config()
    b = Records(st=cfg)
    b.add(base)
    state = build_baseline(b.aggs(cfg), cfg)
    r = Records(st=state.cfg)
    if prime:
        r.prime(state)
    r.add(live)
    aggs = r.aggs(state.cfg, state=state)
    rep = detect(aggs, state, detail=True)
    an = {a["session_id"] for a in rep["anomalies"]}
    out = {}
    for x in rep["results"]:
        out.setdefault(x["entity"], []).append(
            (x["session_id"] in an, {s["kind"]: s["severity"] for s in x["signals"] if s["kind"].startswith("st_")}))
    return state, aggs, rep, out


def test_one_sas_per_request_is_one_credential():
    """An app minting a SAS per download (all signed with key1): one credential, its SAS counted as an
    attribute; nothing dropped, memory small (the review's 80,000 signatures made 60,000 sessions)."""
    import hashlib
    cfg = Config()
    r = Records(st=cfg)
    tracemalloc.start()
    r.add(_r(T0 + i, obj=f"u{i % 500}/file{i}.pdf", ip=f"198.51.100.{i % 200}:443",
             ident={"type": "SAS", "tokenHash": f"key1(1111AAAA2222),SasSignature("
                                                f"{hashlib.sha256(str(i).encode()).hexdigest()})"}, size=50_000)
          for i in range(30_000))
    aggs = r.aggs(cfg)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert {a.entity for a in aggs} == {"stcred:stprodaudit01:sas:1111aaaa"}
    assert not r.st.stats.get("st_dropped_buckets") and r.st.requests == 30_000
    assert len(r.st.buckets) <= 101 and peak < 64 * 2 ** 20
    a = aggs[0]
    assert 27_000 < a.st["sas_count"] < 33_000 and len(a.st["sas"]) == 8   # estimated beyond the exact cap


def test_new_network_behind_many_known_addresses():
    """A key used by an app from 20 known public addresses, plus an attacker's address: st_cred_new_network
    in both record orders, with or without the baseline's addresses primed (the review: the first 16 kept)."""
    K = {"type": "AccountKey", "tokenHash": "key1(AAAA1111BBBB2222)"}

    def app(t0, n):
        return [_r(t0 + i * 6, obj=f"o{i % 30}", ip=f"198.51.100.{i % 20 + 1}:1", ident=K,
                   ua="azsdk-net-Storage.Blobs/12.19.1") for i in range(n)]
    base = [x for d in range(8) for x in app(T0 + d * DAY, 4000)]
    t0 = T0 + 10 * DAY
    att = [_r(t0 + 3600 + i, obj=f"secret/{i}", ip="203.0.113.99:1", ident=K, ua="azsdk-net-Storage.Blobs/12.19.1")
           for i in range(40)]
    for live, prime in ((app(t0, 4000) + att, True), (att + app(t0, 4000), True), (att + app(t0, 4000), False)):
        _, aggs, _, out = _detect(base, live, prime)
        sigs = [s for _, s in out["stcred:stprodaudit01:accountkey:aaaa1111"]]
        assert any("st_cred_new_network" in s for s in sigs), (prime, sigs)
        a = aggs[0]
        assert len(a.st["ips"]) == 16 and "203.0.113.99" in a.st["_ips_ok"]


def test_overwrite_survives_a_spent_object_budget():
    """Heavy routine reads spend the run's exact object-hash budget before a read-then-overwrite burst: the
    burst is still counted (coordinated sample), the same in either record order, and the cap is counted."""
    me = {"type": "OAuth", "requester": {"objectId": "aaaaaaaa-0000-0000-0000-000000000001",
                                         "upn": "eve@contoso.com", "appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46"}}
    routine = [_r(T0 + c, obj=f"c{c}/o{i}", ip="198.51.100.7:1", size=10,
                  ident={"type": "SAS", "tokenHash": f"key1({c:08x}AB),SasSignature({c:08x}CD)"})
               for c in range(130) for i in range(400)]
    attack = []
    for i in range(300):
        attack.append(_r(T0 + 5000 + i, obj=f"doc{i}.docx", ident=me, ip="203.0.113.66:1", cont="finance"))
        attack.append(_r(T0 + 5000 + i + 0.5, op="PutBlob", obj=f"doc{i}.docx", ident=me, ip="203.0.113.66:1",
                         cont="finance"))
    got = []
    for recs in (routine + attack, attack + routine):
        cfg = Config()
        r = Records(st=cfg)
        r.st.budget = 50_000   # the run's budget, small for the test (EXACT_BUDGET in production)
        r.add(recs)
        aggs = r.aggs(cfg)
        a = next(x for x in aggs if "eve" in x.entity)
        assert r.st.level >= 1 and r.st.stats["st_exact_budget_exhausted"] >= 1
        assert 240 <= a.st["overwrite_burst"] <= 360, a.st["overwrite_burst"]
        got.append((r.st.level, a.st["overwrite_burst"], a.st["objects_read"]))
    assert got[0] == got[1]


def test_key_rotation_inherits_the_family_pace():
    """A nightly backup job whose key was rotated: a new credential entity, judged by its client family's
    pace (no st_bulk_read for its usual volume)."""
    def night(day, key):
        return [_r(T0 + day * DAY + 7200 + i * 0.2, obj=f"db/backup-{i}.bak", cont="backups", ip="198.51.100.7:1",
                   ua="AzCopy/10.20.0", ident={"type": "AccountKey", "tokenHash": f"key1({key})"}, size=2_000_000)
                for i in range(2000)]
    base = [x for d in range(10) for x in night(d, "AAAA1111BBBB2222")]
    for key in ("AAAA1111BBBB2222", "CCCC3333DDDD4444"):
        _, _, _, out = _detect(base, night(12, key))
        (anom, sigs), = [v for k, v in out.items() if k.startswith("stcred:")][0]
        assert not anom and "st_bulk_read" not in sigs, (key, sigs)


def test_first_seen_thresholds_for_a_new_network():
    """ST-013: past the warm-up, a credential reading from a new network uses the first-seen thresholds
    (st_bulk_new_objects); a steady read just under st_bulk_objects in any 15 minutes is not a bulk read
    (windows are exactly st_bulk_window long)."""
    sas = {"type": "SAS", "tokenHash": "key1(AAAA1111),SasSignature(BBBB2222CCCC)"}
    base = [_r(T0 + d * DAY + 9 * 3600 + i * 30, obj=f"r{i}", ident=sas, ip="198.51.100.7:1",
               ua="Azure-Storage/12.24.0 (.NET)") for d in range(10) for i in range(20)]
    t0 = T0 + 12 * DAY + 3 * 3600
    new = {"type": "SAS", "tokenHash": "key1(AAAA1111),SasSignature(DDDD9999EEEE)"}
    _, _, _, out = _detect(base, [_r(t0 + i * 4, obj=f"hr/p{i}.pdf", cont="hr", size=1_000_000, ip="203.0.113.200:1",
                                     ua="curl/8.4.0", ident=new) for i in range(150)])
    (anom, sigs), = out["stcred:stprodaudit01:sas:aaaa1111"]
    assert anom and sigs.get("st_bulk_read") == 2 and sigs.get("st_cred_new_network") == 3 and "st_new_sas" in sigs
    # 187 objects in any 15 minutes from the known address: under st_bulk_objects (200), no bulk read
    _, _, _, out = _detect(base, [_r(t0 + i * 4.8, obj=f"hr/q{i}.pdf", cont="hr", size=10_000, ip="198.51.100.7:1",
                                     ua="Azure-Storage/12.24.0 (.NET)", ident=sas) for i in range(1500)])
    (_, sigs), = out["stcred:stprodaudit01:sas:aaaa1111"]
    assert "st_bulk_read" not in sigs, sigs


def _silence(span: float, both: bool = False, services=None, block: bool = False):
    ident = {"type": "AccountKey", "tokenHash": "key1(AAAA1111BBBB2222)"}
    cfg = Config()
    b = Records(st=cfg)
    for acct in ("stbusy01", "stother01"):
        b.add(_r(T0 + i * 120, acct=acct, obj=f"o{i % 50}", ident=ident) for i in range(10 * 720))
    state = build_baseline(b.aggs(cfg), cfg)
    if services:
        state.cfg.st_services = services
    live = Records(st=state.cfg)
    t0 = T0 + 11 * DAY
    live.add(_r(t0 + i * 120, acct="stother01", obj=f"o{i % 50}", ident=ident) for i in range(int(span / 120)))
    if both:
        live.add(_r(t0 + i * 120, acct="stbusy01", obj=f"o{i % 50}", ident=ident) for i in range(int(span / 120)))
    aggs = live.aggs(state.cfg, state=state)
    rep = finish(detect(aggs, state, detail=True),
                 Context(state.cfg, state, aggs, live.signins, live.audits, kv=live.kv, kv_stats=live.kv_stats, st=live.st))
    if block:
        return rep["blocks"]["storage"]
    return [f for f in rep["blocks"]["storage"]["findings"] if f["kind"] == "st_silence"]


def test_silent_account_without_a_request_has_its_row():
    """An account silent for the whole run has an account row of its own (requests 0, its silence and its
    baseline), so the page's Silent tile, filter and drawer agree; the busy account's row is unchanged."""
    b = _silence(6 * 3600, block=True)
    accts = {a["account"]: a for a in b["accounts"]}
    gone = accts["stbusy01"]
    assert gone["requests"] == 0 and gone["silence"]["absent"] and gone["silence"]["hours"] == 6.0
    assert gone["baseline"] and gone["baseline"]["requests_per_day"] > 0 and gone["timeline"] == []
    assert "silent" in gone["flags"] and b["totals"]["accounts"] == 2
    assert accts["stother01"]["requests"] > 0 and not accts["stother01"]["silence"]
    # the run's storage sessions are all of a credential: no identity session
    assert b["totals"]["identity_sessions"] == 0 and b["totals"]["st_sessions"] >= 1


def test_account_silence():
    """ST-027 silence: judged only on a run whose storage records span st_silence_gap; an account absent
    from the run is silent for the run's whole storage span; one with traffic is not; an account whose
    services the configuration leaves out is not judged."""
    assert _silence(1800) == []                                   # a 30 min run says nothing
    f, = _silence(6 * 3600)
    assert f["account"] == "stbusy01" and "silent for 6.0 h" in f["text"] and "no request in the whole run" in f["text"]
    f, = _silence(10 * 3600)
    assert "silent for 10.0 h" in f["text"]
    assert _silence(6 * 3600, both=True) == []
    assert _silence(6 * 3600, services=["file"]) == []


def test_order_independent_beyond_the_caps():
    """More than 16 addresses, 64 containers and 3 user agents in a bucket: the same aggregate whatever the
    order of the records (Splunk returns the newest first)."""
    ident = {"type": "AccountKey", "tokenHash": "key1(AAAA1111BBBB2222)"}
    recs = [_r(T0 + i * 0.5, cont=f"c{i % 90}", obj=f"o{i}", ip=f"198.51.{i % 7}.{i % 41}:1", ident=ident,
               ua=f"tool-{i % 5}/1.0", op="ListBlobs" if i % 11 == 0 else "GetBlob") for i in range(2400)]
    anon = [_r(T0 + i * 0.5, acct="stpub01", cont="assets", obj=f"p{i % 120}.png", ip=f"192.0.2.{i % 100}:1",
               ident={"type": "Anonymous"}, status=200 if i % 3 else 404) for i in range(1200)]
    outs = []
    for rs in (recs + anon, list(reversed(recs + anon))):
        cfg = Config()
        r = Records(st=cfg)
        r.add(rs)
        outs.append(sorted((a.entity, json.dumps(a.st, sort_keys=True, default=str)) for a in r.aggs(cfg)))
    assert outs[0] == outs[1]
    st = json.loads(dict(outs[0])["stcred:stprodaudit01:accountkey:aaaa1111"])
    assert st["containers_more"] > 0 and len(st["ips"]) == 16 and st["ip_count"] > 100


# ------------------------------------------------------------------ fields the page reads (Storage tab)

def test_block_fields_for_the_page(tenant):
    """The account rows carry their hourly timeline by class (anchored by the block's window), the recovery
    controls turned off, and Defender alerts and malware results told apart."""
    _, _, (_, _, rep) = tenant
    b = rep["blocks"]["storage"]
    assert b["window"]["first"] and b["window"]["last"] >= b["window"]["first"]
    accts = {a["account"]: a for a in b["accounts"]}
    for a in accts.values():
        if a["requests"]:
            hours = [h for h, _ in a["timeline"]]
            assert hours == sorted(hours) and len(hours) <= 336
            assert sum(sum(c.values()) for _, c in a["timeline"]) + a["timeline_dropped"] == a["requests"]
    app = accts["stappdata01"]   # svc-ops-runner turned soft delete and versioning off
    assert "deleteRetentionPolicy.enabled" in app["recovery"] and "isVersioningEnabled" in app["recovery"]
    assert "recovery controls off" in app["flags"]
    assert not accts["stcdnweb01"]["recovery"]
    kinds = {d["kind"] for d in accts["stdatalake01"]["defender"]}
    assert kinds == {"defender", "malware"}


def test_account_timeline_keeps_the_newest_hours_in_any_order():
    from entraprint.storage import timeline_add
    hours = [(h * 7) % 50 for h in range(50) for _ in range(3)]   # 50 hours, 3 requests each, shuffled
    outs = []
    for seq in (hours, list(reversed(hours)), sorted(hours)):
        tl, dropped = {}, 0
        for h in seq:
            dropped += timeline_add(tl, h, "read", cap=10)
        outs.append((sorted(tl.items()), dropped))
    assert outs[0] == outs[1] == outs[2]
    assert [h for h, _ in outs[0][0]] == list(range(40, 50)) and outs[0][1] == 120


def test_principal_rows_carry_their_largest_bytes_burst(tenant):
    """The page compares bursts with the baseline's bursts (read_max, bytes_max): the principal row has both."""
    _, _, (_, _, rep) = tenant
    ps = rep["blocks"]["storage"]["principals"]
    assert ps and all("bytes_burst" in p and 0 <= p["bytes_burst"] <= p["bytes_out"] for p in ps)
    assert any(p["bytes_burst"] for p in ps)
    t = rep["blocks"]["storage"]["totals"]
    assert 0 < t["identity_sessions"] <= t["st_sessions"] and t["identity_anomalous"] <= t["anomalous_sessions"]


def test_account_timelines_stay_within_the_run_budget():
    """Thousands of accounts over two weeks: the run's timelines hold TIMELINE_RUN_HOURS_MAX account-hours at
    most (bounded memory), every request either kept or counted in timeline_dropped."""
    from entraprint import storage
    budget = [20_000]
    tls = [{} for _ in range(400)]
    dropped = 0
    tracemalloc.start()
    for h in range(336):
        for tl in tls:
            for cls in ("read", "write", "list"):
                dropped += storage.timeline_add(tl, 1_000_000 + h, cls, budget=budget)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    kept = sum(len(tl) for tl in tls)
    assert kept == 20_000 and budget[0] == 0
    assert sum(sum(c.values()) for tl in tls for c in tl.values()) + dropped == 400 * 336 * 3
    assert peak < 12e6, peak   # about 450 bytes an account-hour with three classes; the default budget 50,000
    # the run's own budget: StRun gives every account the same one
    run = StRun(Config())
    assert run.tl_budget == [storage.TIMELINE_RUN_HOURS_MAX] and storage.TIMELINE_RUN_HOURS_MAX <= 50_000


def test_storage_addresses_join_the_search_index():
    """A credential used from 300 addresses: the session's search index holds every address it kept (not only
    the 16 busiest the entry shows) and counts the rest in ips_more."""
    from entraprint.lookup import session_lookup
    ident = {"type": "SAS", "tokenHash": "SasSignature(5A5A3C3C11112222)"}
    recs = [_r(T0 + i, obj=f"o{i}", ip=f"198.51.{i // 250}.{i % 250}:1", ident=ident) for i in range(300)]
    cfg = Config()
    r = Records(st=cfg)
    r.add(recs)
    a, = [x for x in r.aggs(cfg) if x.st]
    lk = session_lookup(a)
    assert len(a.st["ips"]) == 16 and a.st["ip_count"] >= 290
    assert lk["st_ips"] == len(a.st["_ips_seen"]) > 16
    beyond = sorted(set(a.st["_ips_seen"]) - set(a.st["ips"]))
    assert beyond and set(beyond) <= set(lk["ips"])
    assert lk["ips_more"] == a.st["ip_count"] - lk["st_ips"] > 0     # the page says the search may miss them


def test_recovery_off():
    from entraprint.streport import recovery_off
    assert recovery_off("service_write", ["deleteRetentionPolicy.enabled=False", "cors=x",
                                          "isVersioningEnabled=false"]) == ["deleteRetentionPolicy.enabled",
                                                                            "isVersioningEnabled"]
    assert recovery_off("service_write", ["deleteRetentionPolicy.enabled=True"]) == []
    assert recovery_off("immutability_removed", []) == ["immutability policy deleted"]
    assert recovery_off("account_write", ["allowBlobPublicAccess=true"]) == []
