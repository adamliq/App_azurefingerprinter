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


def test_ops_table():
    rows = op_classes_table()
    ops = {o for r in rows for o in r["operations"]}
    assert len(ops) > 150 and {"getblob", "listkeys", "deleteblob"} <= ops or {"getblob", "deleteblob"} <= ops
    assert op_class("CopyBlob") == "copy" and op_class("SetContainerACL") == "acl"


def test_internal_agents_counted_not_judged():
    run = StRun(Config())
    rep = _req(identity={"type": "OAuth"}, userAgentHeader="xAzure/1.0 AzureStorage/1.0 ObjectReplication/0.1")
    run.add_record(rep, "storage")
    assert run.requests == 0 and run.stats["st_internal"] == 1
    assert run.accounts["stprodaudit01"]["internal"] == 1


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
    """n storage requests: 40 SAS callers over 2000 containers, a million distinct blob names."""
    for i in range(n):
        t = 1_798_000_000 + i * 0.05
        yield {"time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1e7) % 10_000_000:07d}Z",
               "resourceId": RID, "category": "StorageRead", "operationName": "GetBlob", "statusCode": 200,
               "callerIpAddress": f"203.0.113.{i % 40}:5000", "correlationId": f"c{i}",
               "identity": {"type": "SAS", "tokenHash": f"SasSignature({i % 40:08x}ABCDEF)"},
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
    base, live, (_, aggs_st, rep_st) = tenant
    _, _, rep0 = _run(_without_st(base), _without_st(live))
    with_st = {a.session_id for a in aggs_st if a.st}
    r0 = {r["session_id"]: r for r in rep0["results"]}
    a0 = {a["session_id"]: a for a in rep0["anomalies"]}
    ak = {a["session_id"]: a for a in rep_st["anomalies"]}
    same = 0
    for r in rep_st["results"]:
        sid = r["session_id"]
        if sid in with_st or sid not in r0:
            continue
        x = r0[sid]
        for k in ("fingerprint", "signals", "vector", "features", "types", "keyvault"):
            assert r.get(k) == x.get(k), (sid, k)
        assert (sid in ak) == (sid in a0), sid
        if sid in ak:
            assert ak[sid]["analysis"]["verdict"] == a0[sid]["analysis"]["verdict"]
        same += 1
    assert same > 100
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
