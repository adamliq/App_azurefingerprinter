"""Azure Key Vault: parsing, identity resolution, sessions, signals, baseline, the run-level block."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from entraprint.config import ACTIVITY_CATEGORIES, KV_CATEGORIES, Config
from entraprint.engine import Records, State, build_baseline, detect
from entraprint.enrich import Context, finish
from entraprint.fingerprint import fingerprint_agg
from entraprint.keyvault import NO_HISTORY_NOTE, KvStore, op_classes_table, resolve_all
from entraprint.parser import iter_records, kv_from_records, kv_op_class, record_to_kv, records_from_body
from entraprint.synth import generate

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "docs" / "Azure-Key-Vault-EventHub-AuditEvent-Samples.md"
RID = "/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG-A/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-ONE"
OID = "http://schemas.microsoft.com/identity/claims/objectidentifier"


def _samples() -> list[dict]:
    out = []
    for b in re.findall(r"```json\n(.*?)```", SAMPLES.read_text(), re.S):
        try:
            rec = json.loads(b)
        except ValueError:
            continue
        if isinstance(rec, dict) and "records" not in rec:
            out.append(rec)
    return out


def _rec(op="SecretGet", status=200, identity=None, uri="https://kv-one.vault.azure.net/secrets/db-pass/abc123",
         t="2026-12-01T10:00:00.0000000Z", **kw):
    r = {"time": t, "resourceId": RID, "operationName": op, "category": "AuditEvent", "resultType": "Success",
         "resultSignature": "OK", "callerIpAddress": "10.1.2.3", "correlationId": f"c-{op}-{t}",
         "identity": identity if identity is not None else {"claim": {OID: "OID-1", "appid": "APP-1"}},
         "properties": {"id": uri, "requestUri": uri + "?api-version=7.4&sig=SECRET", "httpStatusCode": status,
                        "clientInfo": "azure-cli/2.55.0"}}
    r.update(kw)
    return r


# ------------------------------------------------------------------ parser

def test_sample_records_parse():
    recs = _samples()
    stats: dict = {}
    evs = [record_to_kv(r, stats) for r in recs]
    assert len(recs) >= 20 and all(e is not None for e in evs)
    by_op = {}
    for e in evs:
        by_op.setdefault(e.op, e)
    assert by_op["SecretGet"].cls == "read" and by_op["SecretList"].cls == "list"
    assert by_op["KeySign"].cls == "crypto" and by_op["KeyDelete"].cls == "delete"
    assert by_op["VaultAccessPolicyChangedEventGridNotification"].cls == "system"
    assert by_op["Authentication"].outcome == "unauth" and not by_op["Authentication"].oid
    assert any(e.outcome == "denied" and e.status == 403 for e in evs)
    get = by_op["SecretGet"]
    assert get.vault == "mykeyvault" and get.obj_kind == "secrets" and get.obj == "my-connection-string"
    assert stats["kv_events"] == len(recs)
    # the samples are not sign-ins or audit events, and the CISA matcher never sees them
    r = Records()
    r.add(recs)
    assert not r.signins and not r.audits and len(r.kv) == len(recs)


def test_no_query_strings_or_secret_values_kept():
    e = record_to_kv(_rec())
    blob = json.dumps([getattr(e, s) for s in e.__slots__], default=str)
    assert "?" not in blob and "SECRET" not in blob and "api-version" not in blob
    assert e.version == "abc123"


def test_case_insensitive_and_string_codes():
    r = {"TIME": "2026-12-01T10:00:00Z", "ResourceId": RID.lower(), "OperationName": "secretget",
         "Category": "auditevent", "ResultSignature": "Forbidden",
         "Identity": {"Claim": {"OID": "x-oid", "APPID": "x-app"}},
         "Properties": {"ID": "https://kv-one.vault.azure.net/secrets/a", "HttpStatusCode": "403"}}
    e = record_to_kv(r)
    assert e is not None and e.cls == "read" and e.status == 403 and e.outcome == "denied"
    assert e.oid == "x-oid" and e.appid == "x-app"
    assert kv_op_class("KEYSIGN") == "crypto" and kv_op_class("SomeNewThingGet") == "meta"
    assert kv_op_class("SomeNewThingPurge") == "purge" and kv_op_class("FooEventGridNotification") == "system"
    # the Records path takes "Category" too
    rr = Records()
    rr.add([r])
    assert len(rr.kv) == 1


def test_firewall_unauth_throttle_and_rejects():
    fw = record_to_kv(_rec(status=403, resultDescription="Client address is not authorized and caller is not a "
                                                         "trusted service."))
    assert fw.outcome == "firewall"
    assert record_to_kv(_rec(status=429)).outcome == "throttled"
    assert record_to_kv(_rec(op="Authentication", status=401, identity={})).outcome == "unauth"
    stats: dict = {}
    other = _rec(resourceId="/SUBSCRIPTIONS/1/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.STORAGE/STORAGEACCOUNTS/X")
    assert record_to_kv(other, stats) is None and stats["kv_rejected_resource"] == 1
    hsm = _rec(resourceId="/SUBSCRIPTIONS/1/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/MANAGEDHSMS/HSM1",
               op="KeyUnwrap", uri="https://hsm1.managedhsm.azure.net/keys/k1")
    e = record_to_kv(hsm)
    assert e is not None and e.vault.startswith("hsm:") and e.cls == "crypto"
    assert record_to_kv({"category": "AuditEvent"}, stats) is None   # no resource: rejected, no crash
    assert record_to_kv("not a dict") is None


def test_identity_shapes():
    appid_only = record_to_kv(_rec(identity={"claim": {"appid": "APP-ONLY"}}))
    assert appid_only.appid == "app-only" and not appid_only.oid
    upn = record_to_kv(_rec(identity={"claim": {OID: "O", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn":
                                                 "a@b.com"}}))
    assert upn.upn == "a@b.com"
    store = KvStore()
    store.workloads["sp:sp-1"] = ["sp", "svc-one", "app-only"]
    resolve_all([appid_only, upn], store=store)
    assert appid_only.entity == "sp:sp-1" and appid_only.display == "svc-one"
    assert upn.entity == "a@b.com" and upn.kind == "user"
    lone = record_to_kv(_rec(identity={"claim": {OID: "lonely", "idtyp": "app"}}))
    other = record_to_kv(_rec(identity={"claim": {"appid": "unknown-app"}}))
    anon = record_to_kv(_rec(identity={}))
    resolve_all([lone, other, anon])
    assert lone.entity == "sp:lonely" and other.entity == "kvcaller:unknown-app" and anon.entity == ""


def _activity(op, rid, body, corr="corr-1", t="2026-12-01T10:00:00Z"):
    ident = {"authorization": {"scope": rid, "action": op}, "claims": {OID: "admin-oid", "appid": "portal"}}
    start = {"time": t, "resourceId": rid, "operationName": op, "category": "Administrative", "resultType": "Start",
             "correlationId": corr, "identity": ident, "properties": {"requestbody": json.dumps(body)}}
    done = {"time": t.replace(":00Z", ":02Z"), "resourceId": rid, "operationName": op, "category": "Administrative",
            "resultType": "Success", "correlationId": corr, "identity": ident, "properties": {"statusCode": "OK"}}
    return [start, done]


def test_activity_log_changes():
    vault = RID.lower()
    pol = _activity("Microsoft.KeyVault/vaults/accessPolicies/write", vault + "/accesspolicies/add",
                    {"properties": {"accessPolicies": [{"objectId": "NEW-SP", "permissions": {"secrets": ["get", "list"]}}]}})
    weak = _activity("Microsoft.KeyVault/vaults/write", vault,
                     {"properties": {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Allow"},
                                     "enableRbacAuthorization": True}}, corr="c2")
    rg_role = _activity("Microsoft.Authorization/roleAssignments/write",
                        "/subscriptions/1111/resourcegroups/rg-a/providers/microsoft.authorization/roleassignments/r1",
                        {"properties": {"roleDefinitionId": "/x/b24988ac-6180-42a0-ab88-20f7382dd24c",
                                        "principalId": "P1", "principalType": "ServicePrincipal"}}, corr="c3")
    rg_other = _activity("Microsoft.Authorization/roleAssignments/write",
                         "/subscriptions/1111/resourcegroups/rg-a/providers/microsoft.authorization/roleassignments/r2",
                         {"properties": {"roleDefinitionId": "/x/acdd72a7-3385-48ef-bd42-f606fba81ae7",
                                         "principalId": "P2"}}, corr="c4")
    diag = _activity("Microsoft.Insights/diagnosticSettings/delete",
                     vault + "/providers/microsoft.insights/diagnosticsettings/to-siem", {}, corr="c5")
    stats: dict = {}
    evs = kv_from_records(pol + weak + rg_role + rg_other + diag, stats)
    by = {e.cls: e for e in evs}
    assert stats["activity_intermediate"] == 5 and stats["activity_rejected_role"] == 1
    assert by["access_policy"].target == "new-sp" and "policy new-sp=secrets:get,list" in by["access_policy"].detail
    assert "publicNetworkAccess=Enabled" in by["vault_write"].detail
    assert "networkAcls.defaultAction=Allow" in by["vault_write"].detail
    assert by["role_assignment"].target == "p1" and by["role_assignment"].scope == "resource_group"
    assert by["diag_delete"].detail[0] == "setting=to-siem"
    assert "_activity_bodies" in stats   # working state, hidden by kv_stats_view
    from entraprint.parser import kv_stats_view
    assert all(not k.startswith("_") for k in kv_stats_view(stats))
    # other Activity Log categories are cheap rejects
    assert record_to_kv({"category": "ServiceHealth"}, stats) is None and stats["activity_rejected_category"] == 1


ACTIVITY_SAMPLES = ROOT / "docs" / "Azure-Activity-Log-Samples-EventHubs.md"


@pytest.mark.skipif(not ACTIVITY_SAMPLES.exists(), reason="docs/Azure-Activity-Log-Samples-EventHubs.md not here")
def test_activity_log_sample_records():
    """The Activity Log samples (Event Hubs format): Key Vault changes are kept, other resources and
    categories are cheap rejects."""
    stats: dict = {}
    got = []
    for b in re.findall(r"```json\n(.*?)```", ACTIVITY_SAMPLES.read_text(), re.S):
        try:
            rec = json.loads(b)
        except ValueError:
            continue   # the commented skeleton
        for r in records_from_body(rec) if isinstance(rec, (dict, list)) and "records" in str(rec)[:20] else [rec]:
            e = record_to_kv(r, stats)
            if e is not None:
                got.append(e)
    kinds = sorted(e.cls for e in got)
    assert kinds == ["role_assignment", "vault_delete", "vault_write", "vault_write", "vault_write"]
    assert all(e.upn and e.oid for e in got)
    assert {e.outcome for e in got} == {"ok", "failed"}
    assert stats["activity_rejected_category"] == 4 and stats["activity_rejected_operation"] == 1


def test_event_hub_wrappers():
    body = [{"records": [_rec()], "EventProcessedUtcTime": "x"}, {"records": [_rec(op="SecretList")]}]
    assert len(records_from_body(body)) == 2
    assert len(records_from_body({"records": [_rec()]})) == 1
    assert {c for c in KV_CATEGORIES} == {"auditevent"} and "administrative" in ACTIVITY_CATEGORIES


def test_ops_table():
    rows = op_classes_table()
    classes = [r["class"] for r in rows]
    assert {"read", "list", "crypto", "write", "backup", "restore", "delete", "purge", "recover", "vault", "auth",
            "system"} <= set(classes)
    read = next(r for r in rows if r["class"] == "read")
    assert "keyget" in read["operations"] and "public" in read["note"]


# ------------------------------------------------------------------ the synthetic tenant, end to end

def _split(path: Path, keep_kv: bool) -> list[dict]:
    cats = KV_CATEGORIES | ACTIVITY_CATEGORIES
    return [r for r in iter_records([path]) if keep_kv or str(r.get("category", "")).lower() not in cats]


def _run(base_recs, live_recs, cfg=None, old_state=False, tmp=None):
    cfg = cfg or Config()
    b = Records()
    b.add(base_recs)
    state = build_baseline(b.aggs(cfg), cfg)
    if old_state:   # a baseline from before Key Vault support: profiles.json without "kv"
        state.save(tmp)
        p = tmp / "profiles.json"
        d = json.loads(p.read_text())
        d.pop("kv", None)
        p.write_text(json.dumps(d))
        state = State.load(tmp)
    live = Records()
    live.add(live_recs)
    aggs = live.aggs(state.cfg, state=state)
    rep = detect(aggs, state, detail=True)
    rep = finish(rep, Context(state.cfg, state, aggs, live.signins, live.audits, kv=live.kv, kv_stats=live.kv_stats))
    return state, aggs, rep


@pytest.fixture(scope="module")
def tenant(tmp_path_factory):
    d = tmp_path_factory.mktemp("kv")
    base, live = generate(d, seed=7)
    return base, live, _run(list(iter_records([base])), list(iter_records([live])))


def _kv_rows(rep):
    an = {x["session_id"]: x for x in rep["anomalies"]}
    return [(r, an.get(r["session_id"])) for r in rep["results"] if r.get("keyvault")]


def _find(rep, display, sig=None):
    for r, a in _kv_rows(rep):
        if r["display"] == display and (sig is None or any(s["kind"] == sig for s in r["signals"])):
            return r, a
    raise AssertionError(f"no Key Vault session of {display} with {sig}")


@pytest.mark.parametrize("who,sig", [
    ("Jane Citizen", "kv_bulk_read"),                 # (a) stolen token: list, then 25 reads in 4 minutes
    ("Jane Citizen", "kv_enum_then_read"),
    ("mi-app-web", "kv_new_vault"),                   # (b) a managed identity in a vault it never used
    ("svc-report-export", "kv_grant_then_use"),       # (c) access policy grant, used 10 minutes later
    ("Cloud Operations", "kv_access_grant"),
    ("svc-infra-automation", "kv_logging_disabled"),  # (d) logging off, deletes, a denied purge
    ("svc-infra-automation", "kv_delete_burst"),
    ("svc-infra-automation", "kv_purge"),
    ("svc-crm-sync", "kv_denied_then_success"),       # (e)
    ("Ravi Sharma", "kv_first_critical"),             # (f)
    ("svc-key-admin", "kv_crypto_unusual"),           # (g)
    ("svc-analytics", "kv_coverage_growth"),          # (i) low and slow
])
def test_planted_attacks_are_anomalies(tenant, who, sig):
    _, _, (_, _, rep) = tenant
    r, a = _find(rep, who, sig)
    assert a is not None and "KEYVAULT" in a["types"]
    assert a["analysis"]["verdict"] in ("suspicious", "likely_malicious")
    s = next(s for s in a["signals"] if s["kind"] == sig)
    assert any(c.startswith("KV-") for c in s["catalogue"])
    assert any(t.startswith(("T1555", "T1098", "T1562", "T1485", "T1078", "T1553")) for t in a["analysis"]["attack_techniques"])


def test_routine_workloads_are_not_anomalies(tenant):
    _, _, (_, _, rep) = tenant
    quiet = {"svc-orders-api", "svc-secret-rotator", "svc-release-pipeline", "svc-finance-etl", "mi-batch-legacy",
             "svc-codesign"}
    for r, a in _kv_rows(rep):
        if r["display"] in quiet:
            assert a is None, (r["display"], [s["text"] for s in r["signals"]])


def test_keyvault_block(tenant):
    _, _, (_, _, rep) = tenant
    b = rep["blocks"]["keyvault"]
    assert b["available"] and b["history"]
    kinds = {f["kind"] for f in b["findings"]}
    assert {"kv_silence", "kv_unauth_probing", "kv_logging_disabled"} <= kinds
    sil = next(f for f in b["findings"] if f["kind"] == "kv_silence")
    assert sil["vault"] == "kv-legacy" and sil["severity"] == 3 and "KV-015" in sil["catalogue"]
    probe = next(f for f in b["findings"] if f["kind"] == "kv_unauth_probing")
    assert probe["ip"] == "192.0.2.150"
    # the SDK's bearer challenge from the web app's own address is not probing
    assert all(p["ip"] != "20.53.110.60" for p in b["probing"])
    v = {x["vault"]: x for x in b["vaults"]}
    assert v["kv-legacy"]["silence"] and v["kv-finance"]["subscription"] and v["kv-finance"]["resource_group"]
    assert v["kv-finance"]["anomalous_sessions"]
    assert any(c["kind"] == "access_policy" and c["anomalous"] for c in b["changes"])
    assert b["parse"]["kv_events"] > 0 and b["parse"]["kv_duplicates"] > 0
    assert all(not k.startswith("_") for k in b["parse"])
    assert len(b["not_covered"]) >= 3
    # each anomaly with Key Vault events carries its compact Key Vault aggregate
    jane = next(a for a in rep["anomalies"] if a["display"] == "Jane Citizen")
    assert jane["keyvault"]["secrets_read"] == 25 and jane["keyvault"]["read_burst"] == 25


def test_baseline_learns_kv_profiles(tenant, tmp_path):
    _, _, (state, _, _) = tenant
    kv = state.profiles.kv
    assert kv.history and "kv-app-prod" in kv.vaults
    web = next(e for e, w in kv.workloads.items() if w[1] == "mi-app-web")
    assert "kv-app-prod" in kv.identities[web]["vaults"]
    assert kv.vault_rate("kv-legacy")[0] > 0.9      # polled every 15 minutes
    state.save(tmp_path)
    again = State.load(tmp_path)
    assert again.profiles.kv.to_dict() == kv.to_dict()


def test_non_kv_sessions_are_unchanged(tenant):
    """The same sign-ins and audit records with and without the Key Vault records: every session
    without Key Vault events has the same fingerprint, signals, vector, score and verdict."""
    base, live, (_, aggs_kv, rep_kv) = tenant
    _, aggs0, rep0 = _run(_split(base, False), _split(live, False))
    with_kv = {a.session_id for a in aggs_kv if a.kv}
    r0 = {r["session_id"]: r for r in rep0["results"]}
    rk = {r["session_id"]: r for r in rep_kv["results"]}
    a0 = {a["session_id"]: a for a in rep0["anomalies"]}
    ak = {a["session_id"]: a for a in rep_kv["anomalies"]}
    same = 0
    for sid, r in rk.items():
        if sid in with_kv:
            continue
        assert sid in r0, sid
        x = r0[sid]
        # the session's own fingerprint and vector are byte for byte the same; its nearest-neighbour
        # score may move when its nearest baseline session is one with Key Vault activity
        for k in ("fingerprint", "signals", "vector", "features", "types"):
            if k in r:
                assert r[k] == x[k], (sid, k)
        assert (sid in ak) == (sid in a0)
        if sid in ak:
            assert ak[sid]["analysis"]["verdict"] == a0[sid]["analysis"]["verdict"]
            assert ak[sid]["analysis"]["risk_score"] == a0[sid]["analysis"]["risk_score"]
        same += 1
    assert same > 100
    assert "keyvault" not in rep0["blocks"]


def test_kv_switch_off_equals_no_kv_records(tenant):
    base, live, _ = tenant
    cfg = Config()
    cfg.kv = False
    _, aggs_off, rep_off = _run(list(iter_records([base])), list(iter_records([live])), cfg=cfg)
    _, aggs0, rep0 = _run(_split(base, False), _split(live, False))
    assert not any(a.kv for a in aggs_off) and "keyvault" not in rep_off["blocks"]
    assert [a.session_id for a in aggs_off] == [a.session_id for a in aggs0]
    assert len(rep_off["anomalies"]) == len(rep0["anomalies"])


def test_synth_without_kv_is_the_old_tenant(tmp_path):
    b0, l0 = generate(tmp_path / "a", seed=3, kv=False)
    b1, l1 = generate(tmp_path / "b", seed=3)
    for x, y in ((b0, b1), (l0, l1)):
        old, new = x.read_bytes(), y.read_bytes()
        assert new.startswith(old) and len(new) > len(old)


def test_old_baseline_without_kv_history(tenant, tmp_path):
    base, live, _ = tenant
    _, aggs, rep = _run(list(iter_records([base])), list(iter_records([live])), old_state=True, tmp=tmp_path)
    b = rep["blocks"]["keyvault"]
    assert not b["history"] and NO_HISTORY_NOTE in b["notes"][0]
    assert not any(f["kind"] == "kv_silence" for f in b["findings"])
    for r, _ in _kv_rows(rep):
        kinds = {s["kind"] for s in r["signals"]}
        assert not kinds & {"kv_new_vault", "kv_new_object", "kv_coverage_growth", "kv_first_critical"}
        assert NO_HISTORY_NOTE in r["fingerprint"]
    # what needs no history still fires: bulk extraction, logging off, grant then use
    kinds = {s["kind"] for r, _ in _kv_rows(rep) for s in r["signals"]}
    assert {"kv_bulk_read", "kv_logging_disabled", "kv_grant_then_use"} <= kinds


def test_hashed_names_and_critical_before_hashing():
    cfg = Config()
    cfg.kv_hash_names = True
    recs = [_rec(uri=f"https://kv-one.vault.azure.net/secrets/prod-db-password/v{i}",
                 t=f"2026-12-01T10:00:0{i}.0Z") for i in range(3)]
    r = Records()
    r.add(recs)
    aggs = r.aggs(cfg)
    (a,) = aggs
    objs = list(a.kv["objects"].values())
    assert objs[0]["name"].startswith("h:") and objs[0]["crit"]
    assert "prod-db-password" not in json.dumps(a.kv)
    fp = fingerprint_agg(a, State.__new__(State).__class__ and build_baseline([], cfg).profiles, cfg)
    assert "prod-db-password" not in fp.text


def test_kv_only_session_and_text():
    r = Records()
    r.add([_rec(t=f"2026-12-01T10:0{i}:00.0Z", uri=f"https://kv-one.vault.azure.net/secrets/s{i}") for i in range(4)])
    (a,) = r.aggs(Config())
    assert a.entity == "kvcaller:oid-1" and not a.edges and a.kv["events"] == 4
    fp = fingerprint_agg(a, build_baseline([], Config()).profiles, Config())
    assert "no sign-in in the session" in fp.text and "Key Vault: 4 requests" in fp.text
    assert "kv" in fp.tokens and fp.features["keyvault"]["notes"] == [NO_HISTORY_NOTE]
    d = a.to_dict()
    assert d["kv"]["events"] == 4


def test_event_hub_sink_keeps_key_vault_records(tmp_path):
    from entraprint.eventhub import JsonlSink
    vault = RID.lower()
    nsg = {"time": "2026-12-01T10:00:00Z", "category": "Administrative", "resultType": "Success",
           "operationName": "Microsoft.Network/networkSecurityGroups/write",
           "resourceId": "/subscriptions/1/resourcegroups/rg/providers/microsoft.network/networksecuritygroups/n"}
    health = {"time": "2026-12-01T10:00:00Z", "category": "ResourceHealth", "resourceId": RID}
    recs = [_rec(), _rec(op="SecretList")] + _activity("Microsoft.KeyVault/vaults/write", vault, {}) + [nsg, health]
    sink = JsonlSink(tmp_path)
    assert sink.write_bodies([json.dumps({"records": recs})]) == 4
    assert sink.stats["skipped_records"] == 2 and sink.stats["AuditEvent"] == 2 and sink.stats["Administrative"] == 2
    kept = list(iter_records(sorted(tmp_path.glob("*.jsonl"))))
    r = Records()
    r.add(kept)
    assert len(r.kv) == 3 and r.kv_stats["activity_intermediate"] == 1


def test_activity_body_joins_in_any_order():
    """Splunk returns newest first: the result record comes before its Start record (which has
    the request body). The change gets its details either way."""
    vault = RID.lower()
    pol = _activity("Microsoft.KeyVault/vaults/accessPolicies/write", vault + "/accesspolicies/add",
                    {"properties": {"accessPolicies": [{"objectId": "NEW-SP", "permissions": {"secrets": ["get"]}}]}})
    rg_other = _activity("Microsoft.Authorization/roleAssignments/write",
                         "/subscriptions/1111/resourcegroups/rg-a/providers/microsoft.authorization/roleassignments/r2",
                         {"properties": {"roleDefinitionId": "/x/acdd72a7-3385-48ef-bd42-f606fba81ae7",
                                         "principalId": "P2"}}, corr="c4")
    for recs in (pol + rg_other, list(reversed(pol + rg_other))):
        r = Records()
        for x in recs:          # one record per batch, as Splunk's chunks may cut them
            r.add([x])
        evs = r.resolve_kv(Config())
        assert [e.cls for e in evs] == ["access_policy"] and evs[0].target == "new-sp"
        assert "policy new-sp=secrets:get" in evs[0].detail and not evs[0].pending
        assert r.kv_stats["activity_events"] == 1 and r.kv_stats["activity_rejected_role"] == 1
