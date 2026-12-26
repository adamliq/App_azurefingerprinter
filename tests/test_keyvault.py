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
    # other Activity Log categories are cheap rejects; context categories not about Key Vault too
    assert record_to_kv({"category": "Autoscale"}, stats) is None and stats["activity_rejected_category"] == 1
    assert record_to_kv({"category": "ServiceHealth"}, stats) is None and stats["context_rejected_service_health"] == 1
    assert "_kv_context" not in stats


ACTIVITY_SAMPLES = ROOT / "docs" / "Azure-Activity-Log-Samples-EventHubs.md"


@pytest.mark.skipif(not ACTIVITY_SAMPLES.exists(), reason="docs/Azure-Activity-Log-Samples-EventHubs.md not here")
def test_activity_log_sample_records():
    """The Activity Log samples (Event Hubs format): Key Vault changes are kept, other resources are
    cheap rejects, and every sample of the context categories (sections 3-5: Service Health, Resource
    Health, Defender, Policy) is Key Vault context."""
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
    assert "activity_rejected_category" not in stats and stats["activity_rejected_operation"] == 1
    from entraprint.parser import kv_context, kv_regions
    allctx = kv_context(stats)
    ctx = {c.kind: c for c in allctx}
    assert sorted(ctx) == ["defender", "policy", "resource_health", "service_health"] and stats["context_events"] == 5
    sh, rh, po = ctx["service_health"], ctx["resource_health"], ctx["policy"]
    # section 4: the supplied (unofficial) alert, whose resourceId is the vault, and the documented shape
    df, doc = sorted((c for c in allctx if c.kind == "defender"), key=lambda c: c.alert_type, reverse=True)
    assert sh.regions == ("australiaeast",) and sh.bad and sh.tracking == "KV-AUE-20241112" and not sh.vault
    assert rh.vault == "mykeyvault" and rh.status == "Available" and rh.recovered and not rh.bad
    assert df.vault == "mykeyvault" and df.alert_type == "KeyVault.SuspiciousAccess" and df.compromised == "mykeyvault"
    assert df.regions == () and df.severity == "Medium"   # Defender's location is never the vault's region
    assert doc.vault == "mykeyvault" and doc.alert_type == "" and doc.rg == "rg-001" and doc.status == "Active"
    assert doc.title == "Access from a suspicious IP address to a key vault" and doc.severity == "Medium"
    assert doc.text.startswith("A key vault was accessed") and doc.ips == ("203.0.113.50",)
    assert doc.principals == ("user@contoso.com", "00aa00aa-bb11-cc22-dd33-44ee44ee44ee")
    assert doc.id == "ctx|defender|2517362339221111111_0a1b2c3d-1111-2222-3333-444455556666"
    assert po.vault == "mykeyvault" and po.status == "NonCompliant" and po.recovery and po.assignment == "KeyVault-SoftDelete"
    assert kv_regions(stats)["mykeyvault"] == "australiaeast"   # from the vault write's location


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
    from entraprint.config import KV_CONTEXT_CATEGORIES
    cats = KV_CATEGORIES | ACTIVITY_CATEGORIES | KV_CONTEXT_CATEGORIES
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
    base, live = generate(d, seed=7, st=False)   # the Key Vault tenant (storage: tests/test_storage.py)
    return base, live, _run(list(iter_records([base])), list(iter_records([live])))


def _kv_rows(rep):
    an = {x["session_id"]: x for x in rep["anomalies"]}
    return [(r, an.get(r["session_id"])) for r in rep["results"] if r.get("keyvault")]


def _find(rep, display, sig=None):
    """The identity's Key Vault session with that signal, an anomalous one first."""
    hits = [(r, a) for r, a in _kv_rows(rep)
            if r["display"] == display and (sig is None or any(s["kind"] == sig for s in r["signals"]))]
    if not hits:
        raise AssertionError(f"no Key Vault session of {display} with {sig}")
    return next(((r, a) for r, a in hits if a is not None), hits[0])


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
    without Key Vault events has the same fingerprint, signals, vector, types and verdict."""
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
    # By design a Key Vault event extends its identity's session, so a few sign-in-only sessions of
    # the run without Key Vault records are absorbed into a Key Vault session: each must be covered
    # by a session of the same identity that has Key Vault events. (Archetypes, neighbour lists and
    # what follows from them are context computed over all sessions, Key Vault ones included: they
    # can differ and are not part of this invariant; README "Azure Key Vault".)
    kv_by_entity = {}
    for a in aggs_kv:
        if a.kv:
            kv_by_entity.setdefault(a.entity, []).append(a)
    absorbed = [x for sid, x in r0.items() if sid not in rk]
    for x in absorbed:
        assert any(a.start <= x["start"] and x["end"] <= a.end for a in kv_by_entity.get(x["entity"], ())), x["session_id"]
    assert len(absorbed) < 10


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
    b0, l0 = generate(tmp_path / "a", seed=3, kv=False, st=False)
    b1, l1 = generate(tmp_path / "b", seed=3, st=False)
    for x, y in ((b0, b1), (l0, l1)):
        old, new = x.read_bytes(), y.read_bytes()
        assert new.startswith(old) and len(new) > len(old)


def test_old_baseline_without_kv_history(tenant, tmp_path):
    base, live, _ = tenant
    # a baseline built before Key Vault support: from the sign-ins and audit records only, saved
    # without "kv" in profiles.json; the live day has the Key Vault records
    _, aggs, rep = _run(_split(base, False), list(iter_records([live])), old_state=True, tmp=tmp_path)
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
    # Key Vault stays out of the vectors until the baseline is rebuilt, and pace relative to an
    # identity's (unknown) history is capped at 2: the routine workloads are not flagged
    quiet = {"svc-orders-api", "svc-secret-rotator", "svc-release-pipeline", "svc-finance-etl", "mi-batch-legacy",
             "svc-codesign"}
    for r, a in _kv_rows(rep):
        if r["display"] in quiet and not any(s["kind"] in ("kv_new_vault", "kv_denied_then_success")
                                             for s in r["signals"]):
            assert a is None, (r["display"], [(s["kind"], s["severity"]) for s in r["signals"]])
        for s in r["signals"]:
            if s["kind"] in ("kv_bulk_read", "kv_enum_then_read", "kv_cross_vault"):
                assert s["severity"] <= 2 and "rebuild" in s["text"]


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
    # no Key Vault history in the baseline: Key Vault stays out of the vector (an old baseline has
    # no session with these tokens), and the features say why
    assert "kv" not in fp.tokens and not any(k.startswith(("kv:", "sig:kv_")) for k in fp.tokens)
    assert fp.features["keyvault"]["notes"] == [NO_HISTORY_NOTE]
    prof = build_baseline([], Config()).profiles
    prof.kv_vectors = True   # a baseline with Key Vault history
    assert "kv" in fingerprint_agg(a, prof, Config()).tokens
    d = a.to_dict()
    assert d["kv"]["events"] == 4


def test_event_hub_sink_keeps_key_vault_records(tmp_path):
    from entraprint.eventhub import JsonlSink
    vault = RID.lower()
    nsg = {"time": "2026-12-01T10:00:00Z", "category": "Administrative", "resultType": "Success",
           "operationName": "Microsoft.Network/networkSecurityGroups/write",
           "resourceId": "/subscriptions/1/resourcegroups/rg/providers/microsoft.network/networksecuritygroups/n"}
    health = {"time": "2026-12-01T10:00:00Z", "category": "ResourceHealth", "resourceId": RID,
              "properties": {"currentHealthStatus": "Unavailable"}}
    vm_health = {"time": "2026-12-01T10:00:00Z", "category": "ResourceHealth",
                 "resourceId": "/subscriptions/1/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm1"}
    sql_incident = {"time": "2026-12-01T10:00:00Z", "category": "ServiceHealth", "resourceId": "/subscriptions/1",
                    "properties": {"title": "SQL degraded", "service": "SQL Database", "region": "Australia East"}}
    recs = [_rec(), _rec(op="SecretList")] + _activity("Microsoft.KeyVault/vaults/write", vault, {}) + \
        [nsg, health, vm_health, sql_incident]
    sink = JsonlSink(tmp_path)
    assert sink.write_bodies([json.dumps({"records": recs})]) == 5
    assert sink.stats["skipped_records"] == 3 and sink.stats["AuditEvent"] == 2 and sink.stats["Administrative"] == 2
    assert sink.stats["ResourceHealth"] == 1   # the vault's health is Key Vault context; the VM's is not kept
    kept = list(iter_records(sorted(tmp_path.glob("*.jsonl"))))
    r = Records()
    r.add(kept)
    assert len(r.kv) == 3 and r.kv_stats["activity_intermediate"] == 1
    assert [c.vault for c in r.kv_context] == ["kv-one"] and r.kv_context[0].bad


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


# ------------------------------------------------------------------ review fixes

def _shift(rec: dict, t: str, corr: str) -> dict:
    x = json.loads(json.dumps(rec))
    x["time"], x["correlationId"] = t, corr
    return x


def _signals_of(rep, entity_part):
    an = {x["session_id"]: x for x in rep["anomalies"]}
    return [(r, an.get(r["session_id"])) for r in rep["results"] if entity_part in r["entity"]]


def test_reapplied_grant_before_a_poll_is_not_grant_then_use(tenant):
    """The live day re-applies kv-crm's access policy and role assignment ten minutes before
    svc-crm-sync's poll (synth_kv): the same access it has had for weeks, so no grant, no "grant then
    use", no anomaly. A re-apply to a principal that already uses another vault (no remembered
    policies there) is not one either."""
    base, live, (_, _, rep) = tenant
    for r, a in _kv_rows(rep):
        kinds = {s["kind"]: s["severity"] for s in r["signals"]}
        if r["display"] == "svc-crm-sync":
            assert "kv_grant_then_use" not in kinds
        if r["display"] == "Cloud Operations" and "kv-crm" in json.dumps(r.get("keyvault")):
            assert kinds.get("kv_access_grant") == 1 and a is None
    # the reviewer's case: the routine kv-crm policy re-targeted to mi-batch-legacy on kv-legacy,
    # four minutes before one of its polls
    recs = [r for r in iter_records([base]) if r.get("category") == "Administrative"
            and "ACCESSPOLICIES" in r["operationName"] and "KV-CRM" in r["resourceId"]][:2]
    mi = "8293a4b5-c6d7-48e9-f0a1-b2c3d4e5f607"
    extra = [json.loads(json.dumps(_shift(r, t, "re-1")).replace("KV-CRM", "KV-LEGACY").replace("kv-crm", "kv-legacy")
                        .replace("b5c6d7e8-f9a0-4b12-c3d4-e5f60718293a", mi))
             for r, t in zip(recs, ("2026-12-14T22:00:00.0000000Z", "2026-12-14T22:00:01.0000000Z"))]
    _, _, rep2 = _run(list(iter_records([base])), list(iter_records([live])) + extra)
    for r, a in _signals_of(rep2, mi):
        assert not any(s["kind"] == "kv_grant_then_use" and s["severity"] == 3 for s in r["signals"])
        assert a is None or "KEYVAULT" not in a["types"]


def _vault_put(t, corr, body):
    return _activity("Microsoft.KeyVault/vaults/write", RID.lower(), body, corr=corr, t=t)


def _full_body(rbac=False, pna="Enabled", action="Allow", days=7, pol=("mi-web",)):
    return {"location": "australiaeast", "properties": {
        "enableRbacAuthorization": rbac, "enableSoftDelete": True, "softDeleteRetentionInDays": days,
        "publicNetworkAccess": pna, "networkAcls": {"defaultAction": action, "bypass": "AzureServices"},
        "accessPolicies": [{"objectId": o, "permissions": {"secrets": ["get", "list"]}} for o in pol]}}


def _kv_signals(base_recs, live_recs):
    b = Records()
    b.add(base_recs)
    state = build_baseline(b.aggs(Config()), Config())
    lv = Records()
    lv.add(live_recs)
    aggs = lv.aggs(state.cfg, state=state)
    out = {}
    for a in aggs:
        if a.kv:
            fp = fingerprint_agg(a, state.profiles, state.cfg)
            out.setdefault(a.entity, []).extend((s.kind, s.severity, s.text) for s in fp.signals if s.kind.startswith("kv_"))
    return out, state


def test_vault_write_signals_transitions_not_presence():
    """An infrastructure-as-code apply re-sends the whole vault definition: an unchanged apply raises
    nothing above severity 1; a real change (RBAC flipped, network opened, retention cut, a new access
    policy) is signalled as a change."""
    base = [r for d in range(1, 8) for r in _vault_put(f"2026-12-0{d}T10:00:00Z", f"b{d}", _full_body(pna="Disabled",
                                                                                                        action="Deny", days=90))]
    same, _ = _kv_signals(base, _vault_put("2026-12-09T10:00:00Z", "l1", _full_body(pna="Disabled", action="Deny", days=90)))
    assert all(sev <= 1 for sigs in same.values() for _, sev, _ in sigs), same
    assert not any(k == "kv_access_grant" and sev > 1 for sigs in same.values() for k, sev, _ in sigs)
    changed, state = _kv_signals(base, _vault_put("2026-12-09T10:00:00Z", "l2",
                                                  _full_body(rbac=True, pna="Enabled", action="Allow", days=7,
                                                             pol=("mi-web", "new-sp"))))
    assert state.profiles.kv.config["kv-one"]["fields"]["publicNetworkAccess"] == "Disabled"
    kinds = {k: sev for sigs in changed.values() for k, sev, _ in sigs}
    assert kinds["kv_rbac_model_change"] == 3 and kinds["kv_network_weakened"] == 3 and kinds["kv_recover_ctrl"] == 2
    grants = [t for sigs in changed.values() for k, _, t in sigs if k == "kv_access_grant"]
    assert len(grants) == 1 and "new-sp" in grants[0]   # only the new policy is a grant
    # no history of the vault: an open network is reported as such, at most severity 2
    unknown, _ = _kv_signals([], _vault_put("2026-12-09T10:00:00Z", "l3", _full_body()))
    assert all(sev <= 2 for sigs in unknown.values() for _, sev, _ in sigs)


def test_shared_correlation_deployment_bodies_stay_with_their_operation():
    """An ARM/Bicep deployment gives every resource operation the same correlation id: each Start
    record's body must join its own operation's result, in either record order."""
    v = "/subscriptions/1111/resourcegroups/rg-a/providers/microsoft.keyvault/vaults/kv-one"
    ident = {"claims": {OID: "deployer", "appid": "app", "idtyp": "app"}}

    def rec(op, rid, rt, t, body=None):
        p = {} if rt == "Start" else {"statusCode": "OK"}
        if body is not None:
            p["requestbody"] = json.dumps(body)
        return {"time": t, "resourceId": rid, "operationName": op, "category": "Administrative", "resultType": rt,
                "correlationId": "DEPLOY-1", "identity": ident, "properties": p}

    weak = {"properties": {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Allow"}}}
    diag = {"properties": {"workspaceId": "/x/ws", "logs": [{"category": "AuditEvent", "enabled": True}]}}
    role = {"properties": {"roleDefinitionId": "/x/4633458b-17de-408a-b874-0445c86b69e6", "principalId": "NEWP",
                           "principalType": "ServicePrincipal"}}
    ra = v + "/providers/microsoft.authorization/roleassignments/r1"
    ds = v + "/providers/microsoft.insights/diagnosticsettings/d1"
    recs = [rec("Microsoft.KeyVault/vaults/write", v, "Start", "2026-12-01T10:00:00Z", weak),
            rec("Microsoft.Authorization/roleAssignments/write", ra, "Start", "2026-12-01T10:00:01Z", role),
            rec("Microsoft.Insights/diagnosticSettings/write", ds, "Start", "2026-12-01T10:00:02Z", diag),
            rec("Microsoft.KeyVault/vaults/write", v, "Success", "2026-12-01T10:00:05Z"),
            rec("Microsoft.Authorization/roleAssignments/write", ra, "Success", "2026-12-01T10:00:06Z"),
            rec("Microsoft.Insights/diagnosticSettings/write", ds, "Success", "2026-12-01T10:00:07Z")]
    for order in (recs, list(reversed(recs))):
        evs = {e.cls: e for e in kv_from_records(order)}
        assert set(evs) == {"vault_write", "role_assignment", "diag_write"}
        assert "publicNetworkAccess=Enabled" in evs["vault_write"].detail
        assert evs["role_assignment"].target == "newp" and "role=Key Vault Secrets User" in evs["role_assignment"].detail
        assert "logs=AuditEvent" in evs["diag_write"].detail and not any(e.pending for e in evs.values())


def test_new_principal_reading_a_critical_secret(tenant):
    """A service principal the baseline never saw (no sign-in in the window: a new or stolen one)
    reads one critical secret: severity 3, a KEYVAULT anomaly (catalogue KV-005 / KV-028)."""
    base, live, _ = tenant
    tmpl = next(r for r in iter_records([live]) if r.get("category") == "AuditEvent" and r["operationName"] == "SecretGet"
                and r.get("identity", {}).get("claim"))
    x = _shift(tmpl, "2026-12-15T02:10:10.0000000Z", "new-1")
    x["resourceId"] = x["resourceId"].rsplit("/", 1)[0] + "/KV-APP-PROD"
    x["identity"] = {"claim": {OID: "99999999-0000-4000-8000-000000000001", "appid": "99999999-aaaa", "idtyp": "app"}}
    x["callerIpAddress"] = "198.51.100.9"
    x["properties"]["id"] = "https://kv-app-prod.vault.azure.net/secrets/prod-db-password/abcdef"
    _, _, rep = _run(list(iter_records([base])), list(iter_records([live])) + [x])
    ((r, a),) = _signals_of(rep, "99999999-0000")
    sev = {s["kind"]: s["severity"] for s in r["signals"]}
    assert sev["kv_first_critical"] == 3 and a is not None and "KEYVAULT" in a["types"]


def test_keyget_of_a_critical_key_is_not_key_export(tenant):
    """KeyGet returns the public key only: never severity 3. The signer fetching its own key raises nothing."""
    base, live, _ = tenant
    sign = next(r for r in iter_records([live]) if r.get("category") == "AuditEvent" and r["operationName"] == "KeySign")
    x = _shift(sign, "2026-12-14T22:01:45.0000000Z", "kg-1")
    x["operationName"] = "KeyGet"
    y = _shift(x, "2026-12-15T04:00:00.0000000Z", "kg-2")   # a user who never touched the key
    y["identity"] = {"claim": {OID: "11111111-2222-4333-8444-555555555555",
                               "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "someone@example.com"}}
    _, _, rep = _run(list(iter_records([base])), list(iter_records([live])) + [x, y])
    for r, a in _kv_rows(rep):
        for s in r["signals"]:
            if s["kind"] == "kv_first_critical" and "release-signing-key" in s["text"]:
                assert s["severity"] == 1 and "public key" in s["text"]
        if r["display"] == "svc-codesign":
            assert not any(s["kind"] == "kv_first_critical" for s in r["signals"])
    who = [r for r, _ in _signals_of(rep, "someone@example.com")]
    assert any(s["kind"] == "kv_first_critical" and s["severity"] == 1 for r in who for s in r["signals"])


def test_group_or_unknown_grant_target_is_not_fresh(tenant):
    base, live, _ = tenant
    recs = [r for r in iter_records([base]) if r.get("category") == "Administrative"
            and "ACCESSPOLICIES" in r["operationName"] and "KV-CRM" in r["resourceId"]][:2]
    grp = "77777777-1111-4222-8333-444444444444"
    extra = [json.loads(json.dumps(_shift(r, t, "grp-1")).replace("b5c6d7e8-f9a0-4b12-c3d4-e5f60718293a", grp))
             for r, t in zip(recs, ("2026-12-15T00:45:00.0000000Z", "2026-12-15T00:45:01.0000000Z"))]
    _, _, rep = _run(list(iter_records([base])), list(iter_records([live])) + extra)
    grants = [s for r, _ in _kv_rows(rep) for s in r["signals"] if s["kind"] == "kv_access_grant" and grp in s["text"]]
    assert grants and all(s["severity"] == 2 and "group or a principal" in s["text"] for s in grants)
    # the planted grant to a service principal created in the run's AuditLogs stays severity 3
    assert any(s["severity"] == 3 and "created in this run" in s["text"]
               for r, _ in _kv_rows(rep) for s in r["signals"] if s["kind"] == "kv_access_grant")


def _ci_night(d):
    def rec(op, name, t):
        return {"time": t, "category": "AuditEvent", "resourceId": RID.replace("KV-ONE", "KV-CI"), "operationName": op,
                "resultType": "Success", "resultSignature": "OK", "callerIpAddress": "20.1.1.1",
                "correlationId": f"{op}{name}{t}", "identity": {"claim": {OID: "cicd-oid", "appid": "cicd-app",
                                                                           "idtyp": "app"}},
                "properties": {"id": f"https://kv-ci.vault.azure.net/secrets/{name}", "httpStatusCode": 200,
                               "clientInfo": "terraform/1.9"}}
    out = []
    for i, n in enumerate("abcd"):
        out += [rec("SecretSet", n, f"2026-12-{d:02d}T02:00:{i:02d}Z"), rec("SecretGet", n, f"2026-12-{d:02d}T02:01:{i:02d}Z")]
    for i, n in enumerate("abcd"):
        out += [rec("SecretDelete", n, f"2026-12-{d:02d}T03:00:{i:02d}Z"),
                rec("SecretPurge", n, f"2026-12-{d:02d}T03:00:{i + 30:02d}Z")]
    return out


def test_routine_purge_of_an_ephemeral_environment():
    """A CI principal that deletes and purges the same vault's secrets every night: not severity 3.
    The same purge in a vault it never purged in is."""
    base = [r for d in range(1, 15) for r in _ci_night(d)]
    sigs, _ = _kv_signals(base, _ci_night(15))
    assert max(sev for k, sev, _ in sigs["sp:cicd-oid"] if k == "kv_purge") <= 2
    other = [json.loads(json.dumps(r).replace("KV-CI", "KV-OTHER").replace("kv-ci.", "kv-other.")) for r in _ci_night(15)]
    sigs, _ = _kv_signals(base, other)
    assert max(sev for k, sev, _ in sigs["sp:cicd-oid"] if k == "kv_purge") == 3


def test_resolution_order_delegated_token_is_not_the_app():
    """An unknown user object id with an app id that maps to a known service principal is a user
    acting through that app, not the service principal."""
    store = KvStore()
    store.workloads["sp:11111111-sp"] = ["sp", "svc-webapp", "app-shared"]
    ev = record_to_kv(_rec(identity={"claim": {OID: "aaaaaaaa-user", "appid": "app-shared", "idtyp": "user"}}))
    app_only = record_to_kv(_rec(identity={"claim": {"appid": "app-shared"}}))
    app_tok = record_to_kv(_rec(identity={"claim": {OID: "bbbb-app", "appid": "app-shared", "idtyp": "app"}}))
    resolve_all([ev, app_only, app_tok], store=store)
    assert ev.entity == "kvcaller:aaaaaaaa-user"
    assert app_only.entity == "sp:11111111-sp"
    assert app_tok.entity == "sp:bbbb-app"


def test_identity_profile_caps():
    from types import SimpleNamespace

    from entraprint import keyvault as K
    from entraprint.aggregate import SessionAgg
    store = KvStore()
    old = (K.ID_VAULTS_MAX, K.ID_CRYPTO_KEYS_MAX, K.ID_VOPS_MAX)
    K.ID_VAULTS_MAX, K.ID_CRYPTO_KEYS_MAX, K.ID_VOPS_MAX = 3, 3, 4
    try:
        for i in range(6):
            evs = [record_to_kv(_rec(op="KeySign", t=f"2026-12-01T10:0{i}:00Z",
                                     resourceId=RID.replace("KV-ONE", f"KV-{i}"),
                                     uri=f"https://kv-{i}.vault.azure.net/keys/k{i}/v1"))]
            resolve_all(evs)
            kv = K.aggregate_kv(evs, Config())
            agg = SessionAgg(session_id=f"s{i}", entity="kvcaller:oid-1", display="x", kind="sp", start=evs[0].ts,
                             end=evs[0].ts, events=0, truncated=0, kv=kv)
            store.update(agg)
        p = store.identities["kvcaller:oid-1"]
        assert list(p["vaults"]) == ["kv-3", "kv-4", "kv-5"] and len(p["crypto_keys"]) == 3 and len(p["vops"]) == 4
        assert store.dropped["identity_vaults"] == 3 and store.dropped["identity_crypto_keys"] == 3
        assert SimpleNamespace  # noqa
    finally:
        K.ID_VAULTS_MAX, K.ID_CRYPTO_KEYS_MAX, K.ID_VOPS_MAX = old


def test_keyvault_block_for_the_page(tenant):
    # what the page's Key Vault tab reads beyond the findings: the catalogue's coverage rows with this run's
    # hits, each vault's hourly timeline by class, each principal's breadth against its baseline profile
    _, _, (_, _, rep) = tenant
    b = rep["blocks"]["keyvault"]
    cov = {r["id"]: r for r in b["coverage"]}
    assert len(cov) == 31 and list(cov)[0] == "KV-001" and cov["KV-029"]["status"] == "no"
    assert cov["KV-004"]["hits"] >= 1 and "kv_bulk_read" in cov["KV-004"]["signals"]
    assert cov["KV-015"]["hits"] >= 2          # the silence and logging findings count too
    v = {x["vault"]: x for x in b["vaults"]}
    tl = v["kv-app-prod"]["timeline"]
    assert tl and all(isinstance(h, int) for h, _ in tl) and [h for h, _ in tl] == sorted(h for h, _ in tl)
    assert sum(sum(c.values()) for _, c in tl) == v["kv-app-prod"]["events"]
    p = {x["display"]: x for x in b["principals"]}
    assert p["Jane Citizen"]["objects"] == 25 and p["Jane Citizen"]["read_burst"] == 25
    assert p["mi-app-web"]["baseline"]["breadth"] >= 1 and p["mi-app-web"]["baseline"]["sessions"] >= 1


def test_keyvault_timeline_keeps_the_newest_hours():
    # 60 days of one read a day, then a 500-read burst on the last day: the drawer must show the end
    from collections import Counter
    from entraprint.kvreport import timeline_add
    hours: dict = {}
    t0 = 1_700_000_000
    dropped = 0
    for d in range(60):
        dropped += timeline_add(hours, t0 + d * 86400, "read", cap=10)
    for i in range(500):
        dropped += timeline_add(hours, t0 + 60 * 86400 + i, "read", cap=10)
    assert len(hours) == 10 and dropped == 51
    assert max(hours) == int((t0 + 60 * 86400) // 3600) and hours[max(hours)] == Counter(read=500)
    assert sum(sum(c.values()) for c in hours.values()) + dropped == 560


def test_keyvault_coverage_hits_once_per_session_and_row():
    from entraprint.catalogue import KV_SIGNAL_IDS
    from entraprint.kvreport import coverage_rows
    # two kinds of one session that map to the same row count once
    shared = next((i, [k for k, ids in KV_SIGNAL_IDS.items() if i in ids]) for i in {i for ids in KV_SIGNAL_IDS.values() for i in ids}
                  if sum(1 for ids in KV_SIGNAL_IDS.values() if i in ids) >= 2)
    row, kinds = shared
    rep = {"results": [{"signals": [{"kind": k} for k in kinds]}]}
    cov = {r["id"]: r for r in coverage_rows(rep, [{"catalogue": [row, row]}])}
    assert cov[row]["hits"] == 2


# ------------------------------------------------------------------ review fixes (0.7.0)

def _iso(t: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


_LIVE_T0 = 1797303600.0   # 2026-12-15 03:00 UTC, the synth tenant's live day


def _kvrec(t, vault, op, claim=None, obj=None, status=200, ip="20.53.110.85", desc=""):
    from entraprint import synth_kv as S
    props = {"clientInfo": "Azure.Security.KeyVault.Secrets/4.5.0", "httpStatusCode": status}
    if obj:
        uri = f"https://{vault}.vault.azure.net/{obj[0]}/{obj[1]}"
        props["requestUri"] = uri + "?api-version=7.4"
        if status < 400:
            props["id"] = uri + "/0123456789abcdef0123456789abcdef"
    rg = S.VAULTS.get(vault, "rg-x")
    sig = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "NotFound"}.get(status, str(status))
    return {"time": _iso(t), "operationName": op, "category": "AuditEvent", "resultSignature": sig,
            "resourceId": f"/SUBSCRIPTIONS/{S.SUB.upper()}/RESOURCEGROUPS/{rg.upper()}/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/{vault.upper()}",
            "resultType": "Success" if status < 400 else sig, "resultDescription": desc, "callerIpAddress": ip,
            "correlationId": f"c{t}{op}{obj}", "identity": {"claim": claim} if claim else {}, "properties": props}


def _claim(x, appid_only=False):
    from entraprint import synth_kv as S
    return {"appid": x["app_id"]} if appid_only else {S.OID_CLAIM: x["id"], "appid": x["app_id"]}


def _signin_of(base: Path, x, t: float) -> dict:
    """A copy of one of workload x's baseline sign-ins, moved to time t."""
    import copy
    for r in iter_records([base]):
        p = r.get("properties") or {}
        if r.get("category") in ("ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs") and \
                (p.get("appId") == x["app_id"] or p.get("servicePrincipalId") == x["id"]):
            r = copy.deepcopy(r)
            r["time"] = _iso(t)
            r["properties"]["createdDateTime"] = _iso(t)
            r["properties"]["id"] = f"sid-{t}"
            r["correlationId"] = f"cid-{t}"
            return r
    raise KeyError(x["name"])


def _act(t, op, rid, body=None, claims=None, start=True, corr=None, rt="Success", status="OK"):
    """An Activity Log operation: its Start record with the request body (start=True), or only its
    result record with the body as responseBody (start=False)."""
    corr = corr or f"corr-{t}-{op}"
    ident = {"authorization": {"scope": rid, "action": op.lower()}, "claims": claims or {OID: "admin-oid", "appid": "portal"}}
    out = []
    if start:
        p = {"requestbody": json.dumps(body)} if body is not None else {}
        out.append({"time": _iso(t), "resourceId": rid.upper(), "operationName": op.upper(), "category": "Administrative",
                    "resultType": "Start", "correlationId": corr, "identity": ident, "properties": p})
    p = {"statusCode": status}
    if body is not None and not start:
        p["responseBody"] = json.dumps(body)
    out.append({"time": _iso(t + 2), "resourceId": rid.upper(), "operationName": op.upper(), "category": "Administrative",
                "resultType": rt, "resultSignature": f"Succeeded.{status}" if rt == "Success" else f"Failed.{status}",
                "correlationId": corr, "identity": ident, "properties": p})
    return out


def _live(tenant, recs, cfg_over=None):
    """Detect a hand-made live set against a copy of the synth tenant's baseline."""
    import copy
    state = copy.deepcopy(tenant[2][0])
    for k, v in (cfg_over or {}).items():
        setattr(state.cfg, k, v)
    live = Records()
    live.add(recs)
    aggs = live.aggs(state.cfg, state=state)
    rep = detect(aggs, state, detail=True)
    return finish(rep, Context(state.cfg, state, aggs, live.signins, live.audits, kv=live.kv, kv_stats=live.kv_stats))


def _sigs(rep, display=None):
    return {(s["kind"], s["severity"]) for r in rep["results"] if r.get("keyvault") and (display is None or r["display"] == display)
            for s in r["signals"] if s["kind"].startswith("kv_")}


KV_ROLE = "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6"   # Key Vault Secrets User
OTHER_ROLE = "/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"  # Reader
RA = "Microsoft.Authorization/roleAssignments/write"


def _ra_body(role, oid="new-sp-oid", ptype="ServicePrincipal"):
    return {"properties": {"roleDefinitionId": "/subscriptions/1111" + role, "principalId": oid, "principalType": ptype}}


def test_activity_parent_scope_roles_response_body_and_signatures():
    """A parent-scope role assignment is kept with a known Key Vault role (from the requestbody or,
    without one, the responseBody), dropped when its role stays unknown or is not a Key Vault role;
    a management group is a scope; "Failed.Conflict" is 409; a deleted vault's id names the vault."""
    sub = "/subscriptions/1111/providers/microsoft.authorization/roleassignments/ra-1"
    mg = "/providers/microsoft.management/managementgroups/corp/providers/microsoft.authorization/roleassignments/ra-2"
    recs = (_act(_LIVE_T0, RA, sub, _ra_body(KV_ROLE), start=False, corr="a")             # responseBody only
            + _act(_LIVE_T0 + 10, RA, sub.replace("ra-1", "ra-3"), None, corr="b")       # no body anywhere
            + _act(_LIVE_T0 + 20, RA, sub.replace("ra-1", "ra-4"), _ra_body(OTHER_ROLE), corr="c")
            + _act(_LIVE_T0 + 30, RA, mg, _ra_body(KV_ROLE), corr="d")
            + _act(_LIVE_T0 + 40, "Microsoft.KeyVault/vaults/write", RID.lower(), {}, corr="e", rt="Failure",
                   status="Conflict"))
    stats: dict = {}
    evs = kv_from_records(recs, stats)
    kept = {(e.op.lower(), e.sub, e.status) for e in evs}
    assert ("microsoft.authorization/roleassignments/write", "1111", 200) in kept or \
        any(e.sub == "1111" and e.op.lower() == RA.lower() for e in evs)
    ras = [e for e in evs if e.op.lower() == RA.lower()]
    assert len(ras) == 2 and {e.sub for e in ras} == {"1111", "mg:corp"}
    assert all(e.target == "new-sp-oid" for e in ras)
    assert stats.get("activity_rejected_unknown_role") == 1
    vw = [e for e in evs if e.op.lower().endswith("vaults/write")]
    assert vw and vw[0].status == 409 and vw[0].outcome != "ok"
    dv = record_to_kv(_rec(op="VaultPurge", resourceId="/SUBSCRIPTIONS/1111/PROVIDERS/MICROSOFT.KEYVAULT/LOCATIONS/EASTUS/DELETEDVAULTS/KV-GONE",
                           uri="https://kv-gone.vault.azure.net/"))
    assert dv is not None and dv.vault == "kv-gone"


def test_disabled_object_release_class_and_diag_state():
    from entraprint.keyvault import diag_state
    e = record_to_kv(_rec(status=403, resultDescription="Operation get is not allowed on a disabled secret."))
    assert e.outcome == "disabled"
    assert kv_op_class("KeyRelease") == "export" and kv_op_class("SecurityDomainDownload") == "backup"
    assert kv_op_class("SecurityDomainUpload") == "restore"
    # a metrics-only setting does not turn the audit logs off; one that lists AuditEvent disabled does
    assert diag_state(("setting=m",), {}) != "off"
    assert diag_state(("setting=m", "logs_off=AuditEvent"), {}) == "off"
    assert diag_state(("setting=m", "logs=AuditEvent"), {}) == "on"


def test_kv_tokens_and_ratio():
    from entraprint.embed import HashingEmbedder
    from entraprint.fingerprint import Fingerprint
    from entraprint.keyvault import is_kv_token
    assert is_kv_token("kv") and is_kv_token("kv:op:read") and is_kv_token("sig:kv_bulk_read")
    assert not is_kv_token("kvx") and not is_kv_token("sig:novel_ip")
    emb = HashingEmbedder()

    def mk(toks):
        return Fingerprint("s", "e", "e", "user", 0.0, 0.0, {}, [], "", {t: 1.0 for t in toks})
    plain, mixed = mk(["app:outlook", "ip:net1"]), mk(["app:outlook", "ip:net1", "kv", "kv:op:read"])
    assert emb.kv_ratio(plain) is None
    assert emb.kv_ratio(mixed) > 1.0


def test_old_baseline_learn_keeps_history_off(tenant, tmp_path):
    """detect --learn on a baseline without Key Vault adds the run's Key Vault profiles, but history
    (novelty, silence, Key Vault vector tokens) stays off across a save and load until a rebuild."""
    from entraprint.keyvault import history
    base, live, _ = tenant
    state, aggs, _ = _run(_split(base, False), list(iter_records([live])), old_state=True, tmp=tmp_path)
    for a in aggs:   # what detect --learn does (ProfileStore.update)
        state.profiles.update(a)
    assert state.profiles.kv.history and not history(state.profiles)
    state.save(tmp_path)
    again = State.load(tmp_path)
    assert not again.profiles.kv_vectors and not history(again.profiles)
    live2 = Records()
    live2.add(list(iter_records([live])))
    aggs2 = live2.aggs(again.cfg, state=again)
    rep = detect(aggs2, again, detail=True)
    for r in rep["results"]:
        assert not any(t.startswith(("sig:kv_", "kv:")) for t in (r.get("tokens") or []))
        if any(a.session_id == r["session_id"] and a.kv for a in aggs2):
            assert not {s["kind"] for s in r["signals"]} & {"kv_new_vault", "kv_new_object", "kv_first_critical"}


def test_signin_only_scores_ignore_kv_in_the_baseline(tenant):
    """A run of sign-ins only against a baseline built with Key Vault scores the sessions as a
    baseline without Key Vault would (kvr). The exception is a workload that polls Key Vault all day:
    every one of its baseline sessions held Key Vault events, so its sign-in-only session matches
    no baseline session's shape (session boundaries, not tokens); the run's block says the vault
    fell silent."""
    base, live, (state, _, _) = tenant
    _, _, rep0 = _run(_split(base, False), _split(live, False))
    rep = _live(tenant, _split(live, False))
    kv_ids = set(state.profiles.kv.identities)
    a0 = {a["session_id"] for a in rep0["anomalies"]}
    ak = {a["session_id"]: a for a in rep["anomalies"]}
    extra = [ak[x] for x in set(ak) - a0]
    assert len(extra) <= 3 and all(a["entity"] in kv_ids for a in extra), [a["display"] for a in extra]
    assert a0 <= set(ak)
    s0 = {r["session_id"]: r.get("nn_score") for r in rep0["results"]}
    near = [r for r in rep["results"] if r["entity"] not in kv_ids and s0.get(r["session_id"]) is not None]
    assert len(near) > 50
    for r in near:
        assert abs(r["nn_score"] - s0[r["session_id"]]) < 0.02, r["session_id"]


def test_object_id_with_and_without_upn_is_one_caller():
    oid = "aaaa-1111"
    up = {OID: oid, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@contoso.com", "appid": "cli"}
    recs = [_rec(identity={"claim": up}, t="2026-12-01T10:00:00Z"),
            _rec(identity={"claim": {OID: oid, "appid": "cli"}}, t="2026-12-01T10:01:00Z", correlationId="x2"),
            _rec(identity={"claim": {OID: oid, "appid": "cli", "idtyp": "user"}}, t="2026-12-01T10:02:00Z", correlationId="x3")]
    evs = [record_to_kv(r) for r in recs]
    resolve_all(evs)
    assert {e.entity for e in evs} == {"admin@contoso.com"}


def test_kv_cap_keeps_the_vault_last_seen():
    from entraprint.parser import LAST_KEY
    recs = [_rec(t=f"2026-12-01T1{h}:00:00Z", correlationId=f"c{h}") for h in range(6)]
    stats: dict = {}
    evs = kv_from_records(recs, stats, max_requests=2)
    assert len(evs) == 2 and stats["kv_dropped"] == 4
    assert max(stats[LAST_KEY].values()) >= record_to_kv(recs[-1]).ts


def test_grant_to_an_sp_without_sign_in_then_use(tenant):
    """A role assignment to a service principal that never signed in, then its reads with an object
    id and app id: kv_grant_then_use at severity 3, matched by object id."""
    from entraprint import synth_kv as S
    rid = f"/subscriptions/{S.SUB}/resourcegroups/{S.VAULTS['kv-finance']}/providers/microsoft.keyvault/vaults/kv-finance"
    grant = _act(_LIVE_T0, RA, rid + "/providers/microsoft.authorization/roleassignments/ra-x",
                 _ra_body(KV_ROLE, oid="bbbb-new-sp"))
    claim = {S.OID_CLAIM: "bbbb-new-sp", "appid": "bbbb-new-app", "idtyp": "app"}
    reads = [_kvrec(_LIVE_T0 + 300 + i, "kv-finance", "SecretGet", claim, ("secrets", f"fin-x{i}"), ip="198.51.100.9")
             for i in range(3)]
    rep = _live(tenant, grant + reads)
    assert ("kv_grant_then_use", 3) in _sigs(rep)


def test_vault_purge_denied_and_restore_and_key_release(tenant):
    from entraprint import synth_kv as S
    base = tenant[0]
    fin = S.FIN
    recs = [_signin_of(base, fin, _LIVE_T0 - 10)]
    recs += [_kvrec(_LIVE_T0 + i * 5, "kv-finance", "SecretRestore", _claim(fin), ("secrets", f"restored-{i}")) for i in range(3)]
    recs += [_kvrec(_LIVE_T0 + 60, "kv-finance", "KeyRelease", _claim(fin), ("keys", "fin-hsm-key"))]
    rep = _live(tenant, recs)
    kinds = {k for k, _ in _sigs(rep)}
    assert "kv_backup" in kinds and "kv_key_release" in kinds
    rel = next(s for r in rep["results"] for s in r["signals"] if s["kind"] == "kv_key_release")
    assert rel["severity"] >= 2
    # a denied vault purge is still kv_purge 3
    infra = {S.OID_CLAIM: S.INFRA["id"], "appid": S.INFRA["app_id"], "idtyp": "app"}
    rid = f"/subscriptions/{S.SUB}/providers/microsoft.keyvault/locations/australiaeast/deletedvaults/kv-old"
    rep = _live(tenant, _act(_LIVE_T0, "Microsoft.KeyVault/locations/deletedVaults/purge/action", rid, None,
                             claims=infra, start=False, rt="Failure", status="Forbidden"))
    assert ("kv_purge", 3) in _sigs(rep)


def test_name_probing_and_disabled_objects(tenant):
    from entraprint import synth_kv as S
    crm = S.CRM
    names = ["admin", "root", "db", "sql", "prod", "api", "key", "token", "pass", "ftp", "smtp", "jwt"]
    recs = [_signin_of(tenant[0], crm, _LIVE_T0 - 10)]
    recs += [_kvrec(_LIVE_T0 + i * 2, "kv-crm", "SecretGet", _claim(crm), ("secrets", f"guess-{w}"), status=404,
                    desc="Secret not found") for i, w in enumerate(names)]
    assert any(k == "kv_access_probing" for k, _ in _sigs(_live(tenant, recs)))
    # 403 on disabled secrets is not probing, and a later success is not denied-then-success
    recs = [_signin_of(tenant[0], crm, _LIVE_T0 - 10)]
    recs += [_kvrec(_LIVE_T0 + i * 2, "kv-crm", "SecretGet", _claim(crm), ("secrets", "crm-old"), status=403,
                    desc="Operation get is not allowed on a disabled secret.") for i in range(8)]
    recs += [_kvrec(_LIVE_T0 + 60, "kv-crm", "SecretGet", _claim(crm), ("secrets", "crm-old"))]
    kinds = {k for k, _ in _sigs(_live(tenant, recs))}
    assert "kv_access_probing" not in kinds and "kv_denied_then_success" not in kinds


def test_bulk_read_by_a_principal_nobody_saw(tenant):
    from entraprint import synth_kv as S
    claim = {S.OID_CLAIM: "cccc-stranger", "appid": "cccc-app", "idtyp": "app"}
    recs = [_kvrec(_LIVE_T0 + i * 4, "kv-finance", "SecretGet", claim, ("secrets", f"fin-s{i}"), ip="198.51.100.20")
            for i in range(25)]
    sigs = _sigs(_live(tenant, recs))
    assert ("kv_bulk_read", 3) in sigs and ("kv_new_vault", 3) in sigs


def test_metrics_only_diagnostic_setting_is_not_logging_disabled(tenant):
    from entraprint import synth_kv as S
    d = (f"/subscriptions/{S.SUB}/resourcegroups/{S.VAULTS['kv-crm']}/providers/microsoft.keyvault/vaults/kv-crm"
         "/providers/microsoft.insights/diagnosticsettings/metrics-to-law")
    body = {"properties": {"workspaceId": "/subscriptions/x/law", "metrics": [{"category": "AllMetrics", "enabled": True}],
                           "logs": []}}
    rep = _live(tenant, _act(_LIVE_T0, "Microsoft.Insights/diagnosticSettings/write", d, body))
    assert not any(k == "kv_logging_disabled" and sev >= 3 for k, sev in _sigs(rep))
    assert not any(f["kind"] == "kv_logging_disabled" for f in rep["blocks"]["keyvault"]["findings"])


def test_bearer_challenges_without_an_address_are_not_probing(tenant):
    from entraprint import synth_kv as S
    fin = S.FIN
    recs = [_signin_of(tenant[0], fin, _LIVE_T0 - 10)]
    for i in range(30):
        recs.append(_kvrec(_LIVE_T0 + i * 30, "kv-finance", "Authentication", None, ("secrets", "fin-db"), status=401, ip=""))
        recs.append(_kvrec(_LIVE_T0 + i * 30 + 1, "kv-finance", "SecretGet", _claim(fin), ("secrets", "fin-db"), ip=""))
    rep = _live(tenant, recs)
    assert not any(f["kind"] == "kv_unauth_probing" for f in rep["blocks"]["keyvault"]["findings"])


def test_techniques_for_the_new_mappings():
    from entraprint.analyst import signal_techniques
    def ids(s):
        return {t.split()[0] for t in signal_techniques(s)}
    assert "T1552.004" in ids({"kind": "kv_key_release", "text": ""})
    assert "T1553.002" in ids({"kind": "kv_crypto_unusual", "text": "unusual sign volume"})
    assert "T1555.006" in ids({"kind": "kv_crypto_unusual", "text": "decrypt volume"})
    assert "T1580" in ids({"kind": "kv_firewall_denied", "text": ""})
    assert "T1490" in ids({"kind": "kv_purge", "text": ""})


# ------------------------------------------------------------------ Key Vault context (Activity Log)

def _no_context(recs: list[dict]) -> list[dict]:
    from entraprint.config import KV_CONTEXT_CATEGORIES
    return [r for r in recs if str(r.get("category", "")).lower() not in KV_CONTEXT_CATEGORIES]


def test_context_records_parse_in_any_shape():
    """Keys in any letter case, properties as a JSON string, eventTimestamp instead of time; the
    context categories not about Key Vault are counted cheap rejects; duplicates are kept once."""
    from entraprint.parser import kv_context
    rid = RID
    shapes = [
        {"Time": "2026-12-01T10:00:00Z", "Category": "ResourceHealth", "ResourceId": rid,
         "Properties": json.dumps({"CurrentHealthStatus": "Degraded", "Title": "Degraded"})},
        {"eventTimestamp": "2026-12-01T10:05:00Z", "category": "ServiceHealth", "resourceId": "/subscriptions/1111",
         "properties": {"title": "Storage incident", "impactedServices": json.dumps([
             {"ServiceName": "Key Vault", "ImpactedRegions": [{"RegionName": "West Europe"}, {"RegionName": "North Europe"}]},
             {"ServiceName": "Storage", "ImpactedRegions": [{"RegionName": "East US"}]}]),
             "stage": "Active", "incidentType": "Incident", "impactStartTime": "2026-12-01T09:30:00Z"}},
        {"time": "2026-12-01T10:10:00Z", "category": "Security", "resourceId": "/subscriptions/1111",
         "properties": {"alertDisplayName": "Access from a TOR exit node", "alertType": "KV_TORAccess",
                        "compromisedEntity": "https://kv-two.vault.azure.net/",
                        "entities": [{"Type": "ip", "Address": "198.51.100.9"},
                                     {"Type": "account", "Name": "eve", "UPNSuffix": "contoso.com"}]}},
        {"time": "2026-12-01T10:15:00Z", "category": "Policy", "resourceId": rid,
         "operationName": "Microsoft.Authorization/policies/deny/action",
         "properties": {"policies": json.dumps([{"policyDefinitionDisplayName": "Key vaults should have soft delete enabled",
                                                 "policyAssignmentName": "soft-delete"}])}},
    ]
    stats: dict = {}
    for r in shapes + shapes[:1]:   # one redelivered record
        assert record_to_kv(r, stats) is None
    got = {c.kind: c for c in kv_context(stats)}
    assert stats["context_events"] == 4 and stats["context_duplicates"] == 1
    assert got["resource_health"].vault == "kv-one" and got["resource_health"].bad
    sh = got["service_health"]
    assert sh.regions == ("westeurope", "northeurope") and sh.bad and sh.start < sh.ts   # impactStartTime
    df = got["defender"]
    assert df.vault == "kv-two" and df.ips == ("198.51.100.9",) and df.principals == ("eve@contoso.com",)
    po = got["policy"]
    assert po.vault == "kv-one" and po.status == "NonCompliant" and po.recovery and po.assignment == "soft-delete"
    # not Key Vault: cheap rejects, counted
    for r in ({"time": "2026-12-01T10:00:00Z", "category": "Security", "properties": {"alertType": "VM_Malware",
                                                                                     "compromisedEntity": "vm1"}},
              {"time": "2026-12-01T10:00:00Z", "category": "ServiceHealth", "properties": {"service": "Storage"}},
              {"time": "2026-12-01T10:00:00Z", "category": "Policy",
               "resourceId": "/subscriptions/1/resourcegroups/rg/providers/microsoft.storage/storageaccounts/s",
               "properties": {"complianceState": "NonCompliant"}},
              {"time": "2026-12-01T10:00:00Z", "category": "Policy", "resourceId": rid,
               "properties": {"complianceState": "Compliant"}}):
        assert record_to_kv(r, stats) is None
    assert stats["context_rejected_defender"] == stats["context_rejected_service_health"] == 1
    assert stats["context_rejected_policy"] == stats["context_policy_compliant"] == 1
    assert stats["context_events"] == 4
    # the CLI path merges the counters and the records of several reads (parser.merge_kv_stats)
    from entraprint.parser import merge_kv_stats
    merged = merge_kv_stats(merge_kv_stats({}, stats), stats)
    assert len(kv_context(merged)) == 4 and merged["context_events"] == 8


def test_context_records_alone_never_make_sessions_or_anomalies(tenant):
    """Context records join no session: alone they make none, and with the rest of the live day they
    change no session's signals, types, verdict or score (Defender alerts are display context)."""
    base, live, (state, aggs, rep) = tenant
    ctx_only = [r for r in iter_records([live]) if r not in _no_context([r])]
    assert {str(r["category"]) for r in ctx_only} == {"ServiceHealth", "ResourceHealth", "Security", "Policy"}
    r = Records()
    r.add(ctx_only)
    assert r.aggs(state.cfg, state=state) == [] and not r.signins and not r.audits and not r.kv
    assert len(ctx_only) == 7 and len(r.kv_context) == 5   # rejected: an Azure SQL incident, a virtual machine alert
    live0 = _no_context(list(iter_records([live])))
    l0 = Records()
    l0.add(live0)
    aggs0 = l0.aggs(state.cfg, state=state)
    rep0 = finish(detect(aggs0, state, detail=True),
                  Context(state.cfg, state, aggs0, l0.signins, l0.audits, kv=l0.kv, kv_stats=l0.kv_stats))
    assert [a.session_id for a in aggs0] == [a.session_id for a in aggs]
    a0 = {a["session_id"]: a for a in rep0["anomalies"]}
    ak = {a["session_id"]: a for a in rep["anomalies"]}
    assert set(a0) == set(ak)
    for sid, a in ak.items():
        x = a0[sid]
        assert (a["types"], a["analysis"]["verdict"], a["analysis"]["risk_score"]) == \
            (x["types"], x["analysis"]["verdict"], x["analysis"]["risk_score"]), sid
        assert [s["kind"] for s in a["signals"]] == [s["kind"] for s in x["signals"]], sid
    r0 = {x["session_id"]: x for x in rep0["results"]}
    for x in rep["results"]:
        assert x["signals"] == r0[x["session_id"]]["signals"] and x.get("vector") == r0[x["session_id"]].get("vector")
    assert not any("kv_defender" in x for x in rep0["results"])
    b0 = rep0["blocks"]["keyvault"]
    assert b0["defender"] == b0["health"] == b0["policy"] == []
    assert not any(f["kind"] == "kv_policy_recovery" for f in b0["findings"])
    # without the health event, kv-reports' silence is raised as before
    s0 = next(f for f in b0["findings"] if f["kind"] == "kv_silence" and f["vault"] == "kv-reports")
    assert s0["severity"] == 2 and "health" not in s0


def test_health_event_explains_a_planted_silence(tenant):
    """kv-reports falls silent at 16:30 and Resource Health reports it unavailable two minutes later:
    the silence is downgraded and names the event; kv-legacy's silence (logging turned off by an
    attacker, no health event) stays severity 3, and so does its kv_logging_disabled finding."""
    _, _, (_, _, rep) = tenant
    b = rep["blocks"]["keyvault"]
    sil = {f["vault"]: f for f in b["findings"] if f["kind"] == "kv_silence"}
    rp = sil["kv-reports"]
    assert rp["severity"] == 1 and rp["health"]["kind"] == "resource_health"
    assert "Key vault unavailable" in rp["text"] and "downgraded" in rp["text"]
    assert sil["kv-legacy"]["severity"] == 3 and "health" not in sil["kv-legacy"]
    assert all(f["severity"] == 3 for f in b["findings"] if f["kind"] == "kv_logging_disabled")
    v = {x["vault"]: x for x in b["vaults"]}
    assert v["kv-reports"]["silence"]["health"]["title"] == "Key vault unavailable"
    assert [h["kind"] for h in v["kv-reports"]["health"]] == ["resource_health"]
    # the Southeast Asia Key Vault incident names no region of a vault here: listed, explains nothing
    sea = next(h for h in b["health"] if h["kind"] == "service_health")
    assert sea["regions"] == ["southeastasia"] and sea["bad"]
    assert not any(h["kind"] == "service_health" for x in b["vaults"] for h in x["health"])


def test_service_health_in_the_vaults_region_explains_silence(tenant):
    """A Service Health incident for Key Vault explains a silence only in the vault's region: with the
    region unknown it is named but not used; once a record gives the vault's region, it downgrades."""
    base, live, (state, _, _) = tenant
    recs = [r for r in iter_records([live]) if not (r.get("category") == "ResourceHealth")]
    gap = max(r["time"] for r in recs if r.get("category") == "AuditEvent" and "KV-REPORTS" in r["resourceId"])
    t = gap[:11] + "07:00:00Z"   # in the gap (16:30 local is 05:30 UTC)
    incident = {"time": t, "category": "ServiceHealth", "resourceId": "/subscriptions/6b1f3e2a-7c4d-4e5f-9a8b-1c2d3e4f5a6b",
                "operationName": "Microsoft.ServiceHealth/incident/action", "resultType": "Active",
                "properties": {"title": "Azure Key Vault - Connectivity failures in Australia East", "service": "Key Vault",
                               "region": "Australia East", "incidentType": "Incident", "trackingId": "KV-AUE-1",
                               "impactStartTime": gap[:11] + "05:40:00Z"}}

    def silence(extra):
        live_ = Records()
        live_.add(recs + extra)
        aggs_ = live_.aggs(state.cfg, state=state)
        rep_ = finish(detect(aggs_, state, detail=True),
                      Context(state.cfg, state, aggs_, live_.signins, live_.audits, kv=live_.kv, kv_stats=live_.kv_stats))
        return next(f for f in rep_["blocks"]["keyvault"]["findings"]
                    if f["kind"] == "kv_silence" and f["vault"] == "kv-reports")

    unknown = silence([incident])
    assert unknown["severity"] == 2 and "region is unknown" in unknown["text"] and "health" not in unknown
    located = {"time": gap[:11] + "00:00:00Z", "category": "ResourceHealth", "location": "australiaeast",
               "resourceId": "/SUBSCRIPTIONS/6B1F3E2A-7C4D-4E5F-9A8B-1C2D3E4F5A6B/RESOURCEGROUPS/RG-REPORTING/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-REPORTS",
               "properties": {"title": "This key vault is available", "currentHealthStatus": "Available",
                              "previousHealthStatus": "Available"}}
    known = silence([incident, located])
    assert known["severity"] == 1 and known["health"]["kind"] == "service_health"
    assert "Connectivity failures in Australia East" in known["text"]
    elsewhere = json.loads(json.dumps(incident))
    elsewhere["properties"]["region"] = "West Europe"
    assert silence([elsewhere, located])["severity"] == 2

    def variant(**props):
        x = json.loads(json.dumps(incident))
        x["properties"].update(props)
        return x
    # the samples' incident is about latency: named, never used to explain zero requests
    slow = silence([variant(title="Azure Key Vault - Degraded performance in Australia East",
                            communication="customers may experience elevated latency"), located])
    assert slow["severity"] == 2 and "health" not in slow and "latency, not unavailability" in slow["text"]
    # an advisory (TLS retirement, ActionRequired) is no outage: not even named
    adv = silence([variant(title="Action required: Azure Key Vault TLS 1.0/1.1 retirement", incidentType="ActionRequired"),
                   located])
    assert adv["severity"] == 2 and "health" not in adv and "TLS" not in adv["text"]
    # resolved half an hour into the gap (a Resolved record of the same trackingId): does not cover the silence
    done = variant(stage="Resolved")
    done["time"] = gap[:11] + "06:10:00Z"
    early = silence([incident, done, located])
    assert early["severity"] == 2 and "health" not in early and "does not cover the silence" in early["text"]


def test_policy_recovery_finding(tenant):
    _, _, (_, _, rep) = tenant
    b = rep["blocks"]["keyvault"]
    pol = [f for f in b["findings"] if f["kind"] == "kv_policy_recovery"]
    assert len(pol) == 1 and pol[0]["vault"] == "kv-dev" and pol[0]["severity"] == 1
    assert pol[0]["catalogue"] == ["KV-026"] and "deletion protection" in pol[0]["text"]
    assert {p["vault"]: p["recovery"] for p in b["policy"]} == {"kv-dev": True, "kv-deploy": False}
    v = {x["vault"]: x for x in b["vaults"]}
    assert v["kv-dev"]["policy"][0]["recovery"] and v["kv-deploy"]["policy"][0]["policy"].startswith("Azure Key Vault should")
    cov = {c["id"]: c for c in b["coverage"]}
    assert "kv_policy_recovery" in cov["KV-026"]["signals"] and cov["KV-026"]["hits"] >= 1
    assert b["totals"]["policy"] == 2


def test_defender_alert_on_the_vault_and_matching_sessions(tenant):
    """The Defender alert on kv-finance during jane's harvest is listed, on the vault, and on her
    sessions from the alert's address; display context only (her verdict comes from her signals)."""
    _, _, (_, aggs, rep) = tenant
    b = rep["blocks"]["keyvault"]
    assert b["totals"]["defender"] == 1
    d = b["defender"][0]
    # the documented Activity Log shape: the vault is compromisedEntity, the title eventName, no alertType
    assert d["vault"] == "kv-finance" and d["alert_type"] == "" and d["ips"] == ["192.0.2.77"]
    assert d["title"] == "Access from a suspicious IP address to a key vault" and d["severity"] == "Medium"
    assert d["resource_group"] == "rg-finance" and d["status"] == "Active" and d["regions"] == []
    assert d["principals"][0] == "jane.citizen@contoso.com.au" and d["sessions"]
    v = {x["vault"]: x for x in b["vaults"]}
    # the alert's location is Defender's, not the vault's: it names no region (parser._note_region)
    assert v["kv-finance"]["defender"][0]["title"].startswith("Access from a suspicious IP") and v["kv-finance"]["region"] == ""
    rows = [x for x in rep["results"] if x.get("kv_defender")]
    assert rows and {x["display"] for x in rows} == {"Jane Citizen"}
    assert {x["session_id"] for x in rows} == set(d["sessions"])
    assert rows[0]["kv_defender"][0]["match"] in ("ip 192.0.2.77", "principal jane.citizen@contoso.com.au")
    an = {a["session_id"]: a for a in rep["anomalies"]}
    for x in rows:
        if x["session_id"] in an:
            assert an[x["session_id"]]["kv_defender"] == x["kv_defender"]
    # matching by principal alone: a session of that UPN from another address
    from entraprint.kvreport import session_match
    jane = next(a for a in aggs if a.display == "Jane Citizen")
    assert session_match(jane, set(), {"jane.citizen@contoso.com.au"}).startswith("principal")
    assert session_match(jane, {"203.0.113.250"}, {"someone@else"}) == ""
    # every linked session overlaps the alert's time (two hours either side)
    st = {a.session_id: a for a in aggs}
    assert all(st[s].start <= d["ts"] + 7200 and st[s].end >= d["ts"] - 7200 for s in d["sessions"])


def test_health_for_windows():
    """A health event explains a silence only when its outage window covers the gap: Service Health
    incidents (not advisories) per trackingId until Resolved or impactMitigationTime, Resource Health
    from Unavailable to the next Available record of the vault."""
    from entraprint.kvreport import health_for, health_windows
    from entraprint.parser import KvContext
    H = 3600.0
    last, end = 10 * H, 29 * H   # a 19 h silence

    def rh(ts, status, previous="", vault="v"):
        return KvContext(ts=ts, id=f"rh{ts}{status}", kind="resource_health", vault=vault, status=status,
                         previous=previous)

    def sh(ts, status="Active", itype="Incident", tracking="T1", sub="s1", start=0.0, stop=0.0, title="Outage"):
        return KvContext(ts=ts, id=f"sh{ts}{status}{tracking}", kind="service_health", regions=("australiaeast",),
                         status=status, itype=itype, tracking=tracking, sub=sub, start=start or ts, end=stop,
                         impact_known=bool(start), title=title)

    down = rh(last + 120, "Unavailable", "Available")
    assert health_for([down], "v", "", "", last, end)[0] is down                       # open to the end
    assert health_for([down], "w", "", "", last, end)[0] is None                       # another vault
    assert health_for([rh(last - 0.5 * H, "Unavailable")], "v", "", "", last, end)[0] is not None
    assert health_for([rh(last - 3 * H, "Unavailable")], "v", "", "", last, end)[0] is None   # served requests for 3 h
    # an outage that recovered before the last request explains nothing after it
    got = health_for([rh(last - 0.8 * H, "Unavailable"), rh(last - 0.6 * H, "Available", "Unavailable")],
                     "v", "", "", last, end)
    assert got == (None, None)
    # available again 9 minutes into a 19 h silence: the rest of the silence is not explained
    back = rh(last + 540, "Available", "Unavailable")
    best, note = health_for([back], "v", "", "", last, end)
    assert best is None and note[0] is back and "does not cover" in note[1]
    # unavailable for most of the gap, available again near the end: explained
    assert health_for([down, rh(end - 0.5 * H, "Available", "Unavailable")], "v", "", "", last, end)[0] is down
    # Service Health: an incident in the vault's region and subscription
    inc = sh(last + 600)
    assert health_for([inc], "v", "s1", "australiaeast", last, end)[0] is inc
    assert health_for([inc], "v", "s2", "australiaeast", last, end)[0] is None          # another subscription
    assert health_for([inc], "v", "s1", "", last, end) == (None, (inc, "the vault's region is unknown"))
    # its Resolved record (same trackingId) closes the window; a lone Resolved record is no outage
    res = sh(last + 0.5 * H, status="Resolved")
    assert health_for([inc, res], "v", "s1", "australiaeast", last, end)[0] is None
    assert health_for([res], "v", "s1", "australiaeast", last, end) == (None, None)
    assert [(w[0], w[1]) for w in health_windows([inc, res])] == [(inc.ts, res.ts)]
    # impactMitigationTime ends it too
    assert health_for([sh(last + 600, stop=last + H)], "v", "s1", "australiaeast", last, end)[0] is None
    # a resolved incident of another trackingId does not close this one
    assert health_for([inc, sh(last + H, status="Resolved", tracking="T2")], "v", "s1", "australiaeast", last, end)[0] is inc
    # advisories never explain a silence; planned maintenance only with its window
    for itype in ("ActionRequired", "Informational", "Security", "HealthAdvisory", "SecurityAdvisory"):
        assert health_for([sh(last + 600, itype=itype)], "v", "s1", "australiaeast", last, end) == (None, None), itype
    assert health_for([sh(last + 600, itype="Maintenance")], "v", "s1", "australiaeast", last, end) == (None, None)
    mnt = sh(last - 600, itype="Maintenance", start=last - 300, stop=end + H)
    assert health_for([mnt], "v", "s1", "australiaeast", last, end)[0] is mnt
    # latency only: named, not used
    slow = sh(last + 600, title="Key Vault - elevated latency")
    assert health_for([slow], "v", "s1", "australiaeast", last, end) == (None, (slow, "it reports latency, not unavailability"))
    # an incident that began long after the silence began: named, not used
    late = sh(last + 12 * H)
    assert health_for([late], "v", "s1", "australiaeast", last, end)[1][0] is late


def test_defender_alert_on_a_shared_address_links_only_nearby_key_vault_callers(tenant):
    """An alert naming a shared egress address (NAT) links only the sessions that made Key Vault requests
    to its vault from that address around the alert's time, not every identity behind the address."""
    base, live, (state, aggs, _) = tenant
    from collections import defaultdict
    from entraprint.parser import parse_time
    by_ip = defaultdict(set)
    for a in aggs:
        for ip in (a.ip_detail or {}):
            by_ip[ip].add(a.entity)
    ip, ents = max(by_ip.items(), key=lambda kv: len(kv[1]))
    assert len(ents) > 5
    recs = list(iter_records([live]))
    vrid = next(r["resourceId"] for r in recs if r.get("category") == "AuditEvent" and "KV-FINANCE" in r["resourceId"])
    tmax = max(r["time"] for r in recs if r.get("category") == "AuditEvent")
    alert = {"time": tmax, "category": "Security", "resourceId": vrid, "location": "australiaeast",
             "operationName": "Microsoft.Security/locations/alerts/activate/action", "resultType": "Active",
             "properties": {"alertDisplayName": "Access from a suspicious IP", "alertType": "KV_SuspiciousIPAccess",
                            "compromisedEntity": "kv-finance", "extendedProperties": {"Client IP address": ip}}}
    _, aggs2, rep = _run(list(iter_records([base])), recs + [alert])
    d = next(x for x in rep["blocks"]["keyvault"]["defender"] if x["ips"] == [ip])
    st = {a.session_id: a for a in aggs2}
    at = parse_time(tmax)
    for sid in d["sessions"]:
        a = st[sid]
        assert a.start <= at + 7200 and a.end >= at - 7200
        assert ip in (a.kv or {}).get("ips", {}) and "kv-finance" in (a.kv or {}).get("vaults", {})
    assert len({st[s].entity for s in d["sessions"]}) < len(ents)


def test_defender_alert_lifecycle_is_one_entry():
    """An alert's activate, resolve and dismiss records are one entry with the newest status; a
    dismissed alert is listed, never linked to a session."""
    from entraprint.parser import kv_context

    def rec(t, verb, rt):
        return {"time": t, "category": "Security", "resourceId": RID, "correlationId": "c-1",
                "operationName": f"Microsoft.Security/locations/alerts/{verb}/action", "resultType": rt,
                "properties": {"alertType": "KV_TORAccess", "alertDisplayName": "TOR", "compromisedEntity": "kv-one"}}
    stats: dict = {}
    for r in (rec("2026-12-01T10:00:00Z", "activate", "Active"), rec("2026-12-01T11:00:00Z", "resolve", "Resolved"),
              rec("2026-12-01T12:00:00Z", "dismiss", "Succeeded")):
        assert record_to_kv(r, stats) is None
    got = kv_context(stats)
    # the resolve and dismiss records are statuses of the alert (never alerts of their own)
    assert len(got) == 1 and stats["context_defender"] == 1 and stats["context_defender_status"] == 2
    c = got[0]
    assert c.status == "Dismissed" and c.dismissed and c.closed and c.start <= c.ts < c.updated
    assert c.title == "TOR"


def test_vault_region_is_not_learned_from_defender_or_policy():
    from entraprint.parser import kv_regions
    write = {"time": "2026-12-01T09:00:00Z", "category": "Administrative", "resourceId": RID, "location": "australiaeast",
             "operationName": "Microsoft.KeyVault/vaults/write", "resultType": "Success", "correlationId": "w1",
             "identity": {"claims": {"http://schemas.microsoft.com/identity/claims/objectidentifier":
                                     "11111111-1111-1111-1111-111111111111"}}}
    alert = {"time": "2026-12-01T10:00:00Z", "category": "Security", "resourceId": RID, "location": "centralus",
             "properties": {"alertType": "KV_SuspiciousIPAccess", "compromisedEntity": "kv-one"}}
    pol = {"time": "2026-12-01T10:00:00Z", "category": "Policy", "resourceId": RID, "location": "westeurope",
           "properties": {"complianceState": "NonCompliant", "policyDefinitionName": "x"}}
    stats: dict = {}
    record_to_kv(alert, stats)
    record_to_kv(pol, stats)
    assert kv_regions(stats) == {}
    record_to_kv(write, stats)
    record_to_kv(alert, stats)
    assert kv_regions(stats) == {"kv-one": "australiaeast"}


def test_context_caps_per_kind_keep_the_late_health_event():
    """A flood of policy results (or alerts) never pushes out the health event that explains a silence
    at the end of the run; health and Defender keep the newest; merging counts what it drops."""
    from entraprint.parser import CONTEXT_KIND_MAX, kv_context, merge_kv_stats
    stats: dict = {}
    for i in range(CONTEXT_KIND_MAX["policy"] + 200):
        record_to_kv({"time": "2026-12-01T01:00:00Z", "category": "Policy", "resourceId": RID,
                      "properties": {"complianceState": "NonCompliant", "policyDefinitionName": f"def-{i}"}}, stats)
    # repeated evaluations of one definition are one entry
    for h in range(5):
        record_to_kv({"time": f"2026-12-01T0{h}:30:00Z", "category": "Policy", "resourceId": RID,
                      "properties": {"complianceState": "NonCompliant", "policyDefinitionName": "def-0"}}, stats)
    record_to_kv({"time": "2026-12-01T23:00:00Z", "category": "ResourceHealth", "resourceId": RID,
                  "properties": {"currentHealthStatus": "Unavailable"}}, stats)
    kinds = [c.kind for c in kv_context(stats)]
    assert kinds.count("resource_health") == 1 and kinds.count("policy") == CONTEXT_KIND_MAX["policy"]
    assert stats["context_dropped"] == 200
    # health floods keep the newest
    st2: dict = {}
    n = CONTEXT_KIND_MAX["resource_health"] + 50
    for i in range(n):
        record_to_kv({"time": f"2026-12-01T{i // 60 % 24:02d}:{i % 60:02d}:00Z", "eventTimestamp": "",
                      "category": "ResourceHealth", "resourceId": RID, "correlationId": f"c{i}",
                      "properties": {"currentHealthStatus": "Unavailable", "title": f"t{i}"}}, st2)
    kept = [c for c in kv_context(st2)]
    assert len(kept) <= CONTEXT_KIND_MAX["resource_health"] and kept[-1].title == f"t{n - 1}"
    assert st2["context_dropped"] == n - len(kept)
    # merging two full sets drops (and counts) the overflow
    other: dict = {}
    for i in range(300):
        record_to_kv({"time": "2026-12-01T02:00:00Z", "category": "Policy", "resourceId": RID,
                      "properties": {"complianceState": "NonCompliant", "policyDefinitionName": f"other-{i}"}}, other)
    merged = merge_kv_stats(merge_kv_stats({}, stats), other)
    assert len([c for c in kv_context(merged) if c.kind == "policy"]) == CONTEXT_KIND_MAX["policy"]
    assert merged["context_dropped"] == 200 + 300


def test_policy_recovery_is_judged_on_the_definition_only():
    from entraprint.parser import kv_context

    def one(defname, assignment, def_id=""):
        stats: dict = {}
        props = {"complianceState": "NonCompliant", "policyDefinitionName": defname,
                 "policyAssignmentId": f"/subscriptions/1/providers/Microsoft.Authorization/policyAssignments/{assignment}"}
        if def_id:
            props["policyDefinitionId"] = f"/providers/Microsoft.Authorization/policyDefinitions/{def_id}"
        record_to_kv({"time": "2026-12-01T01:00:00Z", "category": "Policy", "resourceId": RID, "properties": props}, stats)
        return kv_context(stats)[0].recovery
    assert not one("Azure Key Vault should disable public network access", "Backup-and-Recovery-Baseline")
    assert not one("Resource logs in Key Vault should be enabled", "log-retention-365")
    assert one("Key vaults should have soft delete enabled", "kv-baseline")
    assert one("Key vaults should have deletion protection enabled", "x")
    assert one("Azure Key Vault Managed HSM should have purge protection enabled", "x")
    assert one("", "x", "0b60c0b2-2dc2-4e1c-b5c9-abbed971de53")


def test_health_context_never_downgrades_a_severity_3_silence(tenant):
    """kv-legacy's silence follows a diagnostic-settings change: a Resource Health event for it is
    named as context, never a downgrade, and the text never says the platform explains it."""
    base, live, (_, _, rep0) = tenant
    recs = list(iter_records([live]))
    rid = next(r["resourceId"] for r in recs if r.get("category") == "AuditEvent" and "KV-LEGACY" in r["resourceId"])
    last = max(r["time"] for r in recs if r.get("category") == "AuditEvent" and "KV-LEGACY" in r["resourceId"])
    rh = {"time": last, "category": "ResourceHealth", "resourceId": rid,
          "properties": {"title": "Degraded", "currentHealthStatus": "Degraded"}}
    _, _, rep = _run(list(iter_records([base])), recs + [rh])

    def sil(r):
        return next(f for f in r["blocks"]["keyvault"]["findings"] if f["kind"] == "kv_silence" and f["vault"] == "kv-legacy")
    s0, s = sil(rep0), sil(rep)
    assert s0["severity"] == s["severity"] == 3
    assert "health" not in s and s["health_context"]["kind"] == "resource_health"
    assert "not telemetry loss" not in s["text"] and "Azure also reported" in s["text"]


# ------------------------------------------------------------------ Defender for Cloud alerts: documented shapes
# learn.microsoft.com/azure/defender-for-cloud/alerts-schemas (Azure Activity Log tab; continuous export uses
# the alerts API schema, the SecurityAlert table's in practice); alerts-azure-key-vault (KV_* alert types)
_SUB = "11111111-2222-3333-4444-555555555555"
_VRID = f"/subscriptions/{_SUB}/resourceGroups/rg-sec/providers/Microsoft.KeyVault/vaults/kv-finance"
_AID = "2518250008431989649_e7313e05-1111-2222-3333-444455556666"
_ARID = f"/subscriptions/{_SUB}/resourceGroups/rg-sec/providers/Microsoft.Security/locations/centralus/alerts/{_AID}"
_ACT = "Microsoft.Security/locations/alerts/activate/action"


def _alert_eventhub(aid=_AID, **props) -> dict:
    """The documented Activity Log alert record as the Event Hubs export maps it."""
    p = {"eventCategory": "Security", "eventName": "Access from a suspicious IP address to a key vault",
         "operationId": aid, "severity": "Medium", "intent": "[\"CredentialAccess\"]", "compromisedEntity": "kv-finance",
         "remediationSteps": "[\"Review the caller\"]", "attackedResourceType": "Key Vault",
         "Client IP Address": "203.0.113.50", "User Principal Name": "jane@contoso.com",
         "Object ID": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", **props}
    return {"time": "2026-12-01T11:25:00.0000000Z", "resourceId": _ARID.replace(_AID, aid), "operationName": _ACT,
            "category": "Security", "resultType": "Active", "resultSignature": "",
            "resultDescription": "A key vault was accessed from a suspicious IP address.", "correlationId": aid,
            "identity": {}, "level": "Informational", "location": "centralus", "properties": p}


def _alert_rest() -> dict:
    """The documented Activity Log alert record as the REST API / portal shows it."""
    return {"correlationId": _AID, "description": "A key vault was accessed from a suspicious IP address.",
            "eventDataId": _AID, "eventName": {"value": "Access from a suspicious IP address to a key vault",
                                               "localizedValue": "Access from a suspicious IP address to a key vault"},
            "category": {"value": "Security", "localizedValue": "Security"}, "eventTimestamp": "2026-12-01T11:25:00Z",
            "id": _ARID + "/events/x/ticks/1", "level": "Informational", "operationId": _AID,
            "operationName": {"value": _ACT, "localizedValue": "Activate Alert"}, "resourceGroupName": "rg-sec",
            "resourceType": {"value": "Microsoft.Security/locations/alerts"}, "resourceId": _ARID,
            "status": {"value": "Active", "localizedValue": "Active"}, "subStatus": {"value": ""}, "subscriptionId": _SUB,
            "properties": {"severity": "Medium", "intent": "[\"CredentialAccess\"]", "compromisedEntity": "kv-finance",
                           "remediationSteps": "[\"x\"]", "attackedResourceType": "Key Vault"}}


def _alert_export(status="New", t="2026-12-01T11:25:00Z") -> dict:
    """A continuous-export alert (flat PascalCase, the shape Elastic's Defender for Cloud fixture has)."""
    return {"VendorName": "Microsoft", "AlertType": "KV_SuspiciousIPAccess", "ProductName": "Microsoft Defender for Cloud",
            "StartTimeUtc": "2026-12-01T11:10:00Z", "EndTimeUtc": "2026-12-01T11:20:00Z", "TimeGenerated": t,
            "Severity": "Medium", "Status": status, "IsIncident": False, "SystemAlertId": _AID, "Intent": "CredentialAccess",
            "AzureResourceId": _VRID, "CompromisedEntity": "kv-finance",
            "AlertDisplayName": "Access from a suspicious IP address to a key vault", "Description": "Suspicious IP.",
            "Entities": [{"$id": "2", "Address": "2001:DB8::50", "Type": "ip"},
                         {"$id": "3", "Name": "jane", "UPNSuffix": "contoso.com", "AadUserId":
                          "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "Type": "account"},
                         {"$id": "4", "ResourceId": _VRID, "Type": "azure-resource"}, {"$ref": "2"}],
            "ResourceIdentifiers": [{"$id": "1", "AzureResourceId": _VRID, "Type": "AzureResource"}],
            "ExtendedProperties": {"Client IP address": "203.0.113.50"}}


def _ctx_of(recs) -> list:
    from entraprint.parser import kv_context
    stats: dict = {}
    for r in recs:
        assert record_to_kv(r, stats) is None
    return kv_context(stats), stats


def test_defender_documented_activity_log_alert_is_key_vault_context():
    """Microsoft's documented alert record (resourceId is the alert, compromisedEntity the vault's name,
    eventName the title, no alertType) is read in its Event Hubs, nested and REST shapes."""
    nested = _alert_eventhub()
    p = nested["properties"]
    nested["properties"] = {"eventCategory": "Security", "eventName": p.pop("eventName"), "operationId": _AID,
                            "eventProperties": p}
    for rec in (_alert_eventhub(), nested, _alert_rest()):
        got, stats = _ctx_of([rec])
        assert len(got) == 1 and stats["context_defender"] == 1 and "context_rejected_defender" not in stats
        c = got[0]
        assert (c.vault, c.sub, c.rg) == ("kv-finance", _SUB, "rg-sec")   # never the alert's own resource id
        assert c.title == "Access from a suspicious IP address to a key vault"
        assert c.text == "A key vault was accessed from a suspicious IP address."
        assert c.status == "Active" and c.severity == "Medium" and c.alert_type == "" and not c.closed
        assert c.regions == () and c.id == f"ctx|defender|{_AID.lower()}"   # centralus is Defender's location
    c = _ctx_of([_alert_eventhub()])[0][0]
    assert c.ips == ("203.0.113.50",)
    assert c.principals == ("jane@contoso.com", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    # a KV_ alert type alone, a "key vault" display name alone: Key Vault; another resource type: not
    no_type = _alert_eventhub(attackedResourceType="")
    assert len(_ctx_of([no_type])[0]) == 1
    typed = _alert_eventhub(attackedResourceType="", eventName="Odd", alertType="KV_UserAnomaly")
    assert _ctx_of([typed])[0][0].alert_type == "KV_UserAnomaly"
    from entraprint.parser import record_to_kv_context
    for other in (_alert_eventhub(attackedResourceType="Virtual Machine", eventName="Suspicious PowerShell script",
                                  compromisedEntity="vm-web-01"),
                  _alert_eventhub(attackedResourceType="", eventName="Suspicious PowerShell script",
                                  compromisedEntity="vm-web-01"),
                  _alert_eventhub(attackedResourceType="Storage", eventName="Key vault keys used on storage")):
        other["resultDescription"] = "A script with suspicious content ran."
        st: dict = {}
        assert record_to_kv_context(other, st) is None and st["context_rejected_defender"] == 1
    # the Event Hubs mapping may give the top-level category as "Administrative" (eventCategory is Security)
    from entraprint.parser import kv_category
    adm = _alert_eventhub()
    adm["category"] = "Administrative"
    assert kv_category(adm) == "security" and len(_ctx_of([adm])[0]) == 1
    adm["properties"].pop("eventCategory")
    assert kv_category(adm) == "security"   # by its operation
    assert kv_category({"category": "Administrative", "operationName": "Microsoft.KeyVault/vaults/write",
                        "properties": {"eventCategory": "Administrative"}}) == "administrative"
    assert kv_category({"category": "SignInLogs"}) == "signinlogs" and kv_category({"id": "x"}) == ""


def test_defender_continuous_export_and_api_alerts():
    """A continuous-export alert (no category: AlertType + SystemAlertId) and an alerts-API alert (type
    Microsoft.Security/Locations/alerts) are read: the vault from AzureResourceId / resourceIdentifiers,
    entities with $ref resolved, IPv6 normalised, the export's later status updates one entry."""
    from entraprint.parser import kv_category
    ex = _alert_export()
    assert kv_category(ex) == "security"
    got, stats = _ctx_of([ex, _alert_export("Resolved", "2026-12-01T13:00:00Z"), _alert_export()])
    assert len(got) == 1 and stats["context_duplicates"] == 2
    c = got[0]
    assert (c.vault, c.rg, c.alert_type, c.status, c.closed) == ("kv-finance", "rg-sec", "KV_SuspiciousIPAccess", "Resolved", True)
    assert c.ips == ("203.0.113.50", "2001:db8::50") and c.principals == ("jane@contoso.com", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    assert c.start < c.ts and c.end and c.title.startswith("Access from a suspicious IP")
    api = {"id": _ARID, "name": _AID, "type": "Microsoft.Security/Locations/alerts",
           "properties": {"alertType": "KV_TORAccess", "systemAlertId": _AID, "status": "Dismissed",
                          "alertDisplayName": "Access from a TOR exit node to a key vault", "severity": "Medium",
                          "compromisedEntity": "kv-finance", "timeGeneratedUtc": "2026-12-01T11:25:00Z",
                          "resourceIdentifiers": [{"type": "AzureResource", "azureResourceId": _VRID}],
                          "entities": [{"type": "ip", "address": "198.51.100.9"}]}}
    got, _ = _ctx_of([api])
    assert got[0].vault == "kv-finance" and got[0].dismissed and got[0].ips == ("198.51.100.9",)
    # other alerts of continuous export are not Key Vault
    vm = dict(_alert_export(), AlertType="VM_SuspiciousPowerShell", AzureResourceId="/subscriptions/1/resourceGroups/r/"
              "providers/Microsoft.Compute/virtualMachines/vm1", ResourceIdentifiers=[], Entities=[],
              CompromisedEntity="vm1", AlertDisplayName="Suspicious PowerShell script")
    got, stats = _ctx_of([vm])
    assert got == [] and stats["context_rejected_defender"] == 1
    # through the engine (no category) and the Event Hub sink
    r = Records()
    r.add([ex])
    assert len(r.kv_context) == 1 and not r.signins


def test_defender_dismiss_record_updates_the_alert_in_any_order(tmp_path):
    """A dismiss / resolve record names the alert by id only (its resourceId): it updates the alert's
    entry whether it comes before or after the alert, and across merged reads; the sink keeps it."""
    from entraprint.parser import kv_context, kv_context_relevant, merge_kv_stats
    alert = _alert_eventhub()
    dismiss = {"time": "2026-12-01T13:00:00Z", "resourceId": _ARID, "category": "Security",
               "operationName": "MICROSOFT.SECURITY/LOCATIONS/ALERTS/DISMISS/ACTION", "resultType": "Succeeded",
               "correlationId": "99999999-0000-0000-0000-000000000000", "level": "Informational",
               "identity": {"claims": {"name": "analyst@contoso.com"}}, "properties": {"eventCategory": "Security"}}
    for order in ([alert, dismiss], [dismiss, alert]):
        got, stats = _ctx_of(order)
        assert len(got) == 1 and got[0].status == "Dismissed" and got[0].dismissed and got[0].closed, order
        assert stats["context_defender_status"] == 1 and "context_rejected_defender" not in stats
        assert got[0].ts < got[0].updated
    # an older activate record redelivered later keeps the dismissal
    got, _ = _ctx_of([alert, dismiss, alert])
    assert got[0].dismissed
    # two reads merged (the CLI path): the dismissal in one, the alert in the other
    s1, s2 = {}, {}
    record_to_kv(dismiss, s1)
    record_to_kv(alert, s2)
    assert kv_context(s1) == [] and kv_context(merge_kv_stats(merge_kv_stats({}, s1), s2))[0].dismissed
    assert kv_context(merge_kv_stats(merge_kv_stats({}, s2), s1))[0].dismissed
    # a dismissal of an alert that is not a Key Vault one changes nothing
    other = dict(dismiss, resourceId=_ARID.replace(_AID, "1_other"))
    got, _ = _ctx_of([alert, other])
    assert got[0].status == "Active"
    # the Event Hub sink keeps the documented alert, the dismissal and a continuous-export alert
    from entraprint.eventhub import JsonlSink
    assert kv_context_relevant(alert) and kv_context_relevant(dismiss) and kv_context_relevant(_alert_export())
    sink = JsonlSink(tmp_path)
    vm = _alert_eventhub(attackedResourceType="Virtual Machine", eventName="Suspicious PowerShell script",
                         compromisedEntity="vm-web-01")
    assert sink.write_bodies([json.dumps({"records": [alert, dismiss, vm]}), json.dumps(_alert_export())]) == 3
    assert sink.stats["skipped_records"] == 1 and sink.stats["Security"] == 3
    r = Records()
    r.add(list(iter_records(sorted(tmp_path.glob("*.jsonl")))))
    assert [c.status for c in r.kv_context] == ["Dismissed"]   # one alert: the export's and the log's share the id


def test_defender_alert_ipv6_address_links_a_session():
    """An IPv6 address an alert names matches the session's Key Vault caller address in any letter case
    or form (kvreport.SessionIndex)."""
    from types import SimpleNamespace
    from entraprint.kvreport import SessionIndex, session_match
    from entraprint.parser import KvContext, ip_norm
    assert ip_norm("2001:DB8:0:0::50") == "2001:db8::50" and ip_norm("203.0.113.5") == "203.0.113.5" and ip_norm("x") == ""
    a = SimpleNamespace(session_id="s1", entity="u@c", display="U", start=1000.0, end=2000.0,
                        kv={"ips": {"2001:DB8::0:50": 3}, "vaults": {"kv-finance": 3}, "oids": []})
    c = KvContext(ts=1500.0, id="x", kind="defender", vault="kv-finance", ips=("2001:db8::50",))
    assert [w for _, w in SessionIndex([a]).match(c)] == ["ip 2001:db8::50"]
    assert session_match(a, {"2001:db8::50"}, set(), "kv-finance") == "ip 2001:db8::50"


def test_defender_alert_naming_key_vault_only_in_text_has_no_vault_and_no_sessions():
    """An alert that names Key Vault only in its title or description (no attacked resource type, no KV_
    type, no vault resource id: a Resource Manager or VM alert) is kept as context, but its
    compromisedEntity is a vault only when that vault is in the run or the baseline; otherwise it is
    vault-less and linked to no session (kvreport.vault_by_name, defender_links)."""
    from types import SimpleNamespace
    from entraprint.kvreport import SessionIndex, defender_links, vault_by_name
    arm = _alert_eventhub(attackedResourceType="", compromisedEntity="contoso-prod",
                          eventName="MicroBurst exploitation toolkit used to extract keys from your Azure key vaults")
    vm = _alert_eventhub(attackedResourceType="", compromisedEntity="vm-web-01", eventName="Suspicious process executed")
    vm["resultDescription"] = "A process that reads secrets from a key vault ran on the machine."
    for rec, comp in ((arm, "contoso-prod"), (vm, "vm-web-01")):
        got, stats = _ctx_of([rec])
        c = got[0]
        assert c.text_only and c.vault == "" and c.compromised == comp and c.to_dict()["text_only"]
        assert c.principals and not defender_links(c)
        assert vault_by_name(c, {"kv-finance"}) is c
    jane = SimpleNamespace(session_id="s1", entity="jane@contoso.com", display="Jane", start=c.ts - 60, end=c.ts + 60,
                           kv={"ips": {"203.0.113.50": 2}, "vaults": {"kv-finance": 2}, "oids": []})
    assert SessionIndex([jane]).match(c)   # it would match by principal: defender_links keeps it out
    # the documented alert without attackedResourceType: its compromisedEntity is a vault of the run
    doc = _ctx_of([_alert_eventhub(attackedResourceType="")])[0][0]
    assert doc.text_only and doc.vault == ""
    v = vault_by_name(doc, {"kv-finance"})
    assert v.vault == "kv-finance" and not v.text_only and defender_links(v) and "text_only" not in v.to_dict()
    # every other kind of evidence is not text-only
    for rec in (_alert_eventhub(), _alert_eventhub(attackedResourceType="", alertType="KV_TORAccess")):
        assert not _ctx_of([rec])[0][0].text_only


def test_defender_status_cap_never_drops_a_kept_alerts_dismissal():
    """Pending dismiss / resolve ids (alerts not kept yet) are bounded, the oldest dropped first; a
    dismissal of a kept Key Vault alert is applied whatever the cap."""
    from entraprint.parser import _DEFENDER_STATUS, _DEFENDER_STATUS_MAX, kv_context
    alert = _alert_eventhub()
    stats: dict = {}
    record_to_kv(alert, stats)

    def dismiss(aid, t):
        return {"time": t, "resourceId": _ARID.replace(_AID, aid), "category": "Security", "resultType": "Succeeded",
                "operationName": "Microsoft.Security/locations/alerts/dismiss/action", "properties": {}}
    for i in range(_DEFENDER_STATUS_MAX + 10):
        record_to_kv(dismiss(f"1_{i}", "2026-12-01T12:00:00Z"), stats)
    assert len(stats[_DEFENDER_STATUS]) <= _DEFENDER_STATUS_MAX
    record_to_kv(dismiss(_AID, "2026-12-01T13:00:00Z"), stats)
    assert [c.status for c in kv_context(stats)] == ["Dismissed"]
    # a later alert still finds a recent pending dismissal
    late = _alert_eventhub(aid="2_late")
    record_to_kv(dismiss("2_late", "2026-12-01T13:30:00Z"), stats)
    record_to_kv(late, stats)
    assert sorted(c.status for c in kv_context(stats)) == ["Dismissed", "Dismissed"]


def test_defender_dismiss_record_with_alert_properties_only_sets_the_status():
    """A dismiss / resolve record that carries the alert's properties (compromisedEntity,
    attackedResourceType) is still only a status: the alert keeps its title, addresses, principals and
    start, in either order."""
    alert = _alert_eventhub()
    dismiss = {"time": "2026-12-01T13:00:00Z", "resourceId": _ARID, "category": "Security", "resultType": "Succeeded",
               "operationName": "Microsoft.Security/locations/alerts/dismiss/action",
               "properties": {"eventName": "Dismiss Alert", "compromisedEntity": "kv-finance",
                              "attackedResourceType": "Key Vault"}}
    for order in ([alert, dismiss], [dismiss, alert]):
        got, stats = _ctx_of(order)
        assert len(got) == 1 and stats["context_defender_status"] == 1, order
        c = got[0]
        assert (c.vault, c.title, c.status) == ("kv-finance", "Access from a suspicious IP address to a key vault", "Dismissed")
        assert c.ips == ("203.0.113.50",) and c.principals and c.ts < c.updated


def test_kv_macro_sourcetypes():
    from entraprint.spl import kv_base
    from entraprint.spl_kv import KV_TERMS
    assert kv_base("azure", "mscs:azure:eventhub, mscs:azure:security:alert") == \
        f'index=azure sourcetype IN ("mscs:azure:eventhub", "mscs:azure:security:alert") {KV_TERMS}'
    assert kv_base("azure", "mscs:azure:eventhub").startswith('index=azure sourcetype="mscs:azure:eventhub" (')
