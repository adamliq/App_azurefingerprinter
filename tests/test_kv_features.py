"""Azure Key Vault in the engine's features (DESIGN.md, "How the features use Key Vault"): the
known-pattern library, campaigns and the kill chain, the classification, Threat IPs, archetypes,
the search index, export and the analyst's prompt."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from entraprint import archetypes, campaigns, classify, lookup, patterns, uidata
from entraprint.analyst import build_prompt
from entraprint.catalogue import KV_TITLES
from entraprint.config import Config
from entraprint.engine import Records, build_baseline, detect
from entraprint.enrich import Context, finish
from entraprint.parser import iter_records
from entraprint.synth import generate
from entraprint.synth_kv import EVIL_JANE
from entraprint.transfer import report_from_rows, validate_report

KV_PATTERNS = [d for d in patterns.LIBRARY if d.id.startswith("kv_")]
NEW_IP = "198.51.100.199"     # an address with no sign-in (TEST-NET-2)
OID = "http://schemas.microsoft.com/identity/claims/objectidentifier"


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    d = tmp_path_factory.mktemp("kvf")
    base, live = generate(d, seed=7, st=False)   # the Key Vault tenant (storage: tests/test_storage.py)
    cfg = Config()
    b = Records()
    b.add(iter_records([base]))
    state = build_baseline(b.aggs(cfg), cfg)
    return state, list(iter_records([live]))


def _run(state, live_recs):
    live = Records()
    live.add(live_recs)
    aggs = live.aggs(state.cfg, state=state)
    rep = detect(aggs, state, detail=True)
    rep = finish(rep, Context(state.cfg, state, aggs, live.signins, live.audits, kv=live.kv, kv_stats=live.kv_stats))
    return aggs, rep, live


@pytest.fixture(scope="module")
def tenant(world):
    state, recs = world
    return (state, *_run(state, recs))


def _kv_row(rep, display, pattern=None, anomalous=None):
    an = {a["session_id"]: a for a in rep["anomalies"]}
    rows = [r for r in rep["results"] if r.get("keyvault") and r["display"] == display
            and (anomalous is None or (r["session_id"] in an) == anomalous)
            and (pattern is None or any(m["id"] == pattern for m in r.get("patterns") or ()))]
    assert rows, (display, pattern)
    return rows[0], an.get(rows[0]["session_id"])


# ------------------------------------------------------------------ patterns

def test_kv_patterns_are_data_and_need_key_vault():
    assert len(KV_PATTERNS) >= 14
    fams = {d.family for d in KV_PATTERNS}
    assert fams == {"attack", "benign"}
    for d in KV_PATTERNS:
        assert d.catalogue and set(d.catalogue) <= set(KV_TITLES), d.id
        if d.family == "attack":
            assert d.mitre and all(m.split(" ", 1)[0].startswith("T1") for m in d.mitre), d.id
        # every Key Vault pattern needs a Key Vault feature or signal to apply
        gate = d.require + d.any_of
        assert any(p.arg.startswith("kv_") and not (p.what == "sig" and p.op == "<=") for p in gate), d.id
        assert patterns.PatternDef.from_dict(json.loads(json.dumps(d.to_dict()))) == d
    assert set(patterns.KV_SIGNAL_KINDS) >= {"kv_bulk_read", "kv_grant_then_use", "kv_logging_disabled", "kv_purge"}
    assert set(patterns.KV_FEATURES) <= patterns.FSET


def test_sessions_without_key_vault_match_as_before(tenant):
    """A session without Key Vault events gets exactly the matches of the library without its Key
    Vault patterns (and without the Key Vault predicates added to the benign user patterns)."""
    state, aggs, rep, _ = tenant

    def strip(d):
        keep = lambda ps: tuple(p for p in ps if not p.arg.startswith("kv_"))  # noqa: E731
        return patterns.PatternDef(**{**d.__dict__, "against": keep(d.against), "support": keep(d.support)})
    old = patterns.Matcher([strip(d) for d in patterns.LIBRARY if not d.id.startswith("kv_")])
    new = patterns.Matcher(patterns.LIBRARY)
    by_id = {a.session_id: a for a in aggs}
    n = 0
    for r in rep["results"]:
        a = by_id[r["session_id"]]
        if a.kv:
            continue
        v = patterns.build_view(a, state.cfg, state.profiles.get(a.entity), r["signals"], True)
        assert all(v.feats[k] == 0 for k in patterns.KV_FEATURES)
        assert [m.to_dict() for m in new.match(v)] == [m.to_dict() for m in old.match(v)]
        assert not any(m["id"].startswith("kv_") for m in r.get("patterns") or ())
        n += 1
    assert n > 100


@pytest.mark.parametrize("who,pid", [
    ("Jane Citizen", "kv_secret_harvest"),               # stolen token: list, then 25 reads
    ("mi-app-web", "kv_identity_new_vault"),             # managed identity in a vault it never used
    ("svc-report-export", "kv_grant_then_use"),          # granted, then used 10 minutes later
    ("svc-infra-automation", "kv_logging_then_destruction"),
    ("svc-crm-sync", "kv_permission_probing"),
    ("svc-analytics", "kv_low_and_slow"),
    ("svc-key-admin", "kv_signing_abuse"),
    ("Ravi Sharma", "kv_targeted_secret"),
])
def test_planted_attacks_match_their_pattern(tenant, who, pid):
    _, _, rep, _ = tenant
    r, a = _kv_row(rep, who, pid, anomalous=True)
    m = next(m for m in r["patterns"] if m["id"] == pid)
    assert m["family"] == "attack" and m["score"] >= 0.6 and any(c.startswith("KV-") for c in m["catalogue"])
    assert a is not None and a["analysis"]["verdict"] in ("suspicious", "likely_malicious")


def test_the_harvest_is_the_top_attack_pattern_the_analyst_names_when_alone(tenant):
    _, _, rep, _ = tenant
    _, a = _kv_row(rep, "svc-infra-automation", anomalous=True)
    assert a["analysis"]["pattern"]["id"] == "kv_logging_then_destruction"
    assert {"T1562.008", "T1485", "T1490"} <= {t.split(" ", 1)[0] for t in a["analysis"]["attack_techniques"]}


@pytest.mark.parametrize("who,pid", [
    ("svc-release-pipeline", "kv_pipeline_burst"),       # a list and 15 reads from a new runner IP, every run
    ("svc-secret-rotator", "kv_rotation_job"),
    ("mi-batch-legacy", "kv_workload_own_secrets"),
    ("svc-orders-api", "kv_workload_own_secrets"),
])
def test_routine_key_vault_work_matches_a_benign_pattern(tenant, who, pid):
    _, _, rep, _ = tenant
    r, a = _kv_row(rep, who, pid)
    assert a is None, [s["text"] for s in r["signals"]]
    assert next(m for m in r["patterns"] if m["id"] == pid)["family"] == "benign"
    assert not any(m["family"] == "attack" for m in r["patterns"])
    assert r["class"]["intent"] == "automation"


def test_pipeline_burst_is_the_best_match_and_explains_itself(tenant):
    _, _, rep, _ = tenant
    r, _ = _kv_row(rep, "svc-release-pipeline", "kv_pipeline_burst")
    best = r["patterns"][0]
    assert best["id"] == "kv_pipeline_burst" and best["confidence"] == "high"
    assert any("secrets read" in b for b in best["because"])
    assert r["class"]["rules"]["intent"] == "i_kv_automation"


def test_library_version_covers_the_key_vault_patterns():
    without = [d for d in patterns.LIBRARY if not d.id.startswith("kv_")]
    assert patterns.library_version(without) != patterns.LIBRARY_VERSION


# ------------------------------------------------------------------ campaigns

def test_harvest_campaign_has_credential_access_with_key_vault_evidence(tenant):
    _, _, rep, _ = tenant
    r, _ = _kv_row(rep, "Jane Citizen", "kv_secret_harvest")
    cp = next(c for c in rep["blocks"]["campaigns"]["campaigns"] if c["id"] == r["campaign"])
    st = next(s for s in cp["kill_chain"]["stages"] if s["stage"] == "credential_access")
    ev = next(e for e in st["evidence"] if e["source"] == "keyvault")
    assert ev["vaults"] == ["kv-finance"] and ev["objects"] == 25 and ev["technique"].startswith("T1555.006")
    assert "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores" in st["attack"]
    assert cp["keyvault"]["secrets_read"] == 25 and "credential_access" in cp["keyvault"]["stages"]
    assert "keyvault" in st["sources"]


def test_destruction_campaign_has_evasion_and_impact(tenant):
    _, _, rep, _ = tenant
    r, _ = _kv_row(rep, "svc-infra-automation", anomalous=True)
    cp = next(c for c in rep["blocks"]["campaigns"]["campaigns"] if c["id"] == r["campaign"])
    stages = {s["stage"]: s for s in cp["kill_chain"]["stages"]}
    assert "T1562.008 Impair Defenses: Disable or Modify Cloud Logs" in stages["defense_evasion"]["attack"]
    assert {"T1485 Data Destruction", "T1490 Inhibit System Recovery"} <= set(stages["impact"]["attack"])
    assert "activity" in stages["defense_evasion"]["sources"]
    assert cp["keyvault"]["deletes"] == 6 and cp["keyvault"]["purges"] == 1


def test_grant_and_use_are_one_campaign(tenant):
    _, _, rep, _ = tenant
    r, _ = _kv_row(rep, "svc-report-export", "kv_grant_then_use")
    cp = next(c for c in rep["blocks"]["campaigns"]["campaigns"] if c["id"] == r["campaign"])
    assert {m["display"] for m in cp["members"]} == {"svc-report-export", "Cloud Operations"}
    assert any(l["kind"] == "kv_grant" for l in cp["links"])
    st = {s["stage"]: s for s in cp["kill_chain"]["stages"]}
    assert "persistence" in st and any("granted to svc-report-export" in e["text"] for e in st["persistence"]["evidence"])
    assert "privilege_escalation" in st and "credential_access" in st


def _shifted(recs, hours, ip):
    """Jane's Key Vault requests moved ``hours`` later (a session of their own) and to ``ip``."""
    out = []
    for r in recs:
        if str(r.get("category")) == "AuditEvent" and r.get("callerIpAddress") == EVIL_JANE:
            r = json.loads(json.dumps(r))
            t = datetime.fromisoformat(r["time"].replace("Z", "+00:00")) + timedelta(hours=hours)
            r["time"] = t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            r["callerIpAddress"] = ip
            r["correlationId"] = "moved-" + str(r.get("correlationId"))
        out.append(r)
    return out


@pytest.fixture(scope="module")
def replay(world):
    """Jane's stolen token used for Key Vault 11.5 hours after the sign-ins, from an IP with no sign-in."""
    state, recs = world
    return (state, *_run(state, _shifted(recs, 11.5, NEW_IP)))


def test_key_vault_session_of_a_compromised_identity_joins_its_campaign(replay):
    _, aggs, rep, _ = replay
    kv_only = [a for a in aggs if a.display == "Jane Citizen" and a.kv and NEW_IP in a.kv["ips"]]
    assert kv_only and not kv_only[0].edges, "the moved requests should form a Key Vault-only session"
    sid = kv_only[0].session_id
    an = next(a for a in rep["anomalies"] if a["session_id"] == sid)
    assert an["analysis"]["verdict"] == "likely_malicious"
    cp = next(c for c in rep["blocks"]["campaigns"]["campaigns"] if c["id"] == an["campaign"])
    assert len({m["session_id"] for m in cp["members"] if m["display"] == "Jane Citizen"}) >= 2
    assert any(l["kind"] == "kv_identity" for l in cp["links"])
    assert any(e["source"] == "keyvault" and e["session_id"] == sid
               for s in cp["kill_chain"]["stages"] for e in s["evidence"])
    # the search index finds the session by the replay IP and the vault
    r = next(r for r in rep["results"] if r["session_id"] == sid)
    assert NEW_IP in r["lookup"]["ips"] and r["lookup"]["kv_vaults"] == ["kv-finance"]
    # a Key Vault-only session with reads "succeeded and acted" on a cached token
    assert r["class"]["outcome"] == "acted" and r["class"]["rules"]["outcome"] == "o_kv_acted"
    assert "cached token" in r["class"]["why"][1]


def test_threat_ips_key_vault_only_ip_with_malicious_reads(replay):
    _, _, rep, _ = replay
    kv = rep["blocks"]["ips"]["keyvault"]
    e = next(x for x in kv["kv_only"] if x["ip"] == NEW_IP)
    assert e["malicious_reads"] == 25 and e["secrets_read"] == 25 and e["flag"] and e["worst_verdict"] == "likely_malicious"
    assert e["callers"][0][0] == "Jane Citizen" and e["vaults"] == ["kv-finance"]
    assert not any(r["ip"] == NEW_IP for r in rep["blocks"]["ips"]["rows"])   # rows are about sign-ins
    assert kv["ips_with_malicious_reads"] >= 1


# ------------------------------------------------------------------ Threat IPs, classes, archetypes, search

def test_threat_ip_rows_carry_key_vault_requests(tenant):
    _, _, rep, _ = tenant
    rows = {r["ip"]: r for r in rep["blocks"]["ips"]["rows"]}
    jane = rows[EVIL_JANE]["keyvault"]
    assert jane["ops"] == {"read": 25, "list": 1} and jane["malicious_reads"] == 25 and "rotate" in jane["flag"]
    probe = rows.get("192.0.2.150", {}).get("keyvault") or next(
        x for x in rep["blocks"]["ips"]["keyvault"]["kv_only"] if x["ip"] == "192.0.2.150")
    assert probe["unauth"] == 40 and probe["ok"] == 0 and probe["malicious_reads"] == 0
    crm = next(r["keyvault"] for r in rows.values() if r.get("keyvault") and r["keyvault"]["denied"] == 6)
    assert crm["callers"][0][0] == "svc-crm-sync"
    t = rep["blocks"]["ips"]["keyvault"]["totals"]
    assert t["unauth"] >= 40 and t["denied"] >= 6 and t["malicious_reads"] >= 25


def test_classes_of_key_vault_sessions(tenant):
    _, _, rep, _ = tenant
    r, _ = _kv_row(rep, "svc-infra-automation", anomalous=True)
    assert (r["class"]["intent"], r["class"]["outcome"]) == ("attack", "acted")
    assert "deleted" in r["class"]["why"][1]
    jane, _ = _kv_row(rep, "Jane Citizen", anomalous=True)
    assert jane["class"]["outcome"] == "acted" and "Key Vault: 25 secret(s) read" in jane["class"]["why"][1]
    assert {"o_kv_acted", "o_kv_succeeded", "o_kv_blocked", "i_kv_automation"} <= {
        x["id"] for x in classify.rules_doc()["rules"]}


def _kv_only_aggs(ops, cfg=None):
    cfg = cfg or Config()
    recs = []
    for i, (op, status) in enumerate(ops):
        recs.append({"time": f"2026-12-01T10:{i:02d}:00Z", "category": "AuditEvent", "operationName": op,
                     "resourceId": "/SUBSCRIPTIONS/1/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-ONE",
                     "resultSignature": "OK" if status == 200 else "Forbidden", "callerIpAddress": "10.0.0.1",
                     "correlationId": f"c{i}", "identity": {"claim": {OID: "oid-1", "appid": "app-1"}},
                     "properties": {"id": f"https://kv-one.vault.azure.net/secrets/s{i}", "httpStatusCode": status}})
    r = Records()
    r.add(recs)
    return r.aggs(cfg), cfg


@pytest.mark.parametrize("ops,outcome,rule", [
    ([("SecretGet", 200), ("SecretGet", 200)], "acted", "o_kv_acted"),
    ([("SecretList", 200)], "succeeded", "o_kv_succeeded"),
    ([("SecretGet", 403), ("SecretList", 403)], "blocked", "o_kv_blocked"),
])
def test_key_vault_only_session_outcomes(ops, outcome, rule):
    aggs, cfg = _kv_only_aggs(ops)
    assert len(aggs) == 1 and aggs[0].kv and not aggs[0].edges
    c = classify.classify_session(aggs[0], cfg, {"signals": []})
    assert (c["outcome"], c["rules"]["outcome"]) == (outcome, rule), c["why"]


def test_archetype_features_with_and_without_key_vault(tenant):
    state, aggs, rep, _ = tenant
    from entraprint.fingerprint import fingerprint_agg
    by_id = {a.session_id: a for a in aggs}
    jane = _kv_row(rep, "Jane Citizen", anomalous=True)[0]
    fp = fingerprint_agg(by_id[jane["session_id"]], state.profiles, state.cfg)
    f = archetypes.session_features(fp, state.cfg)
    assert "kvop:read" in f and "kvvault:kv-finance" in f
    assert archetypes.feature_label("kvop:read") == "Key Vault read"
    assert archetypes.feature_label("kvvault:kv-finance") == "vault kv-finance"
    other = next(a for a in aggs if not a.kv and a.kind == "user")
    f2 = archetypes.session_features(fingerprint_agg(other, state.profiles, state.cfg), state.cfg)
    assert not any(k.startswith(("kvop:", "kvvault:")) for k in f2)


def test_search_index_has_vaults_and_objects(tenant):
    _, _, rep, _ = tenant
    r, _ = _kv_row(rep, "Jane Citizen", anomalous=True)
    lk = r["lookup"]
    assert lk["kv_vaults"] == ["kv-finance"] and len(lk["kv_objects"]) == 25
    assert all(o.startswith("kv-finance/secrets/fin-") for o in lk["kv_objects"])
    assert EVIL_JANE in lk["ips"]
    plain = next(r for r in rep["results"] if not r.get("keyvault"))
    assert "kv_vaults" not in plain["lookup"] and "kv_objects" not in plain["lookup"]


def test_search_index_keeps_only_hashes_when_names_are_hashed():
    aggs, cfg = _kv_only_aggs([("SecretGet", 200)], Config(kv_hash_names=True))
    lk = lookup.session_lookup(aggs[0])
    assert lk["kv_vaults"] == ["kv-one"]
    assert lk["kv_objects"][0].startswith("kv-one/secrets/h:") and "s0" not in json.dumps(lk)


# ------------------------------------------------------------------ export and the prompt

def test_report_json_keeps_the_key_vault_blocks(tenant):
    _, _, rep, live = tenant
    rows = list(uidata.ui_rows(rep, live, 0, "default"))
    doc = validate_report(report_from_rows(rows, label="kv"))
    blocks = doc["run"]["blocks"]
    assert blocks["keyvault"]["available"] and blocks["keyvault"]["findings"]
    assert blocks["ips"]["keyvault"]["totals"]["malicious_reads"] >= 25
    assert any(c.get("keyvault") for c in blocks["campaigns"]["campaigns"])
    assert any(p["id"] == "kv_secret_harvest" for p in blocks["patterns"]["patterns"])
    jane = next(r for r in doc["run"]["results"] if r["display"] == "Jane Citizen" and r.get("keyvault"))
    assert jane["keyvault"]["secrets_read"] == 25 and jane["lookup"]["kv_vaults"] == ["kv-finance"]
    assert "Key Vault" in jane["prompt"] and '"secrets_read": 25' in jane["prompt"]


def test_prompt_includes_key_vault_evidence(tenant):
    _, _, rep, _ = tenant
    a = next(a for a in rep["anomalies"] if a["display"] == "svc-infra-automation" and a.get("keyvault"))
    p = build_prompt(a, "OUTLIER")
    ev = json.loads(p.split("SESSION EVIDENCE (JSON):\n", 1)[1].rsplit("\n\nReturn", 1)[0])
    kv = ev["keyvault"]
    assert kv["purges"] and kv["deletes"] and any(s["kind"] == "kv_logging_disabled" for s in kv["signals"])
    assert "KeyGet returns public key material" in p   # the interpretation points
    plain = next(a for a in rep["anomalies"] if not a.get("keyvault"))
    p2 = build_prompt(plain, "OUTLIER")
    assert "keyvault" not in json.loads(p2.split("SESSION EVIDENCE (JSON):\n", 1)[1].rsplit("\n\nReturn", 1)[0])
    assert "Azure Key Vault activity" not in p2


# ------------------------------------------------------------------ review fixes

KV_RID = "/SUBSCRIPTIONS/1/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/"


def _kv_rec(t, op, vault, obj, status=200, oid="oid-1", ip="10.0.0.1", appid="app-1", client=""):
    return {"time": t, "category": "AuditEvent", "operationName": op, "resourceId": KV_RID + vault.upper(),
            "resultSignature": "OK" if status == 200 else "Forbidden", "callerIpAddress": ip,
            "correlationId": f"{op}-{t}-{obj}", "identity": {"claim": {OID: oid, "appid": appid, "idtyp": "app"}},
            "properties": {"id": f"https://{vault}.vault.azure.net/secrets/{obj}", "httpStatusCode": status,
                           **({"clientInfo": client} if client else {})}}


def _last_kv_hour(recs):
    return max(r.get("time", "") for r in recs if str(r.get("category")) == "AuditEvent")[:13]


def test_writes_by_a_principal_the_baseline_never_saw_are_no_rotation_job(world):
    """Credential substitution by a new principal (KV-016 / KV-020) must not read as a routine
    rotation: kv_rotation_job needs Key Vault history and kv_tamper fires for an unknown principal."""
    state, recs = world
    t0 = _last_kv_hour(recs)
    extra = [_kv_rec(f"{t0}:1{i}:00Z", "SecretSet", "kv-finance", f"fin-db-password-{i}",
                     oid="0badc0de-0000-4000-8000-000000000001", appid="0badc0de-0000-4000-8000-0000000000aa",
                     ip="203.0.113.9", client="python-requests/2.31") for i in range(3)]
    _, rep, _ = _run(state, recs + extra)
    r = next(r for r in rep["results"] if "0badc0de" in r["entity"] and r.get("keyvault"))
    assert any(s["kind"] == "kv_tamper" and s["severity"] == 3 for s in r["signals"])
    assert not any(m["id"] == "kv_rotation_job" for m in r.get("patterns") or ())
    assert any(m["id"] == "kv_secret_tampering" for m in r.get("patterns") or ())
    assert r["class"]["intent"] != "automation"
    # without any baseline: no rotation job either (no Key Vault history to call it routine)
    aggs, cfg = _kv_only_aggs([("SecretSet", 200)] * 3)
    v = patterns.build_view(aggs[0], cfg, None, [], True, kv_prof=patterns.kv_profile(None, aggs[0].entity))
    assert v.feats["kv_no_history"] == 1
    assert not any(m.id == "kv_rotation_job" for m in patterns.Matcher(patterns.LIBRARY).match(v))


def test_denied_actions_on_an_object_read_successfully_are_not_actions():
    aggs, cfg = _kv_only_aggs([])
    recs = [_kv_rec(f"2026-12-01T10:0{i}:00Z", op, "kv-one", "s1", status)
            for i, (op, status) in enumerate([("SecretGet", 200), ("SecretDelete", 403), ("SecretSet", 403),
                                              ("SecretPurge", 403)])]
    r = Records()
    r.add(recs)
    a = r.aggs(cfg)[0]
    assert a.kv["deletes"] == [] and a.kv["writes"] == []
    v = classify.view(a, cfg, {"signals": []})
    assert v["f"]["kv_acted"] == 1 and v["kv_acts"] == ["1 secret(s) read"]
    assert v["f"]["kv_destructive"] == 1     # the purge attempt, whatever its outcome
    # a denied read of an object with another successful operation is no read
    r2 = Records()
    r2.add([_kv_rec("2026-12-01T10:00:00Z", "SecretGet", "kv-one", "s1", 403),
            _kv_rec("2026-12-01T10:01:00Z", "SecretSet", "kv-one", "s1", 200)])
    a2 = r2.aggs(cfg)[0]
    assert patterns.kv_features(a2)["kv_critical"] == 0
    from entraprint.keyvault import obj_ok
    o = next(iter(a2.kv["objects"].values()))
    assert obj_ok(o, "write") and not obj_ok(o, "read")


def _with_vault_delete(recs):
    """svc-infra-automation deletes the vault kv-payroll through the Activity Log instead of
    deleting and purging its secrets."""
    import copy
    out, tmpl = [], None
    for r in recs:
        if str(r.get("category")) == "AuditEvent" and r.get("operationName") in ("SecretDelete", "SecretPurge") \
                and "KV-PAYROLL" in str(r.get("resourceId", "")).upper():
            continue
        if str(r.get("category")) == "Administrative" and "DIAGNOSTICSETTINGS/DELETE" in str(r.get("operationName", "")).upper():
            tmpl = r
        out.append(r)
    assert tmpl is not None
    for i, rt in enumerate(("Start", "Success")):
        v = copy.deepcopy(tmpl)
        rid = v["resourceId"].split("/PROVIDERS/MICROSOFT.INSIGHTS")[0]
        v.update({"resultType": rt, "resourceId": rid, "operationName": "MICROSOFT.KEYVAULT/VAULTS/DELETE",
                  "correlationId": "vdel", "time": v["time"][:14] + "59" + v["time"][16:],
                  "resultSignature": "Started." if i == 0 else "Succeeded.OK"})
        v["identity"]["authorization"] = {"scope": rid.lower(), "action": "microsoft.keyvault/vaults/delete"}
        v["properties"] = {**v["properties"], "entity": rid.lower(), "message": "microsoft.keyvault/vaults/delete",
                           **({"statusCode": "OK"} if i else {})}
        out.append(v)
    return out


def test_activity_log_vault_delete_reaches_impact(world):
    state, recs = world
    _, rep, _ = _run(state, _with_vault_delete(recs))
    r = next(r for r in rep["results"] if r["display"] == "svc-infra-automation" and r.get("keyvault")
             and r.get("campaign"))
    assert any(s["kind"] == "kv_delete_burst" and "Key vault deleted" in s["text"] for s in r["signals"])
    cp = next(c for c in rep["blocks"]["campaigns"]["campaigns"] if c["id"] == r["campaign"])
    st = {s["stage"]: s for s in cp["kill_chain"]["stages"]}
    assert any("deleted key vault kv-payroll" in e["text"] for e in st["impact"]["evidence"])
    assert "T1485 Data Destruction" in st["impact"]["attack"]
    # both vaults whose logging went off are in the kill chain, not only the first
    ev = " ".join(e["text"] for e in st["defense_evasion"]["evidence"])
    assert "kv-payroll" in ev and "kv-legacy" in ev
    kv = cp["keyvault"]
    assert kv["deletes"] >= 1 and {"kv-payroll", "kv-legacy"} <= set(kv["vaults"]) and "impact" in kv["stages"]


def test_threat_ips_lose_no_key_vault_ip_when_rows_are_cut(world):
    state, recs = world
    import copy
    st = copy.deepcopy(state)
    st.cfg = Config(**{**st.cfg.__dict__, "ips_top": 0})
    _, rep, _ = _run(st, recs)
    blk = rep["blocks"]["ips"]
    kv = blk["keyvault"]
    with_kv = [r for r in blk["rows"] if "keyvault" in r]
    assert kv["rows_with_kv"] == len(with_kv)
    assert len(with_kv) + kv["kv_only_total"] == kv["ips"]
    cut = [e for e in kv["kv_only"] if e["sign_ins"]]
    assert cut, "some Key Vault IPs had a sign-in row that was not kept"
    assert kv["kv_only"][0]["malicious_reads"] >= max(e["malicious_reads"] for e in kv["kv_only"])


def test_threat_ips_key_vault_tallies_are_bounded(tenant, monkeypatch):
    from entraprint import ipstats
    state, aggs, rep, live = tenant
    monkeypatch.setattr(ipstats, "KV_IPS_MAX", 2)
    monkeypatch.setattr(ipstats, "KV_CALLERS_MAX", 1)
    drops = {}
    rows = ipstats.kv_ip_rows(Context(state.cfg, state, aggs, kv=live.kv), {}, "", drops)
    assert len(rows) == 2 and drops["ips"] > 0
    assert all(len(r["callers"]) <= 1 for r in rows.values())


def test_key_vault_principal_keys_only_for_likely_malicious_members(world):
    """A grantor or workload merely in a campaign does not key it (no 'continuing' copy later)."""
    import copy
    state, recs = world
    st = copy.deepcopy(state)
    live = Records()
    live.add(recs)
    aggs = live.aggs(st.cfg, state=st)
    rep = detect(aggs, st, detail=True)
    rep = finish(rep, Context(st.cfg, st, aggs, live.signins, live.audits, kv=live.kv, kv_stats=live.kv_stats,
                              learn=True))
    lm = {a["entity"] for a in rep["anomalies"] if a["analysis"]["verdict"] == "likely_malicious"}
    keys = [k for c in st.ext["campaigns"]["campaigns"] for k in c["keys"] if k.startswith("kvp:")]
    assert all(k[4:] in lm for k in keys), keys
    ops = next(a["entity"] for a in rep["anomalies"] if a["display"] == "Cloud Operations")
    assert f"kvp:{ops}" not in keys


def _strip_kv(recs):
    return [r for r in recs if str(r.get("category", "")) not in ("AuditEvent", "Administrative", "Security", "Policy")]


def test_sessions_without_key_vault_keep_verdict_class_and_archetype(tenant, world):
    """Against a run of the same window without any Key Vault record: a session with no Key Vault
    events keeps its verdict, score, class, archetype and archetype label, and every campaign of
    the run without Key Vault is still within one campaign (Key Vault only adds links)."""
    state, aggs, rep, _ = tenant
    _, recs = world
    aggs0, rep0, _ = _run(state, _strip_kv(recs))
    kv_sids = {a.session_id for a in aggs if a.kv}
    r1 = {r["session_id"]: r for r in rep["results"]}
    an1 = {a["session_id"]: a for a in rep["anomalies"]}
    an0 = {a["session_id"]: a for a in rep0["anomalies"]}
    n = 0
    for r in rep0["results"]:
        sid = r["session_id"]
        if sid in kv_sids or sid not in r1:
            continue
        x = r1[sid]
        for k in ("vector", "nn_score", "own_history_score", "types", "signals", "patterns", "cluster"):
            assert x.get(k) == r.get(k), (sid, k)
        assert ((an1.get(sid) or {}).get("analysis") or {}).get("verdict") == \
            ((an0.get(sid) or {}).get("analysis") or {}).get("verdict"), sid
        assert x["class"] == r["class"], sid
        assert x.get("archetype") == r.get("archetype"), sid
        n += 1
    assert n > 100
    camps1 = [{m["session_id"] for m in c["members"]} for c in rep["blocks"]["campaigns"]["campaigns"]]
    for c in rep0["blocks"]["campaigns"]["campaigns"]:
        ms = {m["session_id"] for m in c["members"]} - kv_sids
        assert not ms or any(ms <= m for m in camps1), c["id"]
        assert "keyvault" not in c


def _old_baseline_world(tmp_path_factory):
    d = tmp_path_factory.mktemp("kvold")
    base, live = generate(d, seed=7, st=False)   # the Key Vault tenant (storage: tests/test_storage.py)
    cfg = Config()
    b = Records()
    b.add(_strip_kv(list(iter_records([base]))))
    return build_baseline(b.aggs(cfg), cfg), list(iter_records([live]))


def test_old_baseline_routine_workloads_match_no_key_vault_attack_pattern(tmp_path_factory):
    state, recs = _old_baseline_world(tmp_path_factory)
    assert not state.profiles.kv.history
    _, rep, _ = _run(state, recs)
    an = {a["session_id"]: a for a in rep["anomalies"]}
    for who in ("svc-release-pipeline", "svc-secret-rotator", "mi-batch-legacy", "svc-orders-api"):
        for r in rep["results"]:
            if r["display"] != who or not r.get("keyvault") or r["session_id"] in an:
                continue
            bad = [m["id"] for m in r.get("patterns") or () if m["id"].startswith("kv_") and m["family"] == "attack"]
            assert not bad, (who, bad)
    # Jane's harvest is still an attack: her sign-ins accuse her
    jane = next(r for r in rep["results"] if r["display"] == "Jane Citizen" and r.get("keyvault"))
    assert an[jane["session_id"]]["analysis"]["verdict"] == "likely_malicious"
