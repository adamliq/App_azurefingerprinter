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
    base, live = generate(d, seed=7)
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
