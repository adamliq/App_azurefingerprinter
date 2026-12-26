"""Azure Storage in the engine's features (DESIGN.md, "Azure Storage", "How the features use storage"): the
known-pattern library, campaigns and the kill chain, the classification, Threat IPs, archetypes, the search
index, export and the analyst's prompt -- and sessions without storage events unchanged by all of them."""
from __future__ import annotations

import json

import pytest

from entraprint import archetypes, campaigns, classify, ipstats, lookup, patterns, uidata
from entraprint.analyst import build_prompt
from entraprint.catalogue import ST_SIGNAL_IDS
from entraprint.config import Config
from entraprint.engine import Records, build_baseline, detect
from entraprint.enrich import Context, finish
from entraprint.parser import iter_records, st_category
from entraprint.synth import generate
from entraprint.synth_st import ST_ATTACKS
from entraprint.transfer import report_from_rows, validate_report

ST_PATTERNS = [d for d in patterns.LIBRARY if d.id.startswith("st_")]
KEY = "stcred:stbackup01:accountkey:7c1e4a9b"
SAS = "stcred:stdatalake01:sas:5a5a3c3c"
SFTP = "stcred:stbackup01:localuser:a851358b"


def _run(base_recs, live_recs):
    cfg = Config()
    b = Records(st=cfg)
    b.add(base_recs)
    state = build_baseline(b.aggs(cfg), cfg)
    live = Records(st=state.cfg)
    live.prime(state)
    live.add(live_recs)
    aggs = live.aggs(state.cfg, state=state)
    rep = detect(aggs, state, detail=True)
    rep = finish(rep, Context(state.cfg, state, aggs, live.signins, live.audits, kv=live.kv, kv_stats=live.kv_stats,
                              st=live.st))
    return state, aggs, rep, live


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    d = tmp_path_factory.mktemp("stf")
    base, live = generate(d, seed=7)
    return list(iter_records([base])), list(iter_records([live]))


@pytest.fixture(scope="module")
def tenant(world):
    return _run(*world)


@pytest.fixture(scope="module")
def plain(world):
    """The same window without a storage record."""
    base, live = world
    return _run([r for r in base if not st_category(r)], [r for r in live if not st_category(r)])


def _rows(rep, who, anomalous=None):
    an = {a["session_id"]: a for a in rep["anomalies"]}
    out = [(r, an.get(r["session_id"])) for r in rep["results"] if r.get("storage")
           and (r["entity"] == who or r["display"] == who)
           and (anomalous is None or (r["session_id"] in an) == anomalous)]
    assert out, who
    return out


def _ids(r):
    return [m["id"] for m in r.get("patterns") or ()]


# ------------------------------------------------------------------ the pattern library

def test_storage_patterns_are_data_and_need_storage():
    assert len(ST_PATTERNS) == 18
    assert {d.family for d in ST_PATTERNS} == {"attack", "benign"}
    for d in ST_PATTERNS:
        assert d.name and d.note, d.id
        assert d.catalogue and all(c.startswith("ST-") for c in d.catalogue), d.id
        if d.family == "attack":
            assert d.mitre and all(t.startswith("T1") for t in d.mitre), d.id
        # every storage pattern requires storage evidence: a session without storage cannot match it
        assert any(p.arg.startswith("st_") for p in d.require + d.any_of), d.id
    json.loads(patterns.canonical_json(ST_PATTERNS))
    # the storage signals and features are known to the matcher
    assert set(ST_SIGNAL_IDS) - {"st_silence", "st_malware"} <= set(patterns.SIGNAL_KINDS)
    assert {"st_requests", "st_mib_out", "st_list_keys", "st_strong_signals"} <= set(patterns.PATTERN_FEATURES)


def test_storage_features_are_zero_without_storage(plain):
    _, aggs, _, _ = plain
    a = next(a for a in aggs if a.kind == "user")
    f = patterns.st_features(a)
    assert f and not any(f.values())


@pytest.mark.parametrize("who,pid", [
    (SAS, "st_leaked_credential_download"),
    ("svc-ops-runner", "st_ransomware"),
    ("svc-ops-runner", "st_defenses_weakened"),
    ("svc-storage-admin", "st_key_theft_then_use"),
    (KEY, "st_key_theft_then_use"),
    ("web.admin@contoso.com.au", "st_external_transfer"),
    ("stanon:stappdata01", "st_public_exposure"),
    ("stanon:stcdnweb01", "st_blob_hunting"),
    ("svc-fin-reports", "st_low_and_slow"),
    ("svc-fin-reports", "st_permission_probing"),
    ("svc-lake-analytics", "st_external_transfer"),
    (SFTP, "st_sftp_backdoor"),
])
def test_planted_storage_attacks_match_their_pattern(tenant, who, pid):
    _, _, rep, _ = tenant
    hits = [(r, a) for r, a in _rows(rep, who, anomalous=True) if pid in _ids(r)]
    assert hits, (who, pid, [_ids(r) for r, _ in _rows(rep, who)])
    r, a = hits[0]
    m = next(m for m in r["patterns"] if m["id"] == pid)
    assert m["family"] == "attack" and m["because"]


def test_jane_storage_session_matches_exfiltration_after_sign_in(tenant):
    state, aggs, rep, _ = tenant
    r, a = next((r, a) for r, a in _rows(rep, "Jane Citizen", anomalous=True))
    agg = next(x for x in aggs if x.session_id == r["session_id"])
    v = patterns.build_view(agg, state.cfg, state.profiles.get(agg.entity), r["signals"], True, None,
                            kv_prof=patterns.kv_profile(state, agg.entity), st_prof=patterns.st_profile(state, agg.entity))
    ms = {m.id: m for m in patterns.Matcher(patterns.LIBRARY).match(v, keep_all=True)}
    assert ms["st_exfil_after_sign_in"].score >= 0.7   # outranked in the top 3 by her Key Vault and sign-in patterns


@pytest.mark.parametrize("who,pid", [
    ("mi-storage-web", "st_workload_own_blobs"),
    ("svc-lake-analytics", "st_analytics_bulk_read"),
    (KEY, "st_backup_job"),
    (SAS, "st_partner_sas_upload"),
    ("stanon:stcdnweb01", "st_public_cdn"),
])
def test_routine_storage_work_matches_a_benign_pattern(tenant, who, pid):
    _, _, rep, _ = tenant
    rows = [r for r, a in _rows(rep, who, anomalous=False) if pid in _ids(r)]
    assert rows, (who, pid)
    assert all(not any(m["family"] == "attack" for m in r["patterns"] if m["score"] >= 0.7) for r in rows)


def test_no_routine_storage_session_matches_a_storage_attack(tenant):
    _, _, rep, _ = tenant
    an = {a["session_id"] for a in rep["anomalies"]}
    for r in rep["results"]:
        if r.get("storage") and r["session_id"] not in an:
            bad = [m["id"] for m in r.get("patterns") or () if m["id"].startswith("st_") and m["family"] == "attack"]
            assert not bad, (r["display"], bad)


# ------------------------------------------------------------------ classes

def test_storage_classes(tenant):
    _, _, rep, _ = tenant
    for who in (SAS, "svc-ops-runner", KEY, SFTP):
        r, _ = _rows(rep, who, anomalous=True)[0]
        assert r["class"]["intent"] == "attack" and r["class"]["outcome"] == "acted", who
    r, _ = _rows(rep, "mi-storage-web")[0]
    assert r["class"]["intent"] == "automation"
    r, _ = _rows(rep, KEY, anomalous=False)[0]
    assert r["class"]["intent"] == "automation" and "storage" in json.dumps(r["class"]).lower()
    r, _ = _rows(rep, "stanon:stcdnweb01", anomalous=False)[0]
    assert r["class"]["intent"] in ("benign", "automation")
    assert classify.KIND_TEXT["cred"] and classify.KIND_TEXT["anon"]


# ------------------------------------------------------------------ campaigns

def _camp(rep, sid):
    return next(c for c in rep["blocks"]["campaigns"]["campaigns"] if any(m["session_id"] == sid for m in c["members"]))


def test_key_listed_then_used_joins_the_identity_campaign(tenant):
    _, _, rep, _ = tenant
    admin, _ = _rows(rep, "svc-storage-admin", anomalous=True)[0]
    key, _ = _rows(rep, KEY, anomalous=True)[0]
    c = _camp(rep, admin["session_id"])
    assert key["session_id"] in {m["session_id"] for m in c["members"]}
    assert "st_key" in {l["kind"] for l in c["links"]}
    assert c["storage"]["credentials"] and c["storage"]["objects_read"] >= 100
    stages = {s["stage"]: s for s in c["kill_chain"]["stages"]}
    assert any("T1530" in t for t in stages["lateral_movement"]["attack"])


def test_public_exposure_links_the_anonymous_readers(tenant):
    _, _, rep, _ = tenant
    anon, _ = _rows(rep, "stanon:stappdata01", anomalous=True)[0]
    admin = next(r for r, a in _rows(rep, "web.admin@contoso.com.au", anomalous=True))
    c = _camp(rep, anon["session_id"])
    assert admin["session_id"] in {m["session_id"] for m in c["members"]}
    assert "st_public" in {l["kind"] for l in c["links"]}
    stages = {s["stage"]: s for s in c["kill_chain"]["stages"]}
    exfil = [e for e in stages["lateral_movement"]["evidence"] if e.get("tactic")]
    assert exfil and all(e["tactic"] == "TA0010 Exfiltration" for e in exfil)
    assert any("T1537" in t for t in stages["lateral_movement"]["attack"])
    assert any("T1098.001" in t for t in stages["persistence"]["attack"])


def test_ransomware_campaign_has_impact_and_defense_evasion(tenant):
    _, _, rep, _ = tenant
    r, _ = _rows(rep, "svc-ops-runner", anomalous=True)[0]
    c = _camp(rep, r["session_id"])
    stages = {s["stage"]: s for s in c["kill_chain"]["stages"]}
    impact = " ".join(stages["impact"]["attack"])
    assert "T1485" in impact and "T1490" in impact
    assert any("T1562.008" in t for t in stages["defense_evasion"]["attack"])
    assert c["storage"]["objects_deleted"] >= 100 and "stappdata01" in c["storage"]["accounts"]
    assert len(campaigns.STAGES) == 8   # no new stage: the page's kill chain is unchanged


# ------------------------------------------------------------------ Threat IPs, archetypes, search

def test_threat_ips_carry_storage_requests(tenant):
    _, _, rep, _ = tenant
    b = rep["blocks"]["ips"]
    st = b["storage"]
    assert st["ips"] > 10 and st["totals"]["malicious_reads"] > 300 and st["ips_anonymous"] > 10
    only = {e["ip"]: e for e in st["st_only"]}
    key = only["192.0.2.67"]   # the stolen account key, from an address with no sign-in
    assert key["worst_verdict"] == "likely_malicious" and key["malicious_bytes_out"] > 10**9 and key["flag"]
    assert key["callers"][0][1] == KEY and not key["estimated"]
    jane = next(r for r in b["rows"] if r["ip"] == "192.0.2.77")
    assert jane["storage"]["malicious_reads"] == 400 and jane["storage"]["callers"][0][2] == "user"
    # an anonymous CDN reader is not implicated by a blob hunter in the same anonymous session
    cdn = [e for e in st["st_only"] if e["callers"] and e["callers"][0][1] == "stanon:stcdnweb01"]
    assert cdn and any(e["worst_verdict"] is None for e in cdn)
    json.dumps(b)


def test_threat_ips_unchanged_without_storage(tenant, plain):
    _, _, rep, _ = tenant
    _, _, rep0, _ = plain
    b, b0 = rep["blocks"]["ips"], rep0["blocks"]["ips"]
    assert "storage" not in b0
    r0 = {r["ip"]: r for r in b0["rows"]}
    for r in b["rows"]:
        if r["ip"] in r0:
            x = {k: v for k, v in r.items() if k != "storage"}
            y = r0[r["ip"]]
            for k in ("verdict", "sign_ins", "failed", "identities", "keyvault"):
                assert x.get(k) == y.get(k), (r["ip"], k)


def test_archetype_features_with_and_without_storage(tenant):
    state, aggs, rep, _ = tenant
    from entraprint.fingerprint import fingerprint_agg
    a = next(a for a in aggs if a.st and a.display == "svc-lake-analytics")
    f = archetypes.session_features(fingerprint_agg(a, state.profiles, state.cfg), state.cfg)
    assert "stop:read" in f and "stacct:stdatalake01" in f and any(k.startswith("stauth:") for k in f)
    assert archetypes.feature_label("stop:read") == "storage read"
    assert archetypes.feature_label("stacct:stdatalake01") == "storage account stdatalake01"
    assert archetypes.feature_label("stauth:accountkey") == "storage by account key"
    assert archetypes.feature_label("kind:cred") == "storage credential"
    other = next(a for a in aggs if not a.st and a.kind == "user")
    f2 = archetypes.session_features(fingerprint_agg(other, state.profiles, state.cfg), state.cfg)
    assert not any(k.startswith(("stop:", "stacct:", "stauth:")) for k in f2)


def test_search_index_has_accounts_containers_and_hashes(tenant):
    _, _, rep, _ = tenant
    r, _ = _rows(rep, "Jane Citizen", anomalous=True)[0]
    lk = r["lookup"]
    assert lk["st_accounts"] == ["stdatalake01"] and "stdatalake01/finance" in lk["st_containers"]
    assert "192.0.2.77" in lk["ips"]
    key, _ = _rows(rep, KEY, anomalous=True)[0]
    assert "192.0.2.67" in key["lookup"]["ips"] and key["lookup"]["st_objects"]
    sas, _ = _rows(rep, SAS, anomalous=True)[0]
    assert "5a5a3c3c" in sas["lookup"]["st_credentials"]
    plain_row = next(r for r in rep["results"] if not r.get("storage"))
    assert not any(k.startswith("st_") for k in plain_row["lookup"])
    assert "st_accounts" in rep["blocks"]["lookup"]["caps"]


def test_search_index_unchanged_without_storage(plain):
    _, _, rep0, _ = plain
    assert set(rep0["blocks"]["lookup"]["caps"]) == set(lookup.CAPS)


# ------------------------------------------------------------------ export and the prompt

def test_report_json_and_prompt_keep_storage(tenant):
    _, _, rep, live = tenant
    rows = list(uidata.ui_rows(rep, live, 0, "default"))
    doc = validate_report(report_from_rows(rows, label="st"))
    blocks = doc["run"]["blocks"]
    assert blocks["storage"]["findings"] and blocks["ips"]["storage"]["st_only"]
    assert any(c.get("storage") for c in blocks["campaigns"]["campaigns"])
    assert any(p["id"] == "st_ransomware" for p in blocks["patterns"]["patterns"])
    ops = next(r for r in doc["run"]["results"] if r["display"] == "svc-ops-runner" and r.get("storage")
               and r.get("prompt"))
    assert ops["storage"]["objects_deleted"] >= 100 and ops["lookup"]["st_accounts"] == ["stappdata01"]
    assert "Azure Storage" in ops["prompt"]


def test_prompt_includes_storage_evidence_and_patterns(tenant):
    _, _, rep, _ = tenant
    a = next(a for a in rep["anomalies"] if a["entity"] == KEY)
    p = build_prompt(a, "OUTLIER")
    ev = json.loads(p.split("SESSION EVIDENCE (JSON):\n", 1)[1].rsplit("\n\nReturn", 1)[0])
    st = ev["storage"]
    assert st["objects_read"] >= 100 and any(s["kind"] == "st_key_listed_then_used" for s in st["signals"])
    assert any(k["name"] == "Account keys listed, then used" for k in ev["known_patterns"])
    assert "This session includes Azure Storage activity" in p
    plain_a = next(a for a in rep["anomalies"] if not a.get("storage") and not (a.get("features") or {}).get("storage"))
    p2 = build_prompt(plain_a, "OUTLIER")
    assert "storage" not in json.loads(p2.split("SESSION EVIDENCE (JSON):\n", 1)[1].rsplit("\n\nReturn", 1)[0])
    assert "Azure Storage activity" not in p2


# ------------------------------------------------------------------ invariance

def test_sessions_without_storage_keep_patterns_class_archetype_and_campaigns(tenant, plain):
    """Against the same window without any storage record: a session with no storage events keeps its
    patterns, class, verdict and archetype, and every campaign of the run without storage is still within
    one campaign (storage only adds links and sessions)."""
    _, aggs, rep, _ = tenant
    _, _, rep0, _ = plain
    st_sids = {a.session_id for a in aggs if a.st}
    r1 = {r["session_id"]: r for r in rep["results"]}
    an1 = {a["session_id"]: a for a in rep["anomalies"]}
    an0 = {a["session_id"]: a for a in rep0["anomalies"]}
    n = 0
    for r in rep0["results"]:
        sid = r["session_id"]
        if sid in st_sids or sid not in r1:
            continue
        x = r1[sid]
        for k in ("types", "signals", "patterns", "keyvault"):
            assert x.get(k) == r.get(k), (sid, k)
        assert ((an1.get(sid) or {}).get("analysis") or {}).get("verdict") == \
            ((an0.get(sid) or {}).get("analysis") or {}).get("verdict"), sid
        assert x["class"] == r["class"], sid
        n += 1
    assert n > 100
    camps1 = [{m["session_id"] for m in c["members"]} for c in rep["blocks"]["campaigns"]["campaigns"]]
    for c in rep0["blocks"]["campaigns"]["campaigns"]:
        ms = {m["session_id"] for m in c["members"]} - st_sids
        assert not ms or any(ms <= m for m in camps1), c["id"]
        assert "storage" not in c
    assert rep["blocks"]["keyvault"] == rep0["blocks"]["keyvault"]
    assert rep["blocks"]["ips"]["keyvault"] == rep0["blocks"]["ips"]["keyvault"]


def test_storage_attack_sessions_are_the_planted_ones(tenant):
    _, _, rep, _ = tenant
    for r in rep["results"]:
        if not r.get("storage"):
            continue
        attack = [m["id"] for m in r.get("patterns") or () if m["id"].startswith("st_") and m["family"] == "attack"
                  and m["score"] >= 0.7]
        if attack:
            assert r["entity"] in ST_ATTACKS or "jane" in r["entity"], (r["display"], attack)



# ------------------------------------------------------------------ review regressions (edge scenarios)
# One run of the synthetic tenant with extra storage records: a wipe of the backups with the backup key
# from the backup host, an Activity-Log-only weakening by a workload with a cached ARM token, the
# anonymous hunter's reads all failing while CDN visitors succeed, the backup key used from 300
# addresses at once, and the user's three sample records (docs/Azure-Storage-EventHub-Samples.md).

class _W:
    def __init__(self, seed):
        import random
        self.records, self.rng = [], random.Random(seed)


def _samples():
    import re
    from pathlib import Path
    txt = (Path(__file__).resolve().parents[1] / "docs" / "Azure-Storage-EventHub-Samples.md").read_text()
    m = re.search(r"```json\s*(\{\s*\"records\".*?)```", txt, re.S)
    recs = json.loads(m.group(1))["records"]
    for r in recs:  # into the live window
        r["time"] = r["time"].replace("2026-12-26", "2026-12-15")
    return recs


WIPE_T = 1797285600.0      # 2026-12-14T22:00:00Z
WEAKEN_T = 1797278400.0 + 600   # 2026-12-14T20:10:00Z
SPREAD_T = 1797303600.0    # 2026-12-15T03:00:00Z


@pytest.fixture(scope="module")
def edge(world):
    from entraprint import synth_st as S
    base, live = world
    w = _W(11)
    sw = S.StWriter(w)
    t = WIPE_T
    for i in range(10):   # tonight's backup files, then every backup deleted
        t += 2
        sw.req(t, "stbackup01", "PutBlob", auth="AccountKey", key="key1", token=S.BACKUP_KEY, ip=S.BACKUP_IP,
               path=f"nightly/999/db-{i:02d}.bak", status=201, inn=2 ** 20, ua=S.UA_AZCOPY)
    for d in range(30):
        for i in range(40):
            t += 0.05
            sw.req(t, "stbackup01", "DeleteBlob", auth="AccountKey", key="key1", token=S.BACKUP_KEY,
                    ip=S.BACKUP_IP, path=f"nightly/{d:03d}/db-{i:02d}.bak", status=202, ua=S.UA_AZCOPY)
    t = WEAKEN_T          # Activity Log only: no sign-in, no data-plane request
    sw.act(t, "Microsoft.Insights/diagnosticSettings/delete",
           S._rid("stdatalake01", "/blobServices/default/providers/microsoft.insights/diagnosticSettings/audit"),
           who=S.STADMIN, ip="192.0.2.99")
    sw.act(t + 20, "Microsoft.Storage/storageAccounts/blobServices/write", S._rid("stdatalake01", "/blobServices/default"),
           who=S.STADMIN, ip="192.0.2.99",
           body={"properties": {"deleteRetentionPolicy": {"enabled": False}, "isVersioningEnabled": False}})
    sw.act(t + 40, "Microsoft.Storage/storageAccounts/write", S._rid("stdatalake01"), who=S.STADMIN, ip="192.0.2.99",
           body={"properties": {"allowBlobPublicAccess": True}})
    for i in range(300):  # the backup key from 300 addresses within 150 s
        ip = f"100.{64 + i // 250}.{i % 250}.7"
        for j in range(2):
            sw.req(SPREAD_T + i * 0.5 + j * 0.1, "stbackup01", "GetBlob", auth="AccountKey", key="key1",
                   token=S.BACKUP_KEY, ip=ip, path=f"nightly/005/db-{(i * 2 + j) % 40:02d}.bak", out=5 * 2 ** 20,
                   ua=S.UA_AZCOPY)
    live2 = []
    for r in live:          # the hunter gets nothing
        if str(r.get("callerIpAddress", "")).startswith(S.HUNT_IP + ":") and r.get("statusCode") == 200:
            r = json.loads(json.dumps(r))
            r["statusCode"], r["statusText"] = 404, "BlobNotFound"
            r["properties"]["responseBodySize"] = 215
        live2.append(r)
    return _run(base, live2 + w.records + _samples())


def _at(rep, entity_prefix, t0, t1):
    an = {a["session_id"]: a for a in rep["anomalies"]}
    out = [(r, an.get(r["session_id"]) or r) for r in rep["results"]
           if r["entity"].startswith(entity_prefix) and r["start"] <= t1 and r["end"] >= t0]
    assert out, entity_prefix
    return out


def test_backup_key_mass_deletion_is_no_backup_job(edge):
    _, _, rep, _ = edge
    (r, a), = _at(rep, KEY, WIPE_T, WIPE_T + 600)
    assert r["storage"]["objects_deleted"] >= 1000
    assert any(s["kind"] == "st_delete_burst" for s in a["signals"])
    ids = _ids(a)
    assert "st_backup_job" not in ids
    assert ids[0] == "st_mass_deletion"
    assert r["class"]["intent"] == "attack" and r["class"]["rules"]["outcome"] == "o_st_destroyed"
    # the backup job's own nights are still the backup job (test_routine_storage_work_matches_a_benign_pattern)


def test_activity_log_only_weakening_is_acted(edge):
    _, _, rep, _ = edge
    (r, a), = _at(rep, "sp:" + "5a6b7c8d-9e0f-4bc4-8d5e-6f7a8b9c0dc4", WEAKEN_T, WEAKEN_T + 60)
    assert "st_defenses_weakened" in _ids(a)
    assert r["class"]["outcome"] == "acted" and r["class"]["rules"]["outcome"] == "o_st_acted"
    assert "cached Azure Resource Manager token" in r["class"]["why"][-1]
    assert "No successful sign-in" not in r["class"]["why"]


def test_hunter_with_no_success_is_attempted_whatever_the_cdn_readers_did(edge):
    from entraprint.synth_st import HUNT_IP
    _, _, rep, _ = edge
    hunted = [(r, a) for r, a in _at(rep, "stanon:stcdnweb01", 0, 4e9)
              if any(s["kind"] == "st_blob_hunting" for s in a.get("signals") or ())]
    assert hunted
    r, a = hunted[0]
    assert r["storage"]["objects_read"] > 0          # the CDN visitors read in the same session
    assert r["class"]["outcome"] == "attempted", r["class"]
    assert HUNT_IP in " ".join(r["class"]["why"]) or "none succeeded" in r["class"]["why"][-1]
    m = next(m for m in a["patterns"] if m["id"] == "st_blob_hunting")
    assert not any("succeeded" in b for b in m["because"])
    row = rep["blocks"]["ips"]
    ent = next(e for e in [*(x.get("storage") for x in row["rows"]), *row["storage"]["st_only"]]
               if e and e["ip"] == HUNT_IP)
    assert ent["ok"] == 0 and ent["malicious_reads"] == 0


def test_threat_ips_count_addresses_beyond_the_bucket_cap(edge):
    _, _, rep, _ = edge
    st = rep["blocks"]["ips"]["storage"]
    listed = [e for e in st["st_only"] if e["ip"].startswith(("100.64.", "100.65."))]
    assert listed and len(listed) < 300
    lost = st["dropped"]
    assert lost.get("bucket_ips", 0) + len(listed) >= 290
    assert lost.get("bucket_requests", 0) + sum(e["requests"] for e in listed) >= 580
    assert st["totals_complete"] is False


def test_threat_ips_complete_without_crowded_buckets(tenant):
    st = tenant[2]["blocks"]["ips"]["storage"]
    assert st["totals_complete"] is True and "bucket_requests" not in st["dropped"]


def test_object_search_counts_what_the_samples_leave_out(tenant):
    _, _, rep, _ = tenant
    for r in rep["results"]:
        st, lk = r.get("storage") or {}, r.get("lookup") or {}
        if not st:
            continue
        touched = st.get("objects_read", 0) + st.get("objects_written", 0) + st.get("objects_deleted", 0)
        assert len(lk["st_objects"]) + lk["st_objects_more"] >= touched, r["entity"]
        assert "st_credentials_more" in lk
    big = [r for r in rep["results"] if (r.get("storage") or {}).get("objects_read", 0) >= 100]
    assert big and all(r["lookup"]["st_objects_more"] > 0 for r in big)
    assert rep["blocks"]["lookup"]["capped_sessions"] >= len(big)


def test_never_seen_credential_is_no_leaked_credential_without_a_download(edge):
    _, _, rep, _ = edge
    rows = _at(rep, "stcred:stprodaudit01:", 0, 4e9)
    assert {r["entity"].split(":")[2] for r, _ in rows} == {"sas", "accountkey"}
    for r, a in rows:
        assert "st_leaked_credential_download" not in _ids(a), (r["entity"], a["patterns"])
        assert r["class"]["rules"]["outcome"] != "o_st_destroyed"   # one delete is no destruction


def test_campaign_change_evidence_is_dated_at_its_change():
    """Each Activity Log item of the kill chain at the first successful change its signal is raised for,
    not at the session's first change (a failed one included)."""
    from types import SimpleNamespace
    t = WEAKEN_T
    st = {"first": t - 600, "accounts": {"stdatalake01": 3}, "changes": [
        {"ts": t - 600, "kind": "list_keys", "outcome": "denied", "account": "stdatalake01"},
        {"ts": t, "kind": "diag_delete", "outcome": "ok", "account": "stdatalake01"},
        {"ts": t + 40, "kind": "account_write", "outcome": "ok", "account": "stdatalake01"}]}
    sigs = [{"kind": "st_logging_disabled", "severity": 3, "text": "Diagnostic setting deleted"},
            {"kind": "st_public_access", "severity": 2, "text": "Public blob access allowed"}]
    c = SimpleNamespace(g=SimpleNamespace(st=st), a={"signals": sigs}, sid="s1", entity="sp:x", start=t - 600,
                        ok_ips=())
    ev = {e["signal"]: e["ts"] for _, e in campaigns._st_evidence(c, "svc", {}) if e.get("signal")}
    assert ev == {"st_logging_disabled": t, "st_public_access": t + 40}
