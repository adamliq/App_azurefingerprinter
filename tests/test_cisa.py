"""CISA rule 261455 (ARTEX) indicators: vendoring, the compiled table, the matcher, and the
engine, report, IP scan and analyst effects (DESIGN.md, "CISA ARTEX indicators")."""
import hashlib
import json
from pathlib import Path

import pytest

from entraprint import cisa
from entraprint.cisa_c261455 import DIGEST, TABLE
from entraprint.config import Config
from entraprint.engine import Records, build_baseline, detect
from entraprint.enrich import Context, finish
from entraprint.parser import iter_records, record_to_audit, record_to_signin
from entraprint.synth import ARTEX_NET, generate

ROOT = Path(__file__).resolve().parents[1]
RULE_DIR = ROOT / "rules" / "sigma" / "cisa" / "261455"
RULE_FILE = RULE_DIR / "CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR.txt"
XAVIER = "xavier.mitchell@contoso.com.au"
PROBE = f"probe:AS{ARTEX_NET[1]}"

# frozen vectors (the same ids webprint's matcher gives these records: same table indicators)
SIGNIN = {"category": "SignInLogs", "callerIpAddress": "45.87.53.3", "time": "2026-12-14T18:10:00Z",
          "properties": {"id": "x1", "createdDateTime": "2026-12-14T18:10:00Z", "userPrincipalName": "pqp390718@b.com",
                         "userAgent": "Mozilla/5.0 artex-agent/1.2 norma/0.4", "ipAddress": "45.87.53.3",
                         "appId": "a", "deviceDetail": {"browser": "xcai.pro"}, "status": {"errorCode": 0}}}
AUDIT = {"category": "AuditLogs", "time": "2026-12-14T18:10:00Z", "properties": {
    "id": "a1", "activityDisplayName": "Add user", "activityDateTime": "2026-12-14T18:10:00Z",
    "initiatedBy": {"user": {"userPrincipalName": "x@contoso.com.au", "ipAddress": "104.28.251.98"}},
    "targetResources": [{"displayName": "ARTEX record_fact"}],
    "additionalDetails": [{"key": "UserAgent", "value": "ReconProbe/1.0"}]}}
SIGNIN_IDS = "c261455:280@a;c261455:296;c261455:315;c261455:316;c261455:320;c261455:370"
AUDIT_IDS = "c261455:138@a;c261455:315;c261455:323;c261455:433;c261455:435"


def test_vendored_rule_is_byte_for_byte_with_its_provenance():
    prov = json.loads((RULE_DIR / "provenance.json").read_text())
    assert hashlib.sha256(RULE_FILE.read_bytes()).hexdigest() == prov["sha256"]
    assert prov["tlp"] == "CLEAR" and prov["modified"] is False and prov["source_url"].startswith("https://github.com/cisagov/")
    assert (RULE_DIR / "overrides.yaml").is_file()
    assert "CISA Sigma rule 261455" in (ROOT / "NOTICE").read_text()


def test_compiled_table_digest_and_recompile():
    from entraprint.cisa_compile import canon
    body = {k: v for k, v in TABLE.items() if k != "digest"}
    assert hashlib.sha256(canon(body).encode()).hexdigest() == DIGEST == TABLE["digest"]
    assert TABLE["provenance"]["sha256"] == hashlib.sha256(RULE_FILE.read_bytes()).hexdigest()
    assert sorted(TABLE["fields"]) == ["aad_audit", "aad_signin"]
    assert len(TABLE["indicators"]) == 454
    pytest.importorskip("yaml")
    from entraprint import cisa_compile
    assert cisa_compile.check() == []            # sha256, overrides, byte-identical recompile
    t = cisa_compile.compile_dir(RULE_DIR)
    assert t["digest"] == DIGEST
    assert cisa_compile.table_py(t) == (ROOT / "entraprint" / "cisa_c261455.py").read_text()


def test_matcher_vectors_and_strength():
    m = cisa.default()
    assert m.ids(SIGNIN, "aad_signin") == SIGNIN_IDS
    assert m.ids(AUDIT, "aad_audit") == AUDIT_IDS
    r = m.evaluate(SIGNIN, "aad_signin")
    assert (r.strength, r.role) == ("strong", "attributed")
    a = m.evaluate(AUDIT, "aad_audit")    # 104.28.251.98 is Cloudflare WARP: shared egress
    assert a.role == "shared" and a.clause == "medium" and a.strength == "strong"   # ReconProbe UA is high
    # the parser keeps only the ids, never the matched text
    s = record_to_signin(SIGNIN)
    assert s.cisa == SIGNIN_IDS
    assert record_to_audit(AUDIT).cisa == AUDIT_IDS
    assert record_to_signin(SIGNIN, False).cisa == ""
    # strength boundaries: medium hits in two or more categories make strong, in one medium
    assert cisa.strength_of((("a", 1), ("b", 1)), "") == "strong"
    assert cisa.strength_of((("a", 1),), "") == "medium"
    assert cisa.strength_of((("a", 2), ("b", 2)), "") == "weak"
    assert cisa.strength_of((("a", 2),), "medium") == "medium"
    assert cisa.strength_of((("a", 0),), "") == "strong" and cisa.strength_of((), "strong") == ""
    r2 = Records(cisa=False)
    r2.add([SIGNIN, AUDIT])
    assert r2.signins[0].cisa == "" and r2.audits[0].cisa == ""


def _rec(**props):
    p = {"userPrincipalName": "jane@contoso.com.au", "ipAddress": "198.51.100.10", "userAgent": "Mozilla/5.0", **props}
    return {"category": "SignInLogs", "properties": p}


def test_matcher_boundaries():
    m = cisa.default()
    ids = lambda **p: m.ids(_rec(**p), "aad_signin")  # noqa: E731
    assert ids(userAgent="artex-pacemaker/1.0") == "c261455:315"       # 'ARTEX' token, not 'artex-pace'
    assert "c261455:423" in ids(userAgent="artex-pace/1.0")
    assert ids(ipAddress="45.87.53.30") == ""                           # an address is matched whole
    assert ids(ipAddress="45.87.53.3:4431") == "c261455:280@a"          # ports are stripped
    assert ids(ipAddress="::ffff:45.87.53.3") == "c261455:280@a"        # IPv4-mapped IPv6
    assert ids(userDisplayName="see 45.87.53.3 here") == "c261455:280"  # a mention in text
    assert ids(userDisplayName="1145.87.53.3") == ""
    assert ids(userAgent="ARTE\u212aX") == ""                           # Kelvin sign is not ASCII K...
    assert ids(userAgent="ARTE\u212a") == ""
    assert ids(userAgent="ar\u212Aex") == ""
    assert "c261455:320" in ids(userAgent="artex-agent")
    assert "c261455:320" in ids(userAgent="ARTEX-AGENT")                # ASCII case folding
    assert ids(userAgent="record_fact") == ""                           # keywords_2 alone: no clause
    assert ids(userAgent="ARTEX record_fact UNTRUSTED_OUTPUT") != ""
    assert m.evaluate(_rec(userAgent="ARTEX record_fact UNTRUSTED_OUTPUT"), "aad_signin").clause == "strong"


def test_session_view_and_weak_hits():
    m = cisa.default()
    weak = {}
    cisa.add(weak, "c261455:280@a", "45.87.53.3", "signin")
    v = cisa.view(weak, m)
    assert v["strength"] == "weak" and v["ip"] == "attributed" and not cisa.qualifies(v)
    assert v["categories"] == {"ip": 1} and v["signins"] == 1 and v["ips"] == ["45.87.53.3"]
    pillar, kind, sev, text, details, tags = cisa.signal_args(v)
    assert (kind, sev) == ("cisa_ioc", 1) and "cisa:ip_attributed" in tags and "45.87.53.3" not in text
    strong = {}
    cisa.add(strong, SIGNIN_IDS, "45.87.53.3", "signin")
    cisa.add(strong, "c261455:320", "45.87.53.3", "signin")
    sv = cisa.view(strong, m)
    assert sv["strength"] == "strong" and cisa.qualifies(sv) and sv["categories"]["ua"] == 2
    assert sv["signins"] == 2 and sv["ids"] == SIGNIN_IDS.split(";")
    # every cap has a counter
    many = {"ids": {f"c261455:{i}": 1 for i in range(1, 60)}}
    mv = cisa.view(many, m)
    assert len(mv["ids"]) == cisa.SESSION_IDS and mv["ids_more"] == 59 - cisa.SESSION_IDS
    ips = {}
    for i in range(cisa.SESSION_IPS + 3):
        cisa.add(ips, "c261455:315", f"192.0.2.{i}", "signin")
    assert len(ips["ips"]) == cisa.SESSION_IPS and ips["ips_more"] == 3


@pytest.fixture(scope="module")
def tenant(tmp_path_factory):
    d = tmp_path_factory.mktemp("cisa")
    bfile, lfile = generate(d)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = Config()
    state = build_baseline(base.aggs(cfg), cfg)
    aggs = live.aggs(cfg)
    report = finish(detect(aggs, state, detail=True), Context(cfg, state, aggs, live.signins, live.audits))
    return state, live, aggs, report, base


def test_baseline_has_no_hits(tenant):
    base = tenant[4]
    assert base.signins and not any(s.cisa for s in base.signins)
    assert not any(a.cisa for a in base.audits)


def test_live_hits_only_in_the_planted_sessions(tenant):
    state, live, aggs, report, _ = tenant
    hits = [a for a in aggs if a.cisa]
    assert {a.entity for a in hits} == {PROBE, XAVIER}


def test_planted_artex_scenario_end_to_end(tenant):
    _, live, aggs, report, _ = tenant
    by = {(a["entity"], "CISA" in a["types"]): a for a in report["anomalies"]}
    probe, xav = by[(PROBE, True)], by[(XAVIER, True)]
    for a in (probe, xav):
        cx = a["cisa"]
        assert cx["strength"] == "strong" and cx["ip"] == "attributed" and {"ip", "ua"} <= set(cx["categories"])
        assert "cisa_ioc" in {s["kind"] for s in a["signals"]}
        an = a["analysis"]
        assert an["verdict"] == "likely_malicious"
        assert any(f["score_modifier"] == 4 and "CISA ARTEX indicator" in f["explanation"] for f in an["risk_factors"])
        assert "T1078.004 Valid Accounts: Cloud Accounts" in an["attack_techniques"]
        assert any("CISA" in x for x in an["recommended_actions"])
    # the probe's ARTEX test accounts: three sign-ins with an account indicator
    assert probe["cisa"]["categories"]["account"] == 3 and probe["cisa"]["signins"] == 4
    # results carry the same per-session block
    res = {r["session_id"]: r for r in report["results"]}
    assert res[probe["session_id"]]["cisa"] == probe["cisa"]
    # the report block
    b = report["blocks"]["cisa"]
    assert b["enabled"] and b["table"]["digest"] == DIGEST and b["table"]["rule"]["tlp"] == "CLEAR"
    assert b["table"]["provenance"]["sha256"] == hashlib.sha256(RULE_FILE.read_bytes()).hexdigest()
    assert b["table"]["url"].startswith("https://github.com/cisagov/")
    h = b["hits"]
    assert (h["records"], h["signins"], h["sessions"], h["anomalies"], h["ips"], h["ips_listed"]) == (4, 4, 2, 2, 1, 1)
    assert h["by_strength"] == {"strong": 2, "medium": 0, "weak": 0} and h["identities"] == 2
    assert {i["id"] for i in b["indicators"]} >= {"c261455:280", "c261455:320"} and b["indicators_more"] == 0
    assert b["ips"][0]["ip"] == ARTEX_NET[0] and b["ips"][0]["listed"]
    assert {s["session_id"] for s in b["sessions"]} == {probe["session_id"], xav["session_id"]}
    json.dumps(b)    # JSON-ready
    # prompts carry ids and categories, never indicator values
    from entraprint.analyst import build_prompt
    p = build_prompt(xav, "OUTLIER")
    assert "c261455:320" in p and "CISA INDICATORS" in p and '"value"' not in p


def test_weak_hit_never_makes_an_anomaly_alone(tenant):
    from dataclasses import replace
    state, live, aggs, report, _ = tenant
    normal = next(a for a in aggs if a.kind == "user" and not a.cisa and a.session_id not in
                  {x["session_id"] for x in report["anomalies"]})
    weak = replace(normal, cisa={})
    cisa.add(weak.cisa, "c261455:280@a", normal.edges[0].ip, "signin")
    r = detect([weak], state)
    assert r["anomalies"] == []
    # nor its fingerprint: the weak hit stays out of the text (the text embedders) and the tokens
    from entraprint.fingerprint import fingerprint_agg
    fw, fn = fingerprint_agg(weak, state.profiles, state.cfg), fingerprint_agg(normal, state.profiles, state.cfg)
    assert "cisa_ioc" in {s.kind for s in fw.signals}
    assert fw.text == fn.text and "CISA" not in fw.text and fw.tokens == fn.tokens
    rd = detect([weak], state, detail=True)["results"][0]
    assert "cisa_ioc" in {s["kind"] for s in rd["signals"]} and rd["types"] == []


def test_matching_off():
    cfg = Config(cisa=False)
    agg_cfg = Config()
    r = Records()
    r.add([SIGNIN])
    on, off = r.aggs(agg_cfg), r.aggs(cfg)
    assert on[0].cisa and not off[0].cisa
    from entraprint.cisa_report import block
    rep = {"anomalies": [], "blocks": {}}
    b = block(rep, Context(cfg, None, off, r.signins))
    assert b["enabled"] is False and b["hits"] is None and b["table"]["indicators"] == 454


def test_ip_scan_profile_and_findings(tenant):
    from entraprint.ipscan import scan
    state, live, aggs, _, _ = tenant
    out = scan(aggs, live.signins, ARTEX_NET[0], None, Config(), audits=live.audits)["scan"]
    c = out["profile"]["cisa"]
    assert c["strength"] == "strong" and c["listed"] and c["signins"] == 4 and c["identities"] == 2
    assert any(f.get("kind") == "cisa_ioc" and f["severity"] == 3 and f["weight"] == 4 for f in out["findings"])
    assert all(s["cisa"] and s["cisa"]["strength"] == "strong" for s in out["sessions"])
    assert out["verdict"] == "likely_malicious"
    other = scan(aggs, live.signins, "203.0.113.45", None, Config(), audits=live.audits)["scan"]
    assert other["profile"]["cisa"] is None


def test_ip_scan_block_counts_only_the_scanned_ip(tenant):
    from entraprint.ipscan import scan
    state, live, aggs, _, _ = tenant
    for ip, records in (("203.0.113.45", 0), (ARTEX_NET[0], 4)):
        out = scan(aggs, live.signins, ip, state, audits=live.audits)
        rep = finish(out["report"], Context(state.cfg, state, out.get("aggs") or [], live.signins, live.audits,
                                            mode="ipscan", target={"ip": ip}))
        h = rep["blocks"]["cisa"]["hits"]
        assert h["records"] == records
        assert (h["ips"], h["ips_listed"]) == ((0, 0) if records == 0 else (1, 1))
        assert (h["sessions"] > 0) == (records > 0)


def test_splunk_package_carries_the_table_and_notice():
    from entraprint import splunk_app
    assert {"cisa", "cisa_c261455", "cisa_report"} <= set(splunk_app.ENGINE_MODULES)
    assert "cisa_compile" not in splunk_app.ENGINE_MODULES   # the compiler needs PyYAML: development only
    assert "Third-party data: cisa-261455" in splunk_app.CISA_NOTICE
    assert TABLE["provenance"]["sha256"] in splunk_app.CISA_NOTICE
    if (splunk_app.UI_DIST / "THIRD-PARTY-NOTICES.txt").is_file():
        notices = splunk_app.ui_files()["THIRD-PARTY-NOTICES.txt"]
        assert notices.endswith(splunk_app.CISA_NOTICE)


def test_audit_targets_count_against_the_actor_only_when_engaged():
    """A defender who deletes or disables a listed account is not credited with the indicator:
    targets are matched only for activities that engage with them (Add user, Invite, Consent ...)."""
    from entraprint.parser import record_to_audit

    def rec(activity):
        return {"category": "AuditLogs", "time": "2026-12-14T18:10:00Z", "properties": {
            "id": "d1", "activityDisplayName": activity, "activityDateTime": "2026-12-14T18:10:00Z",
            "initiatedBy": {"user": {"userPrincipalName": "secops.admin@contoso.com.au", "ipAddress": "203.0.113.5"}},
            "targetResources": [{"displayName": "wanyyj999@gmail.com", "type": "User"}]}}
    m = cisa.default()
    for act in ("Delete user", "Hard delete user", "Disable account", "Update user", "Reset user password"):
        assert m.evaluate(rec(act), "aad_audit").ioc == "", act
        assert record_to_audit(rec(act)).cisa == "", act
    for act in ("Add user", "Invite external user", "Add owner to application"):
        r = m.evaluate(rec(act), "aad_audit")
        assert r.ioc == "c261455:354" and r.strength == "strong", act
    # the initiator is always matched: a listed actor deleting anything is still a hit
    bad = rec("Delete user")
    bad["properties"]["initiatedBy"]["user"]["userPrincipalName"] = "wanyyj999@gmail.com"
    assert m.evaluate(bad, "aad_audit").ioc
