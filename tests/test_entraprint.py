import gzip
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from entraprint.aggregate import SessionAgg, aggregate, fastest_hop
from entraprint.analyst import analyse_all
from entraprint.cli import main
from entraprint.config import Config, ua_family
from entraprint.engine import build_baseline, detect, to_aggs, tune
from entraprint.eventhub import JsonlSink
from entraprint.fingerprint import fingerprint_agg
from entraprint.graph import to_cypher
from entraprint.parser import parse_time, read_audits, read_signins, record_to_audit, record_to_signin, records_from_body
from entraprint.sessionize import sessionize
from entraprint.synth import generate

FIX = Path(__file__).parent / "fixtures"
USER_FIX = FIX / "SignInLogs.json"
SP_FIX = FIX / "ServicePrincipalSignInLogs.json"


# ---------------------------------------------------------------- parsing (the supplied Event Hub samples)

def test_parse_user_signin_fixture():
    (s,) = list(read_signins([USER_FIX]))
    assert s.kind == "user" and s.category == "SignInLogs"
    assert s.entity == "jane.citizen@contoso.com.au" and s.display == "Jane Citizen"
    assert s.app == "Office 365 Exchange Online" and s.resource_id == "00000002-0000-0ff1-ce00-000000000000"
    assert s.ip == "203.0.113.45" and s.country == "AU" and s.city == "Sydney"
    assert s.lat == pytest.approx(-33.8688) and s.lon == pytest.approx(151.2093)
    assert s.interactive and s.success and not s.failed
    assert s.client == "Browser" and s.platform == "Windows10/Edge"
    assert s.auth_requirement == "multiFactorAuthentication" and s.mfa_method == "Mobile app notification"
    assert s.ca_status == "success" and s.risk_level == "none" and s.asn == 0
    assert s.ts == pytest.approx(parse_time("2026-12-15T06:58:12.447183Z"))


def test_parse_service_principal_fixture():
    (s,) = list(read_signins([SP_FIX]))
    assert s.kind == "sp" and s.category == "ServicePrincipalSignInLogs"
    assert s.entity == "sp:9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a" and s.display == "svc-payroll-sync"
    assert s.resource == "Microsoft Graph" and s.ip == "20.53.110.17" and s.asn == 8075
    assert s.client == "clientSecret" and s.cred_key == "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
    assert not s.interactive and s.success


def test_parse_time_seven_fraction_digits():
    assert parse_time("2026-12-15T07:20:44.8812210Z") == pytest.approx(parse_time("2026-12-15T07:20:44.881221+00:00"))
    assert parse_time("garbage") is None


def test_records_from_body_shapes():
    rec = json.loads(SP_FIX.read_text())["records"][0]
    assert records_from_body(json.dumps({"records": [rec, rec]}).encode()) == [rec, rec]
    assert records_from_body([rec]) == [rec]
    assert records_from_body(json.dumps(rec)) == [rec]
    assert records_from_body({"value": [rec["properties"]]}) == [rec["properties"]]  # Graph API page


def test_graph_api_shape_and_other_categories():
    props = json.loads(USER_FIX.read_text())["records"][0]["properties"]
    s = record_to_signin(props)  # Graph auditLogs/signIns has no envelope
    assert s.kind == "user" and s.entity == "jane.citizen@contoso.com.au"
    assert record_to_signin({"category": "AuditLogs", "time": "2026-12-15T00:00:00Z", "properties": {}}) is None


def test_jsonl_gz_and_dedupe(tmp_path):
    body = USER_FIX.read_text().replace("\n", "")
    p = tmp_path / "x.jsonl.gz"
    with gzip.open(p, "wt") as fh:
        fh.write(body + "\n" + body + "\n")  # Event Hub redelivery
    assert len(list(read_signins([p]))) == 1


def test_error_classes():
    rec = json.loads(USER_FIX.read_text())["records"][0]
    for code, (ok, failed, interrupted) in {0: (1, 0, 0), 50126: (0, 1, 0), 50076: (0, 0, 1),
                                            500121: (0, 1, 0)}.items():
        r = json.loads(json.dumps(rec))
        r["properties"]["status"]["errorCode"] = code
        s = record_to_signin(r)
        assert (s.success, s.failed, s.interrupted) == (ok, failed, interrupted), code


def test_ua_family():
    assert ua_family("python-requests/2.31.0") == "python-requests"
    assert ua_family("axios/1.7.7") == "axios"
    assert ua_family("Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36 Edg/131.0") == "Edge"
    assert ua_family("", "Edge 131.0.0") == "Edge"
    assert ua_family("Outlook-iOS/4.2449.0") == "Outlook-iOS"
    assert ua_family("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Teams/24295.605.3225.8804", "Rich Client 5.2") == "Teams"
    assert ua_family("") == "none"


@pytest.mark.parametrize("ua", ["python-httpx/0.27.0", "Python/3.11 aiohttp/3.9.5", "OpenAI/Python 1.40.0",
                                "Anthropic/Python 0.40.0", "python-requests/2.31.0", "curl/8.4.0"])
def test_agent_http_stacks_are_scripted(ua):
    from entraprint.config import is_scripted
    assert is_scripted(ua_family(ua))


@pytest.mark.parametrize("ua", ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Outlook-iOS/4.2449.0",
                                "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17928; Pro)",
                                "Dalvik/2.1.0 (Linux; U; Android 14; Pixel 8)"])
def test_people_clients_are_not_scripted(ua):
    from entraprint.config import is_scripted
    assert not is_scripted(ua_family(ua))


# ---------------------------------------------------------------- sessions and aggregates

def _signin(ts_offset: float, **kw):
    rec = json.loads(USER_FIX.read_text())["records"][0]
    s = record_to_signin(rec)
    s = replace(s, ts=s.ts + ts_offset, id=f"id{ts_offset}")
    return replace(s, **kw)


def test_sessionize_idle_gap_window_and_max_session():
    cfg = Config(idle_gap=600, window=60)
    s1, s2 = sessionize([_signin(t) for t in (0, 10, 70, 2000, 2005)], cfg)
    assert len(s1.events) == 2 and s1.truncated_events == 1 and len(s2.events) == 2
    cfg = Config(idle_gap=600, max_session=3000)
    sessions = sessionize([_signin(t) for t in range(0, 7200, 300)], cfg)  # always on
    assert len(sessions) == 3


def test_sessionize_kinds_filter():
    sp = replace(_signin(0), kind="sp", entity="sp:x")
    assert [s.entity for s in sessionize([sp, _signin(1)], Config(kinds="sp"))] == ["sp:x"]


def test_impossible_travel_hop():
    syd = {"ts": 0, "lat": -33.87, "lon": 151.21, "country": "AU", "city": "Sydney", "ip": "a"}
    ams = {"ts": 1800, "lat": 52.37, "lon": 4.90, "country": "NL", "city": "Amsterdam", "ip": "b"}
    mel = {"ts": 1800, "lat": -37.81, "lon": 144.96, "country": "AU", "city": "Melbourne", "ip": "c"}
    hop = fastest_hop([syd, ams], 500)
    assert 16000 < hop["km"] < 17000 and hop["kmh"] > 30000
    assert fastest_hop([syd, {**mel, "ts": 4 * 3600}], 500)["kmh"] < 900  # a flight
    assert fastest_hop([syd, {**syd, "ts": 5}], 500) is None


def test_failed_attempts_never_become_history():
    from entraprint.baseline import ProfileStore
    cfg = Config(min_history=0, sources=False)
    bad = [_signin(i, error_code=50126, ip="192.0.2.1", asn=20473, country="US") for i in range(3)]
    (sess,) = sessionize(bad, cfg)
    ps = ProfileStore()
    ps.update(aggregate(sess, cfg))
    prof = ps.get("jane.citizen@contoso.com.au")
    assert prof.sessions == 1 and not prof.asns and not prof.countries and not prof.platforms


def _kinds(events, profiles=None):
    from entraprint.baseline import ProfileStore
    cfg = Config(sources=False)
    (sess,) = sessionize(events, cfg)
    return {s.kind for s in fingerprint_agg(aggregate(sess, cfg), profiles or ProfileStore(), cfg).signals}


def test_auth_cycling_needs_different_methods_not_retries():
    new_ip = dict(ip="198.51.100.231")
    # a person mistyping: the same method three times, then success
    typos = [_signin(i, error_code=50126, **new_ip) for i in range(3)] + [_signin(10, **new_ip)]
    assert "auth_cycling" not in _kinds(typos)
    # an agent: ROPC refused, ActiveSync blocked, then a token redeemed
    agent = [_signin(0, error_code=50076, protocol="ropc", client="Mobile Apps and Desktop clients", **new_ip),
             _signin(3, error_code=53003, client="Exchange ActiveSync", **new_ip),
             _signin(9, client="Mobile Apps and Desktop clients", interactive=False, **new_ip)]
    assert "auth_cycling" in _kinds(agent)


def test_client_switch_on_new_ip_only():
    from entraprint.baseline import ProfileStore
    scripted = dict(user_agent="python-httpx/0.27.0", os="", browser="")
    events = [_signin(0, error_code=50076, **scripted), _signin(20)]  # then the fixture's Edge on Windows
    assert "client_switch" in _kinds(events)
    ps = ProfileStore()
    ps.identities["jane.citizen@contoso.com.au"].ips.add("203.0.113.45")  # an IP she always uses
    assert "client_switch" not in _kinds(events, ps)


# ---------------------------------------------------------------- end to end on the synthetic tenant

@pytest.fixture(scope="module")
def demo_data(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    base, live = generate(d)
    cfg = Config()
    state = build_baseline(to_aggs(sessionize(read_signins([base]), cfg), cfg, read_audits([base])), cfg)
    live_aggs = to_aggs(sessionize(read_signins([live]), cfg), cfg, read_audits([live]))
    return state, live_aggs, analyse_all(detect(live_aggs, state)), d


SPRAYED = {f"{u}@contoso.com.au" for u in ("olivia.smith", "noah.brown", "jack.taylor", "william.white",
                                           "oliver.anderson", "henry.chen", "lucas.lee", "thomas.robinson")}
PAYROLL = "sp:9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
RECON_HITS = {f"{u}@contoso.com.au" for u in ("charlotte.williams", "amelia.wilson", "ava.thompson", "leo.walker",
                                              "chloe.harris", "zoe.ryan")}
NOTETAKER = "sp:0d9c8b7a-6f5e-4d4c-a3b2-c1d0e9f8a7b6"
GUEST = "dan.kowalski@fabrikam-supplies.com"
OUTSIDE = RECON_HITS | {"probe:AS24940", NOTETAKER, "mia.martin@contoso.com.au", GUEST}
MONITOR = "sp:2b3c4d5e-6f70-4812-9a3b-4c5d6e7f8091"
CLIENT_ID_SPRAYED = {f"{u}@contoso.com.au" for u in (
    "ethan.wright", "harper.evans", "lachlan.roberts", "ella.green", "samuel.hall", "matilda.wood", "hugo.jackson",
    "evie.clarke", "archie.patel", "willow.khan", "harrison.lewis", "ivy.young", "xavier.mitchell", "lily.campbell")}
RUBY = "ruby.kelly@contoso.com.au"
SOURCES = {"probe:AS24940", "probe:AS20473", "probe:AS13335", "probe:AS63949"}
CA_ATTACKS = {"james.king@contoso.com.au", "sophie.davis@contoso.com.au", MONITOR}
# round 3
ACME = "sp:4e3d2c1b-0a9f-48e7-b6d5-c4b3a2918f7e"
DEPLOY = "sp:7a6b5c4d-3e2f-4109-8a7b-6c5d4e3f2a1b"
HR = "sp:5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d"
GHOST = "svc-sync-7f3a@contoso.com.au"
GRACE, COOPER = "grace.thomas@contoso.com.au", "cooper.scott@contoso.com.au"
RESIDENTIAL_SPRAYED = {f"{u}@contoso.com.au" for u in (
    "ethan.wright", "harper.evans", "lachlan.roberts", "ella.green", "samuel.hall", "matilda.wood", "hugo.jackson",
    "evie.clarke", "archie.patel", "willow.khan", "harrison.lewis", "ivy.young")}
ROUND3_ATTACKS = {GRACE, COOPER, GHOST, ACME, DEPLOY, HR, "probe:AS51167", "probe:AS62240"}
ROUND3_LOOKALIKES = {f"{u}@contoso.com.au" for u in ("sienna.baker", "max.murphy", "liam.jones")}
# from the detection catalogue
EMILY, JACOB, DESK = (f"{u}@contoso.com.au" for u in ("emily.ross", "jacob.ford", "chris.walsh"))
# Azure Key Vault scenarios (synth_kv.py): their sign-ins alone already look unusual (a new service
# principal, a hosting network, an unusual hour); their Key Vault sessions are in tests/test_keyvault.py
KV_ATTACKS = {"sp:e8f9a0b1-c2d3-4e45-f607-18293a4b5c6d",   # svc-report-export, granted access then used it
              "sp:d7e8f9a0-b1c2-4d34-e5f6-0718293a4b5c",   # svc-infra-automation, logging off and deletes
              "sp:93a4b5c6-d7e8-49f0-a1b2-c3d4e5f60718",   # svc-key-admin, signing
              "cloud.ops@contoso.com.au"}                  # granted the access policy svc-report-export used


# Azure Storage scenarios (synth_st.py): their sessions are checked in tests/test_storage.py
from entraprint.synth_st import ST_ATTACKS  # noqa: E402


def test_end_to_end_detects_planted_scenarios(demo_data):
    _, _, report, _ = demo_data
    by = {a["entity"]: a for a in report["anomalies"]}
    # AiTM token replay
    jane = by["jane.citizen@contoso.com.au"]
    kinds = {s["kind"] for s in jane["signals"]}
    assert "OUTLIER" in jane["types"] and jane["analysis"]["verdict"] == "likely_malicious"
    assert {"impossible_travel", "novel_country", "hosting_network", "scripted_client", "resource_burst"} <= kinds
    # password spray: one cluster of all eight identities
    assert SPRAYED <= set(by)
    assert all("CLUSTER" in by[u]["types"] for u in SPRAYED)
    assert set(by["olivia.smith@contoso.com.au"]["cluster"]["identities"]) == SPRAYED
    assert "T1110.003 Brute Force: Password Spraying" in by["olivia.smith@contoso.com.au"]["analysis"]["attack_techniques"]
    # service principal with a new secret from a new network (the afternoon session; the leaked-secret
    # scenario adds an earlier one, see test_round3_leaked_secrets)
    sp = max((a for a in report["anomalies"] if a["entity"] == PAYROLL), key=lambda a: a["start"])
    kinds = {s["kind"] for s in sp["signals"]}
    assert "OUTLIER" in sp["types"] and sp["analysis"]["verdict"] == "likely_malicious"
    assert {"novel_credential", "novel_resource", "novel_network"} <= kinds
    # autonomous agent on a residential proxy: caught by its behaviour, not its location
    isla = by["isla.johnson@contoso.com.au"]
    kinds = {s["kind"] for s in isla["signals"]}
    assert "OUTLIER" in isla["types"] and isla["analysis"]["verdict"] == "likely_malicious"
    assert {"auth_cycling", "client_switch"} <= kinds
    assert not kinds & {"novel_country", "impossible_travel", "hosting_network", "rare_network"}
    # traveller: flagged, but triaged below the attacks
    ben = by["ben.nguyen@contoso.com.au"]
    assert {s["kind"] for s in ben["signals"]} >= {"novel_country"}
    assert ben["analysis"]["risk_score"] < jane["analysis"]["risk_score"]
    # no false positives on ordinary sessions
    # (source sessions are checked in test_outside_baseline_noise_is_not_flagged)
    assert {e for e in by if not e.startswith("probe:")} <= SPRAYED | OUTSIDE | CA_ATTACKS | CLIENT_ID_SPRAYED | {
        "jane.citizen@contoso.com.au", "ben.nguyen@contoso.com.au", "isla.johnson@contoso.com.au", PAYROLL, RUBY} | (
        ROUND3_ATTACKS | ROUND3_LOOKALIKES | {EMILY} | KV_ATTACKS | ST_ATTACKS)


def test_attacks_from_outside_the_tenant(demo_data):
    _, _, report, _ = demo_data
    by = {a["entity"]: a for a in report["anomalies"]}
    assert OUTSIDE <= set(by)
    # an agent guessing account names: one probe session for the whole run, keyed on its network
    probe = by["probe:AS24940"]
    assert "OUTLIER" in probe["types"] and probe["analysis"]["verdict"] == "likely_malicious"
    assert {"user_enumeration", "hosting_network", "scripted_client"} <= {s["kind"] for s in probe["signals"]}
    assert probe["features"]["unknown_account_names"] == 34
    # the real accounts it found are tested from the same network: the same source session
    assert probe["features"]["accounts_tested"] == 6
    # ...and the real accounts it found form a cluster of their own
    assert all("CLUSTER" in by[u]["types"] for u in RECON_HITS)
    assert set(by["zoe.ryan@contoso.com.au"]["cluster"]["identities"]) == RECON_HITS
    # consent phishing: both halves flagged and linked to each other
    app, mia = by[NOTETAKER], by["mia.martin@contoso.com.au"]
    assert "external_app" in {s["kind"] for s in app["signals"]}
    assert "rare_app" in {s["kind"] for s in mia["signals"]}
    assert app["related"]["signed_in_to_this_app_first"] == ["mia.martin@contoso.com.au"]
    assert mia["related"]["app_sessions"] == [app["session_id"]]
    # compromised supplier: the guest is profiled like a member
    guest = by[GUEST]
    assert guest["features"]["guest_home"] and guest["analysis"]["verdict"] == "likely_malicious"
    assert {"novel_country", "hosting_network", "scripted_client"} <= {s["kind"] for s in guest["signals"]}


def test_outside_baseline_noise_is_not_flagged(demo_data):
    """Typos in user names, the sanctioned third-party app and the guest's normal days."""
    _, live, report, _ = demo_data
    ents = {a["entity"] for a in report["anomalies"]}
    # flagged source sessions hold attack traffic only: the made-up names of the enumeration run and
    # the accounts the attacks tried (never a user's own typo from the office)
    aggs = {a.session_id: a for a in live}
    attacked = SPRAYED | RECON_HITS | CLIENT_ID_SPRAYED | CA_ATTACKS | RESIDENTIAL_SPRAYED | {
        "isla.johnson@contoso.com.au", "svc-monitoring", "svc-payroll-sync", "svc-github-deploy", GHOST}
    for an in report["anomalies"]:
        if an["entity"].startswith("probe:"):
            # attackers' residential proxies share ISPs with staff, so a source session can also hold a
            # user's typo; but none is flagged for typos alone
            outcomes = aggs[an["session_id"]].outcomes
            assert {t for t, v in outcomes.items() if v != "unknown"} & attacked, an["entity"]
    # Acme Meeting Rooms, the sanctioned third-party app: only the session with its leaked secret
    acme = [a for a in report["anomalies"] if a["entity"] == ACME]
    assert len(acme) == 1 and "Contabo" in json.dumps(acme[0]["signals"])
    guest = [a for a in report["anomalies"] if a["entity"] == GUEST]
    assert len(guest) == 1  # only the night session, not the consultant's working day


def test_unknown_account_names_are_keyed_on_the_network():
    rec = json.loads(USER_FIX.read_text())["records"][0]
    rec["properties"].update(autonomousSystemNumber=24940, userId="", status={"errorCode": 50034})
    s = record_to_signin(rec)
    assert s.kind == "probe" and s.entity == "probe:AS24940" and s.target == "jane.citizen@contoso.com.au"


def test_rare_and_external_apps_wait_for_an_established_baseline():
    from entraprint.baseline import ProfileStore
    ps = ProfileStore()
    assert not ps.established(1e9, 3)
    ps.window_start = 1e9 - 4 * 86400
    assert ps.established(1e9, 3)


def test_quiet_agent_without_legacy_or_ropc_is_still_caught(demo_data):
    """The agent only tries a normal browser sign-in (MFA stops it), then redeems the stolen token
    with a spoofed browser user agent. No legacy auth, no ROPC, no new country, no hosting network:
    before client_switch and the httpx user-agent fix, this session was not flagged at all."""
    state, _, _, d = demo_data
    lines = []
    for line in (d / "live.jsonl").read_text().splitlines():
        body = json.loads(line)
        recs = []
        for r in body["records"]:
            p = r.get("properties") or {}   # a storage malware scanning result has none
            if p.get("ipAddress") == "198.51.100.231":
                if p["clientAppUsed"] == "Exchange ActiveSync":
                    continue
                if p["authenticationProtocol"] == "ropc":
                    p["authenticationProtocol"], p["clientAppUsed"] = "none", "Browser"
            recs.append(r)
        body["records"] = recs
        lines.append(json.dumps(body))
    quiet = d / "live_quiet.jsonl"
    quiet.write_text("\n".join(lines) + "\n")
    cfg = state.cfg
    report = analyse_all(detect(to_aggs(sessionize(read_signins([quiet]), cfg), cfg), state))
    (isla,) = [a for a in report["anomalies"] if a["entity"] == "isla.johnson@contoso.com.au"]
    assert "client_switch" in {s["kind"] for s in isla["signals"]}
    assert isla["analysis"]["verdict"] == "likely_malicious"


def test_supplied_events_are_normal_for_the_demo_tenant(demo_data):
    state, _, _, _ = demo_data
    cfg = state.cfg
    aggs = to_aggs(sessionize(read_signins([USER_FIX, SP_FIX]), cfg), cfg)
    assert len(aggs) == 2
    assert detect(aggs, state)["anomalies"] == []


def test_cluster_needs_no_near_exact_baseline_match(demo_data):
    state, live, report, _ = demo_data
    bots = [a for a in report["anomalies"] if "CLUSTER" in a["types"]]
    assert len(bots) == 28 and all(a["nn_score"] < state.cfg.cluster_max_nn for a in bots)
    cfg = state.cfg
    try:
        state.cfg = replace(cfg, cluster_max_nn=min(a["nn_score"] for a in bots) - 0.01)
        assert not [a for a in detect(live, state)["anomalies"] if "CLUSTER" in a["types"]]
    finally:
        state.cfg = cfg


def test_tune_suggests_sane_thresholds(demo_data):
    state, _, _, _ = demo_data
    t = tune(state)
    assert 0.8 < t["suggested_outlier_threshold"] < 1
    assert t["suggested_cluster_threshold"] is None
    assert t["cross_identity_nn"]


def test_aggregate_round_trip_gives_identical_fingerprints(demo_data):
    state, live, _, _ = demo_data
    for a in live[:20]:
        b = SessionAgg.from_dict(json.loads(json.dumps(a.to_dict())))
        fa, fb = fingerprint_agg(a, state.profiles, state.cfg), fingerprint_agg(b, state.profiles, state.cfg)
        assert fa.text == fb.text and fa.tokens == fb.tokens


def test_state_save_load(demo_data, tmp_path):
    from entraprint.engine import State
    state, live, report, _ = demo_data
    state.save(tmp_path / "st")
    again = detect(live, State.load(tmp_path / "st"))
    assert [a["session_id"] for a in again["anomalies"]] == [a["session_id"] for a in
                                                             detect(live, state)["anomalies"]]


def test_cypher_export(demo_data):
    _, live, _, _ = demo_data
    cy = to_cypher(live[:3])
    assert "MERGE (i:Identity" in cy and ":SIGNED_IN" in cy and "MERGE (p:IP" in cy


def test_cli_end_to_end(demo_data, tmp_path, capsys):
    _, _, _, d = demo_data
    st = tmp_path / "state"
    assert main(["baseline", str(d / "baseline.jsonl"), "--state", str(st)]) == 0
    rep = tmp_path / "r.json"
    assert main(["detect", str(d / "live.jsonl"), "--state", str(st), "--report", str(rep)]) == 2
    report = json.loads(rep.read_text())
    # 71, the CISA ARTEX scenario's two sessions, 8 Key Vault sessions and 11 Azure Storage sessions
    assert len(report["anomalies"]) == 92
    out = tmp_path / "aggs.json"
    assert main(["export", str(d / "live.jsonl"), "--out", str(out)]) == 0
    capsys.readouterr()
    assert main(["detect", str(out), "--state", str(st)]) == 2  # aggregates are accepted too
    text = capsys.readouterr().out  # ... and the run says what they cannot give
    assert "--- Top threat IPs ---\nNot available: no sign-in records" in text and "run detect on the raw logs" in text
    assert "only the audit events joined to sessions" in text
    assert main(["show", str(SP_FIX), "--state", str(st), "--entity", "svc-payroll-sync"]) == 0
    assert "Service principal svc-payroll-sync" in capsys.readouterr().out


# ---------------------------------------------------------------- Event Hub sink

def test_jsonl_sink_writes_hourly_files_and_skips_other_categories(tmp_path):
    sink = JsonlSink(tmp_path / "out")
    user = json.loads(USER_FIX.read_text())
    sp = json.loads(SP_FIX.read_text())
    audit = {"records": [{"category": "ProvisioningLogs", "time": "2026-12-15T07:00:00Z", "properties": {}}]}
    kept = sink.write_bodies([json.dumps(user).encode(), json.dumps(sp), json.dumps(audit), b"not json"])
    assert kept == 2
    assert sink.stats["SignInLogs"] == 1 and sink.stats["ServicePrincipalSignInLogs"] == 1
    assert sink.stats["skipped_records"] == 1 and sink.stats["bad_messages"] == 1
    files = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert files == ["signins-20261215T06.jsonl", "signins-20261215T07.jsonl"]
    # the CLI reads a consume directory directly
    from entraprint.cli import _load_aggs
    aggs = _load_aggs([str(tmp_path / "out")], Config())
    assert {a.entity for a in aggs} == {"jane.citizen@contoso.com.au", PAYROLL}


def test_consume_writes_before_checkpointing(tmp_path):
    from entraprint.eventhub import consume

    class Event:
        def __init__(self, body):
            self.body_text = body

        def body_as_str(self, encoding="utf-8"):
            return self.body_text

    class Ctx:
        partition_id = "0"

        def __init__(self, out):
            self.out, self.checkpoints = out, []

        def update_checkpoint(self, event):
            # by the time a checkpoint is taken, the batch is on disk
            assert list(self.out.glob("*.jsonl"))
            self.checkpoints.append(event)

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def receive_batch(self, on_event_batch, on_error, starting_position, **kw):
            assert starting_position == "-1"
            self.ctx = Ctx(tmp_path / "out")
            on_event_batch(self.ctx, [])  # max_wait_time elapsed with nothing to read
            on_event_batch(self.ctx, [Event(USER_FIX.read_text()), Event(SP_FIX.read_text())])

    client = FakeClient()
    stats = consume(client, JsonlSink(tmp_path / "out"), starting_position="earliest", log=lambda *_: None)
    assert stats["SignInLogs"] == 1 and stats["ServicePrincipalSignInLogs"] == 1
    assert len(client.ctx.checkpoints) == 1
    assert len(list(read_signins(sorted((tmp_path / "out").glob("*.jsonl"))))) == 2


# ---------------------------------------------------------------- Conditional Access

def test_parse_conditional_access_fields():
    rec = json.loads((FIX / "SignInLogs.json").read_text())
    rec = rec["records"][0] if "records" in rec else rec
    p = rec["properties"]
    p["appliedConditionalAccessPolicies"] = [
        {"displayName": "Require compliant device", "result": "failure"},
        {"displayName": "Block outside AU (report-only)", "result": "reportOnlyFailure"},
        {"displayName": "MFA everywhere (report-only)", "result": "reportOnlyInterrupted"},
        {"displayName": "Other", "result": "reportOnlySuccess"}]
    p["networkLocationDetails"] = [{"networkType": "trustedNamedLocation", "networkNames": ["HQ"]}]
    s = record_to_signin(rec)
    assert s.ca_failed == ("Require compliant device",)
    assert s.ca_report_only == ("Block outside AU (report-only)", "MFA everywhere (report-only)")
    assert s.trusted_location == "HQ"


def test_conditional_access_attacks(demo_data):
    _, _, report, _ = demo_data
    by = {a["entity"]: a for a in report["anomalies"]}
    assert CA_ATTACKS <= set(by)
    # gap hunting: refused as Windows and macOS, in as Linux through Company Portal
    james = by["james.king@contoso.com.au"]
    kinds = {s["kind"] for s in james["signals"]}
    assert "OUTLIER" in james["types"] and james["analysis"]["verdict"] == "likely_malicious"
    assert {"ca_failure", "ca_evasion", "ca_gap_client", "ca_not_applied"} <= kinds
    assert any("Company Portal" in s["text"] and "Linux" in s["text"] for s in james["signals"]
               if s["kind"] == "ca_evasion")
    # MFA skipped from a trusted location the user never used
    sophie = by["sophie.davis@contoso.com.au"]
    assert {"trusted_location_mfa_skip", "ca_not_applied", "ca_report_only"} <= {s["kind"] for s in sophie["signals"]}
    # leaked workload secret: blocked by CA for workload identities, then in from an allowed Azure IP
    mon = by[MONITOR]
    kinds = {s["kind"] for s in mon["signals"]}
    assert {"ca_failure", "ca_evasion", "novel_resource"} <= kinds
    assert mon["analysis"]["verdict"] == "likely_malicious"
    assert any("CA-W01" in s["text"] for s in mon["signals"] if s["kind"] == "ca_failure")
    # the agent of the earlier scenario also got past a CA refusal (legacy auth blocked, refresh token in)
    assert "ca_evasion" in {s["kind"] for s in by["isla.johnson@contoso.com.au"]["signals"]}
    # a report-only location policy on the traveller restates his new country: he stays "suspicious"
    ben = by["ben.nguyen@contoso.com.au"]
    assert "ca_report_only" in {s["kind"] for s in ben["signals"]}
    assert ben["analysis"]["verdict"] == "suspicious"


def test_ca_signals_quiet_on_baseline_users(demo_data):
    """Branch-office users skip MFA there every week: that is their history, not an anomaly."""
    _, live_aggs, report, _ = demo_data
    flagged = {a["entity"] for a in report["anomalies"]}
    ca_kinds = {"ca_evasion", "ca_probing", "ca_not_applied", "ca_gap_client", "trusted_location_mfa_skip"}
    for a in report["anomalies"]:
        if a["entity"] not in CA_ATTACKS | {"isla.johnson@contoso.com.au", RUBY, GHOST} and not a["entity"].startswith("probe:"):
            assert not ca_kinds & {s["kind"] for s in a["signals"]}, a["entity"]


# ---------------------------------------------------------------- from the research report

def test_parse_lineage_policy_and_agent_fields():
    rec = json.loads(USER_FIX.read_text())["records"][0]
    p = rec["properties"]
    p.update(sessionId="s-1", uniqueTokenIdentifier="tok", originalTransferMethod="deviceCodeFlow",
             agent={"agentType": "agentIdUser"})
    p["appliedConditionalAccessPolicies"] = [
        {"displayName": "MFA all", "enforcedGrantControls": ["Mfa"], "result": "notApplied"},
        {"displayName": "MFA strength", "enforcedGrantControls": ["AuthenticationStrength"],
         "result": "notAppliedAllAppsExclusion"},
        {"displayName": "Block legacy", "enforcedGrantControls": ["Block"], "result": "notApplied"},
        {"displayName": "MFA admins", "enforcedGrantControls": ["Mfa"], "result": "success"}]
    s = record_to_signin(rec)
    assert (s.sid, s.token_id, s.transfer, s.agent_type) == ("s-1", "tok", "deviceCodeFlow", "agentIdUser")
    assert s.mfa_skipped == ("MFA all", "MFA strength")


def test_validation_outcomes():
    rec = json.loads(USER_FIX.read_text())["records"][0]
    def outcome(code, protocol="none"):
        r = json.loads(json.dumps(rec))
        r["properties"].update(status={"errorCode": code}, authenticationProtocol=protocol)
        return record_to_signin(r).validation
    assert outcome(50126) == "wrong" and outcome(53003) == "correct" and outcome(700016) == "correct"
    assert outcome(50076) == "" and outcome(50076, "ropc") == "correct"  # people hit 50076 every day
    assert outcome(0) == ""


def test_scripted_and_tool_user_agents():
    assert ua_family("artex-enrich/1.2.0") == "artex-enrich" and ua_family("norma/0.3") == "norma"
    assert ua_family("node") == "node"
    # Entra's browser field says Chrome for HeadlessChrome: the user agent wins
    headless = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0"
    assert ua_family(headless, "Chrome 131.0.0") == "headlesschrome"
    tf = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Teams/1.3.00.30866 "
          "Chrome/80.0.3987.165 Electron/8.5.1 Safari/537.36")
    assert ua_family(tf) == "teamfiltration"
    assert ua_family("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Teams/24295.605.3225.8804") == "Teams"


def test_parse_audit_record():
    rec = {"category": "AuditLogs", "time": "2026-12-14T23:15:00Z", "operationName": "Consent to application",
           "properties": {"id": "Directory_1", "activityDisplayName": "Consent to application",
                          "activityDateTime": "2026-12-14T23:15:00.1234567+00:00", "result": "success",
                          "initiatedBy": {"user": {"userPrincipalName": "Mia.Martin@contoso.com.au",
                                                   "ipAddress": "203.0.113.45"}},
                          "targetResources": [{"displayName": "MeetingMind AI Notetaker"}]}}
    a = record_to_audit(rec)
    assert (a.actor, a.activity, a.targets, a.ip) == ("mia.martin@contoso.com.au", "Consent to application",
                                                       ("MeetingMind AI Notetaker",), "203.0.113.45")
    assert record_to_audit({"category": "SignInLogs", "properties": {}}) is None


def test_thin_spray_is_one_source_session(demo_data):
    """One attempt per account, each with a random client id: invisible per account."""
    _, _, report, _ = demo_data
    by = {a["entity"]: a for a in report["anomalies"]}
    src = by["probe:AS13335"]
    kinds = {s["kind"] for s in src["signals"]}
    assert {"credential_validation", "client_id_spoofing", "hosting_network", "scripted_client"} <= kinds
    assert src["features"]["accounts_tested"] == 14 and src["features"]["passwords_confirmed"] == 2
    assert src["analysis"]["verdict"] == "likely_malicious"
    assert any("reset those passwords" in x for x in src["analysis"]["recommended_actions"])
    # the classic spray's source session finds the one right password (50076 via ROPC)
    assert by["probe:AS20473"]["features"]["passwords_confirmed"] == 1
    # the enumeration run: made-up names and real accounts, at machine speed
    assert "machine_tempo" in {s["kind"] for s in by["probe:AS24940"]["signals"]}


def test_device_code_phishing_to_prt(demo_data):
    _, _, report, _ = demo_data
    ruby = next(a for a in report["anomalies"] if a["entity"] == RUBY)
    kinds = {s["kind"] for s in ruby["signals"]}
    assert {"risky_protocol", "device_code_lineage", "device_registration", "new_device_prt", "ca_gap_client",
            "session_multi_network", "risky_change"} <= kinds
    assert ruby["analysis"]["verdict"] == "likely_malicious"
    assert "T1098.005 Account Manipulation: Device Registration" in ruby["analysis"]["attack_techniques"]


def test_stolen_sessions_seen_from_two_networks(demo_data):
    _, _, report, _ = demo_data
    by = {a["entity"]: a for a in report["anomalies"]}
    for u in ("jane.citizen", "isla.johnson", "james.king"):
        assert "session_multi_network" in {s["kind"] for s in by[f"{u}@contoso.com.au"]["signals"]}, u


def test_audit_changes_join_the_session_that_made_them(demo_data):
    state, live, report, _ = demo_data
    by = {a["entity"]: a for a in report["anomalies"]}
    change = lambda e: next(s for s in by[e]["signals"] if s["kind"] == "risky_change")
    assert "svc-payroll-sync" in change("jane.citizen@contoso.com.au")["text"]
    assert "Consent to application" in change("mia.martin@contoso.com.au")["text"]
    assert "Register device" in change(RUBY)["text"]
    # consent phishing is no longer only "suspicious": the consent itself is in the evidence
    assert by["mia.martin@contoso.com.au"]["analysis"]["verdict"] == "likely_malicious"
    # admins' routine changes, learned in the baseline, are not flagged (liam and max are flagged for
    # other things in round 3, never for a change; grace's attacker deletes users)
    admins = {f"{u}@contoso.com.au" for u in ("liam.jones", "max.murphy")} | {DESK}
    assert not any(s["kind"] == "risky_change" for a in report["anomalies"] if a["entity"] in admins
                   for s in a["signals"])
    assert all(state.profiles.get(a).audits for a in admins)  # their changes are in the baseline
    assert DESK not in set(by)


AUDIT_FIX = FIX / "AuditLogs.json"


def test_parse_audit_fixture():
    """The supplied AuditLogs sample: displayName is null, the group's name is only in modifiedProperties."""
    (a,) = read_audits([AUDIT_FIX])
    assert a.activity == "Add member to group" and a.actor == "it.admin@contoso.com.au"
    assert a.ip == "203.0.113.45" and a.result == "success" and a.user_agent.startswith("Mozilla/5.0")
    assert a.targets == ("jane.citizen@contoso.com.au", "group SG-Finance-Users")
    assert not list(read_signins([AUDIT_FIX]))  # never mistaken for a sign-in


def test_audit_fixture_through_sink_and_join(tmp_path):
    sink = JsonlSink(tmp_path / "out")
    assert sink.write_bodies([AUDIT_FIX.read_bytes()]) == 1 and sink.stats["AuditLogs"] == 1
    # the admin signed in from the office a few minutes before making the change
    rec = json.loads(USER_FIX.read_text())["records"][0]
    p = rec["properties"]
    p.update(userPrincipalName="it.admin@contoso.com.au", createdDateTime="2026-12-15T06:55:00Z")
    rec["time"] = "2026-12-15T06:55:00Z"
    cfg = Config()
    aggs = to_aggs(sessionize([record_to_signin(rec)], cfg), cfg, read_audits([AUDIT_FIX]))
    (agg,) = [a for a in aggs if a.entity == "it.admin@contoso.com.au"]
    assert [x["activity"] for x in agg.audits] == ["Add member to group"]
    from entraprint.baseline import ProfileStore
    fp = fingerprint_agg(agg, ProfileStore(), cfg)  # an identity with no history of group changes
    change = next(s for s in fp.signals if s.kind == "risky_change")
    assert change.severity == 1 and "SG-Finance-Users" in change.text


# ---------------------------------------------------------------- round 3: more scenarios


def _flagged(report, entity):
    return [a for a in report["anomalies"] if a["entity"] == entity]


def _sig_kinds(a):
    return {s["kind"] for s in a["signals"]}


def test_round3_consentfix_stolen_cli_token(demo_data):
    """ConsentFix: Grace pastes an Azure CLI auth code into a phishing page; it is redeemed from AWS."""
    _, _, report, _ = demo_data
    (g,) = _flagged(report, GRACE)
    assert g["analysis"]["verdict"] == "likely_malicious"
    assert {"session_multi_network", "dev_tool_client", "hosting_network", "scripted_client"} <= _sig_kinds(g)


def test_round3_leaked_secrets(demo_data):
    """Secrets scraped from a repo: three wrong ones (7000215) and the vendor app's, which works."""
    _, live, report, _ = demo_data
    probe = _flagged(report, "probe:AS51167")[0]
    assert "credential_validation" in _sig_kinds(probe)
    assert live_targets(live, probe) == {"svc-payroll-sync", "svc-monitoring", "svc-github-deploy"}
    assert _flagged(report, ACME)[0]["analysis"]["verdict"] == "likely_malicious"
    assert all(_flagged(report, sp) for sp in (PAYROLL, DEPLOY))  # the failed attempts, on each app


def live_targets(live, anomaly):
    return {t for a in live if a.session_id == anomaly["session_id"] for t in a.outcomes}


def test_round3_disposable_user(demo_data):
    """AntiFox: a stolen workload identity creates a user, which signs in by ROPC from the same VPS."""
    _, _, report, _ = demo_data
    hr, ghost = _flagged(report, HR)[0], _flagged(report, GHOST)[0]
    change = next(s for s in hr["signals"] if s["kind"] == "risky_change")
    assert "Add user" in change["text"] and "svc-sync-7f3a" in change["text"]
    assert {"ca_evasion", "risky_protocol", "hosting_network", "new_identity"} <= _sig_kinds(ghost)
    assert ghost["analysis"]["verdict"] == "likely_malicious"


def test_round3_quiet_session_replay(demo_data):
    """Cooper's session cookie replayed from a residential proxy in his own country: only the
    session id ties it together, so it is flagged as suspicious, not more."""
    _, _, report, _ = demo_data
    (c,) = _flagged(report, COOPER)
    assert "session_multi_network" in _sig_kinds(c)
    assert c["analysis"]["verdict"] in ("suspicious", "likely_malicious")


def test_round3_residential_spray_is_caught_across_sources(demo_data):
    """One wrong password per account, each from a different residential ISP: no single source
    looks like anything, but together they are a distributed spray."""
    _, live, report, _ = demo_data
    flagged = {a["session_id"]: a for a in report["anomalies"]}
    sources = [a for a in live if a.entity.startswith("probe:") and set(a.outcomes) & RESIDENTIAL_SPRAYED]
    marked = [a for a in sources if a.spray]
    assert len(marked) >= 10
    for a in marked:
        an = flagged[a.session_id]
        assert "distributed_spray" in _sig_kinds(an) and an["analysis"]["verdict"] != "benign"
    # sources that are a user's own typo (followed by their success from that network) are never marked
    assert not [a for a in live if a.spray and not set(a.outcomes) <= RESIDENTIAL_SPRAYED]


def test_mark_spray_needs_many_networks():
    from entraprint.aggregate import SessionAgg, mark_spray
    cfg = Config()
    def probe(i, who, outcome="wrong"):
        return SessionAgg(f"p{i}", f"probe:AS{1000 + i}", "", "probe", 3600.0 * i, 3600.0 * i, 1, 0,
                          outcomes={who: outcome})
    few = [probe(i, f"u{i}") for i in range(cfg.spray_sources - 1)]
    mark_spray(few, cfg)
    assert not any(a.spray for a in few)
    many = [probe(i, f"u{i}") for i in range(cfg.spray_sources)]
    # u0 then signs in from AS1000: that source was a typo
    user = SessionAgg("s", "u0", "", "user", 0.0, 60.0, 2, 0, ok_asns=[1000])
    mark_spray(many + [user], cfg)
    assert not any(a.spray for a in many)  # u0's was a typo: one stray source too few
    more = [probe(i, f"u{i}") for i in range(cfg.spray_sources + 1)]
    mark_spray(more + [user], cfg)
    assert not more[0].spray and all(a.spray["sources"] == cfg.spray_sources for a in more[1:])


def test_round3_benign_lookalikes_stay_below_likely(demo_data):
    """A new laptop, an admin's first Azure CLI sign-in and a café Wi-Fi hop are flagged for review
    at most, never as likely malicious."""
    _, _, report, _ = demo_data
    for e in ROUND3_LOOKALIKES:
        for a in _flagged(report, e):
            assert a["analysis"]["verdict"] != "likely_malicious", (e, _sig_kinds(a))
    sienna = _flagged(report, "sienna.baker@contoso.com.au")
    assert not sienna or not {"device_registration", "new_device_prt"} & _sig_kinds(sienna[0])


# ---------------------------------------------------------------- the Entra ID detection catalogue

from entraprint.catalogue import (COVERAGE, TITLES, audit_findings, audit_rule, coverage_markdown,  # noqa: E402
                                  target_keys)


def test_catalogue_maps_all_120_scenarios():
    assert len(TITLES) == 120 and set(COVERAGE) == set(TITLES)
    assert all(st in ("yes", "partial", "no") and how for st, how in COVERAGE.values())
    doc = Path(__file__).parent.parent / "docs" / "CATALOGUE.md"
    assert doc.read_text(encoding="utf-8") == coverage_markdown()  # regenerate: entraprint catalogue --out


def test_audit_rules_longest_prefix_wins():
    assert audit_rule("Add service principal credentials")[1] == ("AUD-037", "AUD-038")
    assert audit_rule("Add service principal")[1] == ("AUD-036",)
    assert audit_rule("Add member to role completed (PIM activation)")[1] == ("AUD-056",)
    assert audit_rule("Sign-in activity") is None


def _ca(**kw):
    p = {"displayName": "CA001", "state": "enabled",
         "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": []}, "signInRiskLevels": ["high", "medium"]},
         "grantControls": {"operator": "OR", "builtInControls": ["mfa", "compliantDevice"]}}
    for k, v in kw.items():
        p[k] = v
    return p


def _ca_change(old, new):
    return audit_findings("Update conditional access policy", [{"type": "Policy", "displayName": "CA001",
        "modifiedProperties": [{"displayName": "ConditionalAccessPolicy",
                                "oldValue": json.dumps(old), "newValue": json.dumps(new)}]}])


def test_conditional_access_weakening_from_modified_properties():
    ids = lambda f: {i for x in f for i in x["ids"]}
    assert ids(_ca_change(_ca(), _ca(state="enabledForReportingButNotEnforced"))) == {"AUD-025"}
    assert ids(_ca_change(_ca(), _ca(state="disabled"))) == {"AUD-024"}
    assert ids(_ca_change(_ca(), _ca(grantControls={"operator": "OR", "builtInControls": ["compliantDevice"]}))) \
        == {"AUD-030"}
    assert ids(_ca_change(_ca(), _ca(grantControls={"operator": "OR", "builtInControls": ["mfa"]}))) == {"AUD-031"}
    excl = _ca(conditions={"users": {"includeUsers": ["All"], "excludeUsers": ["u1"]},
                           "signInRiskLevels": ["high"]})
    assert ids(_ca_change(_ca(), excl)) == {"AUD-026", "AUD-033"}
    # tightening is not a finding: an include added, MFA added
    tighter = _ca(grantControls={"operator": "AND", "builtInControls": ["mfa", "compliantDevice"]})
    assert _ca_change(_ca(), tighter) == []
    assert _ca_change(_ca(state="disabled"), _ca()) == []


def test_other_modified_property_findings():
    def one(activity, typ, name, key, old, new):
        return audit_findings(activity, [{"type": typ, "displayName": name, "modifiedProperties": [
            {"displayName": key, "oldValue": old, "newValue": new}]}])
    assert one("Update user", "User", "dan", "UserType", '["Guest"]', '["Member"]')[0]["ids"] == ("AUD-004",)
    assert one("Update user", "User", "dan", "AccountEnabled", "[false]", "[true]")[0]["ids"] == ("AUD-005",)
    assert one("Update application", "Application", "app", "AvailableToOtherTenants", "[false]", "[true]")[0][
        "ids"] == ("AUD-044",)
    f = one("Update application", "Application", "app", "AppAddress",
            '[{"Address": "https://app.contoso.com/cb"}]',
            '[{"Address": "https://app.contoso.com/cb"}, {"Address": "https://evil.example/cb"}]')
    assert f[0]["ids"] == ("AUD-042",) and "evil.example" in f[0]["text"]
    assert one("Consent to application", "ServicePrincipal", "app", "ConsentContext.IsAdminConsent", '"False"',
               '"True"')[0]["ids"] == ("AUD-046",)
    assert one("Update user", "User", "dan", "AccountEnabled", "[true]", "[false]") == []  # disabling is fine


def test_audit_fixture_has_link_keys_but_no_findings():
    (ev,) = read_audits([AUDIT_FIX])
    assert ev.findings == () and "jane.citizen@contoso.com.au" in ev.target_keys
    assert target_keys([{"type": "ServicePrincipal", "id": "x", "displayName": "App"}]) == ("sp:x", "app:app")


def test_catalogue_scenarios_in_the_demo(demo_data):
    _, _, report, _ = demo_data
    def sig(entity, kind, pick=min):
        a = pick((a for a in report["anomalies"] if a["entity"] == entity), key=lambda a: a["start"])
        return next((s for s in a["signals"] if s["kind"] == kind), None)
    # Jane's replayed session takes her out of the MFA policy (AUD-026, COR-007)
    w = sig("jane.citizen@contoso.com.au", "config_weakening")
    assert w and "excluded" in w["text"] and "AUD-026" in w["catalogue"]
    # Grace's attacker deletes six accounts (AUD-007)
    b = sig(GRACE, "bulk_change")
    assert b and "6 accounts" in b["text"] and "AUD-007" in b["catalogue"]
    # the disposable account: created then used (COR-003), retried once disabled (SIN-008)
    assert "COR-003" in sig(GHOST, "changed_then_used")["catalogue"]
    assert "SIN-008" in sig(GHOST, "disabled_account")["catalogue"]
    # the secret Jane's attacker added is used by svc-payroll-sync (COR-012 / SPI-009)
    c = sig(PAYROLL, "changed_then_used", max)
    assert c and "Jane Citizen" in c["text"] and "COR-012" in c["catalogue"]
    # vishing the help desk: reset + Temporary Access Pass, then a VPN sign-in (COR-002)
    e = [a for a in report["anomalies"] if a["entity"] == EMILY]
    assert e and e[0]["analysis"]["verdict"] == "likely_malicious"
    assert "COR-002" in sig(EMILY, "changed_then_used")["catalogue"] and "COR-002" in e[0]["analysis"]["catalogue"]
    # ...while the same reset for Jacob, who signs in from where he works, and the help desk's own
    # routine resets, are not flagged
    flagged = {a["entity"] for a in report["anomalies"]}
    assert JACOB not in flagged and DESK not in flagged


def test_watch_lists_and_history_rules():
    from entraprint.baseline import IdentityProfile, ProfileStore
    (s,) = list(read_signins([USER_FIX]))
    agg = aggregate(sessionize([s], Config(sources=False))[0], Config())
    cfg = Config(break_glass=["jane.citizen@contoso.com.au"], threat_ips=["203.0.113.0/24"])
    kinds = {x.kind for x in fingerprint_agg(agg, ProfileStore(), cfg).signals}
    assert {"break_glass_use", "threat_intel_ip"} <= kinds
    store = ProfileStore()
    store.identities[agg.entity] = IdentityProfile(sessions=5, last_seen=agg.start - 45 * 86400)
    assert "dormant_identity" in {x.kind for x in fingerprint_agg(agg, store, Config()).signals}
    (sp,) = list(read_signins([SP_FIX]))
    spagg = aggregate(sessionize([sp], Config(sources=False))[0], Config())
    spagg.events = 400
    store.identities[spagg.entity] = IdentityProfile(sessions=9, max_events=20, last_seen=spagg.start - 3600)
    assert "volume_spike" in {x.kind for x in fingerprint_agg(spagg, store, Config()).signals}


def test_typo_only_sources_are_dropped():
    from entraprint.aggregate import SessionAgg, drop_typos
    probe = SessionAgg("p", "probe:AS1221", "", "probe", 0.0, 1.0, 1, 0, outcomes={"u": "wrong"})
    user = SessionAgg("s", "u", "", "user", 0.0, 60.0, 2, 0, ok_asns=[1221])
    assert drop_typos([probe, user], Config()) == [user]
    other = SessionAgg("p2", "probe:AS9", "", "probe", 0.0, 1.0, 1, 0, outcomes={"u": "wrong"})
    assert other in drop_typos([other, user], Config())


# ---------------------------------------------------------------- Splunk searches (entraprint spl)

from entraprint.spl import build as build_spl, markdown as spl_markdown  # noqa: E402


def _spl_balanced(spl: str) -> str | None:
    """Quotes, parentheses and brackets outside string literals balance; ``` comments close."""
    if spl.count("```") % 2:
        return "unclosed ``` comment"
    code = "".join(part for i, part in enumerate(spl.split("```")) if i % 2 == 0)
    depth = {"(": 0, "[": 0}
    close = {")": "(", "]": "["}
    q, i = None, 0
    while i < len(code):
        c = code[i]
        if q:
            if c == "\\":
                i += 2
                continue
            if c == q:
                q = None
        elif c in "\"'":
            q = c
        elif c in depth:
            depth[c] += 1
        elif c in close:
            depth[close[c]] -= 1
            if depth[close[c]] < 0:
                return f"unbalanced {c} at {i}"
        i += 1
    if q:
        return f"unclosed {q}"
    return None if not any(depth.values()) else f"unbalanced {depth}"


def _record_paths(o, pre=""):
    out = set()
    if isinstance(o, dict):
        for k, v in o.items():
            out |= _record_paths(v, f"{pre}.{k}" if pre else k)
    elif isinstance(o, list):
        out.add(pre + "{}")
        for v in o:
            out |= _record_paths(v, pre + "{}")
    else:
        out.add(pre)
    return out


# Activity Log request-body keys the Key Vault searches read (spl_kv.body_rex: by key name, any letter
# case): the keys parser._activity_details reads (lower case), so the searches and the engine read the
# same [unverified] request bodies.
KV_BODY_KEYS = {"principalid", "roledefinitionid", "objectid", "enablerbacauthorization", "publicnetworkaccess",
                "defaultaction", "iprules", "value", "bypass", "enablesoftdelete", "enablepurgeprotection",
                "softdeleteretentionindays", "logs", "category", "categorygroup", "enabled"}
_BODY_KEY_RE = re.compile(r'\\"\(?(?:\?:)?([A-Za-z|]+)\)?\\"\\s\*:')


def _kv_body_keys(spl: str) -> set[str]:
    """Body keys a search reads: the rex on body, rules_raw and logs_raw, and the match() on logs."""
    out = set()
    for line in spl.splitlines():
        if re.search(r"rex field=(body|rules_raw|logs_raw)|match\(logs,", line):
            for m in _BODY_KEY_RE.finditer(line):
                out |= {k.lower() for k in m.group(1).split("|")}
    return out


def test_kv_body_paths_are_the_parsers():
    import inspect

    from entraprint import parser
    src = inspect.getsource(parser._activity_details)
    for k in KV_BODY_KEYS:
        assert f'"{k}"' in src, k
    read = set().union(*(_kv_body_keys(d.spl) for d in build_spl() if d.id.startswith("KV-")))
    assert read and read <= KV_BODY_KEYS, read - KV_BODY_KEYS
    assert "spath input=body" not in "".join(d.spl for d in build_spl())   # case-sensitive: not used on bodies


def test_spl_covers_the_catalogue_and_is_well_formed(demo_data):
    _, _, _, d = demo_data
    known = set()
    for f in (USER_FIX, SP_FIX, AUDIT_FIX):
        for r in json.loads(f.read_text())["records"]:
            known |= _record_paths(r)
    for f in (d / "baseline.jsonl", d / "live.jsonl"):
        for line in f.read_text().splitlines():
            for r in json.loads(line)["records"]:
                known |= _record_paths(r)
    prefixes = {p.rsplit(".", n)[0] for p in known for n in range(1, 4)} | known
    # documented Activity Log fields that no fixture carries: the result record's responseBody (the
    # role-assignment body when the Start record has none; [unverified] in Event Hub exports)
    prefixes |= {"properties.responseBody"}
    # documented storage resource-log fields the parser reads (parser.record_to_st) and no fixture carries:
    # Microsoft's documented requestUrl (the samples have url), a copy's destination ARM id
    prefixes |= {"properties.requestUrl", "properties.copyDestinationArmId"}
    dets = build_spl(Config())
    from entraprint.catalogue import KV_COVERAGE, KV_TITLES
    from entraprint.spl_kv import ENGINE_ONLY
    assert [x.id for x in dets[:120]] == list(TITLES)
    # every Key Vault behaviour entraprint covers has a search, except those that need what SPL lacks
    kv_ids = [i for i in KV_TITLES if i not in ENGINE_ONLY]
    assert [x.id for x in dets[120:120 + len(kv_ids)]] == kv_ids
    assert all(KV_COVERAGE[i][0] != "no" for i in KV_TITLES if i not in ENGINE_ONLY)
    # every Azure Storage behaviour entraprint covers has a search, except those that need what SPL lacks
    from entraprint.catalogue import ST_COVERAGE, ST_NO_SPL, ST_TITLES
    assert [x.id for x in dets[120 + len(kv_ids):]] == [i for i in ST_TITLES if i not in ST_NO_SPL]
    assert all(ST_COVERAGE[i][0] != "no" for i in ST_TITLES if i not in ST_NO_SPL)
    assert all(i in ST_NO_SPL for i in ST_TITLES if ST_COVERAGE[i][0] == "no")
    commands = {"eval", "where", "search", "stats", "eventstats", "streamstats", "table", "spath", "mvexpand",
                "rex", "convert", "bin", "join", "append", "sort", "fields", "lookup", "iplocation"}
    for x in dets:
        assert _spl_balanced(x.spl) is None, (x.id, _spl_balanced(x.spl))
        for path in re.findall(r"properties\.[A-Za-z_.{}0-9]+", x.spl):
            assert path.rstrip(".") in prefixes, (x.id, path)
        for cmd in re.findall(r"(?:^|\n|\[)\s*\|\s*([a-z]+)", x.spl):
            assert cmd in commands, (x.id, cmd)
        assert re.match(r'\(*index=azure sourcetype="mscs:azure:eventhub"', x.spl), x.id
        assert x.severity in ("low", "medium", "high", "critical") and x.mitre.startswith("T")
        assert x.severity != "critical" or x.id.startswith(("KV-", "ST-"))


def test_spl_follows_entraprint_config():
    cfg = Config(bulk_changes=9, break_glass=["bg@contoso.com"], threat_ips=["192.0.2.0/24"], hosting_asns=[64512])
    by = {x.id: x for x in build_spl(cfg, index="entra", sourcetype="azure:eh")}
    assert "accounts>=9" in by["AUD-007"].spl
    assert '"bg@contoso.com"' in by["SIN-009"].spl
    assert 'cidrmatch("192.0.2.0/24", src_ip)' in by["SIN-010"].spl
    assert '"64512"' in by["SIN-013"].spl
    assert by["AUD-001"].spl.startswith('index=entra sourcetype="azure:eh"')


def test_spl_files_in_the_repo_are_current(tmp_path):
    """splunk/ is `entraprint spl --out splunk` with the default configuration."""
    repo = Path(__file__).parent.parent / "splunk"
    assert main(["spl", "--out", str(tmp_path)]) == 0
    assert (tmp_path / "DETECTIONS.md").read_text() == (repo / "DETECTIONS.md").read_text()
    for f in (tmp_path / "spl").iterdir():
        assert f.read_text() == (repo / "spl" / f.name).read_text(), f.name


# ---------------------------------------------------------------------- Splunk app
from entraprint.splunk_app import MACRO, search_name, write_app  # noqa: E402


def _read_conf(text: str) -> dict:
    """Read a .conf file the way Splunk does: [stanza], key = value, backslash continuation."""
    out, stanza, key, buf = {}, None, None, None
    for line in text.splitlines():
        if buf is not None:
            buf.append(line[:-1] if line.endswith("\\") else line)
            if not line.endswith("\\"):
                out[stanza][key], buf = "\n".join(buf), None
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("["):
            stanza = line.strip()[1:-1]
            assert stanza not in out, f"duplicate stanza {stanza}"
            out[stanza] = {}
            continue
        key, _, value = (x.strip() if i != 2 else x for i, x in enumerate(line.partition("=")))
        value = value.lstrip()
        if value.endswith("\\"):
            buf = [value[:-1]]
        else:
            out[stanza][key] = value
    assert buf is None, "file ends inside a continued value"
    return out


def test_splunk_app_saved_searches(tmp_path):
    root, pkg = write_app(tmp_path)
    conf = _read_conf((root / "default" / "savedsearches.conf").read_text())
    dets = build_spl(base=f"`{MACRO}`", kv="`entraprint_kv`", st="`entraprint_storage`")
    assert list(conf) == [search_name(d) for d in dets] + ["entraprint engine - Baseline",
                                                           "entraprint engine - Anomaly detection"]
    eng = conf["entraprint engine - Anomaly detection"]
    assert eng["search"] == "`entraprint_data` | fields _raw | entraprintdetect baseline=default recent=3600 min_risk=3"
    assert eng["disabled"] == "1" and eng["alert.suppress.fields"] == "session_id"
    assert "| entraprintbaseline baseline=default" in conf["entraprint engine - Baseline"]["search"]
    cmds = _read_conf((root / "default" / "commands.conf").read_text())
    assert set(cmds) == {"entraprintbaseline", "entraprintdetect", "entraprintcollect", "entraprintstate", "entraprintipscan"}
    for c, v in cmds.items():
        assert v["chunked"] == "true" and (root / "bin" / v["filename"]).is_file()
    for d in dets:
        s = conf[search_name(d)]
        # the search survives the .conf round trip (trailing spaces aside) and reads through the macro
        assert s["search"].replace(" \n", "\n") == "\n".join(x.rstrip() for x in d.spl.strip().splitlines())
        assert "index=" not in s["search"]
        assert (f"`{MACRO}`" in s["search"] or (d.id.startswith("KV-") and "`entraprint_kv`" in s["search"])
                or (d.id.startswith("ST-") and "`entraprint_storage`" in s["search"]))
        assert s["disabled"] == "1" and s["enableSched"] == "1" and s["quantity"] == "0"
        assert re.fullmatch(r"\d{1,2} \* \* \* \*", s["cron_schedule"])
        assert s["alert.severity"] == {"low": "3", "medium": "4", "high": "5", "critical": "6"}[d.severity]
        if d.id.startswith(("KV-", "ST-")):   # the job's range covers the search's own look-back
            m = re.search(r"earliest=(-\d+d@d)", d.spl)
            assert s["dispatch.earliest_time"] == (m.group(1) if m else "-26h"), d.id
        assert d.id in s["description"] and "\n" not in s["description"]
    macros = _read_conf((root / "default" / "macros.conf").read_text())
    assert macros[MACRO]["definition"] == 'index=azure sourcetype="mscs:azure:eventhub"'
    app = _read_conf((root / "default" / "app.conf").read_text())
    assert app["id"]["name"] == app["package"]["id"] == "entraprint"
    assert app["id"]["version"] == app["launcher"]["version"]
    assert "is_configured" not in app["install"]


def test_splunk_app_package(tmp_path):
    import hashlib
    import tarfile
    import xml.dom.minidom
    root, pkg = write_app(tmp_path / "a", index="entra", sourcetype="custom:entra")
    _, again = write_app(tmp_path / "b", index="entra", sourcetype="custom:entra")
    assert pkg.read_bytes() == again.read_bytes()  # reproducible
    assert (pkg.parent / f"{pkg.name}.sha256").read_text().split()[0] == hashlib.sha256(pkg.read_bytes()).hexdigest()
    with tarfile.open(pkg) as t:
        names = t.getnames()
        assert all(n == "entraprint" or n.startswith("entraprint/") for n in names)
        for m in t.getmembers():
            assert m.uid == 0 and m.mode in (0o644, 0o755)
            if m.isfile():
                assert t.extractfile(m).read().decode() == (tmp_path / "a" / m.name).read_text()
    assert 'index=entra sourcetype="custom:entra"' in (root / "default" / "macros.conf").read_text()
    for f in (root / "default" / "data" / "ui").rglob("*.xml"):
        xml.dom.minidom.parse(str(f))


def test_splunk_app_page(tmp_path):
    """The app opens on the full-page UI (fortiprint's, built in splunk/ui), with a classic
    fallback; the bundle is ASCII and its third-party notices ship with it."""
    root, _ = write_app(tmp_path)
    nav = (root / "default" / "data" / "ui" / "nav" / "default.xml").read_text()
    assert '<view name="entraprint" default="true" />' in nav and '<view name="entraprint_overview" />' in nav
    view = (root / "default" / "data" / "ui" / "views" / "entraprint.xml").read_text()
    assert 'template="pages/splunk_ui_app.html"' in view
    classic = (root / "default" / "data" / "ui" / "views" / "entraprint_classic.xml").read_text()
    assert 'script="classic_boot.js"' in classic and 'id="entraprint-classic-root"' in classic
    boot = (root / "appserver" / "static" / "classic_boot.js").read_text()
    assert "pages/entraprint.js" in boot and "window.ENTRAPRINT_MANUAL = true" in boot
    js = (root / "appserver" / "static" / "pages" / "entraprint.js").read_bytes()
    assert js.isascii() and b"entraprintdetect baseline=" in js and b"entraprintstate" in js
    assert b"window.Entraprint=" in js
    notices = (root / "THIRD-PARTY-NOTICES.txt").read_text()
    for pkg in ("preact", "echarts", "sigma", "graphology", "umap-js"):
        assert f"\n{pkg} " in notices


def test_demo_site_in_the_repo_is_current(tmp_path):
    """docs/ (the GitHub Pages demo) is what `entraprint demo-site` writes, byte for byte, and its
    run is the engine's: the same anomalies as `entraprint detect` on the same synthetic tenant."""
    from entraprint.demo_site import write_demo_site
    write_demo_site(tmp_path)
    repo = Path(__file__).resolve().parents[1] / "docs"
    for rel in ("index.html", ".nojekyll", "demo/entraprint.js", "demo/data.json", "demo/THIRD-PARTY-NOTICES.txt"):
        assert (tmp_path / rel).read_bytes() == (repo / rel).read_bytes(), f"docs/{rel} is stale: run entraprint demo-site"
    data = json.loads((tmp_path / "demo" / "data.json").read_text())
    run = data["run"][0]
    sess = [r for r in data["run"][1:] if not r["session_id"].startswith("_x:")]  # "_x:" rows: report blocks
    assert "session_id" not in run and run["sessions"] == len(sess) == 168
    assert run["anomalies"] == sum(1 for r in sess if r["types"]) == 91
    assert data["info"]["sessions"] == len(data["sessions"]) == 936 and all(s["text"] for s in data["sessions"])
    assert data["tune"]["suggested_outlier_threshold"] == run["thresholds"]["outlier"]


def test_splunk_app_in_the_repo_is_current(tmp_path):
    """splunk/app/ is `entraprint splunk-app` with the default configuration."""
    repo = Path(__file__).parent.parent / "splunk" / "app"
    assert main(["splunk-app", "--out", str(tmp_path)]) == 0
    for f in tmp_path.rglob("*"):
        if f.is_file():
            assert f.read_bytes() == (repo / f.relative_to(tmp_path)).read_bytes(), f.name


def test_spl_regexes_compile():
    """Every regex in every search compiles once Splunk has unescaped it. Splunk itself only
    compiles a rex pattern when an event reaches it, so an empty result hides a broken one."""
    from entraprint.spl import regex_literals, spl_unescape
    seen = 0
    for d in build_spl():
        for kind, raw in regex_literals(d.spl):
            seen += 1
            py = re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", spl_unescape(raw))  # PCRE named groups
            try:
                re.compile(py)
            except re.error as e:
                pytest.fail(f"{d.id} {kind} {spl_unescape(raw)!r}: {e}")
    assert seen > 150
    # the redirect-URI search pulls each URL out of the JSON array Entra logs
    raw = dict(regex_literals(next(d for d in build_spl() if d.id == "AUD-042").spl))["rex"]
    url = re.compile(re.sub(r"\(\?<", "(?P<", spl_unescape(raw)))
    assert [m.group(1) for m in url.finditer('["https://app.contoso.com/cb","https://evil.example/x?a=1"]')] == [
        "https://app.contoso.com/cb", "https://evil.example/x?a=1"]


# ---------------------------------------------------------------------- without NumPy (Splunk's Python)
def test_pure_python_engine_matches_numpy(tmp_path, monkeypatch):
    """The pure-Python path (no NumPy, as in Splunk) finds exactly what the NumPy path finds, and
    the two read each other's saved baselines."""
    from entraprint import vectors
    from entraprint.engine import State
    base, live = generate(tmp_path, seed=5)
    cfg = Config()

    def run(numpy: bool, where: Path):
        monkeypatch.setattr(vectors, "NUMPY", numpy)
        st = build_baseline(to_aggs(sessionize(read_signins([base]), cfg), cfg, read_audits([base])), cfg)
        st.save(where)
        rep = detect(to_aggs(sessionize(read_signins([live]), cfg), cfg, read_audits([live])), State.load(where))
        return st, tune(st), rep

    sa, ta, a = run(True, tmp_path / "np")
    sb, tb, b = run(False, tmp_path / "pure")
    assert type(sb.store).__name__ == "SparseStore"
    assert ta == tb
    key = lambda r: [(x["session_id"], x["types"], x["nn_score"], x["own_history_score"],  # noqa: E731
                      (x["cluster"] or {}).get("identities")) for x in r["anomalies"]]
    assert key(a) == key(b) and len(a["anomalies"]) > 20
    assert a["score_distribution"] == b["score_distribution"]
    monkeypatch.setattr(vectors, "NUMPY", False)
    assert State.load(tmp_path / "np").store.rows == sb.store.rows  # pure reads NumPy's vectors.npy
    monkeypatch.setattr(vectors, "NUMPY", True)
    import numpy as np
    assert np.array_equal(State.load(tmp_path / "pure").store.vectors, sa.store.vectors)


def test_engine_imports_without_numpy(tmp_path):
    import subprocess
    import sys
    code = ("import sys; sys.modules['numpy'] = None\n"
            "from entraprint import vectors\n"
            "from entraprint.engine import aggs_from_records, build_baseline, detect\n"
            "from entraprint.parser import iter_records\n"
            "from entraprint.config import Config\n"
            "assert vectors.np is None and not vectors.NUMPY\n"
            f"recs = list(iter_records([{str(FIX / 'SignInLogs.json')!r}, {str(FIX / 'AuditLogs.json')!r}]))\n"
            "st = build_baseline(aggs_from_records(recs, Config()), Config())\n"
            "print(type(st.store).__name__, len(st.store), detect(aggs_from_records(recs, Config()), st)['sessions'])\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=Path(__file__).parent.parent)
    assert out.returncode == 0, out.stderr
    assert out.stdout.startswith("SparseStore ")


def test_aggs_from_records_matches_files(tmp_path):
    import random
    from entraprint.cli import _load_aggs
    from entraprint.engine import aggs_from_records
    from entraprint.parser import iter_records
    _, live = generate(tmp_path, seed=2)
    recs = list(iter_records([live]))
    random.Random(0).shuffle(recs)  # Splunk returns events newest first
    a, b = _load_aggs([str(live)], Config()), aggs_from_records(recs, Config())
    assert [x.to_dict() for x in a] == [x.to_dict() for x in b]


def _chunked(script: Path, args: list[str], raws: list[str], env: dict, chunk: int = 50000,
             latest: float = 0.0, user: str = "admin", log: list | None = None) -> list[dict]:
    """Run a custom search command as Splunk does (search command protocol v2, chunked). The
    command's stderr (what Splunk copies into search.log) is appended to ``log`` if given."""
    import csv
    import io
    import os
    import subprocess
    import sys

    def msg(meta, body=""):
        m, b = json.dumps(meta).encode(), body.encode()
        return f"chunked 1.0,{len(m)},{len(b)}\n".encode() + m + b
    data = msg({"action": "getinfo", "preview": False, "searchinfo": {
        "args": args, "raw_args": args, "dispatch_dir": str(script.parent), "sid": "t", "app": "entraprint",
        "owner": "admin", "username": user, "splunk_version": "10.6.2", "splunkd_uri": "https://127.0.0.1:8089",
        "session_key": "x", "earliest_time": "0", "latest_time": str(latest), "search": "t",
        "command": script.stem, "maxresultrows": 50000}})
    if not raws:  # a generating command gets one empty chunk
        data += msg({"action": "execute", "finished": True})
    for i in range(0, len(raws), chunk):
        out = io.StringIO()
        w = csv.writer(out, lineterminator="\n")
        w.writerows([["_raw"]] + [[r] for r in raws[i:i + chunk]])
        data += msg({"action": "execute", "finished": i + chunk >= len(raws)}, out.getvalue())
    p = subprocess.run([sys.executable, str(script)], input=data, capture_output=True, env={**os.environ, **env})
    s, rows = io.BytesIO(p.stdout), []
    while h := s.readline():
        _, ml, bl = h.decode().split(",")
        meta, body = json.loads(s.read(int(ml))), s.read(int(bl)).decode()
        assert "error" not in str(meta.get("inspector", "")).lower(), (meta, p.stderr.decode())
        rows += list(csv.DictReader(io.StringIO(body))) if body else []
    assert p.returncode == 0, p.stderr.decode()
    if log is not None:
        log.append(p.stderr.decode())
    return rows


def _progress(text: str) -> list[dict]:
    from entraprint.progress import TAG
    return [json.loads(ln.split(TAG, 1)[1]) for ln in text.splitlines() if TAG in ln]


def test_splunk_commands_match_cli(tmp_path):
    """The app's entraprintbaseline and entraprintdetect, run from the packaged bin/ under the
    chunked protocol in a Python without NumPy, find exactly what the CLI finds."""
    from entraprint.parser import iter_records
    from entraprint.splunk_app import write_app
    root, _ = write_app(tmp_path / "app")
    base, live = generate(tmp_path, seed=7)
    nonp = tmp_path / "nonp"
    nonp.mkdir()
    (nonp / "numpy.py").write_text("raise ImportError('no numpy, as in Splunk')\n")
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state"), "PYTHONPATH": str(nonp)}
    bin_ = root / "bin"
    braw = [json.dumps(r) for r in iter_records([base])][::-1]  # Splunk returns newest first
    out = _chunked(bin_ / "entraprintbaseline.py", ["baseline=t1"], braw, env, chunk=4000)
    assert len(out) == 1 and out[0]["sessions"] == "936" and out[0]["tuned"] == "1"
    assert int(out[0]["archetypes"]) >= 5  # archetypes.py: fitted and saved with the baseline
    lraw = [json.dumps(r) for r in iter_records([live])][::-1]
    rows = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1"], lraw, env, chunk=500)

    assert main(["baseline", str(base), "--state", str(tmp_path / "cli")]) == 0
    assert main(["tune", "--state", str(tmp_path / "cli"), "--apply"]) == 0
    assert main(["detect", str(live), "--state", str(tmp_path / "cli"), "--report", str(tmp_path / "r.json")]) in (0, 2)
    cli = json.loads((tmp_path / "r.json").read_text())["anomalies"]
    key = lambda s, t, n, r, v: (s, tuple(t), float(n), int(r), v)  # noqa: E731
    assert sorted(key(r["session_id"], r["types"].split("\n"), r["nn_score"], r["risk_score"], r["verdict"])
                  for r in rows) == sorted(key(a["session_id"], a["types"], a["nn_score"],
                                               a["analysis"]["risk_score"], a["analysis"]["verdict"]) for a in cli)
    # the known-pattern library gives the alert rows the same top pattern as the CLI's report
    top = {a["session_id"]: (a.get("patterns") or [{}])[0].get("id") or "" for a in cli}
    assert all(r.get("top_pattern", "") == top[r["session_id"]] for r in rows) and any(top.values())
    # ... and the same archetype (archetypes.py): "| search archetype_emerging=1" finds the emerging ones
    arch = {a["session_id"]: a.get("archetype") or {} for a in cli}
    assert all(r.get("archetype", "") == (arch[r["session_id"]].get("id") or "") for r in rows)
    assert all(r.get("archetype_emerging", "") == ("" if not arch[r["session_id"]].get("id") else
                                                   str(int(bool(arch[r["session_id"]].get("emerging"))))) for r in rows)
    assert any(r.get("archetype_emerging") == "1" and r.get("archetype_label") for r in rows)
    assert len(rows) > 20 and out[0]["outlier_threshold"] == str(
        json.loads((tmp_path / "cli" / "config.json").read_text())["config"]["outlier_threshold"])

    # recent= keeps the sessions that ended in the last <seconds> of the search; min_risk= filters
    end = max(a["end"] for a in cli)
    last_hour = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "recent=3600"], lraw, env, latest=end + 1)
    assert {r["session_id"] for r in last_hour} == {a["session_id"] for a in cli if a["end"] > end + 1 - 3600}
    risky = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "min_risk=7"], lraw, env)
    assert {r["session_id"] for r in risky} == {a["session_id"] for a in cli if a["analysis"]["risk_score"] >= 7}

    # output=ui: one _run row, then every session; anomalies carry analysis, prompt and neighbours
    ui = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "output=ui"], lraw, env)
    blocks = [r for r in ui if r["session_id"].startswith("_x:")]  # report blocks (enrich steps)
    ui = [r for r in ui if not r["session_id"].startswith("_x:")]
    bd: dict = {}   # each block, joined from its parts when it is long (uidata.block_rows)
    for r in blocks:
        j = json.loads(r["json"])
        bd.setdefault(r["session_id"][3:], []).append(j)
    bd = {k: v[0]["block"] if "block" in v[0] else json.loads("".join(p["text"] for p in v)) for k, v in bd.items()}
    assert bd["patterns"]["scope"] == "sessions" and bd["patterns"]["scored"] == len(ui) - 1
    run = json.loads(ui[0]["json"])
    ui = [r for r in ui if not r["session_id"].startswith("_x:")]  # report blocks of the enrich steps
    assert ui[0]["session_id"] == "_run" and run["anomalies"] == len(cli) and run["sessions"] == len(ui) - 1
    assert bd["cisa"] is not None
    sess = [json.loads(r["json"]) for r in ui[1:]]
    anom = [x for x in sess if x.get("analysis")]
    assert sorted(x["session_id"] for x in anom) == sorted(a["session_id"] for a in cli)
    assert all(x["prompt"] and x["neighbours"]["any"] and x["vector"] for x in anom)
    # a long block (Threat IPs) arrives in parts of at most BLOCK_PART characters, joined in order
    parts = [json.loads(r["json"]) for r in blocks if r["session_id"] == "_x:ips"]
    assert len(parts) > 1 and [p["part"] for p in parts] == list(range(parts[0]["parts"]))
    ips = json.loads("".join(p["text"] for p in parts))
    assert ips["rows"][0]["ip"] == "192.0.2.140" and ips["totals"]["ips"] == ips["rows_total"]

    # output=ips: one row per Threat IPs row, the same rows as the block; min_risk filters them
    ipr = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "output=ips"], lraw, env)
    assert [r["ip"] for r in ipr] == [r["ip"] for r in ips["rows"]]
    hot = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "output=ips", "min_risk=7"], lraw, env)
    assert {r["ip"] for r in hot} == {r["ip"] for r in ips["rows"] if r["threat_risk"] >= 7}
    assert all(r["threat_verdict"] == "likely_malicious" and json.loads(r["json"])["timeline"] for r in hot)
    # recent= applies to IPs (last sign-in) and campaigns (last seen) too, not only to the alert rows
    since = end + 1 - 3600
    rip = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "output=ips", "recent=3600"], lraw, env, latest=end + 1)
    assert {r["ip"] for r in rip} == {r["ip"] for r in ips["rows"] if r["last"] > since} != {r["ip"] for r in ips["rows"]}
    camps = bd["campaigns"]["campaigns"]
    cr = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "output=campaigns"], lraw, env)
    assert sorted(r["campaign"] for r in cr) == sorted(c["id"] for c in camps)
    rc = _chunked(bin_ / "entraprintdetect.py", ["baseline=t1", "output=campaigns", "recent=3600"], lraw, env, latest=end + 1)
    assert sorted(r["campaign"] for r in rc) == sorted(c["id"] for c in camps if c["last_seen"] > since)

    # entraprintstate: list, info, tune, sessions, query (by session and by vector); set needs admin
    st = lambda *a: _chunked(bin_ / "entraprintstate.py", ["baseline=t1", *a], [], env)  # noqa: E731
    assert any(r["baseline"] == "t1" for r in st("action=list"))
    info = json.loads(st("action=info")[0]["json"])
    assert info["sessions"] == 936 and info["store"]["rows"] == 936
    tune = json.loads(st("action=tune")[0]["json"])
    assert abs(tune["suggested_outlier_threshold"] - float(out[0]["outlier_threshold"])) < 1e-6
    bsess = st("action=sessions")
    assert len(bsess) == 936
    sid = json.loads(bsess[5]["json"])["session_id"]
    hits = json.loads(st("action=query", f"session_id={sid}", "k=3", "scope=exclude")[0]["json"])["hits"]
    assert len(hits) == 3 and all(h["meta"]["session_id"] != sid for h in hits)
    vec = ",".join(f"{j}:{v}" for j, v in anom[0]["vector"])
    top = json.loads(st("action=query", f"vector={vec}", "k=1")[0]["json"])["hits"][0]
    assert abs(top["score"] - anom[0]["nn_score"]) < 1e-3
    with pytest.raises(AssertionError, match="admin_all_objects"):
        st("action=set", "outlier_threshold=0.5")


def test_splunk_two_step_workflow(tmp_path):
    """The page's fortiprint-style workflow: Search Splunk (entraprintcollect), then Build
    baseline / Append / Analyse / Re-score / learn (entraprintstate) on what was collected. It
    finds what the one-step commands find, and each Splunk user has their own collected data."""
    from entraprint.parser import iter_records
    from entraprint.splunk_app import write_app
    root, _ = write_app(tmp_path / "app")
    base, live = generate(tmp_path, seed=7)
    nonp = tmp_path / "nonp"
    nonp.mkdir()
    (nonp / "numpy.py").write_text("raise ImportError('no numpy, as in Splunk')\n")
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state"), "PYTHONPATH": str(nonp)}
    bin_ = root / "bin"
    braw = [json.dumps(r) for r in iter_records([base])][::-1]
    lraw = [json.dumps(r) for r in iter_records([live])][::-1]
    log: list[str] = []
    st = lambda *a, user="admin": _chunked(bin_ / "entraprintstate.py", ["baseline=two", *a], [], env,  # noqa: E731
                                           user=user, log=log)
    collect = lambda purpose, raws, user="admin": _chunked(  # noqa: E731
        bin_ / "entraprintcollect.py", [f"purpose={purpose}", "baseline=two"], raws, env, chunk=4000, user=user,
        log=log)

    # nothing collected yet
    assert st("action=dataset") == []
    with pytest.raises(AssertionError, match="Search Splunk first"):
        st("action=build")

    # step 1: collect the baseline range; step 2: build
    c = collect("baseline", braw + ["not json"])
    summ = json.loads(c[0]["json"])
    assert c[0]["sessions"] == "936" and summ["skipped"] == 1 and summ["warnings"] and summ["from"] < summ["to"]
    b = st("action=build")[0]
    one = _chunked(bin_ / "entraprintbaseline.py", ["baseline=one"], braw, env, chunk=4000)[0]
    assert (b["mode"], b["sessions"], b["added"]) == ("replace", "936", "936")
    assert b["outlier_threshold"] == one["outlier_threshold"]

    # progress: each command reports its steps on stderr (search.log) and returns their timing
    cp, bp = _progress(log[-2]), _progress(log[-1])
    assert {p["op"] for p in cp} == {"collect"} and cp[-1]["step"] == "done"
    assert [s[0] for s in cp[-1]["steps"]] == ["read", "save", "sessionize", "aggregate"]
    assert cp[-1]["records"] == summ["records"] and cp[-1]["sessions"] == 936
    assert summ["timing"]["seconds"] > 0 and [s["step"] for s in summ["timing"]["steps"]] == [s[0] for s in cp[-1]["steps"]]
    steps = [s[0] for s in bp[-1]["steps"]]
    assert {"load", "fingerprint", "embed", "tune", "save"} <= set(steps), steps
    fp = [p for p in bp if p["step"] == "fingerprint"]
    assert fp[0]["total"] == 936 and all(p["done"] <= p["total"] for p in fp)
    assert "archetypes" in steps and int(b["archetypes"]) >= 5  # archetypes.py: a progress phase of its own
    timing = json.loads(b["timing"])
    assert [s["step"] for s in timing["steps"]] == steps

    # append: the same sessions again add nothing; the thresholds stay
    a = st("action=build", "mode=append")[0]
    assert (a["mode"], a["added"], a["sessions"], a["outlier_threshold"]) == ("append", "0", "936", b["outlier_threshold"])

    # collect the live range, analyse: the same anomalies as entraprintdetect output=ui
    collect("live", lraw)
    assert {r["purpose"] for r in st("action=dataset")} == {"baseline", "live"}
    ui = st("action=detect")
    ref = _chunked(bin_ / "entraprintdetect.py", ["baseline=one", "output=ui"], lraw, env)
    anom = lambda rows: sorted((j["session_id"], j["nn_score"], j["analysis"]["risk_score"])  # noqa: E731
                               for j in (json.loads(r["json"]) for r in rows[1:]) if j.get("analysis"))
    run = json.loads(ui[0]["json"])
    assert anom(ui) == anom(ref) and run["source"]["kind"] == "splunk" and run["learned"] == 0

    # re-score with an override: more outliers, nothing saved
    loose = st("action=detect", "outlier_threshold=0.99")
    assert len(anom(loose)) > len(anom(ui))
    assert json.loads(st("action=info")[0]["json"])["cfg"]["outlier_threshold"] == float(b["outlier_threshold"])

    # learn: the clean sessions join the baseline once; the thresholds are not changed
    learned = json.loads(st("action=detect", "learn=t")[0]["json"])["learned"]
    info = json.loads(st("action=info")[0]["json"])
    assert learned == run["sessions"] - run["anomalies"] and info["sessions"] == 936 + learned
    assert info["cfg"]["outlier_threshold"] == float(b["outlier_threshold"])
    # again: only sessions the grown baseline now finds clean are added, never one twice
    again = json.loads(st("action=detect", "learn=t")[0]["json"])["learned"]
    ids = [json.loads(r["json"])["session_id"] for r in st("action=sessions")]
    assert again < learned and len(ids) == len(set(ids)) == 936 + learned + again

    # another user has collected nothing
    assert st("action=dataset", user="alice") == []


def recs_signins(path):
    from entraprint.engine import Records
    from entraprint.parser import iter_records
    r = Records()
    r.add(iter_records([path]))
    return r.signins


def _scan_head(rows):
    """entraprintipscan's scan: the "_ipscan" row's JSON, joined from its parts when it is long."""
    heads = [r for r in rows if r["session_id"] == "_ipscan"]
    first = json.loads(heads[0]["json"])
    if "parts" not in first:
        return first
    parts = [json.loads(r["json"]) for r in heads]
    assert [p["part"] for p in parts] == list(range(first["parts"]))
    return json.loads("".join(p["text"] for p in parts))


def test_ipscan_with_and_without_baseline(tmp_path):
    """entraprintipscan: the sessions with a sign-in from one IP, scored against the baseline
    (compare=t, with the page's run rows) or on their own (compare=f, no baseline needed); a
    spraying IP is likely malicious either way, an office IP shared by many users is not."""
    from entraprint.config import Config
    from entraprint.engine import Records
    from entraprint.ipscan import scan
    from entraprint.parser import iter_records
    from entraprint.splunk_app import write_app
    root, _ = write_app(tmp_path / "app")
    base, live = generate(tmp_path, seed=7)
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state")}
    bin_ = root / "bin"
    braw = [json.dumps(r) for r in iter_records([base])]
    lraw = [json.dumps(r) for r in iter_records([live])]
    log: list[str] = []
    ipscan = lambda ip, *a: _chunked(bin_ / "entraprintipscan.py", [f"ip={ip}", *a], lraw, env,  # noqa: E731
                                     chunk=4000, log=log)

    # no baseline yet: compare=f works, compare=t says what is missing
    with pytest.raises(AssertionError, match="no entraprint baseline"):
        ipscan("192.0.2.140")
    rows = ipscan("192.0.2.140", "compare=f")
    head = _scan_head(rows)
    assert {r["session_id"] for r in rows} == {"_ipscan"} and not head["compare"]
    p = head["profile"]
    assert head["verdict"] == "likely_malicious" and p["account_names_tried"] >= 3
    # each attempt once: the identities' failures and the made-up names are all the IP's sign-ins
    assert p["sign_ins"] == sum(1 for x in recs_signins(live) if x.ip == "192.0.2.140") > p["identities"]
    assert all(s["nn_score"] is None and s["from_ip"]["sign_ins"] > 0 for s in head["sessions"])
    assert not {"new_identity", "rare_network"} & set(head["signal_sessions"])
    recs = Records()
    recs.add(iter_records([live]))
    direct = scan(recs.aggs(Config()), recs.signins, "192.0.2.140")["scan"]
    assert [s["session_id"] for s in direct["sessions"]] == [s["session_id"] for s in head["sessions"]]

    # with a baseline: scored like detect, plus the run rows for the page
    _chunked(bin_ / "entraprintbaseline.py", [], braw, env, chunk=4000)
    rows = ipscan("192.0.2.140")
    head = _scan_head(rows)
    assert head["compare"] and head["baseline"] == "default" and head["anomalies"] >= 1
    rows = [r for r in rows if r["session_id"] != "_ipscan"]
    run = json.loads(rows[0]["json"])
    assert rows[0]["session_id"] == "_run" and run["ip"] == "192.0.2.140"
    assert {r["session_id"] for r in rows[1:] if not r["session_id"].startswith("_x:")} == \
        {s["session_id"] for s in head["sessions"]}
    assert all(isinstance(s["nn_score"], float) for s in head["sessions"])
    assert "select" in {p["step"] for p in _progress(log[-1])}

    # an office address many users share is context, not a threat
    office = _scan_head(ipscan("203.0.113.45", "compare=f"))
    assert office["verdict"] == "benign" and office["profile"]["identities_succeeded"] >= 5

    # not an IP
    with pytest.raises(AssertionError, match="(?i)not an IPv4 or IPv6 address"):
        ipscan("example.com", "compare=f")


def test_cli_ipscan(tmp_path):
    """entraprint ipscan LOG... --ip X [--state DIR]: the same scan on Event Hub files."""
    import subprocess
    import sys
    base, live = generate(tmp_path, seed=7)
    run = lambda *a: subprocess.run([sys.executable, "-m", "entraprint", *a], capture_output=True, text=True)  # noqa: E731
    out = run("ipscan", str(live), "--ip", "192.0.2.140", "--report", str(tmp_path / "r.json"))
    assert out.returncode == 0, out.stderr
    assert "LIKELY_MALICIOUS" in out.stdout and "without a baseline" in out.stdout
    rep = json.loads((tmp_path / "r.json").read_text())
    assert rep["profile"]["account_names_tried"] >= 3 and not rep["compare"]
    assert run("baseline", str(base), "--state", str(tmp_path / "st")).returncode == 0
    out = run("ipscan", str(live), "--ip", "192.0.2.140", "--state", str(tmp_path / "st"))
    assert out.returncode == 0 and "against the baseline" in out.stdout and "nn=" in out.stdout, out.stderr


def test_enrich_steps_blocks_and_state_ext(tmp_path):
    """enrich.finish runs PRE, the analyst, then POST; blocks reach ui_rows as "_x:" rows; State.ext
    round-trips through save and load."""
    import json as _json
    from entraprint import enrich
    from entraprint.engine import Records, State, build_baseline, detect
    from entraprint.parser import iter_records
    from entraprint.uidata import ui_rows
    bfile, lfile = generate(tmp_path / "s", seed=7)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = Config()
    state = build_baseline(base.aggs(cfg), cfg)
    aggs = live.aggs(cfg)
    seen = []
    pre = lambda r, c: seen.append(("pre", "analysis" in (r["anomalies"] or [{}])[0]))
    post = lambda r, c: (seen.append(("post", "analysis" in r["anomalies"][0])),
                         r["blocks"].__setitem__("t", {"n": len(c.aggs)}))
    enrich.PRE.append(("t", pre)); enrich.POST.append(("t", post))
    try:
        report = enrich.finish(detect(aggs, state, detail=True), enrich.Context(cfg, state, aggs, live.signins))
    finally:
        enrich.PRE.remove(("t", pre)); enrich.POST.remove(("t", post))
    assert seen == [("pre", False), ("post", True)]
    rows = list(ui_rows(report, live, 0, "default"))
    blk = [r for r in rows if r["session_id"] == "_x:t"]
    assert len(blk) == 1 and _json.loads(blk[0]["json"])["block"] == {"n": len(aggs)}
    state.ext["demo"] = {"a": [1, 2]}
    state.save(tmp_path / "st")
    ext = State.load(tmp_path / "st").ext
    assert ext["demo"] == {"a": [1, 2]} and {"demo", "ipseen", "archetypes"} <= set(ext)


# ---------------------------------------------------------------- known-pattern library (patterns.py)

from entraprint import patterns as pt  # noqa: E402
from entraprint.enrich import Context, finish  # noqa: E402


@pytest.fixture(scope="module")
def pattern_report(demo_data):
    state, live_aggs, _, _ = demo_data
    report = finish(detect(live_aggs, state, detail=True), Context(state.cfg, state, live_aggs))
    return report, {r["session_id"]: r for r in report["results"]}


def test_pattern_library_is_valid_data_and_round_trips():
    from entraprint.catalogue import COVERAGE, KV_TITLES, ST_TITLES
    lib = pt.LIBRARY
    assert 18 <= len(lib) <= 80 and len({d.id for d in lib}) == len(lib)
    # the Key Vault patterns cite the KV catalogue (KV-001...), the storage patterns the ST one (ST-001...)
    COVERAGE = {**COVERAGE, **KV_TITLES, **ST_TITLES}
    assert {d.family for d in lib} == {"attack", "abuse", "benign"}
    for d in lib:
        assert pt.PatternDef.from_dict(json.loads(json.dumps(d.to_dict()))) == d
        assert all(re.match(r"^T\d{4}(\.\d{3})? \S", m) for m in d.mitre), d.id
        assert set(d.catalogue) <= set(COVERAGE), (d.id, set(d.catalogue) - set(COVERAGE))
        assert d.family == "benign" or d.mitre, d.id
    assert pt.library_version(lib) == pt.LIBRARY_VERSION and re.fullmatch(r"[0-9a-f]{12}", pt.LIBRARY_VERSION)
    # every signal kind the fingerprint can emit is known to the library's validator
    src = (Path(pt.__file__).parent / "fingerprint.py").read_text()
    kv_src = (Path(pt.__file__).parent / "keyvault.py").read_text()   # and the Key Vault signals
    st_src = (Path(pt.__file__).parent / "storage.py").read_text()    # and the storage signals (not the run-level
    st_kinds = set(re.findall(r'(?:_sig\(\s*"\w+",|add\(\w+,)\s*"(st_\w+)"', st_src))   # findings st_silence, st_malware)
    assert st_kinds and not st_kinds & {"st_silence", "st_malware"}
    assert (set(re.findall(r'Signal\("\w+", "(\w+)"', src)) | set(re.findall(r'\(\s*"\w+",\s*"(kv_\w+)"', kv_src))
            | st_kinds == set(pt.SIGNAL_KINDS))
    good = lib[0].to_dict()
    for bad, msg in (({**good, "colour": "red"}, "unknown keys"), ({**good, "family": "evil"}, "family"),
                     ({**good, "id": "Bad Id"}, "lower-case"), ({**good, "kinds": ["host"]}, "kinds"),
                     ({**good, "require": [{"what": "f", "arg": "nope"}]}, "unknown pattern feature"),
                     ({**good, "any_of": [{"what": "sig", "arg": "nope"}]}, "unknown signal kind"),
                     ({**good, "support": [{"what": "f", "arg": "failures", "op": "~"}]}, "op"),
                     ({**good, "require": [], "any_of": []}, "at least one")):
        with pytest.raises(ValueError, match=msg):
            pt.PatternDef.from_dict(bad)


def test_pattern_file_overrides_and_extends(tmp_path, capsys):
    own = {"id": "night_owl", "name": "Night owl", "family": "abuse", "kinds": ["user"],
           "require": [{"what": "sig", "arg": "unusual_hour", "weight": 2}], "mitre": ["T1078.004 Valid Accounts"]}
    spray = {**pt.LIBRARY[0].to_dict(), "note": "our own wording"}
    f = tmp_path / "p.json"
    f.write_text(json.dumps({"patterns": [spray, own]}))
    defs = pt.load_library(Config(pattern_file=str(f)))
    assert [d.id for d in defs][:1] == ["password_spray"] and defs[0].note == "our own wording"
    assert defs[-1].id == "night_owl" and len(defs) == len(pt.LIBRARY) + 1
    assert pt.library_version(defs) != pt.LIBRARY_VERSION
    # the CLI lists the merged library; --json is the file format
    assert main(["patterns", "list", "--json", "--patterns", str(f)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["version"] == pt.library_version(defs) and out["patterns"][-1]["id"] == "night_owl"
    (tmp_path / "rt.json").write_text(json.dumps(out))
    assert pt.read_pattern_file(tmp_path / "rt.json") == list(defs)
    f.write_text(json.dumps([{**own, "family": "nope"}]))
    with pytest.raises(ValueError, match="family"):
        pt.load_library(Config(pattern_file=str(f)))


def _agg(kind="user", **kw):
    a = SessionAgg(session_id="x@1", entity="x", display="x", kind=kind, start=0.0, end=600.0, events=kw.pop("events", 10),
                   truncated=0)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_patterns_match_hand_built_sessions():
    cfg = Config()
    m = pt.Matcher(pt.LIBRARY)

    def top(agg, sigs, **extra):
        v = pt.build_view(agg, cfg, None, [{"kind": k, "severity": s} for k, s in sigs.items()], extra=extra)
        return [x.id for x in m.match(v)]
    # MFA fatigue: push after push, then an approval from a new network
    assert top(_agg(mfa_failures=7, edges=[]), {"mfa_fatigue": 3, "novel_network": 2})[0] == "mfa_fatigue"
    # min_score is a floor: a pattern that scores just under it is no match, at it a match
    v = pt.build_view(_agg(mfa_failures=7, edges=[]), cfg, None,
                      [{"kind": k, "severity": s} for k, s in {"mfa_fatigue": 3, "novel_network": 2}.items()])
    every = m.match(v, keep_all=True)
    assert m.min_score == 0.5 and all(x.score >= 0.5 for x in m.match(v))
    s0 = every[0].score
    assert every[0].id not in [y.id for y in pt.Matcher(pt.LIBRARY, min_score=s0 + 0.001).match(v)]
    assert every[0].id in [y.id for y in pt.Matcher(pt.LIBRARY, min_score=s0).match(v)]
    # a privileged role assigned in an unusual session
    roles = [{"activity": "Add member to role", "targets": ["Global Administrator"]}]
    assert top(_agg(audits=roles), {"risky_change": 3, "novel_network": 2, "hosting_network": 2})[0] == "privileged_role_change"
    # ... but not a harmless role, nor a PIM setting change (a configuration change, not an assignment)
    for acts in ([{"activity": "Add member to role", "targets": ["Message Center Reader"]}],
                 [{"activity": "Update role setting in PIM", "targets": ["Global Administrator"]}]):
        assert "privileged_role_change" not in top(_agg(audits=acts), {"risky_change": 3, "novel_network": 2})
        assert pt.build_view(_agg(audits=acts), cfg).feats["privileged_role_changes"] == 0
    # a PIM activation (an eligible admin using a role) is no role assignment
    pim = [{"activity": f"Add member to role {x} (PIM activation)", "targets": ["Global Administrator"]}
           for x in ("requested", "completed")]
    f = pt.build_view(_agg(audits=pim), cfg).feats
    assert f["privileged_role_changes"] == f["role_changes"] == 0
    assert "privileged_role_change" not in top(_agg(audits=pim), {"risky_change": 3})
    # a privileged role beyond AUD-051..055 counts
    assert pt.build_view(_agg(audits=[{"activity": "Add member to role", "targets": ["role Hybrid Identity Administrator"]}]),
                         cfg).feats["privileged_role_changes"] == 1
    # one admin consent writes three records: one consent, and an admin's consent from a network they
    # use is administration, not consent phishing
    grant = [{"activity": a, "targets": ["Contoso HR Connector"]} for a in pt._CONSENT_ACTS]
    grant[0]["findings"] = [{"sev": 3, "ids": ["AUD-046"], "text": "tenant-wide admin consent"}]
    f = pt.build_view(_agg(audits=grant), cfg).feats
    assert f["consents"] == 1 and f["admin_consents"] == 1
    assert "consent_phishing" not in top(_agg(audits=grant), {"risky_change": 3})
    # a user's own consent from a new network still is
    user = [{"activity": "Consent to application", "targets": ["MeetingMind AI Notetaker"]}]
    assert "consent_phishing" in top(_agg(audits=user), {"risky_change": 3, "novel_network": 2, "rare_app": 2})
    # assigning a user to an enterprise app is not a consent; an app permission grant to an SP is
    f = pt.build_view(_agg(audits=[{"activity": "Add app role assignment grant to user", "targets": ["Payroll"]}]), cfg).feats
    assert f["consents"] == 0
    f = pt.build_view(_agg(audits=[{"activity": "Add app role assignment to service principal", "targets": ["x"]}]), cfg).feats
    assert f["consents"] == 1
    # brute force on one account, not a spray
    assert top(_agg(events=40), {"failure_burst": 3, "machine_tempo": 2})[0] == "brute_force"
    # a workload doing what it always does is benign, and a new credential takes it out of that pattern
    assert "scheduled_workload" not in top(_agg("sp"), {})  # no history: no claim
    v = pt.build_view(_agg("sp"), cfg, type("P", (), {"sessions": 20, "devices": set()})(), [])
    assert [x.id for x in m.match(v)] == ["scheduled_workload"]
    v = pt.build_view(_agg("sp"), cfg, type("P", (), {"sessions": 20, "devices": set()})(),
                      [{"kind": "novel_credential", "severity": 3}])
    assert "scheduled_workload" not in [x.id for x in m.match(v)]
    # explanations fill in observed values; a match is bounded
    pv = pt.build_view(_agg("probe", outcomes={f"u{i}": "wrong" for i in range(12)} | {"u0": "correct"}), cfg, None,
                       [{"kind": "credential_validation", "severity": 3}])
    x = m.match(pv)[0]
    assert x.id == "password_spray" and "12 accounts tested" in x.because and "the password was right for 1 account(s)" in x.because
    assert len(x.because) <= pt.MAX_BECAUSE and len(m.match(pv, keep_all=True)) >= len(m.match(pv)) >= 1
    # what was missing reads as the threshold against the observed value, not as a contradiction
    pv = pt.build_view(_agg("probe", outcomes={f"u{i}": "wrong" for i in range(8)}), cfg, None,
                       [{"kind": "credential_validation", "severity": 3}])
    sp = next(x for x in m.match(pv, keep_all=True) if x.id == "password_spray")
    assert not any(t.startswith("not: ") for t in sp.missing)
    assert all(re.search(r"needed|^no \w+ signal|present|not a ", t) for t in sp.missing), sp.missing


def test_patterns_name_the_planted_scenarios(pattern_report):
    report, res = pattern_report
    by_entity: dict[str, list] = {}
    for r in report["results"]:
        by_entity.setdefault(r["entity"], []).append([p["id"] for p in r["patterns"]])

    def has(entity, pid, first=False):
        return any((ids[:1] if first else ids) == [pid] or (not first and pid in ids) for ids in by_entity[entity])
    assert has(RUBY, "device_code_phishing", first=True)
    assert has("mia.martin@contoso.com.au", "consent_phishing", first=True) and has(NOTETAKER, "consent_phishing")
    assert has(GUEST, "guest_compromise", first=True)
    assert has("probe:AS24940", "account_enumeration", first=True)
    assert has("james.king@contoso.com.au", "ca_policy_gap", first=True)
    assert has("sophie.davis@contoso.com.au", "ca_policy_gap", first=True)
    assert has("isla.johnson@contoso.com.au", "adaptive_agent", first=True)
    assert has("jane.citizen@contoso.com.au", "aitm_token_replay") and has(GRACE, "mass_destruction", first=True)
    assert has(EMILY, "changed_then_used", first=True) and has(PAYROLL, "sp_credential_abuse", first=True)
    assert all(has(u, "password_spray") for u in CLIENT_ID_SPRAYED)
    assert sum(1 for r in report["results"] if r["patterns"] and r["patterns"][0]["id"] == "distributed_spray") == 12
    # benign look-alikes and ordinary sessions: a benign pattern says why, no confident attack match
    for u in ("sienna.baker@contoso.com.au", "max.murphy@contoso.com.au"):
        assert has(u, "new_device_or_tool", first=True)
    assert has("ben.nguyen@contoso.com.au", "traveller", first=True)
    flagged = {a["session_id"] for a in report["anomalies"]}
    quiet = [r for r in report["results"] if r["session_id"] not in flagged]
    assert quiet and all(not any(p["family"] != "benign" and p["confidence"] == "high" for p in r["patterns"]) for r in quiet)
    assert sum(1 for r in quiet if r["patterns"] and r["patterns"][0]["family"] == "benign") >= 0.8 * len(quiet)


def test_pattern_block_and_page_rows(pattern_report, demo_data):
    from entraprint import patternrun, uidata
    report, res = pattern_report
    b = report["blocks"]["patterns"]
    assert b["version"] == pt.LIBRARY_VERSION and b["scope"] == "sessions" and b["scored"] == len(report["results"])
    assert [p["id"] for p in b["patterns"]] == [d.id for d in pt.LIBRARY]
    spray = next(p for p in b["patterns"] if p["id"] == "password_spray")
    assert spray["sessions"] == len(spray["matches"]) + spray["matches_more"] >= spray["identities"] >= 14
    assert all(len(r["patterns"]) <= 3 for r in report["results"])
    # every match a session carries scores at least the block's min_score
    assert b["min_score"] == 0.5
    assert all(x["score"] >= b["min_score"] for r in report["results"] for x in r["patterns"])
    # anomalies carry the same matches, and the page rows get them (ANOMALY_UI_KEYS) and the block
    assert all(a["patterns"] == res[a["session_id"]]["patterns"] for a in report["anomalies"])
    assert "patterns" in uidata.ANOMALY_UI_KEYS
    json.dumps(b)  # JSON-ready
    # bounded: a cap of 2 sessions per pattern is counted, never silent
    state, live_aggs, _, _ = demo_data
    old = patternrun.MAX_MATCHES
    patternrun.MAX_MATCHES = 2
    try:
        b2 = patternrun.score_report({"anomalies": [], "results": [dict(r) for r in report["results"]]},
                                     Context(state.cfg, state, live_aggs))
    finally:
        patternrun.MAX_MATCHES = old
    s2 = next(p for p in b2["patterns"] if p["id"] == "password_spray")
    assert len(s2["matches"]) == 2 and s2["matches_more"] == s2["sessions"] - 2
    # an anomalies-only report (CLI detect without detail) scores the anomalies
    lite = finish(detect(live_aggs, state), Context(state.cfg, state, live_aggs))
    assert lite["blocks"]["patterns"]["scope"] == "anomalies" and all("patterns" in a for a in lite["anomalies"])
    # a broken pattern file is reported in the block and the built-in library is used
    cfg = replace(state.cfg, pattern_file="/nonexistent/patterns.json")
    b3 = patternrun.score_report({"anomalies": [], "results": [dict(r) for r in report["results"][:5]]},
                                 Context(cfg, state, live_aggs))
    assert "not used" in b3["error"] and b3["version"] == pt.LIBRARY_VERSION


def test_analyst_names_the_pattern_without_changing_verdicts(pattern_report):
    from entraprint.analyst import heuristic_analysis
    report, _ = pattern_report
    named = 0
    for a in report["anomalies"]:
        atype = "CLUSTER" if "CLUSTER" in a["types"] else "OUTLIER"
        plain = heuristic_analysis({**a, "patterns": []}, atype)
        withp = a["analysis"]
        assert (withp["risk_score"], withp["verdict"]) == (plain["risk_score"], plain["verdict"])
        assert withp["risk_score"] == max(0, min(10, sum(f["score_modifier"] for f in withp["risk_factors"])))
        if withp.get("pattern") and withp["pattern"]["family"] == "attack":
            named += 1
            top = next(p for p in a["patterns"] if p["family"] in ("attack", "abuse"))
            assert top["id"] == withp["pattern"]["id"]
            assert any(f["explanation"].startswith("Known pattern: ") for f in withp["risk_factors"])
            assert {m.split(" ")[0] for m in top["mitre"]} <= {t.split(" ")[0] for t in withp["attack_techniques"]}
    assert named >= 30


def test_cli_detect_with_a_pattern_file(demo_data, tmp_path, capsys):
    state, _, _, d = demo_data
    state.save(tmp_path / "st")
    own = {"id": "night_owl", "name": "Night owl", "family": "abuse", "kinds": ["user", "sp"],
           "require": [{"what": "sig", "arg": "unusual_hour", "weight": 4}], "mitre": ["T1078.004 Valid Accounts"]}
    f = tmp_path / "p.json"
    f.write_text(json.dumps([own]))
    assert main(["detect", str(d / "live.jsonl"), "--state", str(tmp_path / "st"), "--report", str(tmp_path / "r.json"),
                 "--patterns", str(f)]) in (0, 2)
    rep = json.loads((tmp_path / "r.json").read_text())
    b = rep["blocks"]["patterns"]
    assert b["custom"] == 1 and b["source"] == str(f.resolve()) and b["version"] != pt.LIBRARY_VERSION
    assert any(p["id"] == "night_owl" for a in rep["anomalies"] for p in a["patterns"])
    assert "pattern: " in capsys.readouterr().out
    f.write_text("[{\"id\": 1}]")  # an invalid or missing file: a clean message, not a traceback
    with pytest.raises(SystemExit, match="--patterns"):
        main(["detect", str(d / "live.jsonl"), "--state", str(tmp_path / "st"), "--patterns", str(f)])
    for cmd in (["patterns", "list"], ["baseline", str(d / "baseline.jsonl"), "--state", str(tmp_path / "st2")]):
        with pytest.raises(SystemExit, match="No such file"):
            main(cmd + ["--patterns", str(tmp_path / "missing.json")])


def test_state_patterns_action_survives_a_missing_pattern_file(demo_data, tmp_path):
    """entraprintstate action=patterns (the packaged command): a baseline whose pattern_file is gone
    lists the built-in library with the error on every row, as the report step does."""
    from entraprint.splunk_app import write_app
    root, _ = write_app(tmp_path / "app")
    state, _, _, _ = demo_data
    replace(state, cfg=replace(state.cfg, pattern_file="/nonexistent/p.json")).save(tmp_path / "state" / "b")
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state")}
    rows = _chunked(root / "bin" / "entraprintstate.py", ["baseline=b", "action=patterns"], [], env)
    assert len(rows) == len(pt.LIBRARY) and rows[0]["version"] == pt.LIBRARY_VERSION
    assert all("/nonexistent/p.json" in r["error"] and not r.get("source") for r in rows)
    assert pt.PatternDef.from_dict(json.loads(rows[0]["json"])) == pt.LIBRARY[0]


def test_ipscan_sessions_are_pattern_scored(demo_data):
    """The IP scan's own session list is scored before its analyst runs, with and without a baseline."""
    from entraprint.engine import Records
    from entraprint.ipscan import scan
    from entraprint.parser import iter_records
    state, _, _, d = demo_data
    recs = Records()
    recs.add(iter_records([d / "live.jsonl"]))
    aggs = recs.aggs(state.cfg)
    ip = next(e.ip for a in aggs if a.entity == RUBY for e in a.edges if e.successes)
    for st in (state, None):
        out = scan(aggs, recs.signins, ip, st, state.cfg)["scan"]
        assert out["sessions"] and all("patterns" in s for s in out["sessions"])
    out = scan(aggs, recs.signins, ip, state, state.cfg)["scan"]
    ruby = [s for s in out["sessions"] if s["entity"] == RUBY]
    assert any(s["patterns"] and s["analysis"].get("pattern") for s in ruby)


def test_cli_detect_knows_auditlogs_were_in_the_run(tmp_path, demo_data):
    """Audit events that join no session still mark the run as having AuditLogs (block.audit)."""
    from entraprint.parser import iter_records
    state, _, _, d = demo_data
    state.save(tmp_path / "st")
    recs = list(iter_records([d / "live.jsonl"]))
    audit = next(r for r in recs if r.get("category") == "AuditLogs")
    orphan = json.loads(json.dumps(audit))
    orphan["properties"]["id"] = "orphan-1"
    orphan["properties"]["initiatedBy"] = {"user": {"userPrincipalName": "nobody@elsewhere.example", "id": "0"}}
    p = tmp_path / "logs.jsonl"
    p.write_text("\n".join(json.dumps({"records": [r]}) for r in recs if r.get("category") != "AuditLogs")
                 + "\n" + json.dumps({"records": [orphan]}) + "\n")
    assert main(["detect", str(p), "--state", str(tmp_path / "st"), "--report", str(tmp_path / "r.json")]) in (0, 2)
    b = json.loads((tmp_path / "r.json").read_text())["blocks"]["patterns"]
    assert b["audit"] is True
    # without the orphan, no AuditLogs at all
    p.write_text("\n".join(json.dumps({"records": [r]}) for r in recs if r.get("category") != "AuditLogs") + "\n")
    assert main(["detect", str(p), "--state", str(tmp_path / "st"), "--report", str(tmp_path / "r.json")]) in (0, 2)
    assert json.loads((tmp_path / "r.json").read_text())["blocks"]["patterns"]["audit"] is False




def _ips_run(tmp_path, seed=7, learn=False):
    from entraprint import enrich
    from entraprint.engine import Records, build_baseline, detect
    from entraprint.parser import iter_records
    bfile, lfile = generate(tmp_path / "s", seed=seed)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = Config()
    cfg.outlier_threshold = 0.82
    state = build_baseline(base.aggs(cfg), cfg)
    aggs = live.aggs(cfg)
    report = enrich.finish(detect(aggs, state, detail=True, learn=learn),
                           enrich.Context(cfg, state, aggs, live.signins, live.audits, learn=learn))
    return report["blocks"]["ips"], state, live, aggs, base


def test_threat_ips_block(tmp_path):
    """Threat IPs (ipstats.py): one row per client IP from the raw sign-ins and the sessions; the
    IP's own verdict is the IP scan's; anomalous sessions add the threat, ATT&CK, time to detect;
    blocks (lockout, Conditional Access) give time to block and successes after it."""
    from entraprint.ipscan import scan
    from entraprint.ipstats import BLOCK_CODES, TL_COLS
    blk, state, live, aggs, base = _ips_run(tmp_path)
    assert blk["available"] and blk["version"] == 1 and blk["baseline_source"] == "ext"
    rows = {r["ip"]: r for r in blk["rows"]}
    t = blk["totals"]
    assert t["ips"] == blk["rows_total"] == len({s.ip for s in live.signins}) == blk["rows_kept"] + blk["other"]["ips"]
    assert t["sign_ins"] == len(live.signins) and t["blocked"] == sum(1 for s in live.signins if s.error_code in BLOCK_CODES)
    # the 40-name enumeration agent: a spray, new to the baseline, likely malicious on its own and by its sessions
    agent = rows["192.0.2.140"]
    assert blk["rows"][0]["ip"] == "192.0.2.140"
    assert (agent["aggressiveness"], agent["baseline"], agent["verdict"], agent["threat_verdict"]) == \
        ("spray", "new", "likely_malicious", "likely_malicious")
    assert agent["account_names_tried"] >= 30 and agent["implicated_sessions"] >= 1
    assert any(tq.startswith("T1110") for tq, _ in agent["attack_types"]) and agent["time_to_detect"] == 0
    # the office address many users share: anomalous sessions pass through it, but it did not bring them
    office = rows["203.0.113.45"]
    assert (office["aggressiveness"], office["baseline"], office["threat_verdict"]) == ("shared", "returning", "benign")
    assert office["anomalous_sessions"] >= 1 and office["implicated_sessions"] == 0 and not office["attack_types"]
    # the IP's own verdict, profile and findings are the IP scan's
    for ip in ("192.0.2.140", "203.0.113.45", "192.0.2.150"):
        sc = scan(aggs, live.signins, ip, state)["scan"]
        r = rows[ip]
        assert (r["verdict"], r["risk_score"], r["findings"]) == (sc["verdict"], sc["risk_score"], sc["findings"])
        assert {k: r[k] for k in sc["profile"]} == sc["profile"]
        # the scan carries the same time lapse of the IP's sign-ins
        cols = slice(1, TL_COLS.index("sessions_started"))
        assert [x[cols] for x in sc["timeline"]["rows"] if x[1]] == [x[cols] for x in r["timeline"]["rows"] if x[1]]
    # blocks: first block, time to block, successes after it
    blocked = [r for r in blk["rows"] if r["blocked"]]
    assert blocked and all(r["time_to_block"] >= 0 and r["block_code"] in BLOCK_CODES for r in blocked)
    assert all(r["success_after_block"] <= r["ip_success_after_block"] for r in blk["rows"])
    assert all(r["identities_after_block"] <= len({s.entity for s in live.signins if s.ip == r["ip"]
                                                   and s.error_code in BLOCK_CODES}) for r in blocked)
    assert t["detected_ips"] >= 1 and sum(t["detected_by"].values()) == t["detected_ips"]
    # time lapse: the columns add up to the row's counts; every bucket inside the row's span
    for r in blk["rows"]:
        tl = r["timeline"]
        col = lambda k: sum(x[TL_COLS.index(k)] for x in tl["rows"])  # noqa: E731
        assert (col("sign_ins"), col("succeeded"), col("failed"), col("interrupted"), col("blocked")) == \
            (r["sign_ins"], r["successes"], r["failures"], r["interrupts"], r["blocked"])
        assert col("failed") == sum(col(f"err_{c}") for c in blk["timeline"]["error_classes"])
        assert col("sessions_started") == r["sessions"] and col("anomalous_started") == r["anomalous_sessions"]
        assert all(0 <= x[0] < tl["nb"] <= 400 for x in tl["rows"]) and tl["t0"] % tl["step"] == 0
    # series and compare
    assert blk["unit"] == "hour" and len(blk["series"]["sign_ins"]) == blk["buckets"]
    assert sum(blk["series"]["sign_ins"]) == t["sign_ins"] and blk["compare"]["mode"] == "halves"
    assert sum(blk["compare"]["metrics"]["sign_ins"]) == t["sign_ins"]
    assert {a["technique"] for a in blk["attack_types"]} >= {"T1110.003 Brute Force: Password Spraying"}
    json.dumps(blk)  # JSON-ready


def test_threat_ips_caps_and_counters(tmp_path, monkeypatch):
    """Every cap has a counter: rows beyond ips_top go to "other", time lapses beyond the points cap
    are dropped with timeline_omitted, and the row order decides which."""
    from entraprint import ipstats
    monkeypatch.setattr(ipstats, "IPS_ANOMALOUS_MAX", 5)
    monkeypatch.setattr(ipstats, "TL_POINTS_MAX", 60)
    from entraprint import enrich
    from entraprint.engine import Records, build_baseline, detect
    from entraprint.parser import iter_records
    bfile, lfile = generate(tmp_path / "s", seed=7)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = Config(ips_top=3)
    state = build_baseline(base.aggs(cfg), cfg)
    aggs = live.aggs(cfg)
    blk = enrich.finish(detect(aggs, state), enrich.Context(cfg, state, aggs, live.signins))["blocks"]["ips"]
    assert blk["rows_kept"] == 5 + 3 == len(blk["rows"]) and blk["caps"]["top"] == 3
    assert blk["other"]["ips"] == blk["rows_total"] - 8 and blk["other"]["anomalous_ips"] == blk["rows_anomalous"] - 5
    assert blk["other"]["sign_ins"] + sum(r["sign_ins"] for r in blk["rows"]) == blk["totals"]["sign_ins"]
    tl = blk["timeline"]
    assert tl["omitted_rows"] >= 1 and tl["points"] <= 60 and tl["rows_with"] + tl["omitted_rows"] == len(blk["rows"])
    assert sum(1 for r in blk["rows"] if r["timeline_omitted"]) == tl["omitted_rows"]
    assert all((r["timeline"] is None) == r["timeline_omitted"] for r in blk["rows"])


def test_threat_ips_baseline_ip_history(tmp_path):
    """The baseline remembers its IPs and networks (state.ext["ipseen"], bounded); a learning run
    never makes its own IPs (or networks) known, so learning, not learning and re-scoring give the
    same classes; an older baseline falls back to the identities' IPs; an IP scan run has a block for
    the scanned IP only."""
    from entraprint import enrich, ipstats
    from entraprint.engine import State, detect
    from entraprint.ipscan import scan
    plain = _ips_run(tmp_path / "plain")[0]
    blk, state, live, aggs, base = _ips_run(tmp_path, learn=True)
    classes = {r["ip"]: (r["baseline"], r["seen_ok"]) for r in plain["rows"]}
    assert {r["ip"]: (r["baseline"], r["seen_ok"]) for r in blk["rows"]} == classes
    assert {"returning", "new", "new_in_known_net"} <= {c for c, _ in classes.values()}
    seen = state.ext["ipseen"]
    assert set(seen["ips"]) >= {ipstats.norm(s.ip) for s in base.signins}
    assert "203.0.113.0/24" in seen["nets"] and seen["evicted"] == {"ips": 0, "nets": 0}
    state.save(tmp_path / "st")
    again = State.load(tmp_path / "st")
    assert again.ext["ipseen"]["ips"] == json.loads(json.dumps(seen["ips"]))
    rep = enrich.finish(detect(aggs, again, detail=True), enrich.Context(again.cfg, again, aggs, live.signins))
    assert {r["ip"]: r["baseline"] for r in rep["blocks"]["ips"]["rows"]} == {r["ip"]: r["baseline"] for r in blk["rows"]}
    assert {r["ip"]: r["baseline"] for r in blk["rows"]}["192.0.2.140"] == "new"
    # bounded: the oldest last sign-in goes first, and is counted
    st = State(again.cfg, again.embedder_name, again.profiles, again.store)
    with_cap = ipstats.IPSEEN_MAX
    try:
        ipstats.IPSEEN_MAX = 10
        st.ext = {}
        ipstats.remember(st, aggs)
    finally:
        ipstats.IPSEEN_MAX = with_cap
    assert len(st.ext["ipseen"]["ips"]) == 10 and st.ext["ipseen"]["evicted"]["ips"] > 0
    # an older baseline (no ipseen): the identities' successful IPs and their networks
    again.ext.pop("ipseen")
    old = enrich.finish(detect(aggs, again), enrich.Context(again.cfg, again, aggs, live.signins))["blocks"]["ips"]
    assert old["baseline_source"] == "profiles" and {r["baseline"] for r in old["rows"]} <= {"returning", "new_in_known_net", "new"}
    # an IP scan with the baseline: the block covers the scanned IP
    out = scan(aggs, live.signins, "192.0.2.150", again)
    rep = enrich.finish(out["report"], enrich.Context(again.cfg, again, out["aggs"], live.signins, mode="ipscan",
                                                      target={"ip": "192.0.2.150"}))
    b = rep["blocks"]["ips"]
    assert b["target"] == "192.0.2.150" and [r["ip"] for r in b["rows"]] == ["192.0.2.150"]
    assert b["rows"][0]["verdict"] == out["scan"]["verdict"]


def test_threat_ips_timeline_step():
    from entraprint.ipstats import TL_BUCKETS_MAX, timeline_step
    assert [timeline_step(0, s) for s in (0, 7200, 7201, 28800, 172800, 14 * 86400, 30 * 86400)] == \
        [60, 60, 300, 300, 900, 3600, 86400]
    g = timeline_step(0, 2000 * 86400)
    assert g % 86400 == 0 and 2000 * 86400 // g + 1 <= TL_BUCKETS_MAX
    # every step divides the larger ones (the page re-bins exactly)
    steps = [60, 300, 900, 3600, 86400]
    assert all(b % a == 0 for i, a in enumerate(steps) for b in steps[i:])


@pytest.mark.parametrize("stale", [False, True])
def test_threat_ips_old_baseline_seeded_on_learn(tmp_path, stale):
    """A baseline that predates its IP history (no ext["ipseen"], or one of another version): its
    first learning run seeds the history from the identities' IPs before folding the window in, so
    no class gets worse, and the source says the history is partial."""
    from entraprint import enrich
    from entraprint.engine import Records, build_baseline, detect
    from entraprint.parser import iter_records
    bfile, lfile = generate(tmp_path / "s", seed=7)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = Config()
    aggs = live.aggs(cfg)

    def run(learn):
        st = build_baseline(base.aggs(cfg), cfg)
        if stale:
            st.ext["ipseen"]["version"] = -1
        else:
            st.ext.pop("ipseen")
        rep = enrich.finish(detect(aggs, st, detail=True, learn=learn),
                            enrich.Context(cfg, st, aggs, live.signins, learn=learn))
        return rep["blocks"]["ips"], st
    old, _ = run(False)
    learned, st = run(True)
    assert old["baseline_source"] == "profiles" and learned["baseline_source"] == "profiles+ext"
    assert st.ext["ipseen"]["seeded"]["ips"] >= 1
    assert {r["ip"]: r["baseline"] for r in learned["rows"]} == {r["ip"]: r["baseline"] for r in old["rows"]}
    # and the next run (learning again, from the saved state) keeps them
    again = enrich.finish(detect(aggs, st), enrich.Context(cfg, st, aggs, live.signins))["blocks"]["ips"]
    assert {r["ip"]: r["baseline"] for r in again["rows"]} == {r["ip"]: r["baseline"] for r in old["rows"]}


def _si(ts, entity, ip, code=0, **kw):
    from entraprint.parser import SignIn
    return SignIn(ts=ts, id=f"{entity}-{ts}", category="SignInLogs", kind="user", entity=entity, display=entity,
                  app_id="a", app="Office", resource_id="r", resource="Graph", ip=ip, asn=64500, country="AU",
                  client="Browser", interactive=True, error_code=code, **kw)


def _ips_block(signins, state=None):
    from types import SimpleNamespace
    from entraprint import ipstats
    ctx = SimpleNamespace(cfg=Config(), mode="full", target=None, signins=signins, state=state, aggs=[], prog=None)
    return ipstats.build({"anomalies": []}, ctx)


def test_threat_ips_spray_needs_five_failed_targets():
    """An IP is a spray from SPRAY_MIN_TARGETS (5) identities or names with only failures: 4 is
    focused, 5 is a spray (README, Threat IPs)."""
    from entraprint import ipstats
    t = 1_800_000_000.0
    assert ipstats.SPRAY_MIN_TARGETS == 5

    def aggr(n):
        xs = [_si(t + 60 * i, f"u{i}@x", "198.51.100.9", 50126) for i in range(n)]
        return _ips_block(xs)["rows"][0]["aggressiveness"]
    assert aggr(4) == "focused"
    assert aggr(5) == "spray"


def test_threat_ips_success_after_block_is_per_identity():
    """A block refuses one identity's sign-in, not the IP: on a shared IP, user A's Conditional
    Access block does not make user B's later success a success after a block; A's own does."""
    t = 1_800_000_000.0
    xs = [_si(t, "a@x", "198.51.100.9", 53003), _si(t + 60, "b@x", "198.51.100.9"),
          _si(t + 120, "b@x", "198.51.100.9"), _si(t + 600, "a@x", "198.51.100.9")]
    blk = _ips_block(xs)
    r = blk["rows"][0]
    assert (r["blocked"], r["block_code"], r["success_after_block"], r["identities_after_block"]) == (1, 53003, 1, 1)
    assert r["ip_success_after_block"] == 3
    assert blk["totals"]["success_after_block"] == 1 and blk["totals"]["ip_success_after_block"] == 3
    assert sum(blk["compare"]["metrics"]["success_after_block"]) == 1


def test_threat_ips_days_mode_and_networks():
    """A window over 2 days is per day; the tiles compare the last 24 h with the 24 h before (not a
    partial calendar day). IPv6 groups by /48, IPv4-mapped IPv6 as its IPv4 /24; 700016 is app
    probing, not an unknown account."""
    from entraprint import ipstats
    hi = 1_800_000_000.0 - 1_800_000_000.0 % 86400 + 300   # 00:05 UTC
    xs = [_si(hi - 3 * 86400, "a@x", "2001:db8:1:2::5"), _si(hi - 30 * 3600, "a@x", "2001:db8:1:ff::9"),
          _si(hi - 3600, "a@x", "::ffff:192.0.2.7", 700016), _si(hi, "b@x", "192.0.2.8", 50034)]
    blk = _ips_block(xs)
    assert blk["unit"] == "day" and len(blk["series"]["sign_ins"]) == blk["buckets"] == 4
    cmp = blk["compare"]
    assert cmp["mode"] == "days" and cmp["ranges"] == [[hi - 2 * 86400, hi - 86400], [hi - 86400, hi]]
    assert cmp["metrics"]["sign_ins"] == [1, 2] and cmp["labels"] == ["previous 24 h", "last 24 h"]
    assert ipstats.net_of("2001:db8:1:2::5") == ipstats.net_of("2001:db8:1:ff::9") == "2001:db8:1::/48"
    assert ipstats.norm("::ffff:192.0.2.7") == "192.0.2.7" and ipstats.net_of("::ffff:192.0.2.7") == "192.0.2.0/24"
    assert ipstats.net_of("::") == ipstats.net_of("::1") == ipstats.net_of("127.0.0.1") == ""
    rows = {r["ip"]: r for r in blk["rows"]}
    assert set(rows) == {"2001:db8:1:2::5", "2001:db8:1:ff::9", "192.0.2.7", "192.0.2.8"}
    assert ipstats.error_class(700016) == "unknown_app" and ipstats.error_class(50034) == "unknown_account"
    c = ipstats.TL_COLS
    assert sum(x[c.index("err_unknown_app")] for x in rows["192.0.2.7"]["timeline"]["rows"]) == 1
    assert sum(x[c.index("err_unknown_account")] for x in rows["192.0.2.8"]["timeline"]["rows"]) == 1


# ---- search box and IP scan over ranges (target.py, ipscan.py, lookup.py)

TARGET_CASES = ["192.0.2.140", "192.0.2.160/30", "192.0.2.161/30", "10.0.0.0/8", "10.1.0.0/16", "2001:DB8:0:0:1::1",
                "2001:db8::/48", "2001:db8::/32", "::ffff:1.2.3.4", "::ffff:102:304", "1.2.3.4:80", "example.com", "01.2.3.4",
                "1.2.3.4/33", "1.2.3.4/0x", "2001:db8:0:0:0:0:2:1/64", "1:0:0:2:0:0:3:4", "fe80::1%eth0", " 192.0.2.7 ", ""]


def test_target_grammar_and_page_parity():
    """target.parse_targets: normalised, sorted, de-duplicated ranges; strict errors; at most 16.
    The page's port (splunk/ui/src/app/target.js) gives the same answer on every case."""
    import shutil
    import subprocess
    from entraprint.target import MAX_TARGETS, SEARCH_MIN_PREFIX, Target, TargetError, parse_targets, split_items
    cidrs, query, errors = parse_targets(split_items("192.0.2.160/30, 192.0.2.140 2001:DB8::1:0:0:1/64,192.0.2.140/32"))
    assert cidrs == ["192.0.2.140/32", "192.0.2.160/30", "2001:db8::/64"] and len(query) == 4 and errors == []
    code = lambda x, m=None: [e["code"] for e in (parse_targets([x], m) if m else parse_targets([x]))[2]]  # noqa: E731
    assert code("10.0.0.0/8") == ["too_broad"] and code("10.0.0.0/8", SEARCH_MIN_PREFIX) == []
    assert code("::ffff:1.2.3.4") == code("::ffff:102:304") == ["mapped"]
    assert code("1.2.3.4:80") == code("01.2.3.4") == ["address"] and code("example.com") == ["chars"]
    many = parse_targets([f"198.51.100.{i}" for i in range(18)])
    assert len(many[0]) == MAX_TARGETS and many[2] == [{"item": "198.51.100.16", "code": "too_many"}]
    assert parse_targets(["", " "])[2] == [{"item": "", "code": "empty"}]
    t = Target.parse(["192.0.2.140", "192.0.2.160/30, 2001:db8::/48"])
    assert t.single is None and t.label == "192.0.2.140, 192.0.2.160/30, 2001:db8::/48"
    assert t.contains("192.0.2.163") and not t.contains("192.0.2.164") and t.contains("2001:db8:0:ffff::9")
    assert Target.parse("192.0.2.140/32").single == "192.0.2.140"
    with pytest.raises(TargetError, match="too broad"):
        Target.parse("10.0.0.0/8")
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    ui = Path(__file__).resolve().parents[1] / "splunk" / "ui"
    js = ("import('./src/app/target.js').then((t) => { const cases = JSON.parse(process.argv[1]);"
          " console.log(JSON.stringify(cases.map((c) => { const r = t.parseTargets([c]); return [r.cidrs, r.errors]; })),"
          " JSON.stringify(cases.map((c) => t.normIp(c)))); })")
    out = subprocess.run([node, "-e", js, json.dumps(TARGET_CASES)], cwd=ui, capture_output=True, text=True, check=True).stdout.split()
    py = [[c, e] for c, _, e in (parse_targets([x]) for x in TARGET_CASES)]
    assert json.loads(out[0]) == py

    import ipaddress
    expect = []
    for x in TARGET_CASES:
        try:
            expect.append(str(ipaddress.ip_address(x.strip().split("%", 1)[0])))
        except ValueError:
            expect.append(None)
    assert json.loads(out[1]) == expect


def test_ipscan_several_targets(tmp_path):
    """Several addresses and ranges: the sessions with any sign-in from the set, a combined
    verdict, and a row per range and per address seen; one address keeps the single-IP shape."""
    from entraprint.engine import Records, State
    from entraprint.ipscan import scan
    from entraprint.parser import iter_records
    from entraprint.target import TargetError
    base, live = generate(tmp_path, seed=7)
    recs = Records()
    recs.add(iter_records([live]))
    aggs = recs.aggs(Config())
    one = scan(aggs, recs.signins, "192.0.2.140")["scan"]
    assert set(one) >= {"ip", "compare", "profile", "sessions", "findings", "verdict", "risk_score", "worst_session"}
    assert "by_target" not in one and "ips" not in one["sessions"][0] and one["target"]["single"] == "192.0.2.140"
    rng = scan(aggs, recs.signins, "192.0.2.160/30")["scan"]
    both = scan(aggs, recs.signins, "192.0.2.160/30, 192.0.2.140")["scan"]
    assert both["ip"] == "192.0.2.140, 192.0.2.160/30" and both["target"]["cidrs"] == ["192.0.2.140/32", "192.0.2.160/30"]
    assert {s["session_id"] for s in both["sessions"]} == {s["session_id"] for s in one["sessions"]} | {s["session_id"] for s in rng["sessions"]}
    assert [t["cidr"] for t in both["by_target"]] == ["192.0.2.140/32", "192.0.2.160/30"]
    assert both["by_target"][1]["addresses"] == 4 and both["addresses_seen"] == 5 and both["addresses_omitted"] == 0
    by_ip = {r["ip"]: r for r in both["addresses"]}
    assert by_ip["192.0.2.140"]["verdict"] == one["verdict"] == "likely_malicious"
    assert by_ip["192.0.2.140"]["sign_ins"] == one["profile"]["sign_ins"]
    assert both["verdict"] == "likely_malicious" and both["risk_score"] >= max(r["risk_score"] for r in both["addresses"])
    assert both["profile"]["sign_ins"] == sum(r["sign_ins"] for r in both["addresses"])
    assert all(s["ips"] and s["from_ip"]["sign_ins"] > 0 for s in both["sessions"])
    # the range on its own: a spray spread over four addresses, each with a few failures
    assert rng["verdict"] in ("suspicious", "likely_malicious") and rng["profile"]["identities_failed_only"] >= 10
    assert any("never succeeded from these addresses" in f["text"] for f in rng["findings"])
    # nothing from the range: an empty result, not an error
    none = scan(aggs, recs.signins, "240.10.0.0/16")["scan"]
    assert none["sessions"] == [] and none["verdict"] == "benign" and none["addresses_seen"] == 0
    for bad, what in (("10.0.0.0/8", "too broad"), (",".join(f"198.51.100.{i}" for i in range(17)), "more than 16"),
                      ("192.0.2.1/33", "prefix"), ("", "no address")):
        with pytest.raises(TargetError, match=what):
            scan(aggs, recs.signins, bad)
    # with the baseline: detect's report on the selected sessions, with the lookup block
    st = build_baseline(Records.aggs(_recs(base), Config()), Config())
    st.save(tmp_path / "st")
    st = State.load(tmp_path / "st")
    out = scan(aggs, recs.signins, "192.0.2.160/30, 192.0.2.140", st)
    assert out["scan"]["compare"] and out["report"]["sessions"] == len(out["scan"]["sessions"]) and out["scan"]["target"]["without_baseline"] == []
    from entraprint.enrich import Context, finish
    rep = finish(out["report"], Context(st.cfg, st, out["aggs"], recs.signins, recs.audits, mode="ipscan",
                                        target={"ip": out["scan"]["ip"], "cidrs": out["scan"]["target"]["cidrs"]}))
    lk = rep["blocks"]["lookup"]
    assert lk["sessions"] == len(rep["results"]) == len(out["scan"]["sessions"]) and lk["capped_sessions"] == 0
    assert all(r["lookup"]["ips"] and r["lookup"]["ips_more"] == 0 for r in rep["results"])
    assert all(any(ip == "192.0.2.140" or ip.startswith("192.0.2.16") for ip in r["lookup"]["ips"]) for r in rep["results"])
    # overlapping targets: each target's row counts every address it holds (a /32 inside a /24
    # equals the address scanned alone, not 0 because the /24 came first)
    ov = scan(aggs, recs.signins, "192.0.2.0/24, 192.0.2.140")["scan"]
    row = {t["cidr"]: t for t in ov["by_target"]}
    assert row["192.0.2.140/32"]["sign_ins"] == one["profile"]["sign_ins"] > 0
    assert row["192.0.2.140/32"]["verdict"] == one["verdict"] and row["192.0.2.140/32"]["addresses"] == 1
    assert row["192.0.2.140/32"]["sessions"] == len(one["sessions"])
    assert row["192.0.2.0/24"]["addresses"] == ov["addresses_seen"] and row["192.0.2.0/24"]["riskiest"]
    assert {r["ip"]: r for r in ov["addresses"]}["192.0.2.140"]["cidrs"] == ["192.0.2.0/24", "192.0.2.140/32"]


def _recs(path):
    from entraprint.engine import Records
    from entraprint.parser import iter_records
    r = Records()
    r.add(iter_records([path]))
    return r


def test_ipscan_command_and_cli_several_targets(tmp_path):
    """entraprintipscan ip="a,b/30" and entraprint ipscan --ip a --ip b/30: the breakdown; bad
    targets give a clear message."""
    import subprocess
    import sys
    from entraprint.parser import iter_records
    from entraprint.splunk_app import write_app
    root, _ = write_app(tmp_path / "app")
    base, live = generate(tmp_path, seed=7)
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state")}
    lraw = [json.dumps(r) for r in iter_records([live])]
    rows = _chunked(root / "bin" / "entraprintipscan.py", ["ip=192.0.2.140,192.0.2.160/30", "compare=f"], lraw, env, chunk=4000)
    head = _scan_head(rows)
    assert rows[0]["ip"] == "192.0.2.140, 192.0.2.160/30" and len(head["by_target"]) == 2 and head["addresses_seen"] == 5
    with pytest.raises(AssertionError, match="(?i)too broad"):
        _chunked(root / "bin" / "entraprintipscan.py", ["ip=10.0.0.0/8", "compare=f"], lraw, env, chunk=4000)
    # a /24 comes in parts; output=summary is one row without the per-session list
    big = _chunked(root / "bin" / "entraprintipscan.py", ["ip=192.0.2.0/24", "compare=f"], lraw, env, chunk=4000)
    big_head = [r for r in big if r["session_id"] == "_ipscan"]
    assert len(big_head) > 1 and json.loads(big_head[0]["json"])["parts"] == len(big_head)
    summ = _chunked(root / "bin" / "entraprintipscan.py", ["ip=192.0.2.0/24", "compare=f", "output=summary"], lraw, env, chunk=4000)
    assert len(summ) == 1 and summ[0]["session_id"] == "_ipscan"
    sj = json.loads(summ[0]["json"])
    assert sj["sessions"] == len(_scan_head(big)["sessions"]) and sj["verdict"] == _scan_head(big)["verdict"] and "findings" in sj
    run = lambda *a: subprocess.run([sys.executable, "-m", "entraprint", *a], capture_output=True, text=True)  # noqa: E731
    out = run("ipscan", str(live), "--ip", "192.0.2.140", "--ip", "192.0.2.160/30", "--report", str(tmp_path / "r.json"))
    assert out.returncode == 0, out.stderr
    assert "192.0.2.160/30: 4 addresses seen" in out.stdout and "5 addresses seen" in out.stdout
    assert json.loads((tmp_path / "r.json").read_text())["target"]["cidrs"] == ["192.0.2.140/32", "192.0.2.160/30"]
    bad = run("ipscan", str(live), "--ip", "192.0.2.140,2001:db8::/32")
    assert bad.returncode != 0 and "too broad" in bad.stderr


def test_lookup_step_indexes_each_session(tmp_path):
    """The lookup POST step: every IP, app and app id of each session (capped and counted), a
    user's object id, and the report block the page reads as run.x.lookup."""
    from entraprint.enrich import Context, finish
    from entraprint.lookup import CAPS, ST_CAPS, norm_ip
    from entraprint.storage import ok_ips
    from entraprint.uidata import ui_rows
    base, live = generate(tmp_path, seed=7)
    st = build_baseline(_recs(base).aggs(Config()), Config())
    recs = _recs(live)
    aggs = recs.aggs(st.cfg)
    report = finish(detect(aggs, st, detail=True), Context(st.cfg, st, aggs, recs.signins, recs.audits))
    blk = report["blocks"]["lookup"]
    # the tenant has storage sessions: the storage caps are in the block (lookup.py)
    assert blk["sessions"] == len(report["results"]) == len(aggs) and blk["caps"] == {**CAPS, **ST_CAPS} and blk["ips"] > 50
    by = {a.session_id: a for a in aggs}
    for r in report["results"]:
        lk = r["lookup"]
        a = by[r["session_id"]]
        if a.st:   # Azure Storage: its kept caller addresses join the index, the rest of ip_count in ips_more
            seen = {norm_ip(ip) for ip in list(a.st["_ips_seen"]) + list(a.st.get("ips") or ()) + list(ok_ips(a.st))}
            assert lk["st_ips"] == len(seen) and seen <= set(lk["ips"]) | {e.ip for e in a.edges}
            assert lk["ips_more"] == max(0, a.st["ip_count"] - len(seen))
            continue
        # sign-in edges, plus the Key Vault caller addresses
        want = {norm_ip(e.ip) for e in a.edges if e.ip} | {norm_ip(ip) for ip in (a.kv or {}).get("ips") or () if ip}
        assert len(lk["ips"]) + lk["ips_more"] == len(want)
    jane = next(r for r in report["results"] if r["entity"] == "jane.citizen@contoso.com.au")
    assert jane["lookup"]["object_ids"] and "192.0.2.77" in jane["lookup"]["ips"]
    sp = next(r for r in report["results"] if r["kind"] == "sp")
    assert sp["lookup"]["app_ids"] and not sp["lookup"]["object_ids"]
    rows = list(ui_rows(report, recs, 0, "default"))
    assert any(r["session_id"] == "_x:lookup" for r in rows)
    assert all("lookup" in json.loads(r["json"]) for r in rows if not r["session_id"].startswith("_"))


# ---- Splunk ES context (escontext.py): the lookup scope and the run-scoped ip_intel feed

def test_escontext_feed_validation():
    """threat_ips= entries are canonical, global, IPv4 at least /16, IPv6 at least /32, and at
    most FEED_MAX: anything else is refused with its reason, never cut or fixed silently."""
    from entraprint import escontext as E
    assert E.parse_feed(" 198.51.100.7, 203.0.113.0/24;2001:DB8::1 198.51.100.7 ") == [
        "198.51.100.7", "203.0.113.0/24", "2001:db8::1"]
    assert E.parse_feed("192.0.2.9/32") == ["192.0.2.9"] and E.parse_feed(None) == [] and E.parse_feed("") == []
    for bad, why in [("10.1.2.3", "not a global"), ("192.168.0.0/16", "not a global"), ("8.0.0.0/8", "wider than /16"),
                     ("2001::/16", "wider than /32"), ("198.51.100.1/24", "not an IP"), ("1.2.3", "not an IP"),
                     ('1.2.3.4" OR index=*', "not an IP"), ("fe80::1", "not a global"), ("100.64.0.0/16", "not a global")]:
        with pytest.raises(ValueError, match=why):
            E.parse_feed(bad)
    with pytest.raises(ValueError, match="at most 1000"):
        E.parse_feed(",".join(f"198.51.{i // 250}.{i % 250 + 1}" for i in range(1001)))
    assert E.run_threat_ips(["203.0.113.0/24"], ["198.51.100.7", "203.0.113.0/24"]) == ["203.0.113.0/24", "198.51.100.7"]


def test_escontext_scope_is_ordered_and_bounded():
    from entraprint import escontext as E
    rows = [{"session_id": "a", "entity": "a@x.com", "kind": "user", "types": [], "risk": 0},
            {"session_id": "b", "entity": "b@x.com", "kind": "user", "types": ["OUTLIER"], "risk": 7},
            {"session_id": "c", "entity": "probe:AS1", "kind": "probe", "types": ["OUTLIER"], "risk": 9},
            {"session_id": "d", "entity": "sp:1", "kind": "sp", "types": [], "risk": 0}]
    ips = {"a": ["198.51.100.1", "10.0.0.1"], "b": ["198.51.100.2", "198.51.100.1"], "c": ["203.0.113.5"],
           "d": ["2001:db8::1"]}
    s = E.scope(rows, ips, max_ips=3, max_users=1)
    assert s["ips"] == ["203.0.113.5", "198.51.100.1", "198.51.100.2"]  # anomalous, then risk, sessions, value
    assert (s["ips_total"], s["ips_cut"], s["anomalous_ips"]) == (4, 1, 3)  # 10.0.0.1 is never looked up
    assert s["users"] == ["b@x.com"] and (s["users_total"], s["users_cut"]) == (2, 1)  # probes and apps are not users


def test_escontext_block_and_run_scoped_feed(tmp_path):
    """The POST step puts the scope in report.blocks.escontext; a feed entry gives the sessions
    that used it the threat_intel_ip signal and es_ti, and is recorded with its sha256."""
    from entraprint import enrich
    from entraprint import escontext as E
    from entraprint.engine import Records, build_baseline, detect
    from entraprint.parser import iter_records
    bfile, lfile = generate(tmp_path / "s", seed=7)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = Config()
    state = build_baseline(base.aggs(cfg), cfg)
    aggs = live.aggs(cfg)
    r = enrich.finish(detect(aggs, state, detail=True), enrich.Context(cfg, state, aggs, live.signins))
    blk = r["blocks"]["escontext"]
    assert blk["version"] == 1 and blk["feed"] == {"entries": 0, "sha256": None, "static_entries": 0,
                                                   "hit_ips": [], "hit_ips_cut": 0, "hit_sessions": 0}
    sc = blk["scope"]
    assert sc["ips"] and sc["users"] and sc["ips_cut"] == 0 and sc["anomalous_ips"] <= len(sc["ips"])
    assert all(E.is_global(__import__("ipaddress").ip_address(x)) for x in sc["ips"])
    anomalous = {a["entity"] for a in r["anomalies"]}
    assert set(sc["users"][:sc["anomalous_users"]]) <= anomalous
    json.dumps(blk)  # JSON-ready

    clean = next(x for x in r["results"] if not x["types"] and x["kind"] == "user")
    ip = sorted({e["ip"] for e in clean["edges"]})[0]
    cfg2 = Config()
    feed = E.parse_feed(ip)
    cfg2.threat_ips = E.run_threat_ips([], feed)
    state.cfg = cfg2
    aggs = live.aggs(cfg2)
    r2 = enrich.finish(detect(aggs, state, detail=True),
                       enrich.Context(cfg2, state, aggs, live.signins, data={"ti_feed": feed, "ti_static": 0}))
    f = r2["blocks"]["escontext"]["feed"]
    assert f["entries"] == 1 and f["sha256"] == E.feed_sha256(feed) and f["hit_ips"] == [ip] and f["hit_sessions"] >= 1
    x = next(y for y in r2["results"] if y["session_id"] == clean["session_id"])
    assert x["es_ti"] == [ip] and "threat_intel_ip" in [s["kind"] for s in x["signals"]]
    assert sum(1 for y in r2["results"] if y.get("es_ti")) == f["hit_sessions"]


def test_escontext_commands_threat_ips_and_ips(tmp_path):
    """entraprintstate action=ips lists the collected IPs; action=detect threat_ips= feeds one run
    only (the baseline's config is unchanged); learn=t with a feed and a bad entry are refused;
    entraprintdetect threat_ips= gives the same anomalies as action=detect."""
    from entraprint.parser import iter_records
    from entraprint.splunk_app import write_app
    root, _ = write_app(tmp_path / "app")
    base, live = generate(tmp_path, seed=7)
    nonp = tmp_path / "nonp"
    nonp.mkdir()
    (nonp / "numpy.py").write_text("raise ImportError('no numpy, as in Splunk')\n")
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state"), "PYTHONPATH": str(nonp)}
    bin_ = root / "bin"
    braw = [json.dumps(r) for r in iter_records([base])][::-1]
    lraw = [json.dumps(r) for r in iter_records([live])][::-1]
    st = lambda *a: _chunked(bin_ / "entraprintstate.py", ["baseline=es", *a], [], env)  # noqa: E731
    _chunked(bin_ / "entraprintcollect.py", ["purpose=baseline", "baseline=es"], braw, env, chunk=4000)
    st("action=build")
    _chunked(bin_ / "entraprintcollect.py", ["purpose=live", "baseline=es"], lraw, env, chunk=4000)
    ips = json.loads(st("action=ips")[0]["json"])
    assert ips["total"] == len(ips["ips"]) and ips["cut"] == 0 and ips["ips"][0][1] >= ips["ips"][-1][1]
    plain = st("action=detect")
    blk = lambda rows: json.loads(next(r for r in rows if r["session_id"] == "_x:escontext")["json"])["block"]  # noqa: E731
    sess = lambda rows: {j["session_id"]: j for j in (json.loads(r["json"]) for r in rows[1:]  # noqa: E731
                                                       if not r["session_id"].startswith("_x:"))}
    clean = next(j for j in sess(plain).values() if not j["types"] and j["kind"] == "user")
    ip = sorted({e["ip"] for e in clean["edges"]})[0]
    fed = st("action=detect", f"threat_ips={ip},203.0.113.0/24")
    f = blk(fed)["feed"]
    assert f["entries"] == 2 and ip in f["hit_ips"] and ip in sess(fed)[clean["session_id"]]["es_ti"]
    assert "threat_intel_ip" in [s["kind"] for s in sess(fed)[clean["session_id"]]["signals"]]
    assert json.loads(st("action=info")[0]["json"])["cfg"]["threat_ips"] == []  # never saved
    assert "es_ti" not in sess(st("action=detect"))[clean["session_id"]]       # the next run has no feed
    with pytest.raises(AssertionError, match="cannot be combined with learn"):
        st("action=detect", "learn=t", f"threat_ips={ip}")
    with pytest.raises(AssertionError, match="not a global address"):
        st("action=detect", "threat_ips=10.0.0.1")
    one = _chunked(bin_ / "entraprintdetect.py", ["baseline=es", "output=ui", f"threat_ips={ip},203.0.113.0/24"], lraw, env)
    key = lambda rows: sorted((k, j["types"] and j["analysis"]["risk_score"]) for k, j in sess(rows).items())  # noqa: E731
    assert key(one) == key(fed) and blk(one)["feed"] == f


def test_ui_rows_carry_what_the_graph_presets_and_table_need(tmp_path):
    """The identity graph's Dim mode, presets and Table view run on the page from the
    entraprintdetect output=ui session rows: they need the verdict and risk (anomalies), identity
    kind, start, types and edges (with failed counts). On the synthetic tenant every preset matches something."""
    import json as _json
    from entraprint import enrich
    from entraprint.engine import Records, build_baseline, detect
    from entraprint.parser import iter_records
    from entraprint.uidata import ui_rows
    bfile, lfile = generate(tmp_path / "s", seed=7)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = Config()
    state = build_baseline(base.aggs(cfg), cfg)
    aggs = live.aggs(cfg)
    report = enrich.finish(detect(aggs, state, detail=True), enrich.Context(cfg, state, aggs, live.signins))
    rows = [_json.loads(r["json"]) for r in ui_rows(report, live, 0, "default")
            if r["session_id"] != "_run" and not r["session_id"].startswith("_x:")]
    assert rows
    for r in rows:
        assert {"session_id", "entity", "kind", "start", "types", "edges"} <= set(r)
        # anomalies carry the triage; a normal session has none and the page reads it as benign, risk 0
        assert ("analysis" in r) == bool(r["types"])
        if r["types"]:
            assert r["analysis"]["verdict"] in ("benign", "suspicious", "likely_malicious")
            assert 0 <= r["analysis"]["risk_score"] <= 10
    verdicts = {r["analysis"]["verdict"] for r in rows if r["types"]}
    assert {"suspicious", "likely_malicious"} <= verdicts                       # Likely malicious, Suspicious or worse
    assert any("CLUSTER" in r["types"] for r in rows)                           # CLUSTER members
    assert any(r["types"] for r in rows)                                        # Anomalous
    assert any(e.get("failed", 0) > 0 for r in rows for e in r["edges"])        # Failed sign-ins
    assert {"sp", "mi"} & {r["kind"] for r in rows}                             # Workload identities


# ---------------------------------------------------------------- export and import (transfer.py)

def test_cli_ui_report_is_the_pages_report_json(demo_data, tmp_path):
    """detect --ui-report writes the page's Report JSON: the rows Splunk returns, versioned, valid."""
    import shutil
    import subprocess
    from entraprint import __version__
    from entraprint.transfer import ReportError, load_report, validate_report
    _, _, _, d = demo_data
    st = tmp_path / "state"
    assert main(["baseline", str(d / "baseline.jsonl"), "--state", str(st)]) == 0
    ui, rep = tmp_path / "run.json", tmp_path / "r.json"
    assert main(["detect", str(d / "live.jsonl"), "--state", str(st), "--report", str(rep), "--ui-report", str(ui)]) == 2
    doc = load_report(ui)
    assert (doc["format"], doc["version"], doc["engine"], doc["exported_by"]) == ("entraprint-run", 1, __version__, "cli")
    meta, results = doc["run"]["meta"], doc["run"]["results"]
    assert meta["baseline"] == "state" and meta["sessions"] == len(results) == 168 and meta["engine"] == __version__
    assert meta["records"] > 1000 and meta["source"]["files"] == ["live.jsonl"]
    flagged = [r for r in results if r["types"]]
    assert len(flagged) == meta["anomalies"] == len(json.loads(rep.read_text())["anomalies"])
    assert all(r["analysis"]["risk_score"] >= 0 and r["prompt"] for r in flagged)
    assert all(r["vector"] and "edges" in r for r in results)
    assert "results" not in json.loads(rep.read_text())  # --report keeps its shape
    for mut, msg in [(lambda x: x.update(format="webprint-run"), "not an entraprint report"),
                     (lambda x: x.update(version=2), "newer entraprint"),
                     (lambda x: x["run"]["results"][0].pop("start"), "session 1 has no start"),
                     (lambda x: x.update(format="entraprint-config"), "a config JSON")]:
        bad = json.loads(ui.read_text())
        mut(bad)
        with pytest.raises(ReportError, match=msg):
            validate_report(bad, "f.json")
    # the page's own validator (splunk/ui/src/app/transfer.js) accepts what the CLI wrote
    node = shutil.which("node")
    js = Path(__file__).resolve().parents[1] / "splunk" / "ui" / "src" / "app" / "transfer.js"
    if node:
        code = (f"import {{ parseReport, rowsFromReport }} from {json.dumps(js.as_uri())};"
                f"import {{ readFileSync }} from 'node:fs';"
                f"const d = parseReport(readFileSync({json.dumps(str(ui))}, 'utf8'), 'run.json');"
                f"console.log(rowsFromReport(d).length);")
        out = subprocess.run([node, "--input-type=module", "-e", code], capture_output=True, text=True, check=True)
        assert int(out.stdout.strip()) == 1 + len(doc["run"]["blocks"]) + 168
    # every block arrives whole, also those uidata.block_rows cut into parts (Threat IPs, patterns)
    assert all(isinstance(v, dict) for v in doc["run"]["blocks"].values()) and {"ips", "patterns", "cisa"} <= set(doc["run"]["blocks"])
    # over the page's limit: the CLI drops vectors (non-anomalous sessions first) so the file still
    # opens, and says so; when even that is not enough it writes nothing and exits with the reason
    from entraprint import transfer
    full = ui.stat().st_size
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(transfer, "MAX_BYTES", full - 50_000)
        small = tmp_path / "small.json"
        assert main(["detect", str(d / "live.jsonl"), "--state", str(st), "--ui-report", str(small)]) == 2
        sd = load_report(small)
        assert small.stat().st_size <= transfer.MAX_BYTES and sd["run"]["meta"]["slimmed"]
        assert all(r.get("vector") for r in sd["run"]["results"] if r["types"])
        assert not any("vector" in r for r in sd["run"]["results"] if not r["types"])
        mp.setattr(transfer, "MAX_BYTES", 100_000)
        with pytest.raises(SystemExit, match="--ui-report not written"):
            main(["detect", str(d / "live.jsonl"), "--state", str(st), "--ui-report", str(tmp_path / "none.json")])
        assert not (tmp_path / "none.json").exists()


def test_report_from_rows_keeps_blocks_and_config_doc():
    from entraprint.transfer import config_doc, report_from_rows, validate_report
    rows = [{"session_id": "_run", "json": json.dumps({"baseline": "b", "at": 1.0})},
            {"session_id": "_x:k", "json": json.dumps({"session_id": "_x:k", "block": {"n": [1]}})},
            {"session_id": "s1", "json": json.dumps({"session_id": "s1", "entity": "e", "start": 1, "types": [],
                                                      "signals": [], "nn_score": 0.99})}]
    doc = validate_report(report_from_rows(rows, label="x"))
    assert doc["run"]["blocks"] == {"k": {"n": [1]}} and doc["label"] == "x" and len(doc["run"]["results"]) == 1
    with pytest.raises(ValueError, match="no _run row"):
        report_from_rows(rows[1:])
    c = config_doc(Config().to_dict(), "default")
    assert c["format"] == "entraprint-config" and c["cfg"]["outlier_threshold"] == 0.9 and c["page"] == {}


_BAD_REPORTS = [  # (mutation, message): each refused by transfer.py validate_report and transfer.js parseReport alike
    (lambda x: x.update(format="webprint-run"), "not an entraprint report"),
    (lambda x: x.update(version=2), "newer entraprint"),
    (lambda x: x.update(format="entraprint-config"), "a config JSON"),
    (lambda x: x["run"].pop("meta"), "the run has no meta"),
    (lambda x: x["run"]["meta"].update(at=True), "no analysis time"),
    (lambda x: x["run"].update(blocks=[]), "blocks is not an object"),
    (lambda x: x["run"]["results"][0].pop("start"), "session 1 has no start"),
    (lambda x: x["run"]["results"][0].update(start=True), "session 1 has no start"),
    (lambda x: x["run"]["results"][0].update(nn_score=False), "session 1 has no nn_score"),
    (lambda x: x["run"]["results"][0]["signals"].append(None), "session 1: signal 2 is not an object with a kind"),
    (lambda x: x["run"]["results"][0]["signals"].append({"text": "no kind"}), "signal 2 is not an object with a kind"),
    (lambda x: x["run"]["results"][0]["types"].append(3), "session 1: a type is not a string"),
    (lambda x: x["run"]["results"][0].update(edges={"ip": "1.2.3.4"}), "session 1: edges is not a list"),
    (lambda x: x["run"]["results"][0].update(edges=[None]), "session 1: an edge is not an object"),
    (lambda x: x["run"]["results"][0].update(cluster="c1"), "session 1: cluster is not an object"),
    (lambda x: x["run"]["results"][0].pop("analysis"), "session 1 is an anomaly without its analysis"),
]


def _small_report():
    from entraprint.transfer import report_from_rows
    s = {"session_id": "s1", "entity": "e", "start": 1, "types": ["OUTLIER"], "nn_score": 0.5,
         "signals": [{"kind": "new_country", "text": "new country"}], "edges": [{"ip": "1.2.3.4"}],
         "cluster": None, "analysis": {"risk_score": 6, "verdict": "suspicious"}}
    rows = [{"session_id": "_run", "json": json.dumps({"baseline": "b", "at": 1.0, "engine": "x", "extra_key": [1]})},
            {"session_id": "s1", "json": json.dumps(s)}]
    return report_from_rows(rows)


def test_report_validator_refusals_python():
    import copy
    from entraprint.transfer import ReportError, validate_report
    good = _small_report()
    validate_report(copy.deepcopy(good))
    for mut, msg in _BAD_REPORTS:
        bad = copy.deepcopy(good)
        mut(bad)
        with pytest.raises(ReportError, match=msg):
            validate_report(bad, "f.json")
    bad = copy.deepcopy(good)
    bad["run"]["results"][0]["nn_score"] = float("nan")  # json.loads accepts NaN; JSON.parse does not
    with pytest.raises(ReportError, match="no nn_score"):
        validate_report(bad, "f.json")


def test_report_validator_refusals_match_the_page(tmp_path):
    """The same bad files are refused by the page's validator (transfer.js) with the same reasons."""
    import copy
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed: the page's validator cannot be run")
    good = _small_report()
    docs = [good]
    for mut, _ in _BAD_REPORTS:
        bad = copy.deepcopy(good)
        mut(bad)
        docs.append(bad)
    f = tmp_path / "docs.json"
    f.write_text(json.dumps(docs))
    js = Path(__file__).resolve().parents[1] / "splunk" / "ui" / "src" / "app" / "transfer.js"
    code = (f"import {{ parseReport }} from {json.dumps(js.as_uri())};"
            f"import {{ readFileSync }} from 'node:fs';"
            f"const out = JSON.parse(readFileSync({json.dumps(str(f))}, 'utf8')).map((d) => {{"
            f"  try {{ parseReport(JSON.stringify(d), 'f.json'); return 'ok'; }} catch (e) {{ return e.message; }} }});"
            f"console.log(JSON.stringify(out));")
    out = json.loads(subprocess.run([node, "--input-type=module", "-e", code], capture_output=True, text=True, check=True).stdout)
    assert out[0] == "ok"
    for (_, msg), got in zip(_BAD_REPORTS, out[1:]):
        assert msg in got, (msg, got)


def test_threat_ips_rows_carry_cisa_and_known_patterns(tmp_path):
    """Integration (wave 1): a Threat IPs row carries the IP's CISA ARTEX entry (ipscan.profile_of)
    and the known patterns the analyst named in the anomalous sessions it brought."""
    blk, state, live, aggs, base = _ips_run(tmp_path)
    for r in blk["rows"]:
        assert "cisa" in r and isinstance(r["patterns"], list) and r["patterns_more"] >= 0
        named = __import__("collections").Counter(s["pattern"] for s in r["flagged"] if s["implicated"] and s["pattern"])
        assert sum(n for _, n in r["patterns"]) <= sum(1 for s in r["flagged"] if s["pattern"]) + r["flagged_more"]
        assert all(k in named or r["flagged_more"] for k, _ in r["patterns"])
    assert any(r["patterns"] for r in blk["rows"])


# ---------------------------------------------------------------- two-axis classification (classify.py)

def test_classify_rules_are_valid_versioned_data(capsys):
    from entraprint import classify, classify_rules as cr
    classify.validate()
    assert classify.VERSION == classify.rules_version() and len(classify.VERSION) == 12
    doc = classify.rules_doc()
    assert json.loads(json.dumps(doc)) == doc and len(doc["rules"]) == len(cr.RULES)
    # per axis the last rule always holds, so every session gets a class
    for axis in cr.AXES:
        last = [r for r in cr.RULES if r["axis"] == axis][-1]
        assert not (last["all"] or last["any"] or last["none"])
    bad = [dict(cr.RULES[0], id="x", all=[{"what": "f", "arg": "no_such_feature"}])] + list(cr.RULES)
    with pytest.raises(ValueError, match="unknown feature"):
        classify.validate(bad)
    with pytest.raises(ValueError, match="axis/class"):
        classify.validate([dict(cr.RULES[0], **{"class": "evil"})] + list(cr.RULES))
    # a rule edit changes the version
    assert classify.rules_version([dict(cr.RULES[0], confidence="low")] + list(cr.RULES[1:])) != classify.VERSION
    assert main(["classify", "rules"]) == 0
    out = capsys.readouterr().out
    assert "i_malicious_pattern" in out and "o_blocked" in out and classify.VERSION in out
    assert main(["classify", "rules", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == classify.VERSION


def _cls(res, entity, anomalous=True):
    return [r["class"] for r in res.values() if r["entity"] == entity and bool(r["types"]) == anomalous]


def test_classify_names_the_planted_scenarios(pattern_report):
    report, res = pattern_report
    # every session has a class, with the rules that decided and why
    for r in report["results"]:
        c = r["class"]
        assert c["intent"] in dict(__import__("entraprint.classify_rules", fromlist=["x"]).INTENTS)
        assert len(c["why"]) == 2 and all(c["why"]) and c["rule"] == f"{c['rules']['intent']} + {c['rules']['outcome']}"
        assert c["confidence"] in ("low", "medium", "high")
    # the ROPC password spray: attack, attempted (wrong passwords) or partial (the one right password, 50076)
    spray = [c for u in SPRAYED for c in _cls(res, u)]
    assert spray and all(c["intent"] == "attack" for c in spray)
    assert {c["outcome"] for c in spray} <= {"attempted", "partial"} and sum(c["outcome"] == "attempted" for c in spray) >= 6
    assert next(iter(_cls(res, "william.white@contoso.com.au")))["outcome"] == "partial"
    src = _cls(res, "probe:AS20473")[0]
    assert src["intent"] == "attack" and src["outcome"] in ("attempted", "blocked", "partial")
    # Conditional Access stopped the leaked secret on Linode, but only after the secret was accepted:
    # attack, partial (the secret is known: rotate it), not a defensive "blocked"
    leak = _cls(res, "probe:AS63949")[0]
    assert (leak["outcome"], leak["rules"]["outcome"]) == ("partial", "o_blocked_confirmed") and "reset it" in leak["why"][1]
    # stolen sessions that then changed things: attack, succeeded and acted
    for who in (GRACE, RUBY, "isla.johnson@contoso.com.au", "jane.citizen@contoso.com.au", HR):
        assert any(c["intent"] == "attack" and c["outcome"] == "acted" for c in _cls(res, who)), who
    # refused first, then in: succeeded (the explanation says so)
    ghost = _cls(res, GHOST)[0]
    assert (ghost["intent"], ghost["outcome"]) == ("attack", "succeeded") and "Refused first" in ghost["why"][1]
    # a scheduled workload doing its job: automation, succeeded
    mi = [r["class"] for r in res.values() if r["kind"] == "mi" and not r["types"]]
    assert mi and all((c["intent"], c["outcome"], c["rules"]["intent"]) == ("automation", "succeeded", "i_scheduled")
                      for c in mi)
    # benign look-alikes and the traveller are unusual, never attack; ordinary users are benign
    for who in ("sienna.baker@contoso.com.au", "max.murphy@contoso.com.au", "ben.nguyen@contoso.com.au"):
        assert all(c["intent"] == "benign_unusual" for c in _cls(res, who)), who
    plain = [r["class"] for r in res.values() if not r["types"] and r["kind"] == "user"]
    assert sum(c["intent"] == "benign" for c in plain) >= len(plain) // 3
    assert not any(c["intent"] == "attack" for c in plain)


def test_classes_block_is_bounded_and_changes_no_verdict(pattern_report, demo_data):
    from entraprint import classify, enrich, uidata
    report, res = pattern_report
    b = report["blocks"]["classes"]
    json.dumps(b)
    assert b["version"] == classify.VERSION and b["scope"] == "sessions" and b["classified"] == len(report["results"])
    assert sum(map(sum, b["matrix"])) == b["classified"] and sum(map(sum, b["anomaly_matrix"])) == len(report["anomalies"])
    for key, cell in b["cells"].items():
        i, o = key.split("/")
        r = classify.I_IDX[i]
        assert cell["sessions"] == b["matrix"][r][classify.O_IDX[o]] == len(cell["ids"]) + cell["ids_more"]
        assert all(res[s]["class"]["intent"] == i and res[s]["class"]["outcome"] == o for s in cell["ids"])
        # anomalies are listed first
        flags = [bool(res[s]["types"]) for s in cell["ids"]]
        assert flags == sorted(flags, reverse=True)
    assert b["matrix"][classify.I_IDX["attack"]][classify.O_IDX["acted"]] >= 5
    # anomalies carry the same class; the page rows get it (ANOMALY_UI_KEYS)
    assert all(a["class"] == res[a["session_id"]]["class"] for a in report["anomalies"])
    assert "class" in uidata.ANOMALY_UI_KEYS
    # a cap is counted, never silent
    state, live_aggs, _, _ = demo_data
    old = classify.MAX_CELL_IDS
    classify.MAX_CELL_IDS = 2
    try:
        b2 = classify.classify_report({"anomalies": [], "results": [dict(r) for r in report["results"]]},
                                      Context(state.cfg, state, live_aggs))
    finally:
        classify.MAX_CELL_IDS = old
    big = max(b2["cells"].values(), key=lambda c: c["sessions"])
    assert len(big["ids"]) == 2 and big["ids_more"] == big["sessions"] - 2
    # classification is a lens: the same run without the step has the same verdicts and risks
    saved = list(enrich.POST)
    enrich.POST[:] = [(n, f) for n, f in enrich.POST if n != "classes"]
    try:
        plain = finish(detect(live_aggs, state, detail=True), Context(state.cfg, state, live_aggs))
    finally:
        enrich.POST[:] = saved
    assert "classes" not in plain["blocks"]
    assert {a["session_id"]: (a["analysis"]["verdict"], a["analysis"]["risk_score"]) for a in plain["anomalies"]} == \
        {a["session_id"]: (a["analysis"]["verdict"], a["analysis"]["risk_score"]) for a in report["anomalies"]}
    # an anomalies-only report (CLI detect without detail) classifies the anomalies
    lite = finish(detect(live_aggs, state), Context(state.cfg, state, live_aggs))
    assert lite["blocks"]["classes"]["scope"] == "anomalies" and all("class" in a for a in lite["anomalies"])
    assert classify.matrix_lines(lite["blocks"]["classes"])[1].startswith("Attack")


def test_classify_splunk_row_and_ip_scan(demo_data, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "splunk" / "vendor"))
    from entraprint.engine import Records
    from entraprint.ipscan import scan
    from entraprint.parser import iter_records
    from entraprint.splunk_commands import anomaly_row
    state, live_aggs, _, d = demo_data
    report = finish(detect(live_aggs, state), Context(state.cfg, state, live_aggs))
    row = anomaly_row(report["anomalies"][0])
    c = report["anomalies"][0]["class"]
    assert (row["class_intent"], row["class_outcome"], row["class_rule"], row["class_why"]) == \
        (c["intent"], c["outcome"], c["rule"], c["why"])
    live = Records()
    live.add(iter_records([d / "live.jsonl"]))
    aggs = live.aggs(state.cfg)
    for st in (state, None):
        out = scan(aggs, live.signins, "192.0.2.140", st, state.cfg, audits=live.audits)["scan"]
        assert out["sessions"] and all(s["class"]["intent"] in ("attack", "benign_unusual", "benign", "automation", "abuse")
                                       for s in out["sessions"])
        # the spraying IP's sessions are attacks
        assert sum(s["class"]["intent"] == "attack" for s in out["sessions"]) >= len(out["sessions"]) // 2


def _class_view(errs=(), successes=0, failures=0, audits=(), kind="user", verdict="likely_malicious"):
    """A hand-made classify view: error codes, success/failure counts and audit (activity, result) pairs."""
    from collections import Counter
    from entraprint import classify
    errs = Counter(errs)
    cnt = lambda codes: sum(errs.get(c, 0) for c in codes)  # noqa: E731
    ok = [a for a, res in audits if classify._audit_ok({"result": res})]
    f = {"sign_ins": successes + failures, "successes": successes, "failures": failures,
         "interrupts": cnt(classify.INTERRUPT_CODES) if hasattr(classify, "INTERRUPT_CODES") else 0,
         "risk": 8, "anomaly": 1, "blocks": cnt(classify.BLOCK_CODES), "mfa_prompts": cnt(classify.MFA_PROMPT_CODES),
         "pw_interrupts": cnt(classify.PW_INTERRUPT_CODES), "audits_ok": len(ok), "audits_failed": len(audits) - len(ok)}
    return {"kind": kind, "f": f, "sigs": {"failure_burst": 2}, "errs": errs, "patterns": [], "verdict": verdict,
            "types": ["OUTLIER"], "cisa": "", "audits": ok,
            "audits_failed": [a for a, res in audits if not classify._audit_ok({"result": res})]}


def test_classify_outcome_needs_successful_changes_and_a_proven_password():
    from entraprint.classify import classify_view
    # every change the session tried was denied: it signed in, it did not act
    c = classify_view(_class_view(successes=2, audits=[("Add user", "failure"), ("Disable account", "failure")]))
    assert c["outcome"] == "succeeded" and c["rules"]["outcome"] == "o_succeeded_denied"
    assert "failed" in c["why"][1] and "Add user" in c["why"][1]
    # one change went through: acted, and the why counts only that one
    c = classify_view(_class_view(successes=1, audits=[("Add user", "success"), ("Disable account", "failure")]))
    assert c["outcome"] == "acted" and "1 change(s)" in c["why"][1] and "1 more failed" in c["why"][1]
    # wrong passwords plus a silent-SSO interrupt (50058) prove no password: attempted, not partial
    c = classify_view(_class_view(errs={50126: 5, 50058: 1}, failures=5))
    assert c["outcome"] == "attempted", c
    for code in (16000, 81010, 50097, 50143):
        assert classify_view(_class_view(errs={50126: 3, code: 1}, failures=3))["outcome"] == "attempted", code
    # an MFA prompt or a password-expired interrupt does prove the password: partial
    for code in (50076, 50055, 50072):
        c = classify_view(_class_view(errs={50126: 3, code: 1}, failures=3))
        assert c["outcome"] == "partial" and str(code) in c["why"][1], code
# ---------------------------------------------------------------- archetypes (archetypes.py)

def _arch_build(tmp_path, cfg=None):
    from entraprint.engine import Records
    from entraprint.parser import iter_records
    # without the Key Vault and Storage workloads: their daily polling identities join the workload archetypes
    # and their live-day attacks change the slices measured below (Key Vault and Storage in archetypes is
    # later work)
    bfile, lfile = generate(tmp_path / "s", seed=7, kv=False, st=False)
    base, live = Records(), Records()
    base.add(iter_records([bfile]))
    live.add(iter_records([lfile]))
    cfg = cfg or Config()
    state = build_baseline(base.aggs(cfg), cfg)
    return state, live, live.aggs(cfg)


def _arch_run(state, live, aggs, learn=False):
    report = finish(detect(aggs, state, learn=learn, detail=True), Context(state.cfg, state, aggs, live.signins, live.audits,
                                                                           learn=learn))
    return report, report["blocks"]["archetypes"]


@pytest.fixture(scope="module")
def arch_run(tmp_path_factory):
    state, live, aggs = _arch_build(tmp_path_factory.mktemp("arch"))
    report, blk = _arch_run(state, live, aggs)
    return state, live, aggs, report, blk


def test_archetypes_are_fitted_at_baseline_and_bounded(arch_run):
    from entraprint import archetypes as ar
    state, *_ = arch_run
    m = state.ext["archetypes"]
    assert m["version"] == ar.MODEL_VERSION and m["sessions"] == len(state.store)
    archs = m["archetypes"]
    assert 5 <= len(archs) <= state.cfg.archetype_max
    assert sum(a["size"] for a in archs) + m["unassigned"] == m["sessions"]
    assert [a["id"] for a in archs] == [f"A{i:02d}" for i in range(1, len(archs) + 1)]
    assert all(a["label"] and len(a["sum"]) <= ar.CENTRE_TERMS and len(a["features"]) <= ar.FEATURES_KEEP
               and len(a["exemplars"]) <= ar.EXEMPLARS for a in archs)
    labels = {a["label"] for a in archs}
    assert any(lb.startswith("service principal, client secret") and "svc-monitoring" in lb for lb in labels)
    assert any(lb.startswith("managed identity") for lb in labels)
    assert any((a.get("pattern") or {}).get("id") for a in archs)


def test_archetypes_emerging_groups_are_the_planted_campaigns(arch_run):
    state, live, aggs, report, blk = arch_run
    assert blk["available"] and blk["mode"] == "full" and blk["summary"]["new"] >= 3
    groups = {r["id"]: r for r in blk["emerging"] if r["status"] == "new"}
    members = {gid: {m["entity"] for m in r["members"]} for gid, r in groups.items()}
    # the client-id spray (14 accounts) and the residential-proxy spray (12 source networks) are new behaviour
    assert any(CLIENT_ID_SPRAYED <= ents for ents in members.values())
    assert any(len(ents) == 12 and all(e.startswith("probe:") for e in ents) for ents in members.values())
    n1 = groups["N1"]
    assert n1["emerging"] and n1["sessions"] >= n1["identities"] >= state.cfg.emerging_min_identities
    assert n1["pattern"]["id"] and n1["pattern"]["source"] == "live" and n1["anomaly_share"] == 1.0
    assert n1["label"].startswith("user") and n1["share_base"] == 0.0 and n1["nearest"]["id"].startswith("A")
    # stable everyday behaviour is not emerging, and nothing vanished on the demo day
    assert not blk["vanished"] and all(r["status"] in ("stable", "absent", "grown", "drift") for r in blk["archetypes"])
    s = blk["summary"]
    assert s["emerging"] == len(blk["emerging"]) and s["new"] + s["grown"] == s["emerging"]
    assert blk["live"]["sessions"] == report["sessions"] == blk["live"]["assigned"] + blk["live"]["unassigned"] + blk["live"]["emerging"]
    assert set(blk["caps"]) >= {"emerging_more", "members_cap", "candidates_cap"}


def test_archetypes_emerging_group_needs_enough_identities(arch_run):
    """An emerging group needs emerging_min_identities identities, whatever its sessions: raised
    one past the largest group's identities, no group is new any more; at the smallest group's
    identities, every group stays."""
    import copy
    state, live, aggs, report, blk = arch_run
    new = [g for g in blk["emerging"] if g["status"] == "new"]
    assert new and all(g["sessions"] >= state.cfg.emerging_min_sessions for g in new)

    def groups(k):
        st = copy.copy(state)
        st.cfg = replace(state.cfg, emerging_min_identities=k)
        return sorted(g["identities"] for g in _arch_run(st, live, aggs)[1]["emerging"] if g["status"] == "new")
    assert groups(min(g["identities"] for g in new)) == sorted(g["identities"] for g in new)
    assert groups(max(g["identities"] for g in new) + 1) == []


def test_archetypes_per_session_key_and_ui_rows(arch_run):
    from entraprint.uidata import ANOMALY_UI_KEYS, ui_rows
    state, live, aggs, report, blk = arch_run
    assert "archetype" in ANOMALY_UI_KEYS
    assert all("archetype" in r for r in report["results"]) and all("archetype" in a for a in report["anomalies"])
    by_id = {r["session_id"]: r for r in report["results"]}
    for g in blk["emerging"]:
        for m in g["members"]:
            x = by_id[m["session_id"]]["archetype"]
            assert x["id"] == g["id"] and x["emerging"] and x["label"] == g["label"]
    for a in blk["archetypes"]:
        assert a["sessions"] == sum(1 for r in report["results"] if (r["archetype"] or {}).get("id") == a["id"])
    rows = list(ui_rows(report, live, 0, "default"))
    blocks = [json.loads(r["json"]) for r in rows if r["session_id"] == "_x:archetypes"]
    assert blocks and "block" in blocks[0] and blocks[0]["block"]["summary"] == blk["summary"]
    json.dumps(blk)  # JSON-ready


def test_archetypes_vanished_and_drift(tmp_path):
    """A baseline archetype whose identity is silent in the live window has vanished; drift is measured
    for archetypes with enough live sessions."""
    state, live, aggs = _arch_build(tmp_path)
    monitor = "sp:2b3c4d5e-6f70-4812-9a3b-4c5d6e7f8091"
    report, blk = _arch_run(state, live, [a for a in aggs if a.entity != monitor])
    van = [r for r in blk["vanished"] if r["label"].startswith("service principal, client secret")]
    assert len(van) == 1 and van[0]["sessions"] == 0 and van[0]["expected"] >= state.cfg.vanished_min_expected
    assert van[0]["exemplars"] and all(e["entity"] == monitor for e in van[0]["exemplars"])
    measured = [r for r in blk["archetypes"] if r["similarity"] is not None]
    assert measured and all(r["sessions"] >= state.cfg.drift_min_sessions for r in measured)
    assert any(r["moved"] for r in measured)
    # a stricter drift threshold marks them as drift, with the features that moved
    state.cfg.drift_max_cos = 0.99
    _, blk2 = _arch_run(state, live, aggs)
    assert blk2["drift"] and all(r["status"] == "drift" and r["similarity"] < 0.99 for r in blk2["drift"])


def test_archetypes_old_baseline_learning_and_round_trip(tmp_path):
    from entraprint import archetypes as ar
    from entraprint.engine import State
    state, live, aggs = _arch_build(tmp_path)
    state.save(tmp_path / "st")
    st2 = State.load(tmp_path / "st")
    assert ar.load_model(st2)["archetypes"][0]["sum"] == ar.load_model(state)["archetypes"][0]["sum"]
    # a baseline saved before archetypes: the run says so and assigns nothing
    del st2.ext["archetypes"]
    report, blk = _arch_run(st2, live, aggs)
    assert not blk["available"] and "before archetypes" in blk["note"] and "rebuilt" in blk["note"]
    assert all("archetype" not in r for r in report["results"])
    # a learning run compares with the archetypes as they were, then fits them (old baseline) ...
    report, blk = _arch_run(st2, live, aggs, learn=True)
    assert not blk["available"] and report["learned"] > 0
    m = st2.ext["archetypes"]
    assert m["sessions"] == len(st2.store) and m["archetypes"]
    # fitted from the store's meta (kind and signals): flagged, and every label still distinct
    assert m["features_from"] == "meta" and state.ext["archetypes"]["features_from"] == "sessions"
    labels = [a["label"] for a in m["archetypes"]]
    assert len(set(labels)) == len(labels)
    # ... and a re-run on the same window adds nothing (its sessions are already in the baseline)
    before = m["sessions"]
    _, blk = _arch_run(st2, live, aggs, learn=True)
    assert blk["available"] and st2.ext["archetypes"]["sessions"] == before
    assert blk["baseline"]["features_from"] == "meta" and "rebuild the baseline" in ar.summary_lines(blk)[1]
    # a learning run on a baseline with archetypes compares with them first, then folds its clean
    # sessions in, keeping the archetypes' ids
    state3, live3, aggs3 = _arch_build(tmp_path / "b")
    n0, ids0 = state3.ext["archetypes"]["sessions"], [a["id"] for a in state3.ext["archetypes"]["archetypes"]]
    report3, blk3 = _arch_run(state3, live3, aggs3, learn=True)
    m3 = state3.ext["archetypes"]
    assert blk3["summary"]["new"] >= 3
    assert m3["sessions"] == n0 + report3["learned"] and m3["updated"] == report3["learned"]
    assert [a["id"] for a in m3["archetypes"]][:len(ids0)] == ids0


def test_archetypes_cap_and_pure_python_parity(tmp_path, monkeypatch):
    from entraprint import vectors
    state, _, _ = _arch_build(tmp_path, Config(archetype_max=3))
    m = state.ext["archetypes"]
    assert len(m["archetypes"]) <= 3 and m["overflow"] > 0
    # a full set puts a baseline session that fits none into its nearest archetype (counted in overflow);
    # only a session sharing no dimension with any centre stays unassigned
    assert sum(a["size"] for a in m["archetypes"]) + m["unassigned"] == m["sessions"]
    assert m["unassigned"] < m["overflow"] and m["unassigned"] <= 5
    if vectors.np is None:
        return
    blocks = []
    for i, numpy in enumerate((True, False)):  # the CLI (NumPy) and Splunk (pure Python) give the same block
        monkeypatch.setattr(vectors, "NUMPY", numpy)
        s, lv, ag = _arch_build(tmp_path / str(i))
        blocks.append(json.dumps(_arch_run(s, lv, ag)[1], sort_keys=True))
    assert blocks[0] == blocks[1]


def test_archetypes_ip_scan_mode_places_sessions_only(arch_run):
    from entraprint.enrich import Context as Ctx
    state, live, aggs, _, _ = arch_run
    sel = [a for a in aggs if a.entity in CLIENT_ID_SPRAYED]
    report = finish(detect(sel, state, detail=True), Ctx(state.cfg, state, sel, live.signins, live.audits, mode="ipscan"))
    blk = report["blocks"]["archetypes"]
    assert blk["available"] and blk["mode"] == "ipscan" and not blk["emerging"] and not blk["vanished"] and "IP scan" in blk["note"]
    assert all("archetype" in r for r in report["results"])


def test_archetypes_expected_volume_follows_the_time_of_day(arch_run):
    """Expected live volume comes from each archetype's hour-of-week profile, not a flat rate: an
    8-hour off-hours slice of the live day reports no archetype vanished (or grown)."""
    from entraprint import archetypes as ar
    state, live, aggs, report, blk = arch_run
    m = state.ext["archetypes"]
    assert all(len(a["hist"]) == ar.HOW_BINS and sum(a["hist"]) == a["size"] for a in m["archetypes"])
    assert blk["baseline"]["profile"] == "hour-of-day"  # the synthetic baseline holds 10 days
    srt = sorted(aggs, key=lambda a: a.start)
    t0 = srt[0].start
    for h in range(0, 22):
        sl = [a for a in srt if t0 + h * 3600 <= a.start < t0 + (h + 8) * 3600]
        _, b = _arch_run(state, live, sl)
        assert not b["vanished"] and not any(r["status"] == "grown" for r in b["emerging"]), (h, b["summary"])
    # the off-hours slice with the fewest sessions: the everyday user archetype expects few there
    sl = min(([a for a in srt if t0 + h * 3600 <= a.start < t0 + (h + 8) * 3600] for h in range(0, 16)), key=len)
    _, b = _arch_run(state, live, sl)
    a01 = next(r for r in b["archetypes"] if r["id"] == "A01")
    flat = a01["baseline_sessions"] * b["live"]["hours"] / b["baseline"]["hours"]
    assert b["live"]["hours"] >= state.cfg.vanished_min_hours and a01["expected"] < flat / 2


def test_archetypes_expectation_unit():
    from entraprint import archetypes as ar
    day = 86400
    mon = 4 * day  # 1970-01-05 was a Monday
    assert ar.how_bin(mon) == 0 and ar.how_bin(mon + 3600 * 25) == 25 and ar.how_bin(mon - 1) == 167
    # an archetype seen every day 02:00-03:00 for 20 days (hour-of-week profile)
    a = {"size": 40, "hist": [0] * ar.HOW_BINS}
    for d in range(20):
        a["hist"][ar.how_bin(mon + d * day + 2 * 3600 + 60)] += 2
    model = {"profile": True, "from": mon, "to": mon + 20 * day}
    night = ar._Expect(model, mon + 21 * day + 1 * 3600, mon + 21 * day + 4 * 3600, 480)
    day_ = ar._Expect(model, mon + 21 * day + 10 * 3600, mon + 21 * day + 18 * 3600, 480)
    assert night.kind == "hour-of-week"
    E, active = night(a)
    assert 1.5 <= E <= 2.5 and active >= 2.0  # two sessions a night, the busy hour and its neighbours
    E, active = day_(a)
    assert E == 0.0 and active == 0.0           # no office-hour volume expected of a nightly job
    # no profile (a model saved before profiles): the flat rate
    flat = ar._Expect({"from": mon, "to": mon + 20 * day}, mon, mon + 8 * 3600, 480)
    assert flat.kind == "flat" and flat({"size": 40, "hist": None}) == (40 * 8 / 480, 8.0)


def test_archetypes_feature_counters_are_bounded_while_folding():
    from entraprint import archetypes as ar
    a = ar._new_arch("A01")
    model = {"features": {}, "features_more": 0}
    for i in range(5000):
        feats = [f"app:x{i}", f"res:y{i}", "kind:user"]
        ar._gdf_add(model, feats)
        ar._fold(a, {1: 1.0}, 1.0, {"session_id": str(i), "entity": "e", "kind": "user", "start": i}, feats)
        assert len(a["features"]) < ar.TRIM_FACTOR * ar.FEATURES_KEEP
    ar._tidy(a)
    assert len(a["features"]) <= ar.FEATURES_KEEP and a["features"]["kind:user"] == 5000 and a["features_more"] > 0
    assert len(model["features"]) == 10001  # below GLOBAL_FEATURES x TRIM_FACTOR: not trimmed yet


def test_ipv4_mapped_addresses_scan_search_and_es_alike(tmp_path):
    """A sign-in logged as ::ffff:a.b.c.d is the IPv4 address everywhere: a single scan, a scan of
    several addresses, a range scan, the search index and the ES context scope."""
    from entraprint import escontext, ipscan, lookup
    from entraprint.engine import Records
    from entraprint.ipscan import scan
    from entraprint.parser import iter_records
    from entraprint.target import Target
    _, live = generate(tmp_path, seed=7)
    mapped = tmp_path / "mapped.jsonl"
    mapped.write_text(Path(live).read_text().replace('"192.0.2.140"', '"::ffff:192.0.2.140"'))
    plain_recs, mapped_recs = Records(), Records()
    plain_recs.add(iter_records([live]))
    mapped_recs.add(iter_records([mapped]))
    assert any(s.ip == "::ffff:192.0.2.140" for s in mapped_recs.signins)
    pa, ma = plain_recs.aggs(Config()), mapped_recs.aggs(Config())
    for t in ("192.0.2.140", "192.0.2.140, 192.0.2.160/30", "192.0.2.0/24"):
        p = scan(pa, plain_recs.signins, t)["scan"]
        m = scan(ma, mapped_recs.signins, t)["scan"]
        assert m["profile"]["sign_ins"] == p["profile"]["sign_ins"] > 0, t
        assert len(m["sessions"]) == len(p["sessions"]) and m["risk_score"] == p["risk_score"], t
    assert Target.parse("192.0.2.0/24").all_which("::ffff:192.0.2.140") == ["192.0.2.0/24"]
    assert lookup.norm_ip("::ffff:192.0.2.140") == escontext.canonical_ip("::ffff:192.0.2.140") \
        == ipscan.normalise_ip("::ffff:192.0.2.140") == "192.0.2.140"
    sc = escontext.scope([{"session_id": "s", "entity": "a@x", "kind": "user", "types": ["X"], "risk": 9}],
                         {"s": ["::ffff:192.0.2.140", "::ffff:10.0.0.1"]})
    assert "192.0.2.140" in sc["ips"] and not any("ffff" in x for x in sc["ips"])


def test_archetypes_linking_reports_progress(tmp_path):
    """Linking the unfamiliar sessions into emerging groups is its own progress step, with a total,
    so the page does not look stalled while it runs (pure Python in Splunk)."""
    import io
    from entraprint.progress import TAG, Progress
    state, live, aggs = _arch_build(tmp_path)
    out = io.StringIO()
    prog = Progress("detect", out, every=0.0)
    finish(detect(aggs, state, detail=True), Context(state.cfg, state, aggs, live.signins, live.audits, prog=prog))
    msgs = [json.loads(x.split(" ", 1)[1]) for x in out.getvalue().splitlines() if x.startswith(TAG)]
    link = [m for m in msgs if m["step"] == "archetypes_link"]
    assert link and link[0]["total"] > 0 and link[-1]["done"] == link[0]["total"]


def test_classes_matrix_lines_whole_labels_aligned():
    """entraprint detect's matrix: every outcome label whole and distinct, columns as wide as their
    widest cell."""
    from entraprint import classify
    from entraprint.classify_rules import INTENTS, OUTCOMES
    m = [[0] * len(OUTCOMES) for _ in INTENTS]
    a = [[0] * len(OUTCOMES) for _ in INTENTS]
    m[0] = [1140, 4, 42, 283, 319]
    a[0] = [1140, 4, 42, 283, 319]
    m[4][3] = 7
    lines = classify.matrix_lines({"classified": 1, "intents": INTENTS, "outcomes": OUTCOMES, "matrix": m, "anomaly_matrix": a})
    assert "Succeeded and acted" in lines[0] and lines[0].count("Succeeded") == 2
    assert len(lines) == 3 and lines[1].startswith("Attack") and lines[2].startswith("Benign ")
    assert len({len(x) for x in lines[1:]}) == 1  # aligned
    ends = [lines[0].index(lb) + len(lb) for _, lb in OUTCOMES]
    assert all(lines[1][e - 1] == ")" for e in ends) and lines[2][ends[3] - 1] == "7"


def test_classify_attempts_are_not_compromise_and_a_confirmed_password_is_no_block():
    """Probing and spraying are attack activity, not a stolen credential; an insider on a hosting
    network can still be abuse; a probe stopped by Conditional Access after a right password is
    partial (reset it), while one stopped before any password check stays blocked."""
    from entraprint.classify import classify_view
    v = _class_view(errs={50126: 1}, failures=1, kind="probe")
    v["sigs"] = {"hosting_network": 2}
    c = classify_view(v)
    assert c["rules"]["intent"] == "i_malicious_attempt" and "attack activity: hosting network" in c["why"][0]
    assert "stolen" not in c["why"][0]
    v["kind"] = "user"
    c = classify_view(v)
    assert c["rules"]["intent"] == "i_malicious_attempt" and "stolen" not in c["why"][0]
    v["sigs"] = {"session_multi_network": 3}
    assert classify_view(v)["rules"]["intent"] == "i_malicious_compromise"
    ins = _class_view(successes=3, verdict="suspicious", audits=[("Delete user", "success")])
    ins["sigs"] = {"bulk_change": 3, "hosting_network": 2}
    assert classify_view(ins)["rules"]["intent"] == "i_insider_abuse"
    ins["sigs"]["distributed_spray"] = 2
    assert classify_view(ins)["rules"]["intent"] != "i_insider_abuse"
    p = _class_view(errs={53003: 1}, failures=1, kind="probe")
    p["f"]["passwords_confirmed"] = 1
    c = classify_view(p)
    assert (c["outcome"], c["rules"]["outcome"]) == ("partial", "o_blocked_confirmed") and "53003" in c["why"][1]
    p = _class_view(errs={50053: 2}, failures=2, kind="probe")
    assert classify_view(p)["outcome"] == "blocked"


def test_threat_ips_count_blocks_after_a_right_password_apart():
    from entraprint import ipstats
    xs = [_si(1_800_000_000.0, "a@x", "192.0.2.9", 53003), _si(1_800_000_060.0, "b@x", "192.0.2.9", 50053),
          _si(1_800_000_120.0, "c@x", "192.0.2.10", 53000)]
    blk = _ips_block(xs)
    rows = {r["ip"]: r for r in blk["rows"]}
    assert (rows["192.0.2.9"]["blocked"], rows["192.0.2.9"]["blocked_after_password"]) == (2, 1)
    assert (rows["192.0.2.10"]["blocked"], rows["192.0.2.10"]["blocked_after_password"]) == (1, 1)
    assert blk["totals"]["blocked_after_password"] == 2 and "malicious_blocked_after_password" in blk["totals"]


def test_malformed_ids_do_not_fail_the_ui_report(tmp_path, monkeypatch):
    """A sign-in whose userId and appId are numbers (malformed input) still gives the page's report
    (the path of entraprintdetect output=ui); a step that fails anyway loses only its own block."""
    from entraprint import enrich
    from entraprint.transfer import load_report
    base, live = generate(tmp_path / "s", seed=7)
    lines = Path(live).read_text().splitlines()
    out, n = [], 0
    for ln in lines:
        body = json.loads(ln)
        for rec in body.get("records", [body]):
            if rec.get("category") == "SignInLogs" and n < 2:
                rec["properties"]["userId"] = 12345
                rec["properties"]["appId"] = 678
                rec["properties"]["location"] = {"city": {"x": 1}, "countryOrRegion": "AU"}
                n += 1
        out.append(json.dumps(body))
    assert n == 2
    bad = tmp_path / "bad.jsonl"
    bad.write_text("\n".join(out) + "\n")
    st = tmp_path / "st"
    assert main(["baseline", str(base), "--state", str(st)]) == 0
    ui = tmp_path / "ui.json"
    assert main(["detect", str(bad), "--state", str(st), "--ui-report", str(ui)]) == 2
    doc = load_report(ui)
    assert "lookup" in doc["run"]["blocks"] and "step_errors" not in doc["run"]["blocks"]
    assert any("12345" in (r.get("lookup") or {}).get("object_ids", []) for r in doc["run"]["results"])
    # a step that raises: the run goes on, its block is gone and the error is recorded
    monkeypatch.setenv("ENTRAPRINT_STRICT_STEPS", "0")
    enrich._load()

    def boom(report, ctx):
        raise TypeError("'<' not supported between instances of 'str' and 'int'")
    monkeypatch.setattr(enrich, "POST", [(n_, boom if n_ == "lookup" else f) for n_, f in enrich.POST])
    assert main(["detect", str(bad), "--state", str(st), "--ui-report", str(ui)]) == 2
    blocks = load_report(ui)["run"]["blocks"]
    assert "lookup" not in blocks and {"campaigns", "classes", "archetypes"} <= set(blocks)
    assert blocks["step_errors"] == [{"step": "lookup", "error": "TypeError: '<' not supported between instances of 'str' and 'int'"}]


def test_readme_demo_numbers_are_current(tmp_path):
    """README's Quick start and Known patterns quote the demo (seed 7, baseline, tune --apply,
    detect --ui-report): 168 sessions, 91 flagged; N of the anomalies match an attack or abuse
    pattern and M of the unflagged sessions a benign one. Keep the text in step with the engine."""
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    base, live = generate(tmp_path, seed=7)
    st = str(tmp_path / "state")
    assert main(["baseline", str(base), "--state", st]) == 0
    assert main(["tune", "--state", st, "--apply"]) == 0
    assert main(["detect", str(live), "--state", st, "--ui-report", str(tmp_path / "ui.json")]) in (0, 2)
    res = json.loads((tmp_path / "ui.json").read_text())["run"]["results"]
    an = [r for r in res if r["types"]]
    quiet = [r for r in res if not r["types"]]
    fams = lambda r: {p["family"] for p in r.get("patterns") or []}  # noqa: E731
    hit = sum(1 for r in an if fams(r) & {"attack", "abuse"})
    benign = sum(1 for r in quiet if "benign" in fams(r))
    assert f"({len(res)} live sessions, {len(an)} flagged" in readme
    m = re.search(r"(\d+) of the (\d+) anomalies match an attack or abuse pattern, and (\d+)\s+of the (\d+) sessions nobody flagged", readme)
    assert m and tuple(map(int, m.groups())) == (hit, len(an), benign, len(quiet)), (m and m.groups(), hit, len(an), benign, len(quiet))


def test_enrich_steps_run_in_step_modules_order():
    """The documented order (STEP_MODULES) wins over import order: test_campaigns imports
    campaigns first, which once made campaigns run before ipstats and changed the demo."""
    from entraprint import enrich
    enrich._load()
    rank = {f"entraprint.{m}": i for i, m in enumerate(enrich.STEP_MODULES)}
    for lst in (enrich.PRE, enrich.POST):
        order = [rank[fn.__module__] for _, fn in lst]
        assert order == sorted(order)


# ---------------------------------------------------------------- Azure Key Vault in Splunk (spl_kv.py)

def _kv_dets(**kw):
    return {d.id: d for d in build_spl(Config(**kw)) if d.id.startswith("KV-")}


def test_kv_spl_thresholds_come_from_the_config():
    """Each threshold search uses Config's value: change one, the search changes with it."""
    base = _kv_dets()
    cases = {"kv_bulk_distinct": ("KV-004", 20, 7), "kv_denied_min": ("KV-008", 5, 9),
             "kv_cross_vaults": ("KV-007", 3, 6), "kv_delete_min": ("KV-024", 3, 11)}
    for key, (did, default, new) in cases.items():
        assert getattr(Config(), key) == default, key
        changed = _kv_dets(**{key: new})[did].spl
        assert changed != base[did].spl, key
        assert re.search(rf"(>=|>)\s*{new}\b", changed), (key, did)
    # windows: seconds in the searches' streamstats / time comparisons
    w = _kv_dets(kv_bulk_window=420)["KV-004"].spl
    assert "time_window=420s" in w and "time_window=420s" not in base["KV-004"].spl
    # purge: any attempt, no threshold
    assert "purge" in base["KV-025"].spl.lower()


def test_kv_spl_reads_the_kv_macro_and_index():
    """Key Vault searches select Key Vault records with raw terms (cheap), from the Key Vault
    index and sourcetype when they differ, and Entra ID records only where they join sign-ins."""
    from entraprint.spl_kv import KV_TERMS
    dets = {d.id: d for d in build_spl(Config(), kv_index="kvidx", kv_sourcetype="kv:st") if d.id.startswith("KV-")}
    for d in dets.values():
        assert f'index=kvidx sourcetype="kv:st" {KV_TERMS}' in d.spl, d.id
        assert _spl_balanced(d.spl) is None, d.id
    assert 'index=azure sourcetype="mscs:azure:eventhub"' in dets["KV-028"].spl   # joins AuditLogs / sign-ins
    app = {d.id: d for d in build_spl(base=f"`{MACRO}`", kv="`entraprint_kv`") if d.id.startswith("KV-")}
    assert all("`entraprint_kv`" in d.spl and "index=" not in d.spl for d in app.values())


def test_kv_spl_escapes_configured_values():
    """Approved principals and critical secret names come from the configuration: quotes and
    backslashes in them stay inside their string, so they cannot change the search."""
    from entraprint.spl_kv import glob_regex, lit
    evil = 'x" OR 1=1 | delete | eval a="\\'
    assert lit(evil) == '"x\\" OR 1=1 | delete | eval a=\\"\\\\"'
    dets = _kv_dets(kv_approved={evil: [evil, "sp:" + evil]}, kv_critical=[evil, "prod-*-key?"])
    joined = "\n".join(d.spl for d in dets.values())
    assert "| delete" in joined   # the value is there, but only inside quoted strings:
    assert "| delete" not in re.sub(r'"(?:\\.|[^"\\])*"', '""', joined)
    for d in dets.values():
        assert _spl_balanced(d.spl) is None, d.id
    assert glob_regex("prod-*-key?") == "^prod\\-.*\\-key.$"
    assert re.fullmatch(glob_regex("prod-*-key?"), "prod-db-key1")
    assert not re.fullmatch(glob_regex("prod-*-key?"), "test-db-key1")
    assert glob_regex("re:(unclosed") is None   # an invalid regular expression is left out, not searched


def _spl_terms_match(expr: str, raw: str) -> bool:
    """Evaluate a raw-term SPL expression (terms, "phrases", OR, implicit AND, parentheses) against an
    event as Splunk's lexicon sees it: case-insensitive tokens split at the major and minor breakers
    (a phrase: its tokens in order)."""
    toks = re.findall(r'\(|\)|"[^"]*"|[^\s()"]+', expr)
    words = re.findall(r"[a-z0-9]+", raw.lower())
    seen = set(words)
    # the indexed terms a trailing wildcard looks up: the minor segments and the whole tokens between
    # major breakers (KV_TORAccess is one token, kv_toraccess)
    majors = {m for m in re.split(r"[\s\"'(),;{}\[\]<>|!&=]+", raw.lower()) if m} | seen
    pos = [0]

    def term(t):
        if t.startswith('"'):
            ph = re.findall(r"[a-z0-9]+", t.lower())
            return any(words[i:i + len(ph)] == ph for i in range(len(words)))
        if t.endswith("*"):
            return any(m.startswith(t[:-1].lower()) for m in majors)
        return t.lower() in seen

    def expr_or():
        v = expr_and()
        while pos[0] < len(toks) and toks[pos[0]] == "OR":
            pos[0] += 1
            v = expr_and() or v
        return v

    def expr_and():
        v = True
        while pos[0] < len(toks) and toks[pos[0]] not in (")", "OR"):
            v = atom() and v
        return v

    def atom():
        t = toks[pos[0]]
        pos[0] += 1
        if t == "(":
            v = expr_or()
            pos[0] += 1
            return v
        return term(t)

    return expr_or()


def test_kv_macro_terms_select_what_the_engine_keeps(tmp_path):
    """Parity of the `entraprint_kv` raw terms (spl_kv.KV_TERMS) with the parser: every record the
    engine keeps (Key Vault requests, Activity Log changes, Key Vault context: Defender, Service
    Health, Resource Health, Policy) has the terms, in the supplied samples and on the demo tenant;
    the context records about other services do not, nor do the sign-ins."""
    from entraprint.config import KV_CONTEXT_CATEGORIES
    from entraprint.parser import CONTEXT_KEY, iter_records, record_to_kv
    from entraprint.spl_kv import KV_TERMS
    recs = []
    for doc in ("Azure-Key-Vault-EventHub-AuditEvent-Samples.md", "Azure-Activity-Log-Samples-EventHubs.md"):
        for b in re.findall(r"```json\n(.*?)```", (Path(__file__).parent.parent / "docs" / doc).read_text(), re.S):
            try:
                rec = json.loads(b)
            except ValueError:
                continue
            recs.extend(records_from_body(rec) if isinstance(rec, (dict, list)) and "records" in str(rec)[:20] else [rec])
    # the shapes the parser keeps that name no keyvault token in the resourceId (test_keyvault's
    # test_context_records_parse_in_any_shape and the review's)
    extra = [
        {"time": "2026-12-01T10:10:00Z", "category": "Security", "resourceId": "/subscriptions/1111",
         "properties": {"alertType": "KV_TORAccess", "compromisedEntity": "https://kv-two.vault.azure.net/"}},
        {"time": "2026-12-01T10:10:00Z", "category": "Security", "resourceId": "/subscriptions/1111",
         "properties": {"alertType": "KV_AccountVolumeAnomaly", "compromisedEntity": "kv-two"}},
        {"time": "2026-12-01T10:10:00Z", "category": "Security", "resourceId": "/subscriptions/1111",
         "properties": {"alertType": "Unknown", "compromisedEntity": "https://hsm-one.managedhsm.azure.net"}},
        {"time": "2026-12-01T10:05:00Z", "category": "ServiceHealth", "resourceId": "/subscriptions/1111",
         "properties": {"title": "Storage incident", "incidentType": "Incident", "impactedServices": json.dumps(
             [{"ServiceName": "KeyVault", "ImpactedRegions": [{"RegionName": "West Europe"}]}])}},
        {"time": "2026-12-01T10:05:00Z", "category": "ServiceHealth", "resourceId": "/subscriptions/1111",
         "properties": {"title": "Azure KeyVault - degraded", "incidentType": "Incident"}},
        # rare spellings the parser reads (_KEYVAULT_NAMED, _KV_RESOURCE_TYPES)
        {"time": "2026-12-01T10:05:00Z", "category": "ServiceHealth", "resourceId": "/subscriptions/1111",
         "properties": {"title": "Degraded Key Vaults in West Europe", "incidentType": "Incident"}},
        {"time": "2026-12-01T10:05:00Z", "category": "ServiceHealth", "resourceId": "/subscriptions/1111",
         "properties": {"service": "KeyVaults", "incidentType": "Incident"}},
        {"time": "2026-12-01T10:10:00Z", "category": "Security", "resourceId": "/subscriptions/1111",
         "operationName": "Microsoft.Security/locations/alerts/activate/action",
         "properties": {"attackedResourceType": "AzureKeyVault", "compromisedEntity": "kv-two"}},
    ]
    # the documented Defender alert shapes (alerts-schemas): the Activity Log record (its resourceId is the
    # alert; the vault only by name), through Event Hubs with category Administrative, a continuous-export
    # alert (no category), an alerts-API alert
    arid = "/subscriptions/1111/resourceGroups/rg/providers/Microsoft.Security/locations/centralus/alerts/25_abc"
    extra += [
        {"time": "2026-12-01T10:10:00Z", "category": "Security", "resourceId": arid,
         "operationName": "Microsoft.Security/locations/alerts/activate/action", "resultType": "Active",
         "properties": {"eventCategory": "Security", "eventName": "Unusual user accessed a key vault",
                        "severity": "Medium", "compromisedEntity": "kv-two"}},
        {"time": "2026-12-01T10:10:00Z", "category": "Security", "resourceId": arid,
         "operationName": "Microsoft.Security/locations/alerts/activate/action", "resultType": "Active",
         "properties": {"severity": "Low", "compromisedEntity": "kv-two", "attackedResourceType": "Key Vault"}},
        {"time": "2026-12-01T10:10:00Z", "category": "Administrative", "resourceId": arid,
         "operationName": "Microsoft.Security/locations/alerts/activate/action", "resultType": "Active",
         "properties": {"eventCategory": "Security", "eventName": "User accessed high volume of key vaults",
                        "compromisedEntity": "kv-two"}},
        {"AlertType": "KV_TORAccess", "SystemAlertId": "25_def", "TimeGenerated": "2026-12-01T10:10:00Z",
         "CompromisedEntity": "kv-two", "AlertDisplayName": "Access from a TOR exit node to a key vault"},
        {"AlertType": "Unknown", "SystemAlertId": "25_ghi", "TimeGenerated": "2026-12-01T10:10:00Z",
         "AzureResourceId": "/subscriptions/1111/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-two"},
        {"id": arid, "type": "Microsoft.Security/Locations/alerts",
         "properties": {"alertType": "KV_UserAnomaly", "systemAlertId": "25_abc", "compromisedEntity": "kv-two",
                        "timeGeneratedUtc": "2026-12-01T10:10:00Z"}},
    ]
    recs.extend(extra)
    for r in extra:
        st: dict = {}
        assert record_to_kv(r, st) is None and st.get(CONTEXT_KEY), r
    # a dismiss record (the alert id only) is kept when its alert is: the macro selects every one
    dismiss = {"time": "2026-12-01T11:00:00Z", "category": "Security", "resourceId": arid,
               "operationName": "Microsoft.Security/locations/alerts/dismiss/action", "resultType": "Succeeded"}
    assert _spl_terms_match(KV_TERMS, json.dumps(dismiss))
    assert not _spl_terms_match(KV_TERMS, json.dumps(dict(dismiss, operationName=dismiss["operationName"].replace(
        "dismiss", "activate"))))
    base, live = generate(tmp_path, seed=7, st=False)   # the Key Vault records (storage: test_storage.py)
    recs.extend(iter_records([live]))
    kept = dropped = ctx_dropped = 0
    for r in recs:
        st: dict = {}
        e = record_to_kv(r, st)
        keep = e is not None or bool(st.get(CONTEXT_KEY))
        hit = _spl_terms_match(KV_TERMS, json.dumps(r))
        if keep:
            assert hit, json.dumps(r)[:300]
            kept += 1
        elif str(r.get("category", "")).lower() in KV_CONTEXT_CATEGORIES:
            assert not hit, json.dumps(r)[:300]   # Azure SQL incident, a virtual machine's alert
            ctx_dropped += 1
        elif str(r.get("category", "")).endswith("SignInLogs"):
            assert not hit
            dropped += 1
    assert kept > 500 and ctx_dropped == 2 and dropped > 100
    # the terms are one group: what a search appends is ANDed with all of it
    assert KV_TERMS.startswith("(") and KV_TERMS.endswith(")") and _spl_balanced(KV_TERMS) is None
    assert _spl_terms_match(KV_TERMS + " AuditEvent", '{"category": "AuditEvent", "r": "MICROSOFT.KEYVAULT"}')
    assert not _spl_terms_match(KV_TERMS + " AuditEvent", '{"category": "ServiceHealth", "service": "Key Vault"}')


def test_kv_spl_regexes_match_the_records(tmp_path):
    """The claim, vault and object rex of the Key Vault searches read what the parser reads, on the
    demo tenant's own Key Vault records (as the add-on indexes them: one JSON record per event)."""
    from entraprint.parser import iter_records, kv_from_records
    from entraprint.spl import regex_literals, spl_unescape
    from entraprint.spl_kv import CLAIMS
    base, live = generate(tmp_path, seed=7)
    recs = [r for r in iter_records([live]) if str(r.get("category", "")).lower() == "auditevent"]
    assert recs
    pats = [re.compile(re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", spl_unescape(raw))) for _, raw in regex_literals(CLAIMS)]
    evs = kv_from_records(recs)
    by_id = {}
    for e in evs:
        by_id.setdefault(e.oid or e.appid, e)
    n = 0
    for r in recs:
        raw = json.dumps(r)
        got = {}
        for p in pats:
            m = p.search(raw)
            if m:
                got.update({k: v for k, v in m.groupdict().items() if v})
        who = got.get("caller_oid") or got.get("caller_app")
        if who:
            assert who in by_id, who
            n += 1
    assert n > len(recs) // 2


def test_kv_collect_reports_key_vault_counts(tmp_path):
    """Search Splunk (entraprintcollect) counts the Key Vault records it parsed, in its row, its
    summary and its progress lines."""
    from entraprint.parser import iter_records
    from entraprint.splunk_app import write_app
    root, _ = write_app(tmp_path / "app")
    base, live = generate(tmp_path, seed=7)
    nonp = tmp_path / "nonp"
    nonp.mkdir()
    (nonp / "numpy.py").write_text("raise ImportError('no numpy, as in Splunk')\n")
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state"), "PYTHONPATH": str(nonp)}
    recs = list(iter_records([live]))
    n_audit = sum(1 for r in recs if str(r.get("category", "")).lower() == "auditevent")
    n_admin = sum(1 for r in recs if str(r.get("category", "")).lower() == "administrative")
    assert n_audit and n_admin
    log: list[str] = []
    c = _chunked(root / "bin" / "entraprintcollect.py", ["purpose=live", "baseline=kv"],
                 [json.dumps(r) for r in recs][::-1], env, chunk=4000, log=log)[0]
    summ = json.loads(c["json"])
    assert 0 < int(c["kv_events"]) <= n_audit and 0 < int(c["kv_changes"]) <= n_admin
    assert (summ["kv_events"], summ["kv_changes"]) == (int(c["kv_events"]), int(c["kv_changes"]))
    assert summ["kv_vaults"] >= 3
    prog = _progress(log[-1])
    assert prog[-1]["kv_events"] == summ["kv_events"] and prog[-1]["kv_changes"] == summ["kv_changes"]
    assert any("Key Vault" in str(p.get("label", "")) for p in prog)


def test_splunk_app_kv_macros(tmp_path):
    from entraprint.splunk_app import DATA_MACRO, KV_MACRO
    root, _ = write_app(tmp_path / "app", kv_index="kvidx")
    macros = _read_conf((root / "default" / "macros.conf").read_text())
    assert macros[MACRO]["definition"] == 'index=azure sourcetype="mscs:azure:eventhub"'
    from entraprint.spl_kv import KV_TERMS
    assert macros[KV_MACRO]["definition"] == f'index=kvidx sourcetype="mscs:azure:eventhub" {KV_TERMS}'
    # the macro also selects the Key Vault context of the Activity Log, each category with its own term
    assert '((Policy OR ResourceHealth) keyvault)' in KV_TERMS
    assert ('((Security OR SystemAlertId) (keyvault OR keyvaults OR azurekeyvault OR KV_* OR "key vault" OR "key vaults" OR '
            '"vault.azure.net" OR "managedhsm.azure.net"))') in KV_TERMS
    assert '(Security alerts (dismiss OR resolve))' in KV_TERMS
    assert '(ServiceHealth ("Key Vault" OR "key vaults" OR keyvault OR keyvaults))' in KV_TERMS
    assert macros[DATA_MACRO]["definition"] == f"(`{MACRO}`) OR (`{KV_MACRO}`) OR (`entraprint_storage`)"
    conf = _read_conf((root / "default" / "savedsearches.conf").read_text())
    for name in ("entraprint engine - Anomaly detection", "entraprint engine - Baseline"):
        assert conf[name]["search"].startswith(f"`{DATA_MACRO}` | fields _raw | "), name
    kv = {n: s for n, s in conf.items() if n.startswith("entraprint - KV-")}
    assert len(kv) == sum(1 for d in build_spl() if d.id.startswith("KV-"))
    assert any(s["alert.severity"] == "6" for s in kv.values())
    bnf = (root / "default" / "searchbnf.conf").read_text()
    assert "(kv=<bool>)?" in bnf and "`entraprint_base` earliest" not in bnf


def _test_app():
    """splunk/docker/test_app.py (its oracles: what the Key Vault alerts must and must not report)."""
    import importlib.util
    p = Path(__file__).resolve().parents[1] / "splunk" / "docker" / "test_app.py"
    spec = importlib.util.spec_from_file_location("entraprint_docker_test_app", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_kv001_does_not_flag_routine_workloads(demo_data):
    """KV-001 (suspicious sign-in, then Key Vault use): Azure-hosted service principals and managed
    identities sign in from hosting ASNs (8075) all the time, so hosting networks and legacy clients
    flag people only; a workload needs risk, or a hosting network new for it in the look-back. Run
    hourly over the demo tenant's live day, only the planted actors remain."""
    from entraprint.parser import iter_records, parse_time
    _, _, _, d = demo_data
    ta = _test_app()
    recs = list(iter_records([d / "baseline.jsonl", d / "live.jsonl"]))
    ts = [t for t in (parse_time(r.get("time")) for r in iter_records([d / "live.jsonl"]) if r.get("time")) if t]
    nows = [min(ts) + 3600 * i for i in range(int((max(ts) - min(ts)) // 3600) + 2)]
    new, old = ta.kv001_expected(recs, nows), ta.kv001_expected(recs, nows, workload_rule=False)
    want = ta.kv_expected(recs)
    planted = want["KV-004"] | want["KV-024"]   # jane's stolen token; svc-infra-automation on a hosting network
    assert {w for w, _ in new} == planted
    assert len({w for w, _ in old} - planted) >= 5   # the rule before: every Azure-hosted workload
    spl = _kv_dets()["KV-001"].spl
    assert 'in(category, "ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs")' in spl
    assert "eval suspicious=if(workload=1, if(" in spl and "hosting=1 AND asn_first>wl_first+3600" in spl


def test_kv_docker_oracles_find_the_planted_scenarios(demo_data):
    """kv_expected (test_app.py, the Docker check of the KV alerts) finds every planted scenario on
    the demo tenant, and nothing routine: KV-008 on the denied object only, KV-015 per setting."""
    from entraprint.parser import iter_records
    _, _, _, d = demo_data
    want = _test_app().kv_expected(list(iter_records([d / "baseline.jsonl", d / "live.jsonl"])))
    assert all(want.values()), want
    assert len(want["KV-008"]) == 2 and any(w.startswith("ip:") for w in want["KV-008"])
    assert want["KV-015"] == {"kv-payroll", "kv-legacy"}   # Azure Policy's routine re-applies are not changes


def _rex_py(spl_line: str):
    from entraprint.spl import regex_literals, spl_unescape
    (_, raw), = regex_literals(spl_line)
    return re.compile(re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", spl_unescape(raw)))


def test_kv_spl_reads_request_bodies_in_any_letter_case():
    """Activity Log request bodies are [unverified]; the parser reads their keys case-insensitively,
    so the searches do too: a PascalCase role assignment names its grantee and role."""
    dets = _kv_dets()
    lines = {}
    for did in ("KV-010", "KV-011", "KV-012", "KV-013", "KV-026"):
        for line in dets[did].spl.splitlines():
            m = re.search(r"\(\?<(\w+)>", line)
            if line.startswith("| rex field=") and m:
                lines[m.group(1)] = line
    role = "/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6"
    for body in ({"properties": {"principalId": "AAA-1", "roleDefinitionId": role}},
                 {"Properties": {"PrincipalId": "AAA-1", "RoleDefinitionId": role}},
                 {"principalid": "AAA-1", "roledefinitionid": role}):
        text = json.dumps(body)
        assert _rex_py(lines["ra_oid"]).search(text).group("ra_oid") == "AAA-1", body
        assert _rex_py(lines["ra_role"]).search(text).group("ra_role") == role, body
    pol = json.dumps({"Properties": {"AccessPolicies": [{"TenantId": "t", "ObjectId": "o1"}, {"objectId": "o2"}]}})
    assert [m.group("ap_oid") for m in _rex_py(lines["ap_oid"]).finditer(pol)] == ["o1", "o2"]
    vault = json.dumps({"Properties": {"EnableRbacAuthorization": True, "PublicNetworkAccess": "Enabled",
                                       "SoftDeleteRetentionInDays": 7, "NetworkAcls": {
                                           "DefaultAction": "Allow", "IpRules": [{"Value": "0.0.0.0/0"}]}}})
    got = {k: _rex_py(lines[k]).search(vault) for k in ("rbac", "pna", "days", "acl", "rules_raw")}
    assert got["rbac"].group("rbac") == "true" and got["pna"].group("pna") == "Enabled"
    assert got["days"].group("days") == "7" and got["acl"].group("acl") == "Allow"
    assert _rex_py(lines["rules"]).search(got["rules_raw"].group("rules_raw")).group("rules") == "0.0.0.0/0"


def test_kv_spl_config_changes_need_a_known_previous_value():
    """ARM PUTs restate every property: a vault's first logged write in the look-back (a redeploy,
    a new vault) is not a change. Transitions compare with a previous value that exists."""
    dets = _kv_dets()
    for did, fields in (("KV-012", ("rbac",)), ("KV-013", ("pna", "acl", "rules", "bypass")),
                        ("KV-026", ("soft", "purge", "days"))):
        change = dets[did].spl.split("| eval change=", 1)[1].split("\n| where", 1)[0]
        assert "coalesce(prev_" not in change and '"unknown"' not in change, did
        for f in fields:
            assert f"isnotnull(prev_{f})" in change or f'prev_{f}="true"' in change, (did, f)
    kv15 = dets["KV-015"].spl
    assert "by setting" in kv15 and "prev_exported=1" in kv15   # each diagnostic setting against its own past


def test_kv_spl_critical_prefilter_uses_whole_tokens():
    """Splunk matches raw terms against whole indexed tokens: "*signing*" must not become the term
    "signing" (it would miss "codesigning-key"). Only pieces bounded by the name's edges or by minor
    breakers become terms; otherwise KV-005 reads every SecretGet and says so."""
    from entraprint.spl_kv import critical_terms
    assert critical_terms(["*signing*"]) == [] and critical_terms(["*prod-db*", "*master-key*"]) == []
    assert critical_terms(["*prod-db-pass*"]) == ['"db"']       # "db" sits between two breakers
    assert critical_terms(["kv-app/prod-db-password", "root-ca-*"]) == ['"ca" "root"', '"db" "password" "prod"']
    assert critical_terms(["re:^x$"]) == [] and critical_terms(["prod[12]"]) == []
    spl = _kv_dets()["KV-005"].spl
    assert "TUNE: no raw-term pre-filter" in spl and '"signing"' not in spl.split("\n", 1)[0]
    exact = _kv_dets(kv_critical=["kv-app-prod/prod-db-password"])["KV-005"].spl
    assert '("db" "password" "prod")' in exact.split("\n", 1)[0] and "TUNE: no raw-term" not in exact


def test_kv_spl_high_volume_searches_prefilter_or_say_so():
    """Key Vault logs are high volume: the look-back searches read Key Vault requests through
    operation-name terms, and say what they still read in a TUNE note."""
    from entraprint.spl_kv import op_terms
    dets = _kv_dets()
    uses = op_terms("read", "backup", "crypto")
    for did in ("KV-010", "KV-011", "KV-028"):
        first = dets[did].spl.split("\n", 1)[0]
        assert f"category=AuditEvent {uses})" in first, did
        assert "category=AuditEvent)" not in first, did
    for did in ("KV-002", "KV-006", "KV-010", "KV-011", "KV-018", "KV-019", "KV-028", "KV-031"):
        assert "TUNE:" in dets[did].spl, did
    assert "secretget" in uses and "keydecrypt" in uses and "secretlist" not in uses


def test_kv_spl_firewall_and_denied_searches_are_not_hourly_noise():
    """KV-009 reports a caller and address newly denied by a vault's firewall (not a misconfigured
    client every hour); KV-008's success must be on what was denied."""
    dets = _kv_dets()
    kv9 = dets["KV-009"].spl
    assert "earliest=-8d@d" in kv9.split("\n", 1)[0] and "forbiddenbyfirewall" in kv9.split("\n", 1)[0]
    assert "by who ip vault" in kv9 and 'first_denied>=relative_time(now(), "-65m@m")' in kv9
    assert "by who target" in dets["KV-008"].spl


def test_kv_records_bounded_and_off_switch(tmp_path):
    """engine.Records keeps at most kv_max data-plane requests (the rest counted, Activity Log
    changes always kept), skips Key Vault records unparsed when Key Vault is off, and counts
    duplicates per source so the progress counts match the collected dataset's summary."""
    from entraprint import datasets
    from entraprint.engine import Records
    from entraprint.parser import iter_records
    from entraprint.datasets import kv_counts
    _, live = generate(tmp_path, seed=7, st=False)
    recs = list(iter_records([live]))
    act = [r for r in recs if str(r.get("category", "")).lower() == "administrative"]
    full = Records()
    full.add(recs)
    full.add(act)          # Event Hub delivers at least once: the Activity Log records again
    full.add(recs[:50])
    c = kv_counts(full)
    n_kv = sum(1 for e in full.kv if e.source == "kv")
    assert c == {"kv_events": n_kv, "kv_changes": len(full.kv) - n_kv, "kv_dropped": 0}
    assert full.kv_stats["activity_duplicates"] >= len(act) // 2
    summ = datasets.summary("live", full, 0, {}, Config())
    assert (summ["kv_events"], summ["kv_changes"]) == (c["kv_events"], c["kv_changes"])
    capped = Records(kv_max=10)
    capped.add(recs)
    cc = kv_counts(capped)
    assert cc["kv_events"] == 10 and cc["kv_dropped"] >= n_kv - 10 and cc["kv_changes"] == c["kv_changes"]
    assert any("kv_max_events" in w for w in datasets.summary("live", capped, 0, {}, Config())["warnings"])
    off = Records(kv=False)
    off.add(recs)
    assert off.kv == [] and off.kv_stats["kv_skipped_off"] > 0 and len(off.signins) == len(full.signins)
    assert Config().kv_max_events == 200_000
