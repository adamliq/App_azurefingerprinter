"""Campaigns and the audit-log kill chain (entraprint/campaigns.py; DESIGN.md, "Campaigns and the
kill chain"), on the synthetic tenant and its planted attacks."""
import json
import re

import pytest

from entraprint import campaigns as cp
from entraprint import uidata
from entraprint.config import Config
from entraprint.engine import Records, State, build_baseline, detect
from entraprint.enrich import Context, finish
from entraprint.parser import iter_records
from entraprint.synth import generate

JANE = "jane.citizen@contoso.com.au"
PAYROLL = "sp:9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
HR = "sp:5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d"
DISPOSABLE = "svc-sync-7f3a@contoso.com.au"
VULTR_SPRAY = {f"{u}@contoso.com.au" for u in ("olivia.smith", "noah.brown", "jack.taylor", "william.white",
                                               "oliver.anderson", "henry.chen", "lucas.lee", "thomas.robinson")}
LOOKALIKES = {f"{u}@contoso.com.au" for u in ("sienna.baker", "max.murphy", "liam.jones", "ben.nguyen",
                                              "jacob.ford", "cooper.scott")}


@pytest.fixture(scope="module")
def tenant(tmp_path_factory):
    d = tmp_path_factory.mktemp("camp")
    base, live = generate(d / "logs", seed=7)
    cfg = Config()
    b = Records()
    b.add(iter_records([base]))
    state = build_baseline(b.aggs(cfg), cfg)
    state.save(d / "state")
    lv = Records()
    lv.add(iter_records([live]))
    return d, lv


def _run(d, lv, learn=False, state=None, detail=True):
    state = state or State.load(d / "state")
    aggs = lv.aggs(state.cfg)
    rep = finish(detect(aggs, state, detail=detail), Context(state.cfg, state, aggs, lv.signins, lv.audits, learn=learn))
    return rep, state


@pytest.fixture(scope="module")
def run(tenant):
    d, lv = tenant
    rep, _ = _run(d, lv)
    return rep, rep["blocks"]["campaigns"]


def _of(block, entity):
    return next(c for c in block["campaigns"] if any(m["entity"] == entity for m in c["members"]))


def test_campaigns_group_the_planted_attacks(run):
    rep, b = run
    assert b["available"] and b["version"] == cp.CAMPAIGNS_VERSION and b["campaigns_total"] >= 10
    assert all(re.fullmatch(r"K-[0-9A-F]{8}", c["id"]) for c in b["campaigns"])
    assert len({c["id"] for c in b["campaigns"]}) == len(b["campaigns"])
    # each spray is its own campaign: the Vultr spray's accounts are together, apart from the Cloudflare one
    vultr = _of(b, "olivia.smith@contoso.com.au")
    assert VULTR_SPRAY <= {m["entity"] for m in vultr["members"]}
    assert not any(m["entity"].startswith("probe:AS13335") for m in vultr["members"])
    assert _of(b, "probe:AS13335")["id"] != vultr["id"]
    # the residential-proxy spray: 12 networks, one campaign, linked as one distributed spray
    dist = _of(b, "probe:AS38285")
    assert dist["sessions"] == 12 and dist["links"][0]["kind"] == "spray"
    # every multi-session campaign says why its members are linked
    assert all(c["links"] for c in b["campaigns"] if c["sessions"] > 1)
    # the benign look-alikes are not in a campaign
    members = {m["entity"] for c in b["campaigns"] for m in c["members"]}
    assert not members & LOOKALIKES
    assert b["sessions_in_campaigns"] + b["not_in_campaign"] == b["candidates"]


def test_kill_chain_with_audit_persistence(run):
    """Jane's AiTM replay: the stolen session adds a secret to svc-payroll-sync and weakens the MFA
    policy (AuditLogs), and the app then signs in with that secret: one campaign, four stages."""
    _, b = run
    c = _of(b, JANE)
    assert {m["entity"] for m in c["members"]} == {JANE, PAYROLL}
    assert any(x["kind"] == "change" for x in c["links"])
    kc = c["kill_chain"]
    st = {s["stage"]: s for s in kc["stages"]}
    assert {"credential_access", "persistence", "defense_evasion", "lateral_movement"} <= set(st)
    assert "audit" in st["persistence"]["sources"] and "audit" in st["defense_evasion"]["sources"]
    assert any("Certificates and secrets" in e["text"] for e in st["persistence"]["evidence"])
    assert {"persistence", "defense_evasion"} <= set(kc["audit_stages"]) and kc["audits_tied"] == 2
    assert JANE in {x["entity"] for x in c["identities"]["compromised"]}
    assert kc["progression"] == [s["stage"] for s in sorted(kc["stages"], key=lambda s: (s["ts"], cp.STAGE_ORDER[s["stage"]]))]
    assert all(s["attack"] for s in kc["stages"]) and c["attack"]
    # the disposable account: created by the HR connector's stolen credential, used, then disabled
    anti = _of(b, DISPOSABLE)
    assert HR in {m["entity"] for m in anti["members"]}
    ev = {s["stage"]: [e["text"] for e in s["evidence"]] for s in anti["kill_chain"]["stages"]}
    assert any("Add user" in t for t in ev["persistence"]) and any("Disable account" in t for t in ev["defense_evasion"])
    # Grace's attacker deletes six accounts: impact, tied by the compromised identity
    grace = _of(b, "grace.thomas@contoso.com.au")
    imp = next(s for s in grace["kill_chain"]["stages"] if s["stage"] == "impact")
    assert any(e["source"] == "audit" and "compromised" in e["join"] for e in imp["evidence"])


def test_audit_stage_privileged_roles_only():
    assert cp.audit_stage("Add member to role", ["user x", "role Global Administrator"])[0] == "privilege_escalation"
    assert cp.audit_stage("Add member to role", ["user x", "role Reports Reader"]) is None
    assert cp.audit_stage("Add service principal credentials", ["app"])[0] == "persistence"
    assert cp.audit_stage("Update application – Certificates and secrets management", [])[0] == "persistence"
    assert cp.audit_stage("Update conditional access policy", [])[0] == "defense_evasion"
    assert cp.audit_stage("Set federation settings on domain", [])[0] == "persistence"
    assert cp.audit_stage("User registered security info", [])[0] == "persistence"
    assert cp.audit_stage("Hard delete user", [])[0] == "impact"
    assert cp.audit_stage("Update user", []) is None
    # role definitions and PIM role settings: only for privileged roles too
    assert cp.audit_stage("Add role definition", ["Custom helpdesk"]) is None
    assert cp.audit_stage("Update role definition", ["role Reports Reader"]) is None
    assert cp.audit_stage("Update role setting in PIM", ["role Reports Reader"]) is None
    assert cp.audit_stage("Update role setting in PIM", ["role Global Administrator"])[0] == "privilege_escalation"
    assert cp.audit_stage("Add eligible member to role", ["user x", "role Privileged Role Administrator"])[0] \
        == "privilege_escalation"


def test_session_keys_and_analyst_reason(run):
    rep, b = run
    assert "campaign" in uidata.ANOMALY_UI_KEYS
    ids = {c["id"] for c in b["campaigns"]}
    tagged = [a for a in rep["anomalies"] if a.get("campaign")]
    assert tagged and all(a["campaign"] in ids for a in tagged)
    res = {r["session_id"]: r for r in rep["results"]}
    assert all(res[a["session_id"]]["campaign"] == a["campaign"] for a in tagged)
    for a in tagged:   # cited without changing the score
        f = [x for x in a["analysis"]["risk_factors"] if x["explanation"].startswith("Part of campaign")]
        assert len(f) == 1 and f[0]["score_modifier"] == 0
        assert a["analysis"]["risk_score"] == max(0, min(10, sum(x["score_modifier"] for x in a["analysis"]["risk_factors"])))
    # the page row of a member carries its campaign; the block is JSON-ready
    rows = [json.loads(r["json"]) for r in uidata.ui_rows(rep, type("R", (), {"records": 0})(), 0, "b")]
    assert any(r.get("campaign") for r in rows[1:]) and json.loads(json.dumps(b)) == b


def test_campaign_ids_are_stable_and_verdicts_unchanged(tenant, run):
    d, lv = tenant
    rep, b = run
    rep2, _ = _run(d, lv)
    assert [c["id"] for c in rep2["blocks"]["campaigns"]["campaigns"]] == [c["id"] for c in b["campaigns"]]
    # the step changes no verdict: the same run without it
    import entraprint.enrich as en
    en._load()
    saved = list(en.POST)
    en.POST[:] = [p for p in en.POST if p[0] != "campaigns"]
    try:
        rep3, _ = _run(d, lv)
    finally:
        en.POST[:] = saved
    v = lambda r: sorted((a["session_id"], a["analysis"]["verdict"], a["analysis"]["risk_score"]) for a in r["anomalies"])  # noqa: E731
    assert v(rep3) == v(rep) and "campaigns" not in rep3["blocks"]


def test_campaigns_persist_only_when_learning(tenant, tmp_path):
    d, lv = tenant
    st = State.load(d / "state")
    rep, st = _run(d, lv, state=st)
    assert "campaigns" not in st.ext and not rep["blocks"]["campaigns"]["state"]["saved"]
    rep, st = _run(d, lv, learn=True, state=st)
    blk = rep["blocks"]["campaigns"]
    assert blk["state"]["saved"] and all(c["status"] == "new" for c in blk["campaigns"])
    stored = st.ext["campaigns"]
    assert len(stored["campaigns"]) == blk["campaigns_total"]
    assert all(len(r["keys"]) <= cp.STATE_KEYS_MAX for r in stored["campaigns"])
    st.save(tmp_path / "s")
    st = State.load(tmp_path / "s")
    assert st.ext["campaigns"] == json.loads(json.dumps(stored))
    # the same window again: still new (first seen in this window), same ids
    rep2, _ = _run(d, lv, state=State.load(tmp_path / "s"))
    assert [c["id"] for c in rep2["blocks"]["campaigns"]["campaigns"]] == [c["id"] for c in blk["campaigns"]]
    assert all(c["status"] == "new" for c in rep2["blocks"]["campaigns"]["campaigns"])
    # a campaign the baseline saw before this window: continuing, keeps its id and first_seen
    jane = _of(blk, JANE)
    for r in st.ext["campaigns"]["campaigns"]:
        if r["id"] == jane["id"]:
            r["id"], r["first_seen"] = "K-0000CAFE", jane["first_seen"] - 3 * 86400
    rep3, _ = _run(d, lv, state=st)
    j3 = _of(rep3["blocks"]["campaigns"], JANE)
    assert j3["id"] == "K-0000CAFE" and j3["status"] == "continuing"
    assert j3["first_seen_ever"] == jane["first_seen"] - 3 * 86400 and j3["prior"]["runs"] == 1
    assert rep3["blocks"]["campaigns"]["state"]["continuing"] >= 1


def test_state_is_bounded(tenant, monkeypatch):
    d, lv = tenant
    st = State.load(d / "state")
    old = [{"id": f"K-{i:08X}", "first_seen": 1.0e9 + i, "last_seen": 1.0e9 + i, "keys": [f"ip:10.0.{i // 256}.{i % 256}|1"],
            "runs": 1, "sessions": 1} for i in range(30)]
    st.ext["campaigns"] = {"version": cp.CAMPAIGNS_VERSION, "campaigns": old}
    monkeypatch.setattr(cp, "STATE_MAX", 20)
    rep, st = _run(d, lv, learn=True, state=st)
    recs = st.ext["campaigns"]["campaigns"]
    # the 30 old ones are past the TTL; the cap holds; every drop is counted
    assert len(recs) <= 20 and not any(r["id"] in {o["id"] for o in old} for r in recs)
    assert st.ext["campaigns"]["evicted"] == rep["blocks"]["campaigns"]["state"]["evicted"] >= 30


def test_cli_prints_campaigns(tenant, tmp_path, capsys):
    from entraprint.cli import main
    d, _ = tenant
    assert main(["detect", str(d / "logs" / "live.jsonl"), "--state", str(d / "state")]) in (0, 2)
    out = capsys.readouterr().out
    assert "--- Campaigns ---" in out and re.search(r"K-[0-9A-F]{8} new", out)


def test_splunk_output_campaigns_and_state_action(tmp_path):
    """entraprintdetect output=campaigns and entraprintstate action=campaigns, run from the packaged
    bin/ as Splunk runs them (no NumPy); learn=t saves the campaigns with the baseline."""
    from test_entraprint import _chunked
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
    _chunked(bin_ / "entraprintcollect.py", ["purpose=baseline", "baseline=c"], braw, env, chunk=4000)
    _chunked(bin_ / "entraprintstate.py", ["baseline=c", "action=build"], [], env)
    rows = _chunked(bin_ / "entraprintdetect.py", ["baseline=c", "output=campaigns"], lraw, env)
    assert len(rows) >= 10 and all(re.fullmatch(r"K-[0-9A-F]{8}", r["campaign"]) for r in rows)
    c = json.loads(rows[0]["json"])
    assert rows[0]["status"] == "new" and c["kill_chain"]["stages"] and rows[0]["stages"]
    hot = _chunked(bin_ / "entraprintdetect.py", ["baseline=c", "output=campaigns", "min_risk=7"], lraw, env)
    assert {r["campaign"] for r in hot} == {r["campaign"] for r in rows if int(r["max_risk"]) >= 7}
    # the alert rows name each session's campaign
    alerts = _chunked(bin_ / "entraprintdetect.py", ["baseline=c"], lraw, env)
    assert {r["campaign"] for r in alerts if r.get("campaign")} <= {r["campaign"] for r in rows}
    # nothing remembered until a learning run
    st = lambda *a: _chunked(bin_ / "entraprintstate.py", ["baseline=c", *a], [], env)  # noqa: E731
    assert st("action=campaigns") == []
    _chunked(bin_ / "entraprintcollect.py", ["purpose=live", "baseline=c"], lraw, env, chunk=4000)
    st("action=detect", "learn=t")
    mem = st("action=campaigns")
    assert {r["campaign"] for r in mem} == {r["campaign"] for r in rows}
    assert json.loads(mem[0]["json"])["runs"] == 1


def _probe_ctx(spec, state=None, learn=False):
    """A hand-made run: spec = [(session_id, entity, start, ip, verdict)], one edge each."""
    from types import SimpleNamespace as N
    aggs, anoms = [], []
    for sid, ent, start, ip, v in spec:
        e = N(ip=ip, asn=20473, first=start, successes=0, resource_id="", resource="")
        aggs.append(N(session_id=sid, entity=ent, kind="user", start=start, end=start + 600, edges=[e], outcomes={},
                      platforms=set(), spray=None, audits=[]))
        anoms.append({"session_id": sid, "entity": ent, "start": start, "display": ent,
                      "analysis": {"verdict": v, "risk_score": 8, "risk_factors": [], "attack_techniques": []},
                      "signals": [{"kind": "failure_burst", "text": "x"}, {"kind": "mfa_fatigue", "text": "y"}]})
    rep = {"anomalies": anoms, "results": [{"session_id": a["session_id"]} for a in anoms], "blocks": {}}
    ctx = N(cfg=Config(), state=state, aggs=aggs, audits=[], learn=learn, mode="full", data={}, prog=None)
    return rep, ctx


def test_campaign_ids_unique_when_one_ip_returns_later():
    """One attacker IP in two bursts 12 h apart: two campaigns, two ids, each member tagged with its own."""
    T = 1_700_000_000
    spec = [("s1", "a@x", T, "45.32.1.1", "likely_malicious"), ("s2", "b@x", T + 100, "45.32.1.1", "likely_malicious"),
            ("s3", "c@x", T + 12 * 3600, "45.32.1.1", "likely_malicious"),
            ("s4", "d@x", T + 12 * 3600 + 100, "45.32.1.1", "likely_malicious")]
    rep, ctx = _probe_ctx(spec)
    b = cp.build(rep, ctx)
    ids = [c["id"] for c in b["campaigns"]]
    assert len(ids) == 2 and len(set(ids)) == 2
    tag = {r["session_id"]: r["campaign"] for r in rep["results"]}
    assert tag["s1"] == tag["s2"] != tag["s3"] == tag["s4"]
    assert cp.build(*_probe_ctx(spec))["campaigns"][0]["id"] in ids   # stable on a re-run


def test_relearning_a_window_changes_nothing(tenant):
    d, lv = tenant
    st = State.load(d / "state")
    first = None
    for i in range(3):
        aggs = lv.aggs(st.cfg)
        ctx = Context(st.cfg, st, aggs, lv.signins, lv.audits, learn=True)
        rep = finish(detect(aggs, st, learn=True, detail=True), ctx)
        if i == 0:
            assert rep["blocks"]["campaigns"]["state"]["saved"] and ctx.data["campaigns_changed"]
            first = json.loads(json.dumps(st.ext["campaigns"]))
            continue
        assert rep.get("learned") == 0
        recs = st.ext["campaigns"]["campaigns"]
        # no run and no session counted twice (a stage the re-scored window now shows may be added)
        assert [(r["id"], r["runs"], r["sessions"], r["windows"]) for r in recs] \
            == [(r["id"], r["runs"], r["sessions"], r["windows"]) for r in first["campaigns"]]
        if i == 2:   # nothing left to change: so entraprintstate action=detect saves nothing
            assert not rep["blocks"]["campaigns"]["state"]["saved"] and not ctx.data.get("campaigns_changed")
    assert all(r["runs"] == 1 and len(r["windows"]) == 1 for r in first["campaigns"])


def test_state_cap_drops_the_oldest(tenant, monkeypatch):
    d, lv = tenant
    st = State.load(d / "state")
    rep0, _ = _run(d, lv)
    n = rep0["blocks"]["campaigns"]["campaigns_total"]
    t0 = rep0["blocks"]["campaigns"]["window"][0]
    # recent records (inside the TTL), oldest last_seen first
    old = [{"id": f"K-{i:08X}", "first_seen": t0 - 10 * 86400 + i, "last_seen": t0 - 10 * 86400 + i,
            "keys": [f"ip:10.0.{i // 256}.{i % 256}|1"], "runs": 1, "sessions": 1} for i in range(10)]
    st.ext["campaigns"] = {"version": cp.CAMPAIGNS_VERSION, "campaigns": old}
    monkeypatch.setattr(cp, "STATE_MAX", n + 4)
    rep, st = _run(d, lv, learn=True, state=st)
    recs = {r["id"] for r in st.ext["campaigns"]["campaigns"]}
    assert len(recs) == n + 4
    assert recs >= {o["id"] for o in old[6:]} and not recs & {o["id"] for o in old[:6]}
    assert rep["blocks"]["campaigns"]["state"]["evicted"] == 6 == st.ext["campaigns"]["evicted"]


def test_weak_keys_are_bounded_and_counted():
    w = {k: [f"{k}{i}" for i in range(8)] for k in cp.WEAK_KINDS}
    keys, cut = cp._weak_keys(w)
    assert len(keys) == cp.WEAK_KEYS_MAX and cut == len(cp._WEAK_PAIRS) * 64 - cp.WEAK_KEYS_MAX
    assert all(i == "0" for k in keys[:len(cp._WEAK_PAIRS)] for i in (k[1][-1], k[3][-1]))  # first values first
    small = {"net": ["n1", "n2"], "hasn": ["h"], "ua": [], "pattern": ["p"], "ident": ["a", "b", "c"], "cisa": []}
    keys, cut = cp._weak_keys(small)
    assert len(keys) == 15 and cut == 0 and len(set(keys)) == 15


def test_audit_stage_roles_pim_and_mappings():
    """Privileged roles beyond AUD-051..055 (by name or Role.TemplateId), PIM activations as the use
    of an eligible role (not a new assignment), and the corrected technique of each mapping."""
    from entraprint.campaigns import audit_stage
    from entraprint.catalogue import audit_rule, privileged_role
    for role in ("Security Administrator", "Hybrid Identity Administrator", "Exchange Administrator", "User Administrator"):
        assert audit_stage("Add member to role", (f"role {role}",))[0] == "privilege_escalation", role
    assert audit_stage("Add member to role", ("role Message Center Reader",)) is None
    assert privileged_role(("62e90394-69f5-4237-9190-012177145e10",)) and not privileged_role(("role Reports Reader",))
    for act in ("Add member to role requested (PIM activation)", "Add member to role completed (PIM activation)"):
        st = audit_stage(act, ("role Global Administrator", "liam.jones@contoso.com.au"))
        assert st[0] == "privilege_escalation" and st[1].startswith("T1078.004"), act
        assert audit_rule(act) == (2, ("AUD-056",)), act
    assert audit_stage("Add owner to application", ())[1] == "T1098 Account Manipulation"
    assert audit_stage("Add app role assignment to service principal", ())[1].startswith("T1098.003")
    assert audit_stage("Admin updated security info", ())[1].startswith("T1556.006")
    assert audit_stage("Reset user password", ("jacob.ford@contoso.com.au",))[0] == "persistence"
    assert audit_stage("Delete user", ())[0] == audit_stage("Disable account", ())[0] == "impact"
    assert audit_stage("Update user", (), ("AUD-016",))[1].startswith("T1556.006") and audit_stage("Update user", ()) is None


def test_parser_names_a_role_from_its_template_id_and_legacy_mfa_update():
    from entraprint.parser import record_to_audit
    rec = {"category": "AuditLogs", "time": "2026-12-14T18:10:00Z", "properties": {
        "id": "r1", "activityDisplayName": "Add member to role", "activityDateTime": "2026-12-14T18:10:00Z",
        "initiatedBy": {"user": {"userPrincipalName": "x@contoso.com.au"}},
        "targetResources": [{"type": "User", "userPrincipalName": "y@contoso.com.au", "modifiedProperties": [
            {"displayName": "Role.TemplateId", "newValue": '"8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2"'}]},
            {"type": "Role", "displayName": None, "id": "0f0e"}]}}
    ev = record_to_audit(rec)
    assert "role Hybrid Identity Administrator" in ev.targets
    rec["properties"]["activityDisplayName"] = "Update user"
    rec["properties"]["targetResources"] = [{"type": "User", "userPrincipalName": "y@contoso.com.au", "modifiedProperties": [
        {"displayName": "StrongAuthenticationMethod", "oldValue": "[]", "newValue": '[{"MethodType":6}]'}]}]
    assert [f["ids"] for f in record_to_audit(rec).findings] == [("AUD-016",)]


def test_ca_gap_hunting_is_not_a_policy_change():
    """T1556.009 means the policies were changed: CA gap hunting changes nothing, so it is tagged
    valid accounts (and token use); the CA changes of the kill chain keep T1556.009."""
    from entraprint import patterns as pt
    from entraprint.campaigns import audit_stage
    gap = next(d for d in pt.LIBRARY if d.id == "ca_policy_gap")
    assert not any(m.startswith("T1556.009") for m in gap.mitre) and gap.mitre[0].startswith("T1078.004")
    assert audit_stage("Update conditional access policy", ())[1].startswith("T1556.009")
