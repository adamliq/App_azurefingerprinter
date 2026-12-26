"""The Azure Storage side of the Splunk app (spl_st.py, the entraprint_storage macro, the Docker oracle)."""
import json
import re
from pathlib import Path

import pytest

from entraprint.config import Config
from entraprint.spl import build as build_spl
from entraprint.splunk_app import MACRO, write_app
from entraprint.synth import generate
from test_entraprint import _chunked, _progress, _read_conf, _rex_py, _spl_balanced, _spl_terms_match, _test_app

ROOT = Path(__file__).resolve().parent.parent


def _st_dets(**kw):
    return {d.id: d for d in build_spl(Config(**kw)) if d.id.startswith("ST-")}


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


@pytest.fixture(scope="module")
def st_demo(tmp_path_factory):
    from entraprint.parser import iter_records
    d = tmp_path_factory.mktemp("stdemo")
    base, live = generate(d, seed=7)
    return list(iter_records([base])), list(iter_records([live]))


def test_st_spl_covers_the_storage_catalogue():
    """One search per Storage behaviour entraprint covers, except those SPL cannot express (ST_NO_SPL, with a
    reason each, also in CATALOGUE.md's Search column); severities follow the catalogue priorities."""
    from entraprint.catalogue import ST_NO_SPL, ST_TITLES, st_coverage_markdown
    dets = _st_dets()
    assert list(dets) == [i for i in ST_TITLES if i not in ST_NO_SPL]
    assert set(ST_NO_SPL) <= set(ST_TITLES) and all(ST_NO_SPL.values())
    sev = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low"}
    for cid, d in dets.items():
        assert d.severity == sev[ST_TITLES[cid][1]] or cid == "ST-022", cid
        assert d.mitre.startswith("T1") and d.false_positives and d.investigate, cid
        assert _spl_balanced(d.spl) is None, cid
    md = st_coverage_markdown()
    assert "| Search |" in md and all(f"no: {why}" in md for why in ST_NO_SPL.values())
    assert (ROOT / "docs" / "CATALOGUE.md").read_text().count("| ST-0") == len(ST_TITLES)
    # disabling Storage leaves them out
    assert not _st_dets(st=False)


def test_st_spl_thresholds_come_from_the_config():
    """Each threshold search uses Config's value: change one, the search changes with it."""
    base = _st_dets()
    cases = {"st_delete_min": ("ST-018", 100, 77), "st_overwrite_min": ("ST-023", 50, 33),
             "st_denied_min": ("ST-033", 10, 13), "st_copy_min": ("ST-016", 50, 41),
             "st_hunt_paths": ("ST-007", 10, 17), "st_spread_ips": ("ST-004", 50, 61),
             "st_sas_networks": ("ST-005", 3, 4), "st_enum_lists": ("ST-012", 20, 23),
             "st_bulk_objects": ("ST-013", 200, 222), "st_cross_accounts": ("ST-001", 3, 5)}
    for key, (did, default, new) in cases.items():
        assert getattr(Config(), key) == default, key
        changed = _st_dets(**{key: new})[did].spl
        assert changed != base[did].spl, key
        assert re.search(rf"(>=|<)\s*{new}\b", changed), (key, did)
    # windows: seconds in streamstats / time comparisons
    assert "time_window=420s" in _st_dets(st_delete_window=420)["ST-018"].spl
    assert "time_window=777s" in _st_dets(st_bulk_window=777)["ST-013"].spl
    assert "<=4321" in _st_dets(st_listkeys_window=4321)["ST-002"].spl
    assert "<=99999" in _st_dets(st_public_window=99999)["ST-009"].spl
    assert "5*coalesce(usual_objects, 0)" in base["ST-013"].spl
    assert "3*coalesce(usual_objects, 0)" in _st_dets(st_bulk_factor=3)["ST-013"].spl


def test_st_spl_reads_the_storage_macro_and_index():
    """Storage searches select Storage records with raw terms, from the Storage index and sourcetype when they
    differ (one or several); the app's alerts read the entraprint_storage macro."""
    from entraprint.spl_st import ST_TERMS
    dets = {d.id: d for d in build_spl(Config(), st_index="stidx", st_sourcetype="st:a,st:b") if d.id.startswith("ST-")}
    for d in dets.values():
        assert f'index=stidx sourcetype IN ("st:a", "st:b") {ST_TERMS}' in d.spl, d.id
        assert "index=azure" not in d.spl, d.id
    app = {d.id: d for d in build_spl(base=f"`{MACRO}`", kv="`entraprint_kv`", st="`entraprint_storage`")
           if d.id.startswith("ST-")}
    assert all("`entraprint_storage`" in d.spl and "index=" not in d.spl for d in app.values())
    # every look-back names its range, and the high-volume ones say how to make them cheaper
    for cid, d in _st_dets().items():
        assert "earliest=" in d.spl and "latest=now" in d.spl, cid
        if "earliest=-8d@d" in d.spl:
            assert "TUNE" in d.spl, cid


def test_st_spl_escapes_configured_values():
    """Microsoft internal callers come from the configuration: quotes and backslashes stay inside their string."""
    evil = 'x" OR 1=1 | delete | eval a="\\'
    dets = _st_dets(st_internal_agents=[evil, "app:" + evil, "rp:" + evil])
    joined = "\n".join(d.spl for d in dets.values())
    assert "| delete" in joined
    assert "| delete" not in re.sub(r'"(?:\\.|[^"\\])*"', '""', joined)
    for d in dets.values():
        assert _spl_balanced(d.spl) is None, d.id
    # no pattern: nothing is internal
    assert "internal=if(false(), 1, 0)" in _st_dets(st_internal_agents=[])["ST-013"].spl


def test_st_macro_terms_select_what_the_engine_keeps(st_demo):
    """Parity of the `entraprint_storage` raw terms (spl_st.ST_TERMS) with the parser: every record the engine
    keeps (storage requests, Storage relevant Activity Log changes, the Storage context) has the terms, in the
    supplied samples, Microsoft's documented shapes and on the demo tenant; sign-ins do not."""
    from entraprint.parser import st_category
    from entraprint.spl_st import ST_TERMS
    recs = (_blocks(ROOT / "docs" / "Azure-Storage-EventHub-Samples.md")
            + _blocks(ROOT / "docs" / "Azure-Storage-EventHub-Schema.md") + st_demo[0] + st_demo[1])
    kept = signins = 0
    cats = set()
    for r in recs:
        c = st_category(r)
        hit = _spl_terms_match(ST_TERMS, json.dumps(r))
        if c:
            assert hit, json.dumps(r)[:300]
            kept += 1
            cats.add(c)
        elif str(r.get("category", "")).endswith("SignInLogs") or str(r.get("category", "")) == "AuditLogs":
            assert not hit
            signins += 1
    assert kept > 5000 and signins > 1000 and cats == {"storage", "activity", "context"}
    # the three supplied records: one request each
    sup = _blocks(ROOT / "docs" / "Azure-Storage-EventHub-Samples.md")
    assert len(sup) >= 3 and all(_spl_terms_match(ST_TERMS + " (category=StorageRead OR StorageRead OR StorageWrite "
                                                  "OR StorageDelete)", json.dumps(r)) for r in sup[:3])
    # one group: what a search appends is ANDed with all of it
    assert ST_TERMS.startswith("(") and ST_TERMS.endswith(")") and _spl_balanced(ST_TERMS) is None
    assert _spl_terms_match(ST_TERMS + " StorageRead", '{"category": "StorageRead", "operationName": "GetBlob"}')
    assert not _spl_terms_match(ST_TERMS + " StorageRead", '{"category": "ServiceHealth", "title": "Azure Storage"}')


def _field(rec: dict, path: str):
    v = rec
    for k in path.split("."):
        v = v.get(k) if isinstance(v, dict) else None
    return v


def test_st_spl_fields_match_the_parser(st_demo):
    """The rex and normalisation of StBuilder.fields read what the parser reads (parser.record_to_st), on the
    supplied samples and the demo tenant's storage records: account, key slot and hash, SAS, skoid, the acting
    resource, the address without its port, the container and object."""
    from entraprint.parser import record_to_st
    from entraprint.spl_st import StBuilder
    f = StBuilder(Config(), "x", "y").fields()
    rex = {}
    for line in f.splitlines():
        m = re.match(r"\| rex field=(\S+) ", line)
        if m:
            p = _rex_py(line)
            for g in p.groupindex:
                rex[g] = (m.group(1).strip("'"), p)
    recs = [r for r in _blocks(ROOT / "docs" / "Azure-Storage-EventHub-Samples.md") + st_demo[1]
            if str(r.get("category", "")).startswith("Storage")]
    assert len(recs) > 2000
    src = {"rid": lambda r: str(r.get("resourceId", "")).lower(),
           "tokenhash": lambda r: _field(r, "identity.tokenHash"),
           "url": lambda r: _field(r, "properties.url"),
           "drid": lambda r: _field(r, "identity.delegatedResource.resourceId"),
           "okey": lambda r: re.sub("^/+", "", _field(r, "properties.objectKey") or "")}

    def get(r, g):
        field, p = rex[g]
        v = src[field](r)
        m = p.search(v) if v else None
        return m.group(g) if m else None
    seen = set()
    for r in recs:
        e = record_to_st(r)
        assert e is not None
        assert get(r, "account") == e.account
        if e.key:
            assert "key" + get(r, "key_slot") == e.key and get(r, "key_hash").lower() == e.token
            seen.add("key")
        if e.sas:
            assert get(r, "sas").lower() == e.sas
            seen.add("sas")
        if e.skoid:
            assert get(r, "skoid") == e.skoid
        if e.delegated:
            assert get(r, "delegated").lower() == e.delegated
            seen.add("delegated")
        k1, k2, k3 = get(r, "k1"), get(r, "k2"), get(r, "k3")
        first = (k1 or "").lower() == e.account
        cont = (k2 if first else k1) or get(r, "url_container")
        obj = k3 if first else (f"{k2}/{k3}" if k3 is not None else k2)
        assert (cont or "") == e.container and (obj or "") == e.obj, (r.get("properties"), e.container, e.obj)
        # the address: SPL's case() on callerIpAddress
        ip = r.get("callerIpAddress") or ""
        if ip.startswith("["):
            ip = re.sub(r"^\[([^]]+)\].*$", r"\1", ip)
        elif re.match(r"^[^:]+:[0-9]+$", ip):
            ip = re.sub(r":[0-9]+$", "", ip)
        assert re.sub(r"(?i)^::ffff:([0-9.]+)(:[0-9]{1,5})?$", r"\1", ip) == e.ip
    assert seen == {"key", "sas", "delegated"}


def _case_pairs(expr: str):
    """The (condition, value) pairs of an eval case() built by spl_st._op_class_expr."""
    body = expr[len("case("):-1]
    return re.findall(r'(in\(op, \([^)]*\)\)|in\(op, [^)]*\)|match\(op, "(?:\\.|[^"\\])*"\)|true\(\)), "(\w+)"', body)


def test_st_spl_operation_classes_are_the_engines():
    """The searches' operation class (an eval case() from config.ST_OP_CLASSES and storage.op_class's prefix
    rules) is the engine's, for every listed operation and the prefix-rule cases."""
    from entraprint.config import ST_OP_CLASSES
    from entraprint.spl_st import _op_class_expr
    from entraprint.storage import op_class
    pairs = _case_pairs(_op_class_expr())
    assert len(pairs) >= 8

    def spl_class(op: str) -> str:
        for cond, val in pairs:
            if cond == "true()":
                return val
            if cond.startswith("in(op"):
                if f'"{op}"' in cond:
                    return val
            elif re.search(json.loads(cond[len("match(op, "):-1]), op):
                return val
        return "?"
    ops = list(ST_OP_CLASSES) + ["listdirectories", "queryfoos", "deletefoo", "copyfoo", "putfoofromurl",
                                 "getfooproperties", "getfoometadata", "getfoostats", "getfoo", "readfoo",
                                 "putfoo", "setfoo", "renamefoo", "frobnicate", "query"]
    for op in ops:
        assert spl_class(op) == op_class(op), op


def test_st_spl_internal_callers_are_the_engines():
    """Microsoft internal callers are dropped by the engine's rule: an app id or acting resource the caller cannot
    choose, or a user agent with an Entra identity acting for a resource or from a private address."""
    from entraprint.spl_st import internal_expr
    x = internal_expr(["ObjectReplication/", "rp:microsoft.security/datascanners", "app:ABC"])
    assert 'appid="abc" AND in(auth, "oauth", "kerberos")' in x
    assert 'match(delegated, "^microsoft\\\\.security/datascanners")' in x
    assert 'match(ua, "ObjectReplication/") AND in(auth, "oauth", "kerberos") AND (isnotnull(delegated) OR' in x
    assert "^192\\.168\\." in x and not re.search(r"\d+\.\d+\.\d+\.\d+", x)   # no literal address in the app
    # the private ranges are storage.is_private's
    from entraprint.spl import spl_unescape
    from entraprint.spl_st import PRIVATE
    from entraprint.storage import is_private
    pat = re.compile(spl_unescape(re.search(r'"(.*)"', PRIVATE).group(1)))
    for ip in ("10.1.2.3", "172.15.0.1", "172.16.0.1", "172.31.255.1", "172.32.0.1", "192.168.1.1", "127.0.0.1",
               "169.254.1.1", "100.63.0.1", "100.64.0.1", "100.127.9.9", "100.128.0.1", "8.8.8.8", "fd00::1",
               "fe80::1", "::1", "2001:db8::1", "fec0::1", "203.0.113.9"):
        assert bool(pat.search(ip)) == is_private(ip), ip


def test_st_docker_oracles_find_the_planted_scenarios(st_demo):
    """st_expected (test_app.py, the Docker check of the ST alerts) finds every planted storage scenario on the
    demo tenant, and nothing routine: the daily analytics read, the nightly backup, the CDN and Microsoft's
    replication and malware scanner are not reported."""
    from entraprint.synth_st import EXFIL_ACCOUNT, ST_ATTACKS
    ta = _test_app()
    want = ta.st_expected(st_demo[0] + st_demo[1])
    assert want and all(want.values()), want
    planted = {x.split(":", 1)[1] if x.startswith("sp:") else x for x in ST_ATTACKS}
    jane = "6513270e-269e-4d37-b2a7-4de452e6b438"
    for did in ("ST-012", "ST-013", "ST-018", "ST-023", "ST-033", "ST-001", "ST-002"):
        assert want[did] <= planted | {jane}, (did, want[did])
    assert "3a4b5c6d-7e8f-4a92-8b3c-4d5e6f7a8b92" not in want["ST-013"]   # svc-lake's usual 250 reads
    assert want["ST-016"] == {EXFIL_ACCOUNT} and want["ST-032"] == {"backupsvc2"}
    assert want["ST-009"] == want["ST-008"] == {"stappdata01"}
    assert want["ST-007"] == {"192.0.2.140"}


def test_st_collect_reports_storage_counts(tmp_path, st_demo):
    """Search Splunk (entraprintcollect) counts the Storage records it parsed, in its row, its summary and its
    progress lines; entraprintstate action=set st=f is refused without admin_all_objects like kv=."""
    root, _ = write_app(tmp_path / "app")
    nonp = tmp_path / "nonp"
    nonp.mkdir()
    (nonp / "numpy.py").write_text("raise ImportError('no numpy, as in Splunk')\n")
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state"), "PYTHONPATH": str(nonp)}
    recs = st_demo[1]
    n_st = sum(1 for r in recs if str(r.get("category", "")).startswith("Storage"))
    assert n_st
    log: list[str] = []
    c = _chunked(root / "bin" / "entraprintcollect.py", ["purpose=live", "baseline=st"],
                 [json.dumps(r) for r in recs], env, chunk=6000, log=log)[0]
    summ = json.loads(c["json"])
    assert 0 < int(c["st_requests"]) <= n_st and int(c["st_changes"]) > 0 and int(c["st_dropped"]) == 0
    assert (summ["st_requests"], summ["st_changes"]) == (int(c["st_requests"]), int(c["st_changes"]))
    prog = _progress(log[-1])
    assert prog[-1]["st_requests"] == summ["st_requests"]
    assert any("Storage" in str(p.get("label", "")) for p in prog)


def test_splunk_app_storage_macros(tmp_path):
    from entraprint.spl_st import ST_TERMS
    from entraprint.splunk_app import DATA_MACRO, KV_MACRO, ST_DATA_OFF, ST_MACRO
    root, _ = write_app(tmp_path / "app", st_index="stidx")
    macros = _read_conf((root / "default" / "macros.conf").read_text())
    assert macros[ST_MACRO]["definition"] == f'index=stidx sourcetype="mscs:azure:eventhub" {ST_TERMS}'
    assert macros[DATA_MACRO]["definition"] == f"(`{MACRO}`) OR (`{KV_MACRO}`) OR (`{ST_MACRO}`)"
    conf = _read_conf((root / "default" / "savedsearches.conf").read_text())
    st = {n: s for n, s in conf.items() if n.startswith("entraprint - ST-")}
    assert len(st) == len(_st_dets())
    assert all(s["disabled"] == "1" and s["cron_schedule"].endswith(" * * * *") for s in st.values())
    assert {s["dispatch.earliest_time"] for s in st.values()} == {"-30d@d", "-8d@d", "-26h"}
    assert any(s["alert.severity"] == "6" for s in st.values())
    dash = next((root / "default" / "data" / "ui" / "views").glob("*overview.xml")).read_text()
    assert f"`{ST_MACRO}`" in dash and "Storage records in the last hour" in dash
    bnf = (root / "default" / "searchbnf.conf").read_text()
    assert "(st=<bool>)?" in bnf and "st_requests" in bnf
    readme = (root / "README.md").read_text()
    assert "entraprint_storage" in readme and "StorageRead" in readme and "--st-index" in readme
    # off: the engine's data without the Storage resource logs (the alerts still read the storage macro)
    root2, _ = write_app(tmp_path / "off", st_data=False)
    m2 = _read_conf((root2 / "default" / "macros.conf").read_text())
    assert m2[DATA_MACRO]["definition"] == f"(`{MACRO}` {ST_DATA_OFF}) OR (`{KV_MACRO}`)"
    assert _spl_terms_match(ST_DATA_OFF[len("NOT "):], '{"category": "StorageRead"}')   # what NOT leaves out
    assert not _spl_terms_match(ST_DATA_OFF[len("NOT "):], '{"category": "SignInLogs"}')


def test_st_cli_writes_storage_searches(tmp_path):
    from entraprint.cli import main
    assert main(["spl", "--out", str(tmp_path / "s"), "--st-index", "stidx", "--id", "ST-013"]) == 0
    txt = (tmp_path / "s" / "spl" / "ST-013.spl").read_text()
    assert "index=stidx" in txt and txt.startswith("``` ST-013 ")
    assert main(["splunk-app", "--out", str(tmp_path / "a"), "--st-index", "stidx", "--no-st-data"]) == 0
    macros = _read_conf((tmp_path / "a" / "entraprint" / "default" / "macros.conf").read_text())
    assert "index=stidx" in macros["entraprint_storage"]["definition"]
    assert "NOT (StorageRead" in macros["entraprint_data"]["definition"]


def test_st_searches_find_the_planted_scenarios_hour_by_hour(st_demo):
    """Every Storage search, run with a small SPL interpreter (tests/spl_mini.py) over the demo tenant hour by
    hour through the live day as the scheduler would, finds what st_expected says was planted, and the searches
    for behaviours the demo does not plant return nothing (the routine workloads stay quiet). The Docker test
    checks the same in Splunk itself."""
    import spl_mini
    from entraprint.spl_st import ST_TERMS, build_st
    ta = _test_app()
    recs = st_demo[0] + st_demo[1]
    want = ta.st_expected(recs)
    match, _ = spl_mini.search_filter(ST_TERMS, None)
    evs = []
    for r in recs:
        e = spl_mini.event(r)
        low = e["_raw"].lower()
        e["__words"] = set(re.findall(r"[a-z0-9]+", low))
        e["__text"] = " ".join(re.findall(r"[a-z0-9]+", low))
        if match(e, e["__words"], e["__text"]):
            evs.append(e)
    end = (int(max(e["_time"] for e in evs)) // 3600 + 1) * 3600
    nows = [end - 3600 * h for h in range(24, -1, -1)]
    # every search runs; what each reports, by its subject (credential unless named), is exactly the planted
    # scenarios: the routine workloads (the daily analytics read, the nightly backup, the CDN, Microsoft's
    # replication and malware scanner) never appear, and the searches for behaviours the demo does not plant
    # return nothing (crafted records set them off: test_st_crafted_records_fire_each_quiet_search_...)
    from entraprint.synth_st import ACCOUNTS, EXFIL_ACCOUNT, ST_ATTACKS
    jane = "6513270e-269e-4d37-b2a7-4de452e6b438"
    ops, lake, fin, admin = ("2a3b4c5d-6e7f-4a81-9b2c-3d4e5f6a7b81", "3a4b5c6d-7e8f-4a92-8b3c-4d5e6f7a8b92",
                             "4a5b6c7d-8e9f-4ab3-9c4d-5e6f7a8b9cb3", "5a6b7c8d-9e0f-4bc4-8d5e-6f7a8b9c0dc4")
    sas, key = "stcred:stdatalake01:sas:5a5a3c3c", "stcred:stbackup01:accountkey:7c1e4a9b"
    expected = {
        "ST-001": {admin}, "ST-002": {key}, "ST-006": {sas}, "ST-007": {"192.0.2.140"}, "ST-008": {"stappdata01"},
        "ST-009": {"stappdata01"}, "ST-010": {"stappdata01"}, "ST-012": {jane},
        "ST-013": {sas, ops, jane, key, "stcred:stbackup01:localuser:backupsvc2"}, "ST-014": {fin}, "ST-015": {key},
        "ST-016": {lake}, "ST-017": {"stdatalake01"}, "ST-018": {ops}, "ST-020": {"stappdata01"}, "ST-023": {ops},
        "ST-024": {sas}, "ST-027": {"stappdata01"}, "ST-032": {"stbackup01"}, "ST-033": {fin}, "ST-034": {sas, ops}}
    subject = {"ST-001": "who", "ST-007": "ip", **{c: "account" for c in ("ST-008", "ST-009", "ST-010", "ST-017",
                                                                           "ST-020", "ST-027", "ST-032")}}
    # (the SFTP local user: the engine names it by a hash of the user name, the searches by the name)
    planted = {x.split(":", 1)[1] if x.startswith("sp:") else x for x in ST_ATTACKS} | {jane} | set(ACCOUNTS) | {
        "stcred:stbackup01:localuser:backupsvc2"}
    found = {}
    for t in build_st(Config(), ST_TERMS, "`entraprint_base`"):
        cid, spl = t[0], t[3]
        rows = [row for now in nows for row in spl_mini.run(spl, evs, now)]
        got = ta.row_values(rows)
        assert want.get(cid, set()) <= got, (cid, want.get(cid), rows[:3])
        if rows:
            found[cid] = {str(r.get(subject.get(cid, "credential"))).lower() for r in rows}
        if cid == "ST-013":
            assert lake not in got and len(rows) == 5   # jane, the leaked SAS, the key, the SFTP user, ops-runner
        if cid == "ST-014":   # low and slow: the finance service reading far past its usual day, reported once
            assert [r["credential"] for r in rows] == [fin]
        if cid == "ST-016":
            assert {r["peer"] for r in rows} == {EXFIL_ACCOUNT}
    assert found == expected
    assert set().union(*found.values()) - {"192.0.2.140"} <= planted


def test_st_page_analyse_and_entraprintdetect_give_the_same_storage_signals(tmp_path, st_demo):
    """The page's Analyse (entraprintcollect purpose=live, then entraprintstate action=detect) primes the storage
    fold with the baseline as entraprintdetect and the CLI do (Records.prime): both give the same storage signals
    and the same Storage block on the demo tenant."""
    root, _ = write_app(tmp_path / "app")
    nonp = tmp_path / "nonp"
    nonp.mkdir()
    (nonp / "numpy.py").write_text("raise ImportError('no numpy, as in Splunk')\n")
    env = {"ENTRAPRINT_STATE_DIR": str(tmp_path / "state"), "PYTHONPATH": str(nonp)}
    bin_ = root / "bin"
    braw = [json.dumps(r) for r in st_demo[0]][::-1]
    lraw = [json.dumps(r) for r in st_demo[1]][::-1]
    st = lambda *a: _chunked(bin_ / "entraprintstate.py", ["baseline=stp", *a], [], env)  # noqa: E731
    _chunked(bin_ / "entraprintcollect.py", ["purpose=baseline", "baseline=stp"], braw, env, chunk=8000)
    st("action=build")
    _chunked(bin_ / "entraprintcollect.py", ["purpose=live", "baseline=stp"], lraw, env, chunk=8000)
    # what the page analyses was folded with the baseline's known addresses (a baseline collect was not)
    from entraprint import datasets
    held = {pp: datasets.load(datasets.path(tmp_path / "state", "admin", pp))[0] for pp in ("baseline", "live")}
    assert held["live"].st.known_ips and held["baseline"].st.known_ips is None
    page = st("action=detect")
    alert = _chunked(bin_ / "entraprintdetect.py", ["baseline=stp", "output=ui"], lraw, env, chunk=8000)

    def storage(rows):
        sig = {}
        block = None
        for r in rows[1:]:
            j = json.loads(r["json"])
            if r["session_id"] == "_x:storage":
                block = j["block"]
            elif not r["session_id"].startswith("_x:"):
                kinds = sorted(s["kind"] for s in j.get("signals", []) if s["kind"].startswith("st_"))
                if kinds:
                    sig[r["session_id"]] = kinds
        return sig, block
    sp, bp = storage(page)
    sa, ba = storage(alert)
    assert sp and sp == sa
    assert bp is not None and json.dumps(bp, sort_keys=True) == json.dumps(ba, sort_keys=True)


# ---------------------------------------------------------------------- crafted records, one search at a time
_NOW = 1798286400.0          # an hour boundary: the scheduler's dispatch time
_RID = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct1"
_OID = "aaaa1111-0000-4000-8000-000000000001"
_P = "bbbb2222-0000-4000-8000-000000000002"


def _iso(t: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


_N = iter(range(10 ** 9))


def _req(t, op, status=200, auth="SAS", ip="203.0.113.9:5000", key="/acct1/c1/o.csv", text="Success", ident=None,
         props=None, ua="Azure-Storage/12.24.0") -> dict:
    """A storage resource-log request as the user's samples have it."""
    low = op.lower()
    cat = "StorageDelete" if low.startswith("delete") else "StorageWrite" if low.startswith(("put", "set", "create")) \
        else "StorageRead"
    n = next(_N)
    return {"time": _iso(t), "resourceId": _RID + "/blobServices/default", "category": cat, "operationName": op,
            "operationVersion": "2023-11-03", "schemaVersion": "1.0", "statusCode": status, "statusText": text,
            "callerIpAddress": ip, "correlationId": f"c-{n}", "identity": {"type": auth, **(ident or {})},
            "properties": {"accountName": "acct1", "serviceType": "blob", "objectKey": key, "userAgentHeader": ua,
                           "responseBodySize": 100, "requestBodySize": 0, "clientRequestId": f"r-{n}", **(props or {})}}


def _oauth(oid=_P) -> dict:
    return {"requester": {"objectId": oid}}


def _act(t, op, rid=_RID, body=None, result="Success", oid=_OID, ip="198.51.100.7") -> list[dict]:
    """An Activity Log operation: its Start record (with the request body) and its result."""
    corr = f"corr-{next(_N)}"
    out = []
    for i, rt in enumerate(("Start", result)):
        props = {"eventCategory": "Administrative"}
        if i == 0 and body is not None:
            props["requestbody"] = json.dumps(body)
        out.append({"time": _iso(t + i), "resourceId": rid.upper(), "operationName": op.upper(),
                    "category": "Administrative", "resultType": rt, "callerIpAddress": ip, "correlationId": corr,
                    "identity": {"authorization": {"scope": rid, "action": op.lower()},
                                 "claims": {"http://schemas.microsoft.com/identity/claims/objectidentifier": oid}},
                    "properties": props})
    return out


def _run(cid: str, recs: list[dict], **cfg) -> list[dict]:
    import spl_mini
    from entraprint.spl_st import ST_TERMS, build_st
    spl = next(t[3] for t in build_st(Config(**cfg), ST_TERMS, "`entraprint_base`") if t[0] == cid)
    spl_mini._PREFIX.clear()   # its per-event memo is keyed by id(): these events are new each time
    return spl_mini.run(spl, [spl_mini.event(r) for r in recs], _NOW)


_W = "Microsoft.Storage/storageAccounts/write"
_DAY = 86400.0


def _crafted():
    """{search id: (records it must report, the value its rows must hold, records it must not report)}."""
    now = _NOW
    sas = {"tokenHash": "key1(0123456789ABCDEF0123456789ABCDEF),SasSignature(ABCDEF0123456789ABCDEF0123456789)"}
    key = {"tokenHash": "key1(7C1E4A9B11111111111111111111111111111111111111111111111111111111)"}
    role = "/providers/Microsoft.Authorization/roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe"
    ra = _RID + "/providers/Microsoft.Authorization/roleAssignments/r1"
    grant = lambda t: _act(t, "Microsoft.Authorization/roleAssignments/write", ra,  # noqa: E731
                           {"properties": {"principalId": _P, "roleDefinitionId": role}})
    throttled = lambda n_thr, n_ok: (  # noqa: E731
        [_req(now - 1500 + i, "GetBlob", 503, text="ServerBusy", ident=key, auth="AccountKey") for i in range(n_thr)]
        + [_req(now - 1400 + i, "GetBlob", 200, ident=key, auth="AccountKey") for i in range(n_ok)])
    return {
        "ST-003": (_act(now - 600, "Microsoft.Storage/storageAccounts/regenerateKey/action", body={"keyName": "key1"}),
                   _OID,
                   _act(now - 10 * _DAY, "Microsoft.Storage/storageAccounts/regenerateKey/action", body={"keyName": "key2"})
                   + _act(now - 600, "Microsoft.Storage/storageAccounts/regenerateKey/action", body={"keyName": "key1"})),
        "ST-004": ([_req(now - 3000 + i, "GetBlob", auth="AccountKey", ident=key, ip=f"198.51.100.{i}:443")
                    for i in range(50)], "stcred:acct1:accountkey:7c1e4a9b",
                   [_req(now - 3000 + i, "GetBlob", auth="AccountKey", ident=key, ip=f"198.51.100.{i}:443")
                    for i in range(49)]),
        "ST-005": ([_req(now - 600 + i, "GetBlob", ident=sas, ip=ip) for i, ip in
                    enumerate(("198.51.100.4:1", "203.0.113.5:1", "[2001:db8:1:0::5]:443"))], "abcdef01",
                   [_req(now - 600 + i, "GetBlob", ident=sas, ip=ip) for i, ip in
                    enumerate(("198.51.100.4:1", "198.51.100.77:1", "[2001:db8:1:0::5]:443", "[2001:db8:1:ff::6]:443",
                               "[2001:DB8:1::5]:443"))]),
        "ST-011": (_act(now - 3 * _DAY, _W, body={"properties": {"allowSharedKeyAccess": False}})
                   + _act(now - 600, _W, body={"properties": {"allowSharedKeyAccess": True}}), "re-enabled",
                   _act(now - 3 * _DAY, _W, body={"properties": {"allowSharedKeyAccess": True}})
                   + _act(now - 600, _W, body={"properties": {"allowSharedKeyAccess": True}})
                   + _act(now - 500, _W, body={"properties": {"allowSharedKeyAccess": False}})),
        "ST-019": (_act(now - 600, "Microsoft.Storage/storageAccounts/delete"), "storage account deleted",
                   _act(now - 3 * 3600, "Microsoft.Storage/storageAccounts/delete")),
        "ST-021": (_act(now - 600, "Microsoft.Storage/storageAccounts/managementPolicies/write",
                        _RID + "/managementPolicies/default",
                        {"properties": {"policy": {"rules": [{"definition": {"actions": {"baseBlob": {
                            "delete": {"daysAfterModificationGreaterThan": 0}}}}}]}}}), "delete after 0 day(s)",
                   _act(now - 5 * _DAY, "Microsoft.Storage/storageAccounts/managementPolicies/write",
                        _RID + "/managementPolicies/default", {"properties": {}})
                   + _act(now - 600, "Microsoft.Storage/storageAccounts/managementPolicies/write",
                          _RID + "/managementPolicies/default",
                          {"properties": {"policy": {"rules": [{"definition": {"actions": {"baseBlob": {
                              "delete": {"daysAfterModificationGreaterThan": 365}}}}}]}}})),
        "ST-022": (_act(now - 600, _W, body={"properties": {"encryption": {
                       "keySource": "Microsoft.Keyvault", "keyvaultproperties": {"keyvaulturi": "https://kv-x.vault.azure.net"}}}}),
                   "customer-managed key enabled (https://kv-x.vault.azure.net)",
                   _act(now - 600, _W, body={"properties": {"encryption": {"keySource": "Microsoft.Storage"}}})),
        "ST-025": (_act(now - 600, "Microsoft.Storage/storageAccounts/blobServices/write", _RID + "/blobServices/default",
                        {"properties": {"staticWebsite": {"enabled": True, "indexDocument": "index.html"}}}),
                   "static website enabled",
                   _act(now - 600, "Microsoft.Storage/storageAccounts/blobServices/write", _RID + "/blobServices/default",
                        {"properties": {"staticWebsite": {"enabled": False}}})),
        "ST-026": (_act(now - 600, _W, body={"properties": {"publicNetworkAccess": "Enabled",
                                                            "networkAcls": {"defaultAction": "Allow"}}}),
                   "firewall default action Allow (was not logged)",
                   _act(now - 3 * _DAY, _W, body={"properties": {"publicNetworkAccess": "Enabled",
                                                                 "networkAcls": {"defaultAction": "Allow"}}})
                   + _act(now - 600, _W, body={"properties": {"publicNetworkAccess": "Enabled",
                                                              "networkAcls": {"defaultAction": "Allow"}}})
                   + _act(now - 500, _W, body={"properties": {"networkAcls": {"defaultAction": "Deny"}}})),
        "ST-028": (grant(now - 1200) + [_req(now - 900, "GetBlob", auth="OAuth", ident=_oauth())], _P,
                   [_req(now - 2 * _DAY, "GetBlob", auth="OAuth", ident=_oauth())] + grant(now - 1200)
                   + [_req(now - 900, "GetBlob", auth="OAuth", ident=_oauth())]),
        "ST-030": ([_req(now - 600, "GetUserDelegationKey", auth="OAuth", ident=_oauth())], _P,
                   [_req(now - 5 * _DAY, "GetUserDelegationKey", auth="OAuth", ident=_oauth()),
                    _req(now - 600, "GetUserDelegationKey", auth="OAuth", ident=_oauth())]),
        "ST-031": (_act(now - 600, "Microsoft.Storage/storageAccounts/listAccountSas/action",
                        body={"signedPermission": "rwdl", "signedExpiry": "2027-12-31T00:00:00Z"}), "rwdl",
                   _act(now - 3 * 3600, "Microsoft.Storage/storageAccounts/listAccountSas/action",
                        body={"signedPermission": "r"})),
        "ST-034": ([_req(now - 3 * _DAY + i * 3600, "GetBlob", ident=key, auth="AccountKey", ip="198.51.100.4:1")
                    for i in range(3)] + [_req(now - 600, "GetBlob", ident=key, auth="AccountKey", ip="203.0.113.250:1")],
                   "country Elsewhere",
                   [_req(now - 3 * _DAY + i * 3600, "GetBlob", ident=key, auth="AccountKey", ip="198.51.100.4:1")
                    for i in range(3)] + [_req(now - 600, "GetBlob", ident=key, auth="AccountKey", ip="198.51.100.5:1"),
                                          _req(now - 500, "GetBlob", ident=key, auth="AccountKey", ip="10.1.2.3:1")]),
        "ST-035": (_act(now - 600, "Microsoft.Storage/storageAccounts/failover/action"), "acct1",
                   _act(now - 3 * 3600, "Microsoft.Storage/storageAccounts/failover/action")),
        "ST-040": (throttled(60, 400), "stcred:acct1:accountkey:7c1e4a9b", throttled(49, 400)),
    }


def test_st_crafted_records_fire_each_quiet_search_and_stop_just_under():
    """The searches the demo tenant never sets off (and ST-028, ST-034, ST-040, too slow for the hour-by-hour
    run) report crafted records of their behaviour, and nothing just under the threshold, for an earlier
    occurrence or a setting that did not change: ST-003 key regeneration, ST-004 one key from 50 addresses,
    ST-005 one SAS from 3 networks (IPv6 by /48, one address in two spellings), ST-011 shared key re-enabled,
    ST-019 account deletion, ST-021 a short lifecycle delete rule, ST-022 a customer-managed key, ST-025 a static
    website, ST-026 a firewall opened (no earlier write logged), ST-028 a role granted then used, ST-030 a
    user delegation key, ST-031 an account SAS, ST-034 a key from a new country, ST-035 a failover, ST-040
    one caller flooding a throttled account."""
    import spl_mini
    spl_mini.GEO.update({"198.51.100.4": "Home", "198.51.100.5": "Home", "203.0.113.250": "Elsewhere"})
    ta = _test_app()
    for cid, (pos, value, neg) in _crafted().items():
        rows = _run(cid, pos)
        assert rows and any(value.lower() in v for v in ta.row_values(rows)), (cid, value, rows)
        assert not _run(cid, neg), (cid, _run(cid, neg))
    # ST-034 by network when the address has no country (Splunk's iplocation: private or unknown ranges)
    rows = _run("ST-034", [_req(_NOW - 3 * _DAY, "GetBlob", ident=_oauth(), auth="OAuth", ip="192.0.2.4:1"),
                           _req(_NOW - 600, "GetBlob", ident=_oauth(), auth="OAuth", ip="192.0.2.200:1"),
                           _req(_NOW - 500, "GetBlob", ident=_oauth(), auth="OAuth", ip="198.18.0.9:1")])
    assert [r["new_for_credential"] for r in rows] == ["network 198.18.0.0/24"]


def test_st_033_counts_firewall_and_authorization_refusals_per_credential():
    """ST-033 counts authorization (denied) and firewall (network: AuthorizationFailure) refusals per credential,
    as the engine does: probing many objects and then succeeding on another one is reported; nine refusals, or
    a success more than st_denied_window after them, are not."""
    oid = _oauth()
    fw = [_req(_NOW - 1200 + i, "GetBlob", 403, text="AuthorizationFailure", ident=sas_ident)
          for i, sas_ident in enumerate([{"tokenHash": "SasSignature(ABCDEF0123456789)"}] * 12)]
    ok = _req(_NOW - 1100, "GetBlob", 200, ident={"tokenHash": "SasSignature(ABCDEF0123456789)"})
    rows = _run("ST-033", fw + [ok])
    assert len(rows) == 1 and rows[0]["network_refusals"] == 12 and rows[0]["finding"] == "firewall refusals, then success"
    probe = [_req(_NOW - 1200 + i, "GetBlob", 403, auth="OAuth", text="AuthorizationPermissionMismatch", ident=oid,
                  key=f"/acct1/c{i}/x") for i in range(12)]
    rows = _run("ST-033", probe + [_req(_NOW - 1100, "GetBlob", auth="OAuth", ident=oid, key="/acct1/other/y")])
    assert [r["credential"] for r in rows] == [_P] and rows[0]["targets"] == "acct1/other/y"
    assert not _run("ST-033", probe[:9] + [_req(_NOW - 1100, "GetBlob", auth="OAuth", ident=oid)])
    assert not _run("ST-033", probe + [_req(_NOW - 1200 + 1000, "GetBlob", auth="OAuth", ident=oid)])
    # the Docker oracle applies the engine's rule (per credential, both kinds of refusal)
    ta = _test_app()
    from entraprint.parser import iter_records  # noqa: F401  (the oracle parses records itself)
    want = ta.st_expected(fw + [ok] + probe + [_req(_NOW - 1100, "GetBlob", auth="OAuth", ident=oid, key="/acct1/o/y")])
    assert want["ST-033"] == {_P, "stcred:acct1:sas:azure-storage"}


def test_st_spl_addresses_match_the_parser():
    """StBuilder.fields gives callerIpAddress as parser.st_ip does (no port; IPv6 lower case and compressed as
    Python's ipaddress writes it, so one address in two spellings is one value) and ``net`` as storage.network
    (the /24, or the /48 of an IPv6 address), on hand-picked and random addresses."""
    import ipaddress
    import random
    import spl_mini
    from entraprint.parser import st_ip
    from entraprint.spl_st import StBuilder
    from entraprint.storage import network
    rng = random.Random(5)
    cases = ["198.51.100.4:5000", "198.51.100.4", "[2001:db8:1:0::5]:443", "[2001:DB8:1::5]:443", "2001:db8::1",
             "[::1]:1", "::", "fe80::1", "[2001:0db8:0000:0000:0000:ff00:0042:8329]:80", "1:0:0:2:0:0:0:3",
             "1:0:0:2:0:0:3:4", "0:0:1::", "::ffff:1.2.3.4", "[::ffff:1.2.3.4]:80", "1::2:3:4:5:6:7", "not-an-ip"]
    for _ in range(200):
        a = ipaddress.IPv6Address(rng.getrandbits(128) & rng.choice(
            [2 ** 128 - 1, (2 ** 128 - 1) ^ (0xFFFFFFFF << 32), 0xFFFF << 112 | 0xFFFF, (2 ** 128 - 1) ^ (0xFFFF << 64)]))
        s = rng.choice([a.exploded, a.compressed, a.exploded.upper()])
        cases.append(f"[{s}]:{rng.randint(1, 65535)}" if rng.random() < 0.5 else s)
    recs = [_req(_NOW - 600 + i, "GetBlob", ip=c) for i, c in enumerate(cases)]
    spl = "GetBlob\n" + StBuilder(Config(), "x", "y").fields() + "\n| table _time ip net"
    spl_mini._PREFIX.clear()
    rows = spl_mini.run(spl, [spl_mini.event(r) for r in recs], _NOW)
    assert len(rows) == len(cases)
    for r in rows:
        c = cases[int(r["_time"] - (_NOW - 600))]
        want = st_ip(c)
        assert (r.get("ip"), r.get("net")) == (want, network(want) or None), c


def test_st_long_look_backs_are_reduced_before_eventstats_and_sort(tmp_path):
    """The searches that read days of requests (8 or 30) reduce them with stats (map-reduce on the indexers: one
    row per credential and slot, day, address ...) before any eventstats, sort or streamstats, which hold every
    row on the search head; the overview's Storage panel is a plain search (tstats applies no raw terms)."""
    dets = _st_dets()
    heavy = [cid for cid, d in dets.items() if re.search(r"earliest=-(8|30)d@d", d.spl)
             and re.search(r"category=Storage(Read|Write|Delete)", d.spl)]
    assert {"ST-002", "ST-006", "ST-008", "ST-013", "ST-014", "ST-015", "ST-016", "ST-018", "ST-028", "ST-034"} \
        <= set(heavy)
    light = {"ST-009", "ST-024", "ST-025", "ST-030", "ST-032"}   # rare operations or small reads (TUNE notes)
    for cid in heavy:
        if cid in light:
            continue
        cmds = [c.strip().split(" ", 1)[0] for c in dets[cid].spl.split("\n|")[1:]]
        first_stats = cmds.index("stats")
        held = [i for i, c in enumerate(cmds) if c in ("eventstats", "streamstats", "sort")]
        assert not held or first_stats < held[0], (cid, cmds)
    root, _ = write_app(tmp_path / "app")
    dash = next((root / "default" / "data" / "ui" / "views").glob("*overview.xml")).read_text()
    q = re.search(r"Storage records in the last hour</title>\s*<search><query>(.*?)</query>", dash, re.S).group(1)
    assert "tstats" not in q and q.startswith("`entraprint_storage`") and q.endswith("| stats count")
