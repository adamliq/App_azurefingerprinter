"""Archetypes: unsupervised discovery of the kinds of sign-in behaviour a tenant has, and of how
their populations change (DESIGN.md, "Archetypes").

The known-pattern library only names what someone thought of. Archetypes group **every** baseline
session vector into the behaviour kinds the tenant actually has, with no labels, then compare a
detection window with them:

* **emerging**: a group of live sessions, from several identities, that is like no baseline
  archetype (a new kit, a new automation, a spray), or a baseline archetype whose live volume
  grew far beyond its baseline rate;
* **vanished**: a baseline archetype with enough expected live sessions and none or few (a nightly
  job that stopped, a backup identity that went quiet, a security connector that was disabled);
* **drift**: a baseline archetype whose live members' centre moved away from its baseline centre,
  with the readable features that moved.

Each one is a pattern finding even when no single session is an outlier. Emerging groups are
reported, not flagged: their members are anomalies only if detection flagged them anyway.

How (pure Python, bounded; the same on the CLI and in Splunk, which has no NumPy):

* **Fit** (``fit``, at ``build_baseline``): leader clustering with a cosine threshold
  (``Config.archetype_sim``) on a hashed sample of at most ``archetype_sample`` baseline vectors
  (chronological order, so the result does not depend on the batch size), one refinement pass
  (each sample row to its best final centre), then every baseline row assigned to the fixed
  centres. At most ``archetype_max`` archetypes; a row below ``archetype_sim`` is counted in
  ``unassigned``, except when the set is full: then it joins its nearest archetype (counted in
  ``overflow``; a row sharing no dimension with any centre stays unassigned). ``update`` too. Centres are kept as the top ``CENTRE_TERMS`` dimensions of
  the members' sum (the "centroid sketch").
* **Labels**: readable features of each session (identity kind, signals, apps, resources, client,
  platform, network, protocol ...; ``session_features``), counted per archetype; the label is the
  identity kind and the most distinctive features (class-based TF-IDF against the whole baseline).
* **Update** (``update``, when ``extend_baseline`` adds sessions: a learning run, an append):
  new rows join their archetype; rows that fit none start new archetypes while there is room.
* **Expected volume** (``_Expect``): from each archetype's hour-of-week histogram of member start
  times (hour of week with >= 14 baseline days, hour of day with >= 1, else flat), so a night
  window does not expect office-hour volume; vanished also needs the window to cover enough of
  the archetype's active hours.
* **Bounded while folding**: feature counters are trimmed whenever they reach ``TRIM_FACTOR`` x
  their cap, not only at the end of a pass.
* **Detection** (``observe`` in ``engine.detect`` before learning, then the POST enrich step):
  each live session goes to its best archetype; sessions below ``emerging_weak_sim`` are linked at
  ``emerging_link`` (union-find, as CLUSTER does, without its signal requirement) into emerging
  groups.

State: ``state.ext["archetypes"]`` (saved as ``ext/archetypes.json``; ``MODEL_VERSION``). A
baseline saved before archetypes has none: the report block then says so and nothing is
assigned; a learning run or an append fits it from the stored vectors.

Report block ``report["blocks"]["archetypes"]`` (the page's ``run.x.archetypes``)::

    {"version": 1, "available": true, "mode": "full" | "ipscan", "note": "..." (when not available
     or not evaluated),
     "thresholds": {...the Config archetype_* / emerging_* / vanished_* / drift_* values},
     "baseline": {"archetypes", "sessions", "unassigned", "overflow", "from", "to", "hours",
                  "updated", "sample", "profile": "hour-of-week" | "hour-of-day" | "flat"},
     "live": {"sessions", "assigned", "unassigned", "candidates", "candidates_more", "hours"},
     "summary": {"emerging", "new", "grown", "vanished", "drift", "stable", "absent"},
     "emerging": [row], "vanished": [row], "drift": [row],
     "archetypes": [row],                 # every baseline archetype, with its live numbers
     "caps": {"emerging_more", "members_cap", "exemplars", "centre_terms", "features"}}

    row = {"id": "A03" | "N1", "status": "new" | "grown" | "vanished" | "drift" | "stable" | "absent",
           "emerging": bool, "label": "service principal, client secret, svc-monitoring, ...",
           "features": [{"key", "label", "base", "live"}],   # shares of members with the feature
           "kinds": {"user": n, ...}, "sessions": live n, "identities": live n,
           "baseline_sessions": n, "expected": x, "active_hours": x, "share_base": x, "share_live": x, "z": x | null,
           "anomalies": n, "anomaly_share": x | null,
           "pattern": {"id", "name", "family", "share", "score", "source": "live" | "baseline"} | null,
           "similarity": cos(baseline centre, live centre) | null, "moved": [{"key", "label",
           "base", "live", "delta"}],
           "members": [{"session_id", "entity", "display", "kind", "start", "sim", "anomaly",
                        "types", "risk"}], "members_more": n,
           "exemplars": [{"session_id", "entity", "display", "kind", "start", "sim"}]}

Per session (``report["results"][i]["archetype"]`` and the anomalies' ``"archetype"``)::

    {"id": "A03" | "N1" | null, "label": "...", "status": ..., "emerging": bool, "sim": x}
"""
from __future__ import annotations

import copy
import math
import time
import zlib
from collections import Counter

from . import vectors
from .config import ERROR_NAMES, HOSTING_ASNS, Config
from .enrich import Context, step

MODEL_VERSION = 1
CENTRE_TERMS = 160       # dimensions kept of each archetype's centre (the largest |sum| values)
FEATURES_KEEP = 40       # readable features counted per archetype (the most frequent)
GLOBAL_FEATURES = 4000   # readable features counted over the whole baseline (for the labels)
ENTITIES_KEEP = 50       # identities counted per archetype (beyond this, "identities_more")
EXEMPLARS = 5            # baseline sessions nearest each centre
MEMBERS_CAP = 25         # live sessions listed per archetype in the block (the page reads every session's "archetype")
MAX_CANDIDATES = 2000    # live sessions linked into emerging groups (the rest are counted)
LABEL_FEATURES = 4       # features in a label, after the identity kind
MOVED_MIN = 0.25         # a feature "moved" when its share of members changed by at least this
MOVED_MAX = 8
HOW_BINS = 168           # hour-of-week bins (UTC, Monday 00:00 first) of each archetype's member start times
PROFILE_WEEK_DAYS = 14   # a baseline this long expects by hour of week; at least 1 day: by hour of day; less: flat
ACTIVE_OF_PEAK = 0.25    # an hour bin is "active" for an archetype at this share of its busiest bin's rate
TRIM_FACTOR = 4          # running feature counters are trimmed back to 2x their cap when they reach this x the cap

KIND_LABELS = {"user": "user", "sp": "service principal", "mi": "managed identity",
               "probe": "sign-in attempts from a network", "cred": "storage credential",
               "anon": "anonymous storage access"}
CLIENT_LABELS = {"clientSecret": "client secret", "clientAssertion": "certificate",
                 "managedIdentity": "managed identity token", "federatedIdentityCredential": "federated credential"}
AUTH_LABELS = {"multiFactorAuthentication": "MFA", "singleFactorAuthentication": "single factor"}
_WORDS = {"ip": "IP", "ca": "CA", "mfa": "MFA", "ioc": "IOC", "cisa": "CISA", "ropc": "ROPC", "asn": "ASN"}
# the order of a label's parts after the identity kind
_ORDER = ("guest", "external", "agent", "sig", "proto", "client", "net", "asn", "app", "res", "kvop", "kvvault",
          "stauth", "stop", "stacct", "os", "auth", "err", "failed", "country")
KV_OPS_MAX = 2      # Key Vault operation classes and vaults per session's readable features
KV_VAULTS_MAX = 2
ST_OPS_MAX = 2      # Azure Storage operation classes, accounts and authentication types per session
ST_ACCOUNTS_MAX = 2
ST_AUTH_MAX = 1
# feature categories that name an archetype only when every member has them (so the label of an archetype
# with members without Key Vault or storage events is what it was without them)
_ALL_MEMBERS = ("kvop", "kvvault", "stop", "stacct", "stauth")
ST_AUTH_LABELS = {"oauth": "Entra ID token", "accountkey": "account key", "sas": "SAS", "delegationsas":
                  "user delegation SAS", "anonymous": "anonymous", "localuser": "SFTP / local user",
                  "kerberos": "Kerberos"}


def thresholds(cfg: Config) -> dict:
    return {k: getattr(cfg, k) for k in (
        "archetype_sim", "archetype_max", "archetype_sample", "emerging_weak_sim", "emerging_link",
        "emerging_min_sessions", "emerging_min_identities", "emerging_growth", "emerging_z",
        "vanished_min_expected", "vanished_max_ratio", "vanished_min_hours", "vanished_min_active_hours",
        "drift_min_sessions",
        "drift_max_cos")}


# ------------------------------------------------------------------------- readable features

def _weak_cisa(sig) -> bool:
    return sig.kind == "cisa_ioc" and sig.severity < 2


def session_features(fp, cfg: Config | None = None) -> list[str]:
    """The readable features of a fingerprint (fingerprint.Fingerprint), as keys "<category>:<value>"."""
    f = fp.features or {}
    tok = fp.tokens or {}
    out = [f"kind:{fp.kind}"]
    out += sorted({f"sig:{s.kind}" for s in fp.signals if s.kind != "new_identity" and not _weak_cisa(s)})
    out += [f"app:{a}" for a, _ in (f.get("top_apps") or [])[:3]]
    out += [f"res:{r}" for r, _ in (f.get("top_resources") or [])[:3]]
    out += [f"client:{c}" for c, _ in (f.get("clients") or [])[:2]]
    out += [f"os:{p}" for p in list(f.get("platforms") or [])[:2]]
    out += [f"country:{c}" for c in (f.get("countries") or [])[:3]]
    hosting = {**HOSTING_ASNS, **{int(a): "hosting" for a in (getattr(cfg, "hosting_asns", None) or [])}}
    asns = sorted(t[4:] for t in tok if t.startswith("asn:"))
    out += [f"asn:{a}" for a in asns[:3]]
    if any(a.isdigit() and int(a) in hosting for a in asns):
        out.append("net:hosting")
    out += sorted(f"proto:{t[6:]}" for t in tok if t.startswith("proto:"))
    out += sorted(f"auth:{t[8:]}" for t in tok if t.startswith("authreq:"))
    out += sorted(f"agent:{t[6:]}" for t in tok if t.startswith("agent:"))
    errs = sorted((f.get("error_codes") or {}).items(), key=lambda kv: (-kv[1], str(kv[0])))
    out += [f"err:{c}" for c, _ in errs[:2]]
    if "guest" in tok:
        out.append("guest")
    if "owner:external" in tok:
        out.append("external")
    if f.get("failures") and not f.get("successes"):
        out.append("failed")
    # Azure Key Vault (keyvault.features): only for a session with Key Vault events, so the
    # features of every other session are unchanged
    kv = f.get("keyvault")
    if kv:
        ops = sorted((kv.get("ops") or {}).items(), key=lambda t: (-t[1], t[0]))
        out += [f"kvop:{c}" for c, _ in ops[:KV_OPS_MAX]]
        out += [f"kvvault:{v}" for v in list(kv.get("vaults") or ())[:KV_VAULTS_MAX]]
        if kv.get("changes"):
            out.append("kvop:change")
    # Azure Storage (storage.features): only for a session with storage events, likewise
    st = f.get("storage")
    if st:
        ops = sorted((st.get("ops") or {}).items(), key=lambda t: (-t[1], t[0]))
        out += [f"stop:{c}" for c, _ in ops[:ST_OPS_MAX]]
        out += [f"stacct:{a}" for a in list(st.get("accounts") or ())[:ST_ACCOUNTS_MAX] if a]
        auth = sorted((st.get("auth") or {}).items(), key=lambda t: (-t[1], t[0]))
        out += [f"stauth:{a}" for a, _ in auth[:ST_AUTH_MAX]]
        if st.get("changes"):
            out.append("stop:change")
    return list(dict.fromkeys(out))


def meta_features(m: dict) -> list[str]:
    """Features of a stored baseline session (vector-store meta) when its fingerprint is not at
    hand: an older baseline fitted on its first update. Only the kind and the signals."""
    return [f"kind:{m.get('kind')}"] + sorted({f"sig:{s}" for s in (m.get("signals") or []) if s != "new_identity"})


def feature_label(key: str) -> str:
    cat, _, v = key.partition(":")
    if cat == "kind":
        return KIND_LABELS.get(v, v)
    if cat == "sig":
        return " ".join(_WORDS.get(w, w) for w in v.split("_"))
    if cat == "client":
        return CLIENT_LABELS.get(v, v)
    if cat == "auth":
        return AUTH_LABELS.get(v, v)
    if cat == "asn":
        name = HOSTING_ASNS.get(int(v)) if v.isdigit() else None
        return f"AS{v}" + (f" {name}" if name else "")
    if cat == "net":
        return "hosting ASN"
    if cat == "err":
        name = ERROR_NAMES.get(int(v)) if v.isdigit() else None
        return f"error {v}" + (f" ({name})" if name else "")
    if cat == "agent":
        return f"AI agent ({v})"
    if cat == "country":
        return f"country {v}"
    if cat == "kvop":
        return "Key Vault change (Activity Log)" if v == "change" else f"Key Vault {v}"
    if cat == "kvvault":
        return f"vault {v}"
    if cat == "stop":
        return "storage change (Activity Log)" if v == "change" else f"storage {v}"
    if cat == "stacct":
        return f"storage account {v}"
    if cat == "stauth":
        return f"storage by {ST_AUTH_LABELS.get(v, v)}"
    if cat == "proto":
        return {"ropc": "ROPC", "deviceCode": "device code"}.get(v, v)
    if key == "guest":
        return "B2B guest"
    if key == "external":
        return "app from another tenant"
    if key == "failed":
        return "every sign-in failed"
    return v or key


def _cat(key: str) -> str:
    return key.partition(":")[0]


def make_label(feats: dict, size: int, kinds: dict, gdf: dict, gn: int) -> tuple[str, list[str]]:
    """(label, the feature keys it names): the main identity kind, then up to LABEL_FEATURES
    features held by at least half of the members (Key Vault and storage features: by all of them),
    most distinctive first (df/size x
    log(1 + baseline sessions / baseline df)), shown in a fixed category order."""
    size = max(1, size)
    kind = max(kinds.items(), key=lambda kv: (kv[1], kv[0]))[0] if kinds else None
    parts = []
    if kind and kinds[kind] / size >= 0.6:
        parts.append(f"kind:{kind}")
    scored = []
    for k, df in feats.items():
        if _cat(k) == "kind" or df / size < 0.5:
            continue
        # Key Vault operations and vaults name an archetype only when every member has them, so
        # the label of an archetype with members without Key Vault is what it was without it
        if _cat(k) in _ALL_MEMBERS and df < size:
            continue
        idf = math.log(1 + max(gn, size) / max(1, gdf.get(k, df)))
        scored.append((-(df / size) * idf, k))
    scored.sort()
    picked, cats = [], Counter()
    for _, k in scored:
        c = _cat(k)
        if cats[c] >= (2 if c == "sig" else 1):
            continue
        picked.append(k)
        cats[c] += 1
        if len(picked) >= LABEL_FEATURES:
            break
    picked.sort(key=lambda k: (_ORDER.index(_cat(k)) if _cat(k) in _ORDER else len(_ORDER), k))
    keys = parts + picked
    text = ", ".join(feature_label(k) for k in keys) or (f"mixed: {', '.join(sorted(kinds))}" if kinds else "unlabelled")
    if not parts and kinds:
        text = "mixed identities, " + text if len(kinds) > 1 else text
    return text, keys


# ------------------------------------------------------------------------------- vectors

def _rows(V):
    """Sparse dict rows of an embedding matrix (vectors.SparseRows or a NumPy matrix), lazily."""
    if isinstance(V, vectors.SparseRows) or isinstance(V, list):
        for r in V:
            yield r
        return
    for i in range(len(V)):
        yield {j: v for j, v in vectors.row_items(V, i)}


def _row_at(V, i: int) -> dict:
    return V[i] if isinstance(V, vectors.SparseRows) else {j: v for j, v in vectors.row_items(V, i)}


def _store_matrix(state):
    st = state.store
    return st.rows if hasattr(st, "rows") else st.vectors


def _norm(d: dict) -> float:
    return math.sqrt(math.fsum(v * v for v in d.values()))


def _unit(d: dict) -> dict:
    n = _norm(d) or 1.0
    return {j: v / n for j, v in d.items()}


def _truncate(d: dict, n: int = CENTRE_TERMS) -> dict:
    if len(d) <= n:
        return d
    keep = sorted(d.items(), key=lambda kv: (-abs(kv[1]), kv[0]))[:n]
    return dict(keep)


def _add(acc: dict, r: dict, w: float = 1.0) -> None:
    for j, v in r.items():
        acc[j] = acc.get(j, 0.0) + w * v


class _Centres:
    """Fixed unit centres with an inverted index: best(row) -> (index, cosine)."""

    def __init__(self, sums: list[dict]):
        self.units = [_unit(s) for s in sums]
        self.index: dict[int, list[tuple[int, float]]] = {}
        for a, u in enumerate(self.units):
            for j, v in u.items():
                self.index.setdefault(j, []).append((a, v))

    def best(self, r: dict) -> tuple[int, float]:
        acc: dict[int, float] = {}
        for j, v in r.items():
            for a, w in self.index.get(j, ()):
                acc[a] = acc.get(a, 0.0) + v * w
        if not acc:
            return -1, 0.0
        a, s = max(acc.items(), key=lambda kv: (kv[1], -kv[0]))
        return a, s


def _leader(rows: list[dict], sim: float, kmax: int, sums: list[dict] | None = None) -> tuple[list[dict], int]:
    """Leader clustering: each row joins the most similar running centre (cosine >= sim) or starts
    a new one; with kmax centres a row joins its nearest anyway. Returns (sums, overflow)."""
    sums = sums if sums is not None else []
    sq = [_norm(s) ** 2 for s in sums]
    inv: dict[int, dict[int, float]] = {}
    for a, s in enumerate(sums):
        for j, v in s.items():
            inv.setdefault(j, {})[a] = v
    overflow = 0
    for r in rows:
        acc: dict[int, float] = {}
        for j, v in r.items():
            for a, w in inv.get(j, {}).items():
                acc[a] = acc.get(a, 0.0) + v * w
        best, bs = -1, -2.0
        for a, d in acc.items():
            c = d / (math.sqrt(sq[a]) or 1.0)
            if c > bs or (c == bs and a < best):
                best, bs = a, c
        if best < 0 and sums and len(sums) >= kmax:  # full, and no shared dimension with any centre
            best, bs = 0, 0.0
        if best >= 0 and (bs >= sim or len(sums) >= kmax):
            if bs < sim:
                overflow += 1
            d = acc.get(best, 0.0)
            sq[best] += 2 * d + math.fsum(v * v for v in r.values())
            for j, v in r.items():
                sums[best][j] = sums[best].get(j, 0.0) + v
                inv.setdefault(j, {})[best] = sums[best][j]
        else:
            sums.append(dict(r))
            sq.append(math.fsum(v * v for v in r.values()))
            for j, v in r.items():
                inv.setdefault(j, {})[len(sums) - 1] = v
    return sums, overflow


def _hash(sid: str) -> int:
    return zlib.crc32(sid.encode("utf-8"))


# ------------------------------------------------------------------------------------ model

def _new_arch(aid: str) -> dict:
    return {"id": aid, "size": 0, "sum": {}, "features": {}, "features_more": 0, "kinds": {}, "entities": {},
            "identities_more": 0, "exemplars": [], "pattern": None, "label": "", "label_keys": [],
            "first": None, "last": None, "created": time.time(), "hist": [0] * HOW_BINS}


def how_bin(t: float) -> int:
    """Hour of week (UTC) of a timestamp: Monday 00:00-01:00 is 0 (1970-01-01 was a Thursday)."""
    t = int(t)
    return ((t // 86400 + 3) % 7) * 24 + (t // 3600) % 24


def _trim(counts: dict, cap: int) -> int:
    """Keep the 2 x cap most frequent keys of a running counter; returns how many were dropped."""
    keep = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    drop = len(keep) - 2 * cap
    counts.clear()
    counts.update(keep[:2 * cap])
    return max(0, drop)


def _fold(a: dict, r: dict, sim: float, meta: dict, feats: list[str]) -> None:
    a["size"] += 1
    _add(a["sum"], r)
    for k in feats:
        a["features"][k] = a["features"].get(k, 0) + 1
    if len(a["features"]) >= TRIM_FACTOR * FEATURES_KEEP:  # bounded while folding, not only at the end
        a["features_more"] += _trim(a["features"], FEATURES_KEEP)
    kd = meta.get("kind") or "?"
    a["kinds"][kd] = a["kinds"].get(kd, 0) + 1
    e = meta.get("entity")
    if e in a["entities"] or len(a["entities"]) < ENTITIES_KEEP:
        a["entities"][e] = a["entities"].get(e, 0) + 1
    else:
        a["identities_more"] += 1  # an upper bound of the identities beyond the kept ones
    st = meta.get("start")
    if st is not None:
        a["first"] = st if a["first"] is None else min(a["first"], st)
        a["last"] = st if a["last"] is None else max(a["last"], st)
        if a.get("hist") is not None:
            a["hist"][how_bin(st)] += 1
    ex = {k: meta.get(k) for k in ("session_id", "entity", "display", "kind", "start")}
    ex["sim"] = round(sim, 4)
    a["exemplars"].append(ex)
    a["exemplars"].sort(key=lambda x: (-x["sim"], x["start"] or 0, x["session_id"] or ""))
    del a["exemplars"][EXEMPLARS:]


def _tidy(a: dict) -> None:
    """Bound an archetype after folding: the centre sketch and the feature counts."""
    a["sum"] = _truncate(a["sum"])
    if len(a["features"]) > FEATURES_KEEP:
        keep = sorted(a["features"].items(), key=lambda kv: (-kv[1], kv[0]))
        a["features_more"] += len(keep) - FEATURES_KEEP
        a["features"] = dict(keep[:FEATURES_KEEP])


def _gdf_add(model: dict, feats: list[str]) -> None:
    g = model["features"]
    for k in feats:
        g[k] = g.get(k, 0) + 1
    if len(g) >= TRIM_FACTOR * GLOBAL_FEATURES:
        model["features_more"] += _trim(g, GLOBAL_FEATURES)


def _gdf_tidy(model: dict) -> None:
    g = model["features"]
    if len(g) > GLOBAL_FEATURES:
        keep = sorted(g.items(), key=lambda kv: (-kv[1], kv[0]))
        model["features_more"] += len(keep) - GLOBAL_FEATURES
        model["features"] = dict(keep[:GLOBAL_FEATURES])


def _relabel(model: dict) -> None:
    for a in model["archetypes"]:
        a["label"], a["label_keys"] = make_label(a["features"], a["size"], a["kinds"], model["features"], model["sessions"])
    # labels that say the same thing (a baseline fitted from the store's meta only knows the kind
    # and the signals): name the top exemplar, then the id, so each archetype can be told apart
    def top(a):
        return next((x.get("display") or x.get("entity") for x in a["exemplars"] if x.get("display") or x.get("entity")), None)
    for fmt in (lambda a: f" (like {top(a)})" if top(a) else "", lambda a: f" [{a['id']}]" if a["id"] else ""):
        same: dict[str, list] = {}
        for a in model["archetypes"]:
            same.setdefault(a["label"], []).append(a)
        for group in same.values():
            if len(group) > 1:
                for a in group:
                    a["label"] += fmt(a)


def _to_json(model: dict) -> dict:
    """Sparse dicts with int keys -> [[j, v], ...] (JSON objects have string keys)."""
    out = dict(model)
    out["archetypes"] = [{**a, "sum": [[j, round(v, 6)] for j, v in sorted(a["sum"].items())]} for a in model["archetypes"]]
    return out


def _from_json(ext: dict) -> dict:
    out = copy.deepcopy(ext)
    for a in out["archetypes"]:
        a["sum"] = {int(j): float(v) for j, v in a["sum"]}
    return out


def load_model(state) -> dict | None:
    ext = (getattr(state, "ext", None) or {}).get("archetypes")
    if not ext or ext.get("version") != MODEL_VERSION:
        return None
    return _from_json(ext)


def _patterns_for(model: dict, aggs_by_id: dict, fps_by_id: dict, state) -> None:
    """The library pattern each archetype's exemplars match best (votes, ties: best mean score)."""
    if not aggs_by_id:
        return
    try:
        from .patterns import Matcher, build_view, kv_profile, load_library, st_profile
        defs = load_library(state.cfg)
    except Exception:  # a broken pattern file must not lose the baseline
        return
    m = Matcher(defs, getattr(state.cfg, "pattern_min_score", 0.5), 1)
    profiles = getattr(state, "profiles", None)
    for a in model["archetypes"]:
        votes: dict[str, list] = {}
        for ex in a["exemplars"]:
            agg = aggs_by_id.get(ex["session_id"])
            fp = fps_by_id.get(ex["session_id"])
            if agg is None or fp is None:
                continue
            sigs = [{"kind": s.kind, "severity": s.severity} for s in fp.signals]
            prof = profiles.get(agg.entity) if profiles is not None else None
            ms = m.match(build_view(agg, state.cfg, prof, sigs, bool(agg.audits),
                                    kv_prof=kv_profile(state, agg.entity) if getattr(agg, "kv", None) else None,
                                    st_prof=st_profile(state, agg.entity) if getattr(agg, "st", None) else None))
            if ms:
                v = votes.setdefault(ms[0].id, [ms[0], 0, 0.0])
                v[1] += 1
                v[2] += ms[0].score
        if votes:
            pm, n, tot = max(votes.values(), key=lambda v: (v[1], v[2], v[0].id))
            a["pattern"] = {"id": pm.id, "name": pm.name, "family": pm.family, "share": round(n / len(a["exemplars"]), 3),
                            "score": round(tot / n, 3), "source": "baseline"}


def fit(state, fps: list | None = None, aggs: list | None = None, prog=None) -> dict:
    """Fit the archetypes of a baseline from its stored vectors and set ``state.ext["archetypes"]``.
    ``fps`` / ``aggs``: the fingerprints and aggregates of (some of) its sessions, for the readable
    features and the patterns; the other sessions are described from the store's meta."""
    from .progress import silent
    prog = silent(prog)
    cfg = state.cfg
    meta = state.store.meta
    n = len(meta)
    fps_by_id = {fp.session_id: fp for fp in (fps or [])}
    aggs_by_id = {a.session_id: a for a in (aggs or [])}
    prog.step("archetypes", f"Archetypes: grouping {n:,} baseline sessions into behaviour kinds", n)
    V = _store_matrix(state)  # rows read one at a time (a NumPy store is not copied into dicts at once)
    order = list(range(n))
    if n > cfg.archetype_sample:  # a hashed sample, kept in time order
        order = sorted(sorted(range(n), key=lambda i: (_hash(meta[i]["session_id"]), i))[:cfg.archetype_sample])
    sample = [_row_at(V, i) for i in order]
    sums, _ = _leader(sample, cfg.archetype_sim, max(1, cfg.archetype_max))
    # one refinement pass: every sample row to its best final centre
    c = _Centres([_truncate(s) for s in sums])
    ref = [{} for _ in sums]
    for r in sample:
        a, _ = c.best(r)
        if a >= 0:
            _add(ref[a], r)
    sums = [s for s in ref if s] or sums
    c = _Centres([_truncate(s) for s in sums])
    archs = [_new_arch("") for _ in sums]
    full = len(sums) >= max(1, cfg.archetype_max)  # the cap is reached: a row that fits none joins its nearest
    from_meta = 0
    model = {"version": MODEL_VERSION, "sessions": n, "unassigned": 0, "overflow": 0, "features": {},
             "features_more": 0, "archetypes": [], "next_id": 1, "from": None, "to": None, "fitted": time.time(),
             "updated": 0, "sample": len(sample), "thresholds": thresholds(cfg), "profile": True}
    for i in range(n):
        r = _row_at(V, i)
        m = meta[i]
        fp = fps_by_id.get(m["session_id"])
        feats = session_features(fp, cfg) if fp is not None else meta_features(m)
        from_meta += fp is None
        _gdf_add(model, feats)
        st = m.get("start")
        if st is not None:
            model["from"] = st if model["from"] is None else min(model["from"], st)
            model["to"] = st if model["to"] is None else max(model["to"], st)
        a, s = c.best(r)
        if a >= 0 and (s >= cfg.archetype_sim or full):
            if s < cfg.archetype_sim:
                model["overflow"] += 1
            _fold(archs[a], r, s, m, feats)
        else:
            model["unassigned"] += 1
        if i % 500 == 0:
            prog.tick(i)
    prog.tick(n)
    archs = [a for a in archs if a["size"]]
    archs.sort(key=lambda a: (-a["size"], a["first"] or 0))
    for k, a in enumerate(archs, 1):
        a["id"] = f"A{k:02d}"
        _tidy(a)
    model["archetypes"] = archs
    model["next_id"] = len(archs) + 1
    # "meta": most sessions were described from the store's meta only (kind and signals: a baseline
    # saved before archetypes, fitted by a learning run or an append), so the labels are coarse
    model["features_from"] = "meta" if n and from_meta * 2 > n else "sessions"
    _gdf_tidy(model)
    _relabel(model)
    _patterns_for(model, aggs_by_id, fps_by_id, state)
    state.ext["archetypes"] = _to_json(model)
    return state.ext["archetypes"]


def update(state, fps: list, aggs: list | None = None, prog=None) -> dict | None:
    """Fold sessions just added to a baseline (``extend_baseline``) into its archetypes: each joins
    its archetype; the ones that fit none start new archetypes (leader clustering among them)
    while there are fewer than ``archetype_max``. A baseline without archetypes is fitted instead."""
    model = load_model(state)
    if model is None:
        return fit(state, fps, aggs, prog)
    from .progress import silent
    prog = silent(prog)
    cfg = state.cfg
    prog.step("archetypes", f"Archetypes: folding {len(fps):,} new sessions in", len(fps))
    by_id = {a["id"]: a for a in model["archetypes"]}
    c = _Centres([a["sum"] for a in model["archetypes"]])
    rest = []
    # the new sessions are the last rows of the store (extend_baseline has just added them)
    V = _store_matrix(state)
    tail = (_row_at(V, i) for i in range(len(state.store) - len(fps), len(state.store)))
    for i, (fp, r) in enumerate(zip(fps, tail)):
        m = {"session_id": fp.session_id, "entity": fp.entity, "display": fp.display, "kind": fp.kind, "start": fp.start}
        feats = session_features(fp, cfg)
        _gdf_add(model, feats)
        model["sessions"] += 1
        model["updated"] += 1
        model["from"] = fp.start if model["from"] is None else min(model["from"], fp.start)
        model["to"] = fp.start if model["to"] is None else max(model["to"], fp.start)
        a, s = c.best(r)
        if a >= 0 and s >= cfg.archetype_sim:
            _fold(model["archetypes"][a], r, s, m, feats)
        else:
            rest.append((r, m, feats, a, s))
        prog.tick(i + 1)
    room = max(0, cfg.archetype_max - len(model["archetypes"]))
    if rest and room:
        sums, _ = _leader([x[0] for x in rest], cfg.archetype_sim, room)
        full = len(sums) >= room  # the cap is reached: a row that fits none joins its nearest new archetype
        cn = _Centres([_truncate(s) for s in sums])
        new = [_new_arch("") for _ in sums]
        if not model.get("profile"):  # an older model has no hour-of-week profile: keep them alike
            for a in new:
                a["hist"] = None
        for r, m, feats, _, _ in rest:
            a, s = cn.best(r)
            if a >= 0 and (s >= cfg.archetype_sim or full):
                if s < cfg.archetype_sim:
                    model["overflow"] += 1
                _fold(new[a], r, s, m, feats)
            else:
                model["unassigned"] += 1
        for a in sorted((a for a in new if a["size"]), key=lambda a: (-a["size"], a["first"] or 0)):
            a["id"] = f"A{model['next_id']:02d}"
            model["next_id"] += 1
            model["archetypes"].append(a)
            by_id[a["id"]] = a
    elif rest:  # the set is full: each row joins its nearest archetype (or none, sharing no dimension)
        for r, m, feats, a, s in rest:
            if a >= 0:
                model["overflow"] += 1
                _fold(model["archetypes"][a], r, s, m, feats)
            else:
                model["unassigned"] += 1
    for a in model["archetypes"]:
        _tidy(a)
    _gdf_tidy(model)
    _relabel(model)
    _patterns_for(model, {x.session_id: x for x in (aggs or [])}, {fp.session_id: fp for fp in fps}, state)
    state.ext["archetypes"] = _to_json(model)
    return state.ext["archetypes"]


def observe(state, fps: list, V) -> None:
    """engine.detect, before a learning run folds its clean sessions in: keep the baseline
    archetypes as they are now, with the live fingerprints and vectors, for the report step."""
    state._archetype_obs = {"model": load_model(state), "fps": fps, "V": V,
                            "had_ext": "archetypes" in (getattr(state, "ext", None) or {})}


# ------------------------------------------------------------------------------- detection

def _share(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def _feature_rows(base: dict, bsize: int, live: Counter, lsize: int, keys: list[str]) -> list[dict]:
    return [{"key": k, "label": feature_label(k), "base": _share(base.get(k, 0), bsize) if bsize else None,
             "live": _share(live.get(k, 0), lsize) if lsize else None} for k in keys]


def _top_features(base: dict, bsize: int, live: Counter, lsize: int, n: int = 10) -> list[str]:
    score = Counter()
    for k, v in base.items():
        score[k] = max(score[k], v / max(1, bsize))
    for k, v in live.items():
        score[k] = max(score[k], v / max(1, lsize))
    return [k for k, _ in sorted(score.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


def _slot_hours(t0: float, t1: float, nb: int) -> list[float]:
    """Hours of [t0, t1) falling in each hour-of-week bin (nb 168) or hour-of-day bin (nb 24)."""
    w = [0.0] * nb
    h = math.floor(t0 / 3600)
    while h * 3600 < t1:
        ov = (min(t1, (h + 1) * 3600) - max(t0, h * 3600)) / 3600
        if ov > 0:
            w[how_bin(h * 3600) % nb] += ov
        h += 1
    return w


def profile_kind(model: dict) -> str:
    """How expected live volume is computed: "hour-of-week" (a baseline of PROFILE_WEEK_DAYS days or
    more), "hour-of-day" (at least a day), else "flat" (also for a model saved without profiles)."""
    span = (model.get("to") or 0) - (model.get("from") or 0)
    if not model.get("profile") or span < 86400:
        return "flat"
    return "hour-of-week" if span >= PROFILE_WEEK_DAYS * 86400 else "hour-of-day"


class _Expect:
    """Expected live sessions of an archetype in the live window [t0, t1): the sum over the
    window's hours of the archetype's baseline sessions started in that hour of the week (or of
    the day) divided by how many hours of that bin the baseline covered, so a night or weekend
    window does not expect office-hour volume. The profile is smoothed over the neighbouring
    hours (1/4, 1/2, 1/4). Flat (size x live hours / baseline hours) without a profile.

    Also the window's **active hours** for the archetype: its hours in bins whose rate is at least
    ACTIVE_OF_PEAK of the archetype's busiest bin (all of the window when flat). Vanished needs
    ``vanished_min_active_hours`` of them, so a window that only grazes an archetype's busy hour
    (sessions come in bursts) does not report it gone."""

    def __init__(self, model: dict, t0: float, t1: float, base_hours: float):
        self.kind = profile_kind(model)
        self.live_hours = max(0.0, (t1 - t0) / 3600)
        self.base_hours = base_hours
        if self.kind == "flat":
            return
        self.nb = HOW_BINS if self.kind == "hour-of-week" else 24
        frm, to = model["from"], model["to"]
        cover = _slot_hours(frm, max(to, frm + 3600), self.nb)
        self.live = _slot_hours(t0, t1, self.nb) if t1 > t0 else [0.0] * self.nb
        self.cover = cover

    def __call__(self, a: dict) -> tuple[float, float]:
        size = a["size"]
        hist = a.get("hist")
        if self.kind == "flat" or not hist or not sum(hist):
            return (size * (self.live_hours / self.base_hours) if self.base_hours else 0.0), self.live_hours
        nb = self.nb
        cnt = [0.0] * nb
        for b, v in enumerate(hist):
            cnt[b % nb] += v
        sm = [0.25 * cnt[b - 1] + 0.5 * cnt[b] + 0.25 * cnt[(b + 1) % nb] for b in range(nb)]
        scale = size / (sum(hist) or 1)  # sessions without a start time are spread like the rest
        rate = [sm[b] / self.cover[b] if self.cover[b] else 0.0 for b in range(nb)]
        peak = max(rate)
        E = math.fsum(self.live[b] * rate[b] for b in range(nb) if self.live[b]) * scale
        active = math.fsum(self.live[b] for b in range(nb) if self.live[b] and rate[b] >= ACTIVE_OF_PEAK * peak)
        return E, active


def analyse(report: dict, ctx: Context, obs: dict) -> dict:
    cfg = ctx.cfg
    model = obs["model"]
    fps, V = obs["fps"], obs["V"]
    block = {"version": MODEL_VERSION, "available": True, "mode": ctx.mode, "thresholds": thresholds(cfg)}
    if model is None:
        block.update(available=False, note=(
            "This baseline was saved before archetypes (or with an older archetype format): rebuild it, "
            "or run detection with learning on (or append to it) once to fit them from its stored vectors. "
            "A fit from the stored vectors knows only each old session's kind and signals, so its labels "
            "stay coarse until the baseline is rebuilt from the logs."
            if not obs.get("had_ext") else "The baseline's archetypes are in an older format: rebuild the baseline."))
        return block
    archs = model["archetypes"]
    nb = model["sessions"]
    block["baseline"] = {"archetypes": len(archs), "sessions": nb, "unassigned": model["unassigned"],
                         "overflow": model["overflow"], "from": model["from"], "to": model["to"],
                         "hours": round(max(1.0, ((model["to"] or 0) - (model["from"] or 0)) / 3600), 2),
                         "updated": model.get("updated", 0), "sample": model.get("sample"),
                         "profile": profile_kind(model), "features_from": model.get("features_from", "sessions")}
    c = _Centres([a["sum"] for a in archs])
    rows = list(_rows(V))
    best = [c.best(r) for r in rows]
    n = len(fps)
    res_by_id = {r["session_id"]: r for r in report.get("results") or []}
    an_by_id = {a["session_id"]: a for a in report.get("anomalies") or []}

    # emerging groups: the live sessions weakly like (or unlike) every archetype, linked
    cand = [i for i, (a, s) in enumerate(best) if a < 0 or s < cfg.emerging_weak_sim]
    cand_more = max(0, len(cand) - MAX_CANDIDATES)
    cand = cand[:MAX_CANDIDATES]
    group_of: dict[int, int] = {}
    groups: list[list[int]] = []
    if ctx.mode != "ipscan" and cand:
        R = vectors.SparseRows([rows[i] for i in cand])
        R.dim = getattr(V, "dim", 0) or (V.shape[1] if hasattr(V, "shape") else 0)
        parent = list(range(len(cand)))

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        tick = None
        if ctx.prog is not None:  # pure Python and O(n^2) over up to MAX_CANDIDATES rows: show it moving
            ctx.prog.step("archetypes_link", f"Archetypes: linking {len(cand):,} unfamiliar sessions into "
                          "emerging groups", len(cand))
            tick = ctx.prog.tick
        for i, j in vectors.pairs_at_least(R, cfg.emerging_link, tick=tick):
            parent[find(i)] = find(j)
        g: dict[int, list[int]] = {}
        for k in range(len(cand)):
            g.setdefault(find(k), []).append(cand[k])
        for members in g.values():
            if len(members) >= cfg.emerging_min_sessions and \
                    len({fps[i].entity for i in members}) >= cfg.emerging_min_identities:
                groups.append(sorted(members))
        groups.sort(key=lambda m: (-len(m), fps[m[0]].start, fps[m[0]].session_id))
    emerging_more = max(0, len(groups) - cfg.archetype_max)
    groups = groups[:cfg.archetype_max]
    for gi, members in enumerate(groups):
        for i in members:
            group_of[i] = gi

    # membership: an emerging group, else the best archetype at archetype_sim, else unassigned
    members_of: list[list[int]] = [[] for _ in archs]
    unassigned = 0
    for i, (a, s) in enumerate(best):
        if i in group_of:
            continue
        if a >= 0 and s >= cfg.archetype_sim:
            members_of[a].append(i)
        else:
            unassigned += 1
    starts = [fp.start for fp in fps]
    ends = [fp.end for fp in fps]
    live_hours = max(0.0, (max(ends) - min(starts)) / 3600) if fps else 0.0
    base_hours = block["baseline"]["hours"]
    expect = _Expect(model, min(starts) if fps else 0.0, max(ends) if fps else 0.0, base_hours)
    block["live"] = {"sessions": n, "assigned": sum(len(m) for m in members_of), "unassigned": unassigned,
                     "emerging": sum(len(m) for m in groups), "candidates": len(cand), "candidates_more": cand_more,
                     "hours": round(live_hours, 2)}

    def member_row(i: int, sim: float) -> dict:
        fp = fps[i]
        an = an_by_id.get(fp.session_id)
        return {"session_id": fp.session_id, "entity": fp.entity, "display": fp.display, "kind": fp.kind,
                "start": fp.start, "sim": round(sim, 4), "anomaly": an is not None,
                "types": list((an or {}).get("types") or ()),
                "risk": ((an or {}).get("analysis") or {}).get("risk_score")}

    def live_pattern(idx: list[int]) -> dict | None:
        votes: dict[str, list] = {}
        for i in idx:
            r = res_by_id.get(fps[i].session_id) or an_by_id.get(fps[i].session_id) or {}
            ps = r.get("patterns") or []
            if ps:
                p = ps[0]
                v = votes.setdefault(p["id"], [p, 0, 0.0])
                v[1] += 1
                v[2] += float(p.get("score") or 0)
        if not votes:
            return None
        p, k, tot = max(votes.values(), key=lambda v: (v[1], v[2], v[0]["id"]))
        return {"id": p["id"], "name": p.get("name"), "family": p.get("family"), "share": round(k / len(idx), 3),
                "score": round(tot / k, 3), "source": "live"}

    def live_feats(idx: list[int]) -> Counter:
        cnt = Counter()
        for i in idx:
            cnt.update(session_features(fps[i], cfg))
        return cnt

    def common(row: dict, idx: list[int], sims: list[float]) -> dict:
        lst = sorted(zip(idx, sims), key=lambda t: (-(an_by_id.get(fps[t[0]].session_id) is not None), -t[1], fps[t[0]].start))
        anomalies = sum(1 for i in idx if fps[i].session_id in an_by_id)
        row.update({"sessions": len(idx), "identities": len({fps[i].entity for i in idx}),
                    "share_live": _share(len(idx), n), "anomalies": anomalies,
                    "anomaly_share": _share(anomalies, len(idx)),
                    "members": [member_row(i, s) for i, s in lst[:MEMBERS_CAP]],
                    "members_more": max(0, len(lst) - MEMBERS_CAP)})
        return row

    out_rows = []
    for k, a in enumerate(archs):
        idx = members_of[k]
        sims = [best[i][1] for i in idx]
        size = a["size"]
        E, active = expect(a)
        O = len(idx)
        z = (O - E) / math.sqrt(E + 1)
        lf = live_feats(idx)
        keys = list(dict.fromkeys(a["label_keys"] + _top_features(a["features"], size, lf, O)))[:12]
        row = {"id": a["id"], "emerging": False, "label": a["label"],
               "features": _feature_rows(a["features"], size, lf, O, keys),
               "kinds": dict(Counter(fps[i].kind for i in idx)) if idx else {},
               "baseline_kinds": a["kinds"], "baseline_sessions": size,
               "baseline_identities": len(a["entities"]) + a.get("identities_more", 0),
               "expected": round(E, 2), "active_hours": round(active, 2), "share_base": _share(size, nb), "z": round(z, 2),
               "pattern": live_pattern(idx) or a.get("pattern"), "similarity": None, "moved": [],
               "exemplars": a["exemplars"]}
        common(row, idx, sims)
        status = "stable" if O else "absent"
        if ctx.mode != "ipscan":
            if O >= cfg.emerging_min_sessions and O >= cfg.emerging_growth * E and z >= cfg.emerging_z:
                status = "grown"
            elif live_hours >= cfg.vanished_min_hours and active >= cfg.vanished_min_active_hours \
                    and E >= cfg.vanished_min_expected \
                    and O <= cfg.vanished_max_ratio * E:
                status = "vanished"
            if O >= cfg.drift_min_sessions:
                lc: dict = {}
                for i in idx:
                    _add(lc, rows[i])
                cos = sum(v * a["sum"].get(j, 0.0) for j, v in lc.items()) / ((_norm(lc) * _norm(a["sum"])) or 1.0)
                row["similarity"] = round(cos, 4)
                moved = []
                for f in set(a["features"]) | set(lf):
                    b, l_ = a["features"].get(f, 0) / max(1, size), lf.get(f, 0) / O
                    if abs(l_ - b) >= MOVED_MIN:
                        moved.append({"key": f, "label": feature_label(f), "base": round(b, 3), "live": round(l_, 3),
                                      "delta": round(l_ - b, 3)})
                moved.sort(key=lambda m: (-abs(m["delta"]), m["key"]))
                row["moved"] = moved[:MOVED_MAX]
                if cos < cfg.drift_max_cos and status == "stable":
                    status = "drift"
        row["status"] = status
        row["emerging"] = status == "grown"
        out_rows.append(row)

    new_rows, group_sims = [], []
    gdf, gn = model["features"], model["sessions"]
    for gi, members in enumerate(groups):
        lf = live_feats(members)
        kinds = dict(Counter(fps[i].kind for i in members))
        label, lkeys = make_label(dict(lf), len(members), kinds, gdf, gn)
        gc: dict = {}
        for i in members:
            _add(gc, rows[i])
        gu = _unit(gc)
        sims = [sum(v * gu.get(j, 0.0) for j, v in rows[i].items()) for i in members]
        near, nsim = c.best(gu)
        keys = list(dict.fromkeys(lkeys + _top_features({}, 0, lf, len(members))))[:12]
        row = {"id": f"N{gi + 1}", "status": "new", "emerging": True, "label": label,
               "features": _feature_rows({}, 0, lf, len(members), keys), "kinds": kinds,
               "baseline_kinds": {}, "baseline_sessions": 0, "baseline_identities": 0, "expected": 0.0,
               "share_base": 0.0, "z": None, "pattern": live_pattern(members), "similarity": None, "moved": [],
               "exemplars": [], "nearest": ({"id": archs[near]["id"], "label": archs[near]["label"], "sim": round(nsim, 4)}
                                            if near >= 0 else None)}
        common(row, members, sims)
        new_rows.append(row)
        group_sims.append(sims)

    # per session
    lab = {}
    for k, a in enumerate(archs):
        for i in members_of[k]:
            lab[i] = {"id": a["id"], "label": a["label"], "status": out_rows[k]["status"],
                      "emerging": out_rows[k]["emerging"], "sim": round(best[i][1], 4)}
    for gi, members in enumerate(groups):
        r = new_rows[gi]
        for i, sim in zip(members, group_sims[gi]):  # similarity to the group's own centre
            lab[i] = {"id": r["id"], "label": r["label"], "status": "new", "emerging": True, "sim": round(sim, 4)}
    for i, fp in enumerate(fps):
        x = lab.get(i) or {"id": None, "label": "unassigned", "status": None, "emerging": False,
                           "sim": round(best[i][1], 4) if best[i][0] >= 0 else None}
        r = res_by_id.get(fp.session_id)
        if r is not None:
            r["archetype"] = x
        an = an_by_id.get(fp.session_id)
        if an is not None:
            an["archetype"] = x

    grown = [r for r in out_rows if r["status"] == "grown"]
    block["emerging"] = new_rows + sorted(grown, key=lambda r: (-r["z"], r["id"]))
    block["vanished"] = sorted((r for r in out_rows if r["status"] == "vanished"), key=lambda r: (-r["expected"], r["id"]))
    block["drift"] = sorted((r for r in out_rows if r["status"] == "drift"), key=lambda r: (r["similarity"], r["id"]))
    block["archetypes"] = out_rows
    st = Counter(r["status"] for r in out_rows)
    block["summary"] = {"emerging": len(block["emerging"]), "new": len(new_rows), "grown": st["grown"],
                        "vanished": st["vanished"], "drift": st["drift"], "stable": st["stable"], "absent": st["absent"]}
    block["caps"] = {"emerging_more": emerging_more, "members_cap": MEMBERS_CAP, "exemplars": EXEMPLARS,
                     "centre_terms": CENTRE_TERMS, "features": FEATURES_KEEP, "candidates_cap": MAX_CANDIDATES}
    if ctx.mode == "ipscan":
        block["note"] = ("An IP scan holds only the sessions of one address or range: each session is placed in its "
                         "archetype, but population changes (emerging, vanished, drift) are not evaluated.")
    return block


@step("post", "archetypes")
def archetypes_step(report: dict, ctx: Context) -> None:
    obs = getattr(ctx.state, "_archetype_obs", None) if ctx.state is not None else None
    if obs is not None:
        ids = {fp.session_id for fp in obs["fps"]}
        if len(obs["fps"]) != report.get("sessions") or any(a["session_id"] not in ids for a in report.get("anomalies") or ()):
            obs = None  # left by another detect call: not this report's sessions
    if obs is None:
        if ctx.state is None:
            return  # an IP scan without a baseline: nothing to compare with
        report["blocks"]["archetypes"] = {"version": MODEL_VERSION, "available": False, "mode": ctx.mode,
                                          "note": "No live sessions were placed in archetypes in this run."}
        return
    if ctx.prog is not None:
        ctx.prog.step("archetypes", "Archetypes: emerging, vanished and drifting behaviour")
    try:
        report["blocks"]["archetypes"] = analyse(report, ctx, obs)
    finally:
        try:
            del ctx.state._archetype_obs  # the live vectors are not kept beyond the report
        except AttributeError:
            pass


def summary_lines(block: dict, n: int = 5) -> list[str]:
    """A short text summary for the CLI."""
    if not block or not block.get("available"):
        return [block["note"]] if block and block.get("note") else []
    s = block["summary"]
    out = [f"Archetypes: {block['baseline']['archetypes']} in the baseline; {s['emerging']} emerging "
           f"({s['new']} new, {s['grown']} grown), {s['vanished']} vanished, {s['drift']} drifting"]
    if block["baseline"].get("features_from") == "meta":
        out.append("  (fitted from an older baseline's stored vectors: the labels know only each session's kind "
                   "and signals; rebuild the baseline for readable labels)")
    for key in ("emerging", "vanished", "drift"):
        for r in block[key][:n]:
            out.append(f"  [{r['status']}] {r['id']} {r['label']}: {r['sessions']} live sessions "
                       f"({r['identities']} identities)" + ("" if r["status"] == "new" else f", expected {r['expected']}")
                       + f", anomalies {r['anomalies']}"
                       + (f", pattern {r['pattern']['name']}" if r.get("pattern") else "")
                       + (f", centre similarity {r['similarity']}" if key == "drift" else ""))
    return out
