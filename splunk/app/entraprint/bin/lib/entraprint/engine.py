"""Baseline building, nearest-neighbour hunting (outliers + clusters), tuning."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import vectors
from .aggregate import SessionAgg, aggregate, attach_audits, drop_typos, link_targets, mark_spray
from .baseline import ProfileStore
from .config import Config
from .embed import Embedder, get_embedder
from .catalogue import signal_ids
from .fingerprint import Fingerprint, fingerprint_agg
from .graph import edge_table
from .progress import Progress, silent
from .sessionize import Session, sessionize
from .store import NumpyStore
from .vectors import SparseStore, load_store, make_store, np, percentile, take


def to_aggs(sessions: list[Session], cfg: Config, audits=None, kv=None, kv_store=None,
            st_store=None) -> list[SessionAgg]:
    """Aggregate sessions; AuditLogs events (parser.read_audits), if given, join the session of
    the identity that made each change. ``kv`` (the run's resolved Key Vault events) links grants
    to their first use (keyvault.link_grants); ``kv_store`` is the baseline's KvStore (which
    grants are re-applies, which grantees already used the vault), None while building one."""
    aggs = [aggregate(s, cfg) for s in sessions]
    if audits:
        attach_audits(aggs, audits, cfg)
        link_targets(aggs, audits, cfg)
    if kv and getattr(cfg, "kv", True):
        from .keyvault import link_grants, mark_fresh
        link_grants(aggs, kv, cfg, kv_store, audits)
        mark_fresh(aggs, kv, cfg)
    if getattr(cfg, "st", True) and any(a.st for a in aggs):
        from .storage import link
        link(aggs, cfg, st_store)   # listKeys then key use, grant then use, public then anonymous reads ...
    aggs = drop_typos(aggs, cfg) if cfg.sources else aggs
    mark_spray(aggs, cfg)
    return aggs


class Records:
    """Diagnostic records (sign-ins, AuditLogs, Key Vault AuditEvent and Key Vault relevant Activity
    Log records, any order, in any number of batches) parsed as they arrive, so only the parsed
    sign-ins, audit events and Key Vault events are kept, not the JSON."""

    def __init__(self, cisa=True, kv=True, kv_max=None, st=True) -> None:
        self.signins: list = []
        self.audits: list = []
        self.kv: list = []            # parser.KvEvent (keyvault.py); callers resolved by aggs()
        self.kv_stats: dict = {}      # Key Vault parse counters: kept, cheap rejects, duplicates
        self.records = 0
        self._seen: set = set()
        self.cisa = cisa              # match the CISA indicator table (cisa.py) while parsing
        # Key Vault: False skips its records unparsed (Config.kv off); kv_max caps the data-plane
        # requests kept (Config.kv_max_events: Key Vault is high volume), counted in kv_stats["kv_dropped"]
        self.kv_on = bool(kv)
        self.kv_max = kv_max
        self.kv_requests = 0          # data-plane requests kept (len of the "kv" source in self.kv)
        # Azure Storage (storage.py): a Config (its st_* settings) or True to fold storage records as they
        # arrive (storage.StRun: bounded buckets, never the records; True: the default settings); None or False
        # skips them unparsed (Config.st off)
        self.st = None
        if st:
            from .storage import StRun
            self.st = StRun(st if isinstance(st, Config) else None)

    def prime(self, state) -> None:
        """Before the records, with the baseline they will be detected against (None: nothing): the
        storage fold keeps the addresses that baseline never saw (storage.StRun.prime)."""
        if getattr(self, "st", None) is not None and state is not None:
            self.st.prime(getattr(state.profiles, "st", None))

    def add(self, records) -> None:
        from .cisa import matcher
        from .config import ACTIVITY_CATEGORIES, KV_CATEGORIES, KV_CONTEXT_CATEGORIES
        from .parser import kv_category, note_last, record_to_audit, record_to_kv, record_to_signin
        m = matcher(getattr(self, "cisa", True))
        if not hasattr(self, "kv"):   # a Records unpickled from before Key Vault support
            self.kv, self.kv_stats = [], {}
        # Key Vault context (Defender, Service Health, Resource Health, Policy) goes to record_to_kv
        # too, which keeps it in kv_stats (parser.CONTEXT_KEY); it never reaches the sign-in parsers
        kv_cats = KV_CATEGORIES | ACTIVITY_CATEGORIES | KV_CONTEXT_CATEGORIES
        kv_on, kv_max, st = getattr(self, "kv_on", True), getattr(self, "kv_max", None), self.kv_stats
        if not hasattr(self, "kv_requests"):   # unpickled from before the cap
            self.kv_requests = sum(1 for e in self.kv if e.source == "kv")
        strun = getattr(self, "st", None)
        if strun is not None:
            from .parser import kv_activity_relevant, kv_context_relevant, st_category
        for rec in records:
            self.records += 1
            # Azure Storage: its resource logs go to the storage fold only; its Activity Log and context
            # records too, unless Key Vault reads them as well (a parent-scope role assignment, a dismissed
            # alert): those go on to the Key Vault parser as before, so its counters and block are the same
            # with Storage on, or off, or without Storage records
            if strun is not None:
                sk = st_category(rec)
                if sk:
                    strun.add_record(rec, sk)
                    if sk == "storage" or (sk == "activity" and not kv_activity_relevant(rec)) or \
                            (sk == "context" and not kv_context_relevant(rec)):
                        continue
            # a Defender alert of continuous export has no category; an Activity Log record through
            # Event Hubs may carry its real category in properties.eventCategory (parser.kv_category)
            cat = kv_category(rec) if isinstance(rec, dict) else None
            if cat and cat in kv_cats:
                if not kv_on:
                    st["kv_skipped_off"] = st.get("kv_skipped_off", 0) + 1
                    continue
                k = record_to_kv(rec, st)
                if k is not None:
                    dup = "kv_duplicates" if k.source == "kv" else "activity_duplicates"
                    if ("k", k.id) in self._seen:
                        st[dup] = st.get(dup, 0) + 1
                        continue
                    note_last(st, k)   # each vault's newest request, over the cap too (kv_silence)
                    if k.source == "kv" and kv_max is not None and self.kv_requests >= kv_max:
                        st["kv_dropped"] = st.get("kv_dropped", 0) + 1   # over the cap: counted, not kept
                    else:
                        self._seen.add(("k", k.id))
                        self.kv.append(k)
                        self.kv_requests += k.source == "kv"
                continue
            s = record_to_signin(rec, m)
            if s is not None:
                if not s.id or ("s", s.category, s.id) not in self._seen:
                    self._seen.add(("s", s.category, s.id))
                    self.signins.append(s)
            a = record_to_audit(rec, m)
            if a is not None and (not a.id or ("a", a.id) not in self._seen):
                self._seen.add(("a", a.id))
                self.audits.append(a)

    @property
    def kv_context(self) -> list:
        """The Key Vault context records (parser.KvContext: Defender alerts, Service Health, Resource
        Health, Policy), in time order; kept in kv_stats."""
        from .parser import kv_context
        return kv_context(getattr(self, "kv_stats", None))

    def resolve_kv(self, cfg: Config, state=None) -> list:
        """The run's Key Vault events with their callers resolved (keyvault.resolve): from the run's
        sign-ins, then the baseline's app id map (``state``, when there is one)."""
        kv = getattr(self, "kv", None) or []
        if not kv or not getattr(cfg, "kv", True):
            return []
        from .keyvault import resolve_all
        from .parser import apply_activity_bodies
        prof = state.profiles if state is not None else None
        if any(e.pending for e in kv):   # Start records seen after their result (any record order)
            self.kv = kv = apply_activity_bodies(kv, self.kv_stats)
        kv.sort(key=lambda e: (e.ts, e.id))
        return resolve_all(kv, self.signins, prof.kv if prof is not None else None,
                           prof.identities if prof is not None else ())

    def resolve_st(self, cfg: Config, state=None, kv=()) -> list:
        """The run's storage buckets and Activity Log changes with their callers resolved (storage.resolve_all),
        sharing the Key Vault identity map."""
        run = getattr(self, "st", None)
        if run is None or not getattr(cfg, "st", True):
            return []
        from .storage import resolve_all
        prof = state.profiles if state is not None else None
        return resolve_all(run, self.signins, prof.kv if prof is not None else None,
                           prof.identities if prof is not None else (), kv)

    @property
    def st_context(self) -> list:
        """The storage context records (Defender for Storage alerts, malware scanning results, health, policy)."""
        run = getattr(self, "st", None)
        return run.context() if run is not None else []

    def aggs(self, cfg: Config, prog: Progress | None = None, state=None) -> list[SessionAgg]:
        """``state``: the baseline the sessions will be scored against; its app id map resolves Key
        Vault callers that did not sign in during the run."""
        prog = silent(prog)
        prog.step("sessionize", f"Cutting {len(self.signins):,} sign-ins into identity sessions")
        audits = sorted(self.audits, key=lambda a: (a.ts, a.id))
        kv = self.resolve_kv(cfg, state)
        st = self.resolve_st(cfg, state, kv)
        sessions = sessionize(self.signins, cfg, kv, st)
        prog.step("aggregate", f"Aggregating {len(sessions):,} sessions and joining {len(audits):,} audit events",
                  len(sessions))
        aggs = to_aggs(sessions, cfg, audits, kv, state.profiles.kv if state is not None else None,
                       st_store=getattr(state.profiles, "st", None) if state is not None else None)
        aggs.sort(key=lambda s: (s.start, s.entity))
        prog.note(sessions=len(aggs), identities=len({a.entity for a in aggs}))
        return aggs


def aggs_from_records(records: list[dict], cfg: Config, state=None) -> list[SessionAgg]:
    """Diagnostic records (sign-ins, AuditLogs and Key Vault, any order) -> session aggregates, as
    the CLI builds them from log files."""
    r = Records(st=cfg if getattr(cfg, "st", True) else None)
    r.prime(state)
    r.add(records)
    return r.aggs(cfg, state=state)


@dataclass
class State:
    cfg: Config
    embedder_name: str
    profiles: ProfileStore
    store: NumpyStore | SparseStore
    _embedder: Embedder | None = field(default=None, repr=False)
    # "in-order": baseline sessions were fingerprinted against the history before them
    # (fingerprint_in_order). States saved before that change lack it and score differently.
    fingerprints: str | None = None

    @property
    def embedder(self) -> Embedder:
        if self._embedder is None:
            self._embedder = get_embedder(self.embedder_name)
        return self._embedder

    # extra state of the enrich steps (campaigns, archetypes ...): name -> JSON-ready value,
    # saved as ext/<name>.json and loaded when present
    ext: dict = field(default_factory=dict)

    def save(self, d: Path) -> None:
        d.mkdir(parents=True, exist_ok=True)
        if self.ext:
            (d / "ext").mkdir(exist_ok=True)
            for k, v in self.ext.items():
                (d / "ext" / f"{k}.json").write_text(json.dumps(v, separators=(",", ":")))
        (d / "config.json").write_text(json.dumps(
            {"config": self.cfg.to_dict(), "embedder": self.embedder_name,
             "fingerprints": self.fingerprints}, indent=2))
        self.profiles.save(d / "profiles.json")
        self.store.save(d)

    @classmethod
    def load(cls, d: Path) -> "State":
        meta = json.loads((d / "config.json").read_text())
        ext = {f.stem: json.loads(f.read_text()) for f in sorted((d / "ext").glob("*.json"))} \
            if (d / "ext").is_dir() else {}
        return cls(Config.from_dict(meta["config"]), meta["embedder"],
                   ProfileStore.load(d / "profiles.json"), load_store(d),
                   fingerprints=meta.get("fingerprints"), ext=ext)


def _meta(fp: Fingerprint) -> dict:
    return {"session_id": fp.session_id, "entity": fp.entity, "display": fp.display, "kind": fp.kind,
            "start": fp.start, "signals": [s.kind for s in fp.signals], "text": fp.text}


def fingerprint_in_order(aggs: list[SessionAgg], profiles: ProfileStore, cfg: Config,
                         prog: Progress | None = None) -> list[Fingerprint]:
    """Fingerprint sessions in time order, each against the identity history
    *before* it, folding it into ``profiles`` afterwards.

    Live sessions are fingerprinted this way, so baseline sessions must be
    too: fingerprinting the baseline against final profiles strips every
    novelty signal from it, and ordinary novelty (a new phone, a new
    app, a first trip abroad) then has no neighbour and reads as an outlier."""
    prog = silent(prog)
    fps = []
    for a in sorted(aggs, key=lambda a: (a.start, a.entity)):
        fps.append(fingerprint_agg(a, profiles, cfg))
        profiles.update(a)
        prog.tick(len(fps))
    return fps


EMBED_BATCH = 500


def _embed_into(store, emb, fps: list[Fingerprint], prog: Progress) -> None:
    """Embed and store in batches, reporting after each (the rows are the same as in one go). A row
    with Key Vault tokens also stores "kvr" (HashingEmbedder.kv_ratio): sessions without Key Vault
    events are scored against it as if it had none (detect, kv_free)."""
    ratio = getattr(emb, "ratios", None)
    for i in range(0, len(fps), EMBED_BATCH):
        part = fps[i:i + EMBED_BATCH]
        meta = [_meta(fp) for fp in part]
        if ratio is not None:
            for m, fp in zip(meta, part):
                m.update(ratio(fp))   # "kvr" with Key Vault tokens; "str" and "axr" with Storage tokens
        for m, fp in zip(meta, part):
            if (fp.features.get("storage") or {}).get("storage_only"):
                m["sto"] = 1   # a storage-only row: not a neighbour of sessions without storage (store.kv_scale)
        store.add(emb.embed(part), meta)
        prog.tick(min(i + EMBED_BATCH, len(fps)))


def build_baseline(aggs: list[SessionAgg], cfg: Config, embedder_name: str = "hashing",
                   prog: Progress | None = None) -> State:
    """Fingerprint every session against the history before it (see
    fingerprint_in_order), embed and store."""
    prog = silent(prog)
    profiles = ProfileStore()
    prog.step("fingerprint", "Fingerprinting sessions against each identity's history", len(aggs))
    fps = fingerprint_in_order(aggs, profiles, cfg, prog)
    profiles.kv_vectors = profiles.kv.history   # no Key Vault history: live Key Vault stays out of the vectors
    profiles.st_vectors = profiles.st.history   # ... and the same for Azure Storage
    emb = get_embedder(embedder_name)
    store = make_store(emb.dim)
    prog.step("embed", f"Embedding fingerprints ({emb.dim}-dimension vectors)", len(fps))
    _embed_into(store, emb, fps, prog)
    state = State(cfg, embedder_name, profiles, store, emb, fingerprints="in-order")
    from . import ipstats  # the IPs and networks the baseline saw (Threat IPs: new vs returning)
    ipstats.remember(state, aggs)
    from . import archetypes  # the baseline's behaviour kinds (emerging / vanished / drift at detect)
    archetypes.fit(state, fps, aggs, prog)
    return state


def extend_baseline(state: State, aggs: list[SessionAgg], prog: Progress | None = None) -> int:
    """Add sessions to a baseline, each fingerprinted against the history before it, as
    build_baseline does; sessions it already holds are skipped. Returns how many were added."""
    prog = silent(prog)
    known = {m["session_id"] for m in state.store.meta}
    new = [a for a in aggs if a.session_id not in known]
    from . import ipstats
    if new:
        ipstats.seed(state)  # a baseline that predates its IP history: seed it before the profiles grow
    prog.note(already_in_baseline=len(aggs) - len(new))
    if new:
        prog.step("fingerprint", f"Fingerprinting {len(new):,} new sessions ({len(aggs) - len(new):,} already in the baseline)",
                  len(new))
        fps = fingerprint_in_order(new, state.profiles, state.cfg, prog)
        prog.step("embed", "Embedding the new fingerprints", len(fps))
        _embed_into(state.store, state.embedder, fps, prog)
        ipstats.remember(state, new)
        from . import archetypes  # fold the new sessions into the archetypes
        archetypes.update(state, fps, new, prog)
    return len(new)


def _cluster_signals(fp: Fingerprint) -> bool:
    return any(s.severity >= 2 and s.kind != "new_identity" for s in fp.signals)


def detect(aggs: list[SessionAgg], state: State, learn: bool = False, detail: bool = False,
           prog: Progress | None = None) -> dict:
    """OUTLIER / CLUSTER hunt. With detail=True the report also has "results": every session
    (anomalous or not) with its fingerprint, signals, sparse vector, connections and nearest
    baseline sessions (any identity, its own history, other identities), for a UI."""
    cfg = state.cfg
    prog = silent(prog)
    prog.step("fingerprint", "Fingerprinting sessions against each identity's baseline history", len(aggs))
    fps = []
    for a in aggs:
        fps.append(fingerprint_agg(a, state.profiles, cfg))
        prog.tick(len(fps))
    if not fps:
        return {"sessions": 0, "anomalies": [], **({"results": []} if detail else {})}
    prog.step("embed", "Embedding fingerprints", len(fps))
    V = state.embedder.embed(fps)

    prog.step("neighbours", f"Nearest baseline sessions ({len(state.store):,} vectors) for each session", len(fps))
    # A session without Key Vault tokens is compared with each baseline row as if the row had none
    # (meta "kvr", _embed_into): a run whose Key Vault records are missing (not streamed, ingestion
    # lag, over the cap) or an identity's sign-in-only session then scores as it would against a
    # baseline without Key Vault. Hashing embedder only (the text embedders have no tokens).
    # The same for Azure Storage: each query is scored as if the rows had none of the token families
    # (Key Vault, Storage) it lacks (store.kv_scale modes).
    from .keyvault import is_kv_token
    from .storage import is_st_token

    def _mode(fp):
        kv = any(is_kv_token(t) for t in fp.tokens)
        st = any(is_st_token(t) for t in fp.tokens)
        return "ax" if not kv and not st else "kvr" if not kv else "str" if not st else False

    kv_free = [_mode(fp) for fp in fps] \
        if getattr(state.embedder, "kv_ratio", None) is not None else [False] * len(fps)
    # NumPy searches every row at once; the sparse store (Splunk) row by row, so it can report
    batch = not isinstance(V, vectors.SparseRows)
    nn_any = state.store.search(V, k=5 if detail else 3, kv_free=kv_free) if batch else None
    results = []
    for i, fp in enumerate(fps):
        kf = [kv_free[i]]
        nn = nn_any[i] if batch else state.store.search(take(V, i), k=5 if detail else 3, kv_free=kf)[0]
        own = state.store.search(take(V, i), k=3 if detail else 1, only_entity=fp.entity, kv_free=kf)[0]
        results.append({
            "fp": fp,
            "session": aggs[i],
            "nn_score": nn[0][0] if nn else -1.0,
            "nn_session": nn[0][1]["session_id"] if nn else None,
            "own_history_score": own[0][0] if own else None,
            "types": [],
        })
        if detail:
            other = state.store.search(take(V, i), k=3, exclude_entity=fp.entity, kv_free=kf)[0]
            results[-1]["neighbours"] = {"any": _hits(nn), "same_identity": _hits(own), "other_identities": _hits(other)}
        prog.tick(i + 1)

    # ---- OUTLIER hunt: nothing in the historical baseline looks like this.
    for r in results:
        if r["nn_score"] < cfg.outlier_threshold:
            r["types"].append("OUTLIER")
    # ---- CISA: a strong or medium CISA rule indicator match is an anomaly wherever it scores
    # (a weak one, e.g. a listed address alone, only ever adds to a session flagged otherwise).
    for fp, r in zip(fps, results):
        if any(s.kind == "cisa_ioc" and s.severity >= 2 for s in fp.signals):
            r["types"].append("CISA")
    # ---- KEYVAULT: a strong Key Vault signal (severity 3: bulk extraction, enumeration then
    # extraction, first read of a critical object, grant then use, logging turned off, purge, ...;
    # keyvault.signals) is an anomaly wherever the session scores. A workload's session holds a
    # day of routine polling, so one burst of reads barely moves its vector. Sessions without Key
    # Vault events never get a kv_ signal, so this changes nothing for them.
    for fp, r in zip(fps, results):
        if any(s.kind.startswith("kv_") and s.severity >= 3 for s in fp.signals):
            r["types"].append("KEYVAULT")
    # ---- STORAGE: the same for a strong Azure Storage signal (bulk read, listKeys then key use, protection
    # removed, mass deletion or overwrite, public access then anonymous reads ...; storage.signals). A
    # session without storage events never gets an st_ signal.
    for fp, r in zip(fps, results):
        if any(s.kind.startswith("st_") and s.severity >= 3 for s in fp.signals):
            r["types"].append("STORAGE")

    # ---- CLUSTER hunt: near-identical sessions from *different* identities.
    # One identity repeating itself is normal (a service principal's nightly
    # job), so a cluster needs >= cluster_min_identities distinct identities, by default the
    # shared behaviour must carry at least one meaningful key signal, and it
    # must not be something the baseline already holds (cluster_max_nn).
    ents = [fp.entity for fp in fps]
    parent = list(range(len(fps)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    # signals (if required) and no near-exact match in the baseline: see Config.cluster_max_nn
    eligible = [(not cfg.cluster_require_signals or _cluster_signals(fp)) and r["nn_score"] < cfg.cluster_max_nn
                for fp, r in zip(fps, results)]
    prog.step("clusters", "Comparing live sessions with each other for CLUSTER groups", len(fps))
    for i, j in vectors.pairs_at_least(V, cfg.cluster_threshold, tick=prog.tick):
        if ents[i] != ents[j] and eligible[i] and eligible[j]:
            parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in range(len(fps)):
        groups.setdefault(find(i), []).append(i)
    cid = 0
    for members in groups.values():
        idents = {ents[m] for m in members}
        if len(idents) < cfg.cluster_min_identities:
            continue
        cid += 1
        sims = [vectors.sim(V, a, b) for a in members for b in members if a < b]
        for m in members:
            results[m]["types"].append("CLUSTER")
            results[m]["cluster"] = {
                "id": f"C{cid}", "identities": sorted(idents), "size": len(members),
                "min_similarity": round(min(sims), 4), "max_similarity": round(max(sims), 4),
            }
            results[m]["cluster_score"] = max(vectors.sim(V, m, o) for o in members if o != m)

    anomalies = []
    for r in results:
        if not r["types"]:
            continue
        fp: Fingerprint = r["fp"]
        anomalies.append({
            "session_id": fp.session_id,
            "entity": fp.entity,
            "display": fp.display,
            "kind": fp.kind,
            "start": fp.start,
            "end": fp.end,
            "types": r["types"],
            "nn_score": round(r["nn_score"], 4),
            "nn_session": r["nn_session"],
            "own_history_score": None if r["own_history_score"] is None else round(r["own_history_score"], 4),
            "cluster": r.get("cluster"),
            "privileged": fp.entity in {x.lower() for x in cfg.privileged} or fp.display in cfg.privileged,
            "cluster_score": round(r["cluster_score"], 4) if "cluster_score" in r else None,
            "signals": [{"pillar": s.pillar, "kind": s.kind, "severity": s.severity, "text": s.text,
                         "catalogue": list(signal_ids(s.kind, fp.kind, s.refs))}
                        for s in fp.signals],
            "fingerprint": fp.text,
            "features": fp.features,
            "edges": edge_table(r["session"]),
        })
    _link_external_apps(anomalies, results)

    from . import archetypes  # the live sessions against the baseline archetypes as they are before learning
    archetypes.observe(state, fps, V)
    learned = 0
    if learn:
        # a session already in the baseline (a re-scored run, an overlapping range) is not added twice
        learned = extend_baseline(state, [r["session"] for r in results if not r["types"]], prog)

    out = {
        "sessions": len(fps),
        "thresholds": {"outlier": cfg.outlier_threshold, "cluster": cfg.cluster_threshold},
        "score_distribution": {
            "p1": round(percentile([r["nn_score"] for r in results], 1), 4),
            "p50": round(percentile([r["nn_score"] for r in results], 50), 4),
        },
        "anomalies": anomalies,
    }
    if learn:
        out["learned"] = learned
    if detail:
        out["results"] = [{
            "session_id": r["fp"].session_id, "entity": r["fp"].entity, "display": r["fp"].display,
            "kind": r["fp"].kind, "start": r["fp"].start, "end": r["fp"].end, "types": r["types"],
            "nn_score": round(r["nn_score"], 4), "nn_session": r["nn_session"],
            "own_history_score": None if r["own_history_score"] is None else round(r["own_history_score"], 4),
            "cluster": (r.get("cluster") or {}).get("id"),
            "signals": [{"pillar": s.pillar, "kind": s.kind, "severity": s.severity, "text": s.text,
                         "catalogue": list(signal_ids(s.kind, r["fp"].kind, s.refs))} for s in r["fp"].signals],
            "fingerprint": r["fp"].text,
            "edges": edge_table(r["session"], limit=25),
            "neighbours": r["neighbours"],
            "vector": vectors.row_items(V, i),
        } for i, r in enumerate(results)]
    return out


def _hits(hits: list[tuple[float, dict]]) -> list[dict]:
    return [{"score": round(sc, 4), "session_id": m["session_id"], "entity": m["entity"], "start": m.get("start")}
            for sc, m in hits]


def _link_external_apps(anomalies: list[dict], results: list[dict]) -> None:
    """Join the two halves of a consent grant: the user who first signed in to a tenant-new app,
    and the app (registered in another tenant) signing in with its own credentials. Neither half
    proves malice - a sanctioned app being set up looks the same - but the analyst needs both."""
    users_by_app: dict[str, list[tuple[float, str]]] = {}
    for r in results:
        agg = r["session"]
        if agg.kind == "user":
            for e in agg.edges:
                users_by_app.setdefault(e.app_id, []).append((e.first, agg.entity))
    flagged = {a["session_id"]: a for a in anomalies}
    for r in results:
        agg = r["session"]
        if not agg.external_owner or agg.session_id not in flagged:
            continue
        app_ids = {e.app_id for e in agg.edges}
        users = sorted({u for a in app_ids for t, u in users_by_app.get(a, []) if t <= agg.start})
        if users:
            flagged[agg.session_id]["related"] = {
                "signed_in_to_this_app_first": users,
                "note": "users who signed in to this app before it started signing in on its own: "
                        "likely the consent grant"}
        for a in anomalies:
            if a["entity"] in users and any(s["kind"] == "rare_app" for s in a["signals"]):
                a["related"] = {"app_sessions": [agg.session_id],
                                "note": f"the app this user signed in to then signed in with its own "
                                        f"credentials ({agg.display}, registered in tenant {agg.external_owner})"}


def tune_scores(state: State, prog: Progress | None = None) -> tuple[list[float], list[float]]:
    """Each baseline session's best match elsewhere in the baseline (leave-one-out), and its
    best match among other identities' sessions."""
    if isinstance(state.store, SparseStore):
        return state.store.loo_cross(tick=silent(prog).tick)
    V = state.store.vectors
    ents = np.array([m["entity"] for m in state.store.meta])
    S = V @ V.T
    np.fill_diagonal(S, -np.inf)
    loo = S.max(axis=1)
    cross = np.where(ents[:, None] == ents[None, :], -np.inf, S).max(axis=1)
    cross = cross[np.isfinite(cross)]  # a one-identity baseline has no cross-identity pairs
    return [float(x) for x in loo], [float(x) for x in cross]


def tune(state: State, outlier_pct: float = 0.5, margin: float = 0.02, prog: Progress | None = None) -> dict:
    """Auto-tune the outlier threshold from the baseline's own leave-one-out NN scores.

    outlier: the `outlier_pct` percentile of each baseline session's best
    match elsewhere in the baseline, minus `margin` (a live session must be
    clearly less typical than the strangest normal sessions).

    The cluster threshold is not tuned (suggested_cluster_threshold is None);
    cross-identity similarities are reported for reference only. Any real
    tenant has near-identical sessions on different identities (the same
    Teams/Outlook day, sibling service principals), so a high percentile of
    them sits at ~1.0 and would never let a campaign through. Benign clusters
    are kept out by cluster_require_signals and cluster_max_nn instead.
    """
    if len(state.store) < 10:
        raise ValueError("need at least 10 baseline sessions to tune")
    prog = silent(prog)
    prog.step("tune", "Auto-tuning: each baseline session against the rest (leave-one-out)", len(state.store))
    return tune_from_scores(state, *tune_scores(state, prog), outlier_pct, margin)


def tune_from_scores(state: State, loo: list[float], cross: list[float], outlier_pct: float = 0.5,
                     margin: float = 0.02) -> dict:
    """tune(), from scores tune_scores() has already computed."""
    return {
        "baseline_sessions": len(state.store),
        "loo_nn": {p: round(percentile(loo, p), 4) for p in (0.5, 1, 5, 50)},
        "cross_identity_nn": {p: round(percentile(cross, p), 4) for p in (50, 95, 99, 99.5)} if len(cross) else {},
        "suggested_outlier_threshold": round(percentile(loo, outlier_pct) - margin, 4),
        "suggested_cluster_threshold": None,
    }
