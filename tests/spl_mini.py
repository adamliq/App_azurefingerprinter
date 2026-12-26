"""A small SPL interpreter for the searches entraprint generates, so tests can run them over the demo tenant's
records without Splunk. It covers the commands and eval functions spl_st.py uses (search with raw terms and
field=value, rex, eval, where, stats, eventstats, streamstats with time_window and current=f, sort, table,
convert) with Splunk's semantics as documented: null propagation, multivalue fields, stats dropping events
whose by-fields are null, rex leaving fields alone when it does not match. It is a test aid, not Splunk: the
Docker test (splunk/docker/test_app.py) runs the same searches in Splunk itself.

    rows = run(spl, events, now)   # events: dicts from json records, see event()
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from datetime import datetime, timezone

from entraprint.parser import parse_time


# ------------------------------------------------------------------ events

def _flatten(v, prefix: str, out: dict) -> None:
    if isinstance(v, dict):
        for k, x in v.items():
            _flatten(x, f"{prefix}.{k}" if prefix else k, out)
    elif isinstance(v, list):
        vals = []
        for x in v:
            if isinstance(x, (dict, list)):
                _flatten(x, prefix + "{}", out)
            else:
                vals.append(_scalar(x))
        if vals:
            out[prefix + "{}"] = vals if len(vals) > 1 else vals[0]
    elif v is not None:
        out[prefix] = _scalar(v)


def _scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return v
    return str(v)


def event(rec: dict) -> dict:
    """A record as Splunk's automatic JSON extraction sees it (one record per event, as the add-on indexes)."""
    e: dict = {}
    _flatten(rec, "", e)
    e["_raw"] = json.dumps(rec)
    t = parse_time(rec.get("time") or rec.get("TimeGenerated"))
    e["_time"] = t or 0.0
    return e


# ------------------------------------------------------------------ values

def _num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        try:
            return float(v) if v.strip() else None
        except ValueError:
            return None
    return None


def _str(v) -> str | None:
    if v is None:
        return None
    if isinstance(v, list):
        v = v[0] if v else None
        return _str(v)
    if isinstance(v, float):
        return str(int(v)) if v == int(v) and abs(v) < 1e15 else repr(v)
    return str(v)


def _mv(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def _one(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _truth(v) -> bool:
    return bool(v) if isinstance(v, bool) else v is not None and v is not False


def _cmp(a, b):
    a, b = _one(a), _one(b)
    if a is None or b is None:
        return None
    na, nb = _num(a), _num(b)
    if na is not None and nb is not None:
        return (na > nb) - (na < nb)
    sa, sb = _str(a), _str(b)
    return (sa > sb) - (sa < sb)


def _rx(p: str):
    return re.compile(re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", p))


_RX: dict = {}


def rx(p: str):
    if p not in _RX:
        _RX[p] = _rx(p)
    return _RX[p]


def relative_time(t: float, spec: str) -> float:
    m = re.fullmatch(r"([+-]\d+)([smhd])?(?:@([smhd]))?", spec.strip())
    if not m:
        raise ValueError(spec)
    n, unit, snap = int(m.group(1)), m.group(2) or "s", m.group(3)
    t += n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    if snap:
        q = {"s": 1, "m": 60, "h": 3600, "d": 86400}[snap]
        t = math.floor(t / q) * q
    return t


# ------------------------------------------------------------------ expression parser

_TOK = re.compile(r'\s*(?:(?P<str>"(?:\\.|[^"\\])*")|(?P<q>\'[^\']+\')|(?P<num>\d+(?:\.\d+)?(?:e[+-]?\d+)?)\b|'
                  r'(?P<op><=|>=|!=|==|[-+*/.=<>(),%])|(?P<name>[A-Za-z_][A-Za-z0-9_]*))', re.I)


def _unquote(s: str) -> str:
    return re.sub(r'\\([\\"])', r"\1", s[1:-1])


def tokenize(s: str) -> list:
    out, i = [], 0
    while i < len(s):
        if s[i:].strip() == "":
            break
        m = _TOK.match(s, i)
        if not m:
            raise SyntaxError(f"bad token at {s[i:i + 30]!r}")
        i = m.end()
        k = m.lastgroup
        v = m.group(k)
        if k == "str":
            out.append(("str", _unquote(v)))
        elif k == "q":
            out.append(("field", v[1:-1]))
        elif k == "num":
            out.append(("num", float(v)))
        elif k == "op":
            out.append(("op", v))
        else:
            up = v.upper()
            if up in ("AND", "OR", "NOT", "XOR"):
                out.append(("op", up))
            else:
                out.append(("name", v))
    return out


class P:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self, k=0):
        """The next token's value when it is an operator, a name or a call's parenthesis (a string literal
        never reads as an operator)."""
        x = self.t[self.i + k] if self.i + k < len(self.t) else (None, None)
        return (x[0], None) if x[0] in ("str", "num", "field") else x

    def take(self):
        x = self.t[self.i]
        self.i += 1
        return x

    def expect(self, v):
        x = self.take()
        assert x[1] == v, (x, v, self.t[self.i - 3:self.i + 3])

    def expr(self):
        return self.or_()

    def or_(self):
        a = self.and_()
        while self.peek()[1] in ("OR", "XOR"):
            self.take()
            a = ("or", a, self.and_())
        return a

    def and_(self):
        a = self.not_()
        while self.peek()[1] == "AND":
            self.take()
            a = ("and", a, self.not_())
        return a

    def not_(self):
        if self.peek()[1] == "NOT":
            self.take()
            return ("not", self.not_())
        return self.cmp()

    def cmp(self):
        a = self.add()
        while self.peek()[1] in ("=", "==", "!=", "<", ">", "<=", ">="):
            op = self.take()[1]
            a = ("cmp", op, a, self.add())
        return a

    def add(self):
        a = self.mul()
        while self.peek()[1] in ("+", "-", "."):
            op = self.take()[1]
            a = ("bin", op, a, self.mul())
        return a

    def mul(self):
        a = self.unary()
        while self.peek()[1] in ("*", "/", "%"):
            op = self.take()[1]
            a = ("bin", op, a, self.unary())
        return a

    def unary(self):
        if self.peek()[1] == "-":
            self.take()
            return ("neg", self.unary())
        return self.atom()

    def atom(self):
        k, v = self.take()
        if k == "str":
            return ("lit", v)
        if k == "num":
            return ("lit", v)
        if k == "field":
            return ("field", v)
        if k == "op" and v == "(":
            e = self.expr()
            self.expect(")")
            return e
        if k == "name":
            if self.peek()[1] == "(":
                self.take()
                args = []
                if self.peek()[1] != ")":
                    args.append(self.expr())
                    while self.peek()[1] == ",":
                        self.take()
                        args.append(self.expr())
                self.expect(")")
                return ("call", v.lower(), args)
            return ("field", v)
        raise SyntaxError((k, v))


def parse_expr(s: str):
    p = P(tokenize(s))
    e = p.expr()
    assert p.i == len(p.t), ("trailing", p.t[p.i:])
    return e


def parse_assignments(s: str) -> list:
    """`a=expr, b=expr` -> [(a, tree), ...]."""
    p = P(tokenize(s))
    out = []
    while p.i < len(p.t):
        k, name = p.take()
        assert k in ("name", "field"), (k, name)
        p.expect("=")
        out.append((name, p.expr()))
        if p.peek()[1] == ",":
            p.take()
    return out


# ------------------------------------------------------------------ evaluation

def ev(node, e: dict, ctx: dict):
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "field":
        return e.get(node[1])
    if kind == "neg":
        v = _num(_one(ev(node[1], e, ctx)))
        return None if v is None else -v
    if kind == "not":
        v = ev(node[1], e, ctx)
        return not _truth(v)
    if kind == "and":
        return _truth(ev(node[1], e, ctx)) and _truth(ev(node[2], e, ctx))
    if kind == "or":
        return _truth(ev(node[1], e, ctx)) or _truth(ev(node[2], e, ctx))
    if kind == "cmp":
        a, b = ev(node[2], e, ctx), ev(node[3], e, ctx)
        if node[1] in ("=", "==", "!=") and (isinstance(a, list) or isinstance(b, list)):
            # a multivalue field matches when any value does (where)
            hits = [_cmp(x, y) for x in _mv(a) for y in _mv(b)]
            if not hits:
                return None
            return any(h == 0 for h in hits) if node[1] != "!=" else any(h != 0 for h in hits if h is not None)
        c = _cmp(a, b)
        if c is None:
            return None
        return {"=": c == 0, "==": c == 0, "!=": c != 0, "<": c < 0, ">": c > 0, "<=": c <= 0, ">=": c >= 0}[node[1]]
    if kind == "bin":
        a, b = _one(ev(node[2], e, ctx)), _one(ev(node[3], e, ctx))
        if a is None or b is None:
            return None
        if node[1] == ".":
            return _str(a) + _str(b)
        x, y = _num(a), _num(b)
        if x is None or y is None:
            if node[1] == "+":
                return _str(a) + _str(b)
            return None
        if node[1] == "/" and y == 0:
            return None
        return {"+": x + y, "-": x - y, "*": x * y, "/": x / y if y else None, "%": x % y if y else None}[node[1]]
    if kind == "call":
        return call(node[1], node[2], e, ctx)
    raise ValueError(node)


def _sub(pattern: str, repl: str, s: str) -> str:
    return rx(pattern).sub(re.sub(r"\\(\d)", r"\\\1", repl), s)


def call(f: str, args, e, ctx):
    A = lambda i: ev(args[i], e, ctx)  # noqa: E731
    if f == "if":
        return A(1) if _truth(A(0)) else A(2)
    if f == "case":
        for i in range(0, len(args) - 1, 2):
            if _truth(A(i)):
                return A(i + 1)
        return None
    if f == "coalesce":
        for i in range(len(args)):
            v = A(i)
            if v is not None and v != []:
                return v
        return None
    if f == "null":
        return None
    if f == "true":
        return True
    if f == "false":
        return False
    if f == "isnull":
        v = A(0)
        return v is None or v == []
    if f == "isnotnull":
        v = A(0)
        return not (v is None or v == [])
    if f == "in":
        v = _one(A(0))
        if v is None:
            return None
        return any(_cmp(v, A(i)) == 0 for i in range(1, len(args)))
    if f == "match":
        v = _one(A(0))
        if v is None:
            return None
        return bool(rx(A(1)).search(_str(v)))
    if f == "lower":
        v = A(0)
        return [x.lower() for x in map(_str, v)] if isinstance(v, list) else (None if v is None else _str(v).lower())
    if f == "replace":
        v = A(0)
        if v is None:
            return None
        if isinstance(v, list):
            return [_sub(A(1), A(2), _str(x)) for x in v]
        return _sub(A(1), A(2), _str(v))
    if f == "substr":
        v = _str(_one(A(0)))
        if v is None:
            return None
        start = int(_num(A(1)))
        n = int(_num(A(2))) if len(args) > 2 else None
        s0 = start - 1 if start > 0 else len(v) + start
        return v[s0:s0 + n] if n is not None else v[s0:]
    if f == "tonumber":
        return _num(_one(A(0)))
    if f == "floor":
        v = _num(_one(A(0)))
        return None if v is None else math.floor(v)
    if f == "round":
        v = _num(_one(A(0)))
        if v is None:
            return None
        return round(v, int(_num(A(1))) if len(args) > 1 else 0)
    if f == "max":
        xs = [_num(_one(A(i))) for i in range(len(args))]
        xs = [x for x in xs if x is not None]
        return max(xs) if xs else None
    if f == "nullif":
        a, b = A(0), A(1)
        return None if _cmp(a, b) == 0 else a
    if f == "now":
        return ctx["now"]
    if f == "relative_time":
        t = _num(_one(A(0)))
        return None if t is None else relative_time(t, A(1))
    if f == "strftime":
        t = _num(_one(A(0)))
        if t is None:
            return None
        return datetime.fromtimestamp(t, timezone.utc).strftime(A(1))
    if f == "cidrmatch":
        ip = _str(_one(A(1)))
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(A(0))
        except (ValueError, TypeError):
            return False
    if f == "tostring":
        v = _one(A(0))
        if v is None:
            return None
        n = _num(v)
        return (str(int(n)) if n == int(n) else str(n)) if isinstance(v, (int, float)) and n is not None else _str(v)
    if f == "split":
        v = _str(_one(A(0)))
        if v is None:
            return None
        out = v.split(A(1))
        return out if len(out) > 1 else out[0]
    if f == "md5":
        v = _str(_one(A(0)))
        return None if v is None else hashlib.md5(v.encode()).hexdigest()
    if f == "mvindex":
        v = _mv(A(0))
        i = int(_num(A(1)))
        return v[i] if -len(v) <= i < len(v) else None
    if f == "mvcount":
        v = A(0)
        return None if v is None else len(_mv(v))
    if f == "mvappend":
        out = []
        for i in range(len(args)):
            out += _mv(A(i))
        return None if not out else out if len(out) > 1 else out[0]
    if f == "mvjoin":
        v = _mv(A(0))
        return None if not v else A(1).join(_str(x) for x in v)
    if f == "mvsort":
        v = _mv(A(0))
        return None if not v else sorted(v, key=_str)
    if f == "mvfind":
        p = rx(A(1))
        for i, x in enumerate(_mv(A(0))):
            if p.search(_str(x)):
                return i
        return None
    if f in ("mvfilter", "mvmap"):
        expr = args[0] if f == "mvfilter" else args[1]
        name = _field_of(args[0]) if f == "mvfilter" else args[0][1]
        out = []
        for x in _mv(e.get(name)):
            r = ev(expr, {**e, name: x}, ctx)
            if f == "mvfilter":
                if _truth(r):
                    out.append(x)
            elif r is not None:
                out += _mv(r)
        return None if not out else out if len(out) > 1 else out[0]
    raise NotImplementedError(f)


def _field_of(node):
    if node[0] == "field":
        return node[1]
    for x in node[1:]:
        if isinstance(x, tuple):
            r = _field_of(x)
            if r:
                return r
        if isinstance(x, list):
            for y in x:
                r = _field_of(y)
                if r:
                    return r
    return None


# ------------------------------------------------------------------ search (the first command)

def _search_tokens(s: str) -> list:
    return re.findall(r'\(|\)|[A-Za-z_.]+="(?:\\.|[^"\\])*"|"(?:\\.|[^"\\])*"|[^\s()"]+', s)


def search_filter(s: str, terms_raw):
    """The first command: raw terms, "phrases", field=value, OR / NOT, parentheses, earliest / latest."""
    toks = _search_tokens(s)
    times = {}
    rest = []
    for t in toks:
        m = re.fullmatch(r"(earliest|latest)=(\S+)", t)
        if m:
            times[m.group(1)] = m.group(2)
        else:
            rest.append(t)

    def matcher(e: dict, words: set, text: str) -> bool:
        pos = [0]

        def term(t):
            m = re.fullmatch(r'([A-Za-z_.]+)=(.*)', t)
            if m and not t.startswith('"'):
                want = m.group(2)
                want = _unquote(want) if want.startswith('"') else want
                return any(_str(x).lower() == want.lower() for x in _mv(e.get(m.group(1))))
            if t.startswith('"'):
                ph = re.findall(r"[a-z0-9]+", t.lower())
                return f" {' '.join(ph)} " in f" {text} "
            if t.endswith("*"):
                return any(w.startswith(t[:-1].lower()) for w in words)
            return t.lower() in words

        def or_():
            v = and_()
            while pos[0] < len(rest) and rest[pos[0]] == "OR":
                pos[0] += 1
                v = and_() or v
            return v

        def and_():
            v = True
            while pos[0] < len(rest) and rest[pos[0]] not in (")", "OR"):
                v = atom() and v
            return v

        def atom():
            t = rest[pos[0]]
            pos[0] += 1
            if t == "NOT":
                return not atom()
            if t == "(":
                v = or_()
                pos[0] += 1
                return v
            return term(t)
        return or_()
    return matcher, times


# ------------------------------------------------------------------ commands

def _split_commands(spl: str) -> list[str]:
    spl = re.sub(r"```.*?```", " ", spl, flags=re.S)
    parts, cur, q, depth = [], "", False, 0
    i = 0
    while i < len(spl):
        c = spl[i]
        if c == "\\" and q:
            cur += spl[i:i + 2]
            i += 2
            continue
        if c == '"':
            q = not q
        elif not q and c in "([":
            depth += 1
        elif not q and c in ")]":
            depth -= 1
        if c == "|" and not q and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    parts.append(cur)
    return [" ".join(p.split()) if not '"' in p else p.strip() for p in parts]


def _opts(s: str, names) -> tuple[dict, str]:
    o = {}
    while True:
        m = re.match(r"\s*(" + "|".join(names) + r")=(\S+)\s*", s)
        if not m:
            return o, s
        o[m.group(1)] = m.group(2)
        s = s[m.end():]


def _aggs(s: str) -> tuple[list, list]:
    """`f(x) as y g(eval(...)) as z count by a b` -> ([(fn, arg tree | field | None, name)], [by fields])."""
    by = []
    m = re.search(r"\sby\s+([\w\s.]+)$", s)
    if m:
        by = m.group(1).split()
        s = s[:m.start()]
    out = []
    i = 0
    s = s.strip()
    while i < len(s):
        m = re.match(r"\s*(\w+)", s[i:])
        fn = m.group(1)
        i += m.end()
        arg = None
        if i < len(s) and s[i] == "(":
            depth, j = 0, i
            while True:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                elif s[j] == '"':
                    j += 1
                    while s[j] != '"':
                        j += 2 if s[j] == "\\" else 1
                j += 1
            inner = s[i + 1:j]
            i = j + 1
            if inner.startswith("eval("):
                arg = ("expr", parse_expr(inner[5:-1]))
            else:
                arg = ("field", inner)
        m = re.match(r"\s+as\s+(\w+)", s[i:])
        if m:
            name = m.group(1)
            i += m.end()
        else:
            name = fn if arg is None else f"{fn}({arg[1] if arg[0] == 'field' else 'eval'})"
        out.append((fn, arg, name))
        while i < len(s) and s[i] == " ":
            i += 1
    return out, by


def _vals(arg, e, ctx):
    if arg is None:
        return [1]
    if arg[0] == "field":
        return _mv(e.get(arg[1]))
    return _mv(ev(arg[1], e, ctx))


def _agg(fn, arg, evs, ctx):
    if fn == "count" and arg is None:
        return len(evs)
    xs = [v for e in evs for v in _vals(arg, e, ctx)]
    if fn == "count":
        return len(xs)
    if fn == "dc":
        return len({_str(x) for x in xs})
    if fn == "values":
        u = sorted({_str(x) for x in xs})
        return None if not u else u if len(u) > 1 else u[0]
    if fn == "list":
        return None if not xs else xs if len(xs) > 1 else xs[0]
    if fn in ("sum", "min", "max", "avg"):
        nums = [_num(x) for x in xs]
        if fn in ("min", "max") and (not nums or any(n is None for n in nums)):
            if not xs:
                return None
            ss = [_str(x) for x in xs]
            return min(ss) if fn == "min" else max(ss)
        nums = [n for n in nums if n is not None]
        if not nums:
            return None
        return {"sum": sum(nums), "min": min(nums), "max": max(nums), "avg": sum(nums) / len(nums)}[fn]
    if fn == "last":
        return xs[-1] if xs else None
    if fn == "first":
        return xs[0] if xs else None
    raise NotImplementedError(fn)


def _key(e, by):
    k = []
    for b in by:
        v = e.get(b)
        if v is None or v == []:
            return None
        k.append(_str(_one(v)) if not isinstance(v, list) else tuple(_str(x) for x in v))
    return tuple(k)


_PREFIX: dict = {}


def _per_event(c: str) -> bool:
    """A command whose result for an event depends on that event alone (not on the dispatch time)."""
    name = c.strip().split(" ", 1)[0]
    return name in ("rex", "eval", "where") and "now()" not in c and "relative_time" not in c


def run(spl: str, events: list, now: float, terms_raw=None) -> list[dict]:
    """Rows of the search at dispatch time ``now`` over ``events`` (from event()). The leading per-event
    commands (rex, eval, where without now()) are run once per event and search, and remembered."""
    cmds = _split_commands(spl)
    ctx = {"now": now}
    first = cmds[0]
    k = 1
    while k < len(cmds) and _per_event(cmds[k]):
        k += 1
    memo = _PREFIX.setdefault("|".join(cmds[1:k]), {})
    hits = _PREFIX.setdefault("search " + first, {})
    matcher, times = search_filter(first, terms_raw)
    lo = relative_time(now, times["earliest"]) if "earliest" in times else 0
    hi = now if times.get("latest", "now") == "now" else relative_time(now, times["latest"])
    rows = []
    for e in events:
        if not (lo <= e["_time"] < hi):
            continue
        words = e.get("__words")
        if words is None:
            low = e["_raw"].lower()
            e["__words"] = words = set(re.findall(r"[a-z0-9]+", low))
            e["__text"] = " ".join(re.findall(r"[a-z0-9]+", low))
        key = id(e)
        if key not in hits:
            hits[key] = matcher(e, words, e["__text"])
        if not hits[key]:
            continue
        if key not in memo:
            r = [dict(e)]
            for c in cmds[1:k]:
                name, _, rest = c.strip().partition(" ")
                r = COMMANDS[name](rest.strip(), r, ctx)
            memo[key] = r[0] if r else None
        if memo[key] is not None:
            rows.append(dict(memo[key]))
    rows.sort(key=lambda e: -e["_time"])   # Splunk returns events newest first
    for c in cmds[k:]:
        name, _, rest = c.strip().partition(" ")
        rows = COMMANDS[name](rest.strip(), rows, ctx)
    return [{k: v for k, v in r.items() if not k.startswith("__") and k not in ("_raw",)} for r in rows]


def c_rex(s, rows, ctx):
    o, s = _opts(s, ["field", "max_match"])
    pat = rx(re.sub(r'\\([\\"])', r"\1", s.strip()[1:-1]))
    field = o.get("field", "_raw").strip("'")
    multi = o.get("max_match") == "0"
    for r in rows:
        v = r.get(field)
        if v is None:
            continue
        txt = _str(_one(v))
        if multi:
            ms = list(pat.finditer(txt))
            for g in pat.groupindex:
                vals = [m.group(g) for m in ms if m.group(g) is not None]
                if vals:
                    r[g] = vals if len(vals) > 1 else vals[0]
        else:
            m = pat.search(txt)
            if m:
                for g, v in m.groupdict().items():
                    if v is not None:
                        r[g] = v
    return rows


def c_eval(s, rows, ctx):
    asg = parse_assignments(s)
    for r in rows:
        for name, tree in asg:
            v = ev(tree, r, ctx)
            if v is None or v == []:
                r.pop(name, None)
            else:
                r[name] = v
    return rows


def c_where(s, rows, ctx):
    t = parse_expr(s)
    return [r for r in rows if _truth(ev(t, r, ctx))]


def c_stats(s, rows, ctx):
    aggs, by = _aggs(s)
    groups: dict = {}
    for r in rows:
        k = _key(r, by)
        if k is None:
            continue
        groups.setdefault(k, []).append(r)
    out = []
    for k in sorted(groups):
        row = {b: (list(v) if isinstance(v, tuple) else v) for b, v in zip(by, k)}
        for fn, arg, name in aggs:
            v = _agg(fn, arg, groups[k], ctx)
            if v is not None:
                row[name] = v
        out.append(row)
    if not by and not out:
        out = [{name: _agg(fn, arg, [], ctx) for fn, arg, name in aggs}]
    return out


def c_eventstats(s, rows, ctx):
    aggs, by = _aggs(s)
    groups: dict = {}
    for r in rows:
        k = _key(r, by)
        if k is not None:
            groups.setdefault(k, []).append(r)
    res = {k: {name: _agg(fn, arg, g, ctx) for fn, arg, name in aggs} for k, g in groups.items()}
    for r in rows:
        k = _key(r, by)
        if k is None:
            continue
        for name, v in res[k].items():
            if v is None:
                r.pop(name, None)
            else:
                r[name] = v
    return rows


def c_streamstats(s, rows, ctx):
    o, s = _opts(s, ["current", "time_window", "window", "global", "reset_on_change"])
    aggs, by = _aggs(s)
    cur = o.get("current", "t").lower() not in ("f", "false", "0")
    tw = o.get("time_window")
    tw = float(tw[:-1]) if tw else None
    hist: dict = {}
    out = []
    for r in rows:
        k = _key(r, by)
        if k is None:
            out.append(r)
            continue
        h = hist.setdefault(k, [])
        if tw is not None:
            h[:] = [x for x in h if abs(r["_time"] - x["_time"]) < tw]   # time_window: the last N seconds
        window = h + [r] if cur else list(h)
        vals = {name: _agg(fn, arg, window, ctx) for fn, arg, name in aggs}
        h.append(dict(r))
        for name, v in vals.items():
            if v is None:
                r.pop(name, None)
            else:
                r[name] = v
        out.append(r)
    return out


def c_sort(s, rows, ctx):
    parts = s.split()
    if parts and parts[0].isdigit():
        parts = parts[1:]
    for f in reversed(parts):
        desc = f.startswith("-")
        f = f.lstrip("+-")
        rows = sorted(rows, key=lambda r: (_num(_one(r.get(f))) is None, _num(_one(r.get(f))) or 0,
                                           _str(_one(r.get(f))) or ""), reverse=desc)
    return rows


def c_table(s, rows, ctx):
    fs = s.replace(",", " ").split()
    return [{f: r[f] for f in fs if f in r} for r in rows]


def c_convert(s, rows, ctx):
    for f in re.findall(r"ctime\((\w+)\)", s):
        for r in rows:
            v = _num(_one(r.get(f)))
            if v is not None:
                r[f] = datetime.fromtimestamp(v, timezone.utc).strftime("%m/%d/%Y %H:%M:%S")
    return rows


def c_fields(s, rows, ctx):
    fs = s.replace(",", " ").split()
    if fs and fs[0] == "-":
        return [{k: v for k, v in r.items() if k not in fs[1:]} for r in rows]
    return [{k: v for k, v in r.items() if k in fs or k.startswith("_")} for r in rows]


# iplocation: address -> country (tests set it); others get Splunk's empty Country
GEO: dict = {}


def c_iplocation(s, rows, ctx):
    field = s.split()[-1]
    for r in rows:
        r["Country"] = GEO.get(_str(_one(r.get(field))), "")
    return rows


COMMANDS = {"iplocation": c_iplocation, "rex": c_rex, "eval": c_eval, "where": c_where, "stats": c_stats, "eventstats": c_eventstats,
            "streamstats": c_streamstats, "sort": c_sort, "table": c_table, "convert": c_convert,
            "fields": c_fields}
