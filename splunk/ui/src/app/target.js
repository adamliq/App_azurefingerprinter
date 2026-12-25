// The IP scan's target grammar (entraprint/target.py, ported: same items, same codes, same
// normalised CIDR texts) and the SPL built from it. Pure: no DOM, so node --test runs it.
//
//   splitItems(text)                      "a, b c" -> ["a", "b", "c"]
//   parseTargets(items, minPrefix)        {cidrs, query, errors: [{item, code}]}
//   parseCidr(text, minPrefix)            {net, error}: one address or range
//   normIp(text)                          an address as Python's str(ip_address) writes it, or null
//   inCidr(net, ip)                       is the address inside the parsed range?
//   prefilterTerms(cidrs)                 the raw-term prefilter of the scan's SPL (see ipScanTargetsSpl)
//
// Only the normalised CIDR texts reach a search, never the text as typed.

export const MAX_TARGETS = 16;
export const MAX_ITEM = 49;
export const MIN_PREFIX = { 4: 16, 6: 48 };
export const SEARCH_MIN_PREFIX = { 4: 8, 6: 32 };
export const MESSAGES = {
  empty: "no address given",
  too_long: "longer than 49 characters",
  chars: "not an IPv4 or IPv6 address or CIDR range (no names, ports or zones)",
  address: "not an IPv4 or IPv6 address or CIDR range",
  prefix: "the prefix must be /0-/32 (IPv4) or /0-/128 (IPv6), with one '/'",
  too_broad: "too broad: a range must be /16 or narrower (IPv4) or /48 or narrower (IPv6)",
  too_many: `more than ${MAX_TARGETS} addresses or ranges`,
  mapped: "an IPv4-mapped IPv6 address (::ffff:a.b.c.d): give the IPv4 address itself",
};
const BITS = { 4: 32, 6: 128 };
const WS = " \t\n\r\f\v";
const HEX4 = /^[0-9A-Fa-f]{1,4}$/;
const DEC3 = /^[0-9]{1,3}$/;

export function splitItems(text) {
  if (Array.isArray(text)) return text.flatMap(splitItems);
  return String(text ?? "").split(/[ \t\n\r\f\v,]+/).filter(Boolean);
}

const trim = (s) => {
  let a = 0, z = s.length;
  while (a < z && WS.includes(s[a])) a++;
  while (z > a && WS.includes(s[z - 1])) z--;
  return s.slice(a, z);
};

function v4Parts(s) {
  const p = s.split(".");
  if (p.length !== 4) return null;
  for (const x of p) if (!DEC3.test(x) || (x.length > 1 && x[0] === "0") || Number(x) > 255) return null;
  return p.map(Number);
}

/** IPv6 text (no dotted quad) -> 8 numbers, or null */
function v6Groups(s) {
  if (s.includes(".")) return null;
  const ok = (gs) => gs.every((g) => HEX4.test(g));
  if (s.includes("::")) {
    const at = s.indexOf("::");
    const head = s.slice(0, at), tail = s.slice(at + 2);
    if (tail.includes("::")) return null;
    const hs = head ? head.split(":") : [], ts = tail ? tail.split(":") : [];
    if (!ok(hs) || !ok(ts) || hs.length + ts.length > 7) return null;
    return [...hs, ...new Array(8 - hs.length - ts.length).fill("0"), ...ts].map((g) => parseInt(g, 16));
  }
  const gs = s.split(":");
  return gs.length === 8 && ok(gs) ? gs.map((g) => parseInt(g, 16)) : null;
}

function mappedDotted(s) {
  const at = s.lastIndexOf(":");
  if (at <= 0) return false;
  const q = v4Parts(s.slice(at + 1));
  if (!q) return false;
  const g = v6Groups(`${s.slice(0, at)}:${(q[0] * 256 + q[1]).toString(16)}:${(q[2] * 256 + q[3]).toString(16)}`);
  return !!g && isMapped(g);
}
const isMapped = (g) => g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;

const toBig = (version, parts) => (version === 4 ? parts.reduce((a, x) => (a << 8n) | BigInt(x), 0n) : parts.reduce((a, x) => (a << 16n) | BigInt(x), 0n));

function groupsOf(v) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(Number((v >> BigInt(16 * i)) & 0xffffn));
  return g;
}

function fromBig(version, v) {
  if (version === 4) return [24n, 16n, 8n, 0n].map((s) => String((v >> s) & 255n)).join(".");
  const g = groupsOf(v);
  if (isMapped(g)) return `::ffff:${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`; // as Python 3.13
  // RFC 5952: the longest run of two or more zero groups becomes "::" (the first one on a tie)
  let best = -1, bestLen = 1;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) { best = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (best < 0) return hex.join(":");
  return `${hex.slice(0, best).join(":")}::${hex.slice(best + bestLen).join(":")}`;
}

/** One trimmed item -> {net: {version, prefix, value (BigInt network), text}} or {error: code} */
export function parseCidr(item, minPrefix = MIN_PREFIX) {
  if ([...item].length > MAX_ITEM) return { error: "too_long" };
  if (!/^[0-9A-Fa-f.:/]*$/.test(item)) return { error: "chars" };
  if (item.split("/").length > 2) return { error: "prefix" };
  const [addr, pre] = item.split("/");
  const version = addr.includes(":") ? 6 : 4;
  let plen = BITS[version];
  if (pre !== undefined) {
    if (!DEC3.test(pre) || Number(pre) > BITS[version]) return { error: "prefix" };
    plen = Number(pre);
  }
  const parts = version === 6 ? v6Groups(addr) : v4Parts(addr);
  if (!parts) return { error: version === 6 && mappedDotted(addr) ? "mapped" : "address" };
  const bits = BigInt(BITS[version]);
  const mask = plen === 0 ? 0n : ((1n << BigInt(plen)) - 1n) << (bits - BigInt(plen));
  const value = toBig(version, parts) & mask;
  if (version === 6 && isMapped(groupsOf(value))) return { error: "mapped" };
  if (plen < minPrefix[version]) return { error: "too_broad" };
  return { net: { version, prefix: plen, value, text: `${fromBig(version, value)}/${plen}` } };
}

/** {cidrs, query, errors}, as target.parse_targets */
export function parseTargets(items, minPrefix = MIN_PREFIX) {
  const query = [], errors = [], nets = new Map();
  for (const raw of items) {
    const item = trim(String(raw));
    if (!item) continue;
    query.push(item);
    const { net, error } = parseCidr(item, minPrefix);
    if (error) { errors.push({ item, code: error }); continue; }
    if (nets.has(net.text)) continue;
    if (nets.size >= MAX_TARGETS) {
      if (!errors.some((e) => e.code === "too_many")) errors.push({ item, code: "too_many" });
      continue;
    }
    nets.set(net.text, net);
  }
  if (!query.length) errors.push({ item: "", code: "empty" });
  const cidrs = [...nets.values()].sort((a, b) => a.version - b.version || (a.value < b.value ? -1 : a.value > b.value ? 1 : 0) || a.prefix - b.prefix).map((n) => n.text);
  return { cidrs, query, errors };
}

/** the errors as one line, as TargetError's message */
export const errorText = (errors) => errors.map((e) => (!e.item ? MESSAGES[e.code] : e.code === "address" || e.code === "chars" ? `"${e.item}" is ${MESSAGES[e.code]}` : `"${e.item}": ${MESSAGES[e.code]}`)).join("; ");

/** a CIDR without its /32 or /128 (as Target.label writes it) */
export const shortCidr = (c) => (c.endsWith("/32") && !c.includes(":") ? c.slice(0, -3) : c.endsWith("/128") ? c.slice(0, -4) : c);

/** the address as Python's str(ip_address) writes it (zone dropped), or null */
export function normIp(text) {
  const s = String(text ?? "").trim().split("%")[0];
  const version = s.includes(":") ? 6 : 4;
  const parts = version === 6 ? v6Groups(s) : v4Parts(s);
  if (!parts) {
    if (version === 6 && /\.\d+$/.test(s)) { // an embedded dotted quad in a log: convert it
      const at = s.lastIndexOf(":");
      const q = v4Parts(s.slice(at + 1));
      const g = q && v6Groups(`${s.slice(0, at)}:${(q[0] * 256 + q[1]).toString(16)}:${(q[2] * 256 + q[3]).toString(16)}`);
      return g ? fromBig(6, toBig(6, g)) : null;
    }
    return null;
  }
  return fromBig(version, toBig(version, parts));
}

/** an address (as a log writes it) -> {version, value}, or null (an IPv4-mapped IPv6 address never
 * matches: entraprint keys an IPv4 client by its IPv4 text) */
function ipValue(text) {
  const n = normIp(text);
  if (n === null || (n.startsWith("::ffff:") && n.includes("."))) return null;
  const version = n.includes(":") ? 6 : 4;
  return { version, value: toBig(version, version === 6 ? v6Groups(n) : v4Parts(n)) };
}

/** is the address (as a log writes it) inside the parsed range net? */
export function inCidr(net, ip) {
  const a = ipValue(ip);
  if (!a || a.version !== net.version) return false;
  const bits = BigInt(BITS[net.version]);
  const mask = net.prefix === 0 ? 0n : ((1n << BigInt(net.prefix)) - 1n) << (bits - BigInt(net.prefix));
  return (a.value & mask) === net.value;
}

/** the enclosing /24 (IPv4) or /64 (IPv6) of an address, parsed, or null */
export function neighbourhood(ip) {
  const n = normIp(ip);
  if (!n) return null;
  return parseCidr(`${n}/${n.includes(":") ? 64 : 24}`, { 4: 0, 6: 0 }).net || null;
}

const SAFE_CIDR = /^(?:[0-9.]+\/\d{1,2}|[0-9a-f:]+\/\d{1,3})$/;
function checkCidrs(cidrs) {
  for (const c of cidrs) if (!SAFE_CIDR.test(c)) throw new Error(`not a normalised CIDR: ${c}`);
}

/**
 * The raw-term prefilter: for each range, the term that every event of an address in it holds
 * (a superset; the exact cidrmatch follows). IPv4 /32 and IPv6 /128: the quoted address, as the
 * single-IP scan always searched; IPv4 /24-/31: TERM(a.b.c.*); /17-/23: one TERM(a.b.c.*) per /24
 * of the range (2 to 128, so a /23 reads two /24s, not a /16), or TERM(a.b.*) once the scan's
 * terms would pass PER_24_MAX; /16: TERM(a.b.*); /8-/15: TERM(a.*) (the search box only). An IPv6 range has no term (one address has many spellings and
 * ":" is a minor breaker): {terms, complete: false}, and the caller cannot prefilter on raw terms.
 */
const PER_24_MAX = 256; // raw terms a scan's prefilter lists before falling back to a /16 term

export function prefilterTerms(cidrs) {
  checkCidrs(cidrs);
  const terms = [];
  let complete = true;
  for (const c of cidrs) {
    const [addr, p] = c.split("/");
    const plen = Number(p);
    let t = null;
    if (addr.includes(":")) {
      if (plen === 128) t = `"${addr}"`;
      else complete = false;
    } else if (plen === 32) t = `"${addr}"`;
    else {
      const o = addr.split(".");
      if (plen > 16 && plen < 24 && terms.length + 2 ** (24 - plen) <= PER_24_MAX) {
        const third = Number(o[2]);
        for (let i = 0; i < 2 ** (24 - plen); i++) {
          const x = `TERM(${o[0]}.${o[1]}.${third + i}.*)`;
          if (!terms.includes(x)) terms.push(x);
        }
        continue;
      }
      t = `TERM(${o.slice(0, plen >= 24 ? 3 : plen >= 16 ? 2 : 1).join(".")}.*)`;
    }
    if (t && !terms.includes(t)) terms.push(t);
  }
  // an IPv4 address inside a range already prefiltered needs no term of its own
  const prefixes = terms.filter((t) => t.startsWith("TERM(")).map((t) => t.slice(5, -2));
  return { terms: terms.filter((t) => !(t.startsWith('"') && !t.includes(":") && prefixes.some((p) => t.slice(1).startsWith(p)))), complete };
}

/** where-clause text: the address field inside one of the ranges */
export function cidrWhere(cidrs, field = "ip") {
  checkCidrs(cidrs);
  return cidrs.map((c) => `cidrmatch("${c}", ${field})`).join(" OR ");
}
