// node --test: the Threat IPs model (src/app/ips.js): filters, deltas, time-lapse re-binning and CSV.
import { test } from "node:test";
import assert from "node:assert/strict";
import { allowedSteps, bucketSummary, csvCell, delta, filterIpRows, ipRowsCsv, rebin, stepLabel, timelineCsv } from "../src/app/ips.js";

const COLS = ["i", "sign_ins", "succeeded", "failed", "interrupted", "blocked", "err_password", "err_mfa", "err_ca",
  "err_lockout", "err_unknown_account", "err_unknown_app", "err_other", "sessions_started", "sessions_active", "anomalous_started", "max_risk"];
const row = (ip, o = {}) => ({ ip, net: "", asns: [13335], hosting: [], locations: [["Sydney, AU", 1]], identity_list: [["Jane", "jane@contoso.com", "user", 1]],
  attack_types: [], aggressiveness: "focused", baseline: "returning", threat_verdict: "benign", anomalous_sessions: 0, blocked: 0, success_after_block: 0,
  sign_ins: 1, first: 1797253467, last: 1797253467, ...o });
const rows = [
  row("192.0.2.140", { threat_verdict: "likely_malicious", anomalous_sessions: 7, baseline: "new", aggressiveness: "spray",
    attack_types: [["T1110.003 Brute Force: Password Spraying", 3]] }),
  row("203.0.113.45", { anomalous_sessions: 2, aggressiveness: "shared" }),
  row("198.51.100.7", { blocked: 2, success_after_block: 1, baseline: "new_in_known_net", threat_verdict: "suspicious" }),
];

test("Threat IPs: filters by anomalous, new, blocked, success after a block, verdict and text", () => {
  const ips = (f) => filterIpRows(rows, f).map((r) => r.ip);
  assert.deepEqual(ips({}), ["192.0.2.140", "203.0.113.45", "198.51.100.7"]);
  assert.deepEqual(ips({ filter: "anomalous" }), ["192.0.2.140", "203.0.113.45"]);
  assert.deepEqual(ips({ filter: "new" }), ["192.0.2.140", "198.51.100.7"]);
  assert.deepEqual(ips({ filter: "blocked" }), ["198.51.100.7"]);
  assert.deepEqual(ips({ filter: "after_block" }), ["198.51.100.7"]);
  assert.deepEqual(ips({ verdict: "likely_malicious" }), ["192.0.2.140"]);
  assert.deepEqual(ips({ q: "t1110" }), ["192.0.2.140"]);
  assert.deepEqual(ips({ q: "JANE@" }).length, 3);
  assert.deepEqual(ips({ q: "as13335" }).length, 3);
  assert.deepEqual(ips({ q: "spray", filter: "new" }), ["192.0.2.140"]);
});

test("Threat IPs: deltas carry a direction and a percentage", () => {
  assert.deepEqual(delta(10, 15), { diff: 5, pct: 50, dir: "up" });
  assert.deepEqual(delta(4, 1), { diff: -3, pct: -75, dir: "down" });
  assert.deepEqual(delta(0, 3), { diff: 3, pct: null, dir: "up" });
  assert.equal(delta(2, 2).dir, "flat");
});

// a time lapse of 1-minute buckets over 30 minutes: two active buckets and a session spanning them
const tl = { step: 60, t0: 1797253440, nb: 30, rows: [
  [0, 5, 3, 2, 0, 1, 2, 0, 0, 0, 0, 0, 0, 1, 1, 1, 9],
  [4, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
  [29, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 3],
] };

test("time lapse: re-binning sums counts, keeps the peak of active sessions and the maximum risk", () => {
  const one = rebin(tl, COLS, 60);
  assert.equal(one.nb, 30);
  assert.equal(one.active, 3);
  assert.equal(one.rows[0].sign_ins, 5);
  assert.equal(one.rows[1].sign_ins, 0);
  const five = rebin(tl, COLS, 300);
  assert.equal(five.step, 300);
  assert.equal(five.rows.reduce((a, o) => a + o.sign_ins, 0), 8);
  // 1797253440 is 4 minutes into a 5-minute bucket: minute 0 and 4 fall in different 5-minute buckets
  assert.equal(five.t0, Math.floor(1797253440 / 300) * 300);
  const all = rebin(tl, COLS, 1800);
  assert.equal(all.rows.reduce((a, o) => a + o.failed, 0), 2);
  assert.equal(Math.max(...all.rows.map((o) => o.max_risk)), 9);
  assert.ok(all.rows.every((o) => o.sessions_active <= 1)); // the peak, not a sum
  assert.equal(rebin(tl, COLS, 7).step, 60); // not a multiple: its own step
  assert.deepEqual(allowedSteps(tl), [60, 300, 900]);
  assert.equal(stepLabel(900), "15 min");
  assert.equal(stepLabel(86400), "1 day");
  assert.match(bucketSummary(one.rows[0], 60), /^2026-12-14 \d\d:\d\d–\d\d:\d\d UTC: 5 sign-ins \(3 succeeded, 2 failed, 1 blocked\), 1 session active, 1 anomalous session started \(risk 9\)$/);
});

test("time lapse CSV: every bucket and column, formula cells made inert", () => {
  const csv = timelineCsv(rebin(tl, COLS, 60)).split("\n");
  assert.equal(csv.length, 31);
  assert.equal(csv[0], `bucket_start_utc,bucket_seconds,${COLS.slice(1).join(",")}`);
  assert.match(csv[1], /^2026-12-1\dT\d\d:\d\d:00\.000Z,60,5,3,2,0,1,2,/);
  assert.equal(csvCell("=HYPERLINK(1)"), "\"'=HYPERLINK(1)\"");
  assert.equal(csvCell("a,b"), "\"a,b\"");
  assert.equal(csvCell(-3), "\"'-3\"");
  const ipcsv = ipRowsCsv(rows.map((r) => ({ ...r, threat_risk: 1, verdict: "benign", risk_score: 0, successes: 1, failures: 0, interrupts: 0, identities: 1,
    account_names_tried: 0, sessions: 1, active_days: 1, time_to_detect: null, time_to_block: null }))).split("\n");
  assert.equal(ipcsv.length, 4);
  assert.ok(ipcsv[1].startsWith("192.0.2.140,likely_malicious,1,"));
  assert.ok(ipcsv[1].includes("T1110.003 Brute Force: Password Spraying"));
});
