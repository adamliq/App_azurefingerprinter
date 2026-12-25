// Chart options of the Threat IPs tab and the IP time lapse (charts.jsx draws them).
import * as echarts from "echarts/core";
import { LineChart } from "echarts/charts";
import { MarkAreaComponent } from "echarts/components";
import { themeVars } from "./charts.jsx";
import { bucketText } from "../app/ips.js";

echarts.use([LineChart, MarkAreaComponent]);

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const axis = (t) => ({
  axisLine: { lineStyle: { color: t.axis } }, axisTick: { lineStyle: { color: t.axis } },
  axisLabel: { color: t.text2, fontSize: 11 }, splitLine: { lineStyle: { color: t.grid } }, nameTextStyle: { color: t.text2, fontSize: 11 },
});
const tip = (t) => ({ backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1, textStyle: { color: t.text, fontSize: 12 }, confine: true });
const hhmm = (ts, unit) => { const s = new Date(ts * 1000).toISOString(); return unit === "day" ? s.slice(5, 10) : s.slice(11, 16); };

/** One window series (per hour or day) as bars, with the two compared ranges shaded. */
export function ipSeriesOption({ block, key, name, color }) {
  const t = themeVars();
  const sec = block.unit === "day" ? 86400 : 3600;
  const values = block.series[key] || [];
  const times = values.map((_, i) => block.t0 + i * sec);
  const [[a0, a1], [b0, b1]] = block.compare.ranges;
  const idx = (ts) => Math.max(0, Math.min(values.length - 1, Math.floor((ts - block.t0) / sec)));
  const area = (x, y, label) => [{ xAxis: idx(x), name: label }, { xAxis: idx(y) }];
  return {
    animation: false,
    grid: { left: 36, right: 8, top: 22, bottom: 26 },
    tooltip: { ...tip(t), trigger: "axis", axisPointer: { type: "shadow" }, formatter: (ps) => {
      const p = ps[0];
      const prev = p.dataIndex ? values[p.dataIndex - 1] : null;
      const d = prev === null ? "" : ` <span style="color:${t.text2}">(${p.value - prev >= 0 ? "+" : ""}${p.value - prev} on the previous ${block.unit})</span>`;
      return `${esc(bucketText(times[p.dataIndex], sec))}<br/><b>${p.value}</b> ${esc(name)}${d}`;
    } },
    xAxis: { type: "category", data: times.map((x) => hhmm(x, block.unit)), ...axis(t), splitLine: { show: false } },
    yAxis: { type: "value", minInterval: 1, ...axis(t) },
    series: [{ type: "bar", name, data: values, barMaxWidth: 14, itemStyle: { color, borderRadius: [2, 2, 0, 0] },
      markArea: { silent: true, itemStyle: { color: t.dark ? "rgba(255,255,255,0.04)" : "rgba(0,0,0,0.035)" },
        label: { color: t.text2, fontSize: 10, position: "insideTop" },
        data: [area(a0, a1, block.compare.labels[0]), area(b0, b1, block.compare.labels[1])] } }],
  };
}

/**
 * The time lapse of one IP: sign-ins by outcome (stacked bars), the blocked ones as a dashed line,
 * sessions active (line, right axis) and anomalous sessions started (diamonds), and the cursor's
 * bucket marked. `mode` "highlight" shows every bucket and marks the cursor; "build" shows the
 * buckets up to the cursor only.
 */
export function ipTimelapseOption({ binned, cursor, mode = "highlight" }) {
  const t = themeVars();
  const rows = binned.rows;
  const upto = (v, i) => (mode === "build" && i > cursor ? null : v);
  const col = (k) => rows.map((o, i) => upto(o[k], i));
  const labels = rows.map((o) => {
    const s = new Date(o.t * 1000).toISOString();
    return binned.step >= 86400 ? s.slice(5, 10) : s.slice(5, 10) === new Date(rows[0].t * 1000).toISOString().slice(5, 10) ? s.slice(11, 16) : `${s.slice(5, 10)} ${s.slice(11, 16)}`;
  });
  const bar = (name, key, color) => ({ name, type: "bar", stack: "o", data: col(key), barMaxWidth: 18, itemStyle: { color } });
  return {
    animation: false,
    legend: { top: 0, left: 0, data: ["Succeeded", "Interrupted", "Failed", "Blocked", "Sessions active", "Anomalous session started"], textStyle: { color: t.text2, fontSize: 11 }, itemWidth: 12, itemHeight: 8 },
    grid: { left: 36, right: 30, top: 34, bottom: 28 },
    tooltip: { ...tip(t), trigger: "axis", axisPointer: { type: "shadow" }, formatter: (ps) => {
      const o = rows[ps[0].dataIndex];
      const lines = ps.filter((p) => p.value !== null && p.value !== undefined && p.value !== 0).map((p) => `${p.marker}${esc(p.seriesName)} <b>${p.value}</b>`);
      return `${esc(bucketText(o.t, binned.step))}<br/>${lines.join("<br/>") || `<span style="color:${t.text2}">no activity</span>`}`;
    } },
    xAxis: { type: "category", data: labels, ...axis(t), splitLine: { show: false } },
    yAxis: [{ type: "value", minInterval: 1, ...axis(t) },
            { type: "value", minInterval: 1, ...axis(t), splitLine: { show: false } }],
    series: [
      bar("Succeeded", "succeeded", t.good),
      bar("Interrupted", "interrupted", t.warning),
      bar("Failed", "failed", t.serious),
      { name: "Blocked", type: "scatter", data: col("blocked").map((v) => (v ? v : null)), symbol: "triangle", symbolSize: 10, itemStyle: { color: t.critical, borderColor: t.surface, borderWidth: 1 } },
      { name: "Sessions active", type: "line", yAxisIndex: 1, data: col("sessions_active"), symbol: "none", step: "middle", lineStyle: { color: t.s1, width: 1.5 }, itemStyle: { color: t.s1 } },
      { name: "Anomalous session started", type: "scatter", yAxisIndex: 1, symbol: "diamond", symbolSize: 11,
        data: rows.map((o, i) => (o.anomalous_started && upto(1, i) !== null ? o.sessions_active || 1 : null)),
        itemStyle: { color: t.s2, borderColor: t.surface, borderWidth: 1 } },
      { name: "cursor", type: "bar", data: [], silent: true, tooltip: { show: false },
        markArea: { silent: true, itemStyle: { color: t.dark ? "rgba(81,156,237,0.22)" : "rgba(37,125,224,0.16)" }, data: [[{ xAxis: cursor }, { xAxis: cursor }]] },
        markLine: { silent: true, symbol: "none", label: { show: false }, lineStyle: { color: t.text, width: 1.5, type: "solid" }, data: [{ xAxis: cursor }] } },
    ],
  };
}
