// Export and import on the Data tab, and the read-only banner of an imported report (every tab).
// The file formats are src/app/transfer.js; the engine calls are EngineClient m_exportRun,
// m_importReport, m_leaveImport, m_exportBaseline, m_exportConfig, m_previewConfig, m_applyConfig.
import { useContext, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, DataTable } from "../components.jsx";
import { fmtNum, fmtWhen, fmtBytes, download } from "../format.js";
import { MAX_BYTES, kindOf, parseJson } from "../../app/transfer.js";

/** "Imported report (read-only): <file>, analysed <date>, baseline <name>" with the button to leave it */
export function ImportBanner() {
  const { status, runOp, toast } = useContext(Ctx);
  const im = status?.imported;
  if (!im) return null;
  return (
    <div class="fp-import-banner" role="status" data-testid="import-banner">
      <span><b>Imported report (read-only):</b> <span class="fp-mono">{im.file}</span>, analysed {fmtWhen(im.at)}, baseline <b>{im.baseline}</b>
        <span class="fp-muted">{im.exported_by === "cli" ? " · written by the entraprint CLI" : ""}{im.engine ? ` · entraprint ${im.engine}` : ""}. Searching, building, analysing and saving thresholds are off until you leave it.</span></span>
      <button class="fp-btn sm" type="button" onClick={() => runOp("leaveImport").then(() => toast("Left the imported report")).catch(() => {})}>Leave imported report</button>
    </div>
  );
}

const show = (v) => (v === undefined ? "–" : typeof v === "string" ? v : JSON.stringify(v));
const ACTION = { apply: "Apply", same: "Same", skip: "Not applied" };

function ConfigDiff({ preview, onApply, onClose }) {
  const [showSame, setShowSame] = useState(false);
  const changed = preview.rows.filter((r) => r.action !== "same");
  const rows = showSame ? preview.rows : changed;
  const n = preview.rows.filter((r) => r.action === "apply").length;
  return (
    <div class="fp-config-diff" data-testid="config-diff">
      <h3>Config file <span class="fp-mono fp-asis">{preview.file}</span>{preview.baseline ? <> (exported from baseline <b class="fp-asis">{preview.baseline}</b>{preview.engine ? `, entraprint ${preview.engine}` : ""})</> : null}</h3>
      <p class="fp-small fp-muted" style={{ margin: "0 0 6px" }}>
        {fmtNum(changed.length)} keys differ from what is in use, {fmtNum(preview.rows.length - changed.length)} are the same. Only the two thresholds (saved in the baseline, admin_all_objects) and the page's time ranges are applied; everything else is listed with the reason.
      </p>
      <DataTable rowKey={(r) => `${r.scope}:${r.key}`} maxHeight={320} rows={rows} columns={[
        { key: "key", label: "Setting", render: (r) => <span class="fp-mono" title={r.scope === "page" ? "page preference" : "baseline configuration"}>{r.scope === "page" ? "page." : ""}{r.key}</span> },
        { key: "current", label: "In use", sort: (r) => show(r.current), render: (r) => <span class="fp-mono">{show(r.current)}</span> },
        { key: "imported", label: "In the file", sort: (r) => show(r.imported), render: (r) => <span class="fp-mono">{show(r.imported)}</span> },
        { key: "action", label: "Action", render: (r) => <span data-action={r.action}><b class={r.action === "apply" ? "fp-good" : r.action === "skip" ? "" : "fp-muted"}>{ACTION[r.action]}</b>{r.reason ? <span class="fp-small fp-muted"> · {r.reason}</span> : null}</span> },
      ]} />
      <div class="fp-row" style={{ marginTop: "8px" }}>
        <button class="fp-btn primary" type="button" disabled={!n} onClick={onApply} title="Thresholds need admin_all_objects">Apply {fmtNum(n)} {n === 1 ? "setting" : "settings"}</button>
        <label class="fp-check"><input type="checkbox" checked={showSame} onChange={(e) => setShowSame(e.target.checked)} /> show the settings that are the same</label>
        <button class="fp-btn sm" type="button" onClick={onClose}>Close</button>
      </div>
    </div>
  );
}

/** The Data tab's Export and import card. */
export function ExportImportCard() {
  const { engine, status, run, runOp, toast, setTab } = useContext(Ctx);
  const [over, setOver] = useState(false);
  const [preview, setPreview] = useState(null);
  const input = useRef(null);
  const b = status.baseline;
  const im = status.imported;

  const save = (name, args) => runOp(name, args, { refreshAfter: false }).then((r) => { download(r.name, r.text, r.mime); toast(`Saved ${r.name}`); }).catch(() => {});

  const openFile = async (f) => {
    if (!f) return;
    if (f.size > MAX_BYTES) { toast(`${f.name}: ${fmtBytes(f.size)}; the limit is ${fmtBytes(MAX_BYTES)}`, "error"); return; }
    let text;
    try { text = await f.text(); } catch (e) { toast(`${f.name}: could not be read (${e.message})`, "error"); return; }
    let kind;
    try { kind = kindOf(parseJson(text, f.name)); } catch (e) { toast(e.message, "error"); return; }
    if (kind === "config") {
      const p = await runOp("previewConfig", { text, name: f.name, size: f.size }, { refreshAfter: false }).catch(() => null);
      if (p) setPreview(p);
    } else if (kind === "baseline") {
      toast(`${f.name}: a baseline JSON is for reading and audit; it is not imported. A baseline is a directory on the search head (entraprint baseline --state DIR).`, "warn");
    } else {
      // a run, or anything else: the validator names what is wrong
      const r = await runOp("importReport", { text, name: f.name, size: f.size }).catch(() => null);
      if (r) { toast(`Opened ${f.name} read-only: ${fmtNum(r.summary.sessions)} sessions, ${fmtNum(r.summary.anomalies)} anomalies`); setTab("overview"); }
    }
  };
  const apply = async () => {
    const r = await runOp("applyConfig", { rows: preview.rows }).catch(() => null);
    if (!r) return;
    if (r.failed?.length) toast(`Nothing applied. ${r.failed.map((f) => `${f.key}: ${f.reason}`).join("; ")}`, "error");
    else { toast(`Applied ${r.applied.join(", ")}`); setPreview(null); }
  };

  return (
    <Card title="Export and import" sub="Save the open run, the baseline or the configuration as files. Drop an exported Report JSON here to reopen it read-only (from this page, another Splunk or the CLI's detect --ui-report), or a config JSON to compare it and apply what is safe.">
      <div class="fp-grid cols-2" data-testid="export-card">
        <div>
          <h3>Export</h3>
          <div class="fp-row fp-export-row" data-testid="export-run">
            <span class="fp-small">{run ? <>The open run{im ? " (imported)" : ""}: <b>{fmtNum(run.summary.sessions)}</b> sessions, <b>{fmtNum(run.summary.anomalies)}</b> anomalies, analysed {fmtWhen(run.at)}</> : <span class="fp-muted">No run open: analyse a window or import a report.</span>}</span>
            <span class="fp-row">
              <button class="fp-btn sm" type="button" disabled={!run} title="Everything the page holds for the run (versioned); it opens again here, read-only" onClick={() => save("exportRun", { format: "json" })}>Report JSON</button>
              <button class="fp-btn sm" type="button" disabled={!run} title="One session per line" onClick={() => save("exportRun", { format: "jsonl" })}>Results JSONL</button>
              <button class="fp-btn sm" type="button" disabled={!run} title="One row per session: start, identity, kind, types, verdict, risk, NN score, signals, IPs" onClick={() => save("exportRun", { format: "csv" })}>CSV</button>
            </span>
          </div>
          <div class="fp-row fp-export-row" data-testid="export-baseline">
            <span class="fp-small">Baseline <b class="fp-mono">{b.name}</b>: {b.sessions ? `${fmtNum(b.sessions)} sessions, its statistics and session list (entraprintstate action=info, action=sessions)` : <span class="fp-muted">none yet</span>}</span>
            <button class="fp-btn sm" type="button" disabled={!b.sessions} onClick={() => save("exportBaseline")}>Baseline JSON</button>
          </div>
          <div class="fp-row fp-export-row" data-testid="export-config">
            <span class="fp-small">Configuration: the baseline's settings and thresholds{status.cfg ? ` (outlier ${status.cfg.outlier_threshold}, cluster ${status.cfg.cluster_threshold})` : ""}, and this page's preferences</span>
            <button class="fp-btn sm" type="button" onClick={() => save("exportConfig")}>Config JSON</button>
          </div>
        </div>
        <div>
          <h3>Import</h3>
          <div class={`fp-drop ${over ? "over" : ""}`} data-testid="import-drop" role="button" tabIndex={0}
            onClick={() => input.current?.click()} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.current?.click(); } }}
            onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
            onDrop={(e) => { e.preventDefault(); setOver(false); openFile(e.dataTransfer?.files?.[0]); }}>
            Drop a Report JSON or a config JSON here, or <span class="fp-link">choose a file</span>
            <input ref={input} type="file" accept=".json,application/json" hidden data-testid="import-file"
              onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; openFile(f); }} />
          </div>
          <p class="fp-small fp-muted" style={{ margin: "6px 0 0" }}>
            A report opens as the run on every tab, read-only, with a banner to leave it; the run open now comes back when you do. Checked before it opens: format entraprint-run, version 1 or older, at most {fmtBytes(MAX_BYTES)}.
          </p>
        </div>
      </div>
      {preview && <ConfigDiff preview={preview} onApply={apply} onClose={() => setPreview(null)} />}
    </Card>
  );
}
