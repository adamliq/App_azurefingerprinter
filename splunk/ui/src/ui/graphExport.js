// High-definition image of the identity graph. @sigma/export-image renders the graph again in a
// temporary sigma instance (same primitives, styles, node states and camera) and copies its
// layers onto one canvas. Sigma and the exporter size their canvases by window.devicePixelRatio,
// so it is raised to the chosen scale while the image is drawn: the same picture as on screen,
// with `scale` times the pixels in each direction, not a bigger canvas with smaller nodes.
import { drawOnCanvas } from "@sigma/export-image";

/** The largest scale whose image the GPU can still draw (WebGL's maximum renderbuffer size). */
export function maxScale(width, height) {
  let max = 8192;
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    if (gl) max = Math.min(gl.getParameter(gl.MAX_RENDERBUFFER_SIZE), gl.getParameter(gl.MAX_VIEWPORT_DIMS)[0]);
  } catch { /* no WebGL2: the default */ }
  return Math.max(1, Math.floor(Math.min(16384, max) / Math.max(width, height, 1)));
}

async function withPixelRatio(ratio, fn) {
  const own = Object.getOwnPropertyDescriptor(window, "devicePixelRatio");
  Object.defineProperty(window, "devicePixelRatio", { configurable: true, get: () => ratio });
  try {
    return await fn();
  } finally {
    if (own) Object.defineProperty(window, "devicePixelRatio", own);
    else delete window.devicePixelRatio;
  }
}

/**
 * Draw the graph and, below it, a caption and the legend.
 * opts: {scale, view: "current"|"whole", labels: "screen"|"all", background, caption: [lines], legend: [{label, color, shape}], text, muted}
 */
const LEGEND_FONT = `12px system-ui, -apple-system, "Segoe UI", sans-serif`;

export async function graphCanvas(sigma, { scale = 4, view = "current", labels = "screen", background = "#ffffff",
  caption = [], legend = [], text = "#000000", muted = "#555555" } = {}) {
  const { width, height } = sigma.getDimensions();
  const s = Math.min(scale, maxScale(width, height + 80));
  const overrides = labels === "all"
    ? { styles: (st) => ({ ...st, nodes: [...(Array.isArray(st.nodes) ? st.nodes : [st.nodes]), { labelVisibility: "visible" }] }) }
    : {};
  const cameraState = view === "whole" ? { x: 0.5, y: 0.5, ratio: 1, angle: 0 } : sigma.getCamera().getState();
  const graph = await withPixelRatio(s, () => drawOnCanvas(sigma, { backgroundColor: background, cameraState, sigmaOverrides: overrides }));

  // the caption band: title lines, then the legend (wrapped to the width), in CSS pixels times the scale
  const pad = 14, line = 18, sw = 10;
  const measure = document.createElement("canvas").getContext("2d");
  measure.font = LEGEND_FONT;
  const legendRows = [[]];
  let lx = pad;
  for (const l of legend) {
    const w = sw + 8 + measure.measureText(l.label).width + 18;
    if (lx + w > width - pad && legendRows[legendRows.length - 1].length) { legendRows.push([]); lx = pad; }
    legendRows[legendRows.length - 1].push(l);
    lx += w;
  }
  const rows = caption.length + (legend.length ? legendRows.length : 0);
  const band = rows ? pad * 2 + rows * line : 0;
  const out = document.createElement("canvas");
  out.width = graph.width;
  out.height = graph.height + Math.round(band * s);
  const ctx = out.getContext("2d");
  if (background !== "transparent") {
    ctx.fillStyle = background;
    ctx.fillRect(0, 0, out.width, out.height);
  }
  ctx.drawImage(graph, 0, 0);
  if (rows) {
    ctx.save();
    ctx.translate(0, graph.height);
    ctx.scale(s, s);
    ctx.textBaseline = "middle";
    let y = pad + line / 2;
    caption.forEach((c, i) => {
      ctx.font = `${i === 0 ? "600 " : ""}13px system-ui, -apple-system, "Segoe UI", sans-serif`;
      ctx.fillStyle = i === 0 ? text : muted;
      ctx.fillText(c, pad, y);
      y += line;
    });
    ctx.font = LEGEND_FONT;
    for (const row of legend.length ? legendRows : []) {
      let x = pad;
      for (const l of row) {
        ctx.fillStyle = l.color;
        if (l.shape === "line") ctx.fillRect(x, y - 1.5, sw + 4, 3);
        else if (l.shape === "square") ctx.fillRect(x, y - sw / 2, sw, sw);
        else if (l.shape === "diamond") { ctx.beginPath(); ctx.moveTo(x + sw / 2, y - sw / 2); ctx.lineTo(x + sw, y); ctx.lineTo(x + sw / 2, y + sw / 2); ctx.lineTo(x, y); ctx.fill(); }
        else if (l.shape === "triangle") { ctx.beginPath(); ctx.moveTo(x + sw / 2, y - sw / 2); ctx.lineTo(x + sw, y + sw / 2); ctx.lineTo(x, y + sw / 2); ctx.fill(); }
        else { ctx.beginPath(); ctx.arc(x + sw / 2, y, sw / 2, 0, 2 * Math.PI); ctx.fill(); }
        ctx.fillStyle = muted;
        ctx.fillText(l.label, x + sw + 8, y);
        x += sw + 8 + ctx.measureText(l.label).width + 18;
      }
      y += line;
    }
    ctx.restore();
  }
  return { canvas: out, scale: s, width: out.width, height: out.height };
}

export function canvasBlob(canvas, format = "png", quality = 0.95) {
  return new Promise((resolve, reject) => canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("The browser could not encode the image (too large?)"))),
    format === "jpeg" ? "image/jpeg" : "image/png", quality));
}
