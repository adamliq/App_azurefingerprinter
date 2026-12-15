// Page entry. Built as a classic IIFE script to appserver/static/pages/entraprint.js.
//
// Splunk Web 10.4+ serves the "entraprint" view through the built-in
// pages/splunk_ui_app.html template, which loads /config ($C) and then this
// file into an otherwise empty <body>: we mount ourselves. The classic Simple
// XML fallback dashboard sets window.ENTRAPRINT_MANUAL and calls
// window.Entraprint.mount(element) instead. With window.ENTRAPRINT_DEMO (the URL of a
// data.json written by `entraprint demo-site`) it is the static demo, without Splunk.
import { render } from "preact";
import css from "./style.css";
import { App } from "./app.jsx";
import { splunkEnv } from "./env.js";
import { EngineClient } from "../app/engine.js";
import { DemoEngine } from "../app/demo.js";

const SCRIPT_SRC = (typeof document !== "undefined" && document.currentScript && document.currentScript.src) || null;

function injectCss() {
  if (document.getElementById("entraprint-style")) return;
  const s = document.createElement("style");
  s.id = "entraprint-style";
  s.textContent = css;
  document.head.appendChild(s);
}

export function mount(target, opts = {}) {
  injectCss();
  const root = typeof target === "string" ? document.querySelector(target) : target;
  if (!root) throw new Error("Entraprint.mount: target element not found");
  root.classList.add("fp-root");
  root.innerHTML = "";
  const env = splunkEnv(opts.scriptSrc || SCRIPT_SRC);
  const demo = opts.demo || (typeof window !== "undefined" && window.ENTRAPRINT_DEMO);
  const engine = demo ? new DemoEngine(env, demo) : new EngineClient(env);
  render(<App engine={engine} env={env} />, root);
  return { engine, env };
}

if (typeof window !== "undefined") {
  window.Entraprint = { mount, version: __EP_VERSION__ };
  if (!window.ENTRAPRINT_MANUAL) {
    const boot = () => {
      let el = document.getElementById("entraprint-root");
      if (!el) {
        el = document.createElement("div");
        el.id = "entraprint-root";
        document.body.appendChild(el);
      }
      document.body.style.margin = "0";
      mount(el);
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
    else boot();
  }
}
