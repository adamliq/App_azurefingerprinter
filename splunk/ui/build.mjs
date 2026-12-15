// Builds the entraprint page (fortiprint's UI on entraprint's Splunk search commands):
//   dist/entraprint.js              page (IIFE; Splunk prepends an i18n preamble to .js)
//   dist/THIRD-PARTY-NOTICES.txt    licences of the npm packages bundled into it
// `python -m entraprint splunk-app` copies both into the app (appserver/static/pages/ and the
// app root), so dist/ is committed: building the app needs no Node.
//
//   node build.mjs            production build
//   node build.mjs --dev      unminified, with inline source maps
import * as esbuild from "esbuild";
import { readFileSync, writeFileSync, existsSync, readdirSync, rmSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dev = process.argv.includes("--dev");
const outDir = join(here, "dist");
mkdirSync(outDir, { recursive: true });
const init = readFileSync(join(here, "..", "..", "entraprint", "__init__.py"), "utf8");
const version = (init.match(/__version__\s*=\s*"([^"]+)"/) || [])[1];
if (!version) throw new Error("no __version__ in entraprint/__init__.py");

// graphology's ForceAtlas2 and Noverlap ship helpers.createWorker, which builds a Worker from a
// blob: URL. The page runs the synchronous layouts only, so the helper is dead code; replace it
// with a stub so the bundle holds no blob: worker (and fail the build if the library changes).
const noBlobWorkers = {
  name: "entraprint-no-blob-workers",
  setup(b) {
    b.onLoad({ filter: /graphology-layout-(forceatlas2|noverlap)[\\/]helpers\.js$/ }, (args) => {
      const src = readFileSync(args.path, "utf8");
      const re = /exports\.createWorker = function createWorker\(fn\) \{[\s\S]*?\n\};/;
      if (!re.test(src)) throw new Error(`createWorker not found in ${args.path}; review the stub in build.mjs`);
      return { contents: src.replace(re, 'exports.createWorker = function createWorker() { throw new Error("worker layouts are not bundled"); };'), loader: "js" };
    });
  },
};

const build = await esbuild.build({
  bundle: true,
  minify: !dev,
  plugins: [noBlobWorkers],
  sourcemap: dev ? "inline" : false,
  lineLimit: 500,
  target: ["chrome109", "edge109", "firefox115", "safari16.4"],
  legalComments: "external",
  logLevel: "info",
  metafile: true,
  define: { __EP_VERSION__: JSON.stringify(version), "process.env.NODE_ENV": JSON.stringify(dev ? "development" : "production") },
  charset: "ascii", // escape non-ASCII: Splunk Web serves .js without a charset
  entryPoints: [join(here, "src/ui/main.jsx")], outfile: join(outDir, "entraprint.js"), format: "iife",
  jsx: "automatic", jsxImportSource: "preact", loader: { ".css": "text" },
});

// ---- third-party notices for every npm package that was bundled
const used = new Map();
for (const input of Object.keys(build.metafile.inputs)) {
  const m = input.match(/node_modules\/((?:@[^/]+\/)?[^/]+)\//);
  if (m) used.set(m[1], resolve(here, input.slice(0, input.indexOf(m[1]) + m[1].length)));
}
const notices = [
  `The entraprint ${version} page (appserver/static/pages/entraprint.js) bundles the following`,
  "third-party packages (from npm). Each is redistributed under its own licence, reproduced below.", "",
];
// npm "repository" is an object with a git URL or a shorthand string such as "owner/repo"
function repoUrl(r) {
  const u = typeof r === "string" ? r : r?.url || "";
  if (/^[\w.-]+\/[\w.-]+$/.test(u)) return `https://github.com/${u}`;
  return u.replace(/^github:/, "https://github.com/").replace(/^git\+/, "").replace(/^git:\/\//, "https://").replace(/\.git$/, "");
}
// A package that ships no licence file gets the upstream text kept in licenses/<name>.LICENSE.txt.
// NOTICE files (Apache-2.0 section 4d) and the extra licences a package keeps in licenses/ are
// reproduced too, and a licence file that disagrees with package.json's declaration is named.
for (const [name, dir] of [...used.entries()].sort()) {
  const p = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const files = readdirSync(dir);
  const lic = files.find((f) => /^(licen[cs]e|copying)(\.|$)/i.test(f));
  const fallback = join(here, "licenses", `${name}.LICENSE.txt`);
  let text, from = "";
  if (lic) text = readFileSync(join(dir, lic), "utf8").trim();
  else if (existsSync(fallback)) { text = readFileSync(fallback, "utf8").trim(); from = "The npm package ships no licence file; this is the upstream project's licence."; }
  else throw new Error(`${name} ships no licence file: add its upstream licence as licenses/${name}.LICENSE.txt`);
  const declared = p.license || "unspecified";
  const actual = /Apache License\s+Version 2\.0/i.test(text) ? "Apache-2.0" : null;
  const label = actual && actual !== declared ? `${actual} (the licence file; package.json declares ${declared})` : declared;
  notices.push("=".repeat(78), `${name} ${p.version}  -  ${label}`, p.homepage || repoUrl(p.repository), "-".repeat(78));
  if (from) notices.push(from, "");
  notices.push(text, "");
  const notice = files.find((f) => /^notice(\.|$)/i.test(f));
  if (notice) notices.push("-".repeat(78), `${name} ${notice}`, "-".repeat(78), readFileSync(join(dir, notice), "utf8").trim(), "");
  // attributions that only the upstream source files carry (e.g. umap-js's BSD-3-Clause origin)
  const extraNotice = join(here, "licenses", `${name}.NOTICE.txt`);
  if (existsSync(extraNotice)) notices.push("-".repeat(78), `${name} source headers`, "-".repeat(78), readFileSync(extraNotice, "utf8").trim(), "");
  if (existsSync(join(dir, "licenses"))) {
    for (const extra of readdirSync(join(dir, "licenses")).sort()) {
      notices.push("-".repeat(78), `${name} licenses/${extra}`, "-".repeat(78), readFileSync(join(dir, "licenses", extra), "utf8").trim(), "");
    }
  }
}
// licence comments esbuild found inside the bundled code (e.g. regenerator-runtime in sigma)
const legalPath = join(outDir, "entraprint.js.LEGAL.txt");
if (existsSync(legalPath)) {
  const text = readFileSync(legalPath, "utf8").replace(/^\s*Bundled license information:\s*/, "").trim();
  if (text) notices.push("=".repeat(78), "Licence comments found in the bundled code", "-".repeat(78), text, "");
  rmSync(legalPath);
}
writeFileSync(join(outDir, "THIRD-PARTY-NOTICES.txt"), notices.join("\n"));

// ---- sanity checks on the output
const text = readFileSync(join(outDir, "entraprint.js"), "utf8");
const longest = text.split("\n").reduce((m, l) => Math.max(m, l.length), 0);
console.log(`entraprint.js ${(Buffer.byteLength(text) / 1024).toFixed(0)} KiB  longest line ${longest}`);
if (/\beval\s*\(/.test(text)) console.warn("  warning: entraprint.js contains eval(");
if (/[^\x00-\x7f]/.test(text)) throw new Error("entraprint.js is not ASCII");
console.log(`bundled packages: ${[...used.keys()].sort().join(", ")}`);
