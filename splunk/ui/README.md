# entraprint page (splunk/ui)

The source of the entraprint Splunk app's home page. It is fortiprint's page
([App_fingerprinter `splunk_app/`](https://github.com/adamliq/App_fingerprinter)), with its
Preact components, ECharts charts, sigma.js graph, UMAP map, styles and light/dark themes,
moved from FortiGate hosts to Entra ID identities. fortiprint runs its engine in the browser.
Here the engine stays in Python on the search head, and `src/app/engine.js` answers the same
`engine.call(name, args)` calls by running the app's search commands:

| Call | Search |
|---|---|
| `status`, `vdbStats` | `\| entraprintstate action=list`, `action=info` |
| `buildBaseline` | `` search `entraprint_base` \| fields _raw \| entraprintbaseline baseline=<name> `` |
| `detect` | `` search `entraprint_base` \| fields _raw \| entraprintdetect baseline=<name> output=ui `` |
| `sessionDetail` | the last run, or `\| entraprintstate action=session` for a baseline session |
| `query`, `tune`, `setConfig` (thresholds) | `\| entraprintstate action=query`, `action=tune`, `action=set` |
| `graph`, `embeddingMap` | on the page, from the last run and `\| entraprintstate action=sessions` |

| Path | What |
|---|---|
| `src/ui/` | the page: `main.jsx` (mounts on the page template or the classic dashboard), `app.jsx` (header, tabs, progress, toasts), `components.jsx` (tables, verdicts, the session panel), `charts.jsx`, `views/*.jsx` (one per tab), `signals.js` (labels of entraprint's signal kinds), `style.css` |
| `src/app/engine.js` | the engine calls, as Splunk searches |
| `src/app/graph.js` | identity → session → IP / application graph, ForceAtlas2 and column layouts |
| `src/app/project.js` | PCA, exact cosine kNN and UMAP for the embedding map; store statistics |
| `src/splunk/rest.js` | Splunk REST search client (fortiprint's, unchanged) |
| `build.mjs` | esbuild: `dist/entraprint.js` (one ASCII IIFE) and `dist/THIRD-PARTY-NOTICES.txt` |
| `test/` | `node --test` tests of the graph, kNN, PCA and store statistics |
| `licenses/` | upstream licence texts for packages that ship none (as in fortiprint) |

```bash
cd splunk/ui
npm ci            # preact, echarts, graphology (+ ForceAtlas2, noverlap), sigma, umap-js; esbuild
npm run build     # dist/entraprint.js, dist/THIRD-PARTY-NOTICES.txt
npm test
cd ../.. && python -m entraprint splunk-app   # copies dist/ into the app
```

`dist/` is committed, so the app builds without Node. `tests/test_entraprint.py` checks that
`splunk/app` matches what `entraprint splunk-app` writes, the page included.
`splunk/docker/page.cjs` drives the page in a real Splunk (see [`../app/README.md`](../app/README.md)).
