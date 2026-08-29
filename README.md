# JScope

**Offline, AST-based JavaScript analysis for bug-bounty & pentest.** Pure
**Python 3 + tree-sitter**, with **no Node.js/V8** anywhere.

JScope takes a minified / bundled / obfuscated JavaScript blob, **reconstructs**
it into real per-module source plus a dependency graph, then reasons over the
code — so it catches endpoints, secrets, routes, client-side vulnerabilities, and
vulnerable libraries that regex-based tools miss.

- **Offline-first** — it never touches a target on its own. You bring the JS;
  the only outward-reaching features are explicitly gated (`--authorized`).
- **Correct-or-inert** — every risky transform bails and leaves input untouched
  rather than guess. Precision over recall; no fabricated findings.

---

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Getting JavaScript in](#getting-javascript-in)
- [The analyzers](#the-analyzers)
- [Command reference](#command-reference)
- [Common flags](#common-flags)
- [Outputs & exports](#outputs--exports)
- [Continuous hunting](#continuous-hunting)
- [Recipes](#recipes)
- [Safety & guardrails](#safety--guardrails)
- [Noise reduction](#noise-reduction)
- [Reconstruction engine](#reconstruction-engine)
- [Architecture](#architecture)
- [Tests](#tests)

---

## Install

```bash
pip install tree-sitter tree-sitter-javascript
pip install -e .          # exposes the `jscope` console command
```

Requires Python 3.10+. Optional prettier module output: `pip install jsbeautifier`.

If you haven't installed the package, every command also works as
`python -m jscope.cli <command> …`.

Get help anytime:

```bash
jscope --help                # lists all 15 commands
jscope <command> --help      # options for one command
```

---

## Quick start

The one command that does everything — runs **all** analyzers and writes a
self-contained HTML dashboard plus JSON:

```bash
jscope report app.har -o out
```

Open `out/report.html` in a browser (tabs for Routes / Endpoints / Secrets /
Taint / Libraries / Files, with search and severity filters). Add `--export` to
also emit Postman/OpenAPI/SARIF/wordlists in the same folder.

Starting from a **URL** instead? Acquire and analyze in one shot:

```bash
jscope crawl https://TARGET/ --authorized --report -o out
```

---

## Getting JavaScript in

JScope analyzes content, so first you get the JS onto disk (or let a gated
command pull it). Three tiers, by how much they capture:

| Method | Captures | Setup |
|---|---|---|
| **File / dir / HAR** | whatever you already have | none |
| `fetch` | a page's initial inline + `<script src>` (depth 0) | one gated command |
| `capture` | **+ runtime-injected / `eval`'d / lazy** code, live | start Chrome with a debug port |
| `crawl` | **+ every same-origin page's JS** | gated; auto-launches headless Chrome |

### File, directory, or HAR

Any command's input can be:
- a **`.js` file**,
- a **directory** (globs `**/*.js` recursively), or
- a **`.har`** exported from browser DevTools (JScope pulls every JS response;
  non-JS entries are ignored).

```bash
jscope report ./jsdump -o out
jscope taint app.min.js
jscope endpoints capture.har
```

> **HAR is the best coverage without a debugger.** In DevTools → Network, enable
> *Preserve log*, browse and interact with the app (log in, open menus), then
> *Save all as HAR with content*. It records every script the browser actually
> loaded, including lazy chunks.

### `fetch` — pull a page's scripts (gated)

```bash
jscope fetch https://TARGET/ --authorized -o scripts
```

Downloads the page's inline + `<script src>` files (depth 0, no crawling) into a
folder, with size/timeout caps and automatic **source-map recovery** (inlines an
external `.map` so a follow-up `report` restores original files). Add `--report`
to analyze immediately.

### `capture` — collect from a live Chrome (CDP)

```bash
chrome --remote-debugging-port=9222        # you start Chrome
jscope capture --port 9222 -o captured --report
```

Attaches to your browser over the DevTools Protocol (a zero-dependency stdlib
WebSocket client — no Node) and collects every script Chrome parses **as you
browse** — including runtime-injected, `eval`'d, and lazy code that no static
fetch sees. Observes your own manual browsing; no crawling. Ctrl-C or
`--duration N` to stop.

### `crawl` — headless walk of same-origin pages (gated)

```bash
jscope crawl https://TARGET/ --authorized --max-pages 30 --report -o out
```

Launches a headless Chrome (or attach to yours with `--no-launch`), navigates
breadth-first up to `--max-pages` / `--max-depth`, discovers same-origin links,
and captures every page's JS via CDP. Strictly same-origin; gated behind
`--authorized`.

---

## The analyzers

Run any analyzer on its own, or all at once with `report`.

### `endpoints` — the app's attack surface

Reconstructs request targets by **const-propagation** instead of grepping —
resolves `const` bases, folds string concatenations, reads template literals, and
keeps dynamic `${…}` parts visible. Detects `fetch`, `axios`, `XMLHttpRequest`,
jQuery `$.ajax/$.get/$.post`, `WebSocket`, and `gql`/`graphql` tagged templates;
extracts method, query/body params, and GraphQL ops.

```bash
jscope endpoints app.js
jscope endpoints app.har --json | jq
```

### `routes` — hidden SPA pages

Reconstructs **full nested paths** from client-side router configs (React Router,
Vue, Angular, Next), so a child buried under `/admin` surfaces as
`/admin/users/:id/edit`. Flags `lazy`, `redirect`, and `dynamic` (`:param`)
routes.

### `secrets` — leaked credentials, classified

Provider table (Stripe, AWS, GitHub, Slack, Google, SendGrid, Twilio, npm,
private keys, JWT, basic-auth URLs) plus generic high-entropy detection. The
headline feature is **public-vs-sensitive classification** — publishable / Firebase
keys are marked *public/low* so they don't bury real leaks. Decodes JWT expiry;
detects **paired AWS credentials** (id + secret → critical). Values redacted by
default; `--show-values` reveals.

```bash
jscope secrets config.js
jscope secrets app.har --min-severity high --show-values
```

### `taint` — source→sink data flow

Tracks untrusted input (`location.*`, `document.cookie/URL/referrer`,
`window.name`, `postMessage` data) to dangerous sinks (`eval`, `Function`,
`innerHTML`, `document.write`, `location`, `setAttribute`,
`dangerouslySetInnerHTML`, prototype pollution). Follows data through variables,
functions (interprocedural), deep object paths, class fields, `this`, and
**across modules**. **Sanitizer-aware** — clears taint through
`DOMPurify.sanitize`, `sanitizeHtml`, `_.escape`, `he.encode`, `encodeURIComponent`,
and friends, so already-safe sinks aren't flagged.

```bash
jscope taint app.js --min-severity high
```

Detects: DOM XSS, open redirect, code injection, postMessage issues, prototype
pollution.

### `libs` — vulnerable libraries (retire.js-style)

Detects a bundled library + version from banners, filenames, and version markers,
then flags versions in **known-vulnerable ranges with their CVEs**. Correct on
patched versions (reported as inventory only). Covers jQuery, Angular, lodash,
Bootstrap, moment, handlebars, axios, DOMPurify, plus Vue/React inventory.

```bash
jscope libs vendor.js
jscope libs app.har --min-severity high
```

---

## Command reference

| Command | What it does |
|---|---|
| `analyze` | reconstruct modules + dependency graph (no findings) |
| `endpoints` | API URLs, methods, params, GraphQL, WebSockets |
| `routes` | client-side SPA routes (React/Vue/Angular/Next) |
| `secrets` | API keys/tokens, public-vs-sensitive classification |
| `taint` | source→sink data flow (XSS, redirect, injection…) |
| `libs` | detect libraries + version, flag known CVEs |
| `report` | **run all analyzers → self-contained HTML + JSON** |
| `export` | Postman + OpenAPI + SARIF + fuzzing wordlists |
| `snapshot` | reduce findings to build-stable fingerprints |
| `diff` | compare a scan against a baseline snapshot |
| `watch` | re-scan on an interval, alert on new findings |
| `web` | localhost web UI (loopback only) |
| `fetch` | pull a page's scripts to a folder (gated) |
| `crawl` | headless-crawl same-origin pages, capture all JS (gated) |
| `capture` | collect scripts from a running Chrome via CDP |

---

## Common flags

Available on all analysis commands:

| Flag | Effect |
|---|---|
| `-o, --out DIR` | output directory/file |
| `--json` | machine-readable JSON instead of text |
| `--min-severity {critical,high,medium,low,info}` | filter findings |
| `--min-confidence {high,medium,low}` | filter endpoints |
| `--show-values` | unredact secret previews |
| `--no-deobfuscate` | skip the deobfuscation passes |
| `--map FILE` | supply an external source map JSON |
| `--all` | include third-party analytics/ads endpoints (see below) |

Command-specific:

- **`report`** — `--export` (also write the attack-tooling bundle)
- **`fetch`** — `--authorized`, `--no-maps`, `--allow-internal`, `--timeout N`, `--report`
- **`crawl`** — `--authorized`, `--max-pages N`, `--max-depth N`, `--settle N`,
  `--no-headless`, `--no-launch`, `--allow-internal`, `--report`, `--port`, `--host`
- **`capture`** — `--port`, `--host`, `--duration N`, `--report`
- **`diff`** — `--old baseline.json`
- **`watch`** — `--interval N`, `--state FILE`, `--webhook URL`
- **`web`** — `--port`, `--host`

---

## Outputs & exports

`jscope export` (or `report --export`) turns findings into tooling handoffs:

| File | Feeds into | Purpose |
|---|---|---|
| `report.html` / `report.json` | browser / any tool | the full dashboard + data |
| `postman_collection.json` | Postman | ready-to-send requests |
| `openapi.json` | Burp, ZAP, Swagger | whole API, params templatized (`{id}`) |
| `sarif.json` | GitHub code-scanning, CI | taint + sensitive secrets + vuln libs |
| `paths.txt` / `params.txt` / `urls.txt` | ffuf, feroxbuster, Intruder | fuzzing wordlists |

```bash
jscope report TARGET.har --export -o out     # everything in one folder
ffuf -w out/paths.txt -u https://TARGET/FUZZ
```

SARIF includes only real issues — public/echo-only keys and patched libraries are
excluded so CI stays clean.

---

## Continuous hunting

Track a target across builds and surface only **new** findings:

```bash
jscope snapshot app.har -o baseline.json         # save a baseline
jscope diff     app.har --old baseline.json      # what changed
jscope watch    app.har --interval 300 --webhook https://hooks.slack.com/…
```

Snapshots use build-stable identity keys (no line numbers / minified ids), so a
rebuild doesn't produce spurious diffs. `watch --interval 0` runs once (for cron).

---

## Recipes

**Full engagement, from a URL, in one command:**

```bash
jscope crawl https://TARGET/ --authorized --report -o out
```

**From katana / hakrawler** (they emit URL lists; download, then analyze):

```bash
echo https://TARGET | hakrawler | grep -iE '\.js(\?|$)' | sort -u > urls.txt
mkdir js && i=0; while read u; do curl -s "$u" -o "js/$((i++)).js"; done < urls.txt
jscope report js -o out
```

**Deobfuscate + read the reconstructed source:**

```bash
jscope analyze bundle.js -o out    # out/reconstructed/*.js, manifest.json, graph.json
```

**Paste-and-scan UI (no terminal):**

```bash
jscope web --port 8787             # open http://127.0.0.1:8787
```

---

## Safety & guardrails

- **Offline-first.** No command reaches a target unless you pass `--authorized`
  (fetch / crawl) or point capture at your own browser. Usable on programs that
  ban automated collection.
- **SSRF guard.** `fetch`, `crawl`, and the web `/api/fetch` **refuse internal
  targets by default** — loopback, RFC1918, link-local, and cloud metadata
  (`169.254.169.254`) are blocked, with DNS resolution to defeat rebinding. Pass
  `--allow-internal` to test a localhost app on purpose.
- **XSS-safe report.** All findings are embedded as JSON and rendered via
  `textContent`/`createElement` — never string-concatenated HTML.
- **Web UI binds to loopback only**, regardless of the requested host.

---

## Noise reduction

Turned on by default so output is signal, not scrollback:

- **First-party endpoints only.** Third-party analytics/ads/social beacons
  (Google Analytics, GTM, DoubleClick, Facebook, …) are hidden, with a count
  shown. Pass `--all` to include them; every endpoint is tagged `third_party`, so
  nothing is lost — just filtered.
- **Malformed URL fragments** (`//`, `http://.`, stray-punctuation strings) are
  always dropped.
- **Degraded-mode signal.** On heavily minified input (where const-propagation
  can't follow mangled variables), the report warns that endpoints resolve to
  bare strings — so you treat them as leads, not resolved calls. Supply a source
  map for full fidelity.

---

## Reconstruction engine

Before analysis, the pipeline picks the highest-fidelity path that works
(`analyze` to inspect the result):

1. **Source maps** — if present (inline or `--map`), restores original files and
   line numbers.
2. **Deobfuscation** — constant folding, member normalization, and string-array
   decoding (obfuscator.io direct/offset/getter/alias/self-reassigning forms).
   Bails on rotated/RC4 arrays rather than emit a guessed value.
3. **Bundle unpacking** — webpack (chunk-push, jsonp, named/bootstrap/minified
   registries), esbuild (banner + wrapper forms), rollup/vite (commonjs wrappers,
   banners). Refuses to invent module boundaries where none exist.
4. **Fallback** — treat the whole file as one module.

Then a module dependency graph is built from the resolved `requires`.

Performance: modules are parsed and scoped once and cached; a large real bundle
(2.5 MB HAR → ~490 modules) reports in ~15–20 s.

---

## Architecture

```
jscope/
  core/
    parse.py        tree-sitter wrapper, cached analysis unit, node helpers
    scope.py        lexical scope & binding resolution
    render.py       source-slice render, text-edit + reparse, beautify
    detect.py       bundler fingerprint
    sourcemap.py    source-map (v3) reconstruction
    unpack/         webpack.py  esbuild.py  rollup.py  segment.py
    deobfuscate.py  constant-fold / member-normalize / string-array
    graph.py        module dependency graph
    pipeline.py     analyze(): orchestrates reconstruction
    model.py        dataclasses (the JSON contract)
  endpoints.py  routes.py  secrets.py  taint.py  libraries.py   # analyzers
  report.py  export.py  diff.py  watch.py  webapp/              # frontends
  fetch.py  crawl.py  capture.py  netguard.py                   # acquisition + SSRF guard
  cli.py                                                        # argparse wiring
examples/         behavioral fixtures (acceptance targets)
tests/            unittest suite (126 tests)
```

JSON output is the cross-language contract — field names match the reference
build, so its fixtures and downstream tooling still apply.

---

## Tests

```bash
python -m unittest discover -s tests
```

**126 tests**, run on Linux and Windows across Python 3.10–3.13 (see
[`.github/workflows/ci.yml`](.github/workflows/ci.yml)). Acceptance targets
covered: webpack `app.bundle.js` → 2 modules `423→556`; `api-client.js` → 9
endpoints; `spa-routes.js` → 7 routes; `config.leak.js` → 7 secrets (5 sensitive);
`dom-sinks.js` → 6 taint findings; plus taint-precision must-not-flag cases,
bundle-segmentation inert cases, deobfuscation variants, CVE matching, the SSRF
guard, and the first-party/validity filters.

Built from the spec in [`PORT-PYTHON.md`](PORT-PYTHON.md).
