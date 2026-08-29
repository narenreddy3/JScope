# Rebuilding JScope in Python (Linux, no Node) — Build Specification

This document specifies **JScope**, an offline AST-based JavaScript analysis
toolkit for bug-bounty / pentest, so it can be reimplemented **from scratch in
Python 3 on Linux, with no Node.js anywhere** (not at build time, not at run
time). It describes the behavior, data model, and algorithms precisely enough to
reproduce the tool, and ends with **concrete acceptance targets** measured from
the reference (TypeScript) build.

Audience: an autonomous coding agent. Follow the build order in §12.

---

## 0. What you're building & the prime directive

JScope turns a minified / bundled / obfuscated JavaScript blob into a
**reconstructed project** (per-module source + a dependency graph), then runs
analyzers over it:

- **endpoints** — API URLs, methods, params, GraphQL ops, websockets.
- **routes** — client-side SPA routes (React/Vue/Angular/Next), full nested paths.
- **secrets** — API keys/tokens with public-vs-sensitive classification.
- **taint** — source→sink data flow (DOM XSS, open redirect, code injection,
  postMessage, prototype pollution).

Frontends: a CLI, a self-contained HTML report, a localhost web app, exporters
(Postman/OpenAPI/wordlists), and snapshot/diff/watch for continuous hunting.

**Prime directive — "correct-or-inert."** A security tool must never emit
plausible-but-wrong findings. Every risky transform (string-array decoding,
module segmentation) must **bail and leave input untouched** when it can't be
sure, rather than guess. When unsure whether a bundle has module boundaries,
keep it as one module. Precision (no false positives) beats recall.

**Offline-first.** The tool never fetches from a target or third-party index on
its own. Input is JS the user already has. The one exception is an explicit,
opt-in, gated "fetch mode" (§9.3).

---

## 1. Target environment & dependencies

- **Python 3.10+**, Linux. No Node, no npm, no V8.
- **JavaScript parser: tree-sitter** via `tree-sitter` + `tree-sitter-javascript`
  (pip wheels ship the compiled grammar; no C toolchain needed at runtime).
  - `pip install tree-sitter tree-sitter-javascript`
  - tree-sitter is **error-tolerant** (produces `ERROR` nodes instead of
    throwing) — this replaces Babel's `errorRecovery`, essential for minified /
    partial input.
  - The JS grammar also parses JSX. (TypeScript/TSX is optional — add
    `tree-sitter-typescript` only if you need it.)
- **Standard library only** for everything else: `http.server` (web app),
  `urllib`/`http.client` (fetch mode), `json`, `base64`, `re`, `hashlib`,
  `argparse`, `dataclasses`, `pathlib`, `unittest`.
- Optional niceties (allowed, pure-Python): `jsbeautifier` for prettier module
  output. Not required — see §6.
- Do **not** depend on any JS-runtime bridge (no `pythonmonkey`, `dukpy`,
  `quickjs`, `nodejs-bin`). The whole point is no Node/V8.

Package it as a normal Python package with a console entry point
(`pyproject.toml`, `jscope = "jscope.cli:main"`).

---

## 2. Package layout

Mirror the reference architecture as Python subpackages. Analyzers depend on
`core`; nothing else depends on analyzers except the frontends.

```
jscope/
  core/
    parse.py        # tree-sitter wrapper + AST helper layer (§4)
    scope.py        # scope & binding resolution (§5)
    render.py       # node → source text; beautify (§6)
    detect.py       # bundler fingerprint (§7.1)
    sourcemap.py    # source-map (VLQ) reconstruction (§7.2)
    unpack/
      webpack.py    # (§7.3)
      esbuild.py    # (§7.4)
      rollup.py     # (§7.5)
      segment.py    # shared banner/region segmentation
    deobfuscate.py  # constant folding, member norm, string-array (§7.6)
    graph.py        # module dependency graph (§7.7)
    pipeline.py     # analyze(): orchestrates the above
    model.py        # dataclasses (§3)
  endpoints.py      # (§8.1)
  secrets.py        # (§8.2)
  taint.py          # (§8.3) — the core value; hardest part
  routes.py         # (§8.4)
  report.py         # self-contained HTML report (§9.2)
  export.py         # Postman / OpenAPI / wordlists (§9.4)
  diff.py           # snapshot + semantic diff (§9.5)
  webapp/           # localhost http backend + static frontend (§9.3)
  capture.py        # CDP client (optional, §9.7)
  cli.py            # argparse CLI wiring every command (§9.1)
examples/           # behavioral fixtures (copy from reference; §10)
tests/              # unittest, one module per component
```

---

## 3. Core data model

Use `@dataclass`. These shapes are the cross-language contract — keep field names
identical so JSON outputs match the reference.

```python
@dataclass
class JScopeModule:
    id: str
    name: str
    path: str            # filesystem-safe (see sanitize_path)
    code: str            # reconstructed/deobfuscated module source
    size: int            # len(code)
    requires: list[str]  # module ids / import specifiers this module depends on
    exports: list[str]   # usually []
    from_source_map: bool
    bundler: str         # "webpack"|"esbuild"|"rollup"|"vite"|"unknown"
    framework_hints: list[str]

@dataclass
class ReconstructedProject:
    source: str          # input file name
    bundler: str
    modules: list[JScopeModule]
    graph: dict          # {"nodes":[{id,...}], "edges":[{"from","to"}]}
    used_source_map: bool
    warnings: list[str]
```

Finding shapes (JSON-serializable dicts or dataclasses):

- **Endpoint**: `{method, url, kind, params, confidence, module, line, evidence}`
  where `kind ∈ {fetch,axios,xhr,jquery,websocket,graphql,string}`,
  `confidence ∈ {high,medium,low}`.
- **Secret**: `{type, severity, classification, preview, module, line, reason,
  entropy?}`; `severity ∈ {critical,high,medium,low,info}`;
  `classification ∈ {sensitive,public}`.
- **TaintFinding**: `{vuln, sink, source, severity, confidence, module, line,
  column, evidence, reason}`;
  `vuln ∈ {dom-xss,open-redirect,code-injection,postmessage,prototype-pollution}`.
- **Route**: `{path, framework, flags[], detail, confidence}`.

`sanitize_path(name)`: replace `\`→`/`, non-`[A-Za-z0-9._/-]`→`_`, collapse `//`,
strip leading `/`, default `"unknown.js"`.

---

## 4. Parsing layer (tree-sitter)

tree-sitter returns a **concrete syntax tree (CST)**, not a Babel AST. Node
*types are snake_case strings* and differ from Babel. Build a thin helper layer
in `parse.py` so the rest of the code reads cleanly.

### 4.1 Node-type mapping (Babel → tree-sitter-javascript)

| Concept | Babel | tree-sitter |
|---|---|---|
| identifier | `Identifier` | `identifier`, `property_identifier`, `shorthand_property_identifier` |
| string | `StringLiteral` | `string` (text incl. quotes; inner `string_fragment`) |
| template | `TemplateLiteral` | `template_string` with `template_substitution` (`${…}`) children |
| number | `NumericLiteral` | `number` |
| `a.b` (static) | `MemberExpression` (computed=false) | `member_expression` (fields `object`, `property`) |
| `a[b]` (computed) | `MemberExpression` (computed=true) | **`subscript_expression`** (fields `object`, `index`) — *distinct node!* |
| call | `CallExpression` | `call_expression` (fields `function`, `arguments`) |
| new | `NewExpression` | `new_expression` (fields `constructor`, `arguments`) |
| assign | `AssignmentExpression` | `assignment_expression` (fields `left`, `right`) |
| binary `+` | `BinaryExpression` | `binary_expression` (fields `left`, `operator`, `right`) |
| logical/ternary | `Logical`/`Conditional` | `binary_expression` (`&&`/`||`), `ternary_expression` |
| var decl | `VariableDeclarator` | `variable_declarator` (fields `name`, `value`) under `variable_declaration`/`lexical_declaration` |
| object | `ObjectExpression` | `object` with `pair` (fields `key`,`value`) / `method_definition` / `spread_element` |
| array | `ArrayExpression` | `array` |
| function | `FunctionDeclaration`/`Expression` | `function_declaration`, `function_expression`, `generator_function*` |
| arrow | `ArrowFunctionExpression` | `arrow_function` (fields `parameters`/`parameter`, `body`) |
| class | `Class*` | `class_declaration`, `class`, `class_body` |
| class field | `ClassProperty` | `field_definition` (fields `property`, `value`); private name = `private_property_identifier` |
| method | `ClassMethod` | `method_definition` |
| this | `ThisExpression` | `this` |
| import | `ImportDeclaration` | `import_statement` → `import_clause` → `named_imports`/`namespace_import`/`import_specifier` |
| export | `Export*Declaration` | `export_statement` |
| destructuring | `ObjectPattern`/`ArrayPattern` | `object_pattern`, `array_pattern`, `rest_pattern`, `assignment_pattern`, `shorthand_property_identifier_pattern` |
| comment | (in `.comments`) | `comment` nodes in-tree (line comments start with `//`) |

> **Critical:** in tree-sitter, computed access `a[b]` is `subscript_expression`,
> not `member_expression`. Any "member" logic (taint property paths, sinks) must
> handle both. Static prop name = `member_expression.property.text`; computed
> name = the `index` child's literal value if it's a `string`/`number`, else
> dynamic (`*`).

### 4.2 Helper API to build

```python
def parse(code: str) -> Tree            # tree-sitter parse of UTF-8 bytes
def node_text(node, src_bytes) -> str   # src_bytes[node.start_byte:node.end_byte].decode()
def children_by_type(node, type) -> list
def field(node, name)                   # node.child_by_field_name(name)
def walk(node) -> iterator              # pre-order; skip into/over as needed
def line_of(node) -> int                # node.start_point[0] + 1
```

Give each node a **stable identity** = `(start_byte, end_byte)` within one parse.
Use that tuple (or the declaration node itself) as dict keys where the reference
code keys on AST identifier nodes (taint state, bindings).

Comments: iterate the tree for `comment` nodes; a *line* comment's text starts
with `//`. You need comment positions for esbuild banner segmentation (§7.4).

---

## 5. Scope & binding resolution

tree-sitter has no scopes. Endpoints (const-propagation) and taint
(`getBinding`) need to resolve an identifier reference to its declaration. Build
a lightweight resolver in `scope.py`.

Model:

```python
class Scope:
    parent: Scope | None
    kind: str                     # "module"|"function"|"block"|"class"
    bindings: dict[str, Node]     # name -> declaration node (the binding id)
```

Algorithm (single pre-order walk building nested scopes):

1. Open a new `Scope` at: `program` (module), any function/arrow/method body,
   `statement_block`, `class_body`, and a `catch` clause.
2. Declare names into the **appropriate** scope:
   - `let`/`const` (`lexical_declaration`), `class`, function params, catch
     param, imports → the current (nearest) scope.
   - `var` and `function_declaration` → hoist to the nearest **function or
     module** scope.
   - Destructuring patterns declare every bound identifier (walk
     object/array/rest/assignment patterns; see `pattern_identifiers`).
3. `get_binding(scope, name)` walks `parent` chain to the nearest scope that
   declares `name`, returning the declaration node (or `None`).

Precision note: this is a **lexical** resolver, not a full TDZ/shadowing
semantics engine — nearest-declaration is enough for this tool. Attach a
`Scope` to each function/block node so lookups from any node are O(depth).

Expose `resolve(node_at_path) -> Scope` (nearest enclosing scope) and
`get_binding`.

---

## 6. Rendering ("generate") & beautify

Babel re-emits code from the AST. **You don't need a code generator** — because
tree-sitter preserves byte offsets, "render node N as source" =
`node_text(N, src)`. For "render a run of top-level statements", concatenate
their source slices with newlines.

- **Module code** = the source slice of the module's function body / region.
- **Beautify** (optional, cosmetic): run `jsbeautifier.beautify(text)` if
  available; otherwise leave as-is. Beautify must never change semantics.

For **deobfuscation** (§7.6) you *rewrite* code. Do it as **text edits + reparse**
(tree-sitter CST is not meant for in-place mutation): compute a list of
`(start_byte, end_byte, replacement_str)` edits from the current parse, apply
them right-to-left to the source string, reparse, and repeat until a fixpoint or
a pass budget is hit.

---

## 7. The engine pipeline — `analyze(code, opts) -> ReconstructedProject`

Order of preference (first that yields modules wins):

1. **Source-map reconstruction** (best; original files + line numbers).
2. Whole-file string-array deobfuscation pre-pass (only if the cheap gate trips).
3. **Bundle unpacking**: webpack → esbuild → rollup/vite.
4. **Fallback**: treat the whole file as one module (still deob'd/beautified).

Detailed:

### 7.1 `detect.py` — bundler fingerprint

Regex over raw text (a cheap first guess; the unpacker that actually succeeds is
authoritative for the final label):

- `webpack` if `webpackChunk | webpackJsonp | __webpack_require__ | __webpack_modules__`.
- `vite` if `__vite__ | /@vite/`.
- `esbuild` if `__esbuild | __toESM( | __toCommonJS( | __commonJS( | __esm(`.
- `rollup` if `hasRequired[A-Z] | getDefaultExportFromCjs | Object.defineProperty(exports,'__esModule'`.
- else `unknown`.

### 7.2 `sourcemap.py` — source-map reconstruction

- Find an inline map: `//# sourceMappingURL=data:application/json;base64,<…>`
  (also accept non-base64 `data:` and a supplied external map JSON).
- Parse the source map (v3): decode `mappings` VLQ only if you need positions;
  for reconstruction you mainly need **`sourcesContent`** + `sources`. If
  `sourcesContent` is present, emit one module per source with its original
  content and path (`clean_source_path` strips `webpack://`, leading `./`, null
  bytes). Set `used_source_map=True`, `from_source_map=True`.
- If a map exists but has no `sourcesContent`, warn and ignore it.

### 7.3 `unpack/webpack.py`

Extract `{id: fn}` / `[fn]` module registries. Handle:

- **chunk-push**: `(self.webpackChunkX=…).push([[ids],{id:fn}, runtime?])` —
  collect from the object/array in `arguments[0]` array elements.
- **legacy**: `webpackJsonp([ids],{id:fn},…)`.
- **named registry**: `var __webpack_modules__ = {…}` (and
  `x.__webpack_modules__ = {…}` assignments).
- **bootstrap IIFE** (fallback 1): first `(function(modules){…})(ARG)` — collect
  from `ARG` if it's an object/array of functions.
- **minified registry** (fallback 2): the largest object whose values are *all*
  functions (score = count of function-valued props, ≥2). **Guard (important,
  correct-or-inert):** only accept it if that object **dominates the file** —
  its byte span ≥ 20% of total source. Otherwise a small incidental helper table
  (e.g. Closure/BOQ) would be mistaken for a registry and *discard the real
  code*. If no positions available, require span ≥ 2000 bytes.

For each module: id = key (string/number/identifier name) or array index; the
fn's 3rd param name is the `__webpack_require__` local. **requires**: parse the
module body and collect `req(id)` string/number args where `req` is that param,
plus `req.bind(req, id)` (dynamic import) and `req.t(id)`.

Dedupe modules by id (keep first).

### 7.4 `unpack/esbuild.py`

Two signals, prefer #1:

1. **Banner segmentation** (non-minified): esbuild emits `// <path>` line
   comments (one per module) before each module. Collect line comments whose
   trimmed text is *path-like* — matches `.*\.(c|m)?[jt]sx?$`, no whitespace, not
   a URL. Assign each top-level statement to the nearest preceding banner. **Merge
   regions that share the same path** (esbuild can emit a path's banner twice
   when its output is split). Need ≥2 distinct path-regions, else return none.
2. **Structural wrappers** (survives minification): calls
   `X({ "src/foo.js"(exports, module){…} })` and `X({ "src/a.js"(){…} })` — an
   object with a **single** string-keyed method/function whose key is path-like.
   Lift each inner function body as a module id=key. Need ≥2, else none.

**requires**: esbuild rewrites `require("./x")`→`require_x()` and lazy ESM
init→`init_x()`. Build a map `helperLocal → path` from
`var <local> = X({ "path"(){} })` declarators, then in each module collect calls
to those locals (→ that path), plus surviving `import("…")` / `require("…")`.

### 7.5 `unpack/rollup.py` (also Vite production)

Rollup's default output is scope-hoisted with **no module boundaries** — return
none (single-module fallback) rather than invent splits. Only two real signals:

1. **`@rollup/plugin-commonjs` wrappers**: `function require<Name>(){ if
   (hasRequired<Name>) return <v>; hasRequired<Name>=1; <body…>; return <v>; }`.
   Detect a `function_declaration` whose name matches `^require[A-Z_$]` and whose
   first statement is `if (hasRequired…) return …`. Module = the body with the
   guard boilerplate (`if…return`, `hasRequired=1`, trailing `return`) stripped;
   id = name minus `require`, lowercased first char.
2. **Banner regions** (shared with esbuild §7.4 #1), when a build preserves them.

Need ≥2 modules, else none.

### 7.6 `deobfuscate.py`

Rewrite passes (text-edit + reparse loop, §6). Order: string-array decode →
constant fold → member normalize. Each is best-effort and must be **inert on
failure**.

- **Constant folding**: `"ab"+"cd"` → `"abcd"` (string literal `+` chains);
  fold nested. Un-hides split URLs/keys.
- **Member normalization**: `a["b"]` → `a.b` when the key is an identifier-safe
  string literal (`subscript_expression` with a `string` index matching
  `^[A-Za-z_$][\w$]*$` → `member_expression`).
- **String-array decoding** (obfuscator.io style) — the complex one:
  - Detect a string array `var _a = ['x','y',…]` + a decoder
    `function _d(i){ return _a[i - K]; }` (direct, offset, getter-array,
    one-level alias, self-reassigning forms). Replace `_d(0x1)` calls with the
    resolved string literal.
  - **Bail (leave untouched)** on runtime-**rotated** arrays (a shuffle IIFE that
    `push(shift())`s the array) and RC4/base64 decoders. Never emit a guessed
    value. This is the sharpest expression of the prime directive; port the
    guards faithfully or omit rotated/RC4 handling entirely (still inert).
  - There is also a **whole-file pre-pass** used before unpacking (step 2 of the
    pipeline), gated by a cheap "looks obfuscated" check so it's a no-op normally.

If reimplementing string-array decoding is too costly initially, ship **constant
folding + member normalization only**; that already reassembles most split
secrets. Add array decoding later. (It's gated behind acceptance tests you can
skip at first.)

### 7.7 `graph.py`

Nodes = modules; edges = `{from: module.id, to: dep}` for each `dep` in
`module.requires` that resolves to a known module id (exact id, or basename
match). Emit `{nodes, edges}`.

---

## 8. Analyzers

Each analyzer exposes `extract_<x>(project) -> report` and a single-module
`extract_from_code(code, module_id)`. They consume the **reconstructed**
(deobfuscated) modules, so split strings are already joined.

### 8.1 `endpoints.py`

Reconstruct request targets instead of grepping. For each module, find calls and
resolve their URL argument to a string by **const-propagation**:

- Resolve an expression to a (possibly partial) string: string literal →
  its value; identifier → follow its binding's initializer (via §5); `a + b` →
  concat resolved parts; template string → join quasis + resolved `${…}`
  (unresolved `${…}` stays literally as `${…}` marking a dynamic part).
- Detect call kinds:
  - `fetch(url, {method, body, headers})`, `axios(url)` / `axios.get/post/…`,
  - `new XMLHttpRequest(); x.open(method, url)`,
  - jQuery `$.ajax({url,type})` / `$.get` / `$.post`,
  - `new WebSocket(url)` → kind `websocket`,
  - tagged template `gql`/`graphql` → GraphQL op (`query X`/`mutation X`).
- Extract HTTP method (default GET; from axios method / xhr.open / options),
  query params (from `?a=&b=` and `URLSearchParams`), body params.
- Also emit lower-confidence `string` endpoints: bare URL-ish string literals
  (`https://…`, `wss://…`, `/path`).
- Confidence: high if from a real call with a resolved target; medium for bare
  strings; low for heavily dynamic.

### 8.2 `secrets.py`

Provider table + generic entropy detection over string literals (and
name-context: the variable/property name a string is assigned to).

- **Providers** (regex + label + severity + classification): Stripe
  `sk_live`/`sk_test` (critical, sensitive) vs `pk_live`/`pk_test` (low,
  **public**); AWS `AKIA…` (high); GitHub `ghp_`/`gho_`/… (critical); Slack
  `xox[baprs]-…`; Google API `AIza…` — **public/low when it looks like a
  Firebase web config**; SendGrid `SG.…`; Twilio `SK…`; npm `npm_…`; Mailgun;
  private keys `-----BEGIN … PRIVATE KEY-----`; JWT `eyJ…` (decode header/payload
  base64url for `alg` + `exp`, report expiry); basic-auth URLs
  `scheme://user:pass@host`.
- **Classification** is the headline feature: publishable/echo-only keys →
  `public`/low so they don't bury real leaks; secret keys/tokens →
  `sensitive`/critical|high.
- **Generic**: high-Shannon-entropy strings whose *assignment name* contains
  secret-ish words (`token|secret|key|password|apikey|auth`), gated to cut FPs.
- **FP guards**: placeholder values (`YOUR_API_KEY`, `xxxx`, `<…>`), obvious
  hostnames/paths, too-short values.
- Redact previews by default (`ghp_ab…6789`, keep first/last few chars);
  `show_values` reveals. Report `module`, `line`, and a one-line `reason`.

### 8.3 `taint.py` — source→sink (the core; port carefully)

Per module, then linked across modules. This is the highest-value, hardest part.
Implement `analyze_module_taint(code, module_id, ctx=None) -> {findings,
export_taint}` and a project driver `extract_taint(project)`.

**State (per module):** sets/dicts keyed by node identity (§4.2):
`tainted_decls`, `source_labels` (node→label), `event_params`,
`taint_returning` (fn ids returning tainted), `import_bindings`
(id→{from,name}), `export_specs`, `tainted_props` (root node → set of dotted
paths; `*` = whole/any), `this_owner_by_node` (this-node → owner).

**Sources** (`source_label(node)`): `location`, `location.href/search/hash/…`,
`document.URL/documentURI/cookie/referrer`, `window.name`, and the param of a
`message` event handler (seed the whole event object tainted so
`const {data}=e` works; direct `e.data`/`e.origin` keep precise labels).

**Sinks:**
- assignment sinks: `*.innerHTML`/`outerHTML`, `location`/`location.href`,
  `.src` on script, `document.cookie` (context-dependent), `insertAdjacentHTML`
  target, etc.
- call sinks: `eval`, `Function`/`new Function`, `setTimeout`/`setInterval` with
  string arg, `document.write`/`writeln`, `element.insertAdjacentHTML`,
  `location.assign`/`replace`, `$(…).html(…)`, `el.setAttribute('href'|'src',…)`.
- `dangerouslySetInnerHTML: {__html: x}` (JSX/object).
- **prototype pollution** heuristic: computed assignment
  `obj[k] = …` where `k` is tainted.

**`taint_of(node, scope) -> {tainted, source}`** (recursive, depth-guarded ~40):
- source match → tainted.
- identifier → its binding in `tainted_decls`? or an imported binding whose
  source module export is tainted (`ctx`)?
- template string / `a + b` / `&&`/`||`/ternary → tainted if any operand is.
- **member/subscript (deep paths)**: first recurse into the object (a tainted
  object or tainted *prefix* subtree taints the read). Then resolve the full
  chain to `{root_binding_or_this_owner, path[]}` (dynamic segments → `*`) and
  check `tainted_props[root]` with `path_tainted()` (exact dotted match, or a
  wildcard-`*` match at equal depth; `'*'` alone = whole object). Also handle a
  namespace-import member `ns.foo` via `ctx`.
- `new URL(x)` / `new URLSearchParams(x)` → tainted if any arg is.
- calls: **sanitizers** (`encodeURIComponent`,`encodeURI`,`escape`,`btoa`) →
  clean; **preserve** (`decodeURIComponent`,`decodeURI`,`unescape`,`atob`,
  `String`,`JSON`) → tainted if arg is; `JSON.parse(x)` → taint of x; **string
  methods** (`slice,substring,replace,split,join,concat,toLowerCase,…`) → taint
  of the receiver; a locally-defined function known to return tainted
  (`taint_returning`) → tainted.

**Collection pass** builds edges (then a fixpoint applies them):
- `assign_edges` (target binding ← rhs), incl. `var x = {…}` also creating a
  **seed edge** (object-literal initializer, §deep-paths).
- `call_edges` (interprocedural: tainted arg → callee's param binding).
- `member_edges` for `a.b.c = rhs`: resolve to `{root, path}` and record the
  dotted path in `tainted_props[root]`.
- `destructure_edges`: tainted rhs taints every bound name.
- `return_edges`: a function whose any return is tainted → `taint_returning`.
- `seed_edges`: object-literal initializers **and class field defaults**
  (`class C { data = src }`, incl. nested objects and `#private`) — seed dotted
  paths, keyed on the **class node** so `this.data`/`this.cfg.url` reads resolve
  across every method/instance. Recurse into nested object literals.
- imports/exports for cross-module linking (ESM `import/export`, CJS
  `exports.x`/`module.exports`, webpack `__webpack_require__.d(exports,{…})`).

**this-owner** (`nearest_this_owner`): class methods and class-field arrows share
the enclosing **class** node (so `this.x` in one method links to another method
of the same instance); plain nested functions rebind `this` (own node); arrows
are transparent (climb through them).

**Fixpoint**: iterate (≤12) applying all edge kinds — assign, call-param,
return, member-path, seed-path, destructure — until no state changes.

**Sink scan**: walk assignments/calls/new/JSX; for each sink, if its dangerous
operand `taint_of(...)` is tainted, emit a finding. Plus: every `message` event
handler that never reads `event.origin` → a low-confidence `postmessage`
finding.

**Cross-module** (`extract_taint(project)`): resolve an import specifier to a
module id (exact id, else basename). Run a **global export-taint fixpoint**: for
each module compute its tainted exports given the current global table; repeat
until stable; then collect findings from every module with the final `ctx`.
Dedupe findings by `(vuln,sink,source,module,line)`; sort by severity.

Severity map: code-injection→critical, dom-xss/open-redirect→high,
prototype-pollution/postmessage→medium (postmessage-missing-origin→low
confidence).

### 8.4 `routes.py`

Find SPA route configs and reconstruct **full nested paths**:

- Find object literals with a string `path` property; climb parent
  `children`/`routes` arrays to prepend ancestor paths (so a child under
  `/admin` becomes `/admin/users/:id/edit`).
- Frameworks: React Router (`path`+`element`/`component`+`children`), Vue
  (`path`+`children`), Angular (`path`+`loadChildren`/`component`), Next
  (`__BUILD_MANIFEST`/`sortedPages` string arrays).
- Flags: `lazy` (`loadChildren`/`lazy`/dynamic import), `redirect` (`redirectTo`
  → `→ /target`), `dynamic` (`:param`, `[param]`, `*`).
- Confidence high when route-ish siblings present.

---

## 9. Frontends & outputs

### 9.1 CLI (`cli.py`, argparse)

Commands (each takes `<input>` = file | directory | `.har`):
`analyze, endpoints, routes, secrets, taint, export, report, snapshot, diff,
watch, web, capture`. Common flags: `-o/--out`, `--json`, `--min-severity`,
`--min-confidence`, `--show-values`, `--no-deobfuscate`, `--map`, `--name`.

Input loading: a `.js` file; a directory (glob `*.js`); a **HAR** (parse JSON,
take each entry whose response MIME is JS, use `response.content.text`). Default
output dir `jscope-out/` (report→`jscope-report/`, export→`jscope-export/`,
snapshot→`jscope-snapshot.json`).

`analyze` writes `reconstructed/<module>.js`, `manifest.json`, `graph.json`,
`index.json`. Match the reference table/tty output format for parity where easy,
but JSON outputs are the real contract.

### 9.2 HTML report (`report.py`)

One **self-contained** HTML file (no external assets): a stat dashboard + tabs
(Overview/Routes/Endpoints/Secrets/Taint/Files) with search + severity filters.
**XSS-safe by construction**: embed all findings as JSON inside
`<script type="application/json">` (escape `<`/`>`), and render into the DOM via
`textContent`/`createElement` only — never string-concatenated HTML. Theme-aware
via `prefers-color-scheme`. Also emit `report.json`.

### 9.3 Web app (`webapp/`) — Python backend, no Node

- Backend: `http.server.ThreadingHTTPServer` **bound to `127.0.0.1`** only.
  JSON API (all POST): `/api/scan` (inputs), `/api/ingest` (local path),
  `/api/fetch` (gated — see below), `/api/report`, `/api/export`,
  `/api/snapshot`, `/api/diff`, `/api/capture`. `runScan(inputs)` aggregates all
  analyzers into one result (report input + module detail + graph).
- Frontend: **reuse the reference `packages/web/public/` as-is** — it is vanilla
  browser JS/HTML/CSS (no Node, no bundler); it just calls the JSON API. Serve
  those static files. (Only the *backend* language changes.)
- **Fetch mode is opt-in and gated**: the `/api/fetch` handler must `403` unless
  the request carries an explicit `authorized: true`. It fetches a URL's own
  `<script src>` + inline scripts at **depth 0 (no crawling)**, with
  concurrency/timeout/size caps, using `urllib`. Auto source-map recovery:
  fetch a referenced `//# sourceMappingURL`, and if none, probe `<script>.map`
  (validate it's a real map before use).

### 9.4 Export (`export.py`)

Pure functions over endpoints+routes: `to_postman` (Collection v2.1),
`to_openapi` (3.0; templatize `${x}`/`:x`/`[x]` → `{x}`), `to_wordlists`
(deduped/sorted `paths.txt`,`params.txt`,`urls.txt`). Filter out non-HTTP
"endpoints" (GraphQL ops, `ws://`) so wordlists stay clean.

### 9.5 Snapshot + diff (`diff.py`)

`snapshot`: reduce findings to **build-stable identity keys** (endpoint=
`method url kind`, secret=`type preview`, taint=`vuln source sink` — no line
numbers / minified ids). `diff(old,new)`: set difference → added/removed per
category + module deltas. Optional self-contained HTML diff.

### 9.6 Watch

`watch <input> --interval N`: scan, snapshot, diff vs a stored baseline under
`--state`, alert on NEW findings; `--webhook` POSTs a summary (Slack/Discord/
generic JSON). `--fetch --authorized` for the gated URL-list path. `--interval 0`
= run once (for cron).

### 9.7 Capture (CDP) — optional, do last

A zero-dependency CDP client over a raw WebSocket (Python `websocket`-free: you
can implement the tiny CDP handshake with `socket`+`http`, or allow the stdlib
`asyncio`+a minimal WS). Connect to a Chrome started with
`--remote-debugging-port`, enable `Debugger`, collect `Debugger.scriptParsed`
+ `Debugger.getScriptSource`. This observes the user's own manual browsing (no
crawling). Mark **optional** — ship analysis first.

---

## 10. Acceptance tests (concrete targets from the reference build)

Copy the reference `examples/` fixtures verbatim (they are the behavioral
contract). Your port should reproduce these. Numbers below are exact outputs of
the reference build; treat them as targets (±small drift acceptable only if you
can justify it, given "correct-or-inert").

**`analyze examples/app.bundle.js`** → bundler `webpack`, **2 modules**; module
`423` requires `556`; a graph edge `423 → 556`.

**`endpoints examples/api-client.js`** → **9 endpoints**, including:
`GET https://api.acme.dev/v3/orders?status=${status}` (axios, params limit,page),
`POST https://api.acme.dev/v3/users` (fetch),
`DELETE https://api.acme.dev/v3/sessions/${id}` (xhr),
`POST query Orders` (graphql), `GET wss://rt.acme.dev/stream` (websocket),
`POST /legacy/auth/login` (jquery), plus 3 lower-confidence `string` URLs.

**`routes examples/spa-routes.js`** → **7 routes**, including the nested
`/admin/users/:id/edit` (dynamic), `/admin/billing/export` (angular lazy), and a
redirect `/old-dashboard → /admin`.

**`secrets examples/config.leak.js`** → **7 findings, 5 sensitive**:
`github-token` (CRIT), `stripe-secret-key` (CRIT), `aws-access-key-id` (HIGH),
`basic-auth-url` (HIGH), `jwt` (LOW, decoded, expired 2020-09-13),
`google-api-key` (LOW, **public** — Firebase), `stripe-publishable-key` (LOW,
**public**).

**`taint examples/dom-sinks.js`** → **6 findings**:
`code-injection: location.hash → eval` (CRIT),
`dom-xss: location.hash → innerHTML` (HIGH),
`dom-xss: location.search → document.write` (HIGH, interprocedural),
`dom-xss: postMessage event.data → innerHTML` (HIGH),
`open-redirect: location.search → location.href` (HIGH),
`postmessage: missing event.origin check` (MED/low-confidence).

**`report examples`** → **5 files: 17 endpoints, 8 secrets, 6 taint findings**.

**Segmentation unit targets** (build small fixtures; these mirror real bundler
output):
- esbuild bundle with `// src/index.ts` / `// src/utils.ts` banners → modules
  keyed by those paths; a repeated banner for one path **merges** into one
  module; `require_x()` → a require edge to that path.
- esbuild minified `X({ "a.js"(){…} }) … X({ "b.js"(){…} })` → modules `a.js`,
  `b.js`.
- rollup `@rollup/plugin-commonjs` `requireDep`/`hasRequiredDep` wrappers →
  module `dep`.
- **Inert cases (must NOT split):** plain scope-hoisted rollup output → 1 module;
  a large file containing a small `{a:()=>…,b:()=>…}` helper table → 1 module
  (the real code preserved, not discarded).

Also port the taint precision tests: untainted deep siblings (`o.a.b` tainted
must not flag `o.a.d`), sanitized values, constant strings, and untainted
sibling exports/props must produce **no** findings.

Reference build: 92 unit tests, all passing. Aim for parity on the behaviors
above before adding breadth.

---

## 11. Build order (milestones)

1. **Parsing + helpers + scope** (§4–5) with tests on tiny snippets. Nothing
   else works without solid `get_binding` and member/subscript handling.
2. **Model + pipeline skeleton + single-module fallback** (§3, §7 minus
   unpackers) → `analyze` returns one module; wire a trivial CLI.
3. **Secrets** (§8.2) — self-contained, great first analyzer; hit the
   `config.leak.js` target.
4. **Endpoints** (§8.1) + **routes** (§8.4) → hit those targets.
5. **Taint** (§8.3) — variables → concat/templates → functions → object/deep
   paths → this → field-defaults → cross-module, adding the precision tests at
   each step. This is the bulk of the work.
6. **Bundle unpackers** (§7.3–7.5) + **graph** + **detect** → segmentation
   targets. Then **source maps** (§7.2).
7. **Deobfuscation** (§7.6): constant fold + member normalize first; string-array
   decoding last (or defer — keep it inert).
8. **Frontends**: HTML report → export → snapshot/diff → web app → watch →
   capture (optional).

Ship each milestone with its tests green before moving on.

---

## 12. Fidelity notes & gotchas

- **tree-sitter `subscript_expression` ≠ `member_expression`.** The single most
  common porting bug. Every place the reference checks a Babel
  `MemberExpression` must consider both node types (static `a.b` and computed
  `a[b]`).
- **Node identity.** Reference code keys taint/scope state on AST node objects.
  In Python use `(start_byte, end_byte)` tuples (stable within one parse) or the
  declaration node itself.
- **No code generator needed.** Render via source slices; rewrite via
  text-edit + reparse. Don't try to mutate the CST in place.
- **Comments are in-tree** in tree-sitter (not a side channel). Banner
  segmentation reads `comment` nodes' positions/text.
- **Correct-or-inert everywhere.** When unsure, don't split, don't decode, don't
  flag. The reference's webpack "registry must dominate the file" guard and the
  string-array "bail on rotated/RC4" behavior are load-bearing — port them or
  omit the risky feature; never approximate it into false positives.
- **Cross-module & fixpoints.** Both taint (per-module and project-level export
  taint) and the module graph rely on fixpoint iteration with small bounds
  (12 / 8). Keep the bounds; they prevent runaway loops on pathological input.
- **Performance.** Large real bundles (~1 MB) are common. Reparsing on every
  deob edit is the main cost — batch edits per pass and cap passes. tree-sitter
  parsing itself is fast; the reference spends most time in deobfuscation.
- **The frontend is reusable.** `packages/web/public/` is plain browser code;
  serve it unchanged from the Python backend — only the server and API handlers
  are rewritten.
- **JSON output is the contract.** Keep `manifest.json` / findings field names
  identical so the reference's fixtures and any downstream tooling still apply.

---

*This spec describes JScope's behavior and algorithms as of the reference
TypeScript build. The reference `README.md`, `docs/USAGE.md`, `CONTEXT.md`, and
the `examples/` fixtures are the authoritative description of expected behavior;
when in doubt, match their observable output.*
