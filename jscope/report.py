"""Self-contained HTML report (§9.2).

XSS-safe by construction: all findings are embedded as JSON inside a
<script type="application/json"> block (with </ escaped) and rendered into the
DOM via textContent/createElement only — never string-concatenated HTML.
"""
from __future__ import annotations

import json

from jscope.core.model import ReconstructedProject


def build_results(project: ReconstructedProject) -> dict:
    """Run every analyzer and aggregate into one results dict."""
    from jscope import endpoints, libraries, routes, secrets, taint

    eps = endpoints.extract_endpoints(project)
    warnings = list(project.warnings)
    warnings.extend(_degraded_warnings(project, eps))

    return {
        "source": project.source,
        "bundler": project.bundler,
        "used_source_map": project.used_source_map,
        "warnings": warnings,
        "modules": [
            {"id": m.id, "name": m.name, "path": m.path, "size": m.size,
             "requires": m.requires, "bundler": m.bundler,
             "framework_hints": m.framework_hints}
            for m in project.modules
        ],
        "graph": project.graph,
        "endpoints": eps,
        "routes": routes.extract_routes(project),
        "secrets": secrets.extract_secrets(project),
        "taint": taint.extract_taint(project),
        "libraries": libraries.extract_libraries(project),
    }


def _degraded_warnings(project: ReconstructedProject, eps: list) -> list[str]:
    """Honest signal when analysis is operating in a degraded regime — e.g.
    heavy minification defeats const-propagation, so endpoints resolve to bare
    strings instead of method+params."""
    warns: list[str] = []
    if not project.used_source_map:
        minified = sum(1 for m in project.modules if _is_minified(m.code))
        if project.modules and minified / len(project.modules) > 0.5:
            warns.append(
                "input is heavily minified: variable/call reconstruction is "
                "degraded (endpoints may resolve to bare strings, not full "
                "method+params). Provide a source map for full fidelity.")
    if eps:
        low = sum(1 for e in eps if e.get("confidence") != "high")
        if low / len(eps) > 0.8:
            warns.append(
                f"{low}/{len(eps)} endpoints are low-confidence (bare strings) — "
                "treat as leads, not resolved calls.")
    return warns


def _is_minified(code: str) -> bool:
    if not code:
        return False
    lines = code.split("\n", 400)
    sample = lines[:400]
    avg = sum(len(ln) for ln in sample) / max(len(sample), 1)
    return avg > 250 or (len(sample) <= 2 and len(code) > 2000)


def _escape_json_for_html(data: dict) -> str:
    raw = json.dumps(data, ensure_ascii=False)
    # neutralize </script> and HTML-significant chars inside a JSON script block
    return (raw.replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029"))


def render_html(results: dict) -> str:
    payload = _escape_json_for_html(results)
    counts = {
        "endpoints": len(results.get("endpoints", [])),
        "routes": len(results.get("routes", [])),
        "secrets": len(results.get("secrets", [])),
        "taint": len(results.get("taint", [])),
        "libraries": sum(1 for f in results.get("libraries", []) if f.get("vulnerable")),
        "modules": len(results.get("modules", [])),
    }
    return _TEMPLATE.replace("__DATA__", payload).replace(
        "__TITLE__", _html_escape(str(results.get("source", "JScope Report")))
    ).replace("__SUMMARY__", json.dumps(counts))


def _html_escape(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>JScope — __TITLE__</title>
<style>
  :root {
    --bg:#ffffff; --fg:#1a1a1a; --muted:#666; --card:#f6f7f9; --border:#e2e4e8;
    --accent:#2563eb; --crit:#b91c1c; --high:#c2410c; --med:#a16207;
    --low:#2563eb; --info:#555; --public:#16a34a;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg:#0d1117; --fg:#e6edf3; --muted:#9aa4b2; --card:#161b22;
      --border:#30363d; --accent:#58a6ff; --crit:#f85149; --high:#ff7b39;
      --med:#d29922; --low:#58a6ff; --info:#8b949e; --public:#3fb950;
    }
  }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;
         background:var(--bg); color:var(--fg); }
  header { padding:20px 24px; border-bottom:1px solid var(--border); }
  h1 { margin:0; font-size:18px; }
  .sub { color:var(--muted); font-size:13px; margin-top:4px; }
  .stats { display:flex; flex-wrap:wrap; gap:12px; padding:16px 24px; }
  .stat { background:var(--card); border:1px solid var(--border);
          border-radius:10px; padding:12px 16px; min-width:90px; }
  .stat .n { font-size:22px; font-weight:700; }
  .stat .l { color:var(--muted); font-size:12px; text-transform:uppercase;
             letter-spacing:.04em; }
  nav { display:flex; gap:4px; padding:0 24px; border-bottom:1px solid var(--border);
        flex-wrap:wrap; }
  nav button { background:none; border:none; color:var(--muted); padding:10px 14px;
               cursor:pointer; font-size:14px; border-bottom:2px solid transparent; }
  nav button.active { color:var(--fg); border-bottom-color:var(--accent); }
  main { padding:16px 24px 60px; }
  .toolbar { display:flex; gap:8px; margin-bottom:12px; flex-wrap:wrap; }
  input[type=search], select { background:var(--card); color:var(--fg);
    border:1px solid var(--border); border-radius:8px; padding:7px 10px; font-size:13px; }
  input[type=search] { flex:1; min-width:180px; }
  table { width:100%; border-collapse:collapse; }
  th,td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border);
          vertical-align:top; font-size:13px; }
  th { color:var(--muted); font-weight:600; position:sticky; top:0; background:var(--bg); }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px;
         word-break:break-all; }
  .badge { display:inline-block; padding:1px 8px; border-radius:20px; font-size:11px;
           font-weight:600; border:1px solid currentColor; }
  .sev-critical{color:var(--crit)} .sev-high{color:var(--high)}
  .sev-medium{color:var(--med)} .sev-low{color:var(--low)} .sev-info{color:var(--info)}
  .cls-public{color:var(--public)} .cls-sensitive{color:var(--crit)}
  .empty { color:var(--muted); padding:24px 0; }
  .wrap { overflow-x:auto; }
</style>
</head>
<body>
<header>
  <h1>JScope Report</h1>
  <div class="sub" id="sub"></div>
</header>
<div class="stats" id="stats"></div>
<nav id="nav"></nav>
<main>
  <div class="toolbar">
    <input type="search" id="search" placeholder="Filter…">
    <select id="sev">
      <option value="">All severities</option>
      <option value="critical">critical</option>
      <option value="high">high</option>
      <option value="medium">medium</option>
      <option value="low">low</option>
    </select>
  </div>
  <div class="wrap"><div id="view"></div></div>
</main>

<script type="application/json" id="data">__DATA__</script>
<script>
(function(){
  var DATA = JSON.parse(document.getElementById('data').textContent);
  var SUMMARY = __SUMMARY__;
  var TABS = ['overview','routes','endpoints','secrets','taint','libraries','files'];
  var state = { tab:'overview', q:'', sev:'' };

  function el(tag, attrs, kids){
    var n = document.createElement(tag);
    if(attrs) for(var k in attrs){
      if(k==='class') n.className = attrs[k];
      else n.setAttribute(k, attrs[k]);
    }
    (kids||[]).forEach(function(c){
      n.appendChild(typeof c==='string' ? document.createTextNode(c) : c);
    });
    return n;
  }
  function badge(text, cls){ return el('span',{class:'badge '+cls},[String(text)]); }

  // stats
  var stats = document.getElementById('stats');
  [['endpoints','Endpoints'],['routes','Routes'],['secrets','Secrets'],
   ['taint','Taint'],['libraries','Vuln libs'],['modules','Modules']].forEach(function(p){
    stats.appendChild(el('div',{class:'stat'},[
      el('div',{class:'n'},[String(SUMMARY[p[0]]||0)]),
      el('div',{class:'l'},[p[1]])
    ]));
  });
  document.getElementById('sub').textContent =
    'source: '+DATA.source+'  ·  bundler: '+DATA.bundler+
    (DATA.used_source_map?'  ·  source-map reconstructed':'');

  // nav
  var nav = document.getElementById('nav');
  TABS.forEach(function(t){
    var b = el('button',{},[t[0].toUpperCase()+t.slice(1)]);
    b.onclick = function(){ state.tab=t; render(); };
    b.dataset.tab = t;
    nav.appendChild(b);
  });

  document.getElementById('search').oninput = function(e){ state.q=e.target.value.toLowerCase(); render(); };
  document.getElementById('sev').onchange = function(e){ state.sev=e.target.value; render(); };

  function match(obj){
    var s = JSON.stringify(obj).toLowerCase();
    if(state.q && s.indexOf(state.q)<0) return false;
    if(state.sev && obj.severity && obj.severity!==state.sev) return false;
    return true;
  }

  function table(cols, rows, cellFns){
    if(!rows.length) return el('div',{class:'empty'},['No findings.']);
    var t = el('table');
    var thead = el('tr'); cols.forEach(function(c){ thead.appendChild(el('th',{},[c])); });
    t.appendChild(thead);
    rows.forEach(function(r){
      var tr = el('tr');
      cellFns.forEach(function(fn){ tr.appendChild(el('td',{},[fn(r)])); });
      t.appendChild(tr);
    });
    return t;
  }

  function render(){
    Array.prototype.forEach.call(nav.children, function(b){
      b.className = b.dataset.tab===state.tab?'active':'';
    });
    var view = document.getElementById('view');
    view.textContent='';
    var tab = state.tab;
    if(tab==='overview'){
      view.appendChild(el('p',{},['Bundler: '+DATA.bundler+'. Modules: '+SUMMARY.modules+
        '. Warnings: '+(DATA.warnings||[]).length+'.']));
      (DATA.warnings||[]).forEach(function(w){ view.appendChild(el('div',{class:'empty'},['⚠ '+w])); });
      return;
    }
    if(tab==='routes'){
      view.appendChild(table(['Path','Framework','Flags','Detail'],
        DATA.routes.filter(match),
        [function(r){return el('code',{},[r.path]);},
         function(r){return r.framework;},
         function(r){return (r.flags||[]).join(', ');},
         function(r){return r.detail||'';}]));
    } else if(tab==='endpoints'){
      view.appendChild(table(['Method','URL','Kind','Params','Conf','Module'],
        DATA.endpoints.filter(match),
        [function(r){return r.method;},
         function(r){return el('code',{},[r.url]);},
         function(r){return r.kind + (r.third_party ? ' · 3p' : '');},
         function(r){return (r.params||[]).join(', ');},
         function(r){return r.confidence;},
         function(r){return el('code',{},[String(r.module)]);}]));
    } else if(tab==='secrets'){
      view.appendChild(table(['Type','Severity','Class','Preview','Reason','Module'],
        DATA.secrets.filter(match),
        [function(r){return r.type;},
         function(r){return badge(r.severity,'sev-'+r.severity);},
         function(r){return badge(r.classification,'cls-'+r.classification);},
         function(r){return el('code',{},[r.preview]);},
         function(r){return r.reason||'';},
         function(r){return el('code',{},[String(r.module)]);}]));
    } else if(tab==='taint'){
      view.appendChild(table(['Vuln','Source','Sink','Severity','Conf','Module:Line'],
        DATA.taint.filter(match),
        [function(r){return r.vuln;},
         function(r){return el('code',{},[String(r.source)]);},
         function(r){return el('code',{},[String(r.sink)]);},
         function(r){return badge(r.severity,'sev-'+r.severity);},
         function(r){return r.confidence;},
         function(r){return el('code',{},[r.module+':'+r.line]);}]));
    } else if(tab==='libraries'){
      view.appendChild(table(['Library','Version','Severity','CVEs','Summary','Module'],
        (DATA.libraries||[]).filter(match),
        [function(r){return el('code',{},[r.library]);},
         function(r){return el('code',{},[String(r.version)]);},
         function(r){return badge(r.severity,'sev-'+r.severity);},
         function(r){return el('code',{},[(r.cves||[]).join(', ')||'—']);},
         function(r){return r.summary||'';},
         function(r){return el('code',{},[String(r.module)]);}]));
    } else if(tab==='files'){
      view.appendChild(table(['Id','Path','Size','Requires'],
        DATA.modules.filter(match),
        [function(r){return el('code',{},[String(r.id)]);},
         function(r){return el('code',{},[r.path]);},
         function(r){return String(r.size);},
         function(r){return String((r.requires||[]).length);}]));
    }
  }
  render();
})();
</script>
</body>
</html>
"""
