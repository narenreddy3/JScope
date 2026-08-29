"""Libraries / CVE analyzer (retire.js-style).

Detect a bundled JavaScript library and its version from banners, filenames, and
in-code version markers, then flag versions that fall inside known-vulnerable
ranges — reporting the CVEs. Correct on patched versions: a version at or above
the fix is reported as inventory only (info), never as vulnerable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from jscope.core.model import ReconstructedProject

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---------------------------------------------------------------------------
# Version comparison (loose semver: numeric components, pre-release ignored)
# ---------------------------------------------------------------------------

def _parse_ver(v: str) -> tuple[int, ...]:
    out: list[int] = []
    for part in re.split(r"[.\-+]", v):
        m = re.match(r"\d+", part)
        if not m:
            break
        out.append(int(m.group()))
    return tuple(out) or (0,)


def _lt(a: str, b: str) -> bool:
    pa, pb = _parse_ver(a), _parse_ver(b)
    n = max(len(pa), len(pb))
    pa += (0,) * (n - len(pa))
    pb += (0,) * (n - len(pb))
    return pa < pb


def _ge(a: str, b: str) -> bool:
    return not _lt(a, b)


def _in_range(version: str, vuln: dict) -> bool:
    below = vuln.get("below")
    at_or_above = vuln.get("atOrAbove")
    if below is not None and not _lt(version, below):
        return False
    if at_or_above is not None and not _ge(version, at_or_above):
        return False
    return True


# ---------------------------------------------------------------------------
# Detectors — patterns whose group(1) is the version. `requires` (if set) must
# appear in the blob before generic patterns are trusted.
# ---------------------------------------------------------------------------

@dataclass
class Detector:
    name: str
    patterns: list[str]
    requires: str | None = None
    # Patterns >= generic_from are "weak" (e.g. a bare `VERSION=`): the version
    # is only trusted if a strong anchor token sits within `window` chars of the
    # match — otherwise it may belong to a different library in the same bundle.
    anchor: str | None = None
    generic_from: int | None = None
    window: int = 400
    _compiled: list = field(default_factory=list)

    def compile(self):
        self._compiled = [re.compile(p, re.IGNORECASE) for p in self.patterns]
        return self


DETECTORS = [
    Detector("jquery", [
        r"jQuery JavaScript Library v(\d+\.\d+\.\d+)",
        r"jQuery v(\d+\.\d+\.\d+)",
        r"\bjquery[.\-/](\d+\.\d+\.\d+)",
        r"\.fn\.jquery\s*=\s*[\"'](\d+\.\d+\.\d+)",
    ]),
    Detector("angular", [
        r"AngularJS v(\d+\.\d+\.\d+)",
        r"\bangular[.\-/](\d+\.\d+\.\d+)",
        r"full:\s*[\"'](\d+\.\d+\.\d+)[\"']",
    ], requires="angular"),
    Detector("lodash", [
        r"@license[^\n]*lodash[^\n]*?v?(\d+\.\d+\.\d+)",
        r"\blodash[.\-/](\d+\.\d+\.\d+)",
        r"VERSION\s*=\s*[\"'](\d+\.\d+\.\d+)[\"']",
    ], requires="lodash", anchor="lodash", generic_from=2),
    Detector("bootstrap", [
        r"Bootstrap v(\d+\.\d+\.\d+)",
        r"\bbootstrap[.\-/](\d+\.\d+\.\d+)",
    ], requires="bootstrap"),
    Detector("moment", [
        r"//!\s*version\s*:\s*(\d+\.\d+\.\d+)",
        r"\bmoment[.\-/](\d+\.\d+\.\d+)",
    ], requires="moment"),
    Detector("handlebars", [
        r"Handlebars\.VERSION\s*=\s*[\"'](\d+\.\d+\.\d+)",
        r"\bhandlebars[.\-/](\d+\.\d+\.\d+)",
    ], requires="handlebars"),
    Detector("axios", [
        r"Axios v(\d+\.\d+\.\d+)",
        r"\baxios[.\-/](\d+\.\d+\.\d+)",
        r"VERSION\s*[:=]\s*[\"'](\d+\.\d+\.\d+)[\"']",
    ], requires="axios", anchor="axios", generic_from=2),
    Detector("dompurify", [
        r"DOMPurify[^\n]*?version\s*[:=]\s*[\"'](\d+\.\d+\.\d+)",
        r"\bpurify[.\-/](\d+\.\d+\.\d+)",
    ], requires="dompurify"),
    Detector("vue", [
        r"Vue\.version\s*=\s*[\"'](\d+\.\d+\.\d+)",
        r"\bvue[.\-/](\d+\.\d+\.\d+)",
    ], requires="vue"),
    Detector("react", [
        r"\breact[.\-/](\d+\.\d+\.\d+)",
    ], requires="react"),
]
for _d in DETECTORS:
    _d.compile()


# ---------------------------------------------------------------------------
# Vulnerability database (curated subset of well-known advisories)
# ---------------------------------------------------------------------------

VULN_DB: dict[str, list[dict]] = {
    "jquery": [
        {"atOrAbove": "1.0.0", "below": "1.9.0", "severity": "medium",
         "cves": ["CVE-2012-6708"],
         "summary": "Selector interpreted as HTML — XSS via $(userInput)"},
        {"atOrAbove": "1.4.0", "below": "3.0.0", "severity": "medium",
         "cves": ["CVE-2015-9251"],
         "summary": "XSS via cross-domain AJAX with text/javascript response"},
        {"atOrAbove": "1.0.0", "below": "3.4.0", "severity": "medium",
         "cves": ["CVE-2019-11358"],
         "summary": "Prototype pollution in jQuery.extend(true, {}, ...)"},
        {"atOrAbove": "1.2.0", "below": "3.5.0", "severity": "medium",
         "cves": ["CVE-2020-11022", "CVE-2020-11023"],
         "summary": "XSS via jQuery.htmlPrefilter / DOM manipulation methods"},
    ],
    "angular": [
        {"below": "1.8.0", "severity": "medium", "cves": ["CVE-2020-7676"],
         "summary": "angular.js XSS: sanitization bypass"},
        {"atOrAbove": "1.0.0", "below": "1.8.3", "severity": "medium",
         "cves": ["CVE-2022-25844"],
         "summary": "ReDoS in angular.js $resource / locale handling"},
    ],
    "lodash": [
        {"below": "4.17.12", "severity": "high", "cves": ["CVE-2019-10744"],
         "summary": "Prototype pollution in defaultsDeep"},
        {"below": "4.17.19", "severity": "high", "cves": ["CVE-2020-8203"],
         "summary": "Prototype pollution in _.set / _.zipObjectDeep"},
        {"below": "4.17.21", "severity": "high", "cves": ["CVE-2021-23337"],
         "summary": "Command injection via _.template"},
    ],
    "bootstrap": [
        {"atOrAbove": "3.0.0", "below": "3.4.1", "severity": "medium",
         "cves": ["CVE-2019-8331"],
         "summary": "XSS in data-template of tooltip/popover (Bootstrap 3)"},
        {"atOrAbove": "4.0.0", "below": "4.3.1", "severity": "medium",
         "cves": ["CVE-2019-8331"],
         "summary": "XSS in data-template of tooltip/popover (Bootstrap 4)"},
    ],
    "moment": [
        {"below": "2.29.2", "severity": "medium", "cves": ["CVE-2022-24785"],
         "summary": "Path traversal via crafted locale name"},
        {"below": "2.29.4", "severity": "high", "cves": ["CVE-2022-31129"],
         "summary": "ReDoS when parsing untrusted date strings"},
    ],
    "handlebars": [
        {"below": "4.5.3", "severity": "high", "cves": ["CVE-2019-19919"],
         "summary": "Prototype pollution via crafted template"},
        {"below": "4.7.7", "severity": "high",
         "cves": ["CVE-2021-23369", "CVE-2021-23383"],
         "summary": "RCE / prototype pollution in the template compiler"},
    ],
    "axios": [
        {"below": "0.21.1", "severity": "medium", "cves": ["CVE-2020-28168"],
         "summary": "SSRF via unexpected redirect handling"},
        {"below": "0.21.2", "severity": "high", "cves": ["CVE-2021-3749"],
         "summary": "ReDoS in trim / header parsing"},
        {"atOrAbove": "1.0.0", "below": "1.6.0", "severity": "medium",
         "cves": ["CVE-2023-45857"],
         "summary": "CSRF token leaked to third-party host via XSRF header"},
    ],
    "dompurify": [
        {"below": "2.0.17", "severity": "medium", "cves": ["CVE-2020-26870"],
         "summary": "XSS sanitization bypass"},
    ],
}


# ---------------------------------------------------------------------------
# Detection + matching
# ---------------------------------------------------------------------------

def _line_of_offset(code: str, offset: int) -> int:
    return code.count("\n", 0, offset) + 1


def _detect(code: str, path: str):
    """Return list of (library, version, line, evidence) detected in this code."""
    blob = code + "\n" + path
    low = blob.lower()
    found: list[tuple[str, str, int, str]] = []
    seen: set[str] = set()
    for det in DETECTORS:
        if det.name in seen:
            continue
        if det.requires and det.requires.lower() not in low:
            continue
        for i, rx in enumerate(det._compiled):
            m = rx.search(blob)
            if not m:
                continue
            # Weak/generic pattern (bare VERSION=) — only trust it if the
            # library's anchor token is within `window` chars of the match, so
            # a different library's version in the same bundle can't be stolen.
            if det.generic_from is not None and i >= det.generic_from and det.anchor:
                lo = max(0, m.start() - det.window)
                hi = min(len(low), m.end() + det.window)
                if det.anchor.lower() not in low[lo:hi]:
                    continue
            version = m.group(1)
            off = m.start()
            line = _line_of_offset(code, off) if off < len(code) else 1
            evidence = m.group(0)[:80]
            found.append((det.name, version, line, evidence))
            seen.add(det.name)
            break
    return found


def extract_from_code(code: str, module_id: str) -> list[dict]:
    findings: list[dict] = []
    for lib, version, line, evidence in _detect(code, module_id):
        vulns = VULN_DB.get(lib, [])
        matched = [v for v in vulns if _in_range(version, v)]
        if matched:
            for v in matched:
                findings.append({
                    "library": lib, "version": version,
                    "severity": v["severity"], "cves": list(v["cves"]),
                    "summary": v["summary"], "vulnerable_below": v.get("below"),
                    "vulnerable": True, "module": module_id, "line": line,
                    "evidence": evidence,
                })
        else:
            findings.append({
                "library": lib, "version": version, "severity": "info",
                "cves": [], "summary": "no known vulnerabilities in database"
                if lib in VULN_DB else "detected (not in vulnerability database)",
                "vulnerable_below": None, "vulnerable": False,
                "module": module_id, "line": line, "evidence": evidence,
            })
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f["library"]))
    return findings


def extract_libraries(project: ReconstructedProject) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple] = set()
    for m in project.modules:
        for f in extract_from_code(m.code, m.id):
            key = (f["library"], f["version"], tuple(f["cves"]), f["module"])
            if key in seen:
                continue
            seen.add(key)
            findings.append(f)
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9),
                                 f["library"], f["module"]))
    return findings
