"""Secrets analyzer (§8.2).

Provider table + generic entropy detection over string literals. The headline
feature is classification: publishable/echo-only keys -> public/low so they don't
bury real leaks; secret keys/tokens -> sensitive/critical|high.
"""
from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from jscope.core.model import ReconstructedProject
from jscope.core.parse import field, line_of, node_text, parse, string_value, unit, walk

# ---------------------------------------------------------------------------
# Provider table
# ---------------------------------------------------------------------------


@dataclass
class Provider:
    type: str
    regex: re.Pattern
    severity: str
    classification: str
    reason: str


PROVIDERS: list[Provider] = [
    Provider("stripe-secret-key", re.compile(r"^sk_(live|test)_[0-9a-zA-Z]{10,}$"),
             "critical", "sensitive", "Stripe secret key grants full API access"),
    Provider("stripe-publishable-key", re.compile(r"^pk_(live|test)_[0-9a-zA-Z]{10,}$"),
             "low", "public", "Stripe publishable key is meant to be public"),
    Provider("aws-access-key-id", re.compile(r"^(AKIA|ASIA)[0-9A-Z]{16}$"),
             "high", "sensitive", "AWS access key id - check for paired secret"),
    Provider("github-token", re.compile(r"^gh[porsu]_[0-9A-Za-z]{36,}$"),
             "critical", "sensitive", "GitHub token grants repo/account access"),
    Provider("slack-token", re.compile(r"^xox[baprs]-[0-9A-Za-z-]{10,}$"),
             "high", "sensitive", "Slack token grants workspace access"),
    Provider("google-api-key", re.compile(r"^AIza[0-9A-Za-z_\-]{35}$"),
             "medium", "sensitive", "Google API key"),
    Provider("sendgrid-key", re.compile(r"^SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}$"),
             "critical", "sensitive", "SendGrid API key"),
    Provider("twilio-key", re.compile(r"^SK[0-9a-fA-F]{32}$"),
             "high", "sensitive", "Twilio API key"),
    Provider("npm-token", re.compile(r"^npm_[0-9A-Za-z]{36}$"),
             "high", "sensitive", "npm access token"),
    Provider("mailgun-key", re.compile(r"^key-[0-9a-zA-Z]{32}$"),
             "high", "sensitive", "Mailgun API key"),
    Provider("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
             "critical", "sensitive", "Embedded private key"),
]

_JWT_RE = re.compile(r"^eyJ[0-9A-Za-z_\-]+\.eyJ[0-9A-Za-z_\-]+\.[0-9A-Za-z_\-]*$")
_BASIC_AUTH_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s:@]+@[^/\s]+")

_SECRET_NAME = re.compile(r"token|secret|key|password|passwd|apikey|api_key|auth|credential",
                          re.IGNORECASE)
# Google Tag Manager / analytics internal template prefixes — these are macro
# references (vtp_ = variable-template param, dlv_ = dataLayer var, aev_ = auto
# event var, etc.), never credentials. Suppress generic-secret hits on them.
_GTM_ARTIFACT = re.compile(r"^(vtp|dlv|aev|ecl|jsm|cvt|smm|gtes|__)_", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"your[_-]?api|xxxx+|<[^>]+>|example|placeholder|changeme|\.\.\.|"
    r"^(true|false|null|undefined)$|\$\{", re.IGNORECASE)

_FIREBASE_CONTEXT = re.compile(
    r"apiKey|firebaseapp\.com|authDomain|projectId|messagingSenderId|databaseURL")

# AWS secret access key: 40 chars, base64 alphabet. Broad on its own (a SHA-1
# hex or random id can match), so it is only flagged when either the name
# context says "secret access key" or an AKIA/ASIA access-key id sits nearby.
_AWS_SECRET_RE = re.compile(r"^[A-Za-z0-9/+=]{40}$")
_AWS_ID_RE = re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}")
_AWS_SECRET_NAME = re.compile(
    r"aws.{0,6}secret|secret.{0,6}access|secret.{0,6}key|SECRET_ACCESS_KEY",
    re.IGNORECASE)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _looks_like_aws_secret(value: str) -> bool:
    """40-char base64 with mixed case — excludes SHA-1 hex and lowercase ids."""
    if not _AWS_SECRET_RE.match(value):
        return False
    has_upper = any(c.isupper() for c in value)
    has_lower = any(c.islower() for c in value)
    has_special = "/" in value or "+" in value
    return (has_upper and has_lower) or has_special


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def redact(value: str, keep: int = 4) -> str:
    if len(value) <= keep * 2:
        return value[0] + "…" if value else ""
    return f"{value[:keep]}…{value[-keep:]}"


def extract_from_code(code: str, module_id: str, show_values: bool = False) -> list[dict]:
    u = unit(code)
    tree = u.tree
    src = u.src
    findings: list[dict] = []
    seen: set[tuple] = set()

    for node in walk(tree.root_node):
        if node.type not in ("string", "template_string"):
            continue
        value = string_value(node, src)
        if value is None or len(value) < 8:
            continue
        line = line_of(node)
        name_ctx = _assignment_name(node, src)

        finding = _classify(value, name_ctx, code)
        if finding is None:
            continue
        key = (finding["type"], value)
        if key in seen:
            continue
        seen.add(key)

        preview = value if show_values else redact(value)
        finding.update({
            "preview": preview,
            "module": module_id,
            "line": line,
        })
        findings.append(finding)

    _pair_aws_credentials(findings, tree.root_node, src, module_id, seen, show_values)

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 9), f["line"]))
    return findings


def _pair_aws_credentials(findings, root, src, module_id, seen, show_values):
    """If an AWS access-key id and a secret key co-occur in one module, treat
    them as a live credential pair: emit the secret (even without a name hint)
    and upgrade both to critical."""
    has_id = any(f["type"] == "aws-access-key-id" for f in findings)
    if not has_id:
        return  # a secret alone (no id) is still handled by name-context in _classify

    # With an id present, AWS-secret-shaped strings become meaningful even
    # without a name hint. Add any not already flagged.
    for node in walk(root):
        if node.type not in ("string", "template_string"):
            continue
        value = string_value(node, src)
        if value is None or not _looks_like_aws_secret(value):
            continue
        # Reject low-entropy placeholders (all-x, repeated chars) — but NOT a
        # real high-entropy key that merely contains a word like "example".
        if shannon_entropy(value) < 3.0:
            continue
        key = ("aws-secret-access-key", value)
        if key in seen:
            continue
        seen.add(key)
        preview = value if show_values else redact(value)
        findings.append({
            "type": "aws-secret-access-key", "severity": "critical",
            "classification": "sensitive",
            "reason": "paired secret",  # finalized below
            "preview": preview, "module": module_id, "line": line_of(node),
        })

    # Only a real PAIR (id + secret) escalates to critical.
    has_secret = any(f["type"] == "aws-secret-access-key" for f in findings)
    if not has_secret:
        return  # lone access-key id stays HIGH

    pair_reason = "AWS credential pair (access-key id + secret) — live credential"
    for f in findings:
        if f["type"] in ("aws-access-key-id", "aws-secret-access-key"):
            f["severity"] = "critical"
            f["reason"] = pair_reason


def _classify(value: str, name_ctx: str, code: str) -> dict | None:
    # Provider table (exact-ish match)
    for p in PROVIDERS:
        if p.regex.search(value):
            classification = p.classification
            severity = p.severity
            reason = p.reason
            typ = p.type
            # Google API key that looks like Firebase web config -> public/low
            if typ == "google-api-key" and _FIREBASE_CONTEXT.search(code):
                classification = "public"
                severity = "low"
                reason = "Google API key in Firebase web config (public by design)"
            return {"type": typ, "severity": severity,
                    "classification": classification, "reason": reason}

    # AWS secret access key by name context (pairing handled in post-pass)
    if _looks_like_aws_secret(value) and name_ctx and _AWS_SECRET_NAME.search(name_ctx):
        return {"type": "aws-secret-access-key", "severity": "high",
                "classification": "sensitive",
                "reason": "AWS secret access key (by variable name)"}

    # JWT
    if _JWT_RE.match(value):
        return _classify_jwt(value)

    # basic-auth URL
    if _BASIC_AUTH_RE.match(value):
        return {"type": "basic-auth-url", "severity": "high",
                "classification": "sensitive",
                "reason": "URL embeds credentials (user:pass@host)"}

    # Generic entropy + secret-ish name
    if name_ctx and _SECRET_NAME.search(name_ctx) and not _PLACEHOLDER.search(value):
        if _looks_like_hostpath(value):
            return None
        # GTM/analytics macro references (vtp_/dlv_/aev_…) are not secrets.
        if _GTM_ARTIFACT.search(name_ctx) or _GTM_ARTIFACT.search(value):
            return None
        ent = shannon_entropy(value)
        if ent >= 3.5 and len(value) >= 12:
            return {"type": "generic-secret", "severity": "medium",
                    "classification": "sensitive",
                    "reason": f"High-entropy value assigned to '{name_ctx}'",
                    "entropy": round(ent, 2)}
    return None


def _classify_jwt(value: str) -> dict:
    reason = "JSON Web Token"
    severity = "low"
    try:
        parts = value.split(".")
        payload = json.loads(_b64url(parts[1]))
        exp = payload.get("exp")
        if exp:
            dt = datetime.fromtimestamp(int(exp), tz=timezone.utc)
            expired = dt < datetime.now(tz=timezone.utc)
            state = "expired" if expired else "valid until"
            reason = f"JWT {state} {dt.date().isoformat()}"
    except Exception:
        pass
    return {"type": "jwt", "severity": severity, "classification": "sensitive",
            "reason": reason}


def _b64url(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _assignment_name(node, src: bytes) -> str:
    """Nearest variable/property name this string is assigned to."""
    p = node.parent
    depth = 0
    while p is not None and depth < 4:
        if p.type == "variable_declarator":
            name = field(p, "name")
            return node_text(name, src) if name is not None else ""
        if p.type == "assignment_expression":
            left = field(p, "left")
            return node_text(left, src) if left is not None else ""
        if p.type == "pair":
            key = field(p, "key")
            return node_text(key, src) if key is not None else ""
        p = p.parent
        depth += 1
    return ""


def _looks_like_hostpath(value: str) -> bool:
    if value.startswith(("/", "./", "../", "http://", "https://")) and " " not in value:
        # a bare path/url is not itself a secret
        if not re.search(r"[?&#](token|key|secret)=", value, re.IGNORECASE):
            return True
    if re.match(r"^[a-z0-9.\-]+\.[a-z]{2,}$", value):  # hostname
        return True
    return False


def extract_secrets(project: ReconstructedProject, show_values: bool = False) -> list[dict]:
    findings: list[dict] = []
    for m in project.modules:
        findings.extend(extract_from_code(m.code, m.id, show_values=show_values))
    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 9),
                                 f["module"], f["line"]))
    return findings
