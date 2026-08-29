"""Watch (§9.6): scan, snapshot, diff vs stored baseline, alert on NEW findings."""
from __future__ import annotations

import json
import os
import time
import urllib.request

from jscope import diff as diffmod
from jscope import report
from jscope.core.pipeline import AnalyzeOptions, analyze


def _scan_snapshot(path: str, opts_kw: dict) -> dict:
    from jscope.cli import build_project
    proj = build_project(path, opts_kw)
    return diffmod.snapshot(report.build_results(proj))


def _load_state(state_path: str) -> dict | None:
    if os.path.exists(state_path):
        with open(state_path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return None


def _save_state(state_path: str, snap: dict) -> None:
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(snap, fh, indent=2, ensure_ascii=False)


def _post_webhook(url: str, d: dict) -> None:
    added = d.get("added", {})
    lines = [f"{cat}: {len(items)} new" for cat, items in added.items()]
    text = "JScope watch — new findings:\n" + "\n".join(lines)
    payload = json.dumps({"text": text, "diff": d}).encode("utf-8")
    req = urllib.request.Request(url, data=payload,
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:  # inert
        print(f"webhook failed: {e}")


def _run_once(path, state_path, webhook, opts_kw) -> int:
    new = _scan_snapshot(path, opts_kw)
    old = _load_state(state_path)
    if old is None:
        _save_state(state_path, new)
        print("baseline established")
        return 0
    d = diffmod.diff(old, new)
    n = diffmod.count_new(d)
    if diffmod.has_changes(d):
        for cat, items in d.get("added", {}).items():
            for it in items:
                print(f"  + [{cat}] {it}")
        if webhook and n:
            _post_webhook(webhook, d)
    else:
        print("no new findings")
    _save_state(state_path, new)
    return n


def watch(path, interval=60, state="jscope-watch-state.json", webhook=None,
          opts_kw=None):
    opts_kw = opts_kw or {}
    if interval <= 0:
        _run_once(path, state, webhook, opts_kw)
        return
    print(f"watching {path} every {interval}s (Ctrl-C to stop)")
    try:
        while True:
            _run_once(path, state, webhook, opts_kw)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nstopped")
