# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""What the page can reach through window.pywebview.api (the hub runs as administrator)."""
from __future__ import annotations

import inspect
import re
import subprocess
import sys
from pathlib import Path
from unittest import mock

import js_guard
from bridge import Api

UI = Path(__file__).resolve().parent.parent / "ui"
NAMESPACES = {"dashboard", "certview", "fileguard", "reporadar", "winaudit"}


def _exposed(obj, base="", seen=None, out=None, others=None):
    """Same walk as pywebview 5.4 (webview.util.inject_pywebview.get_functions)."""
    seen = [] if seen is None else seen
    out = {} if out is None else out
    others = [] if others is None else others
    if any(obj is s for s in seen):
        return out, others
    seen.append(obj)
    for name in dir(obj):
        if name.startswith("_"):
            continue
        full = f"{base}.{name}" if base else name
        attr = getattr(obj, name)
        if inspect.ismethod(attr):
            out[full] = attr
        elif inspect.isclass(attr) or (not callable(attr) and hasattr(attr, "__module__")):
            others.append(full)
            _exposed(attr, full, seen, out, others)
    return out, others


def _api(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("WINAUDIT_LOGS_DIR", str(tmp_path / "wa"))
    return Api()


def test_page_sees_only_the_allowed_methods(tmp_path, monkeypatch):
    methods, others = _exposed(_api(tmp_path, monkeypatch))
    assert set(methods) == js_guard.PAGE_METHODS
    # Only the module namespaces are walked into: no Path, window, client or config.
    assert set(others) == NAMESPACES


def test_every_allowed_method_is_used_by_the_page():
    text = "\n".join(p.read_text(encoding="utf-8-sig") for p in UI.rglob("*") if p.suffix in (".js", ".html"))
    unused = {m for m in js_guard.PAGE_METHODS if not re.search(r"\b" + re.escape(m.rsplit(".", 1)[-1]) + r"\b", text)}
    assert unused == set()


def test_guard_refuses_private_and_unlisted_names(tmp_path):
    target = tmp_path / "script.ps1"
    target.write_text("original", encoding="utf-8")
    calls = []
    guard = js_guard.make_guard(lambda *a: calls.append(a))
    for name in (
        "winaudit._bridge.api_ps1.write_text",
        "fileguard._confirm.issue",
        "_set_window",
        "__class__",
        "dashboard._hub._set_metrics_endpoint",
        "certview.list_certs.__call__",
        "_x.y",
        "not_a_method",
        None,
        ["winaudit.run"],
    ):
        guard(object(), name, ["pwned"], "1")
    assert calls == []
    assert target.read_text(encoding="utf-8") == "original"
    guard(object(), "winaudit.run", ["ping", {}], "2")
    guard(object(), "pywebviewAsyncCallback", None, "3")
    assert [c[1] for c in calls] == ["winaudit.run", "pywebviewAsyncCallback"]


def test_install_puts_the_guard_in_front_of_pywebview(monkeypatch):
    import webview.util as util

    monkeypatch.setattr(util, "js_bridge_call", util.js_bridge_call)
    js_guard.install()
    assert getattr(util.js_bridge_call, "_hub_guard", False)


def test_every_allowed_method_resolves_through_pywebview(tmp_path, monkeypatch):
    """Each listed name still reaches a bound method of the bridge the way pywebview looks it up."""
    api = _api(tmp_path, monkeypatch)
    for name in sorted(js_guard.PAGE_METHODS):
        obj = api
        for part in name.split("."):
            obj = getattr(obj, part, None)
        assert inspect.ismethod(obj), name


def test_closing_the_window_stops_the_running_scan(tmp_path, monkeypatch):
    api = _api(tmp_path, monkeypatch)
    handlers = []

    class Events:
        def __getattr__(self, name):
            return self

        def __iadd__(self, handler):
            handlers.append(handler)
            return self

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        bridge = api.winaudit._bridge
        bridge._scan_running = True
        bridge._scan_proc = proc
        api._set_window(mock.Mock(events=Events()))
        for handler in handlers:
            handler()
        proc.wait(timeout=10)
        assert proc.poll() is not None
    finally:
        proc.kill()
