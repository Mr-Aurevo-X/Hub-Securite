# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""WebView2 data folder and environment (the hub runs as administrator)."""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path

import webview_data

ROOT = Path(__file__).resolve().parent.parent
HOST = ROOT / "host.py"


def _env(name: str) -> str:
    buf = ctypes.create_unicode_buffer(512)
    n = ctypes.windll.kernel32.GetEnvironmentVariableW(name, buf, 512)
    return buf.value if n else ""


def test_webview2_variables_are_dropped(monkeypatch):
    names = ["WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
             "webview2_user_data_folder"]
    for name in names:
        monkeypatch.setenv(name, "C:\\planted")
    webview_data.drop_webview2_env()
    for name in names:
        assert name not in os.environ
        assert _env(name) == ""  # WebView2 reads the process environment


def test_elevated_hub_keeps_its_data_in_the_install_folder(tmp_path, monkeypatch):
    app = tmp_path / "Program Files" / "Hub-Securite"
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    monkeypatch.setenv("TEMP", str(tmp_path / "Temp"))
    assert webview_data.data_folder(app, elevated=True) == app / "WebView2"


def test_non_elevated_run_uses_localappdata(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    folder = webview_data.data_folder(tmp_path / "app", elevated=False)
    assert folder == tmp_path / "Local" / "PCCommand" / "Hub-Securite" / "WebView2"


def test_host_gives_webview2_its_folder():
    src = HOST.read_text(encoding="utf-8-sig")
    assert "webview_data.data_folder(app_dir(), elevated=is_admin())" in src
    assert "webview.start(private_mode=True, storage_path=str(storage))" in src
    assert "webview_data.drop_webview2_env()" in src
    assert src.index("drop_webview2_env") < src.index("webview.start(")


def test_uninstall_removes_the_data_folder():
    cfg = json.loads((ROOT / "installer" / "installer.json").read_text(encoding="utf-8-sig"))
    assert "WebView2" in cfg.get("uninstallDelete", [])
