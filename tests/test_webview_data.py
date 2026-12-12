# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""WebView2 data folder and environment (the hub runs as administrator)."""
from __future__ import annotations

from pathlib import Path

import webview_data

ROOT = Path(__file__).resolve().parent.parent
HOST = ROOT / "host.py"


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
