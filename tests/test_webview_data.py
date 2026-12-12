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


def test_elevated_hub_puts_its_profile_under_programdata(monkeypatch):
    import admin_folders

    monkeypatch.setattr(admin_folders, "elevated_profile_dir", lambda: Path("C:/PD/leaf"))
    assert webview_data.data_folder(elevated=True) == Path("C:/PD/leaf")


def test_non_elevated_run_uses_localappdata(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    folder = webview_data.data_folder(elevated=False)
    assert folder == tmp_path / "Local" / "PCCommand" / "Hub-Securite" / "WebView2"


def test_host_gives_webview2_its_folder():
    src = HOST.read_text(encoding="utf-8-sig")
    assert "folder = webview_data.data_folder(elevated)" in src
    assert "webview_data.install(folder, elevated)" in src
    assert "webview.start(private_mode=True)" in src
    assert "storage_path" not in src  # pywebview 5.4 then drops the creation properties
    assert "webview_data.drop_webview2_env()" in src
    assert src.index("drop_webview2_env") < src.index("data_folder(elevated)") \
        < src.index("webview_data.install(") < src.index("webview.start(")
    block = src[src.index("folder = webview_data.data_folder"):src.index("webview_data.install(")]
    assert "except OSError" in block and "_fatal(" in block  # refused folder: stop, never fall back


def test_no_program_folder_and_no_de_elevation_flag():
    for path in (ROOT / "backend" / "webview_data.py", HOST):
        src = path.read_text(encoding="utf-8-sig")
        assert "do-not-de-elevate" not in src and "app_dir(), elevated" not in src
    cfg = json.loads((ROOT / "installer" / "installer.json").read_text(encoding="utf-8-sig"))
    assert "WebView2" not in cfg.get("uninstallDelete", [])


def _patchable(monkeypatch):
    from webview.platforms import edgechromium, winforms

    monkeypatch.setattr(winforms, "init_storage", winforms.init_storage)
    monkeypatch.setattr(winforms, "cache_dir", winforms.cache_dir)
    monkeypatch.setattr(edgechromium.EdgeChrome, "clear_user_data", edgechromium.EdgeChrome.clear_user_data)
    return edgechromium, winforms


def test_folder_goes_through_pywebviews_own_storage_setup(tmp_path, monkeypatch):
    _, winforms = _patchable(monkeypatch)
    folder = tmp_path / "Hub-Securite" / "WebView2"
    webview_data.install(folder, elevated=False)
    winforms.init_storage()
    assert winforms.cache_dir == str(folder) and folder.is_dir()


def test_elevated_storage_setup_creates_nothing(tmp_path, monkeypatch):
    """Elevated, admin_folders made and checked the folder: nothing else is created."""
    _, winforms = _patchable(monkeypatch)
    folder = tmp_path / "leaf"
    webview_data.install(folder, elevated=True)
    winforms.init_storage()
    assert winforms.cache_dir == str(folder) and not folder.exists()


def _like_pywebview(self):
    from webview.platforms import edgechromium

    edgechromium.shutil.rmtree(self.user_data_folder)


def test_elevated_close_keeps_the_profile(tmp_path, monkeypatch):
    edgechromium, _ = _patchable(monkeypatch)
    monkeypatch.setattr(edgechromium.EdgeChrome, "clear_user_data", _like_pywebview)
    folder = tmp_path / "leaf"
    (folder / "EBWebView").mkdir(parents=True)
    webview_data.install(folder, elevated=True)
    browser = edgechromium.EdgeChrome.__new__(edgechromium.EdgeChrome)
    browser.user_data_folder = str(folder)
    edgechromium.EdgeChrome.clear_user_data(browser)
    assert (folder / "EBWebView").is_dir()
    import shutil
    assert edgechromium.shutil is shutil  # restored after the call


def test_non_elevated_close_is_left_to_pywebview(tmp_path, monkeypatch):
    edgechromium, _ = _patchable(monkeypatch)
    monkeypatch.setattr(edgechromium.EdgeChrome, "clear_user_data", _like_pywebview)
    webview_data.install(tmp_path / "WebView2", elevated=False)
    assert edgechromium.EdgeChrome.clear_user_data is _like_pywebview


def test_pywebview_deletes_its_data_through_module_shutil():
    """The elevated hub skips the deletion by swapping edgechromium.shutil while
    clear_user_data runs: pywebview must still delete through it."""
    import webview.platforms.edgechromium as module

    src = Path(module.__file__).read_text(encoding="utf-8")
    start = src.index("def clear_user_data")
    body = src[start:src.index("\n    def ", start + 1)]
    assert "shutil.rmtree(self.user_data_folder)" in body
    assert "self.webview.Dispose()" in body
    assert "import shutil\n" in src and "from shutil" not in src
