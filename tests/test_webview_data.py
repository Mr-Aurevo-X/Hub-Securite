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
    assert "webview_data.install(webview_data.data_folder(app_dir(), elevated), elevated)" in src
    assert "webview.start(private_mode=True)" in src
    assert "storage_path" not in src  # pywebview 5.4 then drops the creation properties
    assert "webview_data.drop_webview2_env()" in src
    assert src.index("drop_webview2_env") < src.index("webview_data.install(") < src.index("webview.start(")


def _patchable(monkeypatch):
    from webview.platforms import edgechromium, winforms

    monkeypatch.setattr(winforms, "init_storage", winforms.init_storage)
    monkeypatch.setattr(winforms, "cache_dir", winforms.cache_dir)
    return edgechromium, winforms


def test_folder_goes_through_pywebviews_own_storage_setup(tmp_path, monkeypatch):
    _, winforms = _patchable(monkeypatch)
    folder = tmp_path / "Hub-Securite" / "WebView2"
    webview_data.install(folder, elevated=False)
    winforms.init_storage()
    assert winforms.cache_dir == str(folder) and folder.is_dir()


def _like_pywebview(self, form, window, cache_dir):
    from webview.platforms import edgechromium

    props = edgechromium.CoreWebView2CreationProperties()
    props.AdditionalBrowserArguments = "--disable-features=ElasticOverscroll"
    if edgechromium.webview_settings["ALLOW_FILE_URLS"]:
        props.AdditionalBrowserArguments += " --allow-file-access-from-files"
    if edgechromium.webview_settings["REMOTE_DEBUGGING_PORT"] is not None:
        props.AdditionalBrowserArguments += " --remote-debugging-port=1"
    self.args = props.AdditionalBrowserArguments


def test_elevated_browser_keeps_the_hubs_rights(tmp_path, monkeypatch):
    edgechromium, _ = _patchable(monkeypatch)
    monkeypatch.setattr(edgechromium.EdgeChrome, "__init__", _like_pywebview)
    real_props = edgechromium.CoreWebView2CreationProperties
    webview_data.install(tmp_path / "WebView2", elevated=True)
    browser = edgechromium.EdgeChrome.__new__(edgechromium.EdgeChrome)
    edgechromium.EdgeChrome.__init__(browser, None, None, None)
    assert browser.args.split().count("--do-not-de-elevate") == 1
    assert "--allow-file-access-from-files" in browser.args
    assert edgechromium.CoreWebView2CreationProperties is real_props


def test_non_elevated_browser_is_left_alone(tmp_path, monkeypatch):
    edgechromium, _ = _patchable(monkeypatch)
    monkeypatch.setattr(edgechromium.EdgeChrome, "__init__", _like_pywebview)
    webview_data.install(tmp_path / "WebView2", elevated=False)
    assert edgechromium.EdgeChrome.__init__ is _like_pywebview


def test_pywebview_reads_its_last_argument_before_webview2_starts():
    """The flag is added when EdgeChrome reads REMOTE_DEBUGGING_PORT: that read
    must come after the arguments are built and before WebView2 is started."""
    import webview.platforms.edgechromium as module

    src = Path(module.__file__).read_text(encoding="utf-8")
    start = src.index("class EdgeChrome")
    body = src[start:src.index("def clear_user_data", start)]
    order = ["props = CoreWebView2CreationProperties()",
             "props.AdditionalBrowserArguments = ",
             "webview_settings['REMOTE_DEBUGGING_PORT']",
             "self.webview.CreationProperties = props",
             "self.webview.EnsureCoreWebView2Async(None)"]
    positions = [body.index(text) for text in order]
    assert positions == sorted(positions)


def test_uninstall_removes_the_data_folder():
    cfg = json.loads((ROOT / "installer" / "installer.json").read_text(encoding="utf-8-sig"))
    assert "WebView2" in cfg.get("uninstallDelete", [])
