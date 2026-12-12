# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Where WebView2 keeps its data, and what it may take from the environment."""

from __future__ import annotations

import os
from pathlib import Path

FOLDER = "WebView2"
# Microsoft lists it among the WebView2 browser flags ("Prevents de-elevation
# of the WebView2 on launch").
KEEP_ELEVATION_FLAG = "--do-not-de-elevate"


def drop_webview2_env() -> list[str]:
    """Remove the WEBVIEW2_* variables from this process.

    WebView2 reads them to pick its browser folder, extra browser arguments
    (a remote debugging port, for example) or its data folder. Any program the
    user runs can set them in HKCU\\Environment; an app running as
    administrator must not take them. WebView2 itself ignores them when the
    host is elevated; this also covers a run without elevation."""
    names = [n for n in os.environ if n.upper().startswith("WEBVIEW2_")]
    for name in names:
        os.environ.pop(name, None)
    return names


def data_folder(app_dir: Path, elevated: bool) -> Path:
    """Folder given to WebView2 for its data (pywebview empties it on close).

    Without one, pywebview's private mode uses a temporary folder under %TEMP%.
    Elevated, the hub keeps it in its install folder, under Program Files,
    where only administrators can change files: an elevated process writing
    and deleting in a folder the user can change could be sent elsewhere by a
    link (junction). Only a non-elevated run uses %LOCALAPPDATA%."""
    if elevated:
        return Path(app_dir) / FOLDER
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / "PCCommand" / "Hub-Securite" / FOLDER


def install(folder: Path, elevated: bool) -> None:
    """Give WebView2 its data folder, and keep its browser elevated with the hub.

    Both go through the creation properties pywebview passes to WebView2.
    pywebview's storage_path would drop those properties (private mode,
    --allow-file-access-from-files: the page stays blank), and an elevated
    WebView2 ignores WEBVIEW2_* variables. Call before webview.start()."""
    from webview.platforms import edgechromium, winforms

    def init_storage() -> None:
        folder.mkdir(parents=True, exist_ok=True)
        winforms.cache_dir = str(folder)

    winforms.init_storage = init_storage
    if not elevated:
        return
    original = edgechromium.EdgeChrome.__init__
    if getattr(original, "_hub_keeps_elevation", False):
        return

    def __init__(self, form, window, cache_dir):
        # WebView2 lowers its browser to the user's normal rights when the host
        # is elevated: the browser could then not use the admin-only folder, and
        # any program of the user could reach the page that drives the hub.
        # pywebview 5.4 builds the browser arguments inside this constructor
        # and hands them to WebView2 before it returns, so the flag is added
        # when it reads REMOTE_DEBUGGING_PORT, its last argument setting.
        made = []
        real_props, real_settings = edgechromium.CoreWebView2CreationProperties, edgechromium.webview_settings

        def props_factory():
            made.append(real_props())
            return made[-1]

        def on_last_argument():
            if made and KEEP_ELEVATION_FLAG not in (made[-1].AdditionalBrowserArguments or ""):
                made[-1].AdditionalBrowserArguments += " " + KEEP_ELEVATION_FLAG

        edgechromium.CoreWebView2CreationProperties = props_factory
        edgechromium.webview_settings = _SettingsHook(real_settings, "REMOTE_DEBUGGING_PORT", on_last_argument)
        try:
            original(self, form, window, cache_dir)
        finally:
            edgechromium.CoreWebView2CreationProperties = real_props
            edgechromium.webview_settings = real_settings

    __init__._hub_keeps_elevation = True
    edgechromium.EdgeChrome.__init__ = __init__


class _SettingsHook(dict):
    """pywebview's settings, calling hook() when one key is read."""

    def __init__(self, real: dict, key: str, hook) -> None:
        super().__init__(real)
        self._key, self._hook = key, hook

    def __getitem__(self, key):
        if key == self._key:
            self._hook()
        return super().__getitem__(key)
