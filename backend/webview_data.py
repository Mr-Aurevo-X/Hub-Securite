# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Where WebView2 keeps its data, and what it may take from the environment."""

from __future__ import annotations

import os
import types
from pathlib import Path

import admin_folders

FOLDER = "WebView2"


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


def data_folder(elevated: bool) -> Path:
    """Folder given to WebView2 for its data. Never %TEMP% (pywebview's
    private mode default) and never the program folder.

    Elevated: admin_folders.elevated_profile_dir(), under %ProgramData%, in
    folders only administrators control (created and checked here, raises
    admin_folders.FolderError when one cannot be used safely). Without
    elevation: %LOCALAPPDATA%."""
    if elevated:
        return admin_folders.elevated_profile_dir()
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / "PCCommand" / "Hub-Securite" / FOLDER


# Stands in for shutil in pywebview's clear_user_data: the elevated hub
# does not delete in a folder the user can write to.
_KEEP_FILES = types.SimpleNamespace(rmtree=lambda *args, **kwargs: None)


def install(folder: Path, elevated: bool) -> None:
    """Give WebView2 its data folder. Call before webview.start().

    The folder goes through pywebview's own storage setup (init_storage).
    pywebview's storage_path would drop the creation properties it gives
    WebView2 (private mode, --allow-file-access-from-files) and the page
    would stay blank.

    On close, pywebview's private mode deletes the data folder. An elevated
    hub keeps the closing of WebView2 but skips that deletion: the folder is
    writable by the user, and an admin delete there could be sent elsewhere
    by a link."""
    from webview.platforms import edgechromium, winforms

    def init_storage() -> None:
        if not elevated:
            folder.mkdir(parents=True, exist_ok=True)
        winforms.cache_dir = str(folder)

    winforms.init_storage = init_storage
    if not elevated:
        return
    original = edgechromium.EdgeChrome.clear_user_data
    if getattr(original, "_hub_keeps_files", False):
        return

    def clear_user_data(self):
        real = edgechromium.shutil
        edgechromium.shutil = _KEEP_FILES
        try:
            original(self)
        finally:
            edgechromium.shutil = real

    clear_user_data._hub_keeps_files = True
    edgechromium.EdgeChrome.clear_user_data = clear_user_data
