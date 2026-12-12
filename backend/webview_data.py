# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Where WebView2 keeps its data, and what it may take from the environment."""

from __future__ import annotations

import os
from pathlib import Path

FOLDER = "WebView2"


def drop_webview2_env() -> list[str]:
    """Remove the WEBVIEW2_* variables from this process.

    WebView2 reads them to pick its browser folder, extra browser arguments
    (a remote debugging port, for example) or its data folder. Any program the
    user runs can set them in HKCU\\Environment; an app running as
    administrator must not take them."""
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
