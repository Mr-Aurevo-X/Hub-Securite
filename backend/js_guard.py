# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Only the bridge methods listed here can be called from the page.

pywebview lists the public methods of the js_api object for the page, but when
the page calls one it resolves the dotted name it receives with getattr, one
part at a time, private names included. Without this guard a page could reach
``winaudit._bridge.api_ps1.write_text`` and rewrite a script that later runs as
administrator. Every call from the page is checked against PAGE_METHODS first;
tests/test_js_api.py fails if the bridge exposes anything else.
"""
from __future__ import annotations

import logging
import sys
from typing import Any, Callable

PAGE_METHODS: frozenset[str] = frozenset({
    # Shell, settings, About, support
    "check_latest_release",
    "copy_crypto_address",
    "get_about_local_paths",
    "get_app_version",
    "get_suite_accent",
    "get_suite_language",
    "get_suite_settings",
    "get_update_check_pref",
    "list_crypto_donations",
    "open_release_page",
    "open_suite_app",
    "open_support_url",
    "set_suite_language",
    "set_update_check_pref",
    # Frameless window
    "get_window_bounds",
    "set_window_bounds",
    "set_window_title",
    "window_close",
    "window_minimize",
    "window_start_drag",
    "window_start_resize",
    "window_toggle_maximize",
    # Modules
    "dashboard.get_kpis",
    "dashboard.list_modules",
    "certview.list_certs",
    "fileguard.find_locks",
    "fileguard.get_acl",
    "fileguard.pick_file",
    "fileguard.pick_folder",
    "fileguard.prepare_take_ownership",
    "fileguard.take_ownership",
    "reporadar.fetch_repo",
    "reporadar.get_default_roots",
    "reporadar.open_folder",
    "reporadar.scan_repos",
    "winaudit.cancel_scan",
    "winaudit.get_scan_progress",
    "winaudit.get_scan_result",
    "winaudit.open_path",
    "winaudit.run",
    "winaudit.start_scan",
})

# Messages pywebview's own script sends; they never reach js_api.
_PYWEBVIEW_INTERNAL = frozenset({"pywebviewMoveWindow", "pywebviewEventHandler", "pywebviewAsyncCallback"})

_log = logging.getLogger(__name__)


def is_allowed(func_name: Any) -> bool:
    return isinstance(func_name, str) and (func_name in PAGE_METHODS or func_name in _PYWEBVIEW_INTERNAL)


def make_guard(original: Callable[..., Any]) -> Callable[..., Any]:
    def guarded_js_bridge_call(window: Any, func_name: Any, param: Any, value_id: Any) -> Any:
        if not is_allowed(func_name):
            # Name only, cut short: never the parameters the page sent.
            _log.warning("Refused a call from the page: %r", str(func_name)[:80])
            return None
        return original(window, func_name, param, value_id)

    guarded_js_bridge_call._hub_guard = True  # type: ignore[attr-defined]
    return guarded_js_bridge_call


def install() -> None:
    """Put the guard in front of pywebview's dispatcher. Call before webview.start()."""
    import webview.util as util

    if getattr(util.js_bridge_call, "_hub_guard", False):
        return
    guard = make_guard(util.js_bridge_call)
    util.js_bridge_call = guard
    # Platform modules import js_bridge_call by name: patch any already loaded;
    # those imported later pick up the guarded one from webview.util.
    for name, module in list(sys.modules.items()):
        if name.startswith("webview.platforms.") and hasattr(module, "js_bridge_call"):
            module.js_bridge_call = guard
