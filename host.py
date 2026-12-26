# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Hub-Securite — entry WebView2 (flatten: host.py + backend/)."""

from __future__ import annotations

__author__ = "Mr-Aurevo-X"

import argparse
import ctypes
import os
import sys
from pathlib import Path

_HUB_ROOT = Path(__file__).resolve().parent
_BACKEND = _HUB_ROOT / "backend"
for _p in (_HUB_ROOT, _BACKEND):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import trusted_env  # noqa: E402

# Before webview (.NET, OpenSSL): variables any program of the session can set must not choose
# what this administrator process loads.
trusted_env.apply()

import webview  # noqa: E402

from backend.bridge import HUB_TITLE, Api  # noqa: E402
from window_chrome import create_tool_window  # noqa: E402
import js_guard  # noqa: E402
import webview_data  # noqa: E402

DEFAULT_WIDTH = 1120
DEFAULT_HEIGHT = 740


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return _HUB_ROOT


def ui_dir() -> Path:
    # The built app only uses its bundled UI: a "ui" folder dropped next to
    # the exe would otherwise get the admin bridge.
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", app_dir()))
        nested = base / "ui"
        return nested if nested.is_dir() else base
    return app_dir() / "ui"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _fatal(message: str) -> None:
    """Show why the hub stops (the built app has no console), then stop."""
    try:
        ctypes.windll.user32.MessageBoxW(None, message, HUB_TITLE, 0x10)
    except Exception:
        pass
    raise SystemExit(1)


def _relaunch_as_admin() -> bool:
    """Relaunch elevated via UAC. True if elevated process started."""
    try:
        frozen = bool(getattr(sys, "frozen", False))
        executable = sys.executable
        if frozen:
            params = " ".join(f'"{a}"' for a in sys.argv[1:])
        else:
            script = str(Path(sys.argv[0]).resolve())
            rest = " ".join(f'"{a}"' for a in sys.argv[1:])
            params = f'"{script}"' + (f" {rest}" if rest else "")
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False



def _start_hub_metrics(api: Api) -> None:
    """Embedded localhost metrics for Accueil live dashboard."""
    try:
        from metrics_server import start_metrics_server
    except Exception as exc:  # noqa: BLE001
        print(f"[metrics] import failed: {exc}")
        return
    host, port = "127.0.0.1", 8765
    try:
        host, port = start_metrics_server(host, port)
    except OSError:
        try:
            host, port = start_metrics_server("127.0.0.1", 0)
        except Exception as exc:  # noqa: BLE001
            print(f"[metrics] bind failed: {exc}")
            return
    except Exception as exc:  # noqa: BLE001
        print(f"[metrics] start failed: {exc}")
        return
    if hasattr(api, "_set_metrics_endpoint"):
        api._set_metrics_endpoint(host, port)
    else:
        api._metrics_host = host
        api._metrics_port = int(port)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--view", default="", help="Boot module view id (hash deep-link)")
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    capture_mode = os.environ.get("HUB_CAPTURE", "").strip() == "1"
    if not capture_mode and not is_admin():
        if _relaunch_as_admin():
            raise SystemExit(0)
        _fatal(
            f"{HUB_TITLE} nécessite les droits administrateur.\n{HUB_TITLE} requires administrator rights."
        )
    index = ui_dir() / "index.html"
    if not index.is_file():
        raise SystemExit(f"UI introuvable: {index}")
    url = index.as_uri()
    view = (args.view or "").strip().lstrip("#")
    if view:
        url = f"{url}#{view}"
    js_guard.install()
    webview_data.drop_webview2_env()
    # PowerShell children (WinAudit, ACLs, certificates): no module analysis cache
    # written under %LOCALAPPDATA% by the elevated process (Microsoft: "nul" disables it).
    os.environ["PSModuleAnalysisCachePath"] = "nul"
    elevated = is_admin()
    try:
        folder = webview_data.data_folder(elevated)
    except OSError as exc:
        _fatal(f"{HUB_TITLE} : dossier de données WebView2 refusé / WebView2 data folder refused.\n\n{exc}")
    webview_data.install(folder, elevated)
    api = Api()
    _start_hub_metrics(api)
    create_tool_window(
        title=HUB_TITLE,
        url=url,
        js_api=api,
        width=DEFAULT_WIDTH,
        height=DEFAULT_HEIGHT,
        background_color="#030304",
    )
    webview.start(private_mode=True)


if __name__ == "__main__":
    main()
