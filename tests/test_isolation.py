# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Values from the UI never become code, and user-owned tools never get admin rights."""
from __future__ import annotations

import shutil
import urllib.request

import pytest

import unelevated
from tools.fileguard import permission_audit


def test_fileguard_path_is_not_run_as_powershell(tmp_path, monkeypatch):
    marker = tmp_path / "pwned.txt"
    folder = tmp_path / "a’;ni pwned.txt;’b"
    folder.mkdir()
    monkeypatch.chdir(tmp_path)
    res = permission_audit.get_acl(str(folder))
    assert res["ok"], res
    assert res["path"] == str(folder.resolve())
    assert not marker.exists()


def _groups_of_child() -> str:
    whoami = shutil.which("whoami", path=unelevated.os.path.join(unelevated.os.environ["SystemRoot"], "System32"))
    code, out, _err = unelevated.run([whoami, "/groups", "/fo", "csv"], force=True, timeout=30)
    assert code == 0
    return out.decode("oem", errors="replace")


def test_unelevated_child_runs_at_medium_integrity():
    groups = _groups_of_child()
    assert "S-1-16-8192" in groups  # medium integrity
    assert "S-1-16-12288" not in groups  # never high


def test_unelevated_run_times_out():
    ping = shutil.which("ping")
    with pytest.raises(unelevated.subprocess.TimeoutExpired):
        unelevated.run([ping, "-n", "5", "127.0.0.1"], force=True, timeout=1)


def test_metrics_api_needs_the_session_key():
    import metrics_server

    host, port = metrics_server.start_metrics_server("127.0.0.1", 0)
    base = f"http://{host}:{port}"

    def status(url: str) -> int:
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    assert status(f"{base}/api/health") == 200
    assert status(f"{base}/api/metrics") == 403
    assert status(f"{base}/api/metrics?k=wrong") == 403
    assert status(f"{base}/api/metrics?k={metrics_server.ACCESS_KEY}") == 200
