# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""The page can ask the admin hub to start a sibling app: only launchers under
Program Files may be started."""
from __future__ import annotations

import security
import suite_launch


def test_program_files_comes_from_windows(monkeypatch, tmp_path):
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    roots = security.program_files_roots()
    assert roots and all(r != tmp_path.resolve() for r in roots)
    assert not security.is_under_program_files(tmp_path)
    installed = next((c for c in roots[0].iterdir() if c.is_dir()), None)
    assert installed is not None and security.is_under_program_files(installed)
    assert not security.is_under_program_files(roots[0])


def test_launcher_in_a_user_folder_is_never_started(monkeypatch, tmp_path):
    local = tmp_path / "Local"
    app = local / "Mr-Aurevo-X" / "Apps" / "NetMap"
    app.mkdir(parents=True)
    (app / "Lancer.cmd").write_text(f"@echo off\r\nrem {suite_launch.LAUNCHER_MARK}\r\n", encoding="utf-8")
    (app / "host").mkdir()
    (app / "host" / "host.py").write_text("", encoding="utf-8")
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("MRAUREVOX_SUITE_ROOT", str(local / "Mr-Aurevo-X" / "Apps"))

    spawned = []
    monkeypatch.setattr(suite_launch.unelevated, "spawn", lambda *a, **k: spawned.append(a))

    assert suite_launch.resolve_suite_app_cmd("NetMap") is None
    assert suite_launch.resolve_suite_app_python_host("NetMap") is None
    res = suite_launch.launch_suite_app("NetMap")
    assert res["ok"] is False
    assert spawned == []


def test_bad_app_names_are_refused():
    for name in ("..", "../x", "a\\b", "C:x", "", "x" * 80):
        assert suite_launch.resolve_suite_app_cmd(name) is None
