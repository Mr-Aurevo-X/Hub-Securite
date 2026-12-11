# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Checks for the guards that stand between the UI and admin actions."""
from __future__ import annotations

import os
from pathlib import Path

import security
from security import (
    ConfirmGate,
    is_blocked_system_path,
    member_path_safe,
    powershell_exe,
    safe_open_path,
    system_exe,
)


def test_system_tools_resolve_to_system32():
    assert os.path.isfile(system_exe("takeown.exe"))
    assert os.path.isfile(powershell_exe())
    assert Path(system_exe("cmd.exe")).parent == Path(security.system32())


def test_system_folders_are_blocked(tmp_path):
    windows = Path(security.system32()).parent
    drive = windows.drive
    for p in (
        windows,
        windows / "System32",
        Path(drive + "\\"),
        Path(drive + "\\Users"),
        Path(drive + "\\Program Files"),
        Path(drive + "\\ProgramData"),
    ):
        assert is_blocked_system_path(p), p
    assert not is_blocked_system_path(tmp_path)


def test_safe_open_path_refuses_scripts_urls_and_unc(tmp_path):
    report = tmp_path / "report.html"
    report.write_text("x", encoding="utf-8")
    script = tmp_path / "evil.cmd"
    script.write_text("x", encoding="utf-8")
    assert safe_open_path(report)[0] == report.resolve()
    assert safe_open_path(script)[0] is None
    assert safe_open_path("https://example.com")[0] is None
    assert safe_open_path(r"\\server\share\x.html")[0] is None
    assert safe_open_path(tmp_path / "missing.html")[0] is None


def test_zip_slip_names_are_refused():
    assert member_path_safe("folder/file.txt")
    for bad in ("../x", "a/../../x", "/abs", "C:/x", "//server/x", ""):
        assert not member_path_safe(bad), bad


def test_confirm_gate_binds_action_and_payload():
    gate = ConfirmGate(ttl_seconds=60)
    token = gate.prepare("take_ownership", {"path": "D:\\data"})
    assert not gate.consume(token, "take_ownership", {"path": "D:\\other"})
    # A token works once only, even after a failed attempt.
    assert not gate.consume(token, "take_ownership", {"path": "D:\\data"})
    token = gate.prepare("take_ownership", {"path": "D:\\data"})
    assert gate.consume(token, "take_ownership", {"path": "D:\\data"})
    assert not gate.consume(token, "take_ownership", {"path": "D:\\data"})
    assert not gate.consume("forged.token", "take_ownership", {"path": "D:\\data"})


def test_confirm_gate_expires():
    gate = ConfirmGate(ttl_seconds=-1)
    token = gate.prepare("x", None)
    assert not gate.consume(token, "x", None)
