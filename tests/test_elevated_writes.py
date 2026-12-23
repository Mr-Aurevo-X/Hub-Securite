# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Elevated, the hub writes nothing where the user can change files.

Elevation is simulated (admin_folders.is_elevated -> True) and the protected
folder is made in a test folder: these tests run without admin rights, so the
test user is added as a trusted owner and may write in it. The real rights are
checked in test_admin_folders.py."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import admin_folders as af
import hub_update
from tools.winaudit import bridge as wa

ROOT = Path(__file__).resolve().parent.parent


def _junction(link: Path, target: Path) -> None:
    if subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                      capture_output=True, check=False).returncode != 0:
        pytest.skip("junction not available")


def _snapshot(folder: Path) -> dict[str, bytes]:
    return {str(p.relative_to(folder)): (p.read_bytes() if p.is_file() else b"<dir>")
            for p in sorted(folder.rglob("*"))} if folder.exists() else {}


@pytest.fixture
def elevated(tmp_path, monkeypatch):
    sid = af.current_user_sid()
    monkeypatch.setattr(af, "DATA_LEAF_SDDL", af.DATA_LEAF_SDDL + "(A;OICI;FA;;;{sid})")
    monkeypatch.setattr(af, "TRUSTED_OWNERS", frozenset({sid}))
    (tmp_path / "ProgramData").mkdir()
    data = af.elevated_data_dir(tmp_path / "ProgramData", sid, frozenset({sid}),
                                af.PARENT_SDDL + f"(A;OICI;FA;;;{sid})", sid)
    monkeypatch.setattr(af, "_data_dir", data)
    monkeypatch.setattr(af, "is_elevated", lambda: True)
    local = tmp_path / "Local"
    (local / "Mr-Aurevo-X").mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("TEMP", str(tmp_path / "Temp"))
    monkeypatch.setenv("TMP", str(tmp_path / "Temp"))
    (tmp_path / "Temp").mkdir()
    return data, local, tmp_path / "Temp"


def test_settings_go_to_the_protected_folder(elevated):
    data, local, _ = elevated
    shared = local / "Mr-Aurevo-X" / "user-settings.json"
    shared.write_text('{"language": "fr", "accent": "#112233"}', encoding="utf-8")
    before = _snapshot(local)
    merged = hub_update.write_user_settings_merge({"language": "en"})
    assert _snapshot(local) == before  # nothing written under %LOCALAPPDATA%
    assert json.loads((data / "user-settings.json").read_text(encoding="utf-8")) == {"language": "en"}
    assert merged["language"] == "en" and merged["accent"] == "#112233"
    assert hub_update.read_user_settings()["language"] == "en"  # the hub's own file wins
    assert hub_update.user_settings_path() == data / "user-settings.json"


def test_settings_that_cannot_be_saved_are_reported(elevated, monkeypatch):
    def refused(*_args, **_kwargs):
        raise OSError("refused")

    monkeypatch.setattr(af, "write_protected_file", refused)
    res = hub_update.set_github_update_check(False)
    assert res["ok"] is False and "refused" in res["error"]
    assert hub_update.is_github_update_check_enabled() is True


def test_shared_settings_behind_a_junction_are_not_read(elevated, tmp_path):
    _, local, _ = elevated
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "user-settings.json").write_text('{"language": "en"}', encoding="utf-8")
    (local / "Mr-Aurevo-X").rmdir()
    _junction(local / "Mr-Aurevo-X", elsewhere)
    try:
        assert hub_update.read_user_settings() == {}
    finally:
        (local / "Mr-Aurevo-X").rmdir()


def test_read_user_file_refuses_links_and_hard_links(elevated, tmp_path):
    _, local, _ = elevated
    plain = local / "plain.json"
    plain.write_bytes(b"{}")
    assert af.read_user_file(plain, 100) == b"{}"
    assert af.read_user_file(local / "missing.json", 100) is None
    assert af.read_user_file(plain, 1, head=True) == b"{"
    with pytest.raises(af.FolderError):
        af.read_user_file(plain, 1)
    outside = tmp_path / "secret.txt"
    outside.write_bytes(b"secret")
    os.link(outside, local / "hard.json")
    with pytest.raises(af.FolderError):
        af.read_user_file(local / "hard.json", 100)
    _junction(local / "via", tmp_path)
    try:
        with pytest.raises(af.FolderError):
            af.read_user_file(local / "via" / "secret.txt", 100)
    finally:
        (local / "via").rmdir()


def test_winaudit_writes_only_in_the_protected_folder(elevated, monkeypatch, tmp_path):
    data, local, temp = elevated
    monkeypatch.setenv(wa.LOGS_DIR_ENV, str(tmp_path / "planted"))  # any program can set it
    seen = {}

    class FakePowerShell:
        def __init__(self, args, **kwargs):
            seen["in"] = Path(args[args.index("-InFile") + 1])
            seen["out"] = Path(args[args.index("-OutFile") + 1])
            seen["env"] = kwargs["env"][wa.LOGS_DIR_ENV]
            seen["request"] = json.loads(seen["in"].read_text(encoding="utf-8"))
            seen["out"].write_text('{"ok": true, "error": null, "data": 1}', encoding="utf-8")
            self.returncode = 0

        def communicate(self, timeout=None):
            return b"", b""

    monkeypatch.setattr(wa.subprocess, "Popen", FakePowerShell)
    bridge = wa.WinAuditBridge()
    assert bridge.logs_dir == data / "winaudit"
    assert bridge.run("ping") == {"ok": True, "error": None, "data": 1}
    assert seen["in"].parent == seen["out"].parent == data / "winaudit"
    assert seen["env"] == str(data / "winaudit")  # the planted folder is ignored
    assert seen["request"]["action"] == "ping"
    assert not seen["in"].exists() and not seen["out"].exists()  # removed after the call
    bridge._write_progress_fallback(5, "x", "y", False)
    assert json.loads((data / "winaudit" / "scan-progress.json").read_text(encoding="utf-8"))["percent"] == 5
    assert list(temp.iterdir()) == [] and not (tmp_path / "planted").exists()
    assert not (local / "PCCommand").exists()


def test_winaudit_off_when_the_protected_folder_is_refused(elevated, monkeypatch):
    def refused():
        raise af.FolderError("link refused")

    monkeypatch.setattr(af, "data_dir", refused)
    bridge = wa.WinAuditBridge()
    res = bridge.run("ping")
    assert res["ok"] is False and "link refused" in res["error"]


def test_old_allow_list_is_taken_over_once(elevated):
    data, local, _ = elevated
    old = local / "PCCommand" / "Hub-Securite" / "winaudit"
    old.mkdir(parents=True)
    (old / "audit-allow.txt").write_text("# x\nC:\\Tools\\*\n", encoding="utf-8")
    before = _snapshot(local)
    wa.WinAuditBridge()
    assert (data / "winaudit" / "audit-allow.txt").read_text(encoding="utf-8") == "# x\nC:\\Tools\\*\n"
    assert _snapshot(local) == before
    (old / "audit-allow.txt").write_text("changed\n", encoding="utf-8")
    wa.WinAuditBridge()
    assert "changed" not in (data / "winaudit" / "audit-allow.txt").read_text(encoding="utf-8")


def test_old_allow_list_behind_a_junction_is_ignored(elevated, tmp_path):
    data, local, _ = elevated
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "audit-allow.txt").write_text("planted\n", encoding="utf-8")
    (local / "PCCommand" / "Hub-Securite").mkdir(parents=True)
    _junction(local / "PCCommand" / "Hub-Securite" / "winaudit", elsewhere)
    try:
        wa.WinAuditBridge()
        assert not (data / "winaudit" / "audit-allow.txt").exists()
    finally:
        (local / "PCCommand" / "Hub-Securite" / "winaudit").rmdir()


def test_protected_files_are_never_opened_if_they_exist(elevated, tmp_path, monkeypatch):
    data, _, _ = elevated
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"keep")
    target = data / "user-settings.json"
    planted = target.with_name(f"user-settings.json.{os.getpid()}.{'ab' * 8}.tmp")
    os.link(outside, planted)
    monkeypatch.setattr(af.secrets, "token_hex", lambda n: "ab" * 8)
    with pytest.raises(FileExistsError):
        af.write_protected_file(target, b"evil")
    assert outside.read_bytes() == b"keep"


def test_host_disables_powershells_module_cache():
    src = (ROOT / "host.py").read_text(encoding="utf-8-sig")
    assert 'os.environ["PSModuleAnalysisCachePath"] = "nul"' in src


def test_data_folder_rights_let_users_only_read():
    assert af.DATA_LEAF_SDDL == "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{sid})"


def test_update_check_answers_ok_false_when_the_file_cannot_be_written(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    (tmp_path / "Mr-Aurevo-X" / "user-settings.json").mkdir(parents=True)  # a folder in its place
    got = hub_update.set_github_update_check(False)
    assert got["ok"] is False and got["error"]
