# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""FileGuard's take ownership never follows a link out of the chosen folder.

takeown /R and icacls /T both went through a junction placed inside it. These
tests run without admin rights, on folders this user owns: the owner and the
explicit full-control entry are checked, and what lies behind a link must not
change at all."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

import admin_folders as af
from tools.fileguard import ownership, permission_audit

ROOT = Path(__file__).resolve().parent.parent


def _junction(link: Path, target: Path) -> None:
    if subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                      capture_output=True, check=False).returncode != 0:
        pytest.skip("junction not available")


@pytest.fixture
def tree(tmp_path):
    chosen = tmp_path / "chosen"
    (chosen / "sub" / "deep").mkdir(parents=True)
    (chosen / "a.txt").write_bytes(b"a")
    (chosen / "sub" / "deep" / "b.txt").write_bytes(b"b")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "target.txt").write_bytes(b"x")
    os.link(outside / "target.txt", chosen / "hard.txt")  # second hard link to an outside file
    _junction(chosen / "sub" / "link", outside)
    yield chosen, outside
    (chosen / "sub" / "link").rmdir()


def _explicit_full(path: Path, sid: str) -> bool:
    """Full control for the user: set here, or inherited from the folder above
    (Windows recomputes this object's inherited entries from its parent)."""
    return re.search(rf"\(A;[A-Z]*;FA;;;{re.escape(sid)}\)", af.dacl_sddl(path)) is not None


def test_owner_and_rights_set_inside_but_not_through_links(tree):
    chosen, outside = tree
    sid = af.current_user_sid()
    before = {p: af.dacl_sddl(p) for p in (outside, outside / "target.txt")}
    counts = ownership.take_ownership_tree(chosen, sid)
    assert counts["changed"] == 5  # chosen, sub, deep, a.txt, b.txt
    assert counts["links"] == 1 and counts["hardlinks"] == 1 and counts["errors"] == 0
    for p in (chosen, chosen / "sub", chosen / "sub" / "deep", chosen / "a.txt", chosen / "sub" / "deep" / "b.txt"):
        assert af.owner_sid(p) == sid
        assert _explicit_full(p, sid), p
    assert {p: af.dacl_sddl(p) for p in before} == before  # behind the junction / hard link: unchanged


def test_chosen_folder_that_is_a_junction_is_refused(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    before = af.dacl_sddl(outside)
    _junction(tmp_path / "chosen", outside)
    try:
        with pytest.raises(OSError):
            ownership.take_ownership_tree(tmp_path / "chosen", af.current_user_sid())
        assert af.dacl_sddl(outside) == before
    finally:
        (tmp_path / "chosen").rmdir()


def test_take_ownership_uses_no_link_following_tool():
    src = (ROOT / "backend" / "tools" / "fileguard" / "permission_audit.py").read_text(encoding="utf-8-sig")
    assert "takeown.exe" not in src and "icacls.exe" not in src
    assert "take_ownership_tree(fp, admin_folders.current_user_sid())" in src
    assert "USERNAME" not in src  # the user is the token's, not an environment variable


def test_take_ownership_reports_counts(tree, monkeypatch):
    chosen, _ = tree
    res = permission_audit.take_ownership(str(chosen), is_admin=True, session_root=chosen)
    assert res["ok"] and res["changed"] == 5 and res["skippedLinks"] == 1 and res["skippedHardLinks"] == 1
