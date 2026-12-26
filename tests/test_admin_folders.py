# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""The WebView2 profile of the elevated hub: only in folders administrators
control (an elevated process never writes where the user can).

These tests run without admin rights: the folders they make are owned by this
user, who is passed as a trusted owner and must be able to create the next
folder. The real run uses PARENT_SDDL and TRUSTED_OWNERS (checked below)."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from unittest import mock

import pytest

import admin_folders as af


@pytest.fixture
def sid() -> str:
    return af.current_user_sid()


def _make(base: Path, sid: str) -> Path:
    return af.elevated_profile_dir(base, sid, frozenset({sid}), af.PARENT_SDDL + f"(A;OICI;FA;;;{sid})", sid)


def _junction(link: Path, target: Path) -> None:
    if subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                      capture_output=True, check=False).returncode != 0:
        pytest.skip("junction not available")


def test_folders_and_rights(tmp_path, sid):
    leaf = _make(tmp_path, sid)
    assert leaf == tmp_path / "Mr-Aurevo-X" / "Hub-Securite" / "WebView2" / sid
    for folder in (leaf.parent.parent.parent, leaf.parent.parent, leaf.parent):
        assert af.dacl_sddl(folder).startswith(af.PARENT_SDDL)  # set at creation, not inherited
    dacl = af.dacl_sddl(leaf)
    assert dacl == af.LEAF_SDDL.format(sid=sid)
    assert ";;;BU)" not in dacl  # other users: nothing
    assert _make(tmp_path, sid) == leaf  # second run reuses it


def test_production_rights():
    assert af.PARENT_SDDL == "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
    assert af.TRUSTED_OWNERS == frozenset({"S-1-5-18", "S-1-5-32-544"})
    assert "(A;;0x1201ff;;;{sid})" in af.LEAF_SDDL
    # the user's right on the leaf itself: no DELETE, WRITE_DAC or WRITE_OWNER
    assert 0x1201FF & (0x10000 | 0x40000 | 0x80000) == 0


def test_users_only_read_the_folders_on_the_way():
    aces = re.findall(r"\(([^)]*)\)", af.PARENT_SDDL)
    assert [ace.split(";")[2] for ace in aces if ace.endswith(";BU")] == ["0x1200a9"]  # read and list
    assert all(ace.split(";")[-1] in {"SY", "BA", "BU"} for ace in aces)


def test_folder_owned_by_someone_else_is_refused(tmp_path, sid):
    (tmp_path / "Mr-Aurevo-X").mkdir()  # owned by this user, who is not trusted in the real run
    with mock.patch.object(af, "take_over_dir", side_effect=af.FolderError("x")), \
            pytest.raises(af.FolderError):
        af.elevated_profile_dir(tmp_path, sid)


def test_link_on_the_way_is_refused(tmp_path, sid):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "Mr-Aurevo-X").mkdir()
    link = tmp_path / "Mr-Aurevo-X" / "Hub-Securite"
    _junction(link, elsewhere)
    try:
        with pytest.raises(af.FolderError):
            _make(tmp_path, sid)
        assert list(elsewhere.iterdir()) == []  # nothing created through the link
    finally:
        link.rmdir()


def test_bad_sid_is_refused(tmp_path, sid):
    for bad in ("S-1-5-21-1-..\\x", "Everyone", "S-1-5-21-1)(A;;FA;;;WD"):
        with pytest.raises(af.FolderError):
            _make(tmp_path, bad)
    assert not (tmp_path / "Mr-Aurevo-X").exists()


def test_program_data_comes_from_the_windows_api(tmp_path, monkeypatch):
    monkeypatch.setenv("ProgramData", str(tmp_path))
    monkeypatch.setenv("ALLUSERSPROFILE", str(tmp_path))
    assert af.program_data() != tmp_path


def _rights(path: Path) -> str:
    """The ACEs of a DACL, without the inherited / protected marks."""
    return re.sub(r"ID(?=[;A-Z]*;)", "", af.dacl_sddl(path)).replace("D:P", "D:")


def test_take_over_touches_only_the_folder(tmp_path, sid):
    sddl = af.PARENT_SDDL + f"(A;OICI;FA;;;{sid})"
    folder = tmp_path / "Mr-Aurevo-X"
    (folder / "child" / "grand").mkdir(parents=True)
    (folder / "file.txt").write_bytes(b"x")
    outside = tmp_path / "outside"
    (outside / "inner").mkdir(parents=True)
    _junction(folder / "link", outside)
    try:
        inside = [folder / "child", folder / "file.txt"]
        untouched = [folder / "child" / "grand", outside, outside / "inner"]
        rights = {p: _rights(p) for p in inside}
        exact = {p: af.dacl_sddl(p) for p in untouched}
        assert not af.dacl_sddl(folder).startswith("D:P")
        af.take_over_dir(folder, sddl, sid, sid)
        assert af.dacl_sddl(folder) == sddl
        assert {p: _rights(p) for p in inside} == rights
        assert {p: af.dacl_sddl(p) for p in untouched} == exact  # deeper, and through the link
    finally:
        (folder / "link").rmdir()


def test_take_over_refuses_a_junction(tmp_path, sid):
    outside = tmp_path / "outside"
    outside.mkdir()
    before = af.dacl_sddl(outside)
    _junction(tmp_path / "Mr-Aurevo-X", outside)
    try:
        with pytest.raises(af.FolderError):
            af.take_over_dir(tmp_path / "Mr-Aurevo-X", af.PARENT_SDDL, sid, sid)
        assert af.dacl_sddl(outside) == before
    finally:
        (tmp_path / "Mr-Aurevo-X").rmdir()


def test_take_over_refuses_another_owner(tmp_path, sid):
    folder = tmp_path / "Mr-Aurevo-X"
    folder.mkdir()
    before = af.dacl_sddl(folder)
    with pytest.raises(af.FolderError):
        af.take_over_dir(folder, af.PARENT_SDDL, "S-1-5-21-1-2-3-1001", sid)
    assert af.dacl_sddl(folder) == before


def test_protected_dir_takes_over_only_for_this_user(tmp_path, sid):
    sddl = af.PARENT_SDDL + f"(A;OICI;FA;;;{sid})"
    folder = tmp_path / "x"
    folder.mkdir()
    (folder / "planted.json").write_bytes(b"x")
    with mock.patch.object(af, "take_over_dir") as took, \
            mock.patch.object(af, "owner_sid", side_effect=[sid, af.ADMINS_SID]):
        af._protected_dir(folder, sddl, af.TRUSTED_OWNERS, sid, sid)
    took.assert_called_once_with(folder, sddl, sid, sid)
    # What a program of the user had put there is never used: kept aside, in a new folder.
    assert list(folder.iterdir()) == []
    assert [p.read_bytes() for p in tmp_path.glob("x.old-*/planted.json")] == [b"x"]
    with mock.patch.object(af, "take_over_dir"), mock.patch.object(af, "owner_sid", return_value=sid), \
            pytest.raises(af.FolderError):
        af._protected_dir(folder, sddl, af.TRUSTED_OWNERS, sid, sid)  # still not admin-owned
    with pytest.raises(af.FolderError):
        af._protected_dir(folder, "D:", af.TRUSTED_OWNERS)  # no user given: refused


def test_every_folder_of_the_chain_is_checked(tmp_path, sid):
    with mock.patch.object(af, "_protected_dir") as made:
        leaf = af.elevated_profile_dir(tmp_path, sid)
    paths = [c.args[0] for c in made.call_args_list]
    assert paths == [tmp_path / "Mr-Aurevo-X", tmp_path / "Mr-Aurevo-X" / "Hub-Securite",
                     tmp_path / "Mr-Aurevo-X" / "Hub-Securite" / "WebView2", leaf]
    for call in made.call_args_list:
        assert call.args[2:] == (af.TRUSTED_OWNERS, sid, "BA")
    assert made.call_args_list[-1].args[1] == af.LEAF_SDDL.format(sid=sid)
    assert all(c.args[1] == af.PARENT_SDDL for c in made.call_args_list[:-1])
