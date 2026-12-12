# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""conftest.py keeps every test away from the real user data and system folders."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

import admin_folders as af
from tools.fileguard import ownership


def test_user_folders_point_at_the_test_folder(tmp_path):
    for name in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP"):
        assert Path(os.environ[name]).is_relative_to(tmp_path), name
    assert Path(tempfile.gettempdir()).is_relative_to(tmp_path)


def test_hub_is_never_seen_elevated_by_default():
    assert af.is_elevated() is False


def test_real_program_data_is_refused():
    with pytest.raises(af.FolderError, match="test refused"):
        af.elevated_data_dir()
    with pytest.raises(af.FolderError, match="test refused"):
        af.elevated_profile_dir()
    with pytest.raises(af.FolderError, match="test refused"):
        af.data_dir()


def test_rights_changes_outside_the_test_folder_are_refused_before_acting():
    home = Path.home()
    before = af.dacl_sddl(home), af.owner_sid(home)
    with pytest.raises(af.FolderError, match="test refused"):
        ownership.take_ownership_tree(home, af.current_user_sid())
    with pytest.raises(af.FolderError, match="test refused"):
        af.take_over_dir(home, "D:P(A;;FA;;;SY)", af.current_user_sid(), "BA")
    with pytest.raises(af.FolderError, match="test refused"):
        af.write_protected_file(home / "x.txt", b"x")
    assert (af.dacl_sddl(home), af.owner_sid(home)) == before
    assert not (home / "x.txt").exists()
