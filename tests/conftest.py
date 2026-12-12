# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Tests never act on the real user's data or on the real system folders.

Every test runs with:
- LOCALAPPDATA, APPDATA, TEMP, TMP and tempfile's folder pointed at its own
  tmp_path (a test may point them elsewhere inside tmp_path);
- the hub seen as not elevated, with no cached data folder: even when pytest
  is started from an administrator terminal, nothing reaches the real
  %ProgramData%\\Mr-Aurevo-X folder (a test that simulates elevation also
  replaces the data folder);
- every function that creates folders with set rights, changes an owner or
  rights, or writes a protected file refused outside pytest's disposable
  folder (checked on the real path, links resolved) before it acts.
"""

import sys
import tempfile
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

import admin_folders  # noqa: E402
from tools.fileguard import ownership, permission_audit  # noqa: E402


@pytest.fixture(autouse=True)
def _never_real_user_data(tmp_path, tmp_path_factory, monkeypatch):
    base = tmp_path_factory.getbasetemp().resolve()
    assert "pytest-of-" in str(base) or "pytest" in base.name, base

    def inside(path) -> bool:
        real = Path(path).resolve()
        return real == base or base in real.parents

    def refuse_outside(fn, what):
        def wrapper(path, *args, **kwargs):
            if path is None or not inside(path):
                raise admin_folders.FolderError(f"test refused: {what} outside the test folder: {path}")
            return fn(path, *args, **kwargs)
        return wrapper

    env = tmp_path / "_env"
    for name, sub in (("LOCALAPPDATA", "Local"), ("APPDATA", "Roaming"), ("TEMP", "Temp"), ("TMP", "Temp")):
        (env / sub).mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(name, str(env / sub))
    monkeypatch.setattr(tempfile, "tempdir", str(env / "Temp"))

    monkeypatch.setattr(admin_folders, "is_elevated", lambda: False)
    monkeypatch.setattr(admin_folders, "_data_dir", None)

    orig_elevated_dir = admin_folders._elevated_dir

    def elevated_dir(kind, leaf_sddl, base_dir, *args):
        if base_dir is None or not inside(base_dir):
            raise admin_folders.FolderError(f"test refused: real %ProgramData% ({base_dir})")
        return orig_elevated_dir(kind, leaf_sddl, base_dir, *args)

    monkeypatch.setattr(admin_folders, "_elevated_dir", elevated_dir)
    for name in ("_protected_dir", "take_over_dir", "write_protected_file", "new_protected_file"):
        monkeypatch.setattr(admin_folders, name, refuse_outside(getattr(admin_folders, name), name))
    tree = refuse_outside(ownership.take_ownership_tree, "take ownership")
    monkeypatch.setattr(ownership, "take_ownership_tree", tree)
    monkeypatch.setattr(permission_audit, "take_ownership_tree", tree)
