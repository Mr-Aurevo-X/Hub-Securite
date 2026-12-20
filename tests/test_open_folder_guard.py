# Copyright (C) 2026 Mr-Aurevo-X
# SPDX-License-Identifier: GPL-3.0-or-later
"""A path from the page may only open an existing folder, never launch a file."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import unelevated  # noqa: E402
from tools.reporadar import service as reporadar  # noqa: E402


@pytest.fixture
def shell():
    with mock.patch.object(unelevated, "open_with_shell") as m:
        yield m


def test_existing_dir_accepts_folder(tmp_path):
    assert unelevated.existing_dir(str(tmp_path)) == tmp_path.resolve()


@pytest.mark.parametrize("name", ["tool.exe", "run.bat"])
def test_existing_dir_refuses_files(tmp_path, name):
    f = tmp_path / name
    f.write_text("x")
    assert unelevated.existing_dir(str(f)) is None


@pytest.mark.parametrize("bad", ["", None, "Z:\\nope\\missing", "C:\\Windows\\System32\\notepad.exe"])
def test_existing_dir_refuses_other(bad):
    assert unelevated.existing_dir(bad) is None


def test_reporadar_open_folder_accepts_dir(tmp_path, shell):
    assert reporadar.open_folder(str(tmp_path))["ok"] is True
    shell.assert_called_once_with(str(tmp_path.resolve()))


@pytest.mark.parametrize("name", ["tool.exe", "run.bat", "missing"])
def test_reporadar_open_folder_refuses(tmp_path, shell, name):
    f = tmp_path / name
    if name != "missing":
        f.write_text("x")
    assert reporadar.open_folder(str(f))["ok"] is False
    shell.assert_not_called()
