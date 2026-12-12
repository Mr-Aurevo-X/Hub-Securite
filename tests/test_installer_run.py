# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""The installer's "launch" box starts the hub as the user, never with setup's admin token."""
from __future__ import annotations

import re
from pathlib import Path

ISS = Path(__file__).resolve().parent.parent / "installer" / "app.iss"


def _run_lines() -> list[str]:
    text = ISS.read_text(encoding="utf-8-sig")
    section = re.search(r"^\[Run\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    assert section, "no [Run] section"
    return [line for line in section.group(1).splitlines() if line.startswith("Filename:")]


def test_launch_after_setup_runs_as_the_original_user():
    lines = [line for line in _run_lines() if "{#ExeName}" in line]
    assert len(lines) == 1
    flags = re.search(r"Flags:\s*([^;]+)", lines[0]).group(1).split()
    assert "postinstall" in flags and "runasoriginaluser" in flags
    assert "runascurrentuser" not in flags
