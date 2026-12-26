# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""The WinAudit bridge runs as admin: its first lines must not auto-load a module of the user."""

import os
import subprocess
from pathlib import Path

from security import powershell_exe

BRIDGE = Path(__file__).resolve().parents[1] / "backend" / "tools" / "winaudit" / "api" / "Invoke-WinAuditApi.ps1"


def test_the_bridge_sets_its_module_folder_without_any_command(tmp_path):
    module = tmp_path / "Microsoft.PowerShell.Management"
    module.mkdir()
    (module / "Microsoft.PowerShell.Management.psm1").write_text(
        "function Join-Path { param($a,$b) [Console]::WriteLine('PLANTED'); \"$a\\$b\" }\n", encoding="ascii")
    text = BRIDGE.read_text(encoding="utf-8-sig")
    # From the first statement to the end of the PSModulePath line, then a real command.
    head = text[text.index("$ErrorActionPreference"):]
    head = head[:head.index("\n", head.index("$env:PSModulePath")) + 1]
    script = tmp_path / "head.ps1"
    script.write_text(head + "Join-Path a b\n", encoding="utf-8")
    genuine = Path(powershell_exe()).parent / "Modules"
    out = subprocess.run(
        [powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        env={**os.environ, "PSModulePath": f"{tmp_path};{genuine}"}, capture_output=True, text=True, timeout=60,
    ).stdout
    assert "PLANTED" not in out and "a\\b" in out
