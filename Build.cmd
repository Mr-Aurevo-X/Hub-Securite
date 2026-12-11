:: Copyright (c) 2026 Mr-Aurevo-X. All rights reserved.
:: SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
:: Author: Mr-Aurevo-X
@echo off
REM Builds Launch-Hub-Securite.exe with the shared tree script (scripts\Build-PCCommand-Binaries.ps1,
REM which strips local logs/ from backend), then copies it to dist\ for the installer.
REM "Build.cmd setup" also builds dist\Hub-Securite-Setup-<version>.exe (Inno Setup 6, DevTreeTemplates/installer).
cd /d "%~dp0"
set "TREE_ROOT=%~dp0..\.."
powershell -NoProfile -ExecutionPolicy Bypass -File "%TREE_ROOT%\scripts\Build-PCCommand-Binaries.ps1" -Hub Securite
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)
if not exist "dist" mkdir "dist"
copy /Y "%TREE_ROOT%\_artifacts\hub-ship\Launch-Hub-Securite.exe" "dist\Launch-Hub-Securite.exe" >nul
if errorlevel 1 (
  echo Build failed: Launch-Hub-Securite.exe missing in _artifacts\hub-ship.
  exit /b 1
)
echo OK: dist\Launch-Hub-Securite.exe
if /i "%~1"=="setup" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\Build-Installer.ps1"
  if errorlevel 1 exit /b 1
)
