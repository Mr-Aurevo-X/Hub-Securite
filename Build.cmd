:: SPDX-License-Identifier: GPL-3.0-or-later
:: Copyright (C) 2026 Mr-Aurevo-X

@echo off
REM Builds dist\Launch-Hub-Securite.exe + dist\Launch-Hub-Securite.zip (see Build.ps1).
REM "Build.cmd setup" also builds dist\Hub-Securite-Setup-<version>.exe (Inno Setup 6).
cd /d "%~dp0"
if /i "%~1"=="setup" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build.ps1" -Setup
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build.ps1"
)
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)
