#Requires -Version 5.1
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X
<#
.SYNOPSIS
  Build dist\Launch-Hub-Securite\ (exe + _internal) and dist\Launch-Hub-Securite.zip from this folder alone.

.DESCRIPTION
  1. Creates .venv (Python 3.11+) and installs requirements.txt (pinned, PyInstaller included).
  2. Regenerates THIRD_PARTY_NOTICES.md, then copies ui\ and backend\ to build\stage, Git-tracked files only when this is a Git
     checkout (local logs, settings and caches never end up in the exe).
  3. Runs PyInstaller in one-folder mode (no console, asks for admin rights at start). The app runs as
     administrator, so it is never built as a single self-extracting file: that would unpack into %TEMP%,
     a folder any program of the session can write to. Installed under Program Files, every file it
     loads stays in a folder only administrators can change.
  4. Packs that folder with version.json and the legal files into the portable zip.
  With -Setup it then builds dist\Hub-Securite-Setup-<version>.exe (needs Inno Setup 6).

.PARAMETER Setup
  Also build the installer.
.PARAMETER Recreate
  Delete .venv first.
.PARAMETER Python
  Python to create .venv with. Default: "py -3", then "python".
#>
param(
  [switch]$Setup,
  [switch]$Recreate,
  [string]$Python = ""
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$AppName = "Launch-Hub-Securite"
$Build = Join-Path $Root "build"
$Dist = Join-Path $Root "dist"
$ZipExtras = @("LICENSE", "NOTICE", "TRADEMARK.md", "THIRD_PARTY_NOTICES.md")

function Invoke-Checked {
  param([string]$What, [string]$Exe, [string[]]$Arguments)
  $prev = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  & $Exe @Arguments 2>&1 | ForEach-Object { "$_" } | Out-Host
  $code = $LASTEXITCODE
  $ErrorActionPreference = $prev
  if ($code -ne 0) { throw "$What failed (exit $code)" }
}

function Resolve-BasePython {
  if ($Python) { return $Python }
  foreach ($cand in @(@("py", "-3"), @("python"))) {
    try {
      $exe = $cand[0]
      $rest = @($cand | Select-Object -Skip 1)
      $out = & $exe @rest -c "import sys; print(sys.executable)" 2>$null
      if ($LASTEXITCODE -eq 0 -and $out) { return ("$out").Trim() }
    } catch { }
  }
  throw "Python 3.11+ not found (py -3 / python). Install it from https://www.python.org/downloads/windows/"
}

function Get-AppVersion {
  $json = Get-Content -LiteralPath (Join-Path $Root "version.json") -Raw -Encoding UTF8 | ConvertFrom-Json
  $v = ("" + $json.tag).TrimStart("v")
  if ($v -notmatch '^\d+\.\d+\.\d+$') { throw "version.json: bad tag '$($json.tag)'" }
  return $v
}

function Copy-Sources([string]$Stage) {
  if (Test-Path -LiteralPath $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force }
  $tracked = $null
  if ((Test-Path -LiteralPath (Join-Path $Root ".git")) -and (Get-Command git -ErrorAction SilentlyContinue)) {
    $tracked = @(& git -C $Root ls-files -- ui backend)
    if ($LASTEXITCODE -ne 0) { $tracked = $null }
  }
  if (-not $tracked) {
    # Source archive without Git: copy everything except local data.
    $tracked = @(Get-ChildItem -LiteralPath (Join-Path $Root "ui"), (Join-Path $Root "backend") -Recurse -File |
      Where-Object { $_.FullName -notmatch '\\(logs|__pycache__)\\' } |
      ForEach-Object { $_.FullName.Substring($Root.Length + 1) })
  }
  foreach ($rel in $tracked) {
    $src = Join-Path $Root $rel
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { continue }
    $dst = Join-Path $Stage $rel
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
    Copy-Item -LiteralPath $src -Destination $dst -Force
  }
}

function Write-VersionResource([string]$Path, [string]$Version) {
  $n = ($Version.Split(".") + @("0")) -join ", "
  @"
VSVersionInfo(
  ffi=FixedFileInfo(filevers=($n), prodvers=($n), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('Comments', 'Source: https://github.com/Mr-Aurevo-X/Hub-Securite'),
      StringStruct('CompanyName', 'Mr-Aurevo-X'),
      StringStruct('FileDescription', 'PC Command | Security'),
      StringStruct('FileVersion', '$Version'),
      StringStruct('InternalName', '$AppName'),
      StringStruct('LegalCopyright', 'Copyright (C) 2026 Mr-Aurevo-X. GPL-3.0-or-later.'),
      StringStruct('OriginalFilename', '$AppName.exe'),
      StringStruct('ProductName', 'PC Command | Security'),
      StringStruct('ProductVersion', '$Version')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"@ | Set-Content -LiteralPath $Path -Encoding UTF8
}

$version = Get-AppVersion
Write-Host "== Hub-Securite $version =="

# 1. Virtual environment
$venv = Join-Path $Root ".venv"
$venvPy = Join-Path $venv "Scripts\python.exe"
if ($Recreate -and (Test-Path -LiteralPath $venv)) { Remove-Item -LiteralPath $venv -Recurse -Force }
if (-not (Test-Path -LiteralPath $venvPy)) {
  $base = Resolve-BasePython
  Write-Host "Creating .venv with $base"
  Invoke-Checked "venv" $base @("-m", "venv", $venv)
}
Invoke-Checked "python version check" $venvPy @("-c", "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 'Python 3.11+ required')")
Invoke-Checked "pip install" $venvPy @("-m", "pip", "install", "--disable-pip-version-check", "-q", "-r", (Join-Path $Root "requirements.txt"))

# Third-party notices from the exact packages that go into the exe.
Invoke-Checked "third-party notices" $venvPy @((Join-Path $Root "scripts\third_party_notices.py"))

# 2. Sources
$stage = Join-Path $Build "stage"
Copy-Sources $stage
$verFile = Join-Path $Build "version-info.txt"
Write-VersionResource $verFile $version

# 3. PyInstaller
$pyiArgs = @(
  "-m", "PyInstaller", "--noconfirm", "--clean",
  "--onedir", "--noconsole", "--uac-admin", "--noupx",
  "--name", $AppName,
  "--paths", $Root, "--paths", (Join-Path $Root "backend"),
  "--add-data", ("{0};ui" -f (Join-Path $stage "ui")),
  "--add-data", ("{0};backend" -f (Join-Path $stage "backend")),
  "--add-data", ("{0};." -f (Join-Path $Root "version.json")),
  "--hidden-import", "webview", "--hidden-import", "clr",
  "--collect-all", "webview",
  "--icon", (Join-Path $Root "ui\brand-icon.ico"),
  "--version-file", $verFile,
  "--distpath", $Dist,
  "--workpath", (Join-Path $Build "pyi-work"),
  "--specpath", (Join-Path $Build "pyi-spec")
)
# Build-time packages pulled in by pywebview's hook folder: never ship them.
foreach ($mod in @("PyInstaller", "_pyinstaller_hooks_contrib", "altgraph", "pefile", "ordlookup", "setuptools", "pkg_resources")) {
  $pyiArgs += @("--exclude-module", $mod)
}
$pyiArgs += (Join-Path $Root "host.py")

$prevCfg = $env:PYINSTALLER_CONFIG_DIR
$env:PYINSTALLER_CONFIG_DIR = Join-Path $Build "pyi-config"
try {
  Invoke-Checked "PyInstaller" $venvPy $pyiArgs
} finally {
  $env:PYINSTALLER_CONFIG_DIR = $prevCfg
}
$appDir = Join-Path $Dist $AppName
$exe = Join-Path $appDir "$AppName.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "Missing $exe" }
$oldExe = Join-Path $Dist "$AppName.exe"
if (Test-Path -LiteralPath $oldExe) { Remove-Item -LiteralPath $oldExe -Force }

# 4. Portable zip
$zipStage = Join-Path $Build "zip"
if (Test-Path -LiteralPath $zipStage) { Remove-Item -LiteralPath $zipStage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $zipStage | Out-Null
Copy-Item -Path (Join-Path $appDir "*") -Destination $zipStage -Recurse
Copy-Item -LiteralPath (Join-Path $Root "version.json") -Destination $zipStage
foreach ($name in $ZipExtras) {
  $src = Join-Path $Root $name
  if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $zipStage }
}
$zip = Join-Path $Dist "$AppName.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path (Join-Path $zipStage "*") -DestinationPath $zip -CompressionLevel Optimal

Write-Host ""
foreach ($f in @($exe, $zip)) {
  Write-Host ("OK {0}  SHA-256 {1}" -f $f, (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash)
}

if ($Setup) {
  & (Join-Path $Root "installer\Build-Installer.ps1")
  if (-not $?) { throw "Installer build failed" }
}
