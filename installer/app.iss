; SPDX-License-Identifier: GPL-3.0-or-later
; Copyright (C) 2026 Mr-Aurevo-X
; =============================================================================
;  Mr-Aurevo-X - Inno Setup script for Python/PyInstaller apps
;
;  Not meant to be compiled by hand: installer/Build-Installer.ps1 stages the
;  PyInstaller output, writes a generated params file and calls
;      ISCC.exe /DParamsFile=<build\installer\params.iss> app.iss
;  Requires Inno Setup >= 6.3 (x64compatible, French.isl shipped).
; =============================================================================

#ifndef ParamsFile
  #error ParamsFile is not defined - run installer\Build-Installer.ps1 instead of compiling app.iss directly.
#endif
#include ParamsFile

; ---- defaults for optional params -------------------------------------------
#ifndef Publisher
  #define Publisher "Mr-Aurevo-X"
#endif
#ifndef Privileges
  #define Privileges "lowest"
#endif
#ifndef PrereqWebView2
  #define PrereqWebView2 0
#endif
#ifndef DesktopIconChecked
  #define DesktopIconChecked 0
#endif
#ifndef RunAfterInstall
  #define RunAfterInstall 1
#endif
#ifndef CloseRunningApp
  #define CloseRunningApp 0
#endif
#ifndef ProgramFilesOnly
  #define ProgramFilesOnly 0
#endif

; AppId must be "{{GUID}" in [Setup] ("{{" = literal "{").
#define AppIdEsc "{{" + AppGuid + "}"

[Setup]
AppId={#AppIdEsc}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#Publisher}
#ifdef AppUrl
AppPublisherURL={#AppUrl}
AppSupportURL={#AppUrl}
AppUpdatesURL={#AppUrl}
#endif
VersionInfoVersion={#AppVersionNumeric}
VersionInfoProductName={#AppName}
VersionInfoCompany={#Publisher}
VersionInfoDescription={#AppName} Setup
VersionInfoCopyright=(c) {#Publisher}

DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
#if ProgramFilesOnly
; programFilesOnly: the app runs as administrator, so it lives only under
; Program Files, a folder that only administrators can change.
DisableDirPage=yes
UsePreviousAppDir=no
#else
DisableDirPage=auto
UsePreviousAppDir=yes
#endif
UsePreviousLanguage=yes
ShowLanguageDialog=auto

PrivilegesRequired={#Privileges}
#if Privileges == "lowest"
; per-user by default (%LOCALAPPDATA%\Programs), /ALLUSERS still possible on the command line
PrivilegesRequiredOverridesAllowed=commandline
#endif

ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\{#ExeName}
UninstallDisplayName={#AppName}
#ifdef LicenseFile
LicenseFile={#LicenseFile}
#endif

OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
#if DesktopIconChecked
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
#else
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
#endif

[Files]
; StageDir = PyInstaller output (onefile exe or onedir folder) + extra files, prepared by Build-Installer.ps1
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

; InstallDeleteIss = generated [InstallDelete] / [UninstallDelete] lists from installer.json
; "installDelete" (old files removed from {app} before the new ones are copied) and
; "uninstallDelete" (data the app writes in {app}, removed on uninstall).
#ifdef InstallDeleteIss
  #include InstallDeleteIss
#endif

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#ExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#ExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

#if RunAfterInstall
; shellexec: an exe with a requireAdministrator manifest started from a per-user
; (non-elevated) setup needs ShellExecute to get its UAC prompt; harmless otherwise.
; runasoriginaluser (already the default with postinstall, kept explicit): the app starts
; as the user who ran setup, not with setup's admin token, and asks for elevation itself.
[Run]
Filename: "{app}\{#ExeName}"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent shellexec runasoriginaluser
#endif

; ---- optional includes -------------------------------------------------------
; Prerequisite hooks each define a <Name>_Prepare(): String function.
; CustomIss = app-specific script (extra [Files]/[Run]/[Code]...); it may
; #define CustomPrepare and implement  function Custom_Prepare(): String;
; An include may end inside a [Code] section, where ';' is NOT a comment:
; never put ';' comment lines between or after these includes, and start a
; custom .iss with a section header.
#if PrereqWebView2
  #include "prereq-webview2.iss"
#endif
#ifdef CustomIss
  #include CustomIss
#endif

[Code]
#if CloseRunningApp
// closeRunningApp: the app may run elevated with a window Restart Manager cannot
// close (pywebview). Stop ONLY the processes whose image is {app}\<ExeName>
// (same-named exes elsewhere are left alone), before install/upgrade and on uninstall.
procedure CloseInstalledApp();
var
  ExePath, Cmd: String;
  RC: Integer;
begin
  ExePath := ExpandConstant('{app}\{#ExeName}');
  if not FileExists(ExePath) then Exit;
  StringChangeEx(ExePath, '''', '''''', True);
  Cmd := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
         'Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq ''' + ExePath + ''' } | ' +
         'Stop-Process -Force -ErrorAction SilentlyContinue"';
  Log('closeRunningApp: ' + Cmd);
  if Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Cmd, '', SW_HIDE, ewWaitUntilTerminated, RC) then
    Log(Format('closeRunningApp: exit code %d', [RC]))
  else
    Log('closeRunningApp: unable to start powershell.exe: ' + SysErrorMessage(RC));
  Sleep(500);
end;

// True while {app}\<ExeName> is still in use (a running exe cannot be opened
// for exclusive write). Works even when the app runs elevated and this setup
// does not, where Stop-Process above is denied.
function InstalledAppIsRunning(): Boolean;
var
  ExePath, Cmd: String;
  RC: Integer;
begin
  Result := False;
  ExePath := ExpandConstant('{app}\{#ExeName}');
  if not FileExists(ExePath) then Exit;
  StringChangeEx(ExePath, '''', '''''', True);
  Cmd := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
         'try { $f = [IO.File]::Open(''' + ExePath + ''', ''Open'', ''ReadWrite'', ''None''); $f.Close(); exit 0 } catch { exit 3 }"';
  if Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Cmd, '', SW_HIDE, ewWaitUntilTerminated, RC) then
    Result := (RC = 3);
  Log(Format('closeRunningApp: still running = %d', [Ord(Result)]));
end;

function StillRunningMessage(): String;
begin
  if ActiveLanguage() = 'fr' then
    Result := '{#AppName} est encore ouvert et n''a pas pu ' + #$00EA + 'tre ferm' + #$00E9 +
              ' (il tourne peut-' + #$00EA + 'tre en administrateur).' + #13#10 +
              'Fermez {#AppName}, puis relancez.'
  else
    Result := '{#AppName} is still running and could not be closed (it may run as administrator).' + #13#10 +
              'Close {#AppName}, then run this again.';
end;

// Uninstall: close the app, and stop cleanly (nothing removed) if its exe is
// still locked, instead of leaving an orphan exe behind.
function InitializeUninstall(): Boolean;
begin
  Result := True;
  CloseInstalledApp();
  if InstalledAppIsRunning() then
  begin
    SuppressibleMsgBox(StillRunningMessage(), mbError, MB_OK, IDOK);
    Result := False;
  end;
end;
#endif

#if ProgramFilesOnly
// An older install of this AppId found outside {autopf}\<AppName> (a folder
// chosen by hand, or a per-user install) is uninstalled first, so no copy of the
// admin app stays in a folder a normal user can change. User settings live in
// %LOCALAPPDATA% / %APPDATA% and are not touched by the uninstaller.
function MovePreviousInstall(RootKey: Integer): String;
var
  Key, Prev, Target, Uninst: String;
  RC, I: Integer;
begin
  Result := '';
  Key := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{' + '{#AppGuid}' + '}_is1';
  if not RegQueryStringValue(RootKey, Key, 'Inno Setup: App Path', Prev) then Exit;
  Prev := RemoveBackslashUnlessRoot(Trim(Prev));
  Target := RemoveBackslashUnlessRoot(ExpandConstant('{autopf}\{#AppName}'));
  if (Prev = '') or (CompareText(Prev, Target) = 0) then Exit;
  Log('programFilesOnly: previous install in ' + Prev + ', target ' + Target);
  if not RegQueryStringValue(RootKey, Key, 'UninstallString', Uninst) then Uninst := '';
  Uninst := RemoveQuotes(Trim(Uninst));
  if (Uninst <> '') and FileExists(Uninst) then
  begin
    if Exec(Uninst, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, RC) then
      Log(Format('programFilesOnly: old uninstaller exit code %d', [RC]))
    else
      Log('programFilesOnly: unable to start the old uninstaller: ' + SysErrorMessage(RC));
    for I := 1 to 20 do
    begin
      if not FileExists(AddBackslash(Prev) + '{#ExeName}') then Break;
      Sleep(500);
    end;
  end;
  if FileExists(AddBackslash(Prev) + '{#ExeName}') then
  begin
    if ActiveLanguage() = 'fr' then
      Result := 'Une ancienne installation de {#AppName} se trouve dans :' + #13#10 + Prev + #13#10 +
                'Elle n''a pas pu ' + #$00EA + 'tre d' + #$00E9 + 'sinstall' + #$00E9 + 'e. D' + #$00E9 + 'sinstallez-la depuis Param' + #$00E8 + 'tres > Applications (vos r' + #$00E9 + 'glages sont gard' + #$00E9 + 's), puis relancez.'
    else
      Result := 'An older install of {#AppName} is in:' + #13#10 + Prev + #13#10 +
                'It could not be uninstalled. Uninstall it from Settings > Apps (your settings are kept), then run this again.';
  end;
end;

function MovePreviousInstalls(): String;
begin
  Result := MovePreviousInstall(HKLM64);
  if Result = '' then Result := MovePreviousInstall(HKLM32);
  if Result = '' then Result := MovePreviousInstall(HKCU);
end;
#endif

// Runs in interactive AND silent mode, before any file is copied.
// Returning a non-empty string aborts the install with that message.
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
#if ProgramFilesOnly
  Result := MovePreviousInstalls();
  if Result <> '' then Exit;
#endif
#if CloseRunningApp
  CloseInstalledApp();
  if InstalledAppIsRunning() then Result := StillRunningMessage();
#endif
#if PrereqWebView2
  if Result = '' then Result := WebView2_Prepare();
#endif
#ifdef CustomPrepare
  if Result = '' then Result := Custom_Prepare();
#endif
end;
