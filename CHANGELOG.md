# Changelog — PC Command | Security

## 2.1.7

- About shows the current name, "PC Command | Security", and the project's new address, github.com/MrAurevo/Hub-Securite.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 2.1.6

- Security: taking ownership of a folder now also asks for a Yes in a Windows message box.
- Security: the app, which runs as administrator, is better separated from the other programs of your session, and its window runs only the app's own scripts.
- The title bar shows the app name and version.
- The author's name is now shown as Mr-Aurevo.
- Updates: release pages are also accepted from the project's new GitHub home, MrAurevo. Install this version so that the
  button of an update notice keeps opening the release page after the move; earlier versions refuse the new address.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 2.1.5

- New app icon.
- WinAudit: severities in the interface language, Cancel hidden when nothing is running, checklist no longer squashed.
- Window buttons follow the language.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 2.1.4

- **Closing the window during a security audit now stops the scan**, like the Cancel button.
- About, "check for updates" box: when the choice cannot be saved, the box goes back to its previous state and a
  message says so. It used to look saved, then came back at the next start.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 2.1.3

- About: the app version is shown again (it read "Version ?" when the dashboard took a few seconds to load).

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 2.1.2

Security patch release.

- Security: the repository tool opens a path only if it is an existing folder, never a file; WinAudit values are escaped before display.
- Crypto tips: the dialog now works the same way in every app; the Discord and tips buttons no longer open twice per click; XRP and XLM are shown with no destination tag or memo.
- Build: every Python dependency of the app is now pinned to an exact version.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 2.1.1

- Security: the app run as administrator refuses whole drives, `C:\Users` and `ProgramData` as targets, and never opens a shortcut or script file (`.lnk`, `.url`, `.hta`, `.reg`…).
- Window: it finds its own window instead of the one in front, gets its normal size back after minimise or maximise, and can no longer be resized by its edges while maximised; the resize edges no longer get in the way of the window buttons, and dialogs are centred.
- Installer: the app starts after setup with your normal user rights.
- Installer: a copy installed in another folder by an older version is now reported and its desktop shortcut removed, instead of being uninstalled by the admin setup.
- RepoRadar fetch status and the firewall profiles (Domain, Private, Public) are translated in both languages.
- Legal: the in-app terms now say they are governed by Belgian law, like `TERMS.md`; About states the GPL, the source link and the absence of warranty.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 2.1.0

- **License changed to GPL-3.0-or-later.** Versions 2.0.6 and earlier stay under the PolyForm Noncommercial License 1.0.0. Source files carry SPDX headers; `THIRD_PARTY_NOTICES.md` lists every bundled component with its license text.
- Security: RepoRadar runs Git, and the app opens reports, folders, links and sibling apps, with your normal user rights instead of the app's admin rights.
- Security: system tools (PowerShell, cmd, taskkill…) start from their full System32 path, and PowerShell loads only the modules that ship with Windows.
- Security: the FileGuard path reaches PowerShell as data, never as code; take ownership refuses every system folder (Windows, Program Files, ProgramData, drive roots, `C:\Users`).
- Security: the local metrics server needs a key created at each start and owns its port alone (no other program can listen on it too); WinAudit opens only report files; the built app only loads its own bundled interface.
- Security: WinAudit's NetMap button only starts a launcher installed under Program Files, never one found in a folder any user can write to.
- Security: the page can call only the app functions it uses. The window library let a page reach internal objects of the app by name (for example a script WinAudit runs as administrator); every call from the page is now checked against a fixed list.
- Security: WebView2 keeps its working data in `%ProgramData%\Mr-Aurevo-X\Hub-Securite\WebView2\<user>`, in folders only administrators control, instead of `%TEMP%`, and ignores `WEBVIEW2_*` variables (another browser, a debugging port) that any program can set for the user.
- Security: run as administrator, the app writes nothing in a folder you can change (`%LOCALAPPDATA%`, `%TEMP%`), where a link could send its writes elsewhere. Its settings and WinAudit data (last scan, baselines, reports, allow list, exchange files) go to `%ProgramData%\Mr-Aurevo-X\Hub-Securite\Data\<user>`, which only administrators can change; your allow list is copied there once. The shared `user-settings.json` is only read, and refused if it is a link. `WINAUDIT_LOGS_DIR` is ignored when elevated.
- Security: take ownership no longer uses `takeown /R` and `icacls /T`, which followed junctions inside the chosen folder (and `takeown /D Y` failed on French Windows). Each item is now changed on its own, without following links; links, junctions and files with several hard links are left as they are and counted.
- Security: the app is now built as a folder instead of a single self-extracting exe, so it no longer unpacks code into `%TEMP%`. The installer always installs it under `C:\Program Files\Hub-Securite\` and removes an older copy installed in another folder (settings are kept). Releases now carry the installer only: the portable zip is no longer published. `Build.cmd` still builds one from source; it runs from a folder you can change, so the README and `SECURITY.md` recommend the installer.
- The whole app is available in French and English: every screen, message, WinAudit finding and report, About, legal texts and the donation dialog. A test keeps both languages in step.
- CertView shows certificate expiry as a date in the chosen language.
- WinAudit keeps your edited allow list with its other data, so updates no longer reset it.
- About shows the version, the GPL notice, the source code link and the absence of warranty; the privacy text lists every connection (GitHub check, WinAudit reverse DNS, RepoRadar fetch) and the WinAudit data folder.
- The donation dialog shows the donation terms and notes that XRP needs no destination tag and XLM no memo.
- The release check identifies the app in its User-Agent.
- Built from this repository alone with `Build.cmd`; tests (`pytest`) and lint (`ruff`) included. The installer shows the GPL on its license page and ships `THIRD_PARTY_NOTICES.md` and `TRADEMARK.md`.
- Issue forms for bugs and ideas; pull requests are not accepted; security reports go through GitHub private advisories.

## 2.0.6

- Clean build: the hub is now built from its own virtual environment with only its runtime dependencies (pywebview, psutil, nvidia-ml-py, pyperclip); build tools are no longer bundled.
- Only files tracked in the repository are packaged; local WinAudit results can never ship.
- The portable zip now carries `LICENSE` and `NOTICE` next to the exe.
- `NOTICE` lists the third-party components actually bundled.
- Installer kit 1.1.1: uninstall and upgrade stop with a clear message if the app is still running.
- `SECURITY.md` is English-only.

## 2.0.5

- Legal texts refreshed with the product name; verbatim PolyForm Noncommercial 1.0.0 `LICENSE` and `NOTICE`.
- WinAudit keeps its reports, baselines and last result in `%LOCALAPPDATA%\PCCommand\Hub-Securite\winaudit`.
- Installer kit 1.1.0.

## 2.0.4

- First Windows installer (Inno Setup); builds no longer include local logs.
