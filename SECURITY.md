# Security policy — PC Command | Security

## Supported versions

Only the latest release on <https://github.com/Mr-Aurevo-X/Hub-Securite/releases/latest> receives
security fixes. Please check that a problem still exists there before reporting it.

## Reporting a vulnerability

Please report security problems **privately**, never in a public issue, pull request or Discord
message:

1. Open <https://github.com/Mr-Aurevo-X/Hub-Securite/security/advisories/new>
   (repository → **Security** tab → **Report a vulnerability**).
2. Describe the problem, the app version, your Windows version and the steps to reproduce.
   A proof of concept helps, but please do not include other people's data.

What to expect: this is a free project maintained by one person in their spare time. You will
get an answer as soon as possible, usually within a few days. Fixes ship as a new release,
credited to you in the release notes if you wish. There is no bug bounty.

## Scope

The app runs elevated (UAC) and reads sensitive parts of Windows, so these matter most:

- a value from outside (file or folder name, certificate field, repository setting, process or
  service name, event log text) reaching a command line or PowerShell script as code, or
  reaching the page as HTML;
- a non-elevated program gaining administrator rights through the app (for example a file,
  setting or module the app loads or starts from a folder the user can write to);
- a web page, another machine or a non-elevated process reading data from, or driving, the
  local metrics server on `127.0.0.1` or the app's window;
- take ownership running without the confirmation step, or on a system folder;
- network traffic other than what [`PRIVACY.md`](PRIVACY.md) describes.

Out of scope: problems that need an attacker who already runs code as administrator, the
intended admin feature itself (take ownership changes what you ask it to change), the accuracy
of audit findings (they are heuristic, see `TERMS.md`), modified builds from other sources, and
the SmartScreen warning on unsigned builds.

## Design notes

- Values are passed to PowerShell through environment variables, never pasted into scripts.
- System tools are started by their full System32 path; elevated PowerShell only loads modules
  from its own folder.
- Programs that work on the user's own files (Git in RepoRadar, sibling apps, opening reports
  and links) start **without** administrator rights (`backend/unelevated.py`).
- Take ownership needs a short-lived confirmation token issued by the backend (`ConfirmGate` in
  `backend/security.py`), not only a dialog in the page, and refuses system folders. It does not
  use `takeown /R` or `icacls /T`, which both follow junctions: `backend/tools/fileguard/ownership.py`
  opens each item without following a link, checks its real path, sets the owner (the user SID
  from the process token, not `USERNAME`) and adds a full-control entry on that handle only, and
  leaves links, junctions and files with several hard links as they are.
- Serious actions (listed in `backend/grave_actions.py`) also need a Yes in a Windows message box
  opened by the Hub itself: the page can neither answer it nor choose its text.
- The metrics server listens on `127.0.0.1` only, owns its port alone (`SO_EXCLUSIVEADDRUSE`),
  needs a per-session key and refuses other `Host` names.
- Links opened in the browser are allowlisted in `backend/hub_update.py`.

- The app is built as a folder (PyInstaller one-folder mode), never as a single self-extracting
  file: it does not unpack code into `%TEMP%`. The installer always puts it in
  `C:\Program Files\Hub-Securite\`, where only administrators can change files, and moves an
  older copy installed anywhere else.
- WinAudit's NetMap button only starts a launcher installed under Program Files.
- The page reaches the backend only through a fixed list of method names
  (`backend/js_guard.py`); any other name, private ones included, is refused.
- WebView2 runs its browser with the user's normal rights even when the hub is elevated
  (Microsoft's design; `--do-not-de-elevate` does not prevent it), so its profile must stay
  writable by the user. When elevated, the hub keeps it in
  `%ProgramData%\Mr-Aurevo-X\Hub-Securite\WebView2\<user SID>` (`backend/admin_folders.py`):
  `%ProgramData%` comes from the Windows API, every folder is created with its rights already
  set (SYSTEM and administrators full control, users read only), a link or a folder owned by
  anyone else is refused (the hub then stops with a message), a plain folder the same user
  created first is set aside (`<name>.old-…`) and made anew, and only the last folder lets the user
  write inside it. The hub writes nothing in that folder and does not empty it on close: an
  elevated delete in a folder the user can write to could be sent elsewhere by a link. Never
  `%TEMP%`, never the program folder.
- Because that browser runs with the user's rights, a program of the same user could reach
  the page; what the page can ask the elevated backend is limited by the fixed method list
  above.
- `WEBVIEW2_*` environment variables are ignored, so a program cannot point the window at
  another browser or open a debugging port.
- Elevated, the hub writes, creates and deletes nothing in a folder the user can change
  (`%LOCALAPPDATA%`, `%TEMP%`): a junction there would send an administrator write elsewhere.
  Its settings, WinAudit results, reports, allow list and the request and answer files exchanged
  with WinAudit go to `%ProgramData%\Mr-Aurevo-X\Hub-Securite\Data\<user SID>`, created like
  the WebView2 profile but with users read only. Files are written to a new file with a random
  name (refused if it exists) and then renamed over the target. `WINAUDIT_LOGS_DIR`, which any
  program can set for the user, is ignored. Files the user can change
  (`%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json`, the old allow list, `version.json`, the
  sibling-app launchers) are only read, with a size limit, and refused when the path holds a
  link or junction or the file has another hard link (`admin_folders.read_user_file`).
- PowerShell children get `PSModuleAnalysisCachePath=nul`, so they keep no module cache under
  `%LOCALAPPDATA%`. Windows itself still updates
  `%LOCALAPPDATA%\Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive` at each
  PowerShell start; the hub cannot prevent that.

## Use the installer

The app runs with administrator rights, so every file it loads must sit in a folder that only
administrators can change. **Use the installer**: it is the only file published. A copy built
from source (or an old portable zip, up to v2.0.6) runs from wherever you put it, usually a
folder that any program running under your account can change: such a program could alter the
app's files and gain administrator rights the next time you start it.
