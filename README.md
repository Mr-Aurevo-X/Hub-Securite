# PC Command | Security

A local security toolbox for Windows: who locks or owns a file, which certificates you have, the state of your Git repositories, and a heuristic audit of Windows (WinAudit). Everything runs on your PC, with a confirmation before anything changes.

[![Latest release](https://img.shields.io/github/v/release/MrAurevo/Hub-Securite?style=flat-square&label=&color=e53935)](https://github.com/MrAurevo/Hub-Securite/releases/latest)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue?style=flat-square)](LICENSE)
![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-informational?style=flat-square)

![PC Command | Security](docs/screenshots/ui.png)

## Features

- **Home**: firewall state, certificates that expire soon and a summary of the last WinAudit scan, read-only. Home never starts a scan.
- **FileGuard**: which process locks a file, the NTFS permissions (ACL) of a file or folder, and take ownership of a folder you choose. System folders (Windows, Program Files, ProgramData, drive roots, `C:\Users`) are refused.
- **CertView**: the certificates of your personal store (`CurrentUser\My`), read-only, with their expiry dates.
- **RepoRadar**: the Git repositories on your PC with their branch, uncommitted changes and ahead/behind counts. **Fetch** runs only when you click it. Git runs with your normal user rights, not the app's admin rights.
- **WinAudit**: a read-only audit of Windows (startup entries, services, scheduled tasks, network connections, accounts, signatures and more) with findings, a score, a baseline to compare scans, an allow list and JSON, TXT and HTML reports.
- Every action that changes the system (take ownership) asks for confirmation first.
- French and English interface, chosen in the app.
- No account, no telemetry.

**This is not an antivirus.** WinAudit shows heuristic findings: a finding can be a false alarm, and a good score does not mean that your PC is safe or free of malware. See [TERMS.md](TERMS.md).

## Download

Get the latest version from [Releases](https://github.com/MrAurevo/Hub-Securite/releases/latest):

- **`Hub-Securite-Setup-<version>.exe`**: the installer. It asks for administrator rights, installs to `C:\Program Files\Hub-Securite\` and adds a Start menu shortcut (desktop shortcut optional). Uninstall it from Windows Settings › Apps. To update, run the newer installer: a running copy is closed first and your settings are kept.

Only the installer is published. Releases up to v2.0.6 also carried a portable `Launch-Hub-Securite.zip`; you can still build one from source (below). ⚠️ The app runs as administrator: a copy kept in a folder your account can change could be tampered with by any program running as you, which would then gain administrator rights. **Use the installer** (see [SECURITY.md](SECURITY.md)).

Check the download against the SHA-256 published with the release:

```powershell
Get-FileHash .\Hub-Securite-Setup-2.1.0.exe -Algorithm SHA256
```

```bash
sha256sum Hub-Securite-Setup-2.1.0.exe
```

The app needs the Microsoft Edge WebView2 runtime, which Windows 10 and 11 include.

> [!NOTE]
> **SmartScreen or antivirus warning?** The app is not code-signed, so Windows SmartScreen may warn about an unknown publisher, and an antivirus may flag it by mistake (false positive). Check that the file comes from the [releases](https://github.com/MrAurevo/Hub-Securite/releases) and that its SHA-256 matches the one published there, then choose "More info" › "Run anyway". If it does not match, do not run it. Never turn off your antivirus for it: when in doubt, build it from source.

Requirements: Windows 10 or 11, 64-bit. The app runs as administrator, because take ownership and parts of WinAudit need it. RepoRadar needs [Git](https://git-scm.com/) if you want to use it.

## Privacy

- No telemetry, no account, no analytics.
- On its own, the app contacts only `api.github.com`, once at startup, to see whether a newer release exists. Turn it off in **About**.
- A WinAudit scan looks up the names of the public IP addresses your PC is connected to (reverse DNS), through the DNS server Windows uses. While it checks signatures, Windows may contact certificate authorities.
- RepoRadar **Fetch** contacts your repositories' remotes, with your own Git credentials.
- Settings and data stay on this PC. Run as administrator, the app writes only in `%ProgramData%\Mr-Aurevo-X\Hub-Securite\Data\<your user ID>\` (its settings, and WinAudit's last scan, baselines and reports in `winaudit\`: they describe your PC, keep them private) and only reads `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json`, shared with the other Mr-Aurevo-X apps. See [PRIVACY.md](PRIVACY.md).

Every host and every file is listed in [PRIVACY.md](PRIVACY.md), with how to remove everything.

## Build from source

You need Windows 10 or 11, Python 3.11 or later (64-bit) and, for the installer, [Inno Setup 6](https://jrsoftware.org/inno-setup).

```powershell
.\Build.cmd
```

This creates `.venv` from `requirements.txt`, regenerates `THIRD_PARTY_NOTICES.md`, then builds the app folder `dist\Launch-Hub-Securite\` (PyInstaller one-folder mode) and `dist\Launch-Hub-Securite.zip`. Add the installer:

```powershell
.\Build.cmd setup
```

It lands in `dist\Hub-Securite-Setup-<version>.exe`. Options (another Python, a fresh `.venv`): `Get-Help .\Build.ps1 -Detailed`.

Run from source, then run the tests and the linter:

```powershell
.\Lancer.cmd
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\ruff check .
```

More: [RELEASES.md](RELEASES.md), [ISOLATION.md](ISOLATION.md).

## Support the project

If the app saves you time, you can support the author: https://mraurevo.com/#support. Donations are voluntary, not a license fee, and buy no support, update or right; see [TERMS.md](TERMS.md).

## Security

Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Contributing

Issues are welcome (bugs, ideas); pull requests are not accepted. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

> [!IMPORTANT]
> **Provided as is, without warranty of any kind.** You use it at your own risk. To the extent permitted by law, the author is not liable for any damage or loss of data.
>
> **The only official downloads are the [releases of this repository](https://github.com/MrAurevo/Hub-Securite/releases).** The author is not responsible for copies, modified versions or downloads offered anywhere else.

## License

PC Command | Security is free software under the GNU General Public License, version 3 or later: GPL-3.0-or-later, see [LICENSE](LICENSE). Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); name and logo in [TRADEMARK.md](TRADEMARK.md).

Versions 2.0.6 and earlier were released under the PolyForm Noncommercial License 1.0.0 and stay under that licence.

---

https://mraurevo.com
