Privacy — PC Command | Security

No telemetry, no analytics, no account. The publisher runs no server for this app and receives no data. Any connection to the internet reveals at least your public IP address to the server contacted.

Automatic connection
- At each start: api.github.com, to check for the latest version (nothing is downloaded). Can be turned off with the option above.

Only when you start them
- WinAudit scan: for each public IP address your PC is connected to, a reverse DNS (PTR) lookup goes to the DNS server configured in Windows, which therefore sees these addresses. Private addresses are not looked up. When it checks program signatures, Windows may also contact certificate authorities (revocation).
- RepoRadar → Fetch: git fetch contacts the repository's remotes (for example GitHub) with your own Git credentials. Scan only reads local repositories.

Opened in your browser: github.com (release page) and discord.com.

Local only: FileGuard, CertView and the dashboard only read this PC. The metrics server listens on 127.0.0.1 and needs a key created at each start. WebView2 runs in private mode; its working data stays in %ProgramData%\Mr-Aurevo-X\Hub-Securite\WebView2, in folders only administrators can change.

Stored on your PC: run as administrator, the app writes only in %ProgramData%\Mr-Aurevo-X\Hub-Securite\Data\<your user ID>\, a folder only administrators can change: its settings (language, version check) and winaudit\ (last scan, baselines, exported reports and your allow list: they describe your PC, keep them private). It only reads %LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json, shared with the other Mr-Aurevo-X apps. The paths are listed above with a copy button.

To erase everything: uninstall or delete the app folder, then delete %ProgramData%\Mr-Aurevo-X\Hub-Securite\ (administrator rights) and %LOCALAPPDATA%\PCCommand\Hub-Securite\ (and %LOCALAPPDATA%\Mr-Aurevo-X\ if you use no other Mr-Aurevo-X app). Full details: PRIVACY.md.
