# Privacy — PC Command | Security

This page describes exactly what PC Command | Security (repository `Mr-Aurevo-X/Hub-Securite`) sends over the network, what it stores on your PC, and how to remove it.

## Summary

- The publisher (Mr-Aurevo-X) runs **no server** for this app and receives **no data** from it.
- There is **no telemetry**, no analytics, no crash reporting and no account.
- Everything runs on your PC. The network is only used for the items listed below.
- Any connection to the internet reveals at least your **public IP address** to the server that is contacted, plus normal HTTP data (time of the request, User-Agent).

## Network connections

### Made automatically

| When | Host | What is sent | How to turn it off |
|------|------|--------------|--------------------|
| Each time the app starts | `api.github.com` | A request for the latest release of `Mr-Aurevo-X/Hub-Securite`, with a User-Agent that names the app and its version. Nothing is downloaded: if a newer version exists, a banner offers to open the release page in your browser. | About → untick the update check, or set `"checkGithubUpdates": false` in `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json`. |

### Made only when you start them

| Feature | What happens on the network |
|---------|-----------------------------|
| WinAudit scan | For each **public** IP address your PC is connected to, a reverse DNS (PTR) lookup is sent to the DNS server configured in Windows, to show a host name. That server sees these addresses. Private and local addresses are not looked up. When WinAudit checks the digital signature of programs, Windows itself may contact certificate authorities to check revocation. |
| RepoRadar → **Fetch** | `git fetch` contacts the remotes configured in that repository (for example GitHub), with your own Git credentials. **Scan** only reads local repositories. |

### Opened in your browser (the app sends nothing itself)

`github.com` (release page) and `discord.com` (contact). These sites apply their own privacy policies.

### Local only

- FileGuard, CertView and the dashboard read Windows settings, files and certificates on this PC only.
- The dashboard can read live metrics from a small server bound to `127.0.0.1` (this PC only). It needs a random key created at each start, so other programs and web pages cannot read it.
- The interface is shown by Microsoft Edge WebView2 in private mode: cookies and site storage are not kept between runs. Its working data (browser profile) goes to `%ProgramData%\Mr-Aurevo-X\Hub-Securite\WebView2\<your user ID>`, in folders only administrators can change, and stays there after the app closes.

## What is stored on your PC

| Location | Content |
|----------|---------|
| `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json` | Language, accent colour, update check on/off. Shared with other Mr-Aurevo-X apps. |
| `%LOCALAPPDATA%\PCCommand\Hub-Securite\winaudit\` | WinAudit results: the last scan, baselines you save and the reports you export (JSON, HTML, text) and your allow list (`audit-allow.txt`, once you edit it). They describe your PC (programs, services, startup items, accounts, connections), so keep them private. |
| `%ProgramData%\Mr-Aurevo-X\Hub-Securite\WebView2\` | The WebView2 browser profile, one folder per Windows user. It is kept after uninstall: the uninstaller, which runs as administrator, deletes nothing in a folder you can write to. |
| `%TEMP%` | Short-lived files used to exchange data with WinAudit, deleted after each call. |

FileGuard's **take ownership** (only when you confirm it) changes the owner and permissions of the folder you choose. It is the only change the app makes to Windows; it writes nothing else outside the folders above.

## How to remove everything

1. Uninstall the app from Windows Settings → Apps (installer version), or delete the folder that contains `Launch-Hub-Securite.exe` (portable version).
2. Delete `%LOCALAPPDATA%\PCCommand\Hub-Securite\` and `%ProgramData%\Mr-Aurevo-X\Hub-Securite\` (needs administrator rights).
3. If you use no other Mr-Aurevo-X app, also delete `%LOCALAPPDATA%\Mr-Aurevo-X\` and `%LOCALAPPDATA%\PCCommand\`.

## Contact

Questions: open an issue on https://github.com/Mr-Aurevo-X/Hub-Securite/issues. Security problems: see [SECURITY.md](SECURITY.md).
