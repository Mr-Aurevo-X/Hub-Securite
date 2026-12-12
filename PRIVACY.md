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
The app normally runs as administrator. It then writes nothing in a folder you can change (`%LOCALAPPDATA%`, `%TEMP%`…): a link placed there could send an administrator write somewhere else.

| Location | Content |
|----------|---------|
| `%ProgramData%\Mr-Aurevo-X\Hub-Securite\Data\<your user ID>\` | Run as administrator: the app's own settings (`user-settings.json`: language, update check) and, in `winaudit\`, the WinAudit results: the last scan, baselines you save, the reports you export (JSON, HTML, text), your allow list (`audit-allow.txt`) and the short-lived files used to exchange data with WinAudit, deleted after each call. The results describe your PC (programs, services, startup items, accounts, connections), so keep them private. Only administrators can change this folder; you can read it. |
| `%ProgramData%\Mr-Aurevo-X\Hub-Securite\WebView2\<your user ID>\` | The WebView2 browser profile. |
| `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json` | Settings shared with other Mr-Aurevo-X apps (language, accent colour, update check). Run as administrator, the app only reads it (and ignores it if it is a link); its own choices go to the `Data` folder above, and win. Run without administrator rights (`HUB_CAPTURE=1`), the app writes its choices here. |
| `%LOCALAPPDATA%\PCCommand\Hub-Securite\winaudit\` | Where versions before 2.1.0, and the app run without administrator rights, keep WinAudit results. Run as administrator, the app reads only the allow list there, once, to copy it to the `Data` folder; it never changes this folder. |
| `%TEMP%` | Run without administrator rights only: short-lived files used to exchange data with WinAudit, deleted after each call. |

Both `%ProgramData%` folders are kept after uninstall: the uninstaller deletes nothing there.

FileGuard's **take ownership** (only when you confirm it) makes your account the owner of the folder you choose and of what it really contains, and adds full control for your account to the existing rights. Links, junctions and files with several hard links are left as they are, so the change never reaches a folder outside the one you chose. It is the only change the app makes to Windows; it writes nothing else outside the folders above.

## How to remove everything

1. Uninstall the app from Windows Settings → Apps (installer version), or delete the folder that contains `Launch-Hub-Securite.exe` (portable version).
2. Delete `%ProgramData%\Mr-Aurevo-X\Hub-Securite\` (needs administrator rights) and `%LOCALAPPDATA%\PCCommand\Hub-Securite\`.
3. If you use no other Mr-Aurevo-X app, also delete `%LOCALAPPDATA%\Mr-Aurevo-X\` and `%LOCALAPPDATA%\PCCommand\`.

## Contact

Questions: open an issue on https://github.com/Mr-Aurevo-X/Hub-Securite/issues. Security problems: see [SECURITY.md](SECURITY.md).
