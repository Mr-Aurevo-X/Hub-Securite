# Release channels

PC Command | Security ships through the GitHub Releases of this repository:

**https://github.com/Mr-Aurevo-X/Hub-Securite/releases**

Each release carries:

| Asset | What it is |
|:--|:--|
| `Hub-Securite-Setup-<version>.exe` | **Recommended.** Inno Setup installer into `C:\Program Files\Hub-Securite\`: Start-menu shortcut, uninstaller. The app is a self-contained build (PyInstaller, one folder): no Python install needed. |
| `SHA256SUMS.txt` | The SHA-256 checksum of every other file of the release. |

Since v2.1.0 only the installer is published; releases up to v2.0.6 also carried a portable `Launch-Hub-Securite.zip`. A portable folder and zip can still be built from source (`Build.cmd`, see the README).

Updates are never installed silently: when the optional version check finds a newer release, the app tells you and you choose what to do.

## Checking a download

Compare the installer's checksum with its line in `SHA256SUMS.txt`:

```powershell
Get-FileHash .\<installer>.exe -Algorithm SHA256
```

The two values must match. If they do not, delete the file and download it again from the release
page.

## Stable

Production tags (`vX.Y.Z`) on the default branch. GitHub "Latest" non-prerelease. Use this unless you are testing.

## Beta

Prerelease tags named `*-beta.*` (GitHub prerelease flag). Expect breakage. Not for daily machines.

## Nightly / Dev

Convention only: `nightly-YYYYMMDD`. There is no automated nightly build; build from source to test the latest code (see README).

## Isolation

Keep the installer of a known-good version and use Windows Sandbox when you want the app to outlive host OS churn. See `ISOLATION.md`.
