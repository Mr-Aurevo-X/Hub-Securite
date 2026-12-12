# Release channels

PC Command | Security ships through the GitHub Releases of this repository:

**https://github.com/Mr-Aurevo-X/Hub-Securite/releases**

Each release carries:

| Asset | What it is |
|:--|:--|
| `Hub-Securite-Setup-<version>.exe` | **Recommended.** Inno Setup installer into `C:\Program Files\Hub-Securite\`: Start-menu shortcut, uninstaller. The app is a self-contained build (PyInstaller, one folder): no Python install needed. |

Since v2.1.0 only the installer is published; releases up to v2.0.6 also carried a portable `Launch-Hub-Securite.zip`. A portable folder and zip can still be built from source (`Build.cmd`, see the README).

Updates are never installed silently: when the optional version check finds a newer release, the app tells you and you choose what to do. Each release note lists the SHA-256 of every asset.

## Stable

Production tags (`vX.Y.Z`) on the default branch. GitHub "Latest" non-prerelease. Use this unless you are testing.

## Beta

Prerelease tags named `*-beta.*` (GitHub prerelease flag). Expect breakage. Not for daily machines.

## Nightly / Dev

Convention only: `nightly-YYYYMMDD`. There is no automated nightly build; build from source to test the latest code (see README).

## Isolation

Keep the installer of a known-good version and use Windows Sandbox when you want the app to outlive host OS churn. See `ISOLATION.md`.
