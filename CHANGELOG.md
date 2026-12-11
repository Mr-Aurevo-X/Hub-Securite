# Changelog — PC Command | Security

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
