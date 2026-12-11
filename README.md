[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE)

# PC Command | Security

**Security** hub — files, certificates, repos, Windows audit. Posture Home (firewall / findings).  
**Free for life** · **as local as possible** · **Mr-Aurevo-X**

## Preview

| Home | WinAudit |
|------|----------|
| ![Home](docs/screenshots/dashboard.png) | ![WinAudit](docs/screenshots/winaudit.png) |

## Modules

| Module | Role |
|--------|------|
| FileGuard | File integrity / guard |
| CertView | Certificates |
| RepoRadar | Repos on your PC · git Fetch only if you click |
| **WinAudit** | Windows audit · score · findings |

## Why this hub

- Free for life — no subscription, no account
- As local as possible — FileGuard, CertView and WinAudit stay on your machine
- **Unused module = no network egress**
- Only voluntary egress: **RepoRadar → Fetch** to **your repos’** git remotes (if you click)
- GitHub update check **opt-out** in About
- Confirmation before system actions
- UI FR | EN
- Read-only posture Home

## On your PC

| What | Where |
|------|-------|
| **App** | Installer `Hub-Securite-Setup-2.0.6.exe` → `C:\Program Files\Hub-Securite\` (or portable zip `Launch-Hub-Securite.zip`) |
| Metadata | `%LOCALAPPDATA%\PCCommand\` |
| Prefs | `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json` (shared) |
| WinAudit reports | `%LOCALAPPDATA%\PCCommand\Hub-Securite\winaudit\` (installed / portable exe) |

[Download the latest release](https://github.com/Mr-Aurevo-X/Hub-Securite/releases/latest) · **v2.0.6**

## Install

1. Download `Hub-Securite-Setup-2.0.6.exe` from the Releases page above  
2. Run it: Windows asks for admin, Start menu shortcut (desktop optional)  
3. Update: just run the newer setup (a running hub is closed automatically)  
4. Uninstall: Windows Settings → Apps → Hub-Securite

**Portable (no install)**: `Launch-Hub-Securite.zip`, extract anywhere and run `Launch-Hub-Securite.exe`.

Windows may show a warning: binaries are **not signed**. That is **SmartScreen**, not an antivirus “virus” verdict.

## Official version only

The only build I stand behind:

**https://github.com/Mr-Aurevo-X/Hub-Securite**

A fork or modified copy elsewhere is **not** my version — I am not responsible for it.  
Software **as is**, without warranty — see [LICENSE](LICENSE) and [PRIVACY.md](PRIVACY.md).

## Support (optional)

If you like the work, a coffee — otherwise just enjoy.

[![Discord](https://img.shields.io/badge/Discord-Mr--Aurevo--X-5865F2?style=for-the-badge&logo=discord&logoColor=white&labelColor=050807)](https://discord.com/users/406891052516114442)
[![Crypto](https://img.shields.io/badge/Crypto-dons_·_tips-f7931a?style=for-the-badge&logo=bitcoin&logoColor=050807&labelColor=050807)](https://github.com/Mr-Aurevo-X#user-content-support)

---

Dreamed by **Mr-Aurevo-X**. Cursor made the dream real.

## License

PolyForm Noncommercial 1.0.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Trademarks: [TRADEMARK.md](TRADEMARK.md). Terms of use: [TERMS.md](TERMS.md).
