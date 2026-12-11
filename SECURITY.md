# Security Policy — PC Command | Security

## Scope

**PC Command | Security** is a **local Windows** desktop hub (pywebview / WebView2, UAC admin).  
There is **no** Mr-Aurevo-X backend and **no** telemetry.

Outbound network (when it happens):
- **Optional** read-only GitHub **Latest release** check (opt-out in About)
- **Support links** (Discord / crypto tips) only when the user clicks
- **Module actions the user starts**, for example:
  - RepoRadar **git Fetch** → remotes of *your* local repos
  - FileGuard / CertView / WinAudit stay on-machine

Unused modules do not phone home.

Official builds: only Releases on **https://github.com/Mr-Aurevo-X/Hub-Securite**  
Forks / modified copies are **not** covered by this policy.

## Threat model

**In scope:** issues in **this** repository’s code / official installer or zip that could lead to unexpected network egress, path traversal, command injection, or privilege misuse **beyond** the intended admin UI.

**Out of scope:** malware already on the user’s machine, fake downloads from third parties, Windows / SmartScreen reputation on unsigned binaries, misuse of intentional admin features.

## Reporting

Prefer a **private GitHub Security Advisory** on this repository.  
Do **not** open a public issue with exploit details.  

## Hardening (high level)

- Destructive / system-changing actions use confirmation (ConfirmGate) where applicable
- Support / release URLs are allowlisted in code
- Paths and process arguments are validated before use where applicable

## Dependencies

Review Dependabot / dependency alerts on this repo when enabled. No auto-install of updates in-app.
