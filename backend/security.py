# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

# Path guards, system tool paths and host-side confirmation tokens.
from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from lang import tr


def system32() -> str:
    """Windows' System32 folder, asked from Windows (not from environment variables)."""
    buf = ctypes.create_unicode_buffer(260)
    try:
        n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
    except (AttributeError, OSError):
        n = 0
    return buf.value if 0 < n < 260 else r"C:\Windows\System32"


def system_exe(name: str) -> str:
    """Full path of a System32 program, so a same-named file in the current
    folder is never started with the hub's admin rights."""
    return os.path.join(system32(), name)


_FOLDERID_PROGRAM_FILES = (
    "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",  # ProgramFiles
    "{6D809377-6AF0-444B-8957-A3773F02200E}",  # ProgramFilesX64
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",  # ProgramFilesX86
)


def program_files_roots() -> list[Path]:
    """Program Files folders, asked from Windows (not from environment
    variables): only administrators can write there."""
    roots: list[Path] = []
    try:
        shell32 = ctypes.windll.shell32
        ole32 = ctypes.windll.ole32
    except (AttributeError, OSError):
        return roots
    for fid in _FOLDERID_PROGRAM_FILES:
        guid = (ctypes.c_byte * 16)()
        if ole32.CLSIDFromString(ctypes.c_wchar_p(fid), ctypes.byref(guid)) != 0:
            continue
        out = ctypes.c_wchar_p()
        if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out)) == 0 and out.value:
            try:
                root = Path(out.value).resolve()
            except OSError:
                root = None
            ole32.CoTaskMemFree(out)
            if root is not None and root.is_dir() and root not in roots:
                roots.append(root)
    return roots


def is_under_program_files(path: str | Path) -> bool:
    """True when path, links followed, lies inside a Program Files folder."""
    try:
        target = Path(path).resolve(strict=True)
    except OSError:
        return False
    for root in program_files_roots():
        try:
            target.relative_to(root)
        except ValueError:
            continue
        if target != root:
            return True
    return False


def powershell_exe() -> str:
    return os.path.join(system32(), "WindowsPowerShell", "v1.0", "powershell.exe")


# PowerShell 5.1 always puts the user's Documents module folder first in
# PSModulePath; an elevated script must not auto-load a module from there.
PS_TRUSTED_MODULES = "$env:PSModulePath = Join-Path $PSHOME 'Modules'\n"


_DENIED_OPEN_EXTS = {".exe", ".cmd", ".bat", ".ps1", ".vbs", ".msi", ".com", ".scr", ".js", ".jse", ".wsf"}


def _system_root_prefixes() -> tuple[str, ...]:
    """Windows, program and machine-wide data folders, wherever they are installed."""
    windows = os.path.dirname(system32())
    drive = os.path.splitdrive(windows)[0] or "C:"
    found = {windows, drive + "\\Program Files", drive + "\\Program Files (x86)", drive + "\\ProgramData"}
    for key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        val = (os.environ.get(key) or "").strip()
        if val:
            found.add(val)
    return tuple(sorted({f.rstrip("\\").lower() for f in found}))


def safe_resolve_under(path: str | Path, allowed_roots: list[Path] | None = None) -> Path | None:
    """Resolve path; optionally require it under one of allowed_roots."""
    try:
        p = Path(path).expanduser().resolve()
    except (OSError, RuntimeError):
        return None
    if allowed_roots:
        for root in allowed_roots:
            try:
                p.relative_to(root.resolve())
                return p
            except ValueError:
                continue
        return None
    return p


def is_blocked_system_path(path: Path) -> bool:
    """True for Windows / Program Files trees (takeown / ACL jail)."""
    try:
        low = str(path.resolve()).lower()
    except (OSError, RuntimeError):
        return True
    low = low.rstrip("\\")
    # A whole drive or the Users folder itself: far too broad to take ownership of.
    if len(low) <= 2 or low == os.path.splitdrive(low)[0] + "\\users":
        return True
    return any(low == p or low.startswith(p + "\\") for p in _system_root_prefixes())

def safe_open_path(
    path: str | Path,
    *,
    roots: list[Path] | None = None,
    deny_exec: bool = True,
) -> tuple[Path | None, str]:
    """
    Resolve and optionally jail a path for os.startfile.
    Refuses UNC, missing paths, and executable extensions when deny_exec.
    If roots is None, any existing local path is allowed (still deny_exec).
    """
    raw = str(path or "").strip()
    if not raw:
        return None, tr("chemin vide", "empty path")
    if raw.startswith("\\\\") or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw):
        # UNC or URL-like schemes (http:, file:, etc.) — allow drive letters only via Path
        if not re.match(r"^[a-zA-Z]:[\\/]", raw):
            return None, tr("URL ou chemin réseau refusé", "URL or network path refused")
    p = safe_resolve_under(raw, roots)
    if p is None:
        return None, tr("chemin hors des dossiers autorisés", "path outside allowed folders") if roots else tr("chemin invalide", "invalid path")
    if not p.exists():
        return None, tr("chemin introuvable", "path not found")
    if deny_exec and p.is_file() and p.suffix.lower() in _DENIED_OPEN_EXTS:
        return None, tr(f"extension exécutable refusée : {p.suffix.lower()}", f"executable extension refused: {p.suffix.lower()}")
    return p, ""

def member_path_safe(member: str) -> bool:
    """Reject zip/7z member names that escape the destination (zip-slip)."""
    name = (member or "").replace("\\", "/").strip()
    if not name or name.startswith("/") or name.startswith("../") or "/../" in f"/{name}/":
        return False
    if ".." in Path(name).parts:
        return False
    # Absolute Windows path inside archive
    if re.match(r"^[a-zA-Z]:", name) or name.startswith("//"):
        return False
    return True


class ConfirmGate:
    """Short-lived host-side confirmation tokens (UI confirm alone is not enough)."""

    def __init__(self, ttl_seconds: float = 60.0) -> None:
        self._ttl = float(ttl_seconds)
        self._secret = secrets.token_bytes(32)
        self._pending: dict[str, tuple[str, str, float]] = {}

    @staticmethod
    def _canonical_payload(payload: Any) -> Any:
        """Normalize pywebview / dict / list payloads for stable digests."""
        if payload is None:
            return None
        if isinstance(payload, (str, int, float, bool)):
            return payload
        if isinstance(payload, (list, tuple)):
            return [ConfirmGate._canonical_payload(x) for x in payload]
        if isinstance(payload, dict):
            return {
                str(k): ConfirmGate._canonical_payload(payload[k])
                for k in sorted(payload.keys(), key=lambda x: str(x))
            }
        # pywebview / Mapping-like objects
        try:
            items = dict(payload)  # type: ignore[arg-type]
            return ConfirmGate._canonical_payload(items)
        except Exception:
            return repr(payload)

    @staticmethod
    def _payload_digest(payload: Any) -> str:
        # Canonical JSON (sorted keys) — repr() broke ConfirmGate when key order
        # or list/tuple differed between prepare_action and start_action (pywebview).
        import json

        try:
            raw = json.dumps(
                ConfirmGate._canonical_payload(payload),
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
                default=str,
            ).encode("utf-8", errors="replace")
        except Exception:
            raw = repr(payload).encode("utf-8", errors="replace")
        return hashlib.sha256(raw).hexdigest()

    def prepare(self, action: str, payload: Any = None) -> str:
        action_key = str(action or "").strip()
        if not action_key:
            raise ValueError("empty action")
        digest = self._payload_digest(payload)
        nonce = secrets.token_hex(16)
        sig = hmac.new(
            self._secret,
            f"{action_key}|{digest}|{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        token = f"{nonce}.{sig}"
        self._pending[token] = (action_key, digest, time.monotonic() + self._ttl)
        return token

    def consume(self, token: str, action: str, payload: Any = None) -> bool:
        tok = str(token or "").strip()
        entry = self._pending.pop(tok, None)
        if entry is None:
            return False
        action_key, digest, expires = entry
        if time.monotonic() > expires:
            return False
        if action_key != str(action or "").strip():
            return False
        if digest != self._payload_digest(payload):
            return False
        expected = tok.split(".", 1)
        if len(expected) != 2:
            return False
        nonce, sig = expected
        want = hmac.new(
            self._secret,
            f"{action_key}|{digest}|{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(sig, want)
