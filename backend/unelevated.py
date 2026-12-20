# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Start programs with the user's normal rights while the hub runs as admin.

The hub needs admin rights for some tools (take ownership, WinAudit). Other
actions only touch the user's own files: Git in the user's repos, opening a
report, a folder or a web page. Those must not inherit the admin token,
because a program running without admin rights can plant settings there
(a repo's .git/config can name commands that Git runs) and would gain admin
rights through the hub. A right you lend is a right you no longer hold.

When the hub is not elevated, everything runs the ordinary way.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import threading
from ctypes import wintypes

_CREATE_NO_WINDOW = 0x08000000
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_STARTF_USESTDHANDLES = 0x00000100
_SAFER_SCOPEID_USER = 2
_SAFER_LEVELID_NORMALUSER = 0x20000
_SAFER_LEVEL_OPEN = 1
_TOKEN_INTEGRITY_LEVEL = 25
_SE_GROUP_INTEGRITY = 0x20
_MEDIUM_INTEGRITY_SID = "S-1-16-8192"
_WAIT_TIMEOUT = 0x102


def is_elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


def _api():
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.SaferCreateLevel.argtypes = [
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p,
    ]
    advapi32.SaferCreateLevel.restype = wintypes.BOOL
    advapi32.SaferComputeTokenFromLevel.argtypes = [
        wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE),
        wintypes.DWORD, ctypes.c_void_p,
    ]
    advapi32.SaferComputeTokenFromLevel.restype = wintypes.BOOL
    advapi32.SaferCloseLevel.argtypes = [wintypes.HANDLE]
    advapi32.SaferCloseLevel.restype = wintypes.BOOL
    advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.GetLengthSid.restype = wintypes.DWORD
    advapi32.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    advapi32.SetTokenInformation.restype = wintypes.BOOL
    advapi32.CreateProcessAsUserW.argtypes = [
        wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
        ctypes.POINTER(_StartupInfo), ctypes.POINTER(_ProcessInformation),
    ]
    advapi32.CreateProcessAsUserW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return advapi32, kernel32


def _normal_user_token() -> int:
    """Copy of the hub's token without the Administrators group, at medium integrity."""
    advapi32, kernel32 = _api()
    level = wintypes.HANDLE()
    if not advapi32.SaferCreateLevel(
        _SAFER_SCOPEID_USER, _SAFER_LEVELID_NORMALUSER, _SAFER_LEVEL_OPEN, ctypes.byref(level), None
    ):
        raise OSError(ctypes.get_last_error(), "SaferCreateLevel failed")
    token = wintypes.HANDLE()
    try:
        if not advapi32.SaferComputeTokenFromLevel(level, None, ctypes.byref(token), 0, None):
            raise OSError(ctypes.get_last_error(), "SaferComputeTokenFromLevel failed")
    finally:
        advapi32.SaferCloseLevel(level)
    sid = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(_MEDIUM_INTEGRITY_SID, ctypes.byref(sid)):
        kernel32.CloseHandle(token)
        raise OSError(ctypes.get_last_error(), "ConvertStringSidToSidW failed")
    try:
        label = _SidAndAttributes(sid, _SE_GROUP_INTEGRITY)
        size = ctypes.sizeof(label) + advapi32.GetLengthSid(sid)
        if not advapi32.SetTokenInformation(token, _TOKEN_INTEGRITY_LEVEL, ctypes.byref(label), size):
            kernel32.CloseHandle(token)
            raise OSError(ctypes.get_last_error(), "SetTokenInformation failed")
    finally:
        kernel32.LocalFree(sid)
    return int(token.value)


def _env_block(env: dict[str, str]) -> ctypes.Array:
    body = "".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda kv: kv[0].upper()))
    return ctypes.create_unicode_buffer(body + "\0")


def _inheritable(handle: int) -> int:
    import _winapi

    cur = _winapi.GetCurrentProcess()
    dup = _winapi.DuplicateHandle(cur, handle, cur, 0, True, _winapi.DUPLICATE_SAME_ACCESS)
    _winapi.CloseHandle(handle)
    return dup


def _create(
    argv: list[str],
    cwd: str | None,
    env: dict[str, str] | None,
    std: tuple[int, int, int] | None,
) -> _ProcessInformation:
    advapi32, kernel32 = _api()
    token = _normal_user_token()
    try:
        si = _StartupInfo()
        si.cb = ctypes.sizeof(si)
        if std is not None:
            si.dwFlags = _STARTF_USESTDHANDLES
            si.hStdInput, si.hStdOutput, si.hStdError = std
        pi = _ProcessInformation()
        cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
        flags = _CREATE_NO_WINDOW if std is not None else 0
        block = None
        if env is not None:
            flags |= _CREATE_UNICODE_ENVIRONMENT
            block = _env_block(env)
        ok = advapi32.CreateProcessAsUserW(
            token, argv[0], cmdline, None, None, std is not None, flags,
            ctypes.cast(block, ctypes.c_void_p) if block is not None else None,
            cwd, ctypes.byref(si), ctypes.byref(pi),
        )
        if not ok:
            raise OSError(ctypes.get_last_error(), "CreateProcessAsUserW failed")
        return pi
    finally:
        kernel32.CloseHandle(token)


def run(
    argv: list[str],
    *,
    cwd: str | None = None,
    timeout: float = 60,
    force: bool = False,
) -> tuple[int, bytes, bytes]:
    """Run argv[0] (an absolute path) and return (exit code, stdout, stderr).

    Raises subprocess.TimeoutExpired like subprocess.run. ``force`` takes the
    non-admin path even when the hub is not elevated (tests).
    """
    if not (force or is_elevated()):
        proc = subprocess.run(
            argv, cwd=cwd, capture_output=True, timeout=timeout,
            stdin=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW,
        )
        return proc.returncode, proc.stdout, proc.stderr

    import _winapi
    import msvcrt

    out_r, out_w = _winapi.CreatePipe(None, 0)
    err_r, err_w = _winapi.CreatePipe(None, 0)
    nul = _winapi.CreateFile("NUL", _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0, 0)
    child = (_inheritable(nul), _inheritable(out_w), _inheritable(err_w))
    try:
        pi = _create(argv, cwd, None, child)
    finally:
        for h in child:
            _winapi.CloseHandle(h)
    chunks: dict[str, bytes] = {}

    def _drain(name: str, handle: int) -> None:
        with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY), "rb") as fh:
            chunks[name] = fh.read()

    readers = [
        threading.Thread(target=_drain, args=("out", out_r), daemon=True),
        threading.Thread(target=_drain, args=("err", err_r), daemon=True),
    ]
    for t in readers:
        t.start()
    try:
        ms = max(0, int(timeout * 1000))
        if _winapi.WaitForSingleObject(pi.hProcess, ms) == _WAIT_TIMEOUT:
            _winapi.TerminateProcess(pi.hProcess, 1)
            for t in readers:
                t.join(5)
            raise subprocess.TimeoutExpired(argv, timeout)
        code = _winapi.GetExitCodeProcess(pi.hProcess)
    finally:
        _winapi.CloseHandle(pi.hProcess)
        _winapi.CloseHandle(pi.hThread)
    for t in readers:
        t.join(10)
    return code, chunks.get("out", b""), chunks.get("err", b"")


def spawn(argv: list[str], *, cwd: str | None = None, env: dict[str, str] | None = None) -> None:
    """Start argv[0] (an absolute path) without waiting for it."""
    if not is_elevated():
        subprocess.Popen(argv, cwd=cwd, env=env, shell=False)
        return
    import _winapi

    pi = _create(argv, cwd, env, None)
    _winapi.CloseHandle(pi.hProcess)
    _winapi.CloseHandle(pi.hThread)


def existing_dir(path) -> "Path | None":
    """Resolve a path that came from the page; return it only if it is an existing directory.

    Used before open_with_shell so the page can never make the shell launch a file.
    """
    from pathlib import Path

    raw = str(path or "").strip().strip('"')
    if not raw:
        return None
    try:
        p = Path(raw).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None
    try:
        return p if p.is_dir() else None
    except OSError:
        return None


def open_with_shell(target: str) -> None:
    """Open a file, folder or https URL with its default app, without admin rights.

    explorer.exe hands the request to the desktop shell, which already runs
    with the user's normal rights.
    """
    if not is_elevated():
        os.startfile(target)  # type: ignore[attr-defined]
        return
    from security import system32

    explorer = os.path.join(os.path.dirname(system32()), "explorer.exe")
    subprocess.Popen([explorer, target], shell=False)
