# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""FileGuard's "take ownership", done without following links.

takeown /R and icacls /T both go through junctions: a junction a program
without admin rights placed inside the chosen folder sent the elevated hub's
owner and rights change to any folder (System32 included). Here each item is
opened without following a link (FILE_FLAG_OPEN_REPARSE_POINT), its real path
must be the expected one (no junction above it either), and the owner and the
user's full-control entry are set on that handle only
(SetKernelObjectSecurity: nothing is propagated by Windows). Links,
junctions and files with other hard links are left as they are and counted.
Folders are listed through their own handle, never by name again.
"""

from __future__ import annotations

import ctypes
import struct
from ctypes import wintypes
from pathlib import Path

_READ_CONTROL = 0x20000
_WRITE_DAC = 0x40000
_WRITE_OWNER = 0x80000
_SYNCHRONIZE = 0x100000
_FILE_LIST_DIRECTORY = 0x1
_FILE_READ_ATTRIBUTES = 0x80
_SHARE_ALL = 0x7
_OPEN_EXISTING = 3
_FLAG_BACKUP_SEMANTICS = 0x02000000
_FLAG_OPEN_REPARSE_POINT = 0x00200000
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_DIRECTORY = 0x10
_REPARSE_POINT = 0x400
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 1
_DACL_SECURITY_INFORMATION = 4
_PROTECTED_DACL = 0x80000000
_UNPROTECTED_DACL = 0x20000000
_SE_DACL_PROTECTED = 0x1000
_SE_DACL_PRESENT = 0x4
_FILE_ALL_ACCESS = 0x1F01FF
_GRANT_ACCESS = 1
_OBJECT_INHERIT = 0x1
_CONTAINER_INHERIT = 0x2
_TRUSTEE_IS_SID = 0
_TRUSTEE_IS_USER = 1
_FILE_ID_BOTH_DIRECTORY_INFO = 10
_ERROR_NO_MORE_FILES = 18
_TOKEN_ADJUST_PRIVILEGES = 0x20
_TOKEN_QUERY = 0x8
_SE_PRIVILEGE_ENABLED = 0x2
_SECURITY_IMPERSONATION = 2
PRIVILEGES = ("SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeBackupPrivilege")
MAX_ITEMS = 500_000


class _FILETIME(ctypes.Structure):
    _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]


class _FILE_INFO(ctypes.Structure):
    _fields_ = [("attrs", wintypes.DWORD), ("created", _FILETIME), ("accessed", _FILETIME),
                ("written", _FILETIME), ("volume", wintypes.DWORD), ("size_hi", wintypes.DWORD),
                ("size_lo", wintypes.DWORD), ("links", wintypes.DWORD), ("index_hi", wintypes.DWORD),
                ("index_lo", wintypes.DWORD)]


class _TRUSTEE(ctypes.Structure):
    _fields_ = [("pMultipleTrustee", ctypes.c_void_p), ("MultipleTrusteeOperation", ctypes.c_int),
                ("TrusteeForm", ctypes.c_int), ("TrusteeType", ctypes.c_int), ("ptstrName", ctypes.c_void_p)]


class _EXPLICIT_ACCESS(ctypes.Structure):
    _fields_ = [("grfAccessPermissions", wintypes.DWORD), ("grfAccessMode", ctypes.c_int),
                ("grfInheritance", wintypes.DWORD), ("Trustee", _TRUSTEE)]


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _TOKEN_PRIVILEGE(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Luid", _LUID), ("Attributes", wintypes.DWORD)]


def _apis():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                              wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.CreateFileW.restype = wintypes.HANDLE
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(_FILE_INFO)]
    k.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k.LocalFree.argtypes = [ctypes.c_void_p]
    k.LocalFree.restype = ctypes.c_void_p
    k.GetCurrentThread.restype = wintypes.HANDLE
    a.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                  ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
                                  ctypes.POINTER(ctypes.c_void_p)]
    a.GetSecurityInfo.restype = wintypes.DWORD
    a.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
                                               ctypes.POINTER(wintypes.DWORD)]
    a.SetEntriesInAclW.argtypes = [wintypes.ULONG, ctypes.POINTER(_EXPLICIT_ACCESS), ctypes.c_void_p,
                                   ctypes.POINTER(ctypes.c_void_p)]
    a.SetEntriesInAclW.restype = wintypes.DWORD
    a.InitializeSecurityDescriptor.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    a.SetSecurityDescriptorOwner.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL]
    a.SetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, wintypes.BOOL, ctypes.c_void_p, wintypes.BOOL]
    a.SetKernelObjectSecurity.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p]
    a.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    a.ImpersonateSelf.argtypes = [ctypes.c_int]
    a.OpenThreadToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.POINTER(wintypes.HANDLE)]
    a.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_LUID)]
    a.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(_TOKEN_PRIVILEGE),
                                        wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    return k, a


def _final_path(k, handle) -> str:
    buf = ctypes.create_unicode_buffer(32768)
    n = k.GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
    if not n or n >= len(buf):
        raise OSError("path unreadable")
    return buf.value


def _list_names(k, handle) -> list[str]:
    """Names in a folder, read through the folder's own handle."""
    names: list[str] = []
    buf = ctypes.create_string_buffer(64 * 1024)
    while True:
        if not k.GetFileInformationByHandleEx(handle, _FILE_ID_BOTH_DIRECTORY_INFO, buf, len(buf)):
            if ctypes.get_last_error() == _ERROR_NO_MORE_FILES:
                return names
            raise OSError(f"folder unreadable (error {ctypes.get_last_error()})")
        off = 0
        raw = buf.raw
        while True:
            nxt, = struct.unpack_from("<I", raw, off)
            name_len, = struct.unpack_from("<I", raw, off + 60)
            name = raw[off + 104:off + 104 + name_len].decode("utf-16-le")
            if name not in (".", ".."):
                names.append(name)
            if not nxt:
                break
            off += nxt


class _Privileges:
    """Enable the backup / restore / take-ownership rights on this thread only."""

    def __init__(self, k, a) -> None:
        self.k, self.a, self.impersonating = k, a, False

    def __enter__(self):
        if not self.a.ImpersonateSelf(_SECURITY_IMPERSONATION):
            return self
        self.impersonating = True
        token = wintypes.HANDLE()
        if not self.a.OpenThreadToken(self.k.GetCurrentThread(), _TOKEN_ADJUST_PRIVILEGES | _TOKEN_QUERY,
                                      False, ctypes.byref(token)):
            return self
        try:
            for name in PRIVILEGES:
                luid = _LUID()
                if self.a.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
                    tp = _TOKEN_PRIVILEGE(1, luid, _SE_PRIVILEGE_ENABLED)
                    self.a.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        finally:
            self.k.CloseHandle(token)
        return self

    def __exit__(self, *exc) -> None:
        if self.impersonating:
            self.a.RevertToSelf()


def _secure_one(k, a, handle, sid, is_dir: bool) -> None:
    """Owner = the user, plus an explicit full-control entry for the user: this object only."""
    dacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
    if a.GetSecurityInfo(handle, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION, None, None,
                         ctypes.byref(dacl), None, ctypes.byref(sd)) != 0:
        raise OSError("rights unreadable")
    new_dacl = ctypes.c_void_p()
    try:
        control, rev = wintypes.WORD(), wintypes.DWORD()
        a.GetSecurityDescriptorControl(sd, ctypes.byref(control), ctypes.byref(rev))
        info = _OWNER_SECURITY_INFORMATION
        if dacl.value:  # a NULL DACL already lets everyone in: keep it
            ea = _EXPLICIT_ACCESS(_FILE_ALL_ACCESS, _GRANT_ACCESS,
                                  (_OBJECT_INHERIT | _CONTAINER_INHERIT) if is_dir else 0,
                                  _TRUSTEE(None, 0, _TRUSTEE_IS_SID, _TRUSTEE_IS_USER, sid))
            if a.SetEntriesInAclW(1, ctypes.byref(ea), dacl, ctypes.byref(new_dacl)) != 0:
                raise OSError("rights not built")
            info |= _DACL_SECURITY_INFORMATION
            info |= _PROTECTED_DACL if control.value & _SE_DACL_PROTECTED else _UNPROTECTED_DACL
        abs_sd = ctypes.create_string_buffer(64)
        a.InitializeSecurityDescriptor(abs_sd, 1)
        a.SetSecurityDescriptorOwner(abs_sd, sid, False)
        if new_dacl.value:
            a.SetSecurityDescriptorDacl(abs_sd, True, new_dacl, False)
        if not a.SetKernelObjectSecurity(handle, info, abs_sd):
            raise OSError(f"rights not set (error {ctypes.get_last_error()})")
    finally:
        if new_dacl.value:
            k.LocalFree(new_dacl)
        k.LocalFree(sd)


def take_ownership_tree(root: Path, user_sid: str) -> dict:
    """Make user_sid the owner of root and everything really inside it, with full control.

    Returns counts: changed, links (left alone), hardlinks (left alone), errors."""
    k, a = _apis()
    sid = ctypes.c_void_p()
    if not a.ConvertStringSidToSidW(user_sid, ctypes.byref(sid)):
        raise OSError("bad user SID")
    counts = {"changed": 0, "links": 0, "hardlinks": 0, "errors": 0, "first_error": ""}
    try:
        with _Privileges(k, a):
            access = _READ_CONTROL | _WRITE_DAC | _WRITE_OWNER | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
            flags = _FLAG_BACKUP_SEMANTICS | _FLAG_OPEN_REPARSE_POINT
            h = k.CreateFileW(str(root), access | _FILE_LIST_DIRECTORY, _SHARE_ALL, None, _OPEN_EXISTING, flags, None)
            if h in (None, _INVALID_HANDLE):
                raise OSError(f"cannot open {root} (error {ctypes.get_last_error()})")
            try:
                info = _FILE_INFO()
                if not k.GetFileInformationByHandle(h, ctypes.byref(info)):
                    raise OSError("unreadable")
                if info.attrs & _REPARSE_POINT:
                    raise OSError("the chosen folder is a link or junction")
                base = _final_path(k, h)
            finally:
                k.CloseHandle(h)
            stack = [base]
            seen = 0
            while stack:
                path = stack.pop()
                seen += 1
                if seen > MAX_ITEMS:
                    raise OSError("too many items")
                h = k.CreateFileW(path, access | _FILE_LIST_DIRECTORY, _SHARE_ALL, None, _OPEN_EXISTING, flags, None)
                if h in (None, _INVALID_HANDLE):
                    h = k.CreateFileW(path, access, _SHARE_ALL, None, _OPEN_EXISTING, flags, None)
                if h in (None, _INVALID_HANDLE):
                    counts["errors"] += 1
                    counts["first_error"] = counts["first_error"] or f"{path}: error {ctypes.get_last_error()}"
                    continue
                try:
                    info = _FILE_INFO()
                    if not k.GetFileInformationByHandle(h, ctypes.byref(info)):
                        counts["errors"] += 1
                        continue
                    if info.attrs & _REPARSE_POINT:
                        counts["links"] += 1
                        continue
                    is_dir = bool(info.attrs & _DIRECTORY)
                    if not is_dir and info.links != 1:
                        counts["hardlinks"] += 1
                        continue
                    if _final_path(k, h).lower() != path.lower():
                        counts["links"] += 1  # moved behind a junction meanwhile
                        continue
                    try:
                        _secure_one(k, a, h, sid, is_dir)
                        counts["changed"] += 1
                    except OSError as exc:
                        counts["errors"] += 1
                        counts["first_error"] = counts["first_error"] or f"{path}: {exc}"
                    if is_dir:
                        try:
                            stack.extend(path.rstrip("\\") + "\\" + n for n in _list_names(k, h))
                        except OSError as exc:
                            counts["errors"] += 1
                            counts["first_error"] = counts["first_error"] or f"{path}: {exc}"
                finally:
                    k.CloseHandle(h)
    finally:
        k.LocalFree(sid)
    return counts
