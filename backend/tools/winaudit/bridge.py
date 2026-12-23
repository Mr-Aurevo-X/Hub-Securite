# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""WinAudit — PowerShell JSON bridge (read-only scan)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

import admin_folders
import test_build
import unelevated
from lang import current as current_lang, tr
from security import powershell_exe, safe_open_path, system_exe

# Exported reports only: the button never opens anything else.
_REPORT_EXTS = {".json", ".txt", ".html", ".htm", ".csv", ".log"}

def assets_root() -> Path:
    # Built app: Python code is compiled into the exe, the PowerShell engine is
    # shipped as data under <app>\_internal\backend\tools\winaudit.
    if getattr(sys, "frozen", False):
        bundled = Path(getattr(sys, "_MEIPASS", "")) / "backend" / "tools" / "winaudit"
        if bundled.is_dir():
            return bundled
    return Path(__file__).resolve().parent

LOGS_DIR_ENV = "WINAUDIT_LOGS_DIR"

OLD_ALLOW_MAX = 256 * 1024


def _user_logs_root() -> Path:
    base = os.environ.get("LOCALAPPDATA", "").strip()
    base_path = Path(base) if base else Path.home() / "AppData" / "Local"
    return base_path / "PCCommand" / "Hub-Securite" / "winaudit"


def logs_root(root: Path | None = None) -> Path:
    """Where scans write logs, baselines and reports.

    Elevated (the normal case): admin_folders' protected folder
    (%ProgramData%\\Mr-Aurevo-X\\Hub-Securite\\Data\\<SID>\\winaudit), never a
    folder the user can change; WINAUDIT_LOGS_DIR, which any program can set
    for the user, is ignored. Raises admin_folders.FolderError when that
    folder cannot be used safely.
    Not elevated: frozen exe %LOCALAPPDATA%\\PCCommand\\Hub-Securite\\winaudit
    (the app folder holds code only); dev <winaudit>/logs; WINAUDIT_LOGS_DIR
    overrides both.
    """
    if admin_folders.is_elevated():
        return admin_folders.protected_subdir(admin_folders.data_dir(), "winaudit")
    override = os.environ.get(LOGS_DIR_ENV, "").strip()
    if override:
        return Path(override)
    if getattr(sys, "frozen", False):
        return _user_logs_root()
    return (root or assets_root()) / "logs"


def import_old_allow_list(logs_dir: Path) -> bool:
    """Elevated: take over the allow list an older version kept in %LOCALAPPDATA%.

    Read once without following a link, checked (UTF-8 text, size), then
    written to the protected folder. The old file is never changed. The "(Test)"
    variant takes nothing over."""
    target = logs_dir / "audit-allow.txt"
    if test_build.is_test_build() or target.exists():
        return False
    local = os.environ.get("LOCALAPPDATA", "").strip()
    root = Path(local) if local else Path.home() / "AppData" / "Local"
    try:
        data = admin_folders.read_file_no_link(
            root, ("PCCommand", "Hub-Securite", "winaudit", "audit-allow.txt"), OLD_ALLOW_MAX)
        if data is None:
            return False
        text = data.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return False
    lines = [line.strip() for line in text.splitlines()]
    if any("\0" in line for line in lines):
        return False
    admin_folders.write_protected_file(target, ("\n".join(lines) + "\n").encode("utf-8"))
    return True


def _decode_cli(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    if not data:
        return ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("oem", errors="replace")

class WinAuditBridge:
    def __init__(self, root: Path | None = None) -> None:
        self.root = root or assets_root()
        self.api_ps1 = self.root / "api" / "Invoke-WinAuditApi.ps1"
        self._elevated = admin_folders.is_elevated()
        try:
            self.logs_dir: Path | None = logs_root(self.root)
            self._folder_error = ""
        except OSError as exc:
            # A refused protected folder: WinAudit stays off, nothing is written.
            self.logs_dir = None
            self._folder_error = str(exc)
        if self._elevated and self.logs_dir is not None:
            import_old_allow_list(self.logs_dir)
        self.progress_path = (self.logs_dir or self.root) / "scan-progress.json"
        self._scan_lock = threading.Lock()
        self._scan_thread: threading.Thread | None = None
        self._scan_proc: subprocess.Popen[bytes] | None = None
        self._scan_running = False
        self._scan_cancelled = False
        self._scan_error: str | None = None
        self._scan_result: dict[str, Any] | None = None

    def _invoke_api(
        self,
        action: str,
        payload: dict | None = None,
        *,
        track_as_scan: bool = False,
    ) -> dict:
        payload = dict(payload or {})
        payload.setdefault("lang", current_lang())
        if not self.api_ps1.is_file():
            return {"ok": False, "error": tr(f"API introuvable : {self.api_ps1}", f"API not found: {self.api_ps1}"), "data": None}

        if self.logs_dir is None:
            return {"ok": False, "error": tr(f"Dossier de données refusé : {self._folder_error}",
                                             f"Data folder refused: {self._folder_error}"), "data": None}

        req = {"action": action, "payload": payload}
        path_in = path_out = ""
        proc: subprocess.Popen[bytes] | None = None
        try:
            if self._elevated:
                # The request and the answer stay in the protected folder: in %TEMP%
                # the user could swap them for a link between two admin writes.
                path_in = str(admin_folders.new_protected_file(self.logs_dir, "winaudit-in-", ".json"))
                path_out = str(admin_folders.new_protected_file(self.logs_dir, "winaudit-out-", ".json"))
            else:
                fd_in, path_in = tempfile.mkstemp(prefix="winaudit-in-", suffix=".json")
                fd_out, path_out = tempfile.mkstemp(prefix="winaudit-out-", suffix=".json")
                os.close(fd_in)
                os.close(fd_out)
            Path(path_in).write_text(json.dumps(req, ensure_ascii=False), encoding="utf-8")

            creationflags = 0
            if sys.platform == "win32":
                creationflags = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]

            proc = subprocess.Popen(
                [
                    powershell_exe(),
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(self.api_ps1),
                    "-InFile",
                    path_in,
                    "-OutFile",
                    path_out,
                ],
                cwd=str(self.root),
                env={**os.environ, LOGS_DIR_ENV: str(self.logs_dir)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=creationflags,
            )
            if track_as_scan:
                with self._scan_lock:
                    self._scan_proc = proc

            try:
                stdout_b, stderr_b = proc.communicate(timeout=3600)
            except subprocess.TimeoutExpired:
                self._kill_proc(proc)
                return {"ok": False, "error": tr("Délai dépassé (scan trop long)", "Timed out (scan took too long)"), "data": None}

            if track_as_scan:
                with self._scan_lock:
                    cancelled = self._scan_cancelled
                    self._scan_proc = None
                if cancelled:
                    return {"ok": False, "error": "cancelled", "data": {"cancelled": True}}

            raw = Path(path_out).read_text(encoding="utf-8").strip()
            if not raw:
                if track_as_scan and self._scan_cancelled:
                    return {"ok": False, "error": "cancelled", "data": {"cancelled": True}}
                err = (_decode_cli(stderr_b) or _decode_cli(stdout_b) or f"exit {proc.returncode}").strip()
                return {"ok": False, "error": err or "Reponse API vide", "data": None}
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                if track_as_scan and self._scan_cancelled:
                    return {"ok": False, "error": "cancelled", "data": {"cancelled": True}}
                return {"ok": False, "error": tr(f"JSON invalide : {raw[:400]}", f"Invalid JSON: {raw[:400]}"), "data": None}
        except Exception as exc:  # noqa: BLE001
            if track_as_scan and self._scan_cancelled:
                return {"ok": False, "error": "cancelled", "data": {"cancelled": True}}
            return {"ok": False, "error": str(exc), "data": None}
        finally:
            if track_as_scan:
                with self._scan_lock:
                    self._scan_proc = None
            for p in (path_in, path_out):
                if not p:
                    continue
                try:
                    os.unlink(p)
                except OSError:
                    pass

    def run(self, action: str, payload: dict | None = None) -> dict:
        return self._invoke_api(action, payload, track_as_scan=False)

    @staticmethod
    def _kill_proc(proc: subprocess.Popen[bytes] | None) -> None:
        if proc is None or proc.poll() is not None:
            return
        try:
            if sys.platform == "win32" and proc.pid:
                subprocess.run(
                    [system_exe("taskkill.exe"), "/PID", str(proc.pid), "/T", "/F"],
                    capture_output=True,
                    creationflags=subprocess.CREATE_NO_WINDOW,  # type: ignore[attr-defined]
                    timeout=15,
                )
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _write_progress_fallback(
        self,
        percent: int,
        phase: str,
        detail: str,
        done: bool,
        error: str | None = None,
        cancelled: bool = False,
    ) -> None:
        if self.logs_dir is None:
            return
        try:
            if not self._elevated:
                self.progress_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "percent": percent,
                "phase": phase,
                "detail": detail,
                "done": done,
                "error": error,
                "cancelled": cancelled,
                "updatedAt": None,
            }
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if self._elevated:
                admin_folders.write_protected_file(self.progress_path, data)
            else:
                self.progress_path.write_bytes(data)
        except OSError:
            pass

    def _read_progress_file(self) -> dict[str, Any]:
        if not self.progress_path.is_file():
            return {
                "percent": 0,
                "phase": "",
                "detail": "",
                "done": False,
                "error": None,
                "cancelled": False,
                "updatedAt": None,
            }
        try:
            return json.loads(self.progress_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {
                "percent": 0,
                "phase": "",
                "detail": "",
                "done": False,
                "error": None,
                "cancelled": False,
                "updatedAt": None,
            }

    def _run_scan_worker(self) -> None:
        try:
            res = self._invoke_api("runScan", {}, track_as_scan=True)
            with self._scan_lock:
                cancelled = self._scan_cancelled
            if cancelled or (res and res.get("error") == "cancelled"):
                self._scan_error = None
                self._scan_result = None
                self._write_progress_fallback(
                    0, "Annule", tr("Scan annulé par l'utilisateur", "Scan cancelled by the user"), True, None, cancelled=True
                )
            elif not res or not res.get("ok"):
                err = (res or {}).get("error") or tr("Échec du scan", "Scan failed")
                self._scan_error = str(err)
                self._scan_result = None
                self._write_progress_fallback(100, "Erreur", str(err), True, str(err))
            else:
                self._scan_error = None
                self._scan_result = res.get("data")
                prog = self._read_progress_file()
                if not prog.get("done"):
                    self._write_progress_fallback(
                        100,
                        "Termine",
                        prog.get("detail") or tr("Scan terminé", "Scan finished"),
                        True,
                        None,
                    )
        except Exception as exc:  # noqa: BLE001
            with self._scan_lock:
                cancelled = self._scan_cancelled
            if cancelled:
                self._scan_error = None
                self._scan_result = None
                self._write_progress_fallback(
                    0, "Annule", tr("Scan annulé par l'utilisateur", "Scan cancelled by the user"), True, None, cancelled=True
                )
            else:
                self._scan_error = str(exc)
                self._scan_result = None
                self._write_progress_fallback(100, "Erreur", str(exc), True, str(exc))
        finally:
            with self._scan_lock:
                self._scan_running = False
                self._scan_proc = None

    def start_scan(self) -> dict:
        with self._scan_lock:
            if self._scan_running:
                return {"ok": False, "error": tr("Un scan est déjà en cours", "A scan is already running"), "data": None}
            self._scan_running = True
            self._scan_cancelled = False
            self._scan_error = None
            self._scan_result = None
            self._scan_proc = None
            self._write_progress_fallback(0, "Persistence", tr("Démarrage…", "Starting…"), False, None)
            self._scan_thread = threading.Thread(target=self._run_scan_worker, daemon=True)
            self._scan_thread.start()
        return {"ok": True, "error": None, "data": {"started": True}}

    def cancel_scan(self) -> dict:
        with self._scan_lock:
            if not self._scan_running:
                return {"ok": True, "error": None, "data": {"cancelled": False, "wasRunning": False}}
            self._scan_cancelled = True
            proc = self._scan_proc
        self._kill_proc(proc)
        self._write_progress_fallback(
            0, "Annule", tr("Scan annulé par l'utilisateur", "Scan cancelled by the user"), True, None, cancelled=True
        )
        return {"ok": True, "error": None, "data": {"cancelled": True, "wasRunning": True}}

    def get_scan_progress(self) -> dict:
        prog = self._read_progress_file()
        with self._scan_lock:
            running = self._scan_running
            err = self._scan_error
            cancelled = self._scan_cancelled or bool(prog.get("cancelled"))
        if err and not running and not cancelled:
            prog["done"] = True
            prog["error"] = err
            if not prog.get("phase"):
                prog["phase"] = "Erreur"
        return {
            "ok": True,
            "error": None,
            "data": {
                "percent": int(prog.get("percent") or 0),
                "phase": prog.get("phase") or "",
                "detail": prog.get("detail") or "",
                "done": bool(prog.get("done")) and not running,
                "running": running,
                "cancelled": cancelled and not running,
                "error": None if cancelled else (prog.get("error") or err),
                "updatedAt": prog.get("updatedAt"),
            },
        }

    def get_scan_result(self) -> dict:
        with self._scan_lock:
            if self._scan_running:
                return {"ok": False, "error": tr("Scan encore en cours", "A scan is still running"), "data": None}
            if self._scan_cancelled:
                return {"ok": False, "error": "cancelled", "data": {"cancelled": True}}
            if self._scan_error:
                return {"ok": False, "error": self._scan_error, "data": None}
            if self._scan_result is not None:
                return {"ok": True, "error": None, "data": self._scan_result}
        return self.run("getLastResult", {})

    def open_path(self, path: str) -> dict:
        safe, err = safe_open_path(path, deny_exec=True)
        if safe is None:
            return {"ok": False, "error": err or tr("Chemin refusé", "Path refused")}
        if safe.is_file() and safe.suffix.lower() not in _REPORT_EXTS:
            return {"ok": False, "error": tr(f"type de fichier refusé : {safe.suffix.lower()}", f"file type refused: {safe.suffix.lower()}")}
        try:
            unelevated.open_with_shell(str(safe))
            return {"ok": True}
        except OSError as exc:
            return {"ok": False, "error": str(exc)}
