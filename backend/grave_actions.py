# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Serious actions of this Hub: each one also needs a Yes in a Windows box (native_confirm.py).

Only the actions of ``DESCRIBERS`` show the box; the others keep the page's question alone.
"""
from __future__ import annotations

from typing import Any

import test_build
from native_confirm import NativeConfirmGate, Request
from suite_launch import resolve_suite_language
from window_chrome import window_hwnd


def _say(fr: str, en: str) -> str:
    return en if resolve_suite_language() == "en" else fr


def _take_ownership(payload: Any) -> Request:
    return Request(
        _say(
            "Prendre possession de ce dossier et de tout son contenu ?",
            "Take ownership of this folder and everything in it?",
        ),
        (str(payload),),
    )


DESCRIBERS = {"take_ownership": _take_ownership}


def gate(api: Any) -> NativeConfirmGate:
    """``api`` holds the pywebview window (``_window``) that owns the box."""
    return NativeConfirmGate(
        DESCRIBERS,
        title=test_build.label("PC Command | Security"),
        language=resolve_suite_language,
        owner=lambda: window_hwnd(getattr(api, "_window", None)),
        ttl_seconds=90.0,
    )
