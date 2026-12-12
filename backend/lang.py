# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Language of the texts the backend sends to the page (fr or en)."""
from __future__ import annotations

_current: str | None = None


def set_current(lang: str) -> None:
    global _current
    _current = lang if lang in ("fr", "en") else "fr"


def current() -> str:
    if _current is None:
        from suite_launch import resolve_suite_language

        set_current(resolve_suite_language())
    return _current or "fr"


def tr(fr: str, en: str) -> str:
    return en if current() == "en" else fr
