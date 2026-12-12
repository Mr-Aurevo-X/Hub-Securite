# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""Every visible text exists in French and in English."""
from __future__ import annotations

import re
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "ui"
_KEY = re.compile(r"^    ([A-Za-z_][A-Za-z0-9_]*)\s*:", re.M)


def _blocks() -> dict[str, set[str]]:
    src = (UI / "i18n.js").read_text(encoding="utf-8-sig")
    fr_at = src.index("\n  fr: {")
    en_at = src.index("\n  en: {")
    end = src.index("\n};", en_at)
    return {"fr": set(_KEY.findall(src[fr_at:en_at])), "en": set(_KEY.findall(src[en_at:end]))}


def test_fr_and_en_have_the_same_keys():
    keys = _blocks()
    assert keys["fr"], "no French keys found"
    assert keys["fr"] - keys["en"] == set(), "missing in English"
    assert keys["en"] - keys["fr"] == set(), "missing in French"


def test_every_key_used_by_the_page_exists():
    known = _blocks()["fr"]
    used: set[str] = set()
    html = (UI / "index.html").read_text(encoding="utf-8-sig")
    used |= set(re.findall(r'data-i18n(?:-[a-z]+)?="([A-Za-z0-9_]+)"', html))
    for js in [*UI.glob("*.js"), *(UI / "modules").glob("*.js")]:
        if js.name == "support-crypto.js":  # has its own dictionary, checked below
            continue
        text = js.read_text(encoding="utf-8-sig")
        used |= set(re.findall(r'\bt\(\s*"([A-Za-z0-9_]+)"', text))
    assert used - known == set()


def test_crypto_tips_dialog_is_translated():
    src = (UI / "support-crypto.js").read_text(encoding="utf-8-sig")
    for table in ("NOTE_LABELS", "I18N"):
        body = src[src.index(f"const {table} = {{"):]
        body = body[: body.index("\n  };")]
        fr = body[body.index("fr: {"): body.index("en: {")]
        en = body[body.index("en: {"):]
        key = re.compile(r"^      ([A-Za-z_]+)\s*:", re.M)
        assert key.findall(fr) and set(key.findall(fr)) == set(key.findall(en)), table
    used = set(re.findall(r'\bt\(\s*"([A-Za-z0-9_]+)"', src))
    assert used <= set(re.findall(r"^      ([A-Za-z_]+)\s*:", src, re.M))


def test_every_legal_text_exists_in_both_languages():
    for base in ("terms", "privacy", "mentions", "notices"):
        fr = UI / "legal" / f"{base}.fr.md"
        en = UI / "legal" / f"{base}.en.md"
        assert fr.is_file() and en.is_file()
        assert "GPL" in fr.read_text(encoding="utf-8-sig") or base in ("privacy",)
        assert "GPL" in en.read_text(encoding="utf-8-sig") or base in ("privacy",)
