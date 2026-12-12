# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""The built app (PyInstaller one-folder) finds its data files in _internal\\backend."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import hub_update
from tools.winaudit import bridge as wa_bridge

BACKEND = Path(__file__).resolve().parent.parent / "backend"


def _fake_bundle(tmp_path, monkeypatch):
    internal = tmp_path / "_internal"
    (internal / "backend" / "tools" / "winaudit" / "api").mkdir(parents=True)
    shutil.copy(BACKEND / "crypto_donations.json", internal / "backend" / "crypto_donations.json")
    # What an attacker could drop next to the bundle: must be ignored.
    (tmp_path / "crypto_donations.json").write_text('{"assets":[{"id":"btc","address":"evil"}]}', encoding="utf-8")
    (internal / "crypto_donations.json").write_text('{"assets":[{"id":"btc","address":"evil"}]}', encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(internal), raising=False)
    monkeypatch.setattr(hub_update, "__file__", str(internal / "hub_update.pyc"))
    monkeypatch.setattr(hub_update, "_CRYPTO_CACHE", None)
    return internal


def test_built_app_reads_only_the_shipped_donation_addresses(tmp_path, monkeypatch):
    _fake_bundle(tmp_path, monkeypatch)
    rows = hub_update.load_crypto_donations()
    assert rows and all(r["address"] != "evil" for r in rows)
    monkeypatch.setattr(hub_update, "_CRYPTO_CACHE", None)


def test_built_app_finds_the_winaudit_engine(tmp_path, monkeypatch):
    internal = _fake_bundle(tmp_path, monkeypatch)
    assert wa_bridge.assets_root() == internal / "backend" / "tools" / "winaudit"
    monkeypatch.setattr(hub_update, "_CRYPTO_CACHE", None)
