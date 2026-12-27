# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

"""A serious action happens only after a Yes in the Windows box, even with a valid page token."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import bridge  # noqa: E402
import grave_actions  # noqa: E402
import native_confirm  # noqa: E402


class SeriousActions(unittest.TestCase):
    def setUp(self):
        self.texts: list[str] = []
        self.answer = True
        for patch in (
            mock.patch.object(native_confirm, "_message_box", self._box),
            mock.patch.object(native_confirm, "MIN_ANSWER_SECONDS", 0),
            mock.patch.object(grave_actions, "resolve_suite_language", lambda: "en"),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.api = bridge.Api()

    def _box(self, _owner, text, _title):
        self.texts.append(text)
        return self.answer

    def check(self, gate, action, payload, call, target, shown):
        """``call(token)`` reaches ``target`` (module, name) after a Yes, never after a No."""
        with mock.patch.object(*target, return_value={"ok": True}) as real:
            self.answer = False
            self.texts.clear()
            res = call(gate.prepare(action, payload))
            self.assertEqual((res["ok"], res["error"]), (False, "Cancelled"), action)
            real.assert_not_called()
            self.assertEqual(len(self.texts), 1, action)
            for text in shown:
                self.assertIn(text, self.texts[0])
            self.answer = True
            self.assertTrue(call(gate.prepare(action, payload))["ok"], action)
            real.assert_called_once()

    def test_take_ownership(self):
        fg = self.api.fileguard
        self.check(self.api._confirm, "take_ownership", "D:\\data", lambda t: fg.take_ownership("D:\\data", t),
                   (bridge.mod_perm, "take_ownership"), ["D:\\data"])


if __name__ == "__main__":
    unittest.main()
