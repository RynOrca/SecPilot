# -*- coding: utf-8 -*-
"""compat 补丁：aiosqlite.Connection.is_alive()。"""

from __future__ import annotations

import aiosqlite

from core.compat import patch_aiosqlite_is_alive


def test_patch_is_idempotent_and_behaves_like_alive_flag():
    patched = patch_aiosqlite_is_alive()
    assert hasattr(aiosqlite.Connection, "is_alive")
    # 第二次调用不应重复打补丁
    assert patch_aiosqlite_is_alive() is False

    class FakeConnection:
        def __init__(self, running: bool, connection: object) -> None:
            self._running = running
            self._connection = connection

    alive = aiosqlite.Connection.is_alive
    assert alive(FakeConnection(True, object())) is True
    assert alive(FakeConnection(True, None)) is False
    assert alive(FakeConnection(False, object())) is False
    assert patched in (True, False)
