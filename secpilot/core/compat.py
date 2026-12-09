# -*- coding: utf-8 -*-
"""第三方依赖版本漂移的兼容补丁。

当前已知一处：

``langgraph-checkpoint-sqlite==2.0.9`` 的 ``AsyncSqliteSaver.setup()`` 会调用
``self.conn.is_alive()``，而 ``aiosqlite==0.22.1``（当前最新）的
``Connection`` 没有这个方法，于是 ``CHECKPOINTER_BACKEND=sqlite``（默认）在
第一次 SSE 请求时抛 ``AttributeError: 'Connection' object has no attribute
'is_alive'``。单元测试用 ``MemorySaver``，所以测不出来。

补丁按 aiosqlite 的真实状态实现 ``is_alive``：连接线程在跑且底层
``sqlite3.Connection`` 已建立才算存活。
"""

from __future__ import annotations

from utils.log_utils import log


def patch_aiosqlite_is_alive() -> bool:
    """给 ``aiosqlite.Connection`` 补 ``is_alive()``；已存在则不动。

    Returns:
        True 表示补丁生效，False 表示无需或无法打补丁。
    """
    try:
        import aiosqlite
    except ImportError:  # pragma: no cover - 依赖缺失时保持原样
        return False

    if hasattr(aiosqlite.Connection, "is_alive"):
        return False

    def _is_alive(self) -> bool:  # noqa: ANN001 - 第三方类的方法
        running = bool(getattr(self, "_running", False))
        connection = getattr(self, "_connection", None)
        return running and connection is not None

    aiosqlite.Connection.is_alive = _is_alive  # type: ignore[attr-defined]
    log.warning("已为 aiosqlite.Connection 补充 is_alive()（langgraph-checkpoint-sqlite 兼容）")
    return True
