"""会话历史 API（08 任务书 3.5 / 第 5 节契约）。

直接读 checkpointer（AsyncSqliteSaver）里已有的 history，**不另建对话表**——
双写会不一致。三个端点前缀 /chat：
- GET    /chat/sessions            列出最近会话（按 updated_at 倒序，默认 50）
- GET    /chat/sessions/{chat_id}  取完整对话
- DELETE /chat/sessions/{chat_id}  删除会话

字段名严格照前端契约，勿改。
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from core.config import get_settings
from graph.workflow import invocation_config
from utils.log_utils import log

router = APIRouter(tags=["chat"])

_SESSION_LIMIT = 50
_MD_RE = re.compile(r"[#*`>\[\]!\-]+")


def _graph(request: Request) -> Any:
    graph = getattr(request.app.state, "graph", None)
    if graph is None:
        raise HTTPException(status_code=503, detail="图尚未就绪（lifespan 未启动）")
    return graph


def _title(history: list[dict[str, Any]]) -> str:
    """第一轮 user 问题的前 20 字（去换行、去 markdown 标记）。"""
    for turn in history:
        if turn.get("role") == "user":
            text = str(turn.get("content") or "")
            text = text.replace("\n", " ").replace("\r", " ")
            text = _MD_RE.sub("", text).strip()
            return text[:20]
    return ""


def _updated_at(history: list[dict[str, Any]], fallback: str = "") -> str:
    stamps = [str(t.get("created_at") or "") for t in history if t.get("created_at")]
    return max(stamps) if stamps else fallback


def _clean_msg(turn: dict[str, Any]) -> dict[str, Any]:
    msg: dict[str, Any] = {
        "role": str(turn.get("role") or ""),
        "content": str(turn.get("content") or ""),
        "created_at": str(turn.get("created_at") or ""),
    }
    if msg["role"] == "assistant":
        msg["sources"] = turn.get("sources") or []
        msg["route"] = str(turn.get("route") or "")
    return msg


def _threads_from_sqlite(db_path: str) -> list[str]:
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(
            "SELECT DISTINCT thread_id FROM checkpoints WHERE checkpoint_ns = ''"
        ).fetchall()
        return [str(r[0]) for r in rows if r[0]]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


async def _list_thread_ids(graph: Any) -> list[str]:
    settings = get_settings()
    if settings.checkpointer_backend == "sqlite":
        threads = await run_in_threadpool(
            _threads_from_sqlite, str(settings.checkpoint_db_path)
        )
        if threads:
            return threads
    # memory 后端或 sqlite 读失败：退回 checkpointer.alist 枚举（去重）。
    seen: dict[str, None] = {}
    try:
        async for cp in graph.checkpointer.alist(None):
            tid = (cp.config.get("configurable") or {}).get("thread_id")
            if tid:
                seen.setdefault(str(tid), None)
    except Exception as exc:  # noqa: BLE001 - 枚举失败给空列表而非 500
        log.warning("枚举会话线程失败: {}", exc)
    return list(seen)


@router.get("/chat/sessions", summary="列出历史会话")
async def list_sessions(request: Request) -> dict[str, Any]:
    graph = _graph(request)
    threads = await _list_thread_ids(graph)
    sessions: list[dict[str, Any]] = []
    for tid in threads:
        try:
            snapshot = await graph.aget_state(invocation_config(tid))
        except KeyError as exc:
            # 旧版/中断线程的 checkpoint 缺字段（如 pending_sends），安静跳过即可。
            log.debug("跳过不可读会话 {}（{}）", tid, exc)
            continue
        except Exception as exc:  # noqa: BLE001 - 单条坏会话不影响整体列表
            log.warning("读取会话 {} 失败: {}", tid, exc)
            continue
        history = (snapshot.values or {}).get("history") or []
        if not history:
            continue
        sessions.append(
            {
                "chat_id": tid,
                "title": _title(history),
                "updated_at": _updated_at(history, str(snapshot.created_at or "")),
                "turn_count": sum(1 for t in history if t.get("role") == "user"),
            }
        )
    sessions.sort(key=lambda s: s["updated_at"], reverse=True)
    return {"sessions": sessions[:_SESSION_LIMIT]}


@router.get("/chat/sessions/{chat_id}", summary="取完整对话")
async def get_session(chat_id: str, request: Request) -> dict[str, Any]:
    graph = _graph(request)
    snapshot = await graph.aget_state(invocation_config(chat_id))
    history = (snapshot.values or {}).get("history") or []
    if not history:
        raise HTTPException(status_code=404, detail="会话不存在或已被删除")
    return {
        "chat_id": chat_id,
        "title": _title(history),
        "messages": [_clean_msg(t) for t in history if isinstance(t, dict)],
    }


@router.delete("/chat/sessions/{chat_id}", summary="删除会话")
async def delete_session(chat_id: str, request: Request) -> dict[str, Any]:
    graph = _graph(request)
    try:
        await graph.checkpointer.adelete_thread(chat_id)
    except Exception as exc:  # noqa: BLE001
        log.warning("删除会话 {} 失败: {}", chat_id, exc)
        raise HTTPException(status_code=500, detail="删除会话失败") from exc
    return {"deleted": True, "chat_id": chat_id}