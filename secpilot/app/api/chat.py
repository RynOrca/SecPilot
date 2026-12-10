"""POST /chat/stream：LangGraph 事件流转成 SSE。

事件类型：node_start / node_end / tool_call / token / citation / done / error /
heartbeat / generation_attempt。

交付语义（P0 修复）：
- 模型 token 只在后端 buffer 里累积，**不实时推给前端**；
- 引用校验失败、图内重试 generate 时只发 node_start / node_end / heartbeat，
  不发 reset，前端不会看到「快写完又清空重输」；
- 整图结束后取最终 ``generation``（generate / validate_citations / degrade
  的最后一版）作为唯一权威答案，只 reset 一次，再按 24~40 字切片发送 token，
  保留打字机效果；
- ``done.answer`` 与本次 token 拼接结果逐字一致。
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Iterator
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from app.schemas import (
    ChatRequest,
    CitationPayload,
    DonePayload,
    ErrorPayload,
    EventType,
    GenerationAttemptPayload,
    HeartbeatPayload,
    NodeEndPayload,
    NodeStartPayload,
    SourceItem,
    TokenPayload,
    ToolCallPayload,
)
from graph.nodes.generate import ANSWER_TAG
from graph.workflow import NODE_NAMES, get_graph, invocation_config
from utils.log_utils import log

router = APIRouter(tags=["chat"])

SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}

#: 事件空档超过此时长就发一次 heartbeat（冷缓存 prefill 可能数十秒无 token）。
HEARTBEAT_INTERVAL_S = 10.0

#: 最终答案切片的字数区间（含端点）：保留打字机观感，又不至于逐字刷屏。
TOKEN_SLICE_MIN_CHARS = 24
TOKEN_SLICE_MAX_CHARS = 40

#: 切片之间的间隔（秒），约等于正常打字速度。
TOKEN_SLICE_INTERVAL_S = 0.012

#: 需要从节点输出里收集到最终状态的字段
STATE_KEYS = (
    "sources",
    "citation_valid",
    "citation_checked",
    "id_validation",
    "hallucinated_ids",
    "raw_hallucinated_ids",
    "raw_invalid_markers",
    "field_conflict",
    "citation_coverage",
    "citation_coverage_counts",
    "degraded",
    "route",
    "complexity",
    "generation",
)


def _sse(event: EventType, payload: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


def _now_iso() -> str:
    """本轮时间戳（ISO8601 带本地偏移）：只存库供前端排序，绝不进 prompt。"""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _chunk_text(chunk: Any) -> str:
    content = getattr(chunk, "content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "".join(parts)
    return ""


def _answer_slices(text: str) -> Iterator[str]:
    """把最终答案切成 24~40 字的片段。

    步长确定性变化（24 + (i*7) % 17），既不打乱内容，也便于测试断言每片长度。
    """
    span = TOKEN_SLICE_MAX_CHARS - TOKEN_SLICE_MIN_CHARS + 1
    index = 0
    offset = 0
    while offset < len(text):
        size = TOKEN_SLICE_MIN_CHARS + (index * 7) % span
        yield text[offset : offset + size]
        offset += size
        index += 1


def _tool_calls_from_output(output: Any) -> list[dict[str, Any]]:
    if isinstance(output, dict):
        calls = output.get("tool_calls")
        if isinstance(calls, list):
            return [call for call in calls if isinstance(call, dict)]
    return []


async def _event_stream(graph: Any, config: dict[str, Any], request: ChatRequest) -> AsyncIterator[str]:
    started_at = time.perf_counter()
    node_started_at: dict[str, tuple[float, str]] = {}
    node_timings: list[dict[str, Any]] = []
    attempt_parts: list[str] = []
    attempt_no = 0
    final: dict[str, Any] = {}
    citation_checked = False
    sequence = 0

    try:
        event_iter = graph.astream_events(
            {
                "question": request.query,
                # 入口追加本轮提问（history 用 operator.add reducer，只追加不覆盖）。
                "history": [
                    {"role": "user", "content": request.query, "created_at": _now_iso()}
                ],
            },
            config=config,
            version="v2",
        ).__aiter__()
        while True:
            try:
                event = await asyncio.wait_for(
                    event_iter.__anext__(), timeout=HEARTBEAT_INTERVAL_S
                )
            except asyncio.TimeoutError:
                # 事件空档（如冷缓存 prefill 数十秒无 token）发心跳，前端知道请求仍存活。
                yield _sse(
                    "heartbeat",
                    HeartbeatPayload(
                        elapsed_ms=int((time.perf_counter() - started_at) * 1000)
                    ).model_dump(),
                )
                continue
            except StopAsyncIteration:
                break
            kind = event.get("event")
            name = str(event.get("name") or "")

            if kind == "on_chain_start" and name in NODE_NAMES:
                if name == "generate":
                    # 每次重试都清空本地缓冲，但**不通知前端清屏**：
                    # 中间结果从未展示，重试期间只发 node_start / node_end / heartbeat。
                    attempt_no += 1
                    attempt_parts.clear()
                sequence += 1
                node_started_iso = _now_iso()
                node_started_at[name] = (time.perf_counter(), node_started_iso)
                yield _sse(
                    "node_start",
                    NodeStartPayload(node=name, seq=sequence, started_at=node_started_iso).model_dump(),
                )
                if name == "generate":
                    yield _sse(
                        "generation_attempt",
                        GenerationAttemptPayload(attempt=attempt_no).model_dump(),
                    )

            elif kind == "on_chain_end" and name in NODE_NAMES:
                output = (event.get("data") or {}).get("output")
                node_started_perf, node_started_iso = node_started_at.pop(
                    name, (time.perf_counter(), _now_iso())
                )
                elapsed = time.perf_counter() - node_started_perf
                node_ended_iso = _now_iso()
                timing = {
                    "node": name,
                    "started_at": node_started_iso,
                    "ended_at": node_ended_iso,
                    "elapsed_ms": int(elapsed * 1000),
                }
                node_timings.append(timing)

                if isinstance(output, dict):
                    for key in STATE_KEYS:
                        if key in output:
                            final[key] = output[key]
                    if name == "validate_citations":
                        citation_checked = True

                yield _sse(
                    "node_end",
                    NodeEndPayload(
                        node=name,
                        elapsed_ms=int(elapsed * 1000),
                        started_at=node_started_iso,
                        ended_at=node_ended_iso,
                        output_keys=sorted(output.keys()) if isinstance(output, dict) else [],
                    ).model_dump(),
                )

                for call in _tool_calls_from_output(output):
                    yield _sse(
                        "tool_call",
                        ToolCallPayload(
                            node=str(call.get("node") or name),
                            tool=str(call.get("tool") or ""),
                            arguments=call.get("arguments") or {},
                            elapsed_ms=int(call.get("elapsed_ms") or 0),
                            ok=bool(call.get("ok", True)),
                            error_code=call.get("error_code"),
                            hits=int(call.get("hits") or 0),
                        ).model_dump(),
                    )

            elif kind == "on_chat_model_stream" and ANSWER_TAG in (event.get("tags") or []):
                delta = _chunk_text((event.get("data") or {}).get("chunk"))
                if delta:
                    # 只进后端 buffer：引用校验失败会重试 generate，中间 token 不能给前端。
                    attempt_parts.append(delta)

    except Exception as exc:
        log.exception(exc)
        yield _sse("error", ErrorPayload(type=type(exc).__name__, message=str(exc)).model_dump())
        return

    # 整图结束后取最终 generation 作为唯一权威答案（降级/清洗后的版本优先），
    # 没有任何节点输出时才退回本轮 buffer。
    streamed = "".join(attempt_parts)
    answer = str(final.get("generation") or "") or streamed

    # 最终答案只 reset 一次：首片 reset=True 覆盖，其余切片续传。
    reset_sent = False
    for piece in _answer_slices(answer):
        if reset_sent:
            await asyncio.sleep(TOKEN_SLICE_INTERVAL_S)
        yield _sse("token", TokenPayload(delta=piece, reset=not reset_sent).model_dump())
        reset_sent = True

    source_items = [
        SourceItem(
            source_type=str(item.get("source_type") or ""),
            identifier=str(item.get("identifier") or ""),
            snippet=str(item.get("snippet") or ""),
            score=item.get("score"),
        )
        for item in (final.get("sources") or [])
        if isinstance(item, dict)
    ]
    valid = bool(final.get("citation_valid"))
    degraded = bool(final.get("degraded"))

    if citation_checked or source_items:
        yield _sse(
            "citation",
            CitationPayload(
                sources=source_items,
                valid=valid,
                checked=bool(final.get("citation_checked")),
                id_validation=str(final.get("id_validation") or ""),
                hallucinated_ids=[str(item) for item in (final.get("hallucinated_ids") or [])],
                raw_hallucinated_ids=[str(item) for item in (final.get("raw_hallucinated_ids") or [])],
                raw_invalid_markers=[str(item) for item in (final.get("raw_invalid_markers") or [])],
                field_conflict=final.get("field_conflict") or [],
                citation_coverage=float(final.get("citation_coverage") or 0.0),
                citation_coverage_counts=final.get("citation_coverage_counts") or {},
                degraded=degraded,
            ).model_dump(),
        )

    # 回写本轮答案到会话历史：整轮结束后只追加一次，用最终 answer。
    # 不在 generate 节点里改 history（重试/降级路径会重复追加）。
    assistant_msg = {
        "role": "assistant",
        "content": answer,
        "sources": [item.model_dump() for item in source_items],
        "route": str(final.get("route") or ""),
        "created_at": _now_iso(),
    }
    try:
        await graph.aupdate_state(config, {"history": [assistant_msg]})
    except Exception as exc:  # noqa: BLE001 - 历史回写失败不影响本轮答案交付
        log.warning("回写会话历史失败（不影响本轮答案）: {}", exc)

    yield _sse(
        "done",
        DonePayload(
            chat_id=request.chat_id,
            answer=answer,
            elapsed_ms=int((time.perf_counter() - started_at) * 1000),
            route=str(final.get("route") or ""),
            complexity=str(final.get("complexity") or ""),
            citation_valid=valid,
            citation_checked=bool(final.get("citation_checked")),
            id_validation=str(final.get("id_validation") or ""),
            raw_hallucinated_ids=[str(item) for item in (final.get("raw_hallucinated_ids") or [])],
            raw_invalid_markers=[str(item) for item in (final.get("raw_invalid_markers") or [])],
            field_conflict=final.get("field_conflict") or [],
            citation_coverage=float(final.get("citation_coverage") or 0.0),
            citation_coverage_counts=final.get("citation_coverage_counts") or {},
            node_timings=node_timings,
            degraded=degraded,
            sources=source_items,
        ).model_dump(),
    )


@router.post("/chat/stream", summary="流式问答（SSE）")
async def chat_stream(http_request: Request, request: ChatRequest) -> StreamingResponse:
    # 图/checkpointer 在应用启动时构建（AsyncSqliteSaver），
    # 测试/无 lifespan 场景回退到 get_graph()。
    graph = getattr(http_request.app.state, "graph", None) or get_graph()
    config = invocation_config(request.chat_id)
    return StreamingResponse(
        _event_stream(graph, config, request),
        media_type="text/event-stream",
        headers=SSE_HEADERS,
    )
