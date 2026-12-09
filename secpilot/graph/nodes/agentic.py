"""Agentic 检索节点（complex 路径）：LLM 自主决定调哪个 MCP 工具、调几次。

约束：
- 最多 ``AGENTIC_MAX_ROUNDS`` 轮，每轮最多 ``AGENTIC_MAX_TOOLS_PER_ROUND`` 个工具；
- 工具白名单固定为 rag-core 的 4 个，参数结构由 ``graph/mcp_tools.py`` 冻结；
- 每轮工具结果以 ToolMessage 回灌，直到 LLM 不再发起调用；
- 若始终没有拿到文档，兜底执行一次 ``search_vulns``，避免空上下文直接生成。
"""

from __future__ import annotations

import json
import time
from typing import Any

from langchain_core.documents import Document
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage

from core.config import get_settings
from core.llm import get_llm, log_llm_cache_usage
from graph.mcp_client import RagMcpClient
from graph.mcp_tools import MCP_TOOL_SCHEMAS
from graph.nodes._utils import (
    LLMTimeout,
    dedupe_documents,
    invoke_with_deadline,
    run_sync,
)
from graph.nodes.tool_docs import to_documents
from graph.state import GraphState
from utils.log_utils import log

SYSTEM_PROMPT = (
    "你是 SecPilot 的检索规划器。你可以调用四个工具：get_cve / search_vulns / "
    "correlate_chain / prioritize。\n"
    "目标：为后续回答收集足够证据。要求：\n"
    "1) 用户给出 CVE 编号时先用 get_cve 确认编号存在与基础字段；\n"
    "2) 问攻击链/利用/缓解时，用 correlate_chain 取真实链路，不要凭记忆回答；\n"
    "3) 问优先级/先修哪个时，用 prioritize 取加权排序；\n"
    "4) 需要补充背景时用 search_vulns（可用 severity / since 过滤）；\n"
    "5) 最多进行有限轮工具调用，信息足够就停止；不要编造编号。"
)


def _error_code(payload: Any) -> str | None:
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        return str(payload["error"].get("code") or "") or None
    if (
        isinstance(payload, list)
        and payload
        and isinstance(payload[0], dict)
        and isinstance(payload[0].get("error"), dict)
    ):
        return str(payload[0]["error"].get("code") or "") or None
    return None


def _execute_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """执行一次 MCP 工具，返回记录 + 文档（便于单测替换）。"""
    started = time.perf_counter()
    payload: Any = None
    error_code: str | None = None
    try:
        payload = run_sync(lambda: RagMcpClient().call(name, arguments))
        error_code = _error_code(payload)
    except Exception as exc:  # noqa: BLE001 - 工具失败不能让整轮崩掉
        error_code = "MCP_UNAVAILABLE"
        payload = {"error": {"code": error_code, "message": str(exc)}}

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    documents = to_documents(name, payload) if payload is not None else []
    record = {
        "node": "agentic_retrieve",
        "tool": name,
        "arguments": arguments,
        "elapsed_ms": elapsed_ms,
        "ok": error_code is None,
        "error_code": error_code,
        "hits": len(documents),
    }
    log.info(
        "Agentic tool: {} ok={} hits={} elapsed={}ms",
        name,
        error_code is None,
        len(documents),
        elapsed_ms,
    )
    return {"record": record, "documents": documents, "payload": payload}


def agentic_retrieve(state: GraphState) -> dict:
    settings = get_settings()
    question = (state.get("question") or "").strip()
    if not question:
        return {"documents": [], "tool_calls": []}

    # 追问优先用指代消解后的独立问题做检索/规划；返回值仍保留 question 原话。
    effective = (state.get("rewritten_question") or "").strip() or question
    llm = get_llm().bind_tools(MCP_TOOL_SCHEMAS)
    messages: list[Any] = [SystemMessage(content=SYSTEM_PROMPT), HumanMessage(content=effective)]
    documents: list[Document] = []
    records: list[dict[str, Any]] = []
    max_rounds = max(1, settings.agentic_max_rounds)
    max_tools = max(1, settings.agentic_max_tools_per_round)

    # 确定性预取：先用原题做一次 search_vulns。rag-core 的编号锚定（RET-12）会
    # 把题面命名实体（如 T1021.001）提到首位，保证该技术/漏洞档案必进上下文。
    # 不能只靠规划 LLM 自选查询——它常改写成「RDP 漏洞」之类丢掉编号，搜回一堆
    # 相关 CVE 却漏掉命名实体本身（q079 实测：缓解措施在 T1021.001 档案里，规划器
    # 搜 CVE 导致 coverage=0）。原题预取与规划器结果后续一起 dedupe。
    anchor = _execute_tool(
        "search_vulns", {"query": effective, "top_k": settings.agentic_top_k}
    )
    records.append(anchor["record"])
    documents.extend(anchor["documents"])

    for round_index in range(max_rounds):
        try:
            response = invoke_with_deadline(
                lambda: llm.invoke(messages), settings.llm_node_deadline
            )
        except LLMTimeout:
            log.warning("Agentic 第 {} 轮规划 LLM 硬超时，用已收集文档继续", round_index + 1)
            break
        except Exception as exc:  # noqa: BLE001 - P2: 规划 LLM 失败不能整条请求崩掉
            # SDK 读超时重试耗尽会抛 APITimeoutError（不是节点级 LLMTimeout），
            # 接口 5xx/限流同理。已收集的工具文档仍在手，打破循环交给兜底/生成，
            # 而不是让异常穿透使整条请求失败。
            log.warning(
                "Agentic 第 {} 轮规划 LLM 失败（{}），用已收集文档继续: {}",
                round_index + 1,
                type(exc).__name__,
                exc,
            )
            break
        log_llm_cache_usage(response, f"agentic-r{round_index + 1}")
        messages.append(response)
        calls = list(getattr(response, "tool_calls", None) or [])
        if not calls:
            log.info("Agentic 第 {} 轮结束：LLM 不再调用工具", round_index + 1)
            break

        for call_index, call in enumerate(calls[:max_tools]):
            name = str(call.get("name") or "")
            arguments = dict(call.get("args") or {})
            call_id = str(call.get("id") or f"call_{round_index}_{call_index}")
            result = _execute_tool(name, arguments)
            records.append(result["record"])
            documents.extend(result["documents"])
            messages.append(
                ToolMessage(
                    content=json.dumps(
                        result["payload"], ensure_ascii=False, default=str
                    )[:6000],
                    tool_call_id=call_id,
                )
            )

        # 被 max_tools 截断的 tool_call 必须也回一条 ToolMessage，否则下一轮
        # 请求里 assistant 的 tool_calls 没有全部应答，上游直接 400 崩掉
        # （A25：一次要查十个编号，LLM 一轮发十个 call）。
        for call in calls[max_tools:]:
            call_id = str(call.get("id") or "")
            if not call_id:
                continue
            log.warning(
                "Agentic 第 {} 轮跳过超额工具调用 {}（每轮上限 {}）",
                round_index + 1,
                call.get("name"),
                max_tools,
            )
            messages.append(
                ToolMessage(
                    content=json.dumps(
                        {
                            "skipped": True,
                            "reason": f"每轮最多执行 {max_tools} 个工具，本调用未执行",
                        },
                        ensure_ascii=False,
                    ),
                    tool_call_id=call_id,
                )
            )
    else:
        log.warning("Agentic 达到最大轮次 {}，停止继续调用工具", max_rounds)

    if not documents:
        log.warning("Agentic 未获得文档，兜底执行一次 search_vulns")
        fallback = _execute_tool(
            "search_vulns", {"query": effective, "top_k": settings.agentic_top_k}
        )
        records.append(fallback["record"])
        documents.extend(fallback["documents"])

    documents = dedupe_documents(documents)
    log.info("Agentic 检索完成: docs={} tools={}", len(documents), len(records))
    return {"documents": documents, "question": question, "tool_calls": records}
