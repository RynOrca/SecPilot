# -*- coding: utf-8 -*-
"""节点级 LLM 硬超时：SDK 的 read timeout 在流式响应下失效，必须外层兜底。"""

from __future__ import annotations

import importlib
import time

import pytest
from langchain_core.documents import Document

utils = importlib.import_module("graph.nodes._utils")
generate_node = importlib.import_module("graph.nodes.generate")
agentic_node = importlib.import_module("graph.nodes.agentic")


def test_invoke_with_deadline_returns_value():
    assert utils.invoke_with_deadline(lambda: "ok", 5.0) == "ok"


def test_invoke_with_deadline_raises_on_hang():
    def hang():
        time.sleep(3)
        return "never"

    with pytest.raises(utils.LLMTimeout):
        utils.invoke_with_deadline(hang, 0.2)


def test_generate_degrades_when_llm_hangs(monkeypatch):
    """LLM 挂住时不能阻塞整条请求，应降级返回原文摘录并标记 degraded。"""

    class HangingLLM:
        def invoke(self, *_args, **_kwargs):
            time.sleep(3)
            return "never"

        def stream(self, *_args, **_kwargs):
            time.sleep(3)
            yield "never"

    monkeypatch.setattr(generate_node, "get_llm", lambda: HangingLLM())
    monkeypatch.setattr(
        generate_node,
        "get_settings",
        lambda: _Settings(),
    )

    state = generate_node.generate(
        {
            "question": "xz 后门是什么",
            "documents": [
                Document(
                    page_content="xz backdoor",
                    metadata={"cve_id": "CVE-2024-3094", "source_type": "nvd"},
                )
            ],
        }
    )
    assert state["degraded"] is True
    assert "根据现有资料无法确切回答" in state["generation"]
    assert "CVE-2024-3094" in state["generation"]


def test_agentic_stops_planning_when_llm_hangs(monkeypatch):
    """规划 LLM 挂住时应跳出循环，用已收集文档继续，而不是永久阻塞。"""
    monkeypatch.setattr(agentic_node, "get_settings", lambda: _Settings())
    monkeypatch.setattr(agentic_node, "get_llm", lambda: _HangingLLM())

    state = agentic_node.agentic_retrieve({"question": "CVE-2024-3094 攻击链"})
    # 兜底 search_vulns 至少跑一次，tool_calls 非空
    assert state["tool_calls"]
    assert all(record["node"] == "agentic_retrieve" for record in state["tool_calls"])


class _Settings:
    llm_node_deadline = 0.2
    agentic_max_rounds = 2
    agentic_max_tools_per_round = 2
    agentic_top_k = 5
    max_citations = 5
    context_max_chars = 16000
    context_doc_max_chars = 1600
    context_doc_floor_chars = 400
    context_compact_enabled = False


class _HangingLLM:
    def bind_tools(self, _schemas):
        return self

    def invoke(self, _messages):
        time.sleep(3)
        raise AssertionError("should have timed out")
