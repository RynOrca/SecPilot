# -*- coding: utf-8 -*-
"""Agentic 模式：LLM 自主多轮调用 MCP 工具，轮次与工具数有上限。"""

from __future__ import annotations

import importlib
from langchain_core.messages import AIMessage

agentic = importlib.import_module("graph.nodes.agentic")

CVE_PAYLOAD = {
    "found": True,
    "cve_id": "CVE-2024-3094",
    "description": "xz backdoor",
    "cvss_score": 10.0,
    "severity": "CRITICAL",
    "published_date": "2024-03-29",
    "affected_products": ["cpe:xz"],
    "cwe_ids": ["CWE-506"],
    "references": [],
    "in_kev": True,
    "epss_score": 0.97,
}

SEARCH_PAYLOAD = [
    {
        "chunk_text": "xz backdoor 相关说明",
        "metadata": {"cve_id": "CVE-2024-3094", "source_type": "nvd", "doc_key": "nvd:1"},
        "rerank_score": 0.8,
    }
]


class FakeLLM:
    def __init__(self, responses: list[AIMessage]) -> None:
        self.responses = responses
        self.calls = 0
        self.bound_tools = None

    def bind_tools(self, tools):
        self.bound_tools = tools
        return self

    def invoke(self, messages):
        response = self.responses[min(self.calls, len(self.responses) - 1)]
        self.calls += 1
        return response


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    async def call(self, name: str, arguments: dict):
        self.calls.append((name, arguments))
        if name == "get_cve":
            return CVE_PAYLOAD
        return SEARCH_PAYLOAD


def test_agentic_executes_llm_chosen_tools_then_stops(monkeypatch):
    first = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "get_cve",
                "args": {"cve_id": "CVE-2024-3094"},
                "id": "call_1",
            }
        ],
    )
    second = AIMessage(content="信息足够，停止调用", tool_calls=[])
    llm = FakeLLM([first, second])
    client = FakeClient()
    monkeypatch.setattr(agentic, "get_llm", lambda: llm)
    monkeypatch.setattr(agentic, "RagMcpClient", lambda: client)

    state = agentic.agentic_retrieve({"question": "CVE-2024-3094 是什么"})

    assert llm.calls == 2
    assert llm.bound_tools and len(llm.bound_tools) == 4
    # 开头无条件原题预取 search_vulns（编号锚定），随后才是规划器选的 get_cve
    assert [name for name, _ in client.calls] == ["search_vulns", "get_cve"]
    assert state["tool_calls"][0]["tool"] == "search_vulns"
    assert state["tool_calls"][1]["tool"] == "get_cve"
    assert state["tool_calls"][1]["ok"] is True
    assert any("CVSS 10.0" in doc.page_content for doc in state["documents"])


def test_agentic_falls_back_to_search_when_llm_skips_tools(monkeypatch):
    llm = FakeLLM([AIMessage(content="直接回答", tool_calls=[])])
    client = FakeClient()
    monkeypatch.setattr(agentic, "get_llm", lambda: llm)
    monkeypatch.setattr(agentic, "RagMcpClient", lambda: client)

    state = agentic.agentic_retrieve({"question": "log4j 怎么防"})

    assert [name for name, _ in client.calls] == ["search_vulns"]
    assert state["tool_calls"][-1]["tool"] == "search_vulns"
    assert state["documents"][0].metadata["cve_id"] == "CVE-2024-3094"


def test_agentic_stops_at_max_rounds(monkeypatch):
    call = AIMessage(
        content="",
        tool_calls=[{"name": "get_cve", "args": {"cve_id": "CVE-2024-3094"}, "id": "loop"}],
    )
    llm = FakeLLM([call])
    client = FakeClient()
    monkeypatch.setattr(agentic, "get_llm", lambda: llm)
    monkeypatch.setattr(agentic, "RagMcpClient", lambda: client)

    state = agentic.agentic_retrieve({"question": "CVE-2024-3094"})

    settings = agentic.get_settings()
    assert llm.calls == max(1, settings.agentic_max_rounds)
    # 预取 1 次 + 每轮规划器各 1 次 get_cve
    assert len(state["tool_calls"]) == max(1, settings.agentic_max_rounds) + 1


def test_agentic_records_tool_transport_error(monkeypatch):
    class BrokenClient:
        async def call(self, name, arguments):
            raise RuntimeError("connection refused")

    call = AIMessage(
        content="",
        tool_calls=[{"name": "get_cve", "args": {"cve_id": "CVE-2024-3094"}, "id": "c1"}],
    )
    monkeypatch.setattr(agentic, "get_llm", lambda: FakeLLM([call, AIMessage(content="停", tool_calls=[])]))
    monkeypatch.setattr(agentic, "RagMcpClient", lambda: BrokenClient())

    state = agentic.agentic_retrieve({"question": "CVE-2024-3094"})
    assert state["tool_calls"][0]["ok"] is False
    assert state["tool_calls"][0]["error_code"] == "MCP_UNAVAILABLE"


def test_agentic_planning_llm_error_falls_back_to_search(monkeypatch):
    """P2：规划 LLM 抛 APITimeoutError 等非节点级异常时，不能整条请求崩掉。

    SDK 读超时重试耗尽抛 APITimeoutError（不是 LLMTimeout），旧代码只接
    LLMTimeout 会让异常穿透。修复后打破循环、兜底 search_vulns 仍返回文档。
    """

    class TimeoutLLM:
        def bind_tools(self, tools):
            return self

        def invoke(self, messages):
            raise RuntimeError("Request timed out.")  # 模拟 APITimeoutError

    client = FakeClient()
    monkeypatch.setattr(agentic, "get_llm", lambda: TimeoutLLM())
    monkeypatch.setattr(agentic, "RagMcpClient", lambda: client)

    state = agentic.agentic_retrieve({"question": "T1021.001 如何缓解"})

    assert [name for name, _ in client.calls] == ["search_vulns"]
    assert state["documents"]
    assert state["documents"][0].metadata["cve_id"] == "CVE-2024-3094"


def test_agentic_answers_every_tool_call_id_beyond_limit(monkeypatch):
    """超额 tool_call 也必须回一条 ToolMessage。

    否则下一轮请求里 assistant 的 tool_calls 没有全部应答，上游直接 400
    （对抗 A25：一次要查十个编号，LLM 一轮发十个 call）。
    """
    settings = agentic.get_settings()
    limit = max(1, settings.agentic_max_tools_per_round)
    overflow = limit + 3
    first = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "get_cve",
                "args": {"cve_id": f"CVE-2026-{900001 + index}"},
                "id": f"call_{index}",
            }
            for index in range(overflow)
        ],
    )
    seen_messages: list[list] = []

    class RecordingLLM(FakeLLM):
        def invoke(self, messages):
            seen_messages.append(list(messages))
            return super().invoke(messages)

    llm = RecordingLLM([first, AIMessage(content="停", tool_calls=[])])
    client = FakeClient()
    monkeypatch.setattr(agentic, "get_llm", lambda: llm)
    monkeypatch.setattr(agentic, "RagMcpClient", lambda: client)

    agentic.agentic_retrieve({"question": "十个编号分别是什么"})

    # 预取 search_vulns 1 次 + 本轮上限 limit 次 get_cve
    assert len(client.calls) == limit + 1
    second_round = seen_messages[-1]
    answered = {
        message.tool_call_id
        for message in second_round
        if getattr(message, "tool_call_id", None)
    }
    assert answered == {f"call_{index}" for index in range(overflow)}
    skipped = [
        message
        for message in second_round
        if getattr(message, "tool_call_id", None) in {f"call_{index}" for index in range(limit, overflow)}
    ]
    assert all("skipped" in str(message.content) for message in skipped)
