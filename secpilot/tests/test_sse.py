# -*- coding: utf-8 -*-
"""SSE 契约：node_start / node_end / tool_call / token / citation / done。"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
from langchain_core.documents import Document

from app.main import create_app
from graph.nodes.generate import ANSWER_TAG
import app.api.chat as chat_module

DOCUMENT = Document(
    page_content="CVE-2024-3094 xz backdoor",
    metadata={
        "cve_id": "CVE-2024-3094",
        "source_type": "nvd",
        "doc_key": "nvd:CVE-2024-3094",
        "filename": "nvd",
        "section_path": "NVD/CVE-2024-3094",
    },
)

TOOL_RECORD = {
    "node": "retrieve",
    "tool": "get_cve",
    "arguments": {"cve_id": "CVE-2024-3094"},
    "elapsed_ms": 12,
    "ok": True,
    "error_code": None,
    "hits": 1,
}


class StubGraph:
    async def astream_events(self, inputs, config=None, version=None):
        yield {"event": "on_chain_start", "name": "route_question", "metadata": {}}
        yield {
            "event": "on_chain_end",
            "name": "route_question",
            "data": {"output": {"route": "vuln_lookup", "complexity": "simple"}},
        }
        yield {"event": "on_chain_start", "name": "retrieve", "metadata": {}}
        yield {
            "event": "on_chain_end",
            "name": "retrieve",
            "data": {"output": {"documents": [DOCUMENT], "tool_calls": [TOOL_RECORD]}},
        }
        yield {"event": "on_chain_start", "name": "generate", "metadata": {}}
        yield {
            "event": "on_chat_model_stream",
            "name": "ChatOpenAI",
            "tags": [ANSWER_TAG],
            "data": {"chunk": SimpleNamespace(content="xz ")},
        }
        yield {
            "event": "on_chat_model_stream",
            "name": "ChatOpenAI",
            "tags": ["grader"],
            "data": {"chunk": SimpleNamespace(content="不应出现")},
        }
        yield {
            "event": "on_chain_end",
            "name": "generate",
            "data": {
                "output": {
                    "generation": "xz 后门 [来源: CVE-2024-3094]",
                    "sources": [
                        {
                            "source_type": "nvd",
                            "identifier": "CVE-2024-3094",
                            "snippet": "xz backdoor",
                            "score": 0.9,
                        }
                    ],
                }
            },
        }
        yield {"event": "on_chain_start", "name": "validate_citations", "metadata": {}}
        yield {
            "event": "on_chain_end",
            "name": "validate_citations",
            "data": {
                "output": {
                    "citation_valid": True,
                    "hallucinated_ids": [],
                    "sources": [
                        {
                            "source_type": "nvd",
                            "identifier": "CVE-2024-3094",
                            "snippet": "xz backdoor",
                            "score": 0.9,
                        }
                    ],
                    "id_validation": "checked",
                }
            },
        }


def parse_events(body: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    for block in body.strip().split("\n\n"):
        lines = [line for line in block.splitlines() if line]
        if len(lines) < 2:
            continue
        event = lines[0].split(":", 1)[1].strip()
        data = json.loads(lines[1].split(":", 1)[1].strip())
        events.append((event, data))
    return events


DEGRADED = "根据现有资料无法确切回答，以下是相关原文：\n- [来源: CVE-2024-3094] xz backdoor"

SOURCE = {
    "source_type": "nvd",
    "identifier": "CVE-2024-3094",
    "snippet": "xz backdoor",
    "score": 0.9,
}


def _token(text: str) -> dict:
    return {
        "event": "on_chat_model_stream",
        "name": "ChatOpenAI",
        "tags": [ANSWER_TAG],
        "data": {"chunk": SimpleNamespace(content=text)},
    }


class RetryDegradeStubGraph:
    """第一次生成幻觉 -> 校验失败 -> 重试仍幻觉 -> 降级。"""

    async def astream_events(self, inputs, config=None, version=None):
        for text in ("编造 CVE-9999-99999", "仍然编造 CVE-9999-99999"):
            yield {"event": "on_chain_start", "name": "generate", "metadata": {}}
            yield _token(text)
            yield {
                "event": "on_chain_end",
                "name": "generate",
                "data": {"output": {"generation": text, "sources": [SOURCE]}},
            }
            yield {"event": "on_chain_start", "name": "validate_citations", "metadata": {}}
            yield {
                "event": "on_chain_end",
                "name": "validate_citations",
                "data": {
                    "output": {
                        "citation_valid": False,
                        "hallucinated_ids": ["CVE-9999-99999"],
                        "sources": [SOURCE],
                    }
                },
            }
        yield {"event": "on_chain_start", "name": "degrade", "metadata": {}}
        yield {
            "event": "on_chain_end",
            "name": "degrade",
            "data": {
                "output": {
                    "generation": DEGRADED,
                    "degraded": True,
                    "citation_valid": False,
                    "hallucinated_ids": ["CVE-9999-99999"],
                    "sources": [SOURCE],
                }
            },
        }


class RetryRecoverStubGraph:
    """第一次生成幻觉 -> 校验失败 -> 重试通过，最终答案是第二次生成。"""

    GOOD = "这是修正后的权威答案 [来源: CVE-2024-3094]，包含足够长度以便验证切片与 reset 行为。"

    async def astream_events(self, inputs, config=None, version=None):
        for text, valid in (
            ("编造 CVE-9999-99999", False),
            (self.GOOD, True),
        ):
            yield {"event": "on_chain_start", "name": "generate", "metadata": {}}
            yield _token(text)
            yield {
                "event": "on_chain_end",
                "name": "generate",
                "data": {"output": {"generation": text, "sources": [SOURCE]}},
            }
            yield {"event": "on_chain_start", "name": "validate_citations", "metadata": {}}
            yield {
                "event": "on_chain_end",
                "name": "validate_citations",
                "data": {
                    "output": {
                        "citation_valid": valid,
                        "hallucinated_ids": [] if valid else ["CVE-9999-99999"],
                        "sources": [SOURCE],
                    }
                },
            }


def _tokens(events: list[tuple[str, dict]]) -> list[dict]:
    return [data for name, data in events if name == "token"]


def _assert_single_final_reset(events: list[tuple[str, dict]], expected: str) -> None:
    """最终答案只 reset 一次，且 token 拼接与 expected 逐字一致。"""
    tokens = _tokens(events)
    assert tokens, "至少应有一个 token 事件"
    resets = [index for index, data in enumerate(tokens) if data["reset"]]
    assert resets == [0], f"只允许首个 token 触发一次 reset，实际 {resets}"
    assert all(data["delta"] for data in tokens), "不允许空 delta 的 reset"
    assert "".join(data["delta"] for data in tokens) == expected
    # 除最后一片外，每片 24~40 字
    for data in tokens[:-1]:
        assert 24 <= len(data["delta"]) <= 40, len(data["delta"])


def test_retry_and_degrade_reset_only_once(monkeypatch):
    monkeypatch.setattr(chat_module, "get_graph", lambda: RetryDegradeStubGraph())

    async def scenario():
        app = create_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            async with client.stream(
                "POST",
                "/chat/stream",
                json={"chat_id": "t2", "query": "CVE-2024-3094 是什么"},
            ) as response:
                body = ""
                async for chunk in response.aiter_text():
                    body += chunk
        return body

    events = parse_events(asyncio.run(scenario()))

    # 两次 generate 都只发 node_start / node_end / generation_attempt，不发中间 reset
    attempts = [data["attempt"] for name, data in events if name == "generation_attempt"]
    assert attempts == [1, 2]

    # 最终答案只 reset 一次，拼接等于降级答案
    _assert_single_final_reset(events, DEGRADED)

    # 所有 token 都必须出现在最后一个 node_end 之后（中间过程零输出）
    last_node_end = max(index for index, (name, _) in enumerate(events) if name == "node_end")
    first_token = min(index for index, (name, _) in enumerate(events) if name == "token")
    assert first_token > last_node_end

    citation = next(data for name, data in events if name == "citation")
    assert citation["valid"] is False
    assert citation["degraded"] is True
    assert citation["hallucinated_ids"] == ["CVE-9999-99999"]

    done = next(data for name, data in events if name == "done")
    assert done["answer"] == DEGRADED
    assert done["degraded"] is True
    assert done["citation_valid"] is False


def test_retry_recover_reset_only_once(monkeypatch):
    monkeypatch.setattr(chat_module, "get_graph", lambda: RetryRecoverStubGraph())

    async def scenario():
        app = create_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            async with client.stream(
                "POST",
                "/chat/stream",
                json={"chat_id": "t3", "query": "CVE-2024-3094 是什么"},
            ) as response:
                body = ""
                async for chunk in response.aiter_text():
                    body += chunk
        return body

    events = parse_events(asyncio.run(scenario()))
    _assert_single_final_reset(events, RetryRecoverStubGraph.GOOD)
    attempts = [data["attempt"] for name, data in events if name == "generation_attempt"]
    assert attempts == [1, 2]
    assert all("编造" not in data["delta"] for data in _tokens(events))

    done = next(data for name, data in events if name == "done")
    assert done["answer"] == RetryRecoverStubGraph.GOOD
    assert "".join(data["delta"] for data in _tokens(events)) == done["answer"]


def test_chat_stream_emits_full_contract(monkeypatch):
    monkeypatch.setattr(chat_module, "get_graph", lambda: StubGraph())

    async def scenario():
        app = create_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            async with client.stream(
                "POST",
                "/chat/stream",
                json={"chat_id": "t1", "query": "CVE-2024-3094 是什么"},
            ) as response:
                assert response.status_code == 200
                assert response.headers["content-type"].startswith("text/event-stream")
                body = ""
                async for chunk in response.aiter_text():
                    body += chunk
        return body

    events = parse_events(asyncio.run(scenario()))
    names = [name for name, _ in events]

    assert names[0] == "node_start"
    assert "tool_call" in names
    assert "citation" in names
    assert names[-1] == "done"

    tool_payload = next(data for name, data in events if name == "tool_call")
    assert tool_payload["tool"] == "get_cve"
    assert tool_payload["arguments"]["cve_id"] == "CVE-2024-3094"
    assert tool_payload["ok"] is True

    # 模型流式 token 不再实时下发；最终答案只 reset 一次后切片发送
    answer = "xz 后门 [来源: CVE-2024-3094]"
    _assert_single_final_reset(events, answer)
    assert all("不应出现" not in data["delta"] for data in _tokens(events))

    citation = next(data for name, data in events if name == "citation")
    assert citation["valid"] is True
    assert citation["sources"][0]["identifier"] == "CVE-2024-3094"
    assert citation["hallucinated_ids"] == []

    done = next(data for name, data in events if name == "done")
    assert done["route"] == "vuln_lookup"
    assert done["complexity"] == "simple"
    assert done["citation_valid"] is True
    assert done["degraded"] is False
    assert done["sources"][0]["identifier"] == "CVE-2024-3094"
    assert done["answer"] == "".join(data["delta"] for data in _tokens(events))
